"""Optional, narrow Nmap host discovery for explicitly scoped subnets."""
from __future__ import annotations

import os
import shutil
import subprocess
import ipaddress
import re
import xml.etree.ElementTree as ET
from pathlib import Path


MAX_ADDRESSES = 256


def find_nmap(explicit_path: str | None = None) -> str:
    """Find a user-installed Nmap binary without downloading or installing it."""
    if explicit_path:
        candidate = Path(explicit_path).expanduser()
        if candidate.is_file():
            return str(candidate)
        located = shutil.which(explicit_path)
        if located:
            return located
        raise FileNotFoundError(f"Nmap was not found at {explicit_path!r}.")

    located = shutil.which("nmap") or shutil.which("nmap.exe")
    if located:
        return located
    candidates = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Nmap" / "nmap.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Nmap" / "nmap.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError(
        "Nmap is not installed. Download the official Windows installer from "
        "https://nmap.org/download/, install it, then restart pentoolkit."
    )


def discover_hosts(subnet: str, nmap_path: str | None = None,
                   timeout: float = 180.0) -> dict:
    """Run Nmap's host-discovery-only mode on one small, explicitly given CIDR."""
    try:
        network = ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError as exc:
        raise ValueError("Enter an IPv4 or IPv6 subnet in CIDR form, such as 192.168.1.0/24.") from exc
    if network.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"Subnet has {network.num_addresses} addresses; the limit is {MAX_ADDRESSES}.")

    executable = find_nmap(nmap_path)
    command = [executable, "-sn", "-n", "--reason", "-oX", "-", str(network)]
    options = {"capture_output": True, "text": True, "encoding": "utf-8",
               "errors": "replace", "timeout": timeout, "check": False}
    if os.name == "nt":
        options["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(command, **options)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"Nmap host discovery timed out after {timeout:g} seconds.") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "Nmap returned an error.").strip()
        raise RuntimeError(detail[-1200:])

    try:
        document = ET.fromstring(result.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap returned invalid XML output.") from exc

    hosts = []
    for host in document.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        addresses = [node.get("addr", "") for node in host.findall("address")
                     if node.get("addrtype") in {"ipv4", "ipv6"}]
        if not addresses:
            continue
        names = host.find("hostnames")
        hostname = ""
        if names is not None:
            name_node = names.find("hostname")
            if name_node is not None:
                hostname = name_node.get("name", "")
        hosts.append({"ip": addresses[0], "hostname": hostname})

    return {
        "subnet": str(network),
        "method": "Nmap -sn host discovery; no port scan",
        "count": len(hosts),
        "hosts": hosts,
    }


def parse_ports(value: str) -> list[int]:
    """Parse a comma-separated explicit port list (ranges and all-ports are refused)."""
    parts = [part.strip() for part in value.split(",") if part.strip()]
    if not parts or len(parts) > 100:
        raise ValueError("Enter 1-100 explicit TCP ports, separated by commas.")
    ports = []
    for part in parts:
        if not part.isdecimal():
            raise ValueError("Enter individual port numbers only; ranges and port scans of all ports are disabled.")
        port = int(part)
        if not 1 <= port <= 65535:
            raise ValueError("Ports must be between 1 and 65535.")
        if port not in ports:
            ports.append(port)
    if len(ports) > 100:
        raise ValueError("A maximum of 100 unique ports can be scanned at once.")
    return ports


def scan_tcp_ports(host: str, ports: str, nmap_path: str | None = None,
                   timeout: float = 180.0) -> dict:
    """Run a conservative TCP connect scan against one host and explicit ports."""
    target = host.strip()
    if not target or "/" in target:
        raise ValueError("Port scans accept one host or IP address, not a subnet or CIDR.")
    if "://" in target:
        raise ValueError("Enter only a hostname or IP address for the port scan, without a URL scheme.")
    try:
        address = ipaddress.ip_address(target.strip("[]"))
        target = address.compressed
    except ValueError:
        if len(target) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", target):
            raise ValueError("Enter one valid hostname or IP address.")
        if target.startswith(".") or target.endswith(".") or ".." in target:
            raise ValueError("Enter one valid hostname or IP address.")

    selected = parse_ports(ports)
    executable = find_nmap(nmap_path)
    port_argument = ",".join(str(port) for port in selected)
    command = [executable, "-sT", "-Pn", "-n", "-T2", "--max-retries", "1",
               "--open", "-p", port_argument, "-oX", "-", target]
    options = {"capture_output": True, "text": True, "encoding": "utf-8",
               "errors": "replace", "timeout": timeout, "check": False}
    if os.name == "nt":
        options["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(command, **options)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"Nmap TCP scan timed out after {timeout:g} seconds.") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "Nmap returned an error.").strip()
        raise RuntimeError(detail[-1200:])
    try:
        document = ET.fromstring(result.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap returned invalid XML output.") from exc

    open_ports = []
    for node in document.findall(".//port"):
        state = node.find("state")
        if state is not None and state.get("state") == "open":
            open_ports.append({"port": int(node.get("portid", "0")),
                               "protocol": node.get("protocol", "tcp")})
    return {
        "host": target.strip("[]"),
        "method": "Nmap TCP connect scan (-sT); no service/version detection or scripts",
        "ports_requested": selected,
        "open_ports": open_ports,
        "count": len(open_ports),
    }
