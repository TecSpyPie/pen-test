"""Offline assessment projects and imports for scanner reports and API contracts.

Project files stay in the current user's local application-data directory. Import
parsers retain inventory and finding metadata only; raw scanner evidence and
request/response bodies are deliberately not copied into a project.
"""
from __future__ import annotations

import datetime
import hashlib
import html
import ipaddress
import json
import os
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .report import Finding, Report
from .prioritize import prioritize
from . import api_contract, api_diff


_MAX_IMPORT_BYTES = 25 * 1024 * 1024
_MAX_PROJECT_API_OPERATIONS = 10_000
_MAX_PROJECT_API_DIFFS = 20
_PROJECT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(access[_-]?token|refresh[_-]?token|session(?:id)?|csrf(?:[_-]?token)?|"
    r"token|secret|password|api[_-]?key|authorization|credential)\b"
    r"(\s*[:=]\s*)[^\s,;&]+"
)
_COOKIE_RE = re.compile(r"(?i)\b(set-cookie|cookie)\s*:\s*([^=;\s]+)=([^;\s]+)")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{40,}\b")
_SENSITIVE_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{40,}$")


def project_root() -> Path:
    """Return the per-user local project directory without requiring admin access."""
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "PenTestToolkit" / "projects"
    return Path.home() / ".pentoolkit" / "projects"


def _now() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _safe_text(value, limit: int = 2000) -> str:
    text = html.unescape(str(value or ""))
    text = re.sub(r"<[^>]*>", " ", text)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return " ".join(text.split())[:limit]


def _redact_label(value: str, limit: int = 180) -> str:
    value = _safe_text(value, limit)
    value = _ASSIGNMENT_RE.sub(r"\1\2[REDACTED]", value)
    value = _COOKIE_RE.sub(r"\1: \2=[REDACTED_COOKIE]", value)
    value = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", value)
    value = _LONG_TOKEN_RE.sub("[REDACTED]", value)
    value = _URL_RE.sub(lambda match: _safe_endpoint(match.group(0)), value)
    return _EMAIL_RE.sub("[REDACTED_EMAIL]", value)


def _safe_finding(finding: Finding, source: str | None = None) -> Finding:
    item = Finding(**finding.__dict__)
    item.title = _redact_label(item.title, 220)
    item.asset = _redact_label(item.asset, 240)
    item.endpoint = _safe_endpoint(item.endpoint)
    item.parameter = _redact_label(item.parameter, 160)
    for attribute in ("summary", "evidence", "impact", "remediation"):
        setattr(item, attribute, _redact_label(getattr(item, attribute), 2000))
    if source is not None:
        item.source = source
    else:
        item.source = _redact_label(item.source, 300)
    return item


def safe_scope(value: str) -> str:
    """Strip URL credentials, query values, and fragments before saving scope."""
    value = _safe_text(value, 512)
    if not value:
        raise ValueError("A project needs a target or scope label.")
    if "://" not in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
            return network.with_prefixlen
        except ValueError:
            pass
        try:
            address = ipaddress.ip_address(value.strip("[]"))
            return f"[{address.compressed}]" if address.version == 6 else address.compressed
        except ValueError:
            pass
        value = value.split("?", 1)[0].split("#", 1)[0]
        if "/" in value or "@" in value:
            return _safe_endpoint(value)[:512]
        return value[:512]
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError("Enter a valid scope URL or host.") from None
    if not host:
        raise ValueError("Enter a valid scope URL or host.")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port else "")
    return _safe_endpoint(urlunsplit((parsed.scheme.lower(), netloc, parsed.path, "", "")))[:512]


def _safe_endpoint(value: str) -> str:
    """Keep the route while removing URL credentials and query-string values."""
    raw = _safe_text(value, 4096)
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw if "://" in raw else "//" + raw)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0][:2048]
    if not host:
        return raw.split("?", 1)[0].split("#", 1)[0][:2048]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port else "")
    scheme = parsed.scheme.lower()
    path = parsed.path or "/"
    segments = []
    for segment in path.split("/"):
        if _EMAIL_RE.fullmatch(segment):
            segment = "[REDACTED_EMAIL]"
        elif _SENSITIVE_PATH_SEGMENT_RE.fullmatch(segment):
            segment = "[REDACTED]"
        segments.append(segment)
    path = "/".join(segments)
    if scheme:
        return urlunsplit((scheme, netloc, path, "", ""))[:2048]
    return urlunsplit(("", netloc, path, "", ""))[:2048]


def _asset_host(value: str) -> str:
    endpoint = _safe_endpoint(value)
    if not endpoint:
        return ""
    try:
        parsed = urlsplit(endpoint if "://" in endpoint else "//" + endpoint)
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def asset_host(value: str) -> str:
    """Return a safe host label from a URL or address for project names."""
    return _asset_host(value)


def scope_matches(scope: str, target: str) -> bool:
    """Return whether an assessment host matches saved scope exactly or by CIDR."""
    host = _asset_host(target)
    return asset_in_scope(scope, {"address": host, "hostnames": []}) if host else False


def asset_in_scope(scope: str, asset: dict) -> bool:
    """Allow only the exact saved host or addresses inside a declared IP network."""
    scope_host = _asset_host(scope)
    candidates = [str(asset.get("address", "")),
                  *(str(name) for name in asset.get("hostnames", []))]

    def canonical(value: str) -> str:
        value = value.strip().strip("[]").rstrip(".").casefold()
        try:
            return ipaddress.ip_address(value).compressed.casefold()
        except ValueError:
            return value

    expected = canonical(scope_host)
    if expected and any(canonical(value) == expected for value in candidates if value.strip()):
        return True
    try:
        network = ipaddress.ip_network(scope, strict=False)
    except ValueError:
        return False
    for value in candidates:
        if not value.strip():
            continue
        try:
            if ipaddress.ip_address(value.strip().strip("[]")) in network:
                return True
        except ValueError:
            continue
    return False


def _project_path(project_id: str) -> Path:
    if not _PROJECT_ID_RE.fullmatch(project_id or ""):
        raise ValueError("Invalid project identifier.")
    return project_root() / f"{project_id}.json"


def _normalize_project(project: dict) -> dict:
    if not isinstance(project, dict) or not _PROJECT_ID_RE.fullmatch(str(project.get("id", ""))):
        raise ValueError("Project file has an invalid identifier.")
    project.setdefault("schema_version", 1)
    project.setdefault("name", "Untitled project")
    project.setdefault("target", "")
    project.setdefault("created", _now())
    project.setdefault("updated", project["created"])
    project.setdefault("assets", [])
    project.setdefault("findings", [])
    project.setdefault("imports", [])
    project.setdefault("api_specs", [])
    project.setdefault("api_diffs", [])
    for key in ("assets", "findings", "imports", "api_specs", "api_diffs"):
        if not isinstance(project[key], list):
            raise ValueError(f"Project field {key} is not a list.")
    project["name"] = _redact_label(project["name"])
    project["target"] = safe_scope(project["target"])
    return project


def create_project(name: str, target: str) -> dict:
    name = _redact_label(name)
    if not name:
        raise ValueError("Enter a project name.")
    now = _now()
    project = {
        "schema_version": 1,
        "id": uuid.uuid4().hex,
        "name": name[:100],
        "target": safe_scope(target),
        "created": now,
        "updated": now,
        "assets": [],
        "findings": [],
        "imports": [],
        "api_specs": [],
        "api_diffs": [],
    }
    return save_project(project)


def save_project(project: dict) -> dict:
    project = _normalize_project(project)
    path = _project_path(project["id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    project["updated"] = _now()
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(project, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)
    return project


def load_project(project_id: str) -> dict:
    path = _project_path(project_id)
    if not path.is_file():
        raise FileNotFoundError("That saved project no longer exists.")
    if path.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("Project file is too large to open safely.")
    project = json.loads(path.read_text(encoding="utf-8"))
    project = _normalize_project(project)
    if project["id"] != project_id:
        raise ValueError("Project identifier does not match its file name.")
    return project


def list_projects() -> list[dict]:
    root = project_root()
    if not root.is_dir():
        return []
    projects = []
    for path in root.glob("*.json"):
        if path.stat().st_size > 100 * 1024 * 1024:
            continue
        try:
            project = _normalize_project(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if path.stem != project["id"]:
            continue
        projects.append(project)
    return sorted(projects, key=lambda p: p.get("updated", ""), reverse=True)


def _read_import(path: Path) -> bytes:
    if not path.is_file():
        raise FileNotFoundError("Choose an existing report file.")
    size = path.stat().st_size
    if size > _MAX_IMPORT_BYTES:
        raise ValueError("Import files are limited to 25 MB.")
    if size == 0:
        raise ValueError("The selected report is empty.")
    return path.read_bytes()


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in element if _local_name(child.tag) == name.lower()]


def _child_text(element: ET.Element, name: str) -> str:
    children = _children(element, name)
    return _safe_text(children[0].text if children else "")


def _parse_nmap_xml(content: bytes, source: str) -> list[dict]:
    if re.search(br"<!\s*ENTITY\b", content, re.I):
        raise ValueError("Nmap XML entity declarations are not accepted.")
    content = re.sub(br"<!DOCTYPE\s+nmaprun\s*>", b"", content, count=1, flags=re.I)
    if re.search(br"<!\s*DOCTYPE\b", content, re.I):
        raise ValueError("Only Nmap's simple document declaration is accepted.")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValueError(f"Could not read Nmap XML: {exc}") from None
    if _local_name(root.tag) != "nmaprun":
        raise ValueError("This XML file is not an Nmap scan report.")

    assets = []
    for host in _children(root, "host"):
        status_nodes = _children(host, "status")
        state = status_nodes[0].attrib.get("state", "unknown") if status_nodes else "unknown"
        address = ""
        for node in _children(host, "address"):
            kind = node.attrib.get("addrtype", "").lower()
            if kind in {"ipv4", "ipv6"}:
                address = _safe_text(node.attrib.get("addr", ""), 200)
                break
        if not address:
            continue
        hostnames = []
        for group in _children(host, "hostnames"):
            hostnames.extend(
                _safe_text(node.attrib.get("name", ""), 240)
                for node in _children(group, "hostname")
                if node.attrib.get("name")
            )
        ports = []
        for group in _children(host, "ports"):
            for node in _children(group, "port"):
                state_nodes = _children(node, "state")
                port_state = state_nodes[0].attrib.get("state", "unknown") if state_nodes else "unknown"
                if port_state not in {"open", "open|filtered", "filtered"}:
                    continue
                service_nodes = _children(node, "service")
                service = service_nodes[0] if service_nodes else None
                parts = {
                    key: _redact_label(service.attrib.get(key, ""), 120) if service is not None else ""
                    for key in ("name", "product", "version", "tunnel")
                }
                ports.append({
                    "protocol": _safe_text(node.attrib.get("protocol", ""), 12),
                    "port": _safe_text(node.attrib.get("portid", ""), 8),
                    "state": _safe_text(port_state, 20),
                    "service": parts["name"],
                    "product": " ".join(v for v in (parts["product"], parts["version"]) if v),
                    "tunnel": parts["tunnel"],
                })
        assets.append({
            "address": address,
            "hostnames": sorted(set(hostnames)),
            "state": _safe_text(state, 20),
            "ports": ports,
            "sources": [source],
        })
    return assets


def _as_list(value) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _zap_severity(riskcode, riskdesc="") -> str:
    text = _safe_text(riskdesc, 80).lower()
    code = str(riskcode or "").strip()
    if code == "3" or text.startswith("high"):
        return "High"
    if code == "2" or text.startswith("medium"):
        return "Medium"
    if code == "1" or text.startswith("low"):
        return "Low"
    return "Informational"


def _zap_confidence(value) -> str:
    text = _safe_text(value, 80).lower()
    return "Strong indication" if text == "3" or text.startswith("high") else "Possible"


def _zap_finding(alert: dict, instance: dict, site_name: str, source: str) -> Finding:
    title = _safe_text(alert.get("alert") or alert.get("name") or alert.get("pluginid") or "ZAP alert", 220)
    raw_uri = instance.get("uri") or alert.get("uri") or site_name
    endpoint = _safe_endpoint(str(raw_uri))
    asset = _asset_host(endpoint) or _asset_host(site_name)
    parameter = _redact_label(_safe_text(instance.get("param") or alert.get("param") or "", 160))
    plugin_id = _safe_text(alert.get("pluginid") or alert.get("alertRef") or "alert", 30)
    severity = _zap_severity(alert.get("riskcode"), alert.get("riskdesc"))
    confidence = _zap_confidence(alert.get("confidence"))
    identity = "\0".join((title.casefold(), asset.casefold(), endpoint.casefold(), parameter.casefold()))
    finding_id = "ZAP-" + re.sub(r"[^A-Za-z0-9_-]", "", plugin_id)[:20] + "-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:8]
    return Finding(
        id=finding_id,
        title=title,
        severity=severity,
        confidence=confidence,
        asset=asset,
        endpoint=endpoint,
        parameter=parameter,
        category="Web scanner observation",
        summary="Imported from OWASP ZAP. Scanner output is an indicator and requires manual validation.",
        evidence="Raw request and response evidence was not retained. Consult the original report.",
        impact="Potential impact depends on the affected endpoint and requires confirmation.",
        remediation="Review the original ZAP report's remediation guidance after confirming applicability.",
        source=source,
    )


def _zap_assets(site_name: str, source: str) -> list[dict]:
    host = _asset_host(site_name)
    if not host:
        return []
    return [{"address": host, "hostnames": [host], "state": "observed", "ports": [], "sources": [source]}]


def _parse_zap_json(content: bytes, source: str) -> tuple[list[dict], list[Finding]]:
    try:
        document = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read ZAP JSON report: {exc}") from None
    sites = _as_list(document.get("site") or document.get("sites")) if isinstance(document, dict) else []
    if not sites and isinstance(document, dict):
        sites = [document]
    assets: list[dict] = []
    findings: list[Finding] = []
    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = _safe_text(site.get("@name") or site.get("name") or site.get("@host") or site.get("host") or "", 512)
        assets.extend(_zap_assets(site_name, source))
        alerts = _as_list(site.get("alerts") or site.get("alert"))
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            instances = _as_list(alert.get("instances") or alert.get("instance")) or [{}]
            for instance in instances:
                if isinstance(instance, dict):
                    findings.append(_zap_finding(alert, instance, site_name, source))
    if not findings and not assets:
        raise ValueError("No ZAP sites or alerts were found. Choose a ZAP JSON report export.")
    return assets, findings


def _parse_zap_xml(content: bytes, source: str) -> tuple[list[dict], list[Finding]]:
    if re.search(br"<!\s*ENTITY\b", content, re.I):
        raise ValueError("ZAP XML entity declarations are not accepted.")
    content = re.sub(br"<!DOCTYPE\s+OWASPZAPReport\s*>", b"", content, count=1, flags=re.I)
    if re.search(br"<!\s*DOCTYPE\b", content, re.I):
        raise ValueError("ZAP XML document type declarations are not accepted.")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValueError(f"Could not read ZAP XML report: {exc}") from None
    if _local_name(root.tag) not in {"owaspzapreport", "report"}:
        raise ValueError("This XML file is not a recognized ZAP report.")
    sites = [node for node in root.iter() if _local_name(node.tag) == "site"]
    if not sites:
        sites = [root]
    assets: list[dict] = []
    findings: list[Finding] = []
    for site in sites:
        site_name = _safe_text(site.attrib.get("name") or site.attrib.get("host") or "", 512)
        assets.extend(_zap_assets(site_name, source))
        alert_nodes = [node for node in site.iter() if _local_name(node.tag) == "alertitem"]
        for alert_node in alert_nodes:
            alert = {
                key: _child_text(alert_node, key)
                for key in ("pluginid", "alertRef", "alert", "riskcode", "riskdesc", "confidence", "param")
            }
            instances = [node for node in alert_node.iter() if _local_name(node.tag) == "instance"] or [None]
            for instance_node in instances:
                instance = {
                    key: _child_text(instance_node, key) if instance_node is not None else ""
                    for key in ("uri", "method", "param")
                }
                findings.append(_zap_finding(alert, instance, site_name, source))
    if not findings and not assets:
        raise ValueError("No ZAP sites or alerts were found. Choose a ZAP XML report export.")
    return assets, findings


def _merge_assets(project: dict, incoming: list[dict]) -> tuple[int, int]:
    existing = {str(asset.get("address", "")).casefold(): asset for asset in project["assets"]}
    added = 0
    merged = 0
    for item in incoming:
        key = str(item.get("address", "")).casefold()
        if not key:
            continue
        if key not in existing:
            project["assets"].append(item)
            existing[key] = item
            added += 1
            continue
        current = existing[key]
        current["hostnames"] = sorted(set(current.get("hostnames", [])) | set(item.get("hostnames", [])))
        current["sources"] = sorted(set(current.get("sources", [])) | set(item.get("sources", [])))
        if item.get("state") and current.get("state") in {None, "", "observed", "unknown"}:
            current["state"] = item["state"]
        ports = {(p.get("protocol"), p.get("port")): p for p in current.get("ports", [])}
        for port in item.get("ports", []):
            ports[(port.get("protocol"), port.get("port"))] = port
        current["ports"] = list(ports.values())
        merged += 1
    return added, merged


def _finding_key(finding: Finding) -> tuple[str, str, str, str]:
    endpoint = _safe_endpoint(finding.endpoint).casefold()
    return (finding.title.casefold().strip(), finding.asset.casefold().strip(),
            endpoint, finding.parameter.casefold().strip())


def _merge_findings(project: dict, incoming: list[Finding], source: str) -> tuple[int, int]:
    normalized = []
    for item in project["findings"]:
        if isinstance(item, dict):
            allowed = Finding.__dataclass_fields__.keys()
            finding = Finding(**{k: v for k, v in item.items() if k in allowed})
            normalized.append(finding.__dict__.copy())
    project["findings"] = normalized
    by_key = {}
    for index, item in enumerate(project["findings"]):
        finding = Finding(**{k: v for k, v in item.items()
                             if k in Finding.__dataclass_fields__})
        by_key[_finding_key(finding)] = index
    added = 0
    duplicates = 0
    for finding in incoming:
        key = _finding_key(finding)
        if key in by_key:
            existing = project["findings"][by_key[key]]
            sources = [part.strip() for part in existing.source.split("; ") if part.strip()]
            if source not in sources:
                sources.append(source)
            existing["source"] = "; ".join(sources)
            duplicates += 1
            continue
        by_key[key] = len(project["findings"])
        project["findings"].append(finding.__dict__.copy())
        added += 1
    return added, duplicates


def import_file(project_id: str, kind: str, file_path: str | Path) -> tuple[dict, dict]:
    """Import one scanner report into a saved project, without contacting a target."""
    path = Path(file_path)
    content = _read_import(path)
    filename = _redact_label(path.name) or "imported report"
    source_name = f"{kind.upper()} · {filename}"
    project = load_project(project_id)
    if kind == "nmap":
        incoming_assets = _parse_nmap_xml(content, source_name)
        assets_excluded = sum(not asset_in_scope(project["target"], asset) for asset in incoming_assets)
        incoming_assets = [asset for asset in incoming_assets
                           if asset_in_scope(project["target"], asset)]
        added_assets, merged_assets = _merge_assets(project, incoming_assets)
        added_findings, duplicates = 0, 0
        findings_excluded = 0
        format_name = "Nmap XML"
    elif kind == "zap-json":
        incoming_assets, incoming_findings = _parse_zap_json(content, source_name)
        assets_excluded = sum(not asset_in_scope(project["target"], asset) for asset in incoming_assets)
        incoming_assets = [asset for asset in incoming_assets
                           if asset_in_scope(project["target"], asset)]
        findings_excluded = sum(not asset_in_scope(project["target"],
                                                    {"address": item.asset, "hostnames": []})
                                for item in incoming_findings)
        incoming_findings = [item for item in incoming_findings
                             if asset_in_scope(project["target"],
                                               {"address": item.asset, "hostnames": []})]
        prioritize(incoming_findings)
        added_assets, merged_assets = _merge_assets(project, incoming_assets)
        added_findings, duplicates = _merge_findings(project, incoming_findings, source_name)
        format_name = "OWASP ZAP JSON"
    elif kind == "zap-xml":
        incoming_assets, incoming_findings = _parse_zap_xml(content, source_name)
        assets_excluded = sum(not asset_in_scope(project["target"], asset) for asset in incoming_assets)
        incoming_assets = [asset for asset in incoming_assets
                           if asset_in_scope(project["target"], asset)]
        findings_excluded = sum(not asset_in_scope(project["target"],
                                                    {"address": item.asset, "hostnames": []})
                                for item in incoming_findings)
        incoming_findings = [item for item in incoming_findings
                             if asset_in_scope(project["target"],
                                               {"address": item.asset, "hostnames": []})]
        prioritize(incoming_findings)
        added_assets, merged_assets = _merge_assets(project, incoming_assets)
        added_findings, duplicates = _merge_findings(project, incoming_findings, source_name)
        format_name = "OWASP ZAP XML"
    else:
        raise ValueError("Supported imports are Nmap XML and OWASP ZAP JSON/XML.")

    imported_at = _now()
    entry = {
        "format": format_name,
        "file": filename,
        "imported_at": imported_at,
        "assets_added": added_assets,
        "assets_merged": merged_assets,
        "assets_excluded": assets_excluded,
        "findings_added": added_findings,
        "findings_deduplicated": duplicates,
        "findings_excluded": findings_excluded,
    }
    project["imports"].append(entry)
    save_project(project)
    return project, entry


def import_api_spec(project_id: str, file_path: str | Path) -> tuple[dict, dict]:
    """Import and review an OpenAPI/Swagger JSON or YAML file offline."""
    path = Path(file_path)
    content = _read_import(path)
    filename = _redact_label(path.name) or "api-contract"
    project = load_project(project_id)
    spec = api_contract.parse_spec(content, path.name)
    project_host = _asset_host(project["target"])
    zap_findings = []
    for item in project["findings"]:
        if not isinstance(item, dict) or "zap" not in str(item.get("source", "")).casefold():
            continue
        endpoint = str(item.get("endpoint", ""))
        host = api_contract.server_host(endpoint) or str(item.get("asset", "")).casefold()
        if endpoint and host and asset_in_scope(project["target"], {"address": host, "hostnames": []}):
            try:
                route = api_contract.safe_path(urlsplit(endpoint).path)
            except ValueError:
                route = "/"
            zap_findings.append({"host": host, "path": route})

    retained_servers = set()
    reviewed_operations = []
    out_of_scope_operations = 0
    uncertain_operations = 0
    total_zap_matches = 0
    total_review_flags = 0

    for operation in spec["operations"]:
        raw_servers = operation.get("servers", [])
        valid_servers = []
        known_in_scope_hosts = []
        known_outside = 0
        unknown_servers = 0
        relative_servers = []
        for server in raw_servers:
            host = api_contract.server_host(server)
            if host:
                if asset_in_scope(project["target"], {"address": host, "hostnames": []}):
                    valid_servers.append(server)
                    known_in_scope_hosts.append(host)
                    retained_servers.add(server)
                else:
                    known_outside += 1
            elif str(server).startswith(("/", "./", "../")):
                relative_servers.append(server)
                valid_servers.append(server)
                retained_servers.add(server)
            else:
                unknown_servers += 1

        if raw_servers and not known_in_scope_hosts and not relative_servers and not unknown_servers:
            operation["scope_status"] = "Outside saved scope"
            out_of_scope_operations += 1
            continue
        if known_outside and (known_in_scope_hosts or relative_servers):
            operation["review_flags"].append(
                "The spec also listed servers outside this project's scope; those server URLs were omitted.")
        if unknown_servers:
            operation["scope_status"] = "Uncertain server scope"
            operation["review_flags"].append(
                "A server has no concrete in-scope host; confirm scope before testing.")
            if known_in_scope_hosts or relative_servers:
                operation["review_flags"].append(
                    "Only concrete in-scope or relative servers were retained; templated servers were omitted.")
            uncertain_operations += 1
        elif known_outside and (known_in_scope_hosts or relative_servers):
            operation["scope_status"] = "Mixed servers; outside servers omitted"
        elif known_in_scope_hosts:
            operation["scope_status"] = "In saved scope"
        elif relative_servers:
            operation["scope_status"] = "Relative to project target"
            if project_host:
                known_in_scope_hosts.append(project_host)
        else:
            operation["scope_status"] = "Project target (implicit server)"
            if project_host:
                known_in_scope_hosts.append(project_host)
        operation["servers"] = valid_servers if valid_servers else (
            ["[TEMPLATED SERVER OMITTED]"] if unknown_servers else [])

        matches = 0
        can_compare = not unknown_servers and operation["scope_status"] != "Outside saved scope"
        if can_compare and zap_findings:
            templates = [api_contract.joined_path(server, operation["path"])
                         for server in valid_servers] if valid_servers else [operation["path"]]
            for observed in zap_findings:
                if known_in_scope_hosts and observed["host"] not in known_in_scope_hosts:
                    continue
                if any(api_contract.path_matches(template, observed["path"])
                       for template in templates):
                    matches += 1
        operation["zap_alert_matches"] = matches
        if unknown_servers:
            operation["zap_comparison"] = "Not compared: server scope is uncertain"
        elif not zap_findings:
            operation["zap_comparison"] = "No imported ZAP alert findings"
        elif matches:
            operation["zap_comparison"] = f"{matches} matching ZAP alert path(s)"
        else:
            operation["zap_comparison"] = "No path match in imported ZAP alerts; not coverage proof"
        total_zap_matches += matches
        total_review_flags += len(operation["review_flags"])
        reviewed_operations.append(operation)

    spec["operations"] = reviewed_operations
    spec["servers"] = sorted(retained_servers)
    spec["file"] = filename
    spec["imported_at"] = _now()
    spec["out_of_scope_operations"] = out_of_scope_operations
    spec["uncertain_operations"] = uncertain_operations
    spec_id = spec["sha256"][:16]
    spec["id"] = spec_id
    existing_index = next((index for index, item in enumerate(project["api_specs"])
                           if item.get("sha256") == spec["sha256"]), None)
    saved_operation_count = sum(
        len(item.get("operations", [])) for index, item in enumerate(project["api_specs"])
        if index != existing_index)
    if saved_operation_count + len(reviewed_operations) > _MAX_PROJECT_API_OPERATIONS:
        raise ValueError(
            f"A project can hold at most {_MAX_PROJECT_API_OPERATIONS:,} API operations. "
            "Create another project to keep a larger contract inventory.")
    if existing_index is None:
        if len(project["api_specs"]) >= 50:
            raise ValueError("A project can hold at most 50 API contract imports.")
        project["api_specs"].append(spec)
        operation_count = len(reviewed_operations)
        specs_added = 1
    else:
        project["api_specs"][existing_index] = spec
        operation_count = 0
        specs_added = 0

    entry = {
        "format": f"{spec['format']} ({spec['source_format']})",
        "file": filename,
        "imported_at": spec["imported_at"],
        "assets_added": 0,
        "assets_merged": 0,
        "assets_excluded": 0,
        "findings_added": 0,
        "findings_deduplicated": 0,
        "findings_excluded": 0,
        "operations_added": operation_count,
        "operations_excluded": out_of_scope_operations,
        "review_flags": total_review_flags,
        "zap_alert_matches": total_zap_matches,
        "summary": (f"{len(reviewed_operations)} in-scope/uncertain operation(s), "
                    f"{total_review_flags} review cue(s), {total_zap_matches} ZAP alert path match(es)"),
    }
    project["imports"].append(entry)
    save_project(project)
    return project, {**entry, "specs_added": specs_added, "operations_added": operation_count,
                     "operations_excluded": out_of_scope_operations,
                     "uncertain_operations": uncertain_operations}


def compare_api_specs(project_id: str, baseline_id: str, current_id: str) -> tuple[dict, dict]:
    """Compare two saved contract revisions and retain only their sanitized diff."""
    project = load_project(project_id)
    specs = {str(item.get("id", "")): item for item in project["api_specs"]}
    baseline = specs.get(baseline_id)
    current = specs.get(current_id)
    if not baseline or not current:
        raise ValueError("Choose two API contracts saved in this project.")
    if baseline_id == current_id or baseline.get("sha256") == current.get("sha256"):
        raise ValueError("Choose two different API contract revisions to compare.")

    result = api_diff.compare_specs(baseline, current)
    diff_id = hashlib.sha256(
        f"{baseline.get('sha256', '')}:{current.get('sha256', '')}".encode("utf-8")
    ).hexdigest()[:16]
    comparison = {
        "id": diff_id,
        "created_at": _now(),
        **result,
    }
    existing_index = next((index for index, item in enumerate(project["api_diffs"])
                           if item.get("id") == diff_id), None)
    if existing_index is None:
        project["api_diffs"].append(comparison)
    else:
        project["api_diffs"][existing_index] = comparison
    project["api_diffs"] = sorted(project["api_diffs"],
                                  key=lambda item: item.get("created_at", ""))[-_MAX_PROJECT_API_DIFFS:]
    save_project(project)
    return project, comparison


def add_assessment(project_id: str, assessment: dict) -> tuple[dict, dict]:
    """Attach the latest built-in assessment to a matching local project."""
    project = load_project(project_id)
    target = safe_scope(assessment.get("target", ""))
    if not scope_matches(project["target"], target):
        raise ValueError("The assessment target does not match this project's saved scope.")
    report = assessment.get("report")
    if not isinstance(report, Report):
        raise ValueError("The selected assessment has no findings report to save.")
    source = "PenTestToolkit assessment"
    incoming = []
    for item in report.findings:
        finding = _safe_finding(item, source)
        incoming.append(finding)
    prioritize(incoming)
    host = _asset_host(target)
    recon_data = assessment.get("recon", {}) or {}
    http_data = recon_data.get("http", {}) or {}
    tls_data = recon_data.get("tls", {}) or {}
    dns_data = recon_data.get("dns", {}) or {}
    asset = {
        "address": host or target,
        "hostnames": [host] if host else [],
        "state": "observed",
        "ports": [],
        "sources": [source],
    }
    added_assets, merged_assets = _merge_assets(project, [asset])
    added_findings, duplicates = _merge_findings(project, incoming, source)
    crawl = assessment.get("crawl", {}) or {}
    parameters = assessment.get("parameters", {}) or {}
    javascript = assessment.get("javascript", {}) or {}
    entry = {
        "format": source,
        "file": target,
        "imported_at": _safe_text(assessment.get("created") or _now(), 80),
        "assets_added": added_assets,
        "assets_merged": merged_assets,
        "findings_added": added_findings,
        "findings_deduplicated": duplicates,
        "summary": (
            f"{crawl.get('pages', 0)} pages, {crawl.get('links', 0)} links, "
            f"{parameters.get('total', 0)} parameters, {javascript.get('count', 0)} JavaScript assets"
        ),
        "http_status": _safe_text(http_data.get("status", ""), 20),
        "tls_protocol": _safe_text(tls_data.get("protocol", ""), 40),
        "dns_addresses": len(dns_data.get("A", [])) + len(dns_data.get("AAAA", [])),
    }
    project["imports"].append(entry)
    save_project(project)
    return project, entry


def render_project_html(project: dict) -> str:
    """Render a combined findings report with imported assets and provenance."""
    findings = []
    allowed = Finding.__dataclass_fields__.keys()
    for item in project.get("findings", []):
        if isinstance(item, dict):
            findings.append(Finding(**{k: v for k, v in item.items() if k in allowed}))
    prioritize(findings)
    target = safe_scope(project.get("target", ""))
    report = Report(target=target, findings=findings)
    base = report.to_html()
    e = html.escape
    asset_rows = []
    for asset in project.get("assets", []):
        ports = []
        for port in asset.get("ports", []):
            label = f"{port.get('port', '?')}/{port.get('protocol', '?')}"
            service = " ".join(v for v in (port.get("service", ""), port.get("product", "")) if v)
            ports.append(label + (f" {service}" if service else ""))
        asset_rows.append(
            "<tr><td>" + e(str(asset.get("address", ""))) + "</td><td>"
            + e(", ".join(asset.get("hostnames", [])) or "-") + "</td><td>"
            + e(str(asset.get("state", "unknown"))) + "</td><td>"
            + e(", ".join(ports) or "-") + "</td></tr>"
        )
    import_rows = [
        "<tr><td>" + e(str(item.get("format", ""))) + "</td><td>"
        + e(str(item.get("file", ""))) + "</td><td>"
        + e(str(item.get("imported_at", ""))) + "</td><td>"
        + e(str(item.get("operations_added", item.get("assets_added", 0) +
                         item.get("findings_added", 0)))) + "</td><td>"
        + e(str(item.get("findings_deduplicated", 0))) + "</td><td>"
        + e(str(item.get("operations_excluded", item.get("assets_excluded", 0) +
                         item.get("findings_excluded", 0)))) + "</td><td>"
        + e(str(item.get("summary", ""))) + "</td></tr>"
        for item in project.get("imports", [])
    ]
    api_sections = []
    for spec in project.get("api_specs", []):
        operation_rows = []
        for operation in spec.get("operations", []):
            params = [f"{p.get('name', '')} ({p.get('in', '?')})"
                      for p in operation.get("parameters", [])]
            params.extend(f"{p.get('name', '')} (body)"
                          for p in operation.get("request_fields", []))
            response_details = [f"{code} response" for code in operation.get("response_codes", [])]
            response_details.extend(
                f"{item.get('code', '?')} {item.get('media_type') or 'schema'}: {item.get('type') or '?'}"
                for item in operation.get("response_types", []))
            response_details.extend(
                f"{field.get('code', '?')}:{field.get('name', '')} (response)"
                for field in operation.get("response_fields", []))
            flags = "<br>".join(e(str(flag)) for flag in operation.get("review_flags", [])) or "-"
            operation_rows.append(
                "<tr><td>" + e(str(operation.get("method", ""))) + "</td><td>"
                + e(str(operation.get("path", ""))) + "</td><td>"
                + e(str(operation.get("auth", ""))) + "</td><td>"
                + e(str(operation.get("scope_status", ""))) + "</td><td>"
                + e(", ".join(params) or "-") + "</td><td>"
                + e(", ".join(response_details) or "-") + "</td><td>"
                + e(str(operation.get("zap_comparison", ""))) + "</td><td>"
                + flags + "</td></tr>"
            )
        schemes = ", ".join(
            f"{item.get('name', '')} ({item.get('type', '')}"
            + (f"; {item.get('scheme')}" if item.get("scheme") else "")
            + (f"; flows: {', '.join(item.get('flows', []))}" if item.get("flows") else "")
            + (f"; scopes: {', '.join(item.get('scopes', []))}" if item.get("scopes") else "")
            + ")" for item in spec.get("security_schemes", [])) or "None declared"
        warnings = []
        if spec.get("schema_refs_incomplete"):
            warnings.append("External or unusually large schema references were not fully inspected.")
        if spec.get("truncated"):
            warnings.append("Operation inventory was capped at 5,000 entries.")
        warnings.append("ZAP comparison uses alert-bearing paths only; no match does not mean untested.")
        api_sections.append(
            "<h3>" + e(str(spec.get("title", "API contract"))) + "</h3><p>"
            + e(f"{spec.get('format', '')} · {spec.get('source_format', '')} · "
                f"version {spec.get('version') or '?'} · {len(spec.get('operations', []))} operations · "
                f"security schemes: {schemes}") + "</p><p class='meta'>"
            + e(" ".join(warnings)) + "</p><table><tr><th>Method</th><th>Route</th>"
            "<th>Authentication</th><th>Scope</th><th>Parameters / body fields</th>"
            "<th>Response codes / fields</th><th>ZAP route comparison</th>"
            "<th>Manual review cues</th></tr>"
            + ("".join(operation_rows) or "<tr><td colspan='8'>No operations retained within this project's scope.</td></tr>")
            + "</table>"
        )
    api_html = ("<h3>API contracts</h3>" + "".join(api_sections)
                if api_sections else "<h3>API contracts</h3><p>No API contracts imported.</p>")
    diff_sections = []
    all_diffs = project.get("api_diffs", [])
    for comparison in all_diffs[-5:]:
        baseline = comparison.get("baseline", {})
        current = comparison.get("current", {})
        summary = comparison.get("summary", {})
        changes = comparison.get("changes", [])
        rows = [
            "<tr><td>" + e(str(change.get("category", ""))) + "</td><td>"
            + e(str(change.get("route", ""))) + "</td><td>"
            + e(str(change.get("summary", ""))) + "</td><td>"
            + e(str(change.get("before", ""))) + "</td><td>"
            + e(str(change.get("after", ""))) + "</td></tr>"
            for change in changes
        ]
        details_warning = "The change list was capped at 5,000 entries." if comparison.get("truncated") else ""
        if comparison.get("scope_limited"):
            details_warning += " One-sided routes are scope review cues because a snapshot omitted routes."
        if baseline.get("schema_refs_incomplete") or current.get("schema_refs_incomplete"):
            details_warning += " External or unusually large schema references were not fully inspected."
        if not comparison.get("detailed_inventory_available", True):
            details_warning += " Older imports lack some schema and authorization-scope details; reimport both files."
        diff_sections.append(
            "<h4>" + e(str(baseline.get("title", "Baseline"))) + " → "
            + e(str(current.get("title", "Current"))) + "</h4><p>"
            + e(f"{baseline.get('version') or '?'} → {current.get('version') or '?'} · "
                f"{summary.get('change_count', 0)} changes · "
                f"{summary.get('security_reviews', 0)} security reviews · "
                f"{summary.get('potentially_breaking', 0)} potentially breaking · "
                f"{summary.get('scope_reviews', 0)} scope reviews · "
                f"{summary.get('schema_reviews', 0)} schema reviews")
            + "</p><p class='meta'>" + e(str(details_warning) or
                "Static comparison of documented contracts; runtime behavior was not checked.")
            + "</p><table><tr><th>Category</th><th>Route</th><th>Change</th>"
            "<th>Baseline</th><th>Current</th></tr>"
            + ("".join(rows) or "<tr><td colspan='5'>No documented changes found.</td></tr>")
            + "</table>"
        )
    if diff_sections:
        diff_html = ("<h3>API contract comparisons</h3>"
                     + (f"<p>Showing the five most recent of {len(all_diffs)} saved comparisons.</p>"
                        if len(all_diffs) > 5 else "")
                     + "".join(diff_sections))
    else:
        diff_html = "<h3>API contract comparisons</h3><p>No saved comparisons.</p>"
    appendix = (
        "<h2>Project inventory: " + e(str(project.get("name", ""))) + "</h2>"
        "<p>Imported records are local to this project. Raw response evidence was not retained.</p>"
        "<h3>Assets and ports</h3><table><tr><th>Address</th><th>Hostnames</th>"
        "<th>State</th><th>Open or filtered ports</th></tr>"
        + ("".join(asset_rows) or "<tr><td colspan='4'>No imported assets.</td></tr>")
        + "</table><h3>Project activity</h3><table><tr><th>Format</th><th>File or target</th>"
        "<th>Imported</th><th>Records added</th><th>Duplicates</th><th>Out of scope</th><th>Summary</th></tr>"
        + ("".join(import_rows) or "<tr><td colspan='7'>No project activity.</td></tr>")
        + "</table>" + api_html + diff_html
    )
    return base.replace("</body></html>", appendix + "</body></html>")
