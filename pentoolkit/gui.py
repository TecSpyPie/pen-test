"""Windows-friendly desktop interface for pentoolkit (Tkinter, stdlib only)."""
from __future__ import annotations

import os
import ipaddress
import json
import re
import queue
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from . import __version__, assess as assess_mod, ctf as ctf_mod, defense
from . import discovery, jsanalysis, logmonitor, params as params_mod, recon, scanner
from . import workspace as workspace_mod
from .crawler import Crawler
from .correlation import FirewallCorrelator
from .http import HttpClient
from .prioritize import prioritize
from .report import Finding, Report
from .windows_notify import WindowsNotifier


PALETTE = {
    "bg": "#0b1020",
    "sidebar": "#10182b",
    "card": "#141e33",
    "card2": "#1b2942",
    "line": "#263550",
    "text": "#edf3ff",
    "muted": "#9aabc5",
    "accent": "#63e6be",
    "accent_dark": "#173e3c",
    "blue": "#7cb7ff",
    "red": "#ff7b85",
    "amber": "#ffcb70",
}


class PentoolkitApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("PenTestToolkit by Tecspypie | Security workspace")
        self.root.geometry("1180x790")
        self.root.minsize(980, 680)
        self.root.configure(bg=PALETTE["bg"])

        self.events: queue.Queue = queue.Queue()
        self.running = False
        self.last_report: str | None = None
        self.last_assessment: dict | None = None
        self.current_project_id: str | None = None
        self.current_project: dict | None = None
        self.project_busy = False
        self.active_page = "Overview"
        self.status = tk.StringVar(value="Ready · assessment results stay on this computer")
        self.target_var = tk.StringVar()
        self.target_type_var = tk.StringVar(value="Auto")
        self.scheme_var = tk.StringVar(value="https://")
        self.pages_var = tk.StringVar(value="30")
        self.rate_var = tk.StringVar(value="0.5")
        self.timeout_var = tk.StringVar(value="15")
        self.report_var = tk.StringVar(value="assessment.html")
        self.permission_var = tk.BooleanVar(value=False)
        self.monitor_stop = threading.Event()
        self.monitor_thread: threading.Thread | None = None
        self.monitor_process: subprocess.Popen | None = None
        self.alert_tree: ttk.Treeview | None = None
        self.burst_tree: ttk.Treeview | None = None
        self.alert_count = 0
        self.alerts: list[dict] = []
        self.bursts: list[dict] = []
        self.firewall_correlator = FirewallCorrelator(window_seconds=60, threshold=5)
        self.burst_count_label: tk.Label | None = None
        self.burst_timeline: tk.Canvas | None = None
        self.pending_firewall_notifications = 0
        self.firewall_notification_after = None
        self.last_firewall_notification = 0.0
        self.alert_filter_var = tk.StringVar(value="All")
        self.alert_search_var = tk.StringVar()
        self.notifications_var = tk.BooleanVar(value=True)
        self.include_allowed_var = tk.BooleanVar(value=False)
        self.last_alert_notification = 0.0
        self.notifier = WindowsNotifier(root)
        self.include_allowed_checkbox: tk.Checkbutton | None = None
        self.monitor_path_var = tk.StringVar()
        self.firewall_path_var = tk.StringVar(value=str(
            Path(os.environ.get("WINDIR", r"C:\Windows")) /
            "System32" / "LogFiles" / "Firewall" / "pfirewall.log"))
        self.monitor_mode_var = tk.StringVar(value="Web server log")
        self.ssh_target_var = tk.StringVar()
        self.ssh_log_path_var = tk.StringVar(value="/var/log/nginx/access.log")
        self.discovery_cidr_var = tk.StringVar()
        self.nmap_path_var = tk.StringVar()
        self.discovery_permission_var = tk.BooleanVar(value=False)
        self.port_list_var = tk.StringVar(value="22,80,443")
        self.port_permission_var = tk.BooleanVar(value=False)
        self.tool_running = False
        self.last_tool_output = "Choose a tool above. Results appear here and stay local."

        self._configure_styles()
        self._build_shell()
        self.show_page("Overview")
        self.root.after(120, self._poll_events)
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", background=PALETTE["card"],
                        fieldbackground=PALETTE["card"], foreground=PALETTE["text"],
                        rowheight=32, borderwidth=0, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background=PALETTE["card2"],
                        foreground=PALETTE["muted"], relief="flat",
                        font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#244b59")],
                  foreground=[("selected", PALETTE["text"])])
        style.configure("TNotebook", background=PALETTE["card"], borderwidth=0)
        style.configure("TNotebook.Tab", background=PALETTE["card2"],
                        foreground=PALETTE["muted"], padding=(12, 6),
                        font=("Segoe UI", 9, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", PALETTE["accent_dark"])],
                  foreground=[("selected", PALETTE["accent"])])
        style.configure("Horizontal.TProgressbar", troughcolor=PALETTE["card2"],
                        background=PALETTE["accent"], bordercolor=PALETTE["card2"],
                        lightcolor=PALETTE["accent"], darkcolor=PALETTE["accent"])
        style.configure("TCombobox", fieldbackground=PALETTE["card2"],
                        background=PALETTE["card2"], foreground=PALETTE["text"],
                        arrowcolor=PALETTE["accent"])

    def _build_shell(self) -> None:
        self.sidebar = tk.Frame(self.root, bg=PALETTE["sidebar"], width=220)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=PALETTE["sidebar"])
        brand.pack(fill="x", padx=20, pady=(25, 30))
        mark = tk.Label(brand, text="P", bg=PALETTE["accent"], fg=PALETTE["bg"],
                        font=("Segoe UI", 17, "bold"), width=2, height=1)
        mark.pack(side="left")
        brand_text = tk.Frame(brand, bg=PALETTE["sidebar"])
        brand_text.pack(side="left", padx=10)
        tk.Label(brand_text, text="PenTestToolkit", bg=PALETTE["sidebar"],
                 fg=PALETTE["text"], font=("Segoe UI", 13, "bold")).pack(anchor="w")
        tk.Label(brand_text, text="BY TECSPYPIE · SECURITY WORKSPACE", bg=PALETTE["sidebar"],
                 fg=PALETTE["muted"], font=("Segoe UI", 7, "bold")).pack(anchor="w")

        tk.Label(self.sidebar, text="WORKSPACE", bg=PALETTE["sidebar"],
                 fg=PALETTE["muted"], font=("Segoe UI", 8, "bold")).pack(
                     anchor="w", padx=22, pady=(0, 8))
        self.nav_buttons: dict[str, tk.Button] = {}
        for name, icon in (("Overview", "◈"), ("Projects", "▣"), ("Toolbox", "▦"),
                           ("Attack Monitor", "◉"), ("CTF Lab", "⌘"), ("Guide", "≡")):
            button = tk.Button(
                self.sidebar, text=f"  {icon}   {name}", anchor="w", relief="flat",
                bd=0, padx=12, pady=12, cursor="hand2", font=("Segoe UI", 10, "bold"),
                command=lambda n=name: self.show_page(n),
            )
            button.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[name] = button

        spacer = tk.Frame(self.sidebar, bg=PALETTE["sidebar"])
        spacer.pack(fill="both", expand=True)
        safety = tk.Frame(self.sidebar, bg=PALETTE["card"], highlightthickness=1,
                          highlightbackground=PALETTE["line"])
        safety.pack(fill="x", padx=14, pady=16)
        tk.Label(safety, text="●  SAFE MODE", bg=PALETTE["card"],
                 fg=PALETTE["accent"], font=("Segoe UI", 9, "bold")).pack(
                     anchor="w", padx=12, pady=(12, 4))
        tk.Label(safety, text="Low-impact checks only.\nNo form submissions or logins.",
                 bg=PALETTE["card"], fg=PALETTE["muted"], justify="left",
                 font=("Segoe UI", 8), wraplength=165).pack(anchor="w", padx=12, pady=(0, 12))

        self.main = tk.Frame(self.root, bg=PALETTE["bg"])
        self.main.pack(side="left", fill="both", expand=True)
        topbar = tk.Frame(self.main, bg=PALETTE["bg"])
        topbar.pack(fill="x", padx=30, pady=(21, 10))
        self.page_title = tk.Label(topbar, text="Overview", bg=PALETTE["bg"],
                                   fg=PALETTE["text"], font=("Segoe UI", 19, "bold"))
        self.page_title.pack(side="left")
        tk.Label(topbar, text=f"v{__version__}   ·   WINDOWS DESKTOP", bg=PALETTE["bg"],
                 fg=PALETTE["muted"], font=("Segoe UI", 8, "bold")).pack(side="right", pady=8)

        self.body = tk.Frame(self.main, bg=PALETTE["bg"])
        self.body.pack(fill="both", expand=True, padx=30, pady=(4, 10))
        footer = tk.Frame(self.main, bg=PALETTE["sidebar"], height=32)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)
        tk.Label(footer, textvariable=self.status, bg=PALETTE["sidebar"],
                 fg=PALETTE["muted"], anchor="w", font=("Segoe UI", 8)).pack(
                     fill="both", padx=18)

    def _card(self, parent, **kwargs) -> tk.Frame:
        return tk.Frame(parent, bg=PALETTE["card"], highlightthickness=1,
                        highlightbackground=PALETTE["line"], **kwargs)

    def _label(self, parent, text: str, *, size=10, color=None, bold=False, **kwargs):
        background = kwargs.pop("bg", PALETTE["card"])
        return tk.Label(parent, text=text, bg=background,
                        fg=color or PALETTE["text"],
                        font=("Segoe UI", size, "bold" if bold else "normal"), **kwargs)

    def _button(self, parent, text, command, primary=False, **kwargs):
        return tk.Button(
            parent, text=text, command=command, relief="flat", bd=0,
            bg=PALETTE["accent"] if primary else PALETTE["card2"],
            fg=PALETTE["bg"] if primary else PALETTE["text"],
            activebackground="#8df1d2" if primary else "#293a58",
            activeforeground=PALETTE["bg"] if primary else PALETTE["text"],
            disabledforeground="#71809a", cursor="hand2", padx=16, pady=10,
            font=("Segoe UI", 9, "bold"), **kwargs,
        )

    def _entry(self, parent, variable, width=30):
        return tk.Entry(parent, textvariable=variable, width=width, relief="flat",
                        bd=0, bg=PALETTE["card2"], fg=PALETTE["text"],
                        insertbackground=PALETTE["accent"], selectbackground="#244b59",
                        font=("Segoe UI", 10), highlightthickness=1,
                        highlightbackground=PALETTE["line"],
                        highlightcolor=PALETTE["accent"])

    def show_page(self, name: str) -> None:
        self.active_page = name
        self.page_title.configure(text=name)
        for nav_name, button in self.nav_buttons.items():
            active = nav_name == name
            button.configure(bg=PALETTE["accent_dark"] if active else PALETTE["sidebar"],
                             fg=PALETTE["accent"] if active else PALETTE["muted"],
                             activebackground=PALETTE["accent_dark"])
        for child in self.body.winfo_children():
            child.destroy()
        if name == "Overview":
            self._show_overview()
        elif name == "Projects":
            self._show_projects()
        elif name == "Toolbox":
            self._show_tools()
        elif name == "Attack Monitor":
            self._show_monitor()
        elif name == "CTF Lab":
            self._show_ctf()
        else:
            self._show_guide()

    def _show_overview(self) -> None:
        hero = tk.Frame(self.body, bg=PALETTE["bg"])
        hero.pack(fill="x", pady=(2, 15))
        self._label(hero, "Assess with confidence.", size=23, bold=True,
                    bg=PALETTE["bg"]).pack(anchor="w")
        tk.Label(hero, text="A guided, low-impact review with a clean report at the end.",
                 bg=PALETTE["bg"], fg=PALETTE["muted"],
                 font=("Segoe UI", 10)).pack(anchor="w", pady=(4, 0))

        card = self._card(self.body)
        card.pack(fill="x", pady=(0, 14))
        self._label(card, "NEW ASSESSMENT", size=8, color=PALETTE["accent"], bold=True).pack(
            anchor="w", padx=20, pady=(16, 5))
        self._label(card, "Target", size=11, bold=True).pack(anchor="w", padx=20, pady=(2, 5))
        self._entry(card, self.target_var).pack(fill="x", padx=20, ipady=10)
        tk.Label(card, text="Accepts domains, IPv4/IPv6 addresses, or complete URLs.",
                 bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(anchor="w", padx=20, pady=(5, 8))

        settings = tk.Frame(card, bg=PALETTE["card"])
        settings.pack(fill="x", padx=20, pady=(0, 12))
        settings.grid_columnconfigure(9, weight=1)
        self._label(settings, "Target", color=PALETTE["muted"]).grid(row=0, column=0, sticky="w")
        ttk.Combobox(settings, textvariable=self.target_type_var,
                     values=("Auto", "Domain", "IPv4", "IPv6"), state="readonly",
                     width=9).grid(row=0, column=1, sticky="w", padx=(6, 16))
        self._label(settings, "Scheme", color=PALETTE["muted"]).grid(row=0, column=2, sticky="w")
        ttk.Combobox(settings, textvariable=self.scheme_var,
                     values=("https://", "http://"), state="readonly",
                     width=8).grid(row=0, column=3, sticky="w", padx=(6, 16))
        self._label(settings, "Pages", color=PALETTE["muted"]).grid(row=0, column=4, sticky="w")
        tk.Spinbox(settings, from_=1, to=500, textvariable=self.pages_var, width=6,
                   bg=PALETTE["card2"], fg=PALETTE["text"], relief="flat",
                   buttonbackground=PALETTE["card2"], insertbackground=PALETTE["text"],
                   font=("Segoe UI", 9)).grid(row=0, column=5, sticky="w", padx=(6, 16), ipady=5)
        self._label(settings, "Rate (s)", color=PALETTE["muted"]).grid(row=0, column=6, sticky="w")
        self._entry(settings, self.rate_var, width=5).grid(row=0, column=7, sticky="w", padx=(6, 16), ipady=5)
        self._label(settings, "Timeout (s)", color=PALETTE["muted"]).grid(row=0, column=8, sticky="w")
        self._entry(settings, self.timeout_var, width=5).grid(row=0, column=9, sticky="ew", padx=(6, 0), ipady=5)

        self._label(settings, "Report file", color=PALETTE["muted"]).grid(
            row=1, column=0, sticky="w", pady=(11, 0))
        self._entry(settings, self.report_var).grid(row=1, column=1, columnspan=8,
                                                    sticky="ew", padx=(6, 0), pady=(11, 0), ipady=7)
        self._button(settings, "Browse…", self._browse_report).grid(
            row=1, column=9, padx=(8, 0), pady=(11, 0))

        actions = tk.Frame(card, bg=PALETTE["card"])
        actions.pack(fill="x", padx=20, pady=(0, 17))
        self.permission_check = tk.Checkbutton(
            actions, text="I own this target or have permission to assess it",
            variable=self.permission_var, command=self._update_start_state,
            bg=PALETTE["card"], fg=PALETTE["muted"], activebackground=PALETTE["card"],
            activeforeground=PALETTE["text"], selectcolor=PALETTE["card2"],
            font=("Segoe UI", 9), cursor="hand2")
        self.permission_check.pack(side="left")
        self.start_button = self._button(actions, "Run assessment  →", self._start_assessment,
                                         primary=True)
        self.start_button.pack(side="right")
        self.start_button.configure(state="disabled")

        self.progress = ttk.Progressbar(self.body, mode="indeterminate", style="Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(0, 6))
        self.progress.pack_forget()

        stats = tk.Frame(self.body, bg=PALETTE["bg"])
        stats.pack(fill="x", pady=(0, 14))
        self.metric_vars: dict[str, tk.StringVar] = {}
        for i, (key, title, initial) in enumerate((
            ("pages", "PAGES REVIEWED", "—"),
            ("findings", "FINDINGS", "—"),
            ("js", "JS ASSETS", "—"),
        )):
            stats.grid_columnconfigure(i, weight=1)
            metric = self._card(stats)
            metric.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 8 if i < 2 else 0))
            self.metric_vars[key] = tk.StringVar(value=initial)
            tk.Label(metric, text=title, bg=PALETTE["card"], fg=PALETTE["muted"],
                     font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=15, pady=(12, 1))
            tk.Label(metric, textvariable=self.metric_vars[key], bg=PALETTE["card"],
                     fg=PALETTE["text"], font=("Segoe UI", 20, "bold")).pack(
                         anchor="w", padx=15, pady=(0, 11))

        results = self._card(self.body)
        results.pack(fill="both", expand=True)
        header = tk.Frame(results, bg=PALETTE["card"])
        header.pack(fill="x", padx=16, pady=(12, 7))
        self._label(header, "Latest findings", size=11, bold=True).pack(side="left")
        self.open_button = self._button(header, "Open HTML report", self._open_report)
        self.open_button.pack(side="right")
        self.open_button.configure(state="disabled")
        columns = ("priority", "severity", "finding")
        self.findings_tree = ttk.Treeview(results, columns=columns, show="headings", height=6)
        self.findings_tree.heading("priority", text="PRIORITY")
        self.findings_tree.heading("severity", text="SEVERITY")
        self.findings_tree.heading("finding", text="FINDING")
        self.findings_tree.column("priority", width=100, anchor="center", stretch=False)
        self.findings_tree.column("severity", width=130, anchor="w", stretch=False)
        self.findings_tree.column("finding", width=550, anchor="w")
        self.findings_tree.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.findings_tree.insert("", "end", values=("—", "—", "Run an assessment to see findings here"))
        if self.last_assessment:
            self._render_assessment_results(self.last_assessment)

    def _browse_report(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Save assessment report",
            defaultextension=".html",
            initialfile=Path(self.report_var.get() or "assessment.html").name,
            filetypes=(("HTML report", "*.html"), ("All files", "*.*")),
        )
        if path:
            self.report_var.set(path)

    def _show_projects(self) -> None:
        heading = tk.Frame(self.body, bg=PALETTE["bg"])
        heading.pack(fill="x", pady=(2, 12))
        self._label(heading, "Assessment projects", size=22, bold=True,
                    bg=PALETTE["bg"]).pack(anchor="w")
        tk.Label(heading,
                 text="Keep authorized scope and results together. Imports stay offline and are filtered to the saved host or IP range.",
                 bg=PALETTE["bg"], fg=PALETTE["muted"], font=("Segoe UI", 10)).pack(anchor="w", pady=(4, 0))

        actions = tk.Frame(self.body, bg=PALETTE["bg"])
        actions.pack(fill="x", pady=(0, 10))
        self._button(actions, "＋ New project", self._create_project).pack(side="left")
        self.project_nmap_button = self._button(actions, "Import Nmap XML…",
                                                lambda: self._choose_project_import("nmap"))
        self.project_nmap_button.pack(side="left", padx=(8, 0))
        self.project_zap_button = self._button(actions, "Import ZAP report…",
                                               lambda: self._choose_project_import("zap"))
        self.project_zap_button.pack(side="left", padx=(8, 0))
        self.project_api_button = self._button(actions, "Import API spec…",
                                               lambda: self._choose_project_import("api"))
        self.project_api_button.pack(side="left", padx=(8, 0))
        self.project_compare_api_button = self._button(
            actions, "Compare API specs…", self._compare_api_specs_dialog)
        self.project_compare_api_button.pack(side="left", padx=(8, 0))
        self.project_add_assessment_button = self._button(
            actions, "Save latest assessment", self._add_latest_assessment)
        self.project_add_assessment_button.pack(side="left", padx=(8, 0))
        self.project_add_assessment_button.configure(
            state="normal" if self.last_assessment else "disabled")
        self._button(actions, "Export combined report…", self._export_project_report,
                     primary=True).pack(side="right")
        self._set_project_import_busy(self.project_busy)

        content = tk.Frame(self.body, bg=PALETTE["bg"])
        content.pack(fill="both", expand=True)
        left = self._card(content)
        left.pack(side="left", fill="y", padx=(0, 10))
        left.configure(width=285)
        left.pack_propagate(False)
        self._label(left, "SAVED PROJECTS", size=8, color=PALETTE["accent"], bold=True).pack(
            anchor="w", padx=14, pady=(13, 8))
        self.projects_tree = ttk.Treeview(left, columns=("target",),
                                          show="tree headings", height=15)
        self.projects_tree.heading("#0", text="PROJECT")
        self.projects_tree.heading("target", text="SCOPE")
        self.projects_tree.column("#0", width=145, anchor="w")
        self.projects_tree.column("target", width=125, anchor="w")
        self.projects_tree.pack(fill="both", expand=True, padx=8, pady=(0, 10))
        self.projects_tree.bind("<<TreeviewSelect>>", self._project_selected)

        right = self._card(content)
        right.pack(side="left", fill="both", expand=True)
        self.project_heading_label = self._label(right, "Select or create a project", size=13, bold=True)
        self.project_heading_label.pack(anchor="w", padx=15, pady=(13, 2))
        self.project_summary_label = self._label(
            right, "Projects are local. Nmap, ZAP and API contract imports do not contact targets.",
            size=9, color=PALETTE["muted"])
        self.project_summary_label.pack(anchor="w", padx=15, pady=(0, 10))
        self.project_tabs = ttk.Notebook(right)
        self.project_tabs.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        assets_tab = tk.Frame(self.project_tabs, bg=PALETTE["card"])
        findings_tab = tk.Frame(self.project_tabs, bg=PALETTE["card"])
        imports_tab = tk.Frame(self.project_tabs, bg=PALETTE["card"])
        api_tab = tk.Frame(self.project_tabs, bg=PALETTE["card"])
        api_diffs_tab = tk.Frame(self.project_tabs, bg=PALETTE["card"])
        self.project_api_diffs_tab = api_diffs_tab
        self.project_tabs.add(assets_tab, text="Assets")
        self.project_tabs.add(findings_tab, text="Findings")
        self.project_tabs.add(imports_tab, text="Imports")
        self.project_tabs.add(api_tab, text="API Contracts")
        self.project_tabs.add(api_diffs_tab, text="API Diffs")

        self.project_assets_tree = ttk.Treeview(
            assets_tab, columns=("hostnames", "state", "ports"), show="tree headings", height=12)
        for column, title, width in (("#0", "ADDRESS", 125), ("hostnames", "HOSTNAMES", 125),
                                     ("state", "STATE", 65), ("ports", "PORTS / SERVICES", 230)):
            self.project_assets_tree.heading(column, text=title)
            self.project_assets_tree.column(column, width=width, anchor="w")
        self.project_assets_tree.pack(fill="both", expand=True, padx=8, pady=8)

        self.project_findings_tree = ttk.Treeview(
            findings_tab, columns=("priority", "severity", "title", "endpoint", "source"),
            show="headings", height=12)
        for column, title, width in (("priority", "PRIORITY", 55), ("severity", "SEVERITY", 75),
                                     ("title", "FINDING", 145), ("endpoint", "ENDPOINT", 160),
                                     ("source", "SOURCE", 120)):
            self.project_findings_tree.heading(column, text=title)
            self.project_findings_tree.column(column, width=width, anchor="w")
        self.project_findings_tree.pack(fill="both", expand=True, padx=8, pady=8)

        self.project_imports_tree = ttk.Treeview(
            imports_tab, columns=("format", "file", "added", "duplicates", "skipped", "imported"),
            show="headings", height=12)
        for column, title, width in (("format", "FORMAT", 85), ("file", "FILE", 145),
                                     ("added", "ADDED", 68), ("duplicates", "DEDUPED", 60),
                                     ("skipped", "SKIPPED", 60), ("imported", "IMPORTED", 115)):
            self.project_imports_tree.heading(column, text=title)
            self.project_imports_tree.column(column, width=width, anchor="w")
        self.project_imports_tree.pack(fill="both", expand=True, padx=8, pady=8)

        tk.Label(api_tab,
                 text="Local OpenAPI / Swagger inventory · static review only · no target requests",
                 bg=PALETTE["card"], fg=PALETTE["muted"], anchor="w",
                 font=("Segoe UI", 9)).pack(fill="x", padx=10, pady=(9, 4))
        api_table = tk.Frame(api_tab, bg=PALETTE["card"])
        api_table.pack(fill="both", expand=True, padx=8)
        self.project_api_tree = ttk.Treeview(
            api_table, columns=("spec", "method", "path", "auth", "scope", "zap", "cues"),
            show="headings", height=9)
        for column, title, width in (("spec", "SPEC", 135), ("method", "METHOD", 70),
                                     ("path", "ROUTE", 250),
                                     ("auth", "AUTH", 100), ("scope", "SCOPE", 155),
                                     ("zap", "ZAP ROUTE COMPARISON", 245),
                                     ("cues", "REVIEW CUES", 90)):
            self.project_api_tree.heading(column, text=title)
            self.project_api_tree.column(column, width=width, anchor="w",
                                         stretch=column in {"path", "zap"})
        api_scroll = ttk.Scrollbar(api_table, orient="vertical",
                                   command=self.project_api_tree.yview)
        self.project_api_tree.configure(yscrollcommand=api_scroll.set)
        self.project_api_tree.pack(side="left", fill="both", expand=True)
        api_scroll.pack(side="right", fill="y")
        api_xscroll = ttk.Scrollbar(api_tab, orient="horizontal",
                                    command=self.project_api_tree.xview)
        self.project_api_tree.configure(xscrollcommand=api_xscroll.set)
        api_xscroll.pack(fill="x", padx=8)
        self.project_api_tree.tag_configure("review", foreground=PALETTE["amber"])
        self.project_api_tree.bind("<<TreeviewSelect>>", self._project_api_selected)
        api_details_frame = tk.Frame(api_tab, bg=PALETTE["card"])
        api_details_frame.pack(fill="x", padx=8, pady=(6, 9))
        self.project_api_details = tk.Text(
            api_details_frame, height=8, wrap="word", relief="flat", bd=0,
            bg=PALETTE["card2"], fg=PALETTE["text"], insertbackground=PALETTE["text"],
            font=("Segoe UI", 9), padx=10, pady=8, state="disabled")
        api_details_scroll = ttk.Scrollbar(api_details_frame, orient="vertical",
                                           command=self.project_api_details.yview)
        self.project_api_details.configure(yscrollcommand=api_details_scroll.set)
        self.project_api_details.pack(side="left", fill="both", expand=True)
        api_details_scroll.pack(side="right", fill="y")
        self.project_api_operations = {}

        tk.Label(api_diffs_tab,
                 text="Compare saved contract revisions · static and offline · no target requests",
                 bg=PALETTE["card"], fg=PALETTE["muted"], anchor="w",
                 font=("Segoe UI", 9)).pack(fill="x", padx=10, pady=(9, 4))
        diff_table = tk.Frame(api_diffs_tab, bg=PALETTE["card"])
        diff_table.pack(fill="both", expand=True, padx=8)
        self.project_api_diffs_tree = ttk.Treeview(
            diff_table, columns=("date", "baseline", "current", "changes", "reviews", "breaking"),
            show="headings", height=8)
        for column, title, width in (("date", "COMPARED", 125), ("baseline", "BASELINE", 150),
                                     ("current", "CURRENT", 150), ("changes", "CHANGES", 75),
                                     ("reviews", "SECURITY / SCOPE / SCHEMA", 170),
                                     ("breaking", "POTENTIALLY BREAKING", 155)):
            self.project_api_diffs_tree.heading(column, text=title)
            self.project_api_diffs_tree.column(column, width=width, anchor="w",
                                               stretch=column in {"baseline", "current"})
        diff_scroll = ttk.Scrollbar(diff_table, orient="vertical",
                                    command=self.project_api_diffs_tree.yview)
        self.project_api_diffs_tree.configure(yscrollcommand=diff_scroll.set)
        self.project_api_diffs_tree.pack(side="left", fill="both", expand=True)
        diff_scroll.pack(side="right", fill="y")
        diff_xscroll = ttk.Scrollbar(api_diffs_tab, orient="horizontal",
                                     command=self.project_api_diffs_tree.xview)
        self.project_api_diffs_tree.configure(xscrollcommand=diff_xscroll.set)
        diff_xscroll.pack(fill="x", padx=8)
        self.project_api_diffs_tree.tag_configure("review", foreground=PALETTE["amber"])
        self.project_api_diffs_tree.bind("<<TreeviewSelect>>", self._project_api_diff_selected)
        diff_details_frame = tk.Frame(api_diffs_tab, bg=PALETTE["card"])
        diff_details_frame.pack(fill="both", expand=True, padx=8, pady=(6, 9))
        self.project_api_diff_details = tk.Text(
            diff_details_frame, height=8, wrap="word", relief="flat", bd=0,
            bg=PALETTE["card2"], fg=PALETTE["text"], insertbackground=PALETTE["text"],
            font=("Segoe UI", 9), padx=10, pady=8, state="disabled")
        diff_details_scroll = ttk.Scrollbar(diff_details_frame, orient="vertical",
                                            command=self.project_api_diff_details.yview)
        self.project_api_diff_details.configure(yscrollcommand=diff_details_scroll.set)
        self.project_api_diff_details.pack(side="left", fill="both", expand=True)
        diff_details_scroll.pack(side="right", fill="y")
        self.project_api_diff_records = {}
        self._refresh_project_list(self.current_project_id)

    def _refresh_project_list(self, select_id: str | None = None) -> None:
        if not hasattr(self, "projects_tree") or not self.projects_tree.winfo_exists():
            return
        for item in self.projects_tree.get_children():
            self.projects_tree.delete(item)
        projects = workspace_mod.list_projects()
        for project in projects:
            self.projects_tree.insert(
                "", "end", iid=project["id"], text=project.get("name", "Untitled"),
                values=(project.get("target", ""),))
        candidate = select_id if select_id in {p["id"] for p in projects} else (
            projects[0]["id"] if projects else None)
        if candidate:
            self.projects_tree.selection_set(candidate)
            self.projects_tree.focus(candidate)
            self.current_project_id = candidate
            self._load_selected_project(candidate)
        else:
            self.current_project_id = None
            self.current_project = None
            self._render_project_details()

    def _project_selected(self, _event=None) -> None:
        selection = self.projects_tree.selection()
        if selection:
            self._load_selected_project(selection[0])

    def _load_selected_project(self, project_id: str) -> None:
        try:
            self.current_project = workspace_mod.load_project(project_id)
            self.current_project_id = project_id
            self._render_project_details()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self.current_project = None
            self.current_project_id = None
            self.status.set("Could not open saved project")
            messagebox.showerror("Could not open project", str(exc))

    def _render_project_details(self) -> None:
        for name in ("project_assets_tree", "project_findings_tree", "project_imports_tree",
                     "project_api_tree", "project_api_diffs_tree"):
            tree = getattr(self, name, None)
            if tree is not None and tree.winfo_exists():
                for item in tree.get_children():
                    tree.delete(item)
        self.project_api_operations = {}
        self.project_api_diff_records = {}
        for name in ("project_api_details", "project_api_diff_details"):
            widget = getattr(self, name, None)
            if widget is not None and widget.winfo_exists():
                widget.configure(state="normal")
                widget.delete("1.0", "end")
                widget.configure(state="disabled")
        project = self.current_project
        if not project:
            if hasattr(self, "project_heading_label") and self.project_heading_label.winfo_exists():
                self.project_heading_label.configure(text="Select or create a project")
                self.project_summary_label.configure(
                    text="Projects are local. Nmap, ZAP and API contract imports do not contact targets.")
            self._set_project_import_busy(self.project_busy)
            return
        assets = project.get("assets", [])
        findings = project.get("findings", [])
        imports = project.get("imports", [])
        self.project_heading_label.configure(text=project.get("name", "Untitled project"))
        api_spec_count = len(project.get("api_specs", []))
        api_operation_count = sum(len(spec.get("operations", []))
                                  for spec in project.get("api_specs", []))
        api_diff_count = len(project.get("api_diffs", []))
        self.project_summary_label.configure(
            text=f"{project.get('target', '')}  ·  {len(assets)} asset(s)  ·  "
                 f"{len(findings)} finding(s)  ·  {len(imports)} import(s)  ·  "
                 f"{api_spec_count} API spec(s) / {api_operation_count} route(s)  ·  "
                 f"{api_diff_count} comparison(s)")
        for asset in assets[:2000]:
            port_labels = []
            for port in asset.get("ports", [])[:30]:
                label = f"{port.get('port', '?')}/{port.get('protocol', '?')}"
                service = " ".join(v for v in (port.get("service", ""), port.get("product", "")) if v)
                port_labels.append(label + (f" {service}" if service else ""))
            self.project_assets_tree.insert(
                "", "end", text=asset.get("address", ""),
                values=(", ".join(asset.get("hostnames", [])), asset.get("state", "unknown"),
                        ", ".join(port_labels)))
        if len(assets) > 2000:
            self.status.set(f"Showing 2,000 of {len(assets)} assets; the full set remains in the report")
        for item in findings[:3000]:
            try:
                finding = Finding(**{k: v for k, v in item.items()
                                     if k in Finding.__dataclass_fields__})
            except (TypeError, ValueError):
                continue
            self.project_findings_tree.insert(
                "", "end", values=(finding.priority or "—", finding.severity,
                                   finding.title, finding.endpoint, finding.source))
        for item in imports:
            self.project_imports_tree.insert(
                "", "end", values=(item.get("format", ""), item.get("file", ""),
                                   item.get("operations_added", item.get("assets_added", 0) +
                                            item.get("findings_added", 0)),
                                   item.get("findings_deduplicated", 0),
                                   item.get("operations_excluded", item.get("assets_excluded", 0) +
                                            item.get("findings_excluded", 0)),
                                   item.get("imported_at", "")[:16].replace("T", " ")))

        shown = 0
        for spec_index, spec in enumerate(project.get("api_specs", [])):
            for operation_index, operation in enumerate(spec.get("operations", [])):
                if shown >= 5000:
                    break
                item_id = f"api-{spec_index}-{operation_index}"
                cues = operation.get("review_flags", [])
                self.project_api_tree.insert(
                    "", "end", iid=item_id,
                    values=(spec.get("title", "API contract"),
                            operation.get("method", ""), operation.get("path", ""),
                            operation.get("auth", ""), operation.get("scope_status", ""),
                            operation.get("zap_comparison", ""), len(cues)),
                    tags=("review",) if cues else ())
                self.project_api_operations[item_id] = (spec, operation)
                shown += 1
        api_total = sum(len(spec.get("operations", []))
                        for spec in project.get("api_specs", []))
        if api_total > shown:
            self.status.set(f"Showing {shown:,} of {api_total:,} API operations")

        for comparison in project.get("api_diffs", []):
            diff_id = str(comparison.get("id", ""))
            if not diff_id:
                continue
            summary = comparison.get("summary", {})
            baseline = comparison.get("baseline", {})
            current = comparison.get("current", {})
            self.project_api_diffs_tree.insert(
                "", "end", iid=diff_id,
                values=(comparison.get("created_at", "")[:16].replace("T", " "),
                        f"{baseline.get('title', 'API')} {baseline.get('version') or ''}".strip(),
                        f"{current.get('title', 'API')} {current.get('version') or ''}".strip(),
                        summary.get("change_count", 0),
                        (f"S:{summary.get('security_reviews', 0)} / "
                         f"Sc:{summary.get('scope_reviews', 0)} / "
                         f"Sch:{summary.get('schema_reviews', 0)}"),
                        summary.get("potentially_breaking", 0)),
                tags=("review",) if summary.get("security_reviews") else ())
            self.project_api_diff_records[diff_id] = comparison
        self._set_project_import_busy(self.project_busy)

    def _project_api_selected(self, _event=None) -> None:
        selection = self.project_api_tree.selection() if hasattr(self, "project_api_tree") else ()
        if not selection or not hasattr(self, "project_api_details"):
            return
        record = self.project_api_operations.get(selection[0])
        if not record:
            return
        spec, operation = record
        params = [f"{item.get('name', '')} ({item.get('in', '?')}, "
                  f"{item.get('type') or 'type unknown'}"
                  f"{', required' if item.get('required') else ''})"
                  for item in operation.get("parameters", [])]
        body_fields = [f"{item.get('name', '')} ({item.get('type') or 'type unknown'}"
                       f"{', required' if item.get('required') else ''})"
                       for item in operation.get("request_fields", [])]
        schemes = ", ".join(operation.get("auth_schemes", [])) or "Not specified"
        lines = [
            f"{spec.get('title', 'API contract')} · {spec.get('format', '')} · "
            f"version {spec.get('version') or '?'}",
            f"Operation: {operation.get('method', '')} {operation.get('path', '')}",
        ]
        if operation.get("summary"):
            lines.append(f"Summary: {operation['summary']}")
        if operation.get("operation_id"):
            lines.append(f"Operation ID: {operation['operation_id']}")
        lines.extend((f"Authentication schemes: {schemes}",
                      f"Authorization scopes: {', '.join(operation.get('auth_scopes', [])) or 'Not specified'}",
                      f"Servers: {', '.join(operation.get('servers', [])) or 'Project target (implicit)'}",
                      f"Parameters: {'; '.join(params) or 'None documented'}",
                      f"Request content types: {', '.join(operation.get('request_content_types', [])) or 'Not specified'}",
                      f"Request fields: {'; '.join(body_fields) or 'None documented'}",
                      f"Documented responses: {operation.get('response_count', 0)}",
                      f"Response codes: {', '.join(operation.get('response_codes', [])) or 'Not specified'}",
                      f"ZAP comparison: {operation.get('zap_comparison', 'Not compared')}",
                      "Manual review cues:"))
        lines.extend(f"• {cue}" for cue in operation.get("review_flags", []) or ["None generated"])
        response_fields = [f"{item.get('code', '?')} {item.get('name', '')} "
                           f"({item.get('type') or 'type unknown'}"
                           f"{', required' if item.get('required') else ''})"
                           for item in operation.get("response_fields", [])]
        response_types = [
            f"{item.get('code', '?')} {item.get('media_type') or 'schema'}: "
            f"{item.get('type') or 'type unknown'}"
            for item in operation.get("response_types", [])
        ]
        if response_types:
            lines.append(f"Response media/schema types: {'; '.join(response_types)}")
        if response_fields:
            lines.append(f"Response fields: {'; '.join(response_fields)}")
        if operation.get("schema_refs_incomplete"):
            lines.append("Schema note: external or unusually large schema references were not fully inspected.")
        lines.append("Static contract review only. A missing ZAP path match does not establish that a route was untested.")
        self.project_api_details.configure(state="normal")
        self.project_api_details.delete("1.0", "end")
        self.project_api_details.insert("1.0", "\n".join(lines))
        self.project_api_details.configure(state="disabled")

    def _project_api_diff_selected(self, _event=None) -> None:
        selection = self.project_api_diffs_tree.selection() \
            if hasattr(self, "project_api_diffs_tree") else ()
        if not selection or not hasattr(self, "project_api_diff_details"):
            return
        comparison = self.project_api_diff_records.get(selection[0])
        if not comparison:
            return
        baseline = comparison.get("baseline", {})
        current = comparison.get("current", {})
        summary = comparison.get("summary", {})
        lines = [
            f"Baseline: {baseline.get('title', 'API contract')} · "
            f"{baseline.get('version') or '?'} · {baseline.get('file', '')}",
            f"Current: {current.get('title', 'API contract')} · "
            f"{current.get('version') or '?'} · {current.get('file', '')}",
            (f"{summary.get('change_count', 0)} change(s) · "
             f"{summary.get('routes_added', 0)} route(s) added · "
             f"{summary.get('routes_removed', 0)} removed · "
             f"{summary.get('security_reviews', 0)} security review cue(s) · "
             f"{summary.get('potentially_breaking', 0)} potentially breaking · "
             f"{summary.get('scope_reviews', 0)} scope review · "
             f"{summary.get('schema_reviews', 0)} schema review"),
            "Static comparison of the saved specifications. Runtime behavior was not checked.",
        ]
        if comparison.get("scope_limited"):
            lines.append("A snapshot omitted out-of-scope or capped routes; one-sided routes are scope review cues.")
        if baseline.get("schema_refs_incomplete") or current.get("schema_refs_incomplete"):
            lines.append("External or unusually large schema references were not fully inspected.")
        if not comparison.get("detailed_inventory_available", True):
            lines.append("Older imports lack some schema and authorization-scope details; reimport both source files for a fuller diff.")
        if comparison.get("truncated"):
            lines.append("The comparison reached its 5,000-change storage cap; this result is partial.")
        for change in comparison.get("changes", []):
            lines.extend(("", f"[{change.get('category', 'Change')}] {change.get('route', '')}",
                          str(change.get("summary", "")),
                          f"Baseline: {change.get('before') or '—'}",
                          f"Current: {change.get('after') or '—'}"))
        self.project_api_diff_details.configure(state="normal")
        self.project_api_diff_details.delete("1.0", "end")
        self.project_api_diff_details.insert("1.0", "\n".join(lines))
        self.project_api_diff_details.configure(state="disabled")

    def _compare_api_specs_dialog(self) -> None:
        project = self.current_project
        if not self.current_project_id or not project:
            messagebox.showinfo("Select a project", "Choose a project that contains API contracts first.")
            return
        specs = sorted(project.get("api_specs", []), key=lambda item: item.get("imported_at", ""))
        if len(specs) < 2:
            messagebox.showinfo(
                "Two API specs needed",
                "Import two different API contract revisions into this project, then compare them.")
            return
        labels = [
            f"{item.get('title', 'API contract')} · {item.get('version') or 'unversioned'} · "
            f"{item.get('file', 'local file')} · {item.get('imported_at', '')[:10]} · "
            f"{item.get('id', '')[:8]}"
            for item in specs
        ]
        dialog = tk.Toplevel(self.root)
        dialog.title("Compare API contract revisions")
        dialog.configure(bg=PALETTE["bg"])
        dialog.geometry("690x270")
        dialog.transient(self.root)
        dialog.grab_set()
        card = self._card(dialog)
        card.pack(fill="both", expand=True, padx=16, pady=16)
        self._label(card, "Compare saved API contracts", size=15, bold=True).pack(
            anchor="w", padx=16, pady=(14, 4))
        tk.Label(card, text="This compares imported metadata locally and sends no requests.",
                 bg=PALETTE["card"], fg=PALETTE["muted"], font=("Segoe UI", 9)).pack(
                     anchor="w", padx=16, pady=(0, 12))
        baseline_var = tk.StringVar(value=labels[max(0, len(labels) - 2)])
        current_var = tk.StringVar(value=labels[-1])
        for label, variable in (("Baseline", baseline_var), ("Current", current_var)):
            row = tk.Frame(card, bg=PALETTE["card"])
            row.pack(fill="x", padx=16, pady=4)
            self._label(row, label, color=PALETTE["muted"], width=12, anchor="w").pack(side="left")
            combo = ttk.Combobox(row, textvariable=variable, values=labels,
                                 state="readonly", width=68)
            combo.pack(side="left", fill="x", expand=True)
        buttons = tk.Frame(card, bg=PALETTE["card"])
        buttons.pack(fill="x", padx=16, pady=(12, 14))

        def compare() -> None:
            try:
                before = specs[labels.index(baseline_var.get())]
                after = specs[labels.index(current_var.get())]
                updated, result = workspace_mod.compare_api_specs(
                    self.current_project_id, before["id"], after["id"])
            except (OSError, ValueError, KeyError) as exc:
                messagebox.showerror("Could not compare API specs", str(exc), parent=dialog)
                return
            self.current_project = updated
            self._refresh_project_list(updated["id"])
            self.project_tabs.select(self.project_api_diffs_tab)
            summary = result["summary"]
            self.status.set(
                f"API comparison saved · {summary['change_count']} change(s), "
                f"{summary['security_reviews']} security review cue(s), "
                f"{summary['potentially_breaking']} potentially breaking, "
                f"{summary['scope_reviews']} scope review")
            dialog.destroy()

        self._button(buttons, "Cancel", dialog.destroy).pack(side="right")
        self._button(buttons, "Compare contracts", compare, primary=True).pack(
            side="right", padx=(0, 8))

    def _create_project(self) -> None:
        initial_target = self.target_var.get().strip()
        name = simpledialog.askstring(
            "New project", "Project name:", initialvalue=initial_target or "Authorized assessment",
            parent=self.root)
        if not name:
            return
        target = simpledialog.askstring(
            "Project scope", "Target or scope label:", initialvalue=initial_target,
            parent=self.root)
        if not target:
            return
        try:
            project = workspace_mod.create_project(name, target)
            self.current_project_id = project["id"]
            self.current_project = project
            self._refresh_project_list(project["id"])
            self.status.set(f"Project saved locally · {project['name']}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Could not create project", str(exc))

    def _add_latest_assessment(self) -> None:
        assessment = self.last_assessment
        if not assessment:
            messagebox.showinfo("No assessment yet", "Run an assessment first, then save it to a project.")
            return
        try:
            if not self.current_project_id:
                target = assessment.get("target", "")
                name = workspace_mod.asset_host(target) or target
                project = workspace_mod.create_project(name, target)
                self.current_project_id = project["id"]
            elif not workspace_mod.scope_matches(
                    (self.current_project or {}).get("target", ""), assessment.get("target", "")):
                messagebox.showwarning(
                    "Scope does not match",
                    "The latest assessment target is outside the selected project's saved scope. "
                    "Create a project for that target or select a matching project.")
                return
            project, result = workspace_mod.add_assessment(self.current_project_id, assessment)
            self.current_project = project
            self._refresh_project_list(project["id"])
            self.status.set(
                f"Assessment saved · {result['findings_added']} new finding(s), "
                f"{result['findings_deduplicated']} duplicate(s) merged")
        except (OSError, ValueError, KeyError) as exc:
            messagebox.showerror("Could not save assessment", str(exc))

    def _choose_project_import(self, kind: str) -> None:
        if not self.current_project_id:
            messagebox.showinfo("Select a project", "Create or select a project before importing a report.")
            return
        if kind == "nmap":
            path = filedialog.askopenfilename(
                title="Import Nmap XML", filetypes=(("Nmap XML", "*.xml"), ("All files", "*.*")))
            actual_kind = "nmap"
        elif kind == "api":
            path = filedialog.askopenfilename(
                title="Import OpenAPI / Swagger contract",
                filetypes=(("API description", "*.json *.yaml *.yml"),
                           ("JSON", "*.json"), ("YAML", "*.yaml *.yml"),
                           ("All files", "*.*")))
            actual_kind = "api-spec"
        else:
            path = filedialog.askopenfilename(
                title="Import OWASP ZAP report",
                filetypes=(("ZAP JSON or XML", "*.json *.xml"), ("JSON", "*.json"),
                           ("XML", "*.xml"), ("All files", "*.*")))
            actual_kind = "zap-json" if Path(path).suffix.lower() == ".json" else "zap-xml"
        if not path:
            return
        self.project_busy = True
        self._set_project_import_busy(True)
        self.status.set("Importing local report · no network requests are made")
        threading.Thread(target=self._project_import_worker,
                          args=(self.current_project_id, actual_kind, path), daemon=True).start()

    def _project_import_worker(self, project_id: str, kind: str, path: str) -> None:
        try:
            if kind == "api-spec":
                project, result = workspace_mod.import_api_spec(project_id, path)
            else:
                project, result = workspace_mod.import_file(project_id, kind, path)
            self.events.put(("project_import_complete", project_id, project, result))
        except Exception as exc:
            self.events.put(("project_import_error", project_id, str(exc)))

    def _set_project_import_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        for name in ("project_nmap_button", "project_zap_button", "project_api_button"):
            button = getattr(self, name, None)
            if button is not None and button.winfo_exists():
                button.configure(state=state)
        save_button = getattr(self, "project_add_assessment_button", None)
        if save_button is not None and save_button.winfo_exists():
            save_button.configure(state="normal" if self.last_assessment and not busy else "disabled")
        compare_button = getattr(self, "project_compare_api_button", None)
        if compare_button is not None and compare_button.winfo_exists():
            spec_count = len((self.current_project or {}).get("api_specs", []))
            compare_button.configure(state="normal" if spec_count >= 2 and not busy else "disabled")

    def _export_project_report(self) -> None:
        if not self.current_project:
            messagebox.showinfo("Select a project", "Create or select a project first.")
            return
        path = filedialog.asksaveasfilename(
            title="Export combined project report", defaultextension=".html",
            initialfile="pentesttoolkit-project-report.html",
            filetypes=(("HTML report", "*.html"), ("All files", "*.*")))
        if not path:
            return
        try:
            destination = Path(path)
            if destination.suffix.lower() != ".html":
                destination = destination.with_suffix(".html")
            destination.write_text(workspace_mod.render_project_html(self.current_project), encoding="utf-8")
            self.last_report = str(destination.resolve())
            self.status.set(f"Combined report saved · {destination}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Could not export project report", str(exc))
            return
        try:
            os.startfile(str(destination))  # type: ignore[attr-defined]
        except (AttributeError, OSError) as exc:
            messagebox.showinfo("Report saved", f"The report was saved, but could not be opened automatically.\n\n{exc}")

    def _update_start_state(self) -> None:
        if hasattr(self, "start_button") and self.start_button.winfo_exists():
            self.start_button.configure(state="normal" if self.permission_var.get() and not self.running else "disabled")

    @staticmethod
    def _normalize_target(value: str, target_type: str = "Auto",
                          scheme: str = "https://") -> str:
        value = value.strip()
        if not value:
            raise ValueError("Enter a target URL or host.")
        if "://" not in value:
            bare = value.strip("[]")
            try:
                address = ipaddress.ip_address(bare)
            except ValueError:
                address = None
            if address and address.version == 6:
                bare = f"[{address.compressed}]"
            value = (scheme if scheme in {"http://", "https://"} else "https://") + bare
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
        except ValueError as exc:
            raise ValueError("Enter a valid domain or IP address. IPv6 URLs need square brackets.") from exc
        if parsed.scheme.lower() not in {"http", "https"} or not hostname:
            raise ValueError("Use a valid HTTP or HTTPS URL, such as https://your-site.example.")
        if parsed.username or parsed.password:
            raise ValueError("Do not put credentials in the target URL.")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if target_type == "IPv4" and (address is None or address.version != 4):
            raise ValueError("Target type is IPv4, but the target is not an IPv4 address.")
        if target_type == "IPv6" and (address is None or address.version != 6):
            raise ValueError("Target type is IPv6, but the target is not an IPv6 address.")
        if target_type == "Domain" and address is not None:
            raise ValueError("Target type is Domain, but the target is an IP address.")
        return value

    def _start_assessment(self) -> None:
        if self.running:
            return
        if self.tool_running:
            messagebox.showinfo("Tool is running", "Wait for the current tool to finish first.")
            return
        if not self.permission_var.get():
            messagebox.showwarning("Authorization required", "Confirm you have permission to assess this target.")
            return
        try:
            target = self._normalize_target(self.target_var.get(),
                                            self.target_type_var.get(),
                                            self.scheme_var.get())
            pages = int(self.pages_var.get())
            if not 1 <= pages <= 500:
                raise ValueError("Page limit must be between 1 and 500.")
            rate = float(self.rate_var.get())
            timeout = float(self.timeout_var.get())
            if rate <= 0 or timeout <= 0:
                raise ValueError("Rate delay and timeout must be positive.")
            report_path = Path(self.report_var.get().strip() or "assessment.html").expanduser()
            if not report_path.suffix:
                report_path = report_path.with_suffix(".html")
            if report_path.suffix.lower() != ".html":
                raise ValueError("Choose an .html file for the assessment report.")
        except (ValueError, OSError) as exc:
            messagebox.showerror("Check assessment details", str(exc))
            return

        self.running = True
        self.last_report = None
        self._update_start_state()
        self.open_button.configure(state="disabled")
        self.status.set(f"Assessing {target} · low-impact requests running in background")
        self.progress.pack(fill="x", pady=(0, 6), before=self.progress.master.winfo_children()[2])
        self.progress.start(12)
        self.root.update_idletasks()

        worker = threading.Thread(target=self._assessment_worker,
                                  args=(target, pages, report_path, rate, timeout), daemon=True)
        worker.start()

    def _assessment_worker(self, target: str, pages: int, report_path: Path,
                           rate: float, timeout: float) -> None:
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            client = HttpClient(rate_limit=rate, timeout=timeout, verify_tls=True)
            assessment = assess_mod.run_assessment(target, client,
                                                   crawl_pages=pages, analyze_js=True)
            report_path.write_text(assess_mod.render_html(assessment), encoding="utf-8")
            self.events.put(("complete", assessment, str(report_path.resolve())))
        except Exception as exc:  # keep worker failures visible in the UI
            self.events.put(("error", str(exc)))

    def _show_tools(self) -> None:
        scroll_frame = tk.Frame(self.body, bg=PALETTE["bg"])
        scroll_frame.pack(fill="both", expand=True)
        canvas = tk.Canvas(scroll_frame, bg=PALETTE["bg"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(scroll_frame, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        content = tk.Frame(canvas, bg=PALETTE["bg"])
        window = canvas.create_window((0, 0), window=content, anchor="nw")
        content.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(window, width=event.width))
        canvas.bind("<MouseWheel>", lambda event: canvas.yview_scroll(int(-event.delta / 120), "units"))

        heading = tk.Frame(content, bg=PALETTE["bg"])
        heading.pack(fill="x", pady=(2, 13))
        self._label(heading, "Every tool, one place.", size=22, bold=True,
                    bg=PALETTE["bg"]).pack(anchor="w")
        tk.Label(heading, text="Choose a read-only tool and review its output below.",
                 bg=PALETTE["bg"], fg=PALETTE["muted"], font=("Segoe UI", 10)).pack(
                     anchor="w", pady=(4, 0))

        scope = self._card(content)
        scope.pack(fill="x", pady=(0, 12))
        self._label(scope, "TARGET AND SCOPE", size=8, color=PALETTE["accent"], bold=True).pack(
            anchor="w", padx=16, pady=(12, 7))
        line = tk.Frame(scope, bg=PALETTE["card"])
        line.pack(fill="x", padx=16, pady=(0, 11))
        self._entry(line, self.target_var).pack(side="left", fill="x", expand=True, ipady=8)
        ttk.Combobox(line, textvariable=self.target_type_var,
                     values=("Auto", "Domain", "IPv4", "IPv6"), state="readonly",
                     width=9).pack(side="left", padx=(8, 0))
        ttk.Combobox(line, textvariable=self.scheme_var,
                     values=("https://", "http://"), state="readonly",
                     width=8).pack(side="left", padx=(8, 0))
        consent = tk.Checkbutton(
            scope, text="I own this target or have permission to assess it",
            variable=self.permission_var, bg=PALETTE["card"], fg=PALETTE["muted"],
            activebackground=PALETTE["card"], activeforeground=PALETTE["text"],
            selectcolor=PALETTE["card2"], font=("Segoe UI", 9), cursor="hand2")
        consent.pack(anchor="w", padx=13, pady=(0, 10))
        options = tk.Frame(scope, bg=PALETTE["card"])
        options.pack(fill="x", padx=16, pady=(0, 12))
        tk.Label(options, text="Page cap", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left")
        tk.Spinbox(options, from_=1, to=500, textvariable=self.pages_var, width=5,
                   bg=PALETTE["card2"], fg=PALETTE["text"], relief="flat",
                   buttonbackground=PALETTE["card2"]).pack(side="left", padx=(5, 16), ipady=4)
        tk.Label(options, text="Rate delay", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left")
        self._entry(options, self.rate_var, width=5).pack(side="left", padx=(5, 16), ipady=4)
        tk.Label(options, text="Timeout", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left")
        self._entry(options, self.timeout_var, width=5).pack(side="left", padx=(5, 0), ipady=4)

        tools = self._card(content)
        tools.pack(fill="x", pady=(0, 12))
        self._label(tools, "TOOLBOX", size=8, color=PALETTE["accent"], bold=True).pack(
            anchor="w", padx=16, pady=(12, 8))
        grid = tk.Frame(tools, bg=PALETTE["card"])
        grid.pack(fill="x", padx=12, pady=(0, 12))
        actions = (
            ("Recon", "Recon"), ("Crawl", "Crawl"), ("Scan URL", "Scan URL"),
            ("Scan site", "Scan site"), ("Parameters", "Parameters"),
            ("JavaScript", "JavaScript"),
        )
        for i, (label, action) in enumerate(actions):
            grid.grid_columnconfigure(i % 3, weight=1)
            btn = self._button(grid, label, lambda a=action: self._run_tool(a),
                               primary=(action == "Scan site"))
            btn.grid(row=i // 3, column=i % 3, sticky="ew", padx=4, pady=4)
        bottom = tk.Frame(tools, bg=PALETTE["card"])
        bottom.pack(fill="x", padx=16, pady=(0, 12))
        self._button(bottom, "Export findings JSON…", self._export_findings_file).pack(side="left")
        self._button(bottom, "Save tool output…", self._save_tool_output).pack(side="left", padx=8)
        self._button(bottom, "Analyze network CSV…", self._analyze_network_csv).pack(side="left")

        discovery_card = self._card(content)
        discovery_card.pack(fill="x", pady=(0, 12))
        self._label(discovery_card, "NMAP HOST DISCOVERY", size=8,
                    color=PALETTE["amber"], bold=True).pack(anchor="w", padx=16, pady=(11, 6))
        drow = tk.Frame(discovery_card, bg=PALETTE["card"])
        drow.pack(fill="x", padx=16, pady=(0, 7))
        tk.Label(drow, text="Authorized CIDR", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(0, 8))
        self._entry(drow, self.discovery_cidr_var, width=22).pack(side="left", ipady=7)
        tk.Label(drow, text="Nmap path (optional)", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(14, 8))
        self._entry(drow, self.nmap_path_var).pack(side="left", fill="x", expand=True, ipady=7)
        self._button(drow, "Browse…", self._browse_nmap).pack(side="left", padx=(8, 0))
        dfooter = tk.Frame(discovery_card, bg=PALETTE["card"])
        dfooter.pack(fill="x", padx=13, pady=(0, 11))
        tk.Checkbutton(
            dfooter, text="I am authorized to probe this subnet",
            variable=self.discovery_permission_var, bg=PALETTE["card"],
            fg=PALETTE["muted"], activebackground=PALETTE["card"],
            activeforeground=PALETTE["text"], selectcolor=PALETTE["card2"],
            font=("Segoe UI", 8), cursor="hand2").pack(side="left")
        self._button(dfooter, "Discover live IPs", self._run_host_discovery,
                     primary=True).pack(side="right")

        ports_card = self._card(content)
        ports_card.pack(fill="x", pady=(0, 12))
        self._label(ports_card, "LIMITED TCP PORT CHECK", size=8,
                    color=PALETTE["amber"], bold=True).pack(anchor="w", padx=16, pady=(11, 6))
        prow = tk.Frame(ports_card, bg=PALETTE["card"])
        prow.pack(fill="x", padx=16, pady=(0, 7))
        tk.Label(prow, text="Ports", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(0, 8))
        self._entry(prow, self.port_list_var, width=35).pack(side="left", fill="x", expand=True, ipady=7)
        self._button(prow, "Scan TCP ports", self._run_port_scan,
                     primary=True).pack(side="left", padx=(8, 0))
        pfooter = tk.Frame(ports_card, bg=PALETTE["card"])
        pfooter.pack(fill="x", padx=13, pady=(0, 10))
        tk.Checkbutton(
            pfooter, text="I am authorized to scan this one host",
            variable=self.port_permission_var, bg=PALETTE["card"], fg=PALETTE["muted"],
            activebackground=PALETTE["card"], activeforeground=PALETTE["text"],
            selectcolor=PALETTE["card2"], font=("Segoe UI", 8), cursor="hand2").pack(side="left")
        tk.Label(pfooter, text="1-100 explicit ports · TCP connect only · no scripts/version probes",
                 bg=PALETTE["card"], fg=PALETTE["muted"], font=("Segoe UI", 8)).pack(side="right")

        output_card = self._card(content)
        output_card.pack(fill="both", expand=True)
        self._label(output_card, "TOOL OUTPUT", size=8, color=PALETTE["muted"], bold=True).pack(
            anchor="w", padx=14, pady=(10, 6))
        self.tool_output = tk.Text(output_card, wrap="word", bg="#0e1728", fg=PALETTE["text"],
                                   insertbackground=PALETTE["accent"], relief="flat",
                                   font=("Consolas", 9), padx=12, pady=9)
        self.tool_output.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.tool_output.insert("1.0", self.last_tool_output)

    def _browse_nmap(self) -> None:
        path = filedialog.askopenfilename(
            title="Locate Nmap executable", filetypes=(("Nmap executable", "nmap.exe"), ("All files", "*.*")))
        if path:
            self.nmap_path_var.set(path)

    def _run_host_discovery(self) -> None:
        if self.tool_running or self.running:
            messagebox.showinfo("Tool is running", "Wait for the current network task to finish first.")
            return
        if not self.discovery_permission_var.get():
            messagebox.showwarning("Authorization required", "Confirm you are authorized to probe this subnet.")
            return
        try:
            network = ipaddress.ip_network(self.discovery_cidr_var.get().strip(), strict=False)
        except ValueError:
            messagebox.showerror("Invalid subnet", "Enter an explicit IPv4 or IPv6 CIDR, such as 192.168.1.0/24.")
            return
        if network.num_addresses > discovery.MAX_ADDRESSES:
            messagebox.showerror("Subnet is too large", "Host discovery is capped at 256 addresses per run.")
            return
        if not messagebox.askyesno(
                "Confirm host discovery",
                f"Nmap will send host-discovery probes to {network} ({network.num_addresses} addresses).\n\n"
                "This uses -sn and does not scan ports. Continue only if this exact subnet is authorized."):
            return

        self.tool_running = True
        self.status.set(f"Nmap host discovery started for {network} · no port scan")
        self.last_tool_output = f"Discovering live hosts in {network}…"
        if self.active_page == "Toolbox" and hasattr(self, "tool_output"):
            self.tool_output.delete("1.0", "end")
            self.tool_output.insert("1.0", self.last_tool_output)
        thread = threading.Thread(target=self._discovery_worker,
                                  args=(str(network), self.nmap_path_var.get().strip()), daemon=True)
        thread.start()

    def _discovery_worker(self, subnet: str, nmap_path: str) -> None:
        try:
            data = discovery.discover_hosts(subnet, nmap_path=nmap_path or None)
            self.events.put(("tool_complete", "Nmap host discovery", data))
        except Exception as exc:
            self.events.put(("tool_error", str(exc)))

    def _run_port_scan(self) -> None:
        if self.tool_running or self.running:
            messagebox.showinfo("Tool is running", "Wait for the current network task to finish first.")
            return
        if not self.port_permission_var.get():
            messagebox.showwarning("Authorization required", "Confirm authorization for this host scan.")
            return
        try:
            target = self._normalize_target(self.target_var.get(),
                                            self.target_type_var.get(), self.scheme_var.get())
            parsed = urlsplit(target)
            if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                raise ValueError("For a port scan, enter only a hostname or IP address.")
            host = parsed.hostname or ""
            ports = discovery.parse_ports(self.port_list_var.get())
        except ValueError as exc:
            messagebox.showerror("Check host and ports", str(exc))
            return
        if not messagebox.askyesno(
                "Confirm TCP port scan",
                f"Nmap will attempt TCP connections to {host} on {len(ports)} explicit port(s).\n\n"
                "This does not scan a subnet, all ports, or run exploit scripts. Continue only if authorized."):
            return
        self.tool_running = True
        self.status.set(f"Limited TCP check started for {host}")
        self.last_tool_output = f"Checking {host} ports {','.join(map(str, ports))}…"
        if self.active_page == "Toolbox" and hasattr(self, "tool_output"):
            self.tool_output.delete("1.0", "end")
            self.tool_output.insert("1.0", self.last_tool_output)
        thread = threading.Thread(target=self._port_scan_worker,
                                  args=(host, ",".join(map(str, ports)), self.nmap_path_var.get().strip()),
                                  daemon=True)
        thread.start()

    def _port_scan_worker(self, host: str, ports: str, nmap_path: str) -> None:
        try:
            data = discovery.scan_tcp_ports(host, ports, nmap_path=nmap_path or None)
            self.events.put(("tool_complete", "Limited TCP port scan", data))
        except Exception as exc:
            self.events.put(("tool_error", str(exc)))

    def _run_tool(self, action: str) -> None:
        if self.tool_running or self.running:
            messagebox.showinfo("Tool is running", "Wait for the current network task to finish first.")
            return
        if not self.permission_var.get():
            messagebox.showwarning("Authorization required", "Confirm permission for this target first.")
            return
        try:
            target = self._normalize_target(self.target_var.get(),
                                            self.target_type_var.get(), self.scheme_var.get())
            pages = int(self.pages_var.get())
            rate = float(self.rate_var.get())
            timeout = float(self.timeout_var.get())
            if not 1 <= pages <= 500 or rate <= 0 or timeout <= 0:
                raise ValueError("Use 1-500 pages and positive rate delay and timeout values.")
        except ValueError as exc:
            messagebox.showerror("Check target and options", str(exc))
            return
        self.tool_running = True
        self.status.set(f"Running {action} · requests stay within the selected target scope")
        self.tool_output.delete("1.0", "end")
        self.tool_output.insert("1.0", f"Running {action}…\n")
        thread = threading.Thread(target=self._tool_worker,
                                  args=(action, target, pages, rate, timeout), daemon=True)
        thread.start()

    def _tool_worker(self, action: str, target: str, pages: int,
                     rate: float, timeout: float) -> None:
        try:
            client = HttpClient(rate_limit=rate, timeout=timeout, verify_tls=True)
            host = urlsplit(target).hostname or target
            if action == "Recon":
                try:
                    is_ip = ipaddress.ip_address(host) is not None
                except ValueError:
                    is_ip = False
                data = {"target": target, "dns": recon.resolve_dns(host),
                        "http": recon.http_fingerprint(target, client),
                        "tls": recon.tls_info(host)}
                if not is_ip:
                    data["subdomains"] = recon.crt_sh_subdomains(host, client)
            elif action == "Crawl":
                data = Crawler(client=client, max_pages=pages, max_depth=2).crawl(target).to_dict()
            elif action == "Scan URL":
                report = Report(target=target, findings=scanner.scan_url(target, client))
                prioritize(report.findings)
                data = json.loads(report.to_json())
            elif action == "Scan site":
                findings, crawl = scanner.scan_site(target, client, pages)
                report = Report(target=target, findings=findings)
                prioritize(report.findings)
                data = {"crawl_counts": crawl.to_dict().get("counts", {}),
                        "findings": json.loads(report.to_json())}
            elif action == "Parameters":
                crawl = Crawler(client=client, max_pages=pages, max_depth=2).crawl(target)
                data = {"target": target, "crawl_counts": crawl.to_dict().get("counts", {}),
                        "parameters": params_mod.mine(crawl)}
            elif action == "JavaScript":
                if target.lower().split("?", 1)[0].endswith(".js"):
                    urls = [target]
                else:
                    crawl = Crawler(client=client, max_pages=pages, max_depth=2).crawl(target)
                    urls = jsanalysis.js_urls_from_crawl(crawl)
                data = jsanalysis.analyze_js_assets(urls, client)
            else:
                raise ValueError(f"Unknown tool: {action}")
            self.events.put(("tool_complete", action, data))
        except Exception as exc:
            self.events.put(("tool_error", str(exc)))

    def _export_findings_file(self) -> None:
        source = filedialog.askopenfilename(
            title="Select findings JSON", filetypes=(("JSON files", "*.json"), ("All files", "*.*")))
        if not source:
            return
        try:
            data = json.loads(Path(source).read_text(encoding="utf-8"))
            report = Report(target=data.get("target", "unknown"),
                            created=data.get("created") or Report(target="unknown").created)
            for item in data.get("findings", []):
                item.pop("rank", None)
                report.add(Finding(**item))
            prioritize(report.findings)
            destination = filedialog.asksaveasfilename(
                title="Export report", defaultextension=".html", initialfile="assessment-report.html",
                filetypes=(("HTML report", "*.html"), ("Markdown report", "*.md")))
            if not destination:
                return
            content = report.to_html() if destination.lower().endswith(".html") else report.to_markdown()
            Path(destination).write_text(content, encoding="utf-8")
            self.status.set(f"Report exported to {destination}")
        except Exception as exc:
            messagebox.showerror("Could not export report", str(exc))

    def _save_tool_output(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Save tool output", defaultextension=".json", initialfile="pentoolkit-output.json",
            filetypes=(("JSON or text", "*.json *.txt"), ("All files", "*.*")))
        if destination:
            Path(destination).write_text(self.tool_output.get("1.0", "end-1c"), encoding="utf-8")
            self.status.set(f"Tool output saved to {destination}")

    def _analyze_network_csv(self) -> None:
        if self.tool_running or self.running:
            messagebox.showinfo("Tool is running", "Wait for the current network task to finish first.")
            return
        source = filedialog.askopenfilename(
            title="Choose a local network or DNS events CSV",
            filetypes=(("CSV files", "*.csv"), ("All files", "*.*")))
        if not source:
            return
        self.tool_running = True
        self.last_tool_output = f"Analyzing {Path(source).name} offline…"
        if self.active_page == "Toolbox" and hasattr(self, "tool_output"):
            self.tool_output.delete("1.0", "end")
            self.tool_output.insert("1.0", self.last_tool_output)
        self.status.set("Analyzing local CSV · no network requests")
        thread = threading.Thread(target=self._defense_worker, args=(source,), daemon=True)
        thread.start()

    def _defense_worker(self, source: str) -> None:
        try:
            data = defense.analyze_csv(source)
            self.events.put(("defense_complete", data))
        except Exception as exc:
            self.events.put(("tool_error", str(exc)))

    def _show_monitor(self) -> None:
        heading = tk.Frame(self.body, bg=PALETTE["bg"])
        heading.pack(fill="x", pady=(2, 13))
        self._label(heading, "Incoming attack alerts", size=22, bold=True,
                    bg=PALETTE["bg"]).pack(anchor="w")
        tk.Label(heading, text="Watch local web or Windows Firewall logs, or read a web log over SSH.",
                 bg=PALETTE["bg"], fg=PALETTE["muted"], font=("Segoe UI", 10)).pack(
                     anchor="w", pady=(4, 0))

        source = self._card(self.body)
        source.pack(fill="x", pady=(0, 12))
        self._label(source, "LOG SOURCE", size=8, color=PALETTE["accent"], bold=True).pack(
            anchor="w", padx=16, pady=(12, 7))
        modes = tk.Frame(source, bg=PALETTE["card"])
        modes.pack(fill="x", padx=13, pady=(0, 8))
        for text in ("Web server log", "Windows Firewall", "SSH server"):
            tk.Radiobutton(modes, text=text, value=text, variable=self.monitor_mode_var,
                           command=self._render_monitor_source, bg=PALETTE["card"],
                           fg=PALETTE["muted"], activebackground=PALETTE["card"],
                           activeforeground=PALETTE["text"], selectcolor=PALETTE["card2"],
                           font=("Segoe UI", 9), cursor="hand2").pack(side="left", padx=(0, 10))
        self.monitor_source_fields = tk.Frame(source, bg=PALETTE["card"])
        self.monitor_source_fields.pack(fill="x", padx=16, pady=(0, 8))
        self._render_monitor_source()
        controls = tk.Frame(source, bg=PALETTE["card"])
        controls.pack(fill="x", padx=16, pady=(0, 10))
        self.monitor_start_button = self._button(controls, "Start monitoring", self._start_monitor,
                                                 primary=True)
        self.monitor_start_button.pack(side="left")
        self.monitor_stop_button = self._button(controls, "Stop", self._stop_monitor)
        self.monitor_stop_button.pack(side="left", padx=(8, 0))
        self.monitor_stop_button.configure(state="disabled")
        tk.Checkbutton(controls, text="Windows notifications", variable=self.notifications_var,
                       command=self._notification_preference_changed,
                       bg=PALETTE["card"], fg=PALETTE["muted"],
                       activebackground=PALETTE["card"], activeforeground=PALETTE["text"],
                       selectcolor=PALETTE["card2"], font=("Segoe UI", 9)).pack(
                           side="left", padx=(14, 0))
        self.monitor_state_label = tk.Label(source, text="●  NOT MONITORING", bg=PALETTE["card"],
                                            fg=PALETTE["muted"], font=("Segoe UI", 8, "bold"))
        self.monitor_state_label.pack(anchor="w", padx=16, pady=(0, 12))
        if self.monitor_thread and self.monitor_thread.is_alive():
            self._set_monitor_running(True)

        alerts = self._card(self.body)
        alerts.pack(fill="both", expand=True)
        bar = tk.Frame(alerts, bg=PALETTE["card"])
        bar.pack(fill="x", padx=14, pady=(12, 8))
        self.alert_count_label = tk.Label(bar, text=f"{len(self.alerts)} ALERTS", bg=PALETTE["card"],
                                          fg=PALETTE["amber"], font=("Segoe UI", 9, "bold"))
        self.alert_count_label.pack(side="left")
        self._button(bar, "Clear", self._clear_alerts).pack(side="right")
        self.alert_notebook = ttk.Notebook(alerts)
        self.alert_notebook.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        events_page = tk.Frame(self.alert_notebook, bg=PALETTE["card"])
        bursts_page = tk.Frame(self.alert_notebook, bg=PALETTE["card"])
        self.alert_notebook.add(events_page, text="Events")
        self.alert_notebook.add(bursts_page, text="Correlated bursts")

        filter_bar = tk.Frame(events_page, bg=PALETTE["card"])
        filter_bar.pack(fill="x", padx=4, pady=(8, 8))
        tk.Label(filter_bar, text="Source", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(0, 6))
        filter_box = ttk.Combobox(filter_bar, textvariable=self.alert_filter_var,
                                  values=("All", "Web", "Windows Firewall"),
                                  state="readonly", width=18)
        filter_box.pack(side="left")
        filter_box.bind("<<ComboboxSelected>>", lambda _event: self._render_alerts())
        tk.Label(filter_bar, text="Search", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8)).pack(side="left", padx=(14, 6))
        search_box = self._entry(filter_bar, self.alert_search_var)
        search_box.pack(side="left", fill="x", expand=True, ipady=6)
        search_box.bind("<KeyRelease>", lambda _event: self._render_alerts())
        columns = ("time", "indicator", "method", "path", "status")
        self.alert_tree = ttk.Treeview(events_page, columns=columns, show="headings", height=7)
        for column, title, width in (
            ("time", "TIME", 95), ("indicator", "INDICATOR", 190),
            ("method", "METHOD", 80), ("path", "REQUEST PATH", 430),
            ("status", "HTTP", 65),
        ):
            self.alert_tree.heading(column, text=title)
            self.alert_tree.column(column, width=width, anchor="w",
                                   stretch=(column == "path"))
        self.alert_tree.pack(fill="both", expand=True, padx=4, pady=(0, 8))
        self._render_alerts()

        self.burst_count_label = tk.Label(
            bursts_page, text="0 CORRELATED BURSTS", bg=PALETTE["card"],
            fg=PALETTE["amber"], font=("Segoe UI", 9, "bold"))
        self.burst_count_label.pack(anchor="w", padx=8, pady=(8, 5))
        tk.Label(bursts_page, text="DROPPED PACKETS · LAST 30 MINUTES",
                 bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=8, pady=(0, 3))
        self.burst_timeline = tk.Canvas(
            bursts_page, height=100, bg=PALETTE["card2"],
            highlightthickness=0, bd=0)
        self.burst_timeline.pack(fill="x", padx=8, pady=(0, 8))
        self.burst_timeline.bind("<Configure>", lambda _event: self._draw_burst_timeline())
        tk.Label(bursts_page,
                 text="Groups 5+ firewall drops from the same source, protocol, and destination port within 60 seconds. New bursts are batched into rate-limited notifications.",
                 bg=PALETTE["card"], fg=PALETTE["muted"], wraplength=900,
                 justify="left", font=("Segoe UI", 8)).pack(anchor="w", padx=8, pady=(0, 8))
        burst_columns = ("last_seen", "source", "protocol", "port", "events", "destinations")
        self.burst_tree = ttk.Treeview(
            bursts_page, columns=burst_columns, show="headings", height=7)
        for column, title, width in (
            ("last_seen", "LAST SEEN", 150), ("source", "SOURCE IP", 150),
            ("protocol", "PROTOCOL", 90), ("port", "DEST PORT", 90),
            ("events", "DROPS / 60S", 100), ("destinations", "DESTINATIONS", 300),
        ):
            self.burst_tree.heading(column, text=title)
            self.burst_tree.column(column, width=width, anchor="w",
                                   stretch=(column == "destinations"))
        self.burst_tree.pack(fill="both", expand=True, padx=4, pady=(0, 8))
        self._render_bursts()

        note = tk.Label(self.body,
                        text="Read-only: monitors new log entries and never changes firewall settings. Firewall packet addresses are shown only in this in-memory list; raw log lines are not retained. SSH uses your local OpenSSH keys and known-hosts checks. Alerts are indicators, not proof of an attack.",
                        bg=PALETTE["bg"], fg=PALETTE["muted"], justify="left",
                        wraplength=900, font=("Segoe UI", 8))
        note.pack(anchor="w", pady=(8, 0))

    def _render_monitor_source(self) -> None:
        for child in self.monitor_source_fields.winfo_children():
            child.destroy()
        self.include_allowed_checkbox = None
        mode = self.monitor_mode_var.get()
        if mode == "Web server log":
            self._entry(self.monitor_source_fields, self.monitor_path_var).pack(
                side="left", fill="x", expand=True, ipady=8)
            self._button(self.monitor_source_fields, "Browse…", self._browse_log).pack(
                side="left", padx=(8, 0))
        elif mode == "Windows Firewall":
            self._entry(self.monitor_source_fields, self.firewall_path_var).pack(
                side="left", fill="x", expand=True, ipady=8)
            self._button(self.monitor_source_fields, "Browse…", self._browse_firewall_log).pack(
                side="left", padx=(8, 0))
            self.include_allowed_checkbox = tk.Checkbutton(
                self.monitor_source_fields, text="Include allowed connections",
                variable=self.include_allowed_var, bg=PALETTE["card"],
                fg=PALETTE["muted"], activebackground=PALETTE["card"],
                activeforeground=PALETTE["text"], selectcolor=PALETTE["card2"],
                font=("Segoe UI", 8))
            self.include_allowed_checkbox.pack(side="left", padx=(10, 0))
            tk.Label(self.monitor_source_fields,
                     text="Default log: %WINDIR%\\System32\\LogFiles\\Firewall\\pfirewall.log. Enable dropped-packet logging in Firewall Properties > active profile > Logging; this app does not change firewall settings.",
                     bg=PALETTE["card"], fg=PALETTE["muted"], font=("Segoe UI", 8),
                     wraplength=880, justify="left").pack(anchor="w", pady=(7, 0))
        else:
            tk.Label(self.monitor_source_fields, text="user@server or SSH host alias",
                     bg=PALETTE["card"], fg=PALETTE["muted"],
                     font=("Segoe UI", 8)).pack(anchor="w", pady=(0, 4))
            self._entry(self.monitor_source_fields, self.ssh_target_var).pack(
                fill="x", ipady=7)
            tk.Label(self.monitor_source_fields, text="Remote access-log path",
                     bg=PALETTE["card"], fg=PALETTE["muted"],
                     font=("Segoe UI", 8)).pack(anchor="w", pady=(7, 4))
            self._entry(self.monitor_source_fields, self.ssh_log_path_var).pack(
                fill="x", ipady=7)
            tk.Label(self.monitor_source_fields,
                     text="Uses OpenSSH BatchMode + strict host-key checking; make sure the server key is already trusted.",
                     bg=PALETTE["card"], fg=PALETTE["muted"],
                     font=("Segoe UI", 8), wraplength=850, justify="left").pack(
                         anchor="w", pady=(6, 0))

    def _browse_log(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose a web server access log",
            filetypes=(("Log files", "*.log *.txt"), ("All files", "*.*")))
        if path:
            self.monitor_path_var.set(path)

    def _browse_firewall_log(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose a Windows Defender Firewall log",
            filetypes=(("Firewall logs", "*.log *.txt"), ("All files", "*.*")))
        if path:
            self.firewall_path_var.set(path)

    def _start_monitor(self) -> None:
        if self.monitor_thread and self.monitor_thread.is_alive():
            return
        mode = self.monitor_mode_var.get()
        if mode == "SSH server":
            self._start_ssh_monitor()
            return
        if mode == "Windows Firewall":
            path = Path(self.firewall_path_var.get()).expanduser()
            if not path.is_file():
                messagebox.showerror(
                    "Firewall log not found",
                    "Choose an existing Windows Firewall log. Firewall logging may need to be enabled in Windows Firewall Properties.")
                return
            self.monitor_stop.clear()
            include_allowed = self.include_allowed_var.get()
            self.status.set(f"Monitoring new Windows Firewall entries in {path}")
            self._set_monitor_running(True)
            self.monitor_thread = threading.Thread(
                target=self._watch_firewall_log,
                args=(path, include_allowed), daemon=True)
            self.monitor_thread.start()
            return
        path = Path(self.monitor_path_var.get()).expanduser()
        if not path.is_file():
            messagebox.showerror("Choose a log file", "Select an existing local access log first.")
            return
        self.monitor_stop.clear()
        self.status.set(f"Monitoring new entries in {path}")
        self._set_monitor_running(True)
        self.monitor_thread = threading.Thread(target=self._watch_log, args=(path,), daemon=True)
        self.monitor_thread.start()

    def _watch_firewall_log(self, path: Path, include_allowed: bool) -> None:
        try:
            initial_stat = path.stat()
            identity = initial_stat.st_ino
            offset = initial_stat.st_size
            pending = ""
            fields: list[str] | None = None
            with path.open("rb") as stream:
                header = stream.read(65536).decode("utf-8", errors="replace")
            for header_line in header.splitlines():
                if header_line.lower().startswith("#fields:"):
                    fields = header_line.split(":", 1)[1].split()
            required = {"date", "time", "action", "protocol", "src-ip", "dst-ip",
                        "src-port", "dst-port"}
            if not fields or not required.issubset({name.lower() for name in fields}):
                raise RuntimeError("This file does not have the expected Windows Firewall #Fields header.")

            self.events.put(("monitor_status", f"Watching new Windows Firewall entries in {path}"))
            while not self.monitor_stop.wait(0.4):
                stat = path.stat()
                if stat.st_ino != identity or stat.st_size < offset:
                    identity = stat.st_ino
                    offset = 0
                    pending = ""
                    fields = None
                with path.open("rb") as stream:
                    stream.seek(offset)
                    chunk = stream.read(65536)
                    offset = stream.tell()
                if not chunk:
                    continue
                pending += chunk.decode("utf-8", errors="replace")
                pieces = pending.splitlines(keepends=True)
                pending = ""
                if pieces and not pieces[-1].endswith(("\n", "\r")):
                    pending = pieces.pop()
                found = []
                for raw_line in pieces:
                    line = raw_line.rstrip("\r\n")
                    if line.lower().startswith("#fields:"):
                        fields = line.split(":", 1)[1].split()
                        continue
                    alert = logmonitor.classify_firewall_line(
                        line, fields, include_allowed=include_allowed)
                    if alert:
                        found.append(alert)
                if found:
                    self.events.put(("alerts", found[-250:]))
            self.events.put(("monitor_stopped",))
        except Exception as exc:
            self.events.put(("monitor_error", str(exc)))

    def _start_ssh_monitor(self) -> None:
        host = self.ssh_target_var.get().strip()
        log_path = self.ssh_log_path_var.get().strip()
        if not host or host.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.@:\[\]-]+", host):
            messagebox.showerror("Check SSH host", "Enter an SSH alias or user@host without command-line options.")
            return
        if host.count("@") > 1 or not log_path.startswith("/") or "\n" in log_path or "\r" in log_path:
            messagebox.showerror("Check SSH details", "Use one SSH host and an absolute remote log path.")
            return
        ssh = shutil.which("ssh") or shutil.which("ssh.exe")
        system_root = os.environ.get("WINDIR", r"C:\Windows")
        bundled_ssh = Path(system_root) / "System32" / "OpenSSH" / "ssh.exe"
        if not ssh and bundled_ssh.is_file():
            ssh = str(bundled_ssh)
        if not ssh:
            messagebox.showerror("OpenSSH not found",
                                 "Install the Windows OpenSSH Client or add ssh.exe to PATH.")
            return
        if not messagebox.askyesno(
                "Connect to authorized server",
                f"Connect to {host} and read new lines from {log_path}?\n\n"
                "The app will run only `tail -n 0 -F` for this path. It will not open a shell or save credentials."):
            return
        self.monitor_stop.clear()
        self.status.set(f"Connecting to {host} over SSH · read-only log tail")
        self._set_monitor_running(True)
        self.monitor_thread = threading.Thread(
            target=self._watch_ssh_log, args=(ssh, host, log_path), daemon=True)
        self.monitor_thread.start()

    def _watch_ssh_log(self, ssh: str, host: str, log_path: str) -> None:
        remote_command = "tail -n 0 -F -- " + shlex.quote(log_path)
        command = [ssh, "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                   "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=2",
                   host, remote_command]
        options = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT,
                   "text": True, "encoding": "utf-8", "errors": "replace", "bufsize": 1}
        if os.name == "nt":
            options["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        last_error = ""
        fields: list[str] | None = None
        try:
            if self.monitor_stop.is_set():
                self.events.put(("monitor_stopped",))
                return
            process = subprocess.Popen(command, **options)
            self.monitor_process = process
            if self.monitor_stop.is_set():
                process.terminate()
            self.events.put(("monitor_status", f"SSH connected to {host} · reading new log entries"))
            assert process.stdout is not None
            for raw_line in process.stdout:
                if self.monitor_stop.is_set():
                    break
                line = raw_line.rstrip("\r\n")
                lowered = line.lower()
                if any(marker in lowered for marker in (
                        "permission denied", "host key verification failed",
                        "could not resolve hostname", "no such file or directory",
                        "ssh:", "tail:")):
                    last_error = "SSH could not connect or read the selected log. Check the host key, key/agent, path, and permissions."
                if line.lower().startswith("#fields:"):
                    fields = line.split(":", 1)[1].split()
                    continue
                alert = logmonitor.classify_log_line(line, fields)
                if alert:
                    self.events.put(("alerts", [alert]))
            if self.monitor_stop.is_set():
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                self.events.put(("monitor_stopped",))
            else:
                code = process.wait(timeout=5)
                raise RuntimeError(last_error or f"SSH log tail ended with exit code {code}.")
        except Exception as exc:
            self.events.put(("monitor_error", str(exc)))
        finally:
            self.monitor_process = None

    def _set_monitor_running(self, active: bool) -> None:
        if hasattr(self, "monitor_start_button") and self.monitor_start_button.winfo_exists():
            self.monitor_start_button.configure(state="disabled" if active else "normal")
        if hasattr(self, "monitor_stop_button") and self.monitor_stop_button.winfo_exists():
            self.monitor_stop_button.configure(state="normal" if active else "disabled")
        if hasattr(self, "monitor_state_label") and self.monitor_state_label.winfo_exists():
            self.monitor_state_label.configure(
                text="●  MONITORING NEW LOG ENTRIES" if active else "●  NOT MONITORING",
                fg=PALETTE["accent"] if active else PALETTE["muted"])
        if self.include_allowed_checkbox and self.include_allowed_checkbox.winfo_exists():
            self.include_allowed_checkbox.configure(state="disabled" if active else "normal")

    def _stop_monitor(self) -> None:
        self.monitor_stop.set()
        if self.monitor_process and self.monitor_process.poll() is None:
            self.monitor_process.terminate()
        self.status.set("Stopping log monitor…")

    def _watch_log(self, path: Path) -> None:
        try:
            initial_stat = path.stat()
            identity = initial_stat.st_ino
            offset = initial_stat.st_size  # ignore old lines; alert only on new traffic
            pending = ""
            fields: list[str] | None = None
            # IIS stores its W3C column names near the start of the file. Read
            # only that header so new entries can be summarized without IPs.
            with path.open("rb") as stream:
                header = stream.read(65536).decode("utf-8", errors="replace")
            for header_line in header.splitlines():
                if header_line.lower().startswith("#fields:"):
                    fields = header_line.split(":", 1)[1].split()
            self.events.put(("monitor_status", f"Watching new entries in {path}"))
            while not self.monitor_stop.wait(0.4):
                stat = path.stat()
                if stat.st_ino != identity or stat.st_size < offset:
                    identity = stat.st_ino
                    offset = 0
                    pending = ""
                with path.open("rb") as stream:
                    stream.seek(offset)
                    chunk = stream.read(65536)
                    offset = stream.tell()
                if not chunk:
                    continue
                pending += chunk.decode("utf-8", errors="replace")
                pieces = pending.splitlines(keepends=True)
                pending = ""
                if pieces and not pieces[-1].endswith(("\n", "\r")):
                    pending = pieces.pop()
                found = []
                for raw_line in pieces:
                    line = raw_line.rstrip("\r\n")
                    if line.lower().startswith("#fields:"):
                        fields = line.split(":", 1)[1].split()
                        continue
                    alert = logmonitor.classify_log_line(line, fields)
                    if alert:
                        found.append(alert)
                if found:
                    self.events.put(("alerts", found[-250:]))
            self.events.put(("monitor_stopped",))
        except OSError as exc:
            self.events.put(("monitor_error", str(exc)))

    def _insert_alert(self, alert: dict) -> None:
        if self.alert_tree and self.alert_tree.winfo_exists():
            self.alert_tree.insert("", "end", values=(
                alert.get("time", "—"), alert.get("indicator", "Potential probe"),
                alert.get("method", "—"), alert.get("path", "—"), alert.get("status", "—")))

    def _render_alerts(self) -> None:
        if not self.alert_tree or not self.alert_tree.winfo_exists():
            return
        source_filter = self.alert_filter_var.get()
        query = self.alert_search_var.get().strip().casefold()
        visible = []
        for alert in self.alerts:
            if source_filter != "All" and alert.get("source_type", "Web") != source_filter:
                continue
            if query and query not in " ".join(str(value) for value in alert.values()).casefold():
                continue
            visible.append(alert)
        for item in self.alert_tree.get_children():
            self.alert_tree.delete(item)
        for alert in visible:
            self._insert_alert(alert)
        if hasattr(self, "alert_count_label") and self.alert_count_label.winfo_exists():
            self.alert_count_label.configure(
                text=f"{len(self.alerts)} ALERTS · {len(visible)} SHOWN")

    def _upsert_burst(self, burst: dict) -> None:
        self.bursts = [item for item in self.bursts
                       if item.get("burst_id") != burst.get("burst_id")]
        self.bursts.append(burst)
        self.bursts.sort(key=lambda item: item.get("last_seen", ""))
        self.bursts = self.bursts[-100:]

    def _render_bursts(self) -> None:
        if self.burst_count_label and self.burst_count_label.winfo_exists():
            self.burst_count_label.configure(text=f"{len(self.bursts)} CORRELATED BURSTS")
        if not self.burst_tree or not self.burst_tree.winfo_exists():
            return
        for item in self.burst_tree.get_children():
            self.burst_tree.delete(item)
        for burst in reversed(self.bursts):
            destinations = burst.get("destinations", [])
            destination_text = ", ".join(destinations)
            hidden_destinations = burst.get("destination_count", 0) - len(destinations)
            if hidden_destinations > 0:
                destination_text += f" (+{hidden_destinations} more)"
            events = str(burst.get("events", 0))
            if burst.get("events_capped"):
                events += "+"
            self.burst_tree.insert("", "end", values=(
                burst.get("last_seen", "—"), burst.get("source_ip", "—"),
                burst.get("protocol", "—"), burst.get("destination_port", "—"),
                events, destination_text or "—"))
        self._draw_burst_timeline()

    def _draw_burst_timeline(self) -> None:
        canvas = self.burst_timeline
        if not canvas or not canvas.winfo_exists():
            return
        canvas.delete("all")
        width = max(240, canvas.winfo_width())
        height = max(80, canvas.winfo_height())
        values = self.firewall_correlator.recent_activity(30)
        top, bottom, horizontal_pad = 10, height - 20, 12
        usable_height = max(10, bottom - top)
        usable_width = max(10, width - 2 * horizontal_pad)
        maximum = max(values, default=0)
        gap = 2
        bar_width = max(1, (usable_width - gap * (len(values) - 1)) / len(values))
        for index, value in enumerate(values):
            x1 = horizontal_pad + index * (bar_width + gap)
            bar_height = (usable_height * value / maximum) if maximum else 0
            if value:
                canvas.create_rectangle(
                    x1, bottom - bar_height, x1 + bar_width, bottom,
                    fill=PALETTE["accent"] if value < maximum else PALETTE["amber"],
                    outline="")
        canvas.create_text(horizontal_pad, height - 8, text="30m ago", anchor="w",
                           fill=PALETTE["muted"], font=("Segoe UI", 7))
        canvas.create_text(width - horizontal_pad, height - 8, text="now", anchor="e",
                           fill=PALETTE["muted"], font=("Segoe UI", 7))
        canvas.create_text(width - horizontal_pad - 40, top + 1,
                           text=f"peak {maximum}/min", anchor="e",
                           fill=PALETTE["muted"], font=("Segoe UI", 7))

    def _receive_alerts(self, alerts: list[dict]) -> None:
        new_bursts = []
        for alert in alerts:
            alert.setdefault("source_type", "Web")
            burst, newly_detected = self.firewall_correlator.observe(alert)
            if burst:
                self._upsert_burst(burst)
                if newly_detected:
                    new_bursts.append(burst)
        self.alerts.extend(alerts)
        self.alerts = self.alerts[-500:]
        self.alert_count = len(self.alerts)
        self._render_alerts()
        self._render_bursts()
        self._notify_alerts(alerts)
        self._queue_firewall_burst_notifications(new_bursts)
        self.status.set(f"{self.alert_count} security indicator(s) in the in-memory alert list")

    def _notify_alerts(self, alerts: list[dict]) -> None:
        web_alerts = [alert for alert in alerts
                      if alert.get("source_type") != "Windows Firewall"]
        if not web_alerts or not self.notifications_var.get():
            return
        now = time.monotonic()
        if now - self.last_alert_notification < 15:
            return
        title = "pentoolkit security alert"
        message = f"{len(web_alerts)} new web-log indicator(s). Open Attack Monitor to review."
        try:
            if self.notifier.notify(title, message):
                self.last_alert_notification = now
        except Exception:
            # Notifications are optional; the in-app alert list remains active.
            return

    def _queue_firewall_burst_notifications(self, bursts: list[dict]) -> None:
        if not bursts or not self.notifications_var.get():
            return
        self.pending_firewall_notifications += len(bursts)
        if self.firewall_notification_after is not None:
            return
        elapsed = time.monotonic() - self.last_firewall_notification
        delay_ms = max(0, int((15 - elapsed) * 1000))
        self.firewall_notification_after = self.root.after(
            delay_ms, self._flush_firewall_burst_notification)

    def _flush_firewall_burst_notification(self) -> None:
        self.firewall_notification_after = None
        if not self.notifications_var.get() or not self.pending_firewall_notifications:
            self.pending_firewall_notifications = 0
            return
        elapsed = time.monotonic() - self.last_firewall_notification
        if elapsed < 15:
            self.firewall_notification_after = self.root.after(
                max(1, int((15 - elapsed) * 1000)), self._flush_firewall_burst_notification)
            return
        count = self.pending_firewall_notifications
        self.pending_firewall_notifications = 0
        try:
            shown = self.notifier.notify(
                "Correlated Windows Firewall burst",
                f"{count} repeated-drop burst(s) detected. Review the Correlated bursts tab.")
            if shown:
                self.last_firewall_notification = time.monotonic()
        except Exception:
            return

    def _cancel_pending_firewall_notifications(self) -> None:
        if self.firewall_notification_after is not None:
            try:
                self.root.after_cancel(self.firewall_notification_after)
            except Exception:
                pass
            self.firewall_notification_after = None
        self.pending_firewall_notifications = 0

    def _notification_preference_changed(self) -> None:
        if not self.notifications_var.get():
            self._cancel_pending_firewall_notifications()
            self.notifier.close()

    def _clear_alerts(self) -> None:
        self.alerts.clear()
        self.bursts.clear()
        self.firewall_correlator = FirewallCorrelator(window_seconds=60, threshold=5)
        self.alert_count = 0
        self._cancel_pending_firewall_notifications()
        self._render_alerts()
        self._render_bursts()
        self.status.set("Alert list cleared · the log file was not changed")

    def _close(self) -> None:
        self.monitor_stop.set()
        self._cancel_pending_firewall_notifications()
        self.notifier.close()
        self.root.destroy()

    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "complete":
                    self._assessment_complete(event[1], event[2])
                elif event[0] == "error":
                    self.running = False
                    if hasattr(self, "progress") and self.progress.winfo_exists():
                        self.progress.stop()
                        self.progress.pack_forget()
                    self._update_start_state()
                    self.status.set("Assessment did not finish · see the error message")
                    messagebox.showerror("Assessment failed", event[1])
                elif event[0] == "tool_complete":
                    self.tool_running = False
                    self.last_tool_output = json.dumps(event[2], indent=2, ensure_ascii=False)
                    if (self.active_page == "Toolbox" and hasattr(self, "tool_output")
                            and self.tool_output.winfo_exists()):
                        self.tool_output.delete("1.0", "end")
                        self.tool_output.insert("1.0", self.last_tool_output)
                    self.status.set(f"{event[1]} finished · output is local")
                elif event[0] == "defense_complete":
                    self.tool_running = False
                    self.last_tool_output = json.dumps(event[1], indent=2, ensure_ascii=False)
                    if (self.active_page == "Toolbox" and hasattr(self, "tool_output")
                            and self.tool_output.winfo_exists()):
                        self.tool_output.delete("1.0", "end")
                        self.tool_output.insert("1.0", self.last_tool_output)
                    self.status.set(f"Offline log analysis complete · {event[1]['indicator_count']} indicator(s)")
                elif event[0] == "project_import_complete":
                    _, project_id, project, result = event
                    self.project_busy = False
                    self._set_project_import_busy(False)
                    if self.current_project_id == project_id:
                        self.current_project = project
                    self._refresh_project_list(self.current_project_id)
                    if "operations_added" in result:
                        self.status.set(
                            f"API contract imported offline · {result['operations_added']} route(s), "
                            f"{result['operations_excluded']} out-of-scope route(s) skipped, "
                            f"{result['uncertain_operations']} with uncertain scope, "
                            f"{result['review_flags']} review cue(s), "
                            f"{result['zap_alert_matches']} ZAP route match(es)")
                    else:
                        self.status.set(
                            f"Import complete · {result['assets_added']} asset(s), "
                            f"{result['findings_added']} finding(s), "
                            f"{result['findings_deduplicated']} duplicate(s) merged, "
                            f"{result.get('assets_excluded', 0) + result.get('findings_excluded', 0)} "
                            "out-of-scope record(s) skipped")
                elif event[0] == "project_import_error":
                    _, project_id, error = event
                    self.project_busy = False
                    self._set_project_import_busy(False)
                    self.status.set("Could not import the selected report")
                    if self.active_page == "Projects":
                        messagebox.showerror("Import failed", error)
                elif event[0] == "tool_error":
                    self.tool_running = False
                    self.last_tool_output = f"Tool failed: {event[1]}"
                    if (self.active_page == "Toolbox" and hasattr(self, "tool_output")
                            and self.tool_output.winfo_exists()):
                        self.tool_output.delete("1.0", "end")
                        self.tool_output.insert("1.0", self.last_tool_output)
                    self.status.set("Tool failed · see the output panel")
                elif event[0] == "monitor_status":
                    self.status.set(event[1])
                elif event[0] == "monitor_stopped":
                    self._set_monitor_running(False)
                    self._cancel_pending_firewall_notifications()
                    self.notifier.close()
                    self.status.set("Log monitoring stopped")
                elif event[0] == "monitor_error":
                    self.monitor_stop.set()
                    self._set_monitor_running(False)
                    self._cancel_pending_firewall_notifications()
                    self.notifier.close()
                    self.status.set("Could not continue reading the selected log")
                    messagebox.showerror("Monitor stopped", event[1])
                elif event[0] == "alerts":
                    self._receive_alerts(event[1])
        except queue.Empty:
            pass
        self.root.after(120, self._poll_events)

    def _assessment_complete(self, assessment: dict, report_path: str) -> None:
        self.running = False
        if hasattr(self, "progress") and self.progress.winfo_exists():
            self.progress.stop()
            self.progress.pack_forget()
        self._update_start_state()
        self.last_report = report_path
        self.last_assessment = assessment
        if self.active_page == "Overview":
            self._render_assessment_results(assessment)
        elif (self.active_page == "Projects" and not self.project_busy
              and hasattr(self, "project_add_assessment_button")
              and self.project_add_assessment_button.winfo_exists()):
            self.project_add_assessment_button.configure(state="normal")
        self.status.set(f"Finished · report saved to {report_path}")

    def _render_assessment_results(self, assessment: dict) -> None:
        report = assessment["report"]
        self.metric_vars["pages"].set(str(assessment["crawl"].get("pages", 0)))
        self.metric_vars["findings"].set(str(len(report.findings)))
        self.metric_vars["js"].set(str(assessment["javascript"].get("count", 0)))
        for item in self.findings_tree.get_children():
            self.findings_tree.delete(item)
        if report.findings:
            for finding in sorted(report.findings, key=lambda f: -f.score):
                self.findings_tree.insert("", "end", values=(
                    finding.priority or "—", finding.severity, finding.title))
        else:
            self.findings_tree.insert("", "end", values=("—", "—", "No findings were reported"))
        if self.last_report:
            self.open_button.configure(state="normal")

    def _open_report(self) -> None:
        if not self.last_report:
            return
        try:
            os.startfile(self.last_report)  # type: ignore[attr-defined]
        except (AttributeError, OSError) as exc:
            messagebox.showerror("Could not open report", str(exc))

    def _show_ctf(self) -> None:
        heading = tk.Frame(self.body, bg=PALETTE["bg"])
        heading.pack(fill="x", pady=(2, 15))
        self._label(heading, "Offline lab tools", size=22, bold=True, bg=PALETTE["bg"]).pack(anchor="w")
        tk.Label(heading, text="Encode, decode, hash, and identify values without network access.",
                 bg=PALETTE["bg"], fg=PALETTE["muted"], font=("Segoe UI", 10)).pack(
                     anchor="w", pady=(4, 0))
        card = self._card(self.body)
        card.pack(fill="both", expand=True)
        self._label(card, "Input", bold=True).pack(anchor="w", padx=18, pady=(18, 7))
        input_box = tk.Text(card, height=7, wrap="word", bg=PALETTE["card2"],
                            fg=PALETTE["text"], insertbackground=PALETTE["accent"],
                            relief="flat", font=("Consolas", 10), padx=10, pady=8)
        input_box.pack(fill="x", padx=18)
        controls = tk.Frame(card, bg=PALETTE["card"])
        controls.pack(fill="x", padx=18, pady=14)
        tk.Label(controls, text="Encoding", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 9)).pack(side="left", padx=(0, 8))
        scheme = tk.StringVar(value="base64")
        ttk.Combobox(controls, textvariable=scheme, values=(
            "base64", "base32", "hex", "url", "rot13", "binary"),
            state="readonly", width=12).pack(side="left", padx=(0, 12))
        tk.Label(controls, text="Hash algorithm", bg=PALETTE["card"], fg=PALETTE["muted"],
                 font=("Segoe UI", 9)).pack(side="left", padx=(0, 8))
        hash_algorithm = tk.StringVar(value="sha256")
        ttk.Combobox(controls, textvariable=hash_algorithm,
                     values=("sha256", "sha1", "sha512", "md5", "blake2b"),
                     width=10).pack(side="left", padx=(0, 10))
        result_box = tk.Text(card, height=8, wrap="word", bg=PALETTE["card2"],
                             fg=PALETTE["accent"], relief="flat", state="disabled",
                             font=("Consolas", 10), padx=10, pady=8)
        result_box.pack(fill="both", expand=True, padx=18, pady=(0, 12))

        def read_input() -> str:
            return input_box.get("1.0", "end-1c")

        def show_result(value: str) -> None:
            result_box.configure(state="normal")
            result_box.delete("1.0", "end")
            result_box.insert("1.0", value)
            result_box.configure(state="disabled")

        def act(function) -> None:
            try:
                show_result(function(read_input()))
                self.status.set("CTF operation completed locally · no network access")
            except Exception as exc:
                show_result(f"Error: {exc}")

        self._button(controls, "Encode", lambda: act(lambda v: ctf_mod.encode(scheme.get(), v)),
                     primary=True).pack(side="left", padx=(0, 7))
        self._button(controls, "Decode", lambda: act(lambda v: ctf_mod.decode(scheme.get(), v))).pack(
            side="left", padx=(0, 7))
        self._button(controls, "Hash", lambda: act(
            lambda v: ctf_mod.hash_text(hash_algorithm.get().strip(), v))).pack(
            side="left", padx=(0, 7))
        self._button(controls, "Identify hash", lambda: act(
            lambda v: ", ".join(ctf_mod.identify_hash(v)))).pack(side="left", padx=(0, 7))
        self._button(controls, "Copy result", lambda: self._copy_text(result_box)).pack(side="right")

    def _copy_text(self, widget: tk.Text) -> None:
        value = widget.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("Copied to clipboard")

    def _show_guide(self) -> None:
        heading = tk.Frame(self.body, bg=PALETTE["bg"])
        heading.pack(fill="x", pady=(2, 15))
        self._label(heading, "A simple, safe workflow", size=22, bold=True,
                    bg=PALETTE["bg"]).pack(anchor="w")
        tk.Label(heading, text="Start with an asset you own or have written permission to assess.",
                 bg=PALETTE["bg"], fg=PALETTE["muted"], font=("Segoe UI", 10)).pack(
                     anchor="w", pady=(4, 0))
        for title, detail in (
            ("1 · Set scope", "Enter the exact site or host you are authorized to assess. The crawler stays on the same origin by default."),
            ("2 · Run the review", "The guided assessment performs passive recon and low-impact GET/OPTIONS checks. It does not log in or submit forms."),
            ("3 · Review the report", "Open the local HTML report, inspect evidence, and verify each observation before treating it as a vulnerability."),
            ("4 · Use the lab tools", "The CTF Lab works offline for common encodings, hashing, and hash identification."),
        ):
            card = self._card(self.body)
            card.pack(fill="x", pady=(0, 10))
            self._label(card, title, size=11, bold=True).pack(anchor="w", padx=18, pady=(14, 5))
            tk.Label(card, text=detail, bg=PALETTE["card"], fg=PALETTE["muted"],
                     justify="left", wraplength=820, font=("Segoe UI", 9)).pack(
                         anchor="w", padx=18, pady=(0, 14))


def main() -> None:
    root = tk.Tk()
    PentoolkitApp(root)
    root.mainloop()
