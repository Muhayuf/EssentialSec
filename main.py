#!/usr/bin/env python3
"""EssentialSec — all-in-one automated scanning utility.

Automated scanning tool: ffuf + sslscan + nuclei + nikto (web server scanner,
perl) + header (OWASP secure headers check via python requests) + iis (IIS
short name 8.3 scanner, java jar) with a realtime TUI.

Usage:
    python3 main.py web http://example.com [--reports] [--rescan] [--wordlist PATH]
    python3 main.py api http://example.com
    python3 main.py --help        # full option list + examples (also -h, or no arguments)

Options (run with --help for the grouped version):
    --safe       safe mode (anti-DoS): max 10 req/s in total, scanners run one at a
                 time, intrusive/dos/bruteforce/fuzz nuclei templates and nikto's
                 DoS tests excluded, ffuf stops itself on error or 403 floods
    --rate N     max requests/second in safe mode (default 10, max 50); implies --safe
    --iis-jar    path to iis_shortname_scanner.jar (default: ./bin/ or next to this file)
    --nikto      path to nikto.pl, its folder, or the nikto command (default: ./bin/nikto/ or PATH)
    --reports    light theme (white background) for report screenshots
    --rescan     ignore cached results and scan again
    --wordlist   custom ffuf wordlist path (overrides the template default)
    --proxy      SOCKS5 proxy as ip:port (or full scheme://host:port)
    --header/-H  extra request header "Name: value" (repeatable) — attach a
                 session, e.g. -H "Cookie: sid=abc" -H "Authorization: Bearer x".
                 Sent by ffuf, nuclei, nikto, the header check and the IIS scan
                 (sslscan is TLS-only). "Cookie" goes to the IIS scanner's cookie field.

Results are stored in result/<host>/. Finished scans are reused
automatically on the next run against the same target + template.
"""

import base64
import http.server
import inspect
import ipaddress
import json
import os
import random
import re
import shlex
import signal
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import deque
from enum import Enum
from pathlib import Path
import hashlib
from typing import List, Optional

import typer
from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.prompt import Prompt
from rich.spinner import Spinner
from rich.style import Style
from rich.table import Table
from rich.text import Text

import secheaders

BASE_DIR = Path(__file__).resolve().parent
WORDLISTS_DIR = BASE_DIR / "wordlist"
SECLISTS = Path("/usr/share/seclists/Discovery/Web-Content")  # fallback if a bundled list is absent
RESULTS_ROOT = Path("result")
CIPHER_CACHE = RESULTS_ROOT / ".cache" / "ciphers.json"
CIPHER_CACHE_MAX_AGE = 30 * 24 * 3600  # seconds
CIPHERS_API = "https://ciphersuite.info/api/cs/"
CIPHER_PAGE = "https://ciphersuite.info/cs/"
CIPHER_SEARCH = "https://ciphersuite.info/search?q="

# ── themes ──────────────────────────────────────────────────────────────────

DARK = {
    "result_bg": "",
    "accent": "bright_cyan",
    "dim": "deep_sky_blue3",
    "tool": "bold #4dc3ff",
    "path": "#7fdfff",
    "text": "grey70",
    "faint": "grey42",
    "title": "#5f9ea0",
    "stat": "bold cyan",
    "ok": "spring_green3",
    "err": "red",
    "banner": ["#7fdfff", "#4dc3ff", "#2ea8ff", "#1e90ff", "#0f6fff", "#0f4ce0"],
    "sec": {"recommended": "spring_green3", "secure": "cyan",
            "weak": "gold1", "insecure": "bold red", "unknown": "grey42"},
    "sev": {"critical": "bold red", "high": "red", "medium": "gold1",
            "low": "cyan", "info": "grey62", "unknown": "grey42"},
    "http": {"2xx": "cyan", "3xx": "#4dc3ff", "4xx": "gold1", "5xx": "red"},
    "hdr": {"bad": "bold red", "leak": "red", "missing": "gold1", "weak": "gold1",
            "deprecated": "grey62", "info": "grey62", "ok": "spring_green3"},
}

LIGHT = {
    "result_bg": "on white",
    "accent": "#0f52ba",
    "dim": "#3a6ea5",
    "tool": "bold #0f52ba",
    "path": "#0550ae",
    "text": "#333333",
    "faint": "#6e7781",
    "title": "#0f52ba",
    "stat": "bold #0550ae",
    "ok": "#1a7f37",
    "err": "#cf222e",
    "banner": ["#3a7bd5", "#2166c9", "#1a5fc0", "#1558b7", "#1151ae", "#0f4c9e"],
    "sec": {"recommended": "#1a7f37", "secure": "#0550ae",
            "weak": "#9a6700", "insecure": "bold #cf222e", "unknown": "#6e7781"},
    "sev": {"critical": "bold #cf222e", "high": "#cf222e", "medium": "#9a6700",
            "low": "#0550ae", "info": "#57606a", "unknown": "#6e7781"},
    "http": {"2xx": "#0550ae", "3xx": "#3a6ea5", "4xx": "#9a6700", "5xx": "#cf222e"},
    "hdr": {"bad": "bold #cf222e", "leak": "#cf222e", "missing": "#9a6700", "weak": "#9a6700",
            "deprecated": "#57606a", "info": "#57606a", "ok": "#1a7f37"},
}

T = DARK  # active theme; flipped to LIGHT by --reports


TEMPLATES = {
    "web": {
        "ffuf_wordlist": WORDLISTS_DIR / "raft-medium-directories.txt",
        "ffuf_args": ["-t", "50", "-timeout", "10"],
        "nuclei_args": [],
    },
    "api": {
        "ffuf_wordlist": WORDLISTS_DIR / "api-endpoints.txt",
        "ffuf_args": ["-t", "50", "-timeout", "10"],
        "nuclei_args": ["-as"],
    },
}

BANNER = r"""


███████╗███████╗███████╗███████╗███╗   ██╗████████╗██╗ █████╗ ██╗     ███████╗███████╗ ██████╗
██╔════╝██╔════╝██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║██╔══██╗██║     ██╔════╝██╔════╝██╔════╝
█████╗  ███████╗███████╗█████╗  ██╔██╗ ██║   ██║   ██║███████║██║     ███████╗█████╗  ██║
██╔══╝  ╚════██║╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██╔══██║██║     ╚════██║██╔══╝  ██║
███████╗███████║███████║███████╗██║ ╚████║   ██║   ██║██║  ██║███████╗███████║███████╗╚██████╗
╚══════╝╚══════╝╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝ ╚═════╝ """

console = Console()

# binaries installed by install_tools.py land here — always searchable
LOCAL_BIN = BASE_DIR / "bin"
SECLISTS_RAW = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/"
if LOCAL_BIN.is_dir():
    os.environ["PATH"] = str(LOCAL_BIN) + os.pathsep + os.environ.get("PATH", "")

TOOLS = ("ffuf", "sslscan", "nuclei")  # external binaries
SCANNERS = ("ffuf", "sslscan", "nuclei", "nikto", "header", "iis")  # dashboard order
IIS_JAR_NAME = "iis_shortname_scanner.jar"
IIS_THREADS = 10  # be careful: high values can DoS an IIS server
NIKTO_LOCAL = LOCAL_BIN / "nikto" / "program" / "nikto.pl"  # python3 install_tools.py nikto

# ── safe mode (--safe / --rate) ─────────────────────────────────────────────
SAFE_DEFAULT_RATE = 5   # requests/second
SAFE_RATE = 0            # 0 = off; set in main() — max requests/second per scanner
SAFE_ORDER = ("header", "sslscan", "iis", "nuclei", "nikto", "ffuf")  # lightest first
STOP = threading.Event()  # set on Ctrl+C so the safe-mode runner starts nothing new


def _without_opt(args, opt):
    """Drop `opt` and its value from an argv-style list."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a == opt:
            skip = True
        else:
            out.append(a)
    return out


def safe_delay_ms():
    return max(1, round(1300 / SAFE_RATE))


def run_safe_sequence(jobs):
    """Safe mode worker: run the scanners one after another, lightest first."""
    for n in SAFE_ORDER:
        if STOP.is_set():
            return
        if n in jobs:
            fn, args = jobs[n]
            fn(*args)


def ffuf_args(base):
    """Profile args, or a throttled set in safe mode (also stops on error floods)."""
    if not SAFE_RATE:
        return list(base)
    return _without_opt(base, "-t") + ["-t", "3", "-rate", str(SAFE_RATE), "-se", "-sf"]


def nuclei_args(base):
    """Profile args, or throttled + non-intrusive templates only in safe mode."""
    if not SAFE_RATE:
        return list(base)
    return list(base) + ["-rl", str(SAFE_RATE), "-c", "2", "-bs", "2",
                         "-etags", "dos,intrusive,bruteforce,fuzz"]


def nikto_args():
    """Extra nikto arguments in safe mode: one request per 1/N s, no DoS test group."""
    if not SAFE_RATE:
        return []
    return ["-Pause", f"{safe_delay_ms() / 1300:g}", "-Tuning", "x6"]  # x = all groups except 6 (DoS)


class ScanType(str, Enum):
    web = "web"
    api = "api"


class ToolState:
    """Mutable per-tool status read by the render loop."""

    def __init__(self, name):
        self.name = name
        self.status = "queued"  # queued | running | done | failed | skipped
        self.started = None
        self.finished = None
        self.lines = deque(maxlen=200)
        self.last = ""
        self.count = 0
        self.detail = ""  # post-run summary e.g. cipher severity counts
        self.rows = []  # parsed result rows for the completion table
        self.tls_rows = []  # sslscan only: protocols/renegotiation/compression/Heartbleed/certificate
        self.iis_info = {}  # iis only: parsed result/http-method/suffix/warnings/extra
        self.ready = True  # False while post-processing (sslscan analysis)
        self.spinner = Spinner("dots", style=T["accent"])  # persist — frames advance with time

    @property
    def elapsed(self):
        if self.started is None:
            return 0.0
        end = self.finished or time.time()
        return end - self.started


STATE = {}
PROC_LOCK = threading.Lock()
PROCS = []


def print_banner():
    lines = BANNER.strip("\n").splitlines()
    shades = T["banner"]
    for i, line in enumerate(lines):
        console.print(Text(line, style=f"bold {shades[i % len(shades)]}"))
    console.print(
        Text("  [ ALL-IN-ONE SECURITY TOOLKIT ]", style=T["dim"]),
        Text("  Recon | Scan | Exploit | Utility", style=T["dim"])
    )
    console.print()


def normalize_target(raw):
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    if not parsed.hostname:
        console.print(f"[red]✗ invalid target:[/] {raw}")
        raise typer.Exit(2)
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        console.print(f"[red]✗ invalid port in target:[/] {raw}")
        raise typer.Exit(2)
    url = parsed.geturl().rstrip("/")
    host = parsed.hostname
    dirname = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    return url, f"{host}:{port}", dirname


def normalize_proxy(raw):
    """'ip:port' → canonical 'socks5://ip:port'; validates scheme://host:port."""
    p = raw.strip()
    if "://" not in p:
        p = f"socks5://{p}"
    try:
        u = urllib.parse.urlparse(p)
        ok = u.scheme in ("http", "https", "socks5", "socks5h") and u.hostname and u.port
    except ValueError:
        ok = False
    if not ok:
        console.print(f"[bold {T['err']}]✗ invalid --proxy:[/] {raw} — expected ip:port or socks5://ip:port")
        raise typer.Exit(2)
    return urllib.parse.urlparse(p).geturl()


def normalize_scanner_list(raw, flag_name):
    names = [n.strip().lower() for n in raw.split(",") if n.strip()]
    bad = [n for n in names if n not in SCANNERS]
    if bad:
        console.print(f"[bold {T['err']}]✗ invalid {flag_name}:[/] {', '.join(bad)} — choose from {', '.join(SCANNERS)}")
        raise typer.Exit(2)
    return names


def normalize_iserver(raw):
    """'host[:port]' for an interactsh server — bare host, no scheme/path."""
    v = re.sub(r"^https?://", "", raw.strip()).rstrip("/")
    if not v or " " in v or "/" in v:
        console.print(f"[bold {T['err']}]✗ invalid --iserver:[/] {raw} — expected a bare host, e.g. abc123.oastify.com")
        raise typer.Exit(2)
    return v


def find_iis_jar(opt=None):
    """--iis-jar path, else ./bin/ or next to this script. None if absent."""
    for p in ([Path(opt)] if opt else []) + [LOCAL_BIN / IIS_JAR_NAME, BASE_DIR / IIS_JAR_NAME]:
        if p.is_file():
            return p
    return None


def find_nikto(opt=None):
    """→ (command prefix, reason). Prefix is [perl, nikto.pl] or [nikto]; None + why if unusable.

    Order: --nikto, ./bin/nikto/ (install_tools.py nikto), a nikto/ folder next to
    this script, then `nikto` / `nikto.pl` on PATH (e.g. apt install nikto)."""
    if opt:
        p = Path(opt)
        if p.is_dir():
            p = p / "program" / "nikto.pl" if (p / "program" / "nikto.pl").is_file() else p / "nikto.pl"
        cands = [p]
    else:
        cands = [NIKTO_LOCAL, BASE_DIR / "nikto" / "program" / "nikto.pl"]
    for p in cands:
        if p.is_file():
            if p.suffix.lower() == ".pl":
                perl = shutil.which("perl")
                return ([perl, str(p)], "") if perl else (None, "perl not found")
            return [str(p)], ""
    if opt:
        return None, f"--nikto: {opt} not found"
    for name in ("nikto", "nikto.pl"):
        found = shutil.which(name)
        if found:
            return [found], ""
    return None, "nikto not found (--nikto PATH, or: python3 install_tools.py nikto)"


NUCLEI_ENGINE_REPO = "projectdiscovery/nuclei"
NUCLEI_TEMPLATES_REPO = "projectdiscovery/nuclei-templates"


def _github_latest_tag(repo, timeout=4):
    """Latest release tag for a GitHub repo, or None on any failure (offline, rate-limited, etc.)."""
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers={"User-Agent": "essentialsec", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        return str(data.get("tag_name") or "").strip() or None
    except Exception:
        return None


def _ver_tuple(v):
    """'v3.3.7' / '3.3.7-dev' → (3, 3, 7); () if nothing numeric to compare."""
    v = re.split(r"[-+]", (v or "").strip().lstrip("vV"), maxsplit=1)[0]
    out = []
    for p in v.split("."):
        if not p.isdigit():
            break
        out.append(int(p))
    return tuple(out)


def _nuclei_local_version(flag):
    """Run `nuclei <flag>` and pull the first vX.Y.Z-looking token out of its output."""
    try:
        out = subprocess.run(["nuclei", flag], capture_output=True, text=True, timeout=15)
    except Exception:
        return None
    m = re.search(r"v?\d+\.\d+\.\d+(?:[.\-]\w[\w.]*)?", (out.stdout or "") + (out.stderr or ""))
    return m.group(0) if m else None


def check_nuclei_updates(timeout=4):
    """Compare the installed nuclei engine/templates against GitHub's latest release.

    Hits the network, so it fails open: any lookup that doesn't come back (offline,
    rate-limited, nuclei missing) just leaves that side's *_outdated as False — this
    never blocks a scan on its own, only an actually-confirmed-outdated version does."""
    info = {"engine_current": _nuclei_local_version("-version"), "engine_latest": None,
            "templates_current": _nuclei_local_version("-tv"), "templates_latest": None,
            "engine_outdated": False, "templates_outdated": False}
    results = {}

    def fetch(key, repo):
        results[key] = _github_latest_tag(repo, timeout)

    threads = [threading.Thread(target=fetch, args=("engine", NUCLEI_ENGINE_REPO), daemon=True),
               threading.Thread(target=fetch, args=("templates", NUCLEI_TEMPLATES_REPO), daemon=True)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 1)
    info["engine_latest"] = results.get("engine")
    info["templates_latest"] = results.get("templates")
    if _ver_tuple(info["engine_current"]) and _ver_tuple(info["engine_latest"]):
        info["engine_outdated"] = _ver_tuple(info["engine_current"]) < _ver_tuple(info["engine_latest"])
    if _ver_tuple(info["templates_current"]) and _ver_tuple(info["templates_latest"]):
        info["templates_outdated"] = _ver_tuple(info["templates_current"]) < _ver_tuple(info["templates_latest"])
    return info


def nuclei_update_message(info):
    """info from check_nuclei_updates() → one skip-reason line, or "" if nothing's outdated."""
    bits, cmds = [], []
    if info.get("engine_outdated"):
        bits.append(f"engine {info['engine_current']}→{info['engine_latest']}")
        cmds.append("nuclei -update")
    if info.get("templates_outdated"):
        bits.append(f"templates {info['templates_current']}→{info['templates_latest']}")
        cmds.append("nuclei -update-templates")
    if not bits:
        return ""
    return f"outdated: {', '.join(bits)} — run: {' && '.join(cmds)}"


def normalize_headers(raw):
    """['Name: value', ...] → validated list; exits on malformed input."""
    out = []
    for h in raw or []:
        name, sep, value = h.partition(":")
        name = name.strip()
        if not sep or not value.strip() or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            console.print(f"[bold {T['err']}]✗ invalid --header:[/] expected 'Name: value'")
            raise typer.Exit(2)
        out.append(f"{name}: {value.strip()}")
    return out


def headers_fingerprint(headers):
    """Cache key for the session — hash only, secrets never hit the disk."""
    if not headers:
        return ""
    return hashlib.sha256("\n".join(sorted(headers)).encode()).hexdigest()[:16]


# ── --random-agent ───────────────────────────────────────────────────────
# One UA, picked once per scan and reused by every tool below, rather than a
# fresh one per request — easier to reason about, and still enough to dodge a
# WAF rule that just blocks the tools' own default UA strings.
RANDOM_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
]


def random_user_agent():
    return random.choice(RANDOM_AGENTS)


def with_user_agent(headers, user_agent):
    """headers + a 'User-Agent: ...' entry, unless the caller already set one."""
    headers = list(headers or [])
    if not user_agent or any(h.split(":", 1)[0].strip().lower() == "user-agent" for h in headers):
        return headers
    return headers + [f"User-Agent: {user_agent}"]


STDBUF = ["stdbuf", "-oL", "-eL"] if shutil.which("stdbuf") else []


def spawn(st, cmd, log_path=None, line_filter=None, counter=None, display=None):
    """Run cmd, stream stdout lines into ToolState (+ optional log file)."""
    st.status = "running"
    st.started = time.time()
    log_f = open(log_path, "w", buffering=1) if log_path else None  # line-buffered
    try:
        proc = subprocess.Popen(
            STDBUF + cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,  # never let a child prompt over the live TUI
            text=True, bufsize=1, errors="replace",
        )
        with PROC_LOCK:
            PROCS.append(proc)
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            if log_f:
                log_f.write(raw)
            if line_filter and not line_filter(line):
                continue
            st.lines.append(line)
            st.last = display(line.strip()) if display else line.strip()
            if counter and counter(line):
                st.count += 1
        rc = proc.wait()
        st.status = "done" if rc == 0 else "failed"
        return rc
    except OSError as e:
        st.status = "failed"
        st.last = str(e)
        return 127
    finally:
        st.finished = time.time()
        if log_f:
            log_f.close()


def run_ffuf(url, tmpl, scans_dir, proxy=None, headers=None, user_agent=None):
    st = STATE["ffuf"]
    wordlist = tmpl["ffuf_wordlist"]
    out = scans_dir / "ffuf.txt"
    if not wordlist.is_file():
        st.status, st.last = "failed", f"wordlist not found: {wordlist}"
        st.started = st.finished = time.time()
        return
    st.ready = False  # block the completion table until redirects are resolved
    cmd = [
        "ffuf", "-u", f"{url}/FUZZ", "-w", str(wordlist),
        "-o", str(out), "-of", "md", "-s",
        *(["-x", proxy] if proxy else []),
        *[a for h in with_user_agent(headers, user_agent) for a in ("-H", h)],
        *ffuf_args(tmpl["ffuf_args"]),
    ]
    try:
        # -s mode: stdout yields one line per hit; strip scheme+host for display
        rc = spawn(
            st, cmd, line_filter=bool, counter=lambda l: True,
            display=lambda l: re.sub(r"^https?://[^/\s]*", "", l),
        )
        if rc == 0 and out.is_file():
            rows = parse_ffuf_report(out)
            redirects = resolve_ffuf_redirects(rows, url, proxy, headers, user_agent)
            if redirects:
                (scans_dir / "ffuf_redirects.json").write_text(json.dumps(redirects, indent=1))
    finally:
        st.ready = True


def run_nuclei(url, tmpl, scans_dir, proxy=None, headers=None, user_agent=None, iserver=None):
    st = STATE["nuclei"]
    out = scans_dir / "nuclei.txt"
    cmd = [
        "nuclei", "-u", url, "-nc", "-silent", "-o", str(out),
        *(["-proxy", proxy] if proxy else []),
        *(["-iserver", iserver] if iserver else []),
        *[a for h in with_user_agent(headers, user_agent) for a in ("-H", h)],
        *nuclei_args(tmpl["nuclei_args"]),
    ]
    spawn(st, cmd, line_filter=lambda l: l.strip() != "", counter=lambda l: True)


SSLSCAN_CIPHER_RE = re.compile(r"^\s*(Accepted|Preferred)\s")


# ── proxy tunnels ───────────────────────────────────────────────────────────
# sslscan has no proxy support at all and the IIS jar only speaks HTTP proxies
# without login. Instead of needing proxychains, we open a tiny forwarder on
# 127.0.0.1 that dials the real target through the user's proxy (SOCKS5 or
# HTTP CONNECT, host names resolved by the proxy) and point the tool at it.

class ProxyError(OSError):
    pass


SOCKS5_ERRORS = {
    1: "general failure", 2: "connection not allowed by the proxy's ruleset",
    3: "network unreachable", 4: "host unreachable", 5: "connection refused",
    6: "TTL expired", 7: "command not supported", 8: "address type not supported",
}
_HOP_HEADERS = ("proxy-connection", "connection", "keep-alive", "proxy-authorization")


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("proxy closed the connection during the handshake")
        buf += chunk
    return buf


def connect_via_proxy(proxy_url, host, port, timeout=15):
    """TCP connection to host:port through a SOCKS5 or HTTP(CONNECT) proxy."""
    u = urllib.parse.urlparse(proxy_url)
    try:
        sock = socket.create_connection((u.hostname, u.port), timeout=timeout)
    except OSError as e:
        raise ProxyError(f"cannot reach proxy {u.hostname}:{u.port} ({e})") from e
    try:
        user = urllib.parse.unquote(u.username or "")
        pw = urllib.parse.unquote(u.password or "")
        if u.scheme in ("socks5", "socks5h"):
            sock.sendall(b"\x05\x02\x00\x02" if user else b"\x05\x01\x00")
            ver, method = _recv_exact(sock, 2)
            if ver != 5 or method == 0xFF:
                raise ProxyError("SOCKS5 proxy refused our authentication methods")
            if method == 2:
                ub, pb = user.encode(), pw.encode()
                sock.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                if _recv_exact(sock, 2)[1] != 0:
                    raise ProxyError("SOCKS5 proxy: wrong username or password")
            elif method != 0:
                raise ProxyError("SOCKS5 proxy wants an unsupported authentication method")
            try:  # IP literal → binary address, anything else → name resolved by the proxy
                ip = ipaddress.ip_address(host)
                addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
            except ValueError:
                hb = host.encode("idna")
                addr = b"\x03" + bytes([len(hb)]) + hb
            sock.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", port))
            _, rep, _, atyp = _recv_exact(sock, 4)
            if rep != 0:
                raise ProxyError(f"SOCKS5 proxy could not connect to {host}:{port}: "
                                 f"{SOCKS5_ERRORS.get(rep, 'error %d' % rep)}")
            skip = {1: 4, 4: 16}.get(atyp, 0)
            if atyp == 3:
                skip = _recv_exact(sock, 1)[0]
            _recv_exact(sock, skip + 2)  # bound address + port, unused
        elif u.scheme in ("http", "https"):
            req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            if user:
                token = base64.b64encode(f"{user}:{pw}".encode()).decode()
                req += f"Proxy-Authorization: Basic {token}\r\n"
            sock.sendall((req + "\r\n").encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                if not chunk or len(head) > 16384:
                    raise ProxyError("HTTP proxy gave no usable reply to CONNECT")
                head += chunk
            status = head.split(b"\r\n", 1)[0].decode("latin-1")
            if " 200" not in status:
                raise ProxyError(f"HTTP proxy refused CONNECT to {host}:{port}: {status}")
        else:
            raise ProxyError(f"unsupported proxy scheme: {u.scheme}")
    except BaseException:
        sock.close()
        raise
    sock.settimeout(None)
    return sock


def check_proxy_route(proxy_url, host, port):
    """Fail early, with a readable reason, if the proxy can't reach the target."""
    connect_via_proxy(proxy_url, host, port, timeout=10).close()


def url_host_port(url):
    u = urllib.parse.urlparse(url)
    return u.hostname, u.port or (443 if u.scheme == "https" else 80)


def _pipe(a, b):
    """Copy bytes in both directions between two sockets until both sides are done."""
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join(timeout=30)


class TcpRelay:
    """127.0.0.1:<free port> → host:port through the proxy (used for sslscan)."""

    def __init__(self, proxy_url, host, port):
        self.proxy_url, self.host, self.port = proxy_url, host, port
        self._srv = socket.socket()
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(32)
        self._srv.settimeout(0.5)
        self.listen_port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._thread.join(2)
        self._srv.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            up = connect_via_proxy(self.proxy_url, self.host, self.port)
        except OSError:
            conn.close()
            return
        try:
            _pipe(conn, up)
        finally:
            up.close()
            conn.close()


class _BridgeHandler(http.server.BaseHTTPRequestHandler):
    """Minimal HTTP proxy that forwards through the upstream (SOCKS5) proxy."""

    protocol_version = "HTTP/1.0"  # one request per connection: simple and robust
    upstream = ""

    def log_message(self, *args):
        pass

    def do_CONNECT(self):  # https targets
        host, _, port = self.path.rpartition(":")
        try:
            up = connect_via_proxy(self.upstream, host.strip("[]"), int(port))
        except (OSError, ValueError):
            self.send_error(502, "upstream proxy could not connect")
            return
        try:
            self.send_response(200, "Connection Established")
            self.end_headers()
            _pipe(self.connection, up)
        finally:
            up.close()

    def _forward(self):  # plain http targets (absolute-URI request line)
        u = urllib.parse.urlsplit(self.path)
        if not u.hostname:
            self.send_error(400, "absolute URL expected")
            return
        try:
            up = connect_via_proxy(self.upstream, u.hostname, u.port or (443 if u.scheme == "https" else 80))
        except OSError:
            self.send_error(502, "upstream proxy could not connect")
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            lines = [f"{self.command} {path} HTTP/1.1"]
            lines += [f"{k}: {v}" for k, v in self.headers.items() if k.lower() not in _HOP_HEADERS]
            lines.append("Connection: close")
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            while True:
                data = up.recv(65536)
                if not data:
                    break
                self.wfile.write(data)
        except OSError:
            pass
        finally:
            up.close()


for _method in ("GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "TRACK", "DEBUG"):
    setattr(_BridgeHandler, f"do_{_method}", _BridgeHandler._forward)


class HttpBridge:
    """127.0.0.1:<free port> HTTP proxy → upstream SOCKS5 proxy (used for the IIS jar)."""

    def __init__(self, proxy_url):
        handler = type("BridgeHandler", (_BridgeHandler,), {"upstream": proxy_url})
        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._srv.daemon_threads = True
        self.listen_port = self._srv.server_address[1]

    def start(self):
        threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.2},
                         daemon=True).start()
        return self

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()


def run_sslscan(target, scans_dir, proxy=None):
    st = STATE["sslscan"]
    st.ready = False  # block the completion table until analysis lands
    txt = scans_dir / "sslscan.txt"
    xml = scans_dir / "sslscan.xml"
    relay = None
    scan_target, sni = target, []
    if proxy:  # sslscan can't use a proxy → talk to a local relay that dials through it
        host, _, port = target.rpartition(":")
        try:
            check_proxy_route(proxy, host, int(port))
        except OSError as e:
            st.status, st.last = "failed", f"--proxy: {e}"
            st.started = st.finished = time.time()
            st.ready = True
            return
        relay = TcpRelay(proxy, host, int(port)).start()
        scan_target = f"127.0.0.1:{relay.listen_port}"
        try:
            ipaddress.ip_address(host)
        except ValueError:  # a real hostname: keep sending it as SNI
            sni = [f"--sni-name={host}"]
    cmd = ["sslscan", "--no-colour", *sni,
           *([f"--sleep={safe_delay_ms()}"] if SAFE_RATE else []),  # pause between requests
           f"--xml={xml}", scan_target]
    try:
        rc = spawn(
            st, cmd, log_path=txt,
            line_filter=lambda l: l.strip() != "",
            counter=lambda l: SSLSCAN_CIPHER_RE.match(l) is not None,
        )
        if rc == 0 and xml.is_file():
            result = analyze_ciphers(xml, txt)
            if result:
                st.rows = result["rows"]
                st.detail = " ".join(
                    f"{k}:{v}" for k, v in sorted(result["stats"].items())
                )
            st.tls_rows = analyze_ssltest(xml, target)
            write_tls_report(txt, st.tls_rows)
    finally:
        if relay:
            relay.stop()
        st.ready = True


def parse_accepted_ciphers(xml_path):
    try:
        tree = ET.parse(xml_path)
    except ET.ParseError:
        return []
    ciphers, seen = [], set()
    for el in tree.iter("cipher"):
        if el.get("status", "").lower() not in ("accepted", "preferred"):
            continue
        name = el.get("cipher")
        version = el.get("sslversion", "")
        if not name or (version, name) in seen:
            continue
        seen.add((version, name))
        ciphers.append({
            "name": name,
            "version": version,
            "bits": el.get("bits", ""),
            "strength": el.get("strength", ""),
            "preferred": el.get("status") == "preferred",
        })
    return ciphers


def load_cipher_db():
    """Return {name -> (iana_name, record)} indexed by openssl + IANA names."""
    raw = None
    if CIPHER_CACHE.is_file():
        try:
            if (time.time() - CIPHER_CACHE.stat().st_mtime) < CIPHER_CACHE_MAX_AGE:
                raw = json.loads(CIPHER_CACHE.read_text())
        except (OSError, json.JSONDecodeError):
            pass
    if raw is None:
        try:
            with urllib.request.urlopen(CIPHERS_API, timeout=15) as resp:
                data = json.loads(resp.read().decode())
            raw = data.get("ciphersuites", data)
            CIPHER_CACHE.parent.mkdir(parents=True, exist_ok=True)
            CIPHER_CACHE.write_text(json.dumps(raw))
        except Exception:
            if CIPHER_CACHE.is_file():
                try:
                    raw = json.loads(CIPHER_CACHE.read_text())
                except (OSError, json.JSONDecodeError):
                    pass
    index = {}
    if isinstance(raw, list):
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            for iana, rec in entry.items():
                if not isinstance(rec, dict):
                    continue
                index.setdefault(iana, (iana, rec))
                if rec.get("openssl_name"):
                    index.setdefault(rec["openssl_name"], (iana, rec))
    return index


def cipher_rows(xml_path):
    """Parse sslscan xml + look up severities → {"stats": ..., "rows": ...} (pure)."""
    ciphers = parse_accepted_ciphers(xml_path)
    if not ciphers:
        return None
    index = load_cipher_db()
    stats, rows = {}, []
    for c in ciphers:
        hit = index.get(c["name"])
        if hit:
            iana, rec = hit
            security = rec.get("security", "unknown")
            kex = rec.get("kex_algorithm") or "-"
            auth = rec.get("auth_algorithm") or "-"
            enc = rec.get("enc_algorithm") or "-"
            mac = rec.get("hash_algorithm") or "-"
        else:
            iana = None
            security, kex, auth, enc, mac = "unknown", "-", "-", "-", "-"
        stats[security] = stats.get(security, 0) + 1
        rows.append({
            "name": c["name"], "iana": iana, "version": c["version"],
            "bits": c["bits"], "strength": c["strength"],
            "security": security, "preferred": c["preferred"],
            "kex": kex, "auth": auth, "enc": enc, "mac": mac,
        })
    return {"stats": stats, "rows": rows}


def analyze_ciphers(xml_path, txt_path):
    """cipher_rows + append the markdown table to the sslscan log."""
    result = cipher_rows(xml_path)
    if not result:
        return None
    lines = [
        "",
        "## Cipher Suite Analysis",
        "",
        "| Cipher | TLS | Bits | Strength | KEX | Auth | Encryption | Hash | Security | Reference |",
        "|--------|-----|------|----------|-----|------|------------|------|----------|-----------|",
    ]
    for r in result["rows"]:
        name = r["name"] + (" *" if r["preferred"] else "")
        ref = (f"[{r['iana']}]({CIPHER_PAGE}{r['iana']})" if r["iana"]
               else f"[lookup]({CIPHER_SEARCH}{urllib.parse.quote(r['name'])})")
        lines.append(
            f"| {name} | {r['version']} | {r['bits']} | {r['strength']} "
            f"| {r['kex']} | {r['auth']} | {r['enc']} | {r['mac']} "
            f"| {r['security']} | {ref} |"
        )
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(result["stats"].items()))
    lines.append("")
    lines.append(f"(* = server's preferred cipher) Summary: {summary}")
    with open(txt_path, "a") as f:
        f.write("\n".join(lines) + "\n")
    return result


TLS_WEIGHT = {"bad": 0, "weak": 1, "info": 2, "ok": 3}


def _parse_cert_date(s):
    """openssl/sslscan date format, e.g. 'Jan  1 00:00:00 2026 GMT'."""
    s = re.sub(r"\s+", " ", s.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _hostname_matches(host, names):
    host = host.lower().rstrip(".")
    for n in names:
        n = n.lower().rstrip(".")
        if not n:
            continue
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
            return True
    return False


def analyze_ssltest(xml_path, host=None):
    """Parse sslscan's full <ssltest> block — not just ciphers: protocol versions,
    TLS_FALLBACK_SCSV, secure renegotiation, compression (CRIME), Heartbleed, and
    the certificate (signature algorithm, key size, expiry, self-signed, hostname)."""
    try:
        test = ET.parse(xml_path).getroot().find(".//ssltest")
    except ET.ParseError:
        test = None
    if test is None:
        return []
    rows = []

    def add(item, status, note=""):
        rows.append({"item": item, "status": status, "note": note})

    secure_enabled = False
    for p in test.findall("protocol"):
        if p.get("enabled") != "1":
            continue
        typ, ver = p.get("type", ""), p.get("version", "")
        label = f"SSLv{ver}" if typ == "ssl" else f"TLS {ver}"
        if typ == "ssl":
            add(label, "bad", "broken protocol (POODLE/DROWN) — disable it")
        elif ver in ("1.0", "1.1"):
            add(label, "weak", "deprecated (PCI DSS / all major browsers) — disable, keep 1.2+")
        else:
            add(label, "ok")
            secure_enabled = True
    if not secure_enabled:
        add("Protocols", "bad", "neither TLS 1.2 nor 1.3 is enabled")

    fb = test.find("fallback")
    if fb is not None:
        add("TLS_FALLBACK_SCSV", "ok" if fb.get("supported") == "1" else "weak",
            "" if fb.get("supported") == "1" else "not supported — protocol downgrade (POODLE-style) isn't blocked")

    rn = test.find("renegotiation")
    if rn is not None:
        add("Secure renegotiation", "ok" if rn.get("secure") == "1" else "bad",
            "" if rn.get("secure") == "1" else "insecure renegotiation (CVE-2009-3555) — MITM can inject data")

    cm = test.find("compression")
    if cm is not None:
        add("TLS compression", "bad" if cm.get("supported") == "1" else "ok",
            "enabled — CRIME can recover secrets from compressed traffic" if cm.get("supported") == "1" else "")

    hb = test.findall("heartbleed")
    if hb:
        vuln = [h.get("sslversion", "") for h in hb if h.get("vulnerable") == "1"]
        add("Heartbleed", "bad" if vuln else "ok",
            f"CVE-2014-0160 on {', '.join(vuln)} — patch OpenSSL now" if vuln else "")

    cert = test.find("certificate")
    if cert is not None:
        sig = (cert.findtext("signature-algorithm") or "").strip()
        if sig:
            weak_sig = re.search(r"sha1|md5", sig, re.I)
            add("Signature algorithm", "bad" if weak_sig else "ok",
                f"{sig} is collision-prone — browsers reject it" if weak_sig else "")
        pk = cert.find("pk")
        if pk is not None:
            try:
                bits = int(pk.get("bits", "0"))
            except ValueError:
                bits = 0
            typ = (pk.get("type") or "").upper()
            if typ == "RSA" and 0 < bits < 2048:
                add("Key size", "bad", f"{typ} {bits}-bit — recommend ≥2048-bit RSA or ECDSA")
            elif bits:
                add("Key size", "ok")
        if (cert.findtext("self-signed") or "").strip().lower() == "true":
            add("Self-signed", "weak", "untrusted by default in every browser")
        not_after = cert.findtext("not-valid-after")
        if not_after:
            dt = _parse_cert_date(not_after)
            if dt:
                days = (dt - datetime.now(timezone.utc)).days
                if days < 0:
                    add("Expiry", "bad", f"expired {-days}d ago ({not_after.strip()})")
                elif days < 30:
                    add("Expiry", "weak", f"expires in {days}d ({not_after.strip()})")
                else:
                    add("Expiry", "ok", f"valid for {days}d")
        if host:
            names = [cert.findtext("subject", "").split("CN=")[-1].strip()]
            names += [(a.text or "").split(":", 1)[-1].strip() for a in cert.findall("altnames/altname")]
            names = list(dict.fromkeys(n for n in names if n))
            bare_host = host.split(":")[0]
            if names and not _hostname_matches(bare_host, names):
                add("Hostname match", "weak", f"cert covers {', '.join(names)}, not {bare_host} — browsers will warn")

    rows.sort(key=lambda r: TLS_WEIGHT.get(r["status"], 9))
    return rows


def write_tls_report(txt_path, rows):
    if not rows:
        return
    lines = [
        "",
        "## TLS/SSL Configuration",
        "",
        "| Item | Status | Note |",
        "|------|--------|------|",
    ]
    for r in rows:
        lines.append(f"| {r['item']} | {r['status']} | {r['note'].replace('|', chr(92) + '|')} |")
    with open(txt_path, "a") as f:
        f.write("\n".join(lines) + "\n")


IIS_CONFIG_DEFAULTS = {  # every key must exist in the jar's config xml
    "debug": "false", "saveoutput": "false",
    "outputfile": "iis_shortname_scanner_logfile.txt", "hasslefree": "false",
    "useragent": "Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US) AppleWebKit/534.10 "
                 "(KHTML, like Gecko) Chrome/8.0.552.215 Safari/534.10",
    "cookies": "IIS_ShortName_Scanner=1", "headersdelimiter": "@@",
    "headers": "X-Forwarded-For: 127.0.0.1@@X-Originating-IP: 127.0.0.1@@X-Cluster-Client-Ip: 127.0.0.1",
    "urlsuffix": "?aspxerrorpath=/&aspxerrorpath=/",
    "inscopecharacters": "ETAONRISHDLFCMUGYPWBVKJXQZ0123456789!#$%&'()-@^_`{}~",
    "maxconnectiontimeout": "20000", "maxretrytimes": "10",
    "proxyservername": "", "proxyserverport": "0", "maxdelayaftereachrequest": "0",
    "magicfinalpartdelimiter": ",",
    "magicfinalpartlist": "\\a.asp,/a.asp,\\a.aspx,/a.aspx,/a.shtml,/a.asmx,/a.ashx,/a.config,/a.php,/a.jpg,/a.xxx",
    "questionmarksymbol": "?", "asterisksymbol": "*", "magicfilename": "*~1*", "magicfileextension": "*",
    "requestmethoddelimiter": ",", "requestmethod": "OPTIONS,GET,POST,HEAD,TRACE,TRACK,DEBUG",
    "acceptabledifferencelengthbetweenresponses": "10", "ignoreheaderlevel": "2", "ignorebodylevel": "1",
    "namestartswith": "", "extstartswith": "", "maxnumericalpart": "4", "forcenumericalpart": "1",
    "showactualnames": "1", "useprovidedurlwithoutchange": "0", "performurlencoding": "1",
    "minvulnerablecheckrepeat": "3",
}


def write_iis_config(path, headers=None, proxy=None, delay_ms=0, user_agent=None):
    """Java-properties XML config for the jar, with session headers/proxy applied."""
    cfg = dict(IIS_CONFIG_DEFAULTS)
    if delay_ms:  # pause after every request (milliseconds)
        cfg["maxdelayaftereachrequest"] = str(delay_ms)
    if user_agent:
        cfg["useragent"] = user_agent
    extra = []
    for h in headers or []:
        name, value = h.split(": ", 1)
        if name.lower() == "cookie":
            cfg["cookies"] = value
        else:
            extra.append(h)
    if extra:
        cfg["headers"] = cfg["headersdelimiter"].join([cfg["headers"]] + extra)
    if proxy:  # the jar only speaks to HTTP proxies (checked in main)
        u = urllib.parse.urlparse(proxy)
        cfg["proxyservername"], cfg["proxyserverport"] = u.hostname, str(u.port)
    lines = ['<?xml version="1.0" encoding="UTF-8" standalone="no"?>',
             '<!DOCTYPE properties SYSTEM "http://java.sun.com/dtd/properties.dtd">',
             "<properties>"]
    lines += [f'<entry key="{k}">{xml_escape(v)}</entry>' for k, v in cfg.items()]
    lines.append("</properties>")
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_iis_output(text):
    """IIS scanner output → {result, vulnerable, items, http_method, suffix, warnings, extra}."""
    info = {"result": "", "vulnerable": False, "items": [],
            "http_method": "", "suffix": "", "warnings": [], "extra": []}
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"\|_ Result:\s*(.*)", line)
        if m:
            info["result"] = m.group(1).strip()
            info["vulnerable"] = info["result"].lower().startswith("vulnerable")
            continue
        m = re.match(r"\|_ Used HTTP method:\s*(.*)", line)
        if m:
            info["http_method"] = m.group(1).strip()
            continue
        m = re.match(r"\|_ Suffix \(magic part\):\s*(.*)", line)
        if m:
            info["suffix"] = m.group(1).strip()
            continue
        low = line.lower()
        if "identified director" in low:
            section = "dir"
            continue
        if "identified file" in low:
            section = "file"
            continue
        if low.rstrip(":") == "warning(s)":
            section = "warn"
            continue
        if re.match(r"\|_ Extra information:?\s*$", line, re.I):
            section = "extra"
            continue
        m = re.match(r"\|_ Actual file name\s*=\s*(.*)", line)
        if m and info["items"]:
            info["items"][-1]["actual"] = m.group(1).strip()
            continue
        if raw.startswith("|_"):  # new top-level field/section ends the item/warning/extra list
            section = None
        elif section and line.startswith("|_"):
            item = line[2:].strip()
            if section in ("dir", "file"):
                if "~" in item and ":" not in item:
                    info["items"].append({"kind": section, "name": item, "actual": ""})
            elif section == "warn":
                info["warnings"].append(item)
            elif section == "extra":
                info["extra"].append(item)
    return info


def apply_iis(st, text):
    info = parse_iis_output(text)
    st.rows = info["items"]
    st.count = len(info["items"])
    st.iis_info = info
    dirs = sum(1 for r in st.rows if r["kind"] == "dir")
    if info["vulnerable"]:
        st.detail = f"vulnerable · {dirs} dirs, {st.count - dirs} files"
    elif info["result"]:
        st.detail = "not vulnerable / nothing found"
    return info


def http_proxy_for_tool(proxy, url):
    """→ (proxy URL for a tool that only speaks HTTP proxies, bridge or None).

    An HTTP(S) proxy is used as is. A SOCKS5 proxy gets a local HTTP proxy in front
    of it (the bridge — stop() it when done). Raises OSError if the proxy can't
    reach the target, so the scan fails early with a readable reason."""
    if proxy and urllib.parse.urlparse(proxy).scheme.startswith("socks"):
        host, port = url_host_port(url)
        check_proxy_route(proxy, host, port)
        bridge = HttpBridge(proxy).start()
        return f"http://127.0.0.1:{bridge.listen_port}", bridge
    return proxy, None


def run_iis(url, scans_dir, jar, proxy=None, headers=None, user_agent=None):
    """IIS short name (8.3) scanner via the bundled java jar."""
    st = STATE["iis"]
    txt = scans_dir / "iis.txt"
    fd, cfg_path = tempfile.mkstemp(prefix="iis_cfg_", suffix=".xml")  # 0600; holds the session
    os.close(fd)
    bridge = None
    try:
        try:  # the jar only speaks HTTP proxies → SOCKS5 goes through the local bridge
            jar_proxy, bridge = http_proxy_for_tool(proxy, url)
        except OSError as e:
            st.status, st.last = "failed", f"--proxy: {e}"
            st.started = st.finished = time.time()
            return
        write_iis_config(cfg_path, headers, jar_proxy, safe_delay_ms() if SAFE_RATE else 0, user_agent)
        threads = "0" if SAFE_RATE else str(IIS_THREADS)  # 0 = single-threaded
        cmd = ["java", "-jar", str(jar), "0", threads, url + "/", cfg_path]
        st.last = "checking for IIS 8.3 short name disclosure…"
        rc = spawn(st, cmd, log_path=txt, line_filter=lambda l: l.strip() != "")
        if rc == 0 and txt.is_file():
            apply_iis(st, txt.read_text(errors="replace"))
    finally:
        if bridge:
            bridge.stop()
        try:
            os.unlink(cfg_path)
        except OSError:
            pass


NIKTO_FINDING_RE = re.compile(r"^\+ (?:\[(\d+)\]\s+)?(\S+?): (.+)$")
NIKTO_SEE_RE = re.compile(r"\s*See:\s*(\S+)\s*$")
NIKTO_META = {"Server", "Platform", "ERROR"}  # "+ Server: …" style lines are not findings


def parse_nikto_line(line):
    """'+ [013587] /: Suggested header missing… See: https://…' → {id, where, msg, ref} | None."""
    m = NIKTO_FINDING_RE.match(line.strip())
    if not m:
        return None
    tid, where, msg = m.groups()
    if where in NIKTO_META:
        return None
    # older nikto prints no [id]: accept "/path: …" and "OPTIONS: …" style lines only
    if tid is None and not (where.startswith("/") or re.fullmatch(r"[A-Z]{3,8}", where)):
        return None
    ref = ""
    s = NIKTO_SEE_RE.search(msg)
    if s:
        ref, msg = s.group(1), msg[:s.start()]
    return {"id": tid or "", "where": where, "msg": msg.strip(), "ref": ref}


def parse_nikto_text(text):
    """Whole nikto stdout → {rows, fail, requests, errors, complete, notes}.

    nikto exits 0 even when it could not scan, so failures are read from the text:
    a '+ [FAIL] …' line, an 'ERROR: …' line (e.g. missing perl module), or no
    '+ N host(s) tested' closing line."""
    out = {"rows": [], "fail": "", "requests": None, "errors": None, "complete": False, "notes": []}
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^\+ \[FAIL\]\s*(.*)$", line)
        if m:
            out["fail"] = m.group(1).strip() or "nikto reported a failure"
            continue
        if line.startswith("ERROR:"):  # printed before testing starts, e.g. missing perl module
            out["fail"] = out["fail"] or line[len("ERROR:"):].strip()
            continue
        if line.startswith("+ ERROR:"):
            out["notes"].append(line[len("+ ERROR:"):].strip())
            continue
        m = re.match(r"^\+ (\d+) requests?: (\d+) errors?", line)
        if m:
            out["requests"], out["errors"] = int(m.group(1)), int(m.group(2))
            continue
        if re.match(r"^\+ \d+ host\(s\) tested", line):
            out["complete"] = True
            continue
        row = parse_nikto_line(line)
        if row:
            out["rows"].append(row)
    return out


def parse_nikto_json(path):
    """Findings from nikto's own -Format json report — the authoritative source.

    The live, per-line counter above watches stdout as nikto streams it, but
    long findings nikto wraps across lines (and other stdout formatting
    quirks) can make a regex re-parse of the full captured text disagree with
    that live tally. nikto.json doesn't have that problem, so once the scan
    is done this is what st.rows is actually built from.

    Returns None (not []) when the file is missing/unreadable/corrupt, so the
    caller can fall back to the text parse — a genuinely empty findings list
    from a clean parse is kept as [], not treated as "parsing failed"."""
    if not path or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(errors="replace"))
    except json.JSONDecodeError:
        return None
    hosts = data if isinstance(data, list) else [data]
    rows = []
    for h in hosts:
        if not isinstance(h, dict):
            continue
        for v in h.get("vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            msg = str(v.get("msg", "")).strip()
            ref = ""
            m = NIKTO_SEE_RE.search(msg)
            if m:
                ref, msg = m.group(1), msg[:m.start()]
            rows.append({
                "id": str(v.get("id") or "").strip(),
                "where": str(v.get("url") or v.get("uri") or v.get("path") or "/").strip(),
                "msg": msg,
                "ref": ref,
            })
    return rows


def apply_nikto(st, text, json_path=None):
    info = parse_nikto_text(text)
    json_rows = parse_nikto_json(json_path)
    st.rows = info["rows"] if json_rows is None else json_rows
    st.count = len(st.rows)
    bits = []
    if info["requests"] is not None:
        bits.append(f"{info['requests']} requests")
    if info["errors"]:
        bits.append(f"{info['errors']} errors")
    if any("limit" in n.lower() for n in info["notes"]):
        bits.append("stopped early (error limit)")
    st.detail = " · ".join(bits)
    return info


def nikto_display(line):
    """Dashboard line: '+ [013587] /: Missing header… See: …' → '/: Missing header…'."""
    row = parse_nikto_line(line)
    if row:
        return f"{row['where']}: {row['msg']}"
    return re.sub(r"^\+\s*(\[\d+\]\s*)?", "", line.strip())


def run_nikto(url, scans_dir, cmd_prefix, proxy=None, headers=None, user_agent=None, iserver=None):
    """Nikto web server scanner (perl) → nikto.txt (stdout) + nikto.json."""
    st = STATE["nikto"]
    txt, js = scans_dir / "nikto.txt", scans_dir / "nikto.json"
    js.unlink(missing_ok=True)  # nikto appends to an existing report file
    bridge = None
    try:
        try:  # nikto speaks HTTP proxies (with login) → SOCKS5 goes through the local bridge
            tool_proxy, bridge = http_proxy_for_tool(proxy, url)
        except OSError as e:
            st.status, st.last = "failed", f"--proxy: {e}"
            st.started = st.finished = time.time()
            return
        cmd = [
            *cmd_prefix, "-h", url,
            "-nocheck", "-ask", "no", "-nointeractive",  # no update check / telemetry prompt / key reading
            "-o", str(js), "-Format", "json",
            *(["-useproxy", tool_proxy] if tool_proxy else []),
            *[a for h in with_user_agent(headers, user_agent) for a in ("-Add-header", h)],
            # nikto has no interactsh/OOB support of its own: this just plants the
            # interactsh host in a header some apps fetch/redirect from (blind SSRF
            # canary) — watch your own interactsh server for a callback, nikto won't
            *(["-Add-header", f"X-Forwarded-Host: {iserver}"] if iserver else []),
            *nikto_args(),
        ]
        st.last = "running nikto tests…"
        rc = spawn(
            st, cmd, log_path=txt,
            line_filter=lambda l: l.startswith(("+", "ERROR")),  # drop perl warnings / banner noise
            counter=lambda l: parse_nikto_line(l) is not None,
            display=nikto_display,
        )
        if rc == 127:  # could not start perl / nikto at all
            return
        text = txt.read_text(errors="replace") if txt.is_file() else ""
        info = apply_nikto(st, text, js)
        if rc != 0 or info["fail"] or not info["complete"]:
            st.status = "failed"
            st.last = info["fail"] or (f"nikto exited with code {rc}" if rc else
                                       "nikto ended without a result — see nikto.txt")
    finally:
        if bridge:
            bridge.stop()


def fetch_with_headers(url, proxy, headers, user_agent=None):
    """secheaders.fetch + session headers, even if fetch() has no headers param.

    If fetch() accepts `headers` it is passed directly; otherwise the headers
    are injected into every request that secheaders' `requests` sends."""
    headers = with_user_agent(headers, user_agent)
    if not headers:
        return secheaders.fetch(url, proxy=proxy)
    hdrs = dict(h.split(": ", 1) for h in headers)
    try:
        native = "headers" in inspect.signature(secheaders.fetch).parameters
    except (TypeError, ValueError):
        native = False
    if native:
        return secheaders.fetch(url, proxy=proxy, headers=hdrs)
    Session = secheaders.requests.sessions.Session
    orig = Session.request

    def patched(self, *args, **kw):
        merged = dict(kw.get("headers") or {})
        merged.update(hdrs)  # the user's session wins over defaults
        kw["headers"] = merged
        return orig(self, *args, **kw)

    Session.request = patched
    try:
        return secheaders.fetch(url, proxy=proxy)
    finally:
        Session.request = orig


def run_header(url, scans_dir, proxy=None, headers=None, user_agent=None):
    """Fetch url with requests and grade response headers against OWASP."""
    st = STATE["header"]
    st.status, st.started, st.ready = "running", time.time(), False
    st.last = f"GET {url}" + (" via " + proxy.split("://", 1)[-1] if proxy else "")
    try:
        result = fetch_with_headers(url, proxy, headers, user_agent)
        st.lines.append(f"{result['http_version']} {result['status']} {result['reason']}")
        rows = secheaders.analyze(result)
        secheaders.write_report(scans_dir / "headers.txt", scans_dir / "headers.json", result, rows)
        st.rows = rows
        st.count = secheaders.issue_count(rows)
        st.detail = secheaders.summary(rows)
        st.status = "done"
    except Exception as e:
        st.status, st.last = "failed", f"{type(e).__name__}: {e}"
    finally:
        st.finished = time.time()
        st.ready = True


STATUS_RENDER = {  # icon, theme key, label
    "queued": ("◌", "faint", "QUEUED"),
    "running": (None, "accent", "RUNNING"),
    "done": ("✔", "ok", "DONE"),
    "failed": ("✖", "err", "FAILED"),
    "skipped": ("─", "faint", "SKIPPED"),
}

COUNT_LABEL = {"ffuf": "hits", "sslscan": "ciphers", "nuclei": "findings", "nikto": "findings",
               "header": "issues", "iis": "items"}


def fmt_elapsed(sec):
    m, s = divmod(int(sec), 60)
    return f"{m:02d}:{s:02d}"


def render_dashboard(url, scan_type, scans_dir, start, proxy=None):
    table = Table(box=None, pad_edge=False, expand=True)
    table.add_column("", width=2, no_wrap=True)
    table.add_column("tool", style=T["tool"], no_wrap=True)
    table.add_column("status", no_wrap=True)
    table.add_column("elapsed", style=T["accent"], no_wrap=True, justify="right")
    table.add_column("stat", no_wrap=True)
    table.add_column("output", ratio=1, min_width=30, no_wrap=True, overflow="ellipsis")

    for name in SCANNERS:
        st = STATE[name]
        icon, color_key, label = STATUS_RENDER[st.status]
        color = T[color_key]
        icon_cell = st.spinner if icon is None else Text(icon, style=color)
        stat_cell = Text(
            f"{COUNT_LABEL[name]} {st.count}",
            style=T["stat"] if st.count else T["faint"],
        )
        # once finished, show the post-run detail (e.g. cipher severities) in output col
        content = st.detail if st.detail else st.last
        last = Text(content, style=T["path"] if st.detail else T["text"],
                    overflow="ellipsis", no_wrap=True)
        table.add_row(
            icon_cell, name, Text(label, style=color),
            fmt_elapsed(st.elapsed), stat_cell, last,
        )

    done = sum(1 for s in STATE.values() if s.status in ("done", "failed", "skipped"))
    footer = Text(
        f"tasks {done}/{len(SCANNERS)} · elapsed {fmt_elapsed(time.time() - start)} · logs {scans_dir}/",
        style=T["dim"],
    )
    return Panel(
        Group(table, Text("")),
        title=(f"[bold {T['accent']}]ESSENTIALSEC[/] [{T['title']}]▸ {url} · {scan_type}"
               + (f" · safe {SAFE_RATE} rps" if SAFE_RATE else "")
               + (f" · via {proxy.split('://', 1)[-1]}[/]" if proxy else "[/]")),
        subtitle=footer,
        border_style=T["dim"],
        padding=(0, 1),
    )


def _http_style(code):
    try:
        c = int(code)
    except ValueError:
        return T["faint"]
    if c < 300:
        return T["http"]["2xx"]
    if c < 400:
        return T["http"]["3xx"]
    if c < 500:
        return T["http"]["4xx"]
    return T["http"]["5xx"]


def _result_panel(title, renderable, subtitle=None, url=None):
    if url:
        title = f"{title} ▸ {url}"
    return Panel(
        renderable,
        title=f"[bold {T['accent']}]{title}[/]",
        subtitle=f"[{T['dim']}]{subtitle}[/]" if subtitle else None,
        border_style=T["dim"],
        style=T["result_bg"],
        padding=(0, 1),
    )


def parse_ffuf_report(report):
    """Parse ffuf md report → [{path,status,size,words,duration}]."""
    rows = []
    if not report.is_file():
        return rows
    for line in report.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("|") or "| FUZZ |" in line or ":-" in line:
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) >= 10:
            rows.append({
                "path": cells[0], "status": cells[4], "size": cells[5],
                "words": cells[6], "duration": cells[9], "redirect": cells[2],
            })
    return rows


def resolve_ffuf_redirects(rows, base_url, proxy=None, headers=None, user_agent=None, limit=25):
    """For ffuf hits with a Location header, fetch it once and record the status reached.

    ffuf only shows the redirect's own 3xx line, not where it actually leads —
    this follows each distinct Location once (capped at `limit`) and records
    the final status, so a 302 that lands on a 200 doesn't look like a dead end."""
    if secheaders.requests is None:
        return {}
    targets, seen = [], set()
    for r in rows:
        loc = (r.get("redirect") or "").strip()
        if loc and loc not in seen:
            seen.add(loc)
            targets.append(loc)
    out = {}
    hdrs = with_user_agent(headers, user_agent)
    for loc in targets[:limit]:
        full = urllib.parse.urljoin(base_url + "/", loc)
        try:
            snap = fetch_with_headers(full, proxy, hdrs)
            out[loc] = str(snap["status"])
        except Exception:
            out[loc] = ""
    return out


def parse_nuclei_lines(lines):
    """Parse nuclei finding lines → [{tmpl,sev,at}]."""
    rows = []
    pat = re.compile(r"^\[([^\]]+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*(.*)")
    for line in lines:
        m = pat.match(line.strip())
        if m:
            rows.append({"tmpl": m.group(1), "sev": m.group(3), "at": m.group(4).strip()})
    return rows


def ffuf_result(st, scans_dir, limit=15, url=None):
    """Completion table for ffuf — parses the md report for full result data."""
    rows = parse_ffuf_report(scans_dir / "ffuf.txt")
    if not rows:
        return _result_panel("ffuf ▸ directory discovery",
                             Text("no hits", style=T["faint"]), url=url)
    redirects = {}
    rf = scans_dir / "ffuf_redirects.json"
    if rf.is_file():
        try:
            redirects = json.loads(rf.read_text())
        except json.JSONDecodeError:
            pass
    t = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
    t.add_column("path", ratio=1, no_wrap=True, overflow="ellipsis")
    t.add_column("status", justify="right", no_wrap=True)
    t.add_column("redirect", style=T["path"], no_wrap=True, overflow="ellipsis", max_width=28)
    t.add_column("size", justify="right", style=T["text"], no_wrap=True)
    t.add_column("words", justify="right", style=T["text"], no_wrap=True)
    t.add_column("duration", justify="right", style=T["text"], no_wrap=True)
    for r in rows[:limit]:
        loc = (r.get("redirect") or "").strip()
        if loc:
            resolved = redirects.get(loc)
            label = f"→ {loc}" + (f" ({resolved})" if resolved else " (?)")
            redirect_cell = Text(label, style=_http_style(resolved) if resolved else T["faint"])
        else:
            redirect_cell = Text("—", style=T["faint"])
        t.add_row(
            Text(r["path"], style=T["path"]),
            Text(r["status"], style=_http_style(r["status"])),
            redirect_cell,
            r["size"], r["words"], r["duration"],
        )
    sub = f"{len(rows)} hits" + (f" · showing {limit}" if len(rows) > limit else "")
    return _result_panel("ffuf ▸ directory discovery", t, sub, url=url)


def nuclei_result(st, scans_dir=None, limit=15, url=None):
    """Completion table for nuclei — parses finding lines from stdout."""
    rows = parse_nuclei_lines(st.lines)
    if not rows:
        return _result_panel("nuclei ▸ findings",
                             Text("no findings", style=T["faint"]), url=url)
    t = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
    t.add_column("severity", no_wrap=True)
    t.add_column("template", style=T["path"], no_wrap=True, overflow="ellipsis", max_width=36)
    t.add_column("matched at", ratio=1, style=T["text"], no_wrap=True, overflow="ellipsis")
    for r in rows[:limit]:
        t.add_row(
            Text(r["sev"], style=T["sev"].get(r["sev"], T["faint"])),
            r["tmpl"], r["at"],
        )
    sub = f"{len(rows)} findings" + (f" · showing {limit}" if len(rows) > limit else "")
    return _result_panel("nuclei ▸ findings", t, sub, url=url)


def sslscan_result(st, scans_dir=None, url=None):
    """Completion table for sslscan — TLS/SSL configuration + cipher analysis."""
    if not st.rows and not st.tls_rows:
        return _result_panel("sslscan ▸ TLS/SSL analysis",
                             Text("no results analyzed", style=T["faint"]), url=url)
    panels = []
    if st.tls_rows:
        tt = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
        tt.add_column("item", no_wrap=True)
        tt.add_column("status", no_wrap=True)
        tt.add_column("note", ratio=1, style=T["text"], overflow="fold")
        for r in st.tls_rows:
            if r["status"] == "ok" and not r["note"]:
                continue  # keep the panel focused on what needs attention
            tt.add_row(r["item"], Text(r["status"], style=T["hdr"].get(r["status"], T["faint"])), r["note"])
        if tt.row_count:
            panels.append(tt)
    if st.rows:
        t = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
        t.add_column("cipher", ratio=1, no_wrap=True, overflow="ellipsis")
        t.add_column("tls", style=T["text"], no_wrap=True)
        t.add_column("bits", justify="right", style=T["text"], no_wrap=True)
        t.add_column("security", no_wrap=True)
        for r in st.rows:
            name = r["name"] + (" ★" if r["preferred"] else "")
            if r["iana"]:
                cipher_cell = Text(
                    name, overflow="ellipsis",
                    style=Style(color=T["path"], link=f"{CIPHER_PAGE}{r['iana']}"),
                )
            else:
                cipher_cell = Text(name, style=T["path"], overflow="ellipsis")
            t.add_row(
                cipher_cell, r["version"], r["bits"],
                Text(r["security"], style=T["sec"].get(r["security"], T["faint"])),
            )
        panels.append(t)
    sub = f"{st.detail} · ★ = preferred" if st.detail else None
    return _result_panel("sslscan ▸ TLS/SSL analysis", Group(*panels) if panels else Text("nothing to flag", style=T["faint"]), sub, url=url)


def header_result(st, scans_dir=None, url=None):
    """Completion table for header — OWASP secure headers analysis."""
    if not st.rows:
        return _result_panel("header ▸ owasp secure headers",
                             Text("no headers analyzed", style=T["faint"]), url=url)
    t = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
    t.add_column("header", no_wrap=True, overflow="ellipsis", max_width=34)
    t.add_column("status", no_wrap=True)
    t.add_column("value", ratio=1, style=T["text"], no_wrap=True, overflow="ellipsis", max_width=36)
    t.add_column("note", ratio=2, style=T["text"], overflow="fold")
    for r in st.rows:
        if r["status"] in ("ok", "info") and not r["note"]:
            continue  # keep the panel focused on what needs attention
        t.add_row(
            Text(r["header"], overflow="ellipsis",
                 style=Style(color=T["path"],
                             link=secheaders.owasp_link(r["header"].split(" ")[0]))),
            Text(r["status"], style=T["hdr"].get(r["status"], T["faint"])),
            r["value"], r["note"],
        )
    ok = sum(1 for r in st.rows if r["status"] == "ok")
    if t.row_count == 0:
        t = Text(f"all {ok} checked headers follow OWASP best practice", style=T["ok"])
    return _result_panel("header ▸ owasp secure headers", t, f"{st.detail} · {ok} ok hidden", url=url)


def iis_result(st, scans_dir=None, url=None):
    """Completion table for the IIS short name scanner — full detail, nikto-style."""
    title = "iis ▸ short name (8.3) scanner"
    info = st.iis_info or {}
    if not st.rows and not info.get("result"):
        msg = st.detail or "no result"
        return _result_panel(title, Text(msg, style=T["ok"] if "not vulnerable" in msg else T["faint"]), url=url)

    parts = []
    if info.get("result"):
        style = f"bold {T['err']}" if info.get("vulnerable") else f"bold {T['ok']}"
        parts.append(Text(f"Result: {info['result']}", style=style))
    if info.get("http_method"):
        parts.append(Text(f"Used HTTP method: {info['http_method']}", style=T["text"]))
    if info.get("suffix"):
        parts.append(Text(f"Suffix (magic part): {info['suffix']}", style=T["text"]))

    if st.rows:
        t = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
        t.add_column("type", no_wrap=True, style=T["text"])
        t.add_column("short name", ratio=1, no_wrap=True, overflow="ellipsis", style=T["path"])
        t.add_column("actual name", ratio=1, no_wrap=True, overflow="ellipsis", style=T["text"])
        for r in st.rows:
            t.add_row("dir" if r["kind"] == "dir" else "file", r["name"], r["actual"] or "-")
        parts.append(t)

    if info.get("warnings"):
        parts.append(Text("Warning(s):", style=f"bold {T['hdr']['weak']}"))
        for w in info["warnings"]:
            parts.append(Text(f"  · {w}", style=T["hdr"]["weak"]))

    if info.get("extra"):
        parts.append(Text("Extra information:", style=T["faint"]))
        for e in info["extra"]:
            parts.append(Text(f"  · {e}", style=T["faint"]))

    return _result_panel(title, Group(*parts) if parts else Text("no result", style=T["faint"]), st.detail, url=url)


def nikto_result(st, scans_dir=None, limit=15, url=None):
    """Completion table for nikto — findings parsed from its stdout."""
    title = "nikto ▸ web server scan"
    if st.status == "failed":
        return _result_panel(title, Text(st.last or "nikto failed — see nikto.txt", style=T["err"]), url=url)
    if not st.rows:
        return _result_panel(title, Text("no findings", style=T["faint"]), st.detail or None, url=url)
    t = Table(box=box.SIMPLE_HEAD, expand=True, header_style=f"bold {T['accent']}")
    t.add_column("id", style=T["faint"], no_wrap=True)
    t.add_column("where", style=T["path"], no_wrap=True, overflow="ellipsis", max_width=30)
    t.add_column("finding", ratio=1, no_wrap=True, overflow="ellipsis")
    for r in st.rows[:limit]:
        msg_style = Style(color=T["text"], link=r["ref"]) if r["ref"] else T["text"]
        t.add_row(r["id"] or "-", r["where"], Text(r["msg"], style=msg_style, no_wrap=True, overflow="ellipsis"))
    sub = f"{len(st.rows)} findings" + (f" · showing {limit} · all in nikto.txt" if len(st.rows) > limit else "")
    if st.detail:
        sub += f" · {st.detail}"
    return _result_panel(title, t, sub, url=url)


RESULT_BUILDERS = {
    "ffuf": ffuf_result,
    "sslscan": sslscan_result,
    "nuclei": nuclei_result,
    "nikto": nikto_result,
    "header": header_result,
    "iis": iis_result,
}


def flush_completed(live, scans_dir, printed, url=None):
    """Print each tool's result block above the live dashboard, once."""
    for name in SCANNERS:
        st = STATE[name]
        if name in printed or st.status == "skipped" or not st.ready:
            continue
        if st.status not in ("done", "failed"):
            continue
        printed.add(name)
        if st.status == "failed":
            live.console.print(_result_panel(
                f"{name} ▸ failed",
                Text(st.last or "no output", style=T["err"]),
                url=url,
            ))
            live.console.print()
            continue
        try:
            block = RESULT_BUILDERS[name](st, scans_dir, url=url)
        except Exception:
            block = None
        if block is not None:
            live.console.print(block)
            live.console.print()


def print_summary(scans_dir):
    bad = [n for n, s in STATE.items() if s.status == "failed"]
    lines = []
    for name in SCANNERS:
        st = STATE[name]
        if st.status == "done":
            mark = f"[{T['ok']}]✔[/]"
        elif st.status == "failed":
            mark = f"[{T['err']}]✖[/]"
        else:
            mark = f"[{T['faint']}]─[/]"
        info = f"{COUNT_LABEL[name]} {st.count}"
        if st.detail:
            info += f" · {st.detail}"
        lines.append(f"{mark} [bold]{name:<8}[/] {info}")
    console.print(Panel(
        "\n".join(lines),
        title=f"[bold {T['accent']}]scan complete[/]",
        subtitle=f"[{T['dim']}]{scans_dir}/[/]",
        border_style=T["dim"],
        padding=(0, 1),
    ))
    if bad:
        console.print(f"[{T['err']}]failed tools:[/] {', '.join(bad)}  (see logs above)")


def load_cached(scans_dir, meta):
    """Populate STATE from a previous finished scan's files."""
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(meta.get("finished_at", 0)))
    for name in SCANNERS:
        st = STATE[name]
        st.status = "done"
        st.started = st.finished = meta.get("finished_at")
    ff = STATE["ffuf"]
    ff.rows = parse_ffuf_report(scans_dir / "ffuf.txt")
    ff.count = len(ff.rows)
    nu = STATE["nuclei"]
    nuc_file = scans_dir / "nuclei.txt"
    if nuc_file.is_file():
        nu.lines.extend(nuc_file.read_text(errors="replace").splitlines())
    nu.count = len(parse_nuclei_lines(nu.lines))
    ss = STATE["sslscan"]
    xml = scans_dir / "sslscan.xml"
    if xml.is_file() and xml.stat().st_size:
        res = cipher_rows(xml)
        if res:
            ss.rows = res["rows"]
            ss.count = len(res["rows"])
            ss.detail = " ".join(f"{k}:{v}" for k, v in sorted(res["stats"].items()))
        ss.tls_rows = analyze_ssltest(xml, urllib.parse.urlparse(meta.get("target", "")).hostname or "")
    hd = STATE["header"]
    hjson = scans_dir / "headers.json"
    if hjson.is_file():
        try:
            hd.rows = secheaders.analyze(json.loads(hjson.read_text()))
            hd.count = secheaders.issue_count(hd.rows)
            hd.detail = secheaders.summary(hd.rows)
        except (json.JSONDecodeError, KeyError):
            pass
    iis_file = scans_dir / "iis.txt"
    if iis_file.is_file():
        apply_iis(STATE["iis"], iis_file.read_text(errors="replace"))
    else:
        STATE["iis"].status = "skipped"  # cached from a run without the IIS scan
    nikto_file = scans_dir / "nikto.txt"
    if nikto_file.is_file():
        info = apply_nikto(STATE["nikto"], nikto_file.read_text(errors="replace"), scans_dir / "nikto.json")
        if info["fail"] or not info["complete"]:
            STATE["nikto"].status = "failed"
            STATE["nikto"].last = info["fail"] or "nikto ended without a result — see nikto.txt"
    else:
        STATE["nikto"].status = "skipped"  # cached from a run without nikto
    return when


def show_cached(scans_dir, meta, url, scan_type):
    when = load_cached(scans_dir, meta)
    print_banner()
    console.print(_result_panel(
        "cached result",
        Text(f"previous {scan_type} scan · {when} · use --rescan to run again",
             style=T["text"]),
    ))
    console.print()
    for name in SCANNERS:
        st = STATE[name]
        if st.status == "skipped":
            continue
        try:
            block = RESULT_BUILDERS[name](st, scans_dir, url=url)
        except Exception:
            block = None
        if block is not None:
            console.print(block)
            console.print()
    print_summary(scans_dir)


def meta_is_complete(meta):
    """True if every scanner in a cached run actually finished — none skipped
    (missing binary, no --iserver, --only/--skip, ...) or failed. Only a cache
    this clean is reused loosely (ignoring --wordlist/--iserver on replay)."""
    tools = meta.get("tools") or {}
    return bool(tools) and all(tools.get(n) == "done" for n in SCANNERS)


def write_meta(scans_dir, url, scan_type, wordlist, proxy=None, headers=None,
               random_agent=False, iserver=None, only=None, skip=None):
    meta = {
        "target": url,
        "type": scan_type,
        "wordlist": str(wordlist),
        "proxy": proxy or "",
        "auth": headers_fingerprint(headers),
        "safe": SAFE_RATE,
        "random_agent": bool(random_agent),
        "iserver": iserver or "",
        "only": ",".join(only or []),
        "skip": ",".join(skip or []),
        "finished_at": time.time(),
        "tools": {n: s.status for n, s in STATE.items()},
    }
    (scans_dir / "meta.json").write_text(json.dumps(meta, indent=1))


def _sigterm(*_):
    raise KeyboardInterrupt


def _map_wsl_path(p):
    """Absolute Windows path → (wsl path, distro | None)."""
    m = re.match(r"^\\\\(?:wsl\.localhost|wsl\$)\\([^\\]+)(\\.*)?$", p, re.IGNORECASE)
    if m:  # \\wsl.localhost\<distro>\home\... → /home/...
        return (m.group(2) or "\\").replace("\\", "/"), m.group(1)
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", p)
    if m:  # C:\foo\bar → /mnt/c/foo/bar
        return "/mnt/{}/{}".format(m.group(1).lower(), m.group(2).replace("\\", "/")), None
    return p, None


def _wsl_path(win_path):
    return _map_wsl_path(os.path.abspath(win_path))


def wordlist_rel(p):
    """Path under Discovery/Web-Content/ ('api/api-endpoints.txt') or basename."""
    s = str(p).replace("\\", "/")
    i = s.find("Web-Content/")
    return s[i + len("Web-Content/"):] if i >= 0 else s.rsplit("/", 1)[-1]


def effective_wordlist(p):
    """Bundled ./wordlist path; if absent, a same-named list under SecLists."""
    p = Path(p)
    if p.is_file():
        return p
    if SECLISTS.is_dir():
        hit = next(SECLISTS.rglob(p.name), None)
        if hit:
            return hit
    return p


def fetch_wordlists(paths):
    """Download missing SecLists wordlists into ./wordlist/ from GitHub raw."""
    for p in paths:
        rel = wordlist_rel(p)
        candidates = [rel] if "/" in rel else [rel, f"api/{rel}"]
        for rel in candidates:  # e.g. api-endpoints.txt lives under api/ upstream
            try:
                console.print(f"[{T['dim']}][*] fetching wordlist: {rel}[/]")
                req = urllib.request.Request(
                    SECLISTS_RAW + urllib.parse.quote(rel),
                    headers={"User-Agent": "essentialsec/1.0"},
                )
                data = urllib.request.urlopen(req, timeout=60).read()
            except Exception as e:
                console.print(f"[{T['err']}]✗ {rel}: {e}[/]")
                continue
            dest = WORDLISTS_DIR / rel.split("/", 1)[-1]
            WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            console.print(f"[{T['ok']}][+] {rel} → {dest}[/]")
            break


def missing_deps(wordlist=None):
    """(missing binaries, missing wordlists)."""
    bins = [t for t in TOOLS if not shutil.which(t)]
    lists = [wordlist] if wordlist else [t["ffuf_wordlist"] for t in TEMPLATES.values()]
    return bins, [str(p) for p in lists if not effective_wordlist(p).is_file()]


def run_installer(tools):
    installer = Path(__file__).resolve().parent / "install_tools.py"
    if not installer.is_file():
        console.print(f"[bold {T['err']}]✗ install_tools.py not found[/]")
        return 1
    return subprocess.call([sys.executable, str(installer), *tools])


def resolve_deps(wordlist):
    """Offer install / WSL / skip when scanners or wordlists are missing.

    Returns True if control should stop here (delegated to WSL)."""
    miss_bins, miss_lists = missing_deps(wordlist)
    if not (miss_bins or miss_lists):
        return False
    missing_str = ", ".join(
        miss_bins + [f"wordlist:{Path(m).name}" for m in miss_lists]
    )
    interactive = sys.stdin.isatty() and console.is_interactive

    if os.name == "nt":
        if not interactive:
            rc = delegate_to_wsl()  # keep auto-delegation when we can't prompt
            raise typer.Exit(1 if rc is None else rc)
        console.print(f"[{T['err']}]![/] missing on windows: {missing_str}")
        choice = Prompt.ask(
            r"  \[i]nstall latest binaries / run in \[w]sl / \[s]kip",
            choices=["install", "wsl", "skip"], default="wsl",
        )
        if choice == "wsl":
            rc = delegate_to_wsl()
            raise typer.Exit(1 if rc is None else rc)
        if choice == "install":
            if miss_bins:  # bare call would also pull the optional IIS jar
                run_installer(miss_bins)
            miss_bins, miss_lists = missing_deps(wordlist)
            if miss_lists:
                fetch_wordlists(miss_lists)
                miss_bins, miss_lists = missing_deps(wordlist)
            if miss_bins or miss_lists:
                left = miss_bins + [f"wordlist:{Path(m).name}" for m in miss_lists]
                console.print(
                    f"[{T['err']}]![/] still missing: {', '.join(left)} — skipped "
                    "(choose 'wsl' next run to delegate instead)"
                )
        return False

    # linux/other posix
    if interactive:
        console.print(f"[{T['err']}]![/] missing: {missing_str}")
        choice = Prompt.ask(
            r"  \[i]nstall latest into ./bin / \[s]kip",
            choices=["install", "skip"], default="install",
        )
        if choice == "install":
            if miss_bins:  # bare call would also pull the optional IIS jar
                run_installer(miss_bins)
            miss_bins, miss_lists = missing_deps(wordlist)
            if miss_lists:
                fetch_wordlists(miss_lists)
                miss_bins, miss_lists = missing_deps(wordlist)
            if miss_bins or miss_lists:
                console.print(f"[{T['err']}]![/] still missing — those scans will be skipped")
    else:
        console.print(f"[{T['err']}]![/] missing: {missing_str} — those scans will be skipped")
    return False


def delegate_to_wsl():
    """Re-run this exact command inside WSL. Returns exit code or None."""
    wsl = shutil.which("wsl") or shutil.which("wsl.exe")
    if not wsl:
        console.print(f"[bold {T['err']}]✗ tools not found and 'wsl' is unavailable[/]")
        return None
    script, d1 = _wsl_path(sys.argv[0])
    cwd, d2 = _wsl_path(os.getcwd())
    distro = d1 or d2
    if not script.startswith("/"):
        console.print(f"[bold {T['err']}]✗ cannot map path into WSL:[/] {sys.argv[0]}")
        return None
    # map Windows paths in args (e.g. --wordlist C:\lists\x.txt) into WSL paths
    mapped = [_map_wsl_path(a)[0] for a in sys.argv[1:]]
    args = " ".join(shlex.quote(a) for a in mapped)
    inner = (
        f"cd {shlex.quote(cwd)} && "
        f"COLORTERM=truecolor TERM=xterm-256color "
        f"exec python3 {shlex.quote(script)} {args}"
    )
    cmd = [wsl]
    if distro:
        cmd += ["-d", distro]
    cmd += ["bash", "-lc", inner]
    console.print(f"[{T['dim']}]▸ windows host — tools missing, delegating to WSL[/]")
    try:
        return subprocess.call(cmd)
    except KeyboardInterrupt:
        return 130


HELP_DESCRIPTION = (
    "All-in-one scanner: ffuf (directories), sslscan (TLS), nuclei (vulnerabilities), "
    "nikto (web server checks), an OWASP secure-headers check and an IIS short name (8.3) scan, "
    "shown live in one dashboard."
    "\n\n"
    "Pick a profile (web or api) and a target. Finished scans are cached under "
    "result/HOST/scans/ and replayed on the next identical run (use --rescan to force a new one)."
    "\n\n"
    "Only scan systems you own or have written permission to test."
)

# rich markup mode: single line breaks are joined, a blank line starts a new line,
# so every example is its own paragraph. Avoid square brackets in help text (markup).
HELP_EPILOG = (
    "Examples"
    "\n\n"
    "python3 main.py web https://example.com"
    "\n\n"
    "python3 main.py api https://api.example.com --safe"
    "\n\n"
    "python3 main.py web example.com --rate 3 -w small-list.txt"
    "\n\n"
    'python3 main.py web https://example.com -H "Cookie: sid=abc"'
    "\n\n"
    "python3 main.py web example.com --proxy 127.0.0.1:8080 --rescan"
    "\n\n"
    "Results and logs: result/HOST/   Docs: README.md"
)

app = typer.Typer(
    add_completion=False,
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)

P_SCAN, P_AUTH, P_SAFE, P_OUT, P_TOOLS = (
    "Scan options", "Authenticated scans", "Safe mode (anti-DoS)", "Output", "Tools",
)


@app.command(
    help=HELP_DESCRIPTION,
    epilog=HELP_EPILOG,
    no_args_is_help=True,  # running with no arguments prints this help
    context_settings={"help_option_names": ["-h", "--help"]},
)
def main(
    scan_type: Optional[str] = typer.Argument(
        None, metavar="PROFILE", help="web or api — picks the ffuf wordlist and nuclei options (omit when using --wordlist)"),
    target: Optional[str] = typer.Argument(
        None, metavar="TARGET", help="URL, domain or IP; no scheme means https, e.g. example.com:8443"),
    wordlist: Optional[str] = typer.Option(
        None, "--wordlist", "-w", rich_help_panel=P_SCAN,
        help="custom ffuf wordlist; overrides the profile default (see TEMPLATES in this file to change the default)"),
    rescan: bool = typer.Option(
        False, "--rescan", rich_help_panel=P_SCAN,
        help="ignore cached results and scan again"),
    proxy: Optional[str] = typer.Option(
        None, "--proxy", rich_help_panel=P_SCAN,
        help="send all scanners through a proxy: ip:port means socks5, also socks5h://, http:// and user:pass@ auth"),
    header: Optional[List[str]] = typer.Option(
        None, "--header", "-H", rich_help_panel=P_AUTH,
        help='extra request header "Name: value", repeatable. Attach your session, e.g. -H "Cookie: sid=abc" -H "Authorization: Bearer ..."'),
    safe: bool = typer.Option(
        False, "--safe", rich_help_panel=P_SAFE,
        help=f"low and slow: max {SAFE_DEFAULT_RATE} requests/second in total, scanners run one at a time, "
             "no intrusive nuclei templates, no nikto DoS tests, ffuf stops on error floods"),
    rate: Optional[int] = typer.Option(
        None, "--rate", rich_help_panel=P_SAFE,
        help=f"max requests/second in safe mode, 1-50 (default {SAFE_DEFAULT_RATE}); implies --safe"),
    reports: bool = typer.Option(
        False, "--reports", rich_help_panel=P_OUT,
        help="light theme (white background) for report screenshots"),
    iis_jar: Optional[str] = typer.Option(
        None, "--iis-jar", rich_help_panel=P_TOOLS,
        help="path to iis_shortname_scanner.jar (default: ./bin/ or next to this script; install with install_tools.py iis)"),
    nikto: Optional[str] = typer.Option(
        None, "--nikto", rich_help_panel=P_TOOLS,
        help="path to nikto.pl, its folder, or the nikto command (default: ./bin/nikto/ or PATH; install with install_tools.py nikto)"),
    random_agent: bool = typer.Option(
        False, "--random-agent", rich_help_panel=P_SCAN,
        help="pick one random browser User-Agent and send it from every tool that supports a custom header "
             "(ffuf, nuclei, nikto, header check, the IIS jar) — not sslscan, which is TLS-only"),
    iserver: Optional[str] = typer.Option(
        None, "--iserver", rich_help_panel=P_TOOLS,
        help="interactsh server host (e.g. abc123.oastify.com) — required to run nuclei and nikto; without it "
             "both are skipped. nuclei gets it natively (-iserver); nikto has no OOB support, so it only gets an "
             "X-Forwarded-Host canary header — watch your own interactsh server for callbacks"),
    only: Optional[str] = typer.Option(
        None, "--only", rich_help_panel=P_SCAN,
        help=f"run just these scanners, comma-separated (e.g. --only ffuf,nuclei) — every other one is skipped. "
             f"Choices: {', '.join(SCANNERS)}. Can't be combined with --skip"),
    skip: Optional[str] = typer.Option(
        None, "--skip", rich_help_panel=P_SCAN,
        help=f"run every scanner except these, comma-separated (e.g. --skip ffuf,sslscan). "
             f"Choices: {', '.join(SCANNERS)}. Can't be combined with --only"),
):
    global T, SAFE_RATE
    if reports:
        T = LIGHT
    if rate is not None and not 1 <= rate <= 50:
        console.print(f"[bold {T['err']}]✗ invalid --rate:[/] {rate} — use 1-50 requests/second")
        raise typer.Exit(2)
    if safe or rate is not None:
        SAFE_RATE = rate or SAFE_DEFAULT_RATE
    # single positional arg is the target, not a type
    if target is None:
        if scan_type is None or scan_type in TEMPLATES:
            console.print(f"[bold {T['err']}]✗ missing target[/]")
            raise typer.Exit(2)
        target, scan_type = scan_type, None
    if scan_type is not None and scan_type not in TEMPLATES:
        console.print(f"[bold {T['err']}]✗ unknown type '{scan_type}' — use web or api[/]")
        raise typer.Exit(2)
    if scan_type is None and not wordlist:
        console.print(f"[bold {T['err']}]✗ missing scan type[/] — pass web|api or --wordlist")
        raise typer.Exit(2)
    if wordlist and not Path(wordlist).is_file():
        console.print(f"[bold {T['err']}]✗ wordlist not found:[/] {wordlist}")
        raise typer.Exit(2)
    if only and skip:
        console.print(f"[bold {T['err']}]✗ --only and --skip can't be combined[/]")
        raise typer.Exit(2)
    only_list = normalize_scanner_list(only, "--only") if only else []
    skip_list = normalize_scanner_list(skip, "--skip") if skip else []
    proxy_url = normalize_proxy(proxy) if proxy else None
    headers = normalize_headers(header)
    iserver_host = normalize_iserver(iserver) if iserver else None
    ua = random_user_agent() if random_agent else None
    type_name = scan_type or "custom"
    tmpl = dict(TEMPLATES.get(scan_type) or {
        "ffuf_wordlist": None, "ffuf_args": ["-t", "50", "-timeout", "10"], "nuclei_args": [],
    })
    if wordlist:
        tmpl["ffuf_wordlist"] = Path(wordlist)
    resolve_deps(wordlist)
    tmpl["ffuf_wordlist"] = effective_wordlist(tmpl["ffuf_wordlist"])
    signal.signal(signal.SIGTERM, _sigterm)
    url, sslscan_target, dirname = normalize_target(target)
    scans_dir = RESULTS_ROOT / dirname 
    scans_dir.mkdir(parents=True, exist_ok=True)

    for name in SCANNERS:
        STATE[name] = ToolState(name)

    # reuse previous finished scan unless --rescan
    meta_path = scans_dir / "meta.json"
    if meta_path.is_file() and not rescan:
        try:
            meta = json.loads(meta_path.read_text())
        except json.JSONDecodeError:
            console.print(f"[{T['err']}]![/] {meta_path} is corrupt/unreadable — ignoring cache, scanning fresh")
            meta = {}
        # a *complete* cache (every scanner actually finished, none skipped/failed) is
        # worth more than an exact flag match — replay it no matter what this run's
        # --wordlist/--proxy/-H/--safe/--random-agent/--iserver/--only/--skip are, so
        # a bare `main.py web target` always shows a finished prior scan instead of
        # forcing a rescan over some flag you didn't even pass this time. An incomplete
        # cache (anything skipped or failed) still needs an exact match on every one of
        # those, so a skip caused by a missing --iserver last time, say, doesn't quietly
        # get replayed as if it were a real result — only --rescan or matching flags
        # that actually produce a real result will do.
        complete = meta_is_complete(meta)
        checks = {
            "target": meta.get("target") == url,
            "type": meta.get("type") == type_name,
        }
        if not complete:
            checks.update({
                "wordlist": Path(meta.get("wordlist", "")).name == tmpl["ffuf_wordlist"].name,
                "proxy": meta.get("proxy") == (proxy_url or ""),
                "headers/-H": meta.get("auth", "") == headers_fingerprint(headers),
                "safe/rate": meta.get("safe", 0) == SAFE_RATE,
                "random-agent": meta.get("random_agent", False) == bool(random_agent),
                "iserver": meta.get("iserver", "") == (iserver_host or ""),
                "only": meta.get("only", "") == ",".join(only_list),
                "skip": meta.get("skip", "") == ",".join(skip_list),
            })
        if all(checks.values()):
            show_cached(scans_dir, meta, url, type_name)
            return
        elif meta:  # there was something to compare against — say why it didn't replay
            bad = [k for k, v in checks.items() if not v]
            note = "" if complete else " (that run wasn't complete, so every flag has to match — use --rescan to force a fresh run and overwrite it)"
            console.print(f"[{T['dim']}]cache not reused — differs on: {', '.join(bad)}{note}[/]")

    for name in TOOLS:
        if not shutil.which(name):
            STATE[name].status = "skipped"
            STATE[name].last = "binary not found"
    if secheaders.requests is None:
        STATE["header"].status = "skipped"
        STATE["header"].last = "python 'requests' not installed"
    if not tmpl["ffuf_wordlist"].is_file():
        STATE["ffuf"].status = "skipped"
        STATE["ffuf"].last = f"wordlist missing: {tmpl['ffuf_wordlist'].name}"
    jar = find_iis_jar(iis_jar)
    if not shutil.which("java"):
        STATE["iis"].status, STATE["iis"].last = "skipped", "java not found"
    elif jar is None:
        STATE["iis"].status, STATE["iis"].last = "skipped", f"{IIS_JAR_NAME} not found (--iis-jar, or: python3 install_tools.py iis)"
    elif (proxy_url and urllib.parse.urlparse(proxy_url).scheme in ("http", "https")
            and urllib.parse.urlparse(proxy_url).username):
        STATE["iis"].status = "skipped"
        STATE["iis"].last = "--proxy: the iis jar can't log in to an HTTP proxy (use a SOCKS5 proxy, or no login)"
    nikto_cmd, nikto_why = find_nikto(nikto)
    if nikto_cmd is None:
        STATE["nikto"].status, STATE["nikto"].last = "skipped", nikto_why
    if not iserver_host:
        if STATE["nuclei"].status != "skipped":
            STATE["nuclei"].status, STATE["nuclei"].last = (
                "skipped", "requires --iserver HOST (interactsh server), e.g. --iserver abc123.oastify.com")
        if STATE["nikto"].status != "skipped":
            STATE["nikto"].status, STATE["nikto"].last = (
                "skipped", "requires --iserver HOST (interactsh server), e.g. --iserver abc123.oastify.com")

    if (STATE["nuclei"].status != "skipped" and shutil.which("nuclei")
            and not (only_list and "nuclei" not in only_list) and "nuclei" not in skip_list):
        msg = nuclei_update_message(check_nuclei_updates())
        if msg:
            STATE["nuclei"].status, STATE["nuclei"].last = "skipped", msg

    for name in SCANNERS:
        if only_list and name not in only_list:
            STATE[name].status, STATE[name].last = "skipped", "not in --only"
        elif name in skip_list:
            STATE[name].status, STATE[name].last = "skipped", "--skip"

    print_banner()
    if SAFE_RATE:
        console.print(Text(
            f"  safe mode: max {SAFE_RATE} req/s, one scanner at a time, "
            "intrusive nuclei templates and nikto's DoS tests off — this scan is slower on purpose",
            style=T["dim"]))
        console.print()

    jobs = {
        "ffuf": (run_ffuf, (url, tmpl, scans_dir, proxy_url, headers, ua)),
        "sslscan": (run_sslscan, (sslscan_target, scans_dir, proxy_url)),
        "nuclei": (run_nuclei, (url, tmpl, scans_dir, proxy_url, headers, ua, iserver_host)),
        "nikto": (run_nikto, (url, scans_dir, nikto_cmd, proxy_url, headers, ua, iserver_host)),
        "header": (run_header, (url, scans_dir, proxy_url, headers, ua)),
        "iis": (run_iis, (url, scans_dir, jar, proxy_url, headers, ua)),
    }
    jobs = {n: j for n, j in jobs.items() if STATE[n].status != "skipped"}
    if SAFE_RATE:
        # one worker, scanners back to back (lightest first) → the target only
        # ever sees a single scanner, so the total rate is ≤ SAFE_RATE
        threads = [threading.Thread(target=run_safe_sequence, args=(jobs,),
                                    daemon=True, name="safe-runner")]
    else:
        threads = [
            threading.Thread(target=fn, args=a, daemon=True, name=n)
            for n, (fn, a) in jobs.items()
        ]

    start = time.time()
    printed = set()
    try:
        with Live(
            render_dashboard(url, type_name, scans_dir, start, proxy_url),
            console=console, refresh_per_second=8,
        ) as live:
            for t in threads:
                t.start()
            while any(t.is_alive() for t in threads):
                live.update(render_dashboard(url, type_name, scans_dir, start, proxy_url))
                flush_completed(live, scans_dir, printed, url=url)
                time.sleep(0.1)
            live.update(render_dashboard(url, type_name, scans_dir, start, proxy_url))
            flush_completed(live, scans_dir, printed, url=url)  # final sweep
    except KeyboardInterrupt:
        STOP.set()  # safe mode: don't start the next scanner
        with PROC_LOCK:
            for p in PROCS:
                p.terminate()
        for t in threads:  # let workers flush their log files
            t.join(timeout=2)
        console.print("\n[yellow]![/] interrupted — partial results kept in", scans_dir)
        raise typer.Exit(130)

    write_meta(scans_dir, url, type_name, tmpl["ffuf_wordlist"], proxy_url, headers, random_agent, iserver_host, only_list, skip_list)
    console.print()
    print_summary(scans_dir)


if __name__ == "__main__":
    app()