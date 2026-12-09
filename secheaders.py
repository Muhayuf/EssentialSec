"""OWASP Secure Headers analysis for Basic Necessary Tools.

Fetches a URL with `requests`, then grades the response headers against the
OWASP Secure Headers Project best practices:
https://owasp.github.io/www-project-secure-headers/index/

Statuses (worst → best):
    bad         present but insecure / misconfigured
    leak        discloses server / framework / infra information
    missing     recommended header absent
    weak        present but below the OWASP proposed value
    deprecated  obsolete header still sent
    info        context-dependent, no verdict
    ok          matches best practice
"""

import json
import re
from urllib.parse import urlparse

try:
    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:  # surfaced as a skipped scanner by basic_necessary_tools.py
    requests = None

try:
    import socks  # PySocks — needed for socks5 proxies

    HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False

OWASP_INDEX = "https://owasp.github.io/www-project-secure-headers/index/#"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
PROBE_ORIGIN = "https://bnt-cors-probe.invalid"
# cached headers.json written by older versions reflected this origin instead
PROBE_ORIGINS = (PROBE_ORIGIN, "https://mantul-cors-probe.invalid")

WEIGHT = {"bad": 0, "leak": 1, "missing": 2, "weak": 3, "deprecated": 4, "info": 5, "ok": 6}

# OWASP "Configuration proposal" table
RECOMMENDED = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "deny",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; form-action 'self'; base-uri 'self'; "
                               "object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
    "X-Permitted-Cross-Domain-Policies": "none",
    "Referrer-Policy": "no-referrer",
    "Clear-Site-Data": '"cache","cookies","storage"',
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=(), …",
    "Cache-Control": "no-store, max-age=0",
    "X-DNS-Prefetch-Control": "off",
    "Integrity-Policy": "blocked-destinations=(script)",
    "X-XSS-Protection": "0 (or remove)",
    "Feature-Policy": "remove — use Permissions-Policy",
    "Expect-CT": "remove",
    "Public-Key-Pins": "remove",
    "Pragma": "no-cache (HTTP/1.0 compat only)",
}

# OWASP "Prevent information disclosure via HTTP headers" table
LEAK_HEADERS = {
    "Server": "web server software",
    "Liferay-Portal": "Liferay version",
    "X-Turbo-Charged-By": "LiteSpeed server",
    "X-Powered-By": "hosting / framework",
    "X-Server-Powered-By": "hosting / framework",
    "X-Powered-CMS": "CMS",
    "SourceMap": "source map exposes original source",
    "X-SourceMap": "source map exposes original source",
    "X-AspNetMvc-Version": "ASP.NET MVC version",
    "X-AspNet-Version": "ASP.NET CLR version",
    "X-SourceFiles": ".NET debugger info",
    "X-Redirect-By": "redirect component (TYPO3/WordPress)",
    "X-Generator": "CMS",
    "X-Generated-By": "CMS",
    "X-CMS": "CMS",
    "X-Powered-By-Plesk": "Plesk platform",
    "X-Php-Version": "PHP version",
    "Powered-By": "framework / platform",
    "X-Content-Encoded-By": "framework / platform",
    "Product": "framework / platform",
    "X-CF-Powered-By": "framework / platform",
    "X-Framework": "framework / platform",
    "Host-Header": "virtual host",
    "Pega-Host": "internal PEGA hostname",
    "X-Atmosphere-first-request": "Atmosphere java framework",
    "X-Atmosphere-tracking-id": "Atmosphere java framework",
    "X-Atmosphere-error": "Atmosphere java framework",
    "X-Mod-Pagespeed": "Apache mod_pagespeed",
    "X-Page-Speed": "Nginx pagespeed",
    "X-Varnish-Backend": "Varnish backend name",
    "X-Varnish-Server": "Varnish server name",
    "X-Envoy-Upstream-Service-Time": "Envoy proxy",
    "X-Envoy-Attempt-Count": "Envoy proxy",
    "X-Envoy-External-Address": "Envoy proxy",
    "X-Envoy-Internal": "Envoy proxy",
    "X-Envoy-Original-Dst-Host": "Envoy proxy (internal host:port)",
    "X-B3-ParentSpanId": "Zipkin tracing",
    "X-B3-Sampled": "Zipkin tracing",
    "X-B3-SpanId": "Zipkin tracing",
    "X-B3-TraceId": "Zipkin tracing",
    "K-Proxy-Request": "Knative",
    "X-Old-Content-Length": "IBM WebSEAL",
    "$wsep": "IBM WebSphere",
    "X-Nextjs-Matched-Path": "Next.js",
    "X-Nextjs-Page": "Next.js",
    "X-Nextjs-Cache": "Next.js",
    "X-Nextjs-Redirect": "Next.js",
    "X-OneAgent-JS-Injection": "Dynatrace",
    "X-ruxit-JS-Agent": "Dynatrace",
    "X-dtHealthCheck": "Dynatrace",
    "X-dtAgentId": "Dynatrace",
    "X-dtInjectedServlet": "Dynatrace (servlet class)",
    "X-Litespeed-Cache-Control": "LiteSpeed",
    "X-LiteSpeed-Purge": "LiteSpeed",
    "X-LiteSpeed-Tag": "LiteSpeed",
    "X-LiteSpeed-Vary": "LiteSpeed",
    "X-LiteSpeed-Cache": "LiteSpeed",
    "X-Umbraco-Version": "Umbraco version",
    "OracleCommerceCloud-Version": "Oracle Commerce version",
    "X-BEServer": "Exchange internal hostname",
    "X-DiagInfo": "Exchange internal hostname",
    "X-FEServer": "Exchange internal hostname",
    "X-CalculatedBETarget": "Exchange internal hostname",
    "X-OWA-Version": "Exchange version",
    "X-Cocoon-Version": "Apache Cocoon version",
    "X-Kubernetes-PF-FlowSchema-UI": "Kubernetes",
    "X-Kubernetes-PF-PriorityLevel-UID": "Kubernetes",
    "X-Jitsi-Release": "Jitsi version",
    "X-Joomla-Version": "Joomla version",
    "X-Backside-Transport": "IBM DataPower",
    "X-Woodpecker-Version": "Woodpecker CI version",
    "X-Gitlab-Meta": "GitLab",
    "X-Kong-Proxy-Latency": "Kong gateway",
    "X-Kong-Upstream-Latency": "Kong gateway",
    "X-Kong-Response-Latency": "Kong gateway",
    "X-Kong-Admin-Latency": "Kong gateway",
    "X-Kong-Upstream-Status": "Kong gateway",
    "X-Kong-Request-Id": "Kong gateway",
    "X-Kong-Total-Latency": "Kong gateway",
    "X-Kong-Third-Party-Latency": "Kong gateway",
    "X-Kong-Client-Latency": "Kong gateway",
    "X-Tyk-Trace-Id": "Tyk gateway",
    "X-Datadog-Origin": "Datadog",
    "X-Datadog-Parent-Id": "Datadog",
    "X-Datadog-Trace-Id": "Datadog",
    "X-Datadog-Sampling-Priority": "Datadog",
    "X-Datadog-Tags": "Datadog",
    "TeamCity-Node-Id": "TeamCity",
}
_LEAK_LOWER = {k.lower(): (k, v) for k, v in LEAK_HEADERS.items()}


def owasp_link(header):
    return OWASP_INDEX + header.lower().replace("$", "")


# ── fetch ───────────────────────────────────────────────────────────────────

def _scoped_session(host, names):
    """Session that drops the user's extra headers when a redirect leaves `host`."""

    class ScopedSession(requests.Session):
        def rebuild_auth(self, prepared_request, response):
            super().rebuild_auth(prepared_request, response)
            if (urlparse(prepared_request.url).hostname or "").lower() != host:
                for n in names:
                    prepared_request.headers.pop(n, None)

    return ScopedSession()


def fetch(url, proxy=None, timeout=15, headers=None):
    """GET url (follow redirects) and return a JSON-able snapshot of the response.

    headers: optional {name: value} sent with every request (e.g. a session
    cookie / Authorization header). A Cookie header is stored in the cookie jar
    scoped to the target host — requests drops a raw Cookie header on redirects.
    Extra headers are stripped again if a redirect leaves the target host. Only
    the header *names* are recorded in the result, never the values."""
    if requests is None:
        raise RuntimeError("python 'requests' not installed — pip install requests")
    host = (urlparse(url).hostname or "").lower()
    extra = {k: v for k, v in (headers or {}).items() if k.lower() != "cookie"}
    sess = _scoped_session(host, list(extra))
    sess.headers["User-Agent"] = UA
    sess.headers.update(extra)
    for k, v in (headers or {}).items():
        if k.lower() == "cookie":
            for part in v.split(";"):
                cname, sep, cval = part.strip().partition("=")
                if sep and cname:
                    sess.cookies.set(cname, cval, domain=host, path="/")
    if proxy:
        if proxy.startswith("socks") and not HAS_SOCKS:
            raise RuntimeError("socks5 proxy needs PySocks — pip install 'requests[socks]'")
        # socks5h → hostname resolution happens on the proxy (no local DNS leak)
        p = re.sub(r"^socks5h?://", "socks5h://", proxy)
        sess.proxies.update({"http": p, "https": p})
    kw = dict(timeout=timeout, allow_redirects=True, stream=True)
    insecure = False
    try:
        r = sess.get(url, **kw)
    except requests.exceptions.SSLError:
        insecure = True
        r = sess.get(url, verify=False, **kw)
    r.close()
    probe = None
    try:  # does the server reflect an arbitrary Origin?
        p = sess.get(r.url, headers={"Origin": PROBE_ORIGIN}, verify=not insecure, **kw)
        p.close()
        probe = {
            "status": p.status_code,
            "acao": p.headers.get("Access-Control-Allow-Origin"),
            "acac": p.headers.get("Access-Control-Allow-Credentials"),
        }
    except requests.RequestException:
        pass
    version = getattr(r.raw, "version", None)
    return {
        "url": url,
        "final_url": r.url,
        "status": r.status_code,
        "reason": r.reason or "",
        "http_version": {10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2"}.get(version, "HTTP/?"),
        "insecure_tls": insecure,
        "sent_headers": sorted(headers or {}, key=str.lower),  # names only, never values
        "redirects": [
            {"status": h.status_code, "url": h.url, "location": h.headers.get("Location", "")}
            for h in r.history
        ],
        "headers": list(r.raw.headers.items()),  # keeps duplicate Set-Cookie lines
        "cors_probe": probe,
    }


# ── per-header checks ───────────────────────────────────────────────────────

def _directives(value, sep):
    return {p.strip().split("=", 1)[0].lower() for p in value.split(sep) if p.strip()}


def _parse_csp(value):
    out = {}
    for part in value.split(";"):
        toks = part.split()
        if toks:
            out.setdefault(toks[0].lower(), [t.lower() for t in toks[1:]])
    return out


def check_hsts(v, https):
    if v is None:
        return ("missing", "SSL-strip / downgrade possible" if https
                else "no HSTS (only honored over https)")
    m = re.search(r"max-age\s*=\s*\"?(\d+)", v, re.I)
    if not m:
        return "bad", "max-age missing — header is invalid and ignored"
    age = int(m.group(1))
    if age == 0:
        return "bad", "max-age=0 disables HSTS"
    notes = []
    if age < 31536000:
        notes.append(f"max-age {age}s < 1 year (recommend 63072000)")
    if "includesubdomains" not in _directives(v, ";"):
        notes.append("includeSubDomains missing")
    if not https:
        notes.append("served over http — browsers ignore it")
    return ("weak" if notes else "ok"), "; ".join(notes)


def check_xfo(v, csp_frame_ancestors):
    if v is None:
        if csp_frame_ancestors:
            return "ok", "absent, but CSP frame-ancestors covers clickjacking"
        return "missing", "clickjacking — no XFO and no CSP frame-ancestors"
    val = v.strip().lower()
    if val in ("deny", "sameorigin"):
        return "ok", "superseded by CSP frame-ancestors" if csp_frame_ancestors else ""
    if val.startswith("allow-from"):
        return "bad", "allow-from is unsupported by modern browsers → no protection"
    if "," in val:
        return "bad", "multiple values — browsers ignore the header"
    return "bad", "invalid value — must be deny or sameorigin"


def check_xcto(v):
    if v is None:
        return "missing", "MIME sniffing possible"
    if v.strip().lower() == "nosniff":
        return "ok", ""
    return "bad", "invalid value — must be nosniff"


def check_csp(v, report_only):
    if v is None:
        if report_only:
            return "weak", "only Content-Security-Policy-Report-Only — nothing enforced"
        return "missing", "XSS / injection / clickjacking not mitigated"
    d = _parse_csp(v)
    bad, weak = [], []
    script = d.get("script-src", d.get("default-src"))
    if "default-src" not in d:
        weak.append("no default-src fallback")
    if script is None:
        bad.append("script-src unrestricted")
    else:
        strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script) \
            or "'strict-dynamic'" in script
        if "'unsafe-inline'" in script and not strict:
            bad.append("'unsafe-inline' in script-src")
        if "'unsafe-eval'" in script:
            bad.append("'unsafe-eval' in script-src")
        for src in ("*", "http:", "https:", "data:"):
            if src in script:
                bad.append(f"{src} allowed in script-src")
    if "object-src" not in d and d.get("default-src") != ["'none'"]:
        weak.append("object-src not restricted")
    for req in ("frame-ancestors", "form-action", "base-uri"):
        if req not in d:  # these never fall back to default-src → known CSP bypasses
            weak.append(f"{req} missing (no default-src fallback)")
    if bad:
        return "bad", "; ".join(bad + weak)
    return ("weak" if weak else "ok"), "; ".join(weak)


def check_xpcdp(v):
    if v is None:
        return "missing", "Flash/Acrobat cross-domain policy not restricted (low)"
    val = v.strip().lower()
    if val in ("none", "master-only"):
        return "ok", ""
    if val == "all":
        return "bad", "all policy files allowed"
    return "weak", f"{val} — recommend none"


_REF_SAFE = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
_REF_WEAK = {"no-referrer-when-downgrade", "origin", "origin-when-cross-origin"}


def check_referrer(v):
    if v is None:
        return "missing", "relies on browser default (strict-origin-when-cross-origin)"
    toks = [t.strip().lower() for t in v.split(",") if t.strip()]
    eff = toks[-1] if toks else ""  # browsers apply the last recognised policy
    if eff in _REF_SAFE:
        return "ok", ""
    if eff == "unsafe-url":
        return "bad", "unsafe-url leaks full URL to every destination"
    if eff in _REF_WEAK:
        return "weak", f"{eff} leaks referrer cross-origin — recommend no-referrer"
    return "bad", "unrecognised value — ignored by browsers"


def check_coep(v):
    if v is None:
        return "missing", "cross-origin isolation off (Spectre / XS-Leaks)"
    val = v.strip().lower()
    if val in ("require-corp", "credentialless"):
        return "ok", ""
    if val == "unsafe-none":
        return "weak", "unsafe-none is the insecure default"
    return "bad", "invalid value"


def check_coop(v):
    if v is None:
        return "missing", "window.opener attacks / XS-Leaks possible"
    val = v.strip().lower()
    if val in ("same-origin", "noopener-allow-popups"):
        return "ok", ""
    if val == "same-origin-allow-popups":
        return "weak", "popups keep opener reference — recommend same-origin"
    if val == "unsafe-none":
        return "weak", "unsafe-none is the insecure default"
    return "bad", "invalid value"


def check_corp(v):
    if v is None:
        return "missing", "any origin can embed/read this resource"
    val = v.strip().lower()
    if val in ("same-origin", "same-site"):
        return "ok", ""
    if val == "cross-origin":
        return "weak", "cross-origin — any origin can read this resource"
    return "bad", "invalid value"


def check_cache(v):
    if v is None:
        return "missing", "no caching policy — browser/proxy may store the response"
    d = _directives(v, ",")
    if "no-store" in d:
        return "ok", ""
    if "no-cache" in d or "private" in d:
        return "weak", "no-cache/private still stores on disk — use no-store for sensitive content"
    return "weak", "response is cacheable — fine for static assets, not for sensitive pages"


def check_dns_prefetch(v):
    if v is None:
        return "missing", "DNS prefetch exfil possible on pages with PII / HTML injection (Chromium)"
    val = v.strip().lower()
    if val == "off":
        return "ok", ""
    if val == "on":
        return "weak", "prefetch explicitly enabled"
    return "bad", "invalid value"


def check_permissions(v, feature_policy):
    if v is None:
        note = "powerful features (camera, geolocation, microphone, …) not restricted"
        if feature_policy:
            note += " — only deprecated Feature-Policy present"
        return "missing", note
    wild = re.findall(r"([a-z-]+)\s*=\s*\*", v.lower())
    if wild:
        return "weak", "wildcard origin for: " + ", ".join(wild)
    return "ok", ""


def check_xss(v):
    val = v.strip().lower()
    if val == "0":
        return "ok", "XSS auditor disabled as recommended"
    return "bad", "legacy XSS auditor enabled — introduces side-channels; set 0 or remove"


def check_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() or "?"
    attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
    missing = [f for f in ("secure", "httponly", "samesite") if f not in attrs]
    samesite = attrs.get("samesite", "").lower()
    if samesite == "none" and "secure" not in attrs:
        return name, "bad", "SameSite=None without Secure — rejected / exposed"
    if missing:
        label = {"secure": "Secure", "httponly": "HttpOnly", "samesite": "SameSite"}
        return name, "weak", "missing " + ", ".join(label[m] for m in missing)
    return name, "ok", ""


# ── analysis ────────────────────────────────────────────────────────────────

def analyze(result):
    """Grade a fetch() snapshot → list of row dicts, worst status first."""
    hdrs = {}
    for k, v in result["headers"]:
        hdrs.setdefault(k.lower(), []).append(v)

    def get(name):
        vals = hdrs.get(name.lower())
        return ", ".join(vals) if vals else None

    https = result["final_url"].lower().startswith("https://")
    rows = []

    def add(name, status, note, value=None):
        rows.append({
            "header": name, "status": status, "note": note,
            "value": value if value is not None else (get(name) or "—"),
            "recommended": RECOMMENDED.get(name, ""),
        })

    csp_raw = get("Content-Security-Policy")
    csp = _parse_csp(csp_raw) if csp_raw else {}

    add("Strict-Transport-Security", *check_hsts(get("Strict-Transport-Security"), https))
    add("X-Frame-Options", *check_xfo(get("X-Frame-Options"), "frame-ancestors" in csp))
    add("X-Content-Type-Options", *check_xcto(get("X-Content-Type-Options")))
    add("Content-Security-Policy",
        *check_csp(csp_raw, get("Content-Security-Policy-Report-Only")))
    add("X-Permitted-Cross-Domain-Policies", *check_xpcdp(get("X-Permitted-Cross-Domain-Policies")))
    add("Referrer-Policy", *check_referrer(get("Referrer-Policy")))
    add("Cross-Origin-Embedder-Policy", *check_coep(get("Cross-Origin-Embedder-Policy")))
    add("Cross-Origin-Opener-Policy", *check_coop(get("Cross-Origin-Opener-Policy")))
    add("Cross-Origin-Resource-Policy", *check_corp(get("Cross-Origin-Resource-Policy")))
    add("Permissions-Policy", *check_permissions(get("Permissions-Policy"), get("Feature-Policy")))
    add("Cache-Control", *check_cache(get("Cache-Control")))
    add("X-DNS-Prefetch-Control", *check_dns_prefetch(get("X-DNS-Prefetch-Control")))

    csd = get("Clear-Site-Data")
    add("Clear-Site-Data", "ok" if csd else "info",
        "" if csd else "only expected on logout responses")
    ip = get("Integrity-Policy")
    add("Integrity-Policy", "ok" if ip else "info",
        "" if ip else "optional — requires SRI on every script/style")

    # deprecated headers — only reported when present
    if get("X-XSS-Protection") is not None:
        add("X-XSS-Protection", *check_xss(get("X-XSS-Protection")))
    if get("Feature-Policy") is not None:
        add("Feature-Policy", "deprecated", "replaced by Permissions-Policy")
    if get("Expect-CT") is not None:
        add("Expect-CT", "deprecated", "obsolete since 2021 — remove")
    if get("Public-Key-Pins") is not None:
        add("Public-Key-Pins", "deprecated", "HPKP removed from all browsers — remove")
    if get("Pragma") is not None:
        add("Pragma", "info", "HTTP/1.0 cache compat — harmless alongside Cache-Control")

    # information disclosure
    for lname, vals in hdrs.items():
        if lname in _LEAK_LOWER:
            name, desc = _LEAK_LOWER[lname]
            val = ", ".join(vals)
            if name == "Server" and not re.search(r"\d", val):
                add(name, "info", f"discloses {desc} (no version)", val)
            else:
                add(name, "leak", f"discloses {desc}", val)
    ct = get("Content-Type") or ""
    if "vnd.spring-boot.actuator" in ct.lower():
        add("Content-Type", "leak", "discloses Spring Boot Actuator — use application/json", ct)
    wa = get("WWW-Authenticate")
    if wa:
        add("WWW-Authenticate", "info", "check realm does not name the software", wa)

    # CORS
    acao, acac = get("Access-Control-Allow-Origin"), get("Access-Control-Allow-Credentials")
    if acao is not None:
        if acao.strip() == "*" and (acac or "").strip().lower() == "true":
            add("Access-Control-Allow-Origin", "bad", "wildcard origin with credentials")
        elif acao.strip() == "*":
            add("Access-Control-Allow-Origin", "info", "public CORS — any origin, no credentials")
        else:
            add("Access-Control-Allow-Origin", "ok", "")
    probe = result.get("cors_probe")
    if probe and probe.get("acao") in PROBE_ORIGINS:
        creds = (probe.get("acac") or "").lower() == "true"
        add("Access-Control-Allow-Origin (probe)", "bad",
            "reflects arbitrary Origin" + (" WITH credentials" if creds else ""),
            probe["acao"])

    # cookies
    for raw in hdrs.get("set-cookie", []):
        name, status, note = check_cookie(raw)
        add(f"Set-Cookie ({name})", status, note, raw.split(";", 1)[0])

    rows.sort(key=lambda r: WEIGHT[r["status"]])
    return rows


def stats(rows):
    out = {}
    for r in rows:
        out[r["status"]] = out.get(r["status"], 0) + 1
    return out


def issue_count(rows):
    return sum(1 for r in rows if r["status"] not in ("ok", "info"))


def summary(rows):
    s = stats(rows)
    return " ".join(f"{k}:{s[k]}" for k in WEIGHT if k in s)


# ── report ──────────────────────────────────────────────────────────────────

def write_report(txt_path, json_path, result, rows):
    json_path.write_text(json.dumps(result, indent=1))
    lines = [f"GET {result['url']}"]
    for h in result["redirects"]:
        lines.append(f"  → {h['status']} {h['url']}  Location: {h['location']}")
    lines += [
        "",
        f"{result['http_version']} {result['status']} {result['reason']}  ({result['final_url']})",
    ]
    if result["insecure_tls"]:
        lines.append("! TLS certificate verification failed — fetched with verify=False")
    if result.get("sent_headers"):
        lines.append("! authenticated request — sent: " + ", ".join(result["sent_headers"])
                     + " (values not stored)")
    lines += [f"{k}: {v}" for k, v in result["headers"]]
    lines += [
        "",
        "## OWASP Secure Headers Analysis",
        "",
        "| Header | Status | Value | Note | Recommended |",
        "|--------|--------|-------|------|-------------|",
    ]
    esc = lambda s: str(s).replace("|", "\\|")
    for r in rows:
        link = f"[{esc(r['header'])}]({owasp_link(r['header'].split(' ')[0])})"
        lines.append(
            f"| {link} | {r['status']} | {esc(r['value'])} | {esc(r['note'])} | {esc(r['recommended'])} |"
        )
    lines += ["", f"Summary: {summary(rows)}  (issues = {issue_count(rows)})"]
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
