<div align="center">

# ESSENTIALSEC

**All-in-one automated scanning utility**

ffuf + sslscan + nuclei + nikto + an OWASP secure-headers check + an IIS short name (8.3) scanner, running in parallel in one TUI.

`python3 main.py {web|api} <target> [--safe] [--rate N] [--reports] [--rescan] [--wordlist PATH] [--proxy IP:PORT] [-H "Name: value"] [--iis-jar PATH] [--nikto PATH] [--random-agent] [--iserver HOST] [--only ffuf,...] [--skip ffuf,...]`

`python3 main.py --help` shows every option with examples

</div>

---

## What it does

- Six things run at once against the target: `ffuf` for dirs, `sslscan` for TLS, `nuclei` for vulns, [`nikto`](https://github.com/sullo/nikto) for classic web server checks (outdated software, dangerous files, risky methods, missing headers), `header`, which fetches the response headers with `requests` and grades them against the [OWASP Secure Headers](https://owasp.github.io/www-project-secure-headers/index/) recommendations, and `iis`, which runs the [IIS ShortName Scanner](https://github.com/irsdl/IIS-ShortName-Scanner) jar to find 8.3 short file/folder names.
- **Authenticated scans:** pass your session with `-H "Cookie: sid=abc"` and `-H "Authorization: Bearer ..."` (repeatable). ffuf, nuclei, nikto, the header check and the IIS scan all send it, so you scan as the logged-in user.
- `sslscan` isn't just the cipher list: the tool also parses sslscan's own `--xml` report for protocol versions (flags SSLv2/3 and TLS 1.0/1.1 as deprecated), `TLS_FALLBACK_SCSV`, secure renegotiation (CVE-2009-3555), TLS compression (CRIME), Heartbleed, and the certificate itself — signature algorithm, key size, expiry, self-signed, and whether it actually covers the target hostname. Each gets a `bad`/`weak`/`ok` verdict, shown above the cipher table and appended to `sslscan.txt` under "## TLS/SSL Configuration".
- Accepted ciphers get looked up on [ciphersuite.info](https://ciphersuite.info) and rated `recommended` / `secure` / `weak` / `insecure`. The table renders in the TUI and gets appended to `sslscan.txt` as markdown.
- The header check needs no extra binaries. It follows redirects, retries with `verify=False` if the cert is broken (noted in the log), sends a second request with a fake `Origin` to catch CORS reflection, and checks `Set-Cookie` flags while it's at it.
- nikto's findings are parsed from its output and shown as `id / where / finding` rows (the reference link on a finding is clickable in terminals that support it). Nikto exits `0` even when it could not scan anything, so the tool reads its output instead: a `[FAIL]` line, an `ERROR:` line or a missing `1 host(s) tested` closing line marks the scan as FAILED with the reason, rather than a fake clean result.
- **`--random-agent`** sends one random browser User-Agent from every tool that can carry a custom header (ffuf, nuclei, nikto, header check, IIS jar), instead of each tool's own default string — a cheap way to dodge a WAF rule written against those defaults. It's one UA for the whole run, not rotated per request, and it never overrides a `User-Agent` you set yourself with `-H`.
- **`--iserver HOST`** wires an interactsh (out-of-band) server into nuclei and nikto, and both are skipped without it. nuclei gets it as its own native `-iserver` flag, so OOB-dependent templates actually fire. nikto has no OOB feature to plug into, so it only gets the host as an `X-Forwarded-Host` canary header — a real SSRF-probing trick, but nothing here reads nikto's callbacks for you, so check your interactsh server yourself.
- **ffuf redirect follow-up:** when a hit is a redirect (3xx with a `Location`), the tool follows that location once after the scan and shows what it actually leads to — so a `302` that lands on a live `200` page doesn't look like a dead end next to all the other hits.
- The IIS scan first checks whether the server leaks short names at all. If it does, it lists the 8.3 names it found (directories and files) together with the actual names it could work out, plus the scanner's own full report — the verdict, which HTTP method/suffix triggered it, every `Warning(s)` line, and `Extra information` (request counts, etc.) — not just the one-line summary.
- **`--only ffuf,nikto`** / **`--skip ffuf,sslscan`** — run just a subset of the six scanners, or run all of them except a few. Comma-separated, case-insensitive, pick from `ffuf, sslscan, nuclei, nikto, header, iis`. The two can't be combined in one run.
- Before each run, nuclei's installed engine and nuclei-templates versions are checked against GitHub's latest release. If either is behind, `nuclei` is SKIPPED with the current → latest versions and the exact update command, instead of silently scanning with stale templates. If the check itself fails (offline, GitHub rate limit, nuclei not installed), it says nothing and the scan proceeds as normal — it only ever blocks on a confirmed-outdated version, never on a failed check.
- When a tool finishes, its results print above the live dashboard instead of making you wait for the slowest one.
- **Safe mode (`--safe`)** for targets that must not be hammered: at most 10 requests/second in total (`--rate N` to change it), one scanner at a time, intrusive nuclei templates off. See [Safe mode](#safe-mode).
- Results are cached: re-running the same target + profile replays the old scan — a *complete* prior scan replays no matter what else differs (even a bare `main.py web target` with no other flags), a partial one needs wordlist/proxy/session/safe/etc. to match too (see the caching note under Usage below). `--rescan` forces a fresh one.
- `--help` / `-h` (or running with no arguments) prints all options grouped by purpose, plus examples.
- `--reports` swaps to a light theme so tables screenshot decently.
- Runs on Windows — if the binaries aren't there it offers to install them into `./bin/` or just re-runs itself inside WSL.
- Ctrl+C kills the child processes (no orphaned ffuf) and logs are line-buffered so partial output survives.

## TUI

```
╭──────── ESSENTIALSEC ▸ https://target.com · web ────────╮
│     tool     status   elapsed  stat        output                │
│ ✔   ffuf     DONE       00:02  hits 8      swagger/              │
│ ✔   sslscan  DONE       00:07  ciphers 17  rec:6 sec:3 wk:8      │  # + TLS/SSL config checks
│ ⠋   nuclei   RUNNING    00:40  findings 3  [info] ghost-pan…     │
│ ✔   header   DONE       00:02  issues 8    bad:2 missing:3…      │
│ ⠋   nikto    RUNNING    00:35  findings 4  /: Retrieved x-pow…   │
│ ⠋   iis      RUNNING    00:21  items 0     checking for IIS 8…   │
╰───── tasks 3/6 · elapsed 00:40 · logs result/target.com/scans/ ──╯
```

Completion blocks print above the dashboard as each tool finishes:

```
╭─────────────────── sslscan ▸ TLS/SSL analysis ───────────────────╮
│   cipher                          tls       bits   security     │
│  ─────────────────────────────────────────────────────────────  │
│   TLS_AES_256_GCM_SHA384 ★        TLSv1.3    256   recommended  │
│   ECDHE-RSA-AES128-SHA256         TLSv1.2    128   weak         │
│   AES256-SHA256                   TLSv1.2    256   weak         │
╰────── recommended:6 secure:3 weak:8 · ★ = preferred ────────────╯
```

Cipher names are OSC-8 hyperlinks to their ciphersuite.info page.

```
╭──────────────────── header ▸ owasp secure headers ─────────────────────╮
│   header                     status   value               note          │
│  ────────────────────────────────────────────────────────────────────  │
│   Content-Security-Policy    bad      default-src 'sel…   'unsafe-inl… │
│   X-Powered-By               leak     Next.js             discloses f… │
│   Cross-Origin-Embedder-Po…  missing  —                   cross-origi… │
│   Strict-Transport-Security  weak     max-age=300         max-age < 1… │
│   X-XSS-Protection           bad      1; mode=block       legacy XSS … │
│   Set-Cookie (sid)           weak     sid=abc             missing Sec… │
╰──────── bad:2 leak:1 missing:3 weak:2 info:3 ok:7 · 7 ok hidden ───────╯
```

Header names link to their section on the OWASP page. `ok` rows are hidden in the TUI (counted in the subtitle) — the full table is in `headers.txt`.

| Status | Meaning |
|---|---|
| `bad` | insecure on purpose: CSP with `'unsafe-inline'`/`*`, `X-Frame-Options: allow-from`, `Referrer-Policy: unsafe-url`, `ACAO: *` + credentials, reflected `Origin`, `SameSite=None` without `Secure` |
| `leak` | discloses software/version — `Server`, `X-Powered-By`, `X-AspNet-Version`, the whole OWASP disclosure list |
| `missing` | recommended header not sent (HSTS, CSP, COOP/COEP/CORP, Permissions-Policy, …) |
| `weak` | there but below the OWASP proposal — short HSTS `max-age`, no `includeSubDomains`, CSP missing `frame-ancestors`/`form-action`/`base-uri`, cacheable `Cache-Control` |
| `deprecated` | `Feature-Policy`, `Expect-CT`, `Public-Key-Pins` still being sent |
| `info` | situational — `Clear-Site-Data` (only makes sense on logout), `Integrity-Policy`, `Server` without a version |
| `ok` | fine |

```
╭────────────────── iis ▸ short name (8.3) scanner ──────────────────╮
│ Result: Vulnerable!                                                │
│ Used HTTP method: DEBUG                                            │
│ Suffix (magic part): \a.asp                                        │
│   type   short name            actual name                         │
│  ────────────────────────────────────────────────────────────────  │
│   dir    ASPNET~1              -                                   │
│   dir    UPLOAD~1              -                                   │
│   file   CONFIG~1.CON          CONFIG                              │
│ Warning(s):                                                        │
│   · Question mark character was blocked — manual check needed      │
│ Extra information:                                                 │
│   · Number of sent requests: 756                                   │
╰──────────────────── vulnerable · 2 dirs, 1 files ──────────────────╯
```

It can be "vulnerable" (DEBUG/OPTIONS method worked) with zero names actually resolved — the table is then just skipped and you still get the Result/method/suffix/warnings block instead of a bare "vulnerable · 0 dirs, 0 files" line. When the server isn't affected at all, the block just says `not vulnerable / nothing found`. The raw scanner output is in `iis.txt`.

```
╭──────────────────── nikto ▸ web server scan ────────────────────╮
│   id      where        finding                                  │
│  ──────────────────────────────────────────────────────────────  │
│   000287  /            Retrieved x-powered-by header: PHP/5.2.4. │
│   013587  /            Suggested security header missing: x-con… │
│   001546  /admin.htm   This might be interesting.                │
╰──────────── 3 findings · 2395 requests · 3 errors ──────────────╯
```

The full nikto output is in `nikto.txt` and nikto's own JSON report in `nikto.json`.

## Install

Two steps, same on Kali/Linux and Windows. If anything's still missing when you actually run a scan, the tool offers to install it right there (`[i]nstall` / `[s]kip`, plus `[w]sl` on Windows) — none of this is mandatory up front.

**1. Python packages** (`pip`/`python3` not found on Windows? use `py -3` instead):

```bash
python3 -m pip install -r requirements.txt
# Kali/Debian "externally-managed-environment" error → add --break-system-packages
```

**2. Scanner binaries** — the bundled installer grabs the right build for your OS straight from each project's GitHub releases, no admin/root, into `./bin/` (auto-added to `PATH`):

```bash
python3 install_tools.py            # install whatever's missing
python3 install_tools.py --all      # reinstall everything
python3 install_tools.py ffuf       # just one — also: sslscan, nuclei, iis, nikto
```

`iis` and `nikto` additionally need a runtime the installer can't install for you — it only checks and tells you the exact command:

| | Linux/Kali | Windows |
|---|---|---|
| **Java** (for `iis`) | `sudo apt install default-jre` | `winget install EclipseAdoptium.Temurin.21.JRE` |
| **Perl + modules** (for `nikto`) | `sudo apt install perl libxml-writer-perl libnet-ssleay-perl` | install [Strawberry Perl](https://strawberryperl.com), then `cpan XML::Writer Net::SSLeay` |

Missing either only skips that one scanner — everything else still runs.

Kali/Debian shortcut, one line for almost all of it:
```bash
sudo apt install python3-rich python3-requests ffuf sslscan nuclei nikto seclists default-jre perl libxml-writer-perl libnet-ssleay-perl
python3 -m pip install --break-system-packages -r requirements.txt
```

## Usage

```bash
python3 main.py web https://example.com       # web profile scan
python3 main.py api https://api.example.com   # api profile scan
python3 main.py api 10.0.0.5                  # bare IP, defaults to https
python3 main.py web example.com:8443          # explicit port
python3 main.py example.com -w /tmp/list.txt  # skip the profile, use your own list
python3 main.py web example.com --proxy 127.0.0.1:9050   # all traffic via SOCKS5
python3 main.py web https://example.com --random-agent   # random browser UA, helps dodge a naive WAF rule

# nuclei and nikto need an interactsh server (OOB callbacks) or they're skipped
python3 main.py web https://example.com --iserver chxvpmx6hvgm89o69u0w5mc73y9pxfl4.oastify.com
python3 main.py web https://example.com --proxy socks5h://192.168.0.104:1080 --iserver chxvpmx6hvgm89o69u0w5mc73y9pxfl4.oastify.com

# authenticated scan — attach your session
python3 main.py web https://example.com \
  -H "Cookie: sessionid=abc123" \
  -H "Authorization: Bearer eyJ..."

# gentle scan — max 10 requests/second, one tool at a time
python3 main.py web https://example.com --safe

# run just ffuf, or everything except ffuf and sslscan
python3 main.py web https://example.com --only ffuf
python3 main.py web https://example.com --skip ffuf,sslscan
python3 main.py web https://example.com --rate 3 -w small-list.txt

# help
python3 main.py --help        # also -h, or run with no arguments
```

### `--help`

`--help` (or `-h`) lists the profile and target arguments and every option, grouped into panels: *Scan options*, *Authenticated scans*, *Safe mode (anti-DoS)*, *Output* and *Tools*, followed by copy-paste examples. Running the script with no arguments at all prints the same screen. It is generated from the option definitions in `main.py`, so it always matches the real flags. The help text is not repeated here, so check the screen for the current list.

| Flag | Effect |
|---|---|
| `--safe` | Safe mode: max 10 requests/second in total, scanners run one after another, intrusive nuclei templates off, ffuf stops on error floods. Details in [Safe mode](#safe-mode) |
| `--rate N` | Max requests/second in safe mode, 1–50 (default 10). Implies `--safe`; values outside 1–50 are rejected |
| `--help`, `-h` | Show the help screen |
| `--wordlist PATH`, `-w PATH` | Custom ffuf wordlist. Overrides the profile default; with no profile at all the run counts as `custom`. Windows paths get mapped into WSL |
| `--reports` | Light theme — white background tables, meant for screenshots |
| `--rescan` | Ignore the cache, run everything again |
| `--proxy IP:PORT` | Push all scanners through a proxy. Bare `ip:port` means `socks5://`; also accepts `socks5h://`, `http://`, and `user:pass@` auth. ffuf gets `-x`, nuclei gets `-proxy`, header uses `requests` with `socks5h` (remote DNS). sslscan and the IIS jar can't use a SOCKS proxy themselves, so the tool starts a small local forwarder for them that dials the target through your proxy — no `proxychains4` needed, works on Windows too. Details in [Using a proxy](#using-a-proxy) |
| `--header "Name: value"`, `-H` | Extra request header, repeatable. ffuf and nuclei get `-H`, nikto gets `-Add-header`, the header check sends it itself (a `Cookie` goes into the cookie jar scoped to the target host, and all of them are dropped again if a redirect leaves that host), the IIS scan gets it through its config (`Cookie` → the scanner's cookie field, everything else → extra headers). sslscan is TLS-only and doesn't use it |
| `--iis-jar PATH` | Location of `iis_shortname_scanner.jar`. Default: `./bin/`, then next to the script |
| `--nikto PATH` | Location of nikto: the `nikto.pl` file, the `nikto` folder or the `program/` folder inside it, or a `nikto` executable. Default: `./bin/nikto/`, a `nikto/` folder next to the script, then `PATH` |
| `--random-agent` | Pick one random desktop/mobile browser User-Agent for this run and send it from every tool that takes a custom header: ffuf and nuclei (`-H`), nikto (`-Add-header`), the header check, and the IIS jar's config. One UA for the whole scan, not a fresh one per request. If you already pass your own `-H "User-Agent: ..."`, that one wins and `--random-agent` doesn't override it. sslscan is TLS-only and has nothing to send it on, so it's unaffected |
| `--iserver HOST` | Interactsh server (out-of-band collaborator), e.g. `abc123.oastify.com` — **required to run nuclei and nikto**; without it both are SKIPPED, same as a missing binary. nuclei gets it natively (`-iserver`), so OOB-based templates (blind SSRF, RCE, etc.) work as nuclei intends. nikto has no interactsh/OOB support at all — it only gets the host planted in an `X-Forwarded-Host` header as a passive SSRF canary, so you still have to watch your own interactsh server for a callback; the tool doesn't poll it for you |
| `--only ffuf,nikto` | Run **only** the listed scanners — everything else shows as SKIPPED (`not in --only`). Case-insensitive, comma-separated, from `ffuf, sslscan, nuclei, nikto, header, iis`. Can't be combined with `--skip` |
| `--skip ffuf,sslscan` | Run every scanner **except** the listed ones — those show as SKIPPED (`--skip`). Same name list as `--only`. Can't be combined with `--only` |

Cache matching always requires the **exact same target URL** (scheme, host, port, path, query — not just the host) and the **same profile** (`web`/`api`). Results are stored per host, not per path (`result/HOST/scans/`), so scanning a different path on the same host always triggers a fresh scan rather than reusing — or overwriting — another page's results.

Beyond target + profile, it depends on whether the cached run is **complete** (all six scanners actually finished — none skipped or failed):

- **Complete cache** → replayed regardless of this run's `-w`/`--wordlist`, `--proxy`, `-H`, `--safe`/`--rate`, `--random-agent`, `--iserver`, `--only`/`--skip` — even if every one of them differs from what produced it, or you just ran a bare `main.py web target` with none of them at all. A finished result is more useful than forcing a rescan over flags you may not have even meant to repeat.
- **Incomplete cache** (something skipped or failed — e.g. nuclei/nikto skipped for lack of `--iserver` last time) → every one of those flags has to match exactly, so a skip from last time doesn't quietly get replayed as if it were a real result.

Either way, `--rescan` always forces a fresh scan regardless of any of this.

### Scan profiles

| Profile | ffuf wordlist | nuclei |
|---|---|---|
| `web` | `raft-medium-directories.txt` (~30k dirs) | default templates |
| `api` | `api/api-endpoints.txt` | `-as` tech-detect |

Tune them in the `TEMPLATES` dict at the top of `main.py` — wordlist path, ffuf `-t`/`-timeout`, nuclei args. The IIS scan uses 10 threads (`IIS_THREADS`); don't push it far, a high value can knock an IIS server over. In safe mode these speed settings are replaced by the limits below.

## Safe mode

For targets that are fragile, shared, or where you were told "no load testing": `--safe` keeps the scan slow on purpose so it can't turn into a denial of service.

```bash
python3 main.py web https://example.com --safe          # 10 requests/second
python3 main.py web https://example.com --rate 3        # slower, still safe mode
```

What changes compared with a normal scan:

| Scanner | Normal | Safe mode |
|---|---|---|
| all of them | run in parallel | run **one at a time**, lightest first: `header` → `sslscan` → `iis` → `nuclei` → `nikto` → `ffuf`. The target only ever sees one scanner, so the total stays at or under the rate limit |
| `ffuf` | `-t 50` (50 threads) | `-t 3 -rate N` plus `-se -sf`: stops itself when requests keep failing or nearly everything comes back 403 (WAF/ban) |
| `nuclei` | default concurrency | `-rl N -c 2 -bs 2` and the tags `dos`, `intrusive`, `bruteforce`, `fuzz` excluded |
| `sslscan` | no pause | `--sleep` of 1000/N ms between requests |
| `iis` | 10 threads | single thread, 1000/N ms pause after every request |
| `nikto` | full speed (about 860 requests/second against a local test server) | `-Pause` of 1000/N ms between requests and `-Tuning x6`, which leaves out nikto's denial-of-service test group |
| `header` | 2 requests | unchanged (2 requests are already harmless) |

The dashboard title shows `safe N rps`, and tools waiting for their turn show as `QUEUED`. Ctrl+C also stops the next scanner from starting.

**It is slow.** At 10 requests/second the default `web` wordlist (~30k entries) takes close to an hour for ffuf alone, and a full nikto run sends thousands of requests, so at the same rate it takes a good while too. Use a smaller list with `-w`, accept a lower coverage, or raise `--rate` only if the owner agreed to it. Raising it up to the maximum of 50 is still far below the normal profile, but it is no longer "gentle".

Limits to be aware of:

- It is a rate limiter, not a guarantee. A very small or already struggling server can still be hurt by a few requests per second, so ask the owner first and start with `--rate 2` or `3` if unsure.
- Tested here: the IIS jar with `--rate 50` against a local server averaged 24 requests/second with a peak of 28 in any one second (normal mode: 162 average, 240 peak), and the one-at-a-time order was checked. nikto with `--rate 4` averaged 3.8 requests/second with a peak of 4 in any one second. The limits for ffuf, nuclei and sslscan come from their own flags (`-rate`, `-rl`, `--sleep`) and were not measured, so watch the first run against a new target.
- The nuclei tag exclusion is best effort: it depends on how each template author tagged it. Review which templates your nuclei version runs if the target is sensitive.
- It does not replace permission. Only scan systems you own or are authorized to test.

## Using a proxy

```bash
python3 main.py web https://example.com --proxy 127.0.0.1:9050              # SOCKS5 (Tor, ssh -D, ...)
python3 main.py web https://example.com --proxy http://127.0.0.1:8080       # HTTP proxy (Burp, mitmproxy, ...)
python3 main.py web https://example.com --proxy socks5h://user:pass@10.0.0.2:1080
```

A bare `ip:port` means SOCKS5. Host names are always resolved by the proxy, not on your machine. How each scanner gets there:

| Scanner | How `--proxy` is applied |
|---|---|
| `ffuf` | native: `-x` |
| `nuclei` | native: `-proxy` |
| `header` | native: `requests` with `socks5h` (needs PySocks, part of `requirements.txt`) |
| `sslscan` | has no proxy support, so the tool opens a local relay on `127.0.0.1:<random port>` that connects to the target through your proxy and points sslscan at it. The real host name is still sent as SNI (`--sni-name`), so the certificate you get is the right one. Because sslscan talks to the relay, its log (`sslscan.txt`) says `127.0.0.1` instead of the target name |
| `nikto` | nikto's own `-useproxy` takes HTTP proxies only (and does no DNS lookup of its own when one is set, so names that only the proxy can resolve work). With an HTTP proxy it is used as is, `user:pass@` logins included; with a SOCKS5 proxy the same local HTTP→SOCKS5 forwarder as for the IIS jar is started |
| `iis` | the jar only speaks HTTP proxies and can't log in to them. With an HTTP proxy it uses it directly; with a SOCKS5 proxy the tool starts a local HTTP proxy for it that forwards to your SOCKS5 proxy (http and https targets, logins work) |

Both helpers live only for the duration of the scan, listen on `127.0.0.1` only, and are stopped afterwards. Before sslscan, nikto or the IIS scan start, the proxy route to the target is checked once; if the proxy is down or refuses the target, that scan fails right away with the reason (`--proxy: cannot reach proxy ...`) instead of hanging. Supported upstream proxies are SOCKS5 (with or without user/password) and HTTP `CONNECT`; no TLS to the proxy itself.

## Output

```
result/
  .cache/ciphers.json          # ciphersuite.info DB, cached 30 days
  <host>/scans/
    ffuf.txt                   # ffuf markdown report
    ffuf_redirects.json        # redirects ffuf found → the status code each one actually leads to
    sslscan.txt                # sslscan log + cipher analysis table appended
    sslscan.xml                # what the cipher analysis is parsed from
    nuclei.txt                 # nuclei findings
    headers.txt                # raw response headers + OWASP analysis table
    headers.json               # response snapshot, re-graded on cache replay
    iis.txt                    # IIS short name scanner output
    nikto.txt                  # nikto stdout (what the findings are parsed from)
    nikto.json                 # nikto's own JSON report
    meta.json                  # completion marker → enables cache reuse (type, wordlist, proxy, session hash, safe rate, random-agent, iserver, only/skip)
```

`headers.txt` ends with a markdown table like:

```
| Header | Status | Value | Note | Recommended |
| [Strict-Transport-Security](...#strict-transport-security) | missing | — | SSL-strip possible | max-age=63072000; includeSubDomains |
```

## Notes on how it works

- Each scanner runs in a thread via `Popen` wrapped in `stdbuf -oL`; stdout lines stream into the dashboard (spinner, counters, last line) and into the log files. Child processes get no stdin, so a tool can never prompt over the live display.
- `header` is in-process Python (`secheaders.py`), no subprocess — ffuf, sslscan and nuclei are binaries, `nikto` is a Perl script and `iis` is a Java jar. For an authenticated scan `headers.txt` gets a line naming the headers that were sent; their values are never written to `headers.txt` or `headers.json`.
- The IIS jar reads its settings from a config file. The tool writes a temporary one per run (user-agent, your session headers/cookie, HTTP proxy), passes it to the jar and deletes it afterwards, so session secrets are not left on disk.
- The ciphersuite.info DB is fetched once and cached for 30 days in `result/.cache/`; offline it falls back to the cache, then to `unknown` ratings.
- `meta.json` is only written when all workers finish. Kill a scan halfway and there's no meta → next run rescans automatically. Meta records the type, wordlist, proxy, the safe-mode rate and a short hash of the session headers (never the headers themselves), so scanning the same host differently — or with a different session, or with/without `--safe` — also rescans.
- Header grading for a cached run re-runs `analyze()` over `headers.json`, so if the rules get smarter later, old scans pick up the new verdicts for free.
- A cache written before the IIS scan existed replays without an IIS block, and one written before nikto was added replays with nikto skipped (no `nikto.txt`); run with `--rescan` to include them.
- nikto runs with `-nocheck -ask no -nointeractive` so it never waits for input, and with `-Format json` for the report; findings come from its stdout because that is also where its errors show up.

## Windows → WSL

Run `python main.py` from Windows Python and, if the tools aren't installed natively, it re-executes itself inside WSL — same argv, `C:\...` → `/mnt/c/...` path mapping, `COLORTERM`/`TERM` set so the colors work, results written back to the same `result/` dir. If the tools *are* on Windows it just runs natively.

## Interrupts

`Ctrl+C` / `timeout` / SIGTERM: terminate every child process, give the threads a moment to flush their line-buffered logs, exit 130. Partial results stay in `result/<host>/scans/`.

## Security notes

- Only scan systems you own or have written permission to test. The IIS scanner sends several hundred requests, nikto several thousand, and ffuf/nuclei many more.
- Session headers are passed to ffuf, nuclei and nikto as command-line arguments, so other users on the same machine can see them in `ps` while the scan runs. Use a throwaway or short-lived session, and run the tool on a machine you control.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `wordlist not found` | install `seclists` or point `TEMPLATES[*]["ffuf_wordlist"]` somewhere else |
| cipher `security: unknown` | you were offline with no cache — run once with internet to warm `result/.cache/ciphers.json` |
| `iis` SKIPPED: `java not found` | install a JRE (`apt install default-jre`) and make sure `java` is on `PATH` |
| `iis` SKIPPED: `iis_shortname_scanner.jar not found` | put the jar in `./bin/` or next to the script, or pass `--iis-jar PATH` |
| `iis` SKIPPED: `--proxy: the iis jar can't log in to an HTTP proxy` | the jar has no proxy login. Use a SOCKS5 proxy (handled by the built-in bridge, logins work there) or an HTTP proxy without `user:pass@` |
| `sslscan` / `iis` FAILED: `--proxy: cannot reach proxy ...` | the proxy isn't running or the address is wrong — check `ip:port` (and that your SSH tunnel / Tor / Burp is up) |
| `sslscan` / `iis` FAILED: `--proxy: SOCKS5 proxy could not connect to host:port: ...` | the proxy is fine but refuses or can't reach that target (ruleset, host/network unreachable, connection refused) |
| `nikto` SKIPPED: `perl not found` / `nikto not found` | install perl (`apt install perl`) and nikto (`python3 install_tools.py nikto` or `apt install nikto`), or pass `--nikto PATH` |
| `nikto` FAILED: `Required module not found: XML::Writer` | `sudo apt install libxml-writer-perl` (or `cpan XML::Writer`) |
| `nikto` FAILED on an `https://` target with an SSL / `Net::SSLeay` message | `sudo apt install libnet-ssleay-perl` (or `cpan Net::SSLeay`) |
| `nikto` FAILED: `Unable to connect to host:port` / `Cannot resolve hostname ...` | nothing is listening there, the name doesn't resolve from your machine (with `--proxy` the proxy resolves it), or a firewall is in the way |
| `nikto` shows `stopped early (error limit)` | nikto gave up after 20 request errors; the target is probably blocking you or rate-limiting. Check `nikto.txt`, and try again with `--safe` |
| `nuclei` / `nikto` SKIPPED: `requires --iserver HOST` | pass `--iserver abc123.oastify.com` (your own interactsh server) — both are skipped without one |
| `nuclei` SKIPPED: `outdated: engine/templates vX→vY — run: ...` | run the printed command(s) (`nuclei -update` and/or `nuclei -update-templates`), then rerun the scan. This only fires when a confirmed newer release exists on GitHub — offline or rate-limited checks are ignored and the scan proceeds |
| a scanner SKIPPED: `not in --only` / `--skip` | expected — you excluded it with `--only`/`--skip`. Drop the flag (or add the name) to run it |
| `invalid --only` / `invalid --skip` | one of the comma-separated names isn't a real scanner — valid ones are `ffuf, sslscan, nuclei, nikto, header, iis` |
| `--only and --skip can't be combined` | pick one of the two, not both, in the same run |
| scan reruns instead of showing a cached result | target URL (full path/query, not just host) and profile always have to match. Beyond that: if the cached run was **complete** (all six scanners finished), everything else is ignored and it replays regardless — so this almost always means that run wasn't complete (something was SKIPPED/FAILED last time), in which case `--proxy`, `-H`, `--safe`/`--rate`, `--random-agent`, `--wordlist`, `--iserver`, `--only`/`--skip` all have to match the run that produced `meta.json` exactly. A different page under the same host is always a fresh scan, by design. Also check `meta.json` actually exists in `result/HOST/scans/` at all: it's written only when a scan finishes clean, so an interrupted (Ctrl+C'd) or crashed run leaves no cache to replay next time |
| ffuf hit's redirect shows `(?)` instead of a status | the follow-up request to that `Location` failed (unreachable, needs the same `--proxy`/`-H` but couldn't reach it, etc.) — check `ffuf_redirects.json` is even being written; `python3 'requests'` must be installed for this, same as the header check |
| `--random-agent` doesn't seem to change anything | it's one UA for the whole run, shown nowhere in the TUI itself — check a tool's own log (`ffuf.txt`'s not useful here, but `headers.txt`'s "headers sent" line, or a packet capture) to confirm; it also never overrides a `User-Agent` you passed yourself with `-H` |
| `iis` says `not vulnerable` on a site you know is IIS | the scanner sometimes needs a second try, and many servers aren't affected (patched, or short names disabled) — run with `--rescan` once more |
| `iis` SKIPPED even though the jar is in `bin/` | `bin/` is relative to the script, not your current directory — check the filename is exactly `iis_shortname_scanner.jar` |
| `cannot execute binary file` (Git Bash on Windows) | Git Bash resolves the extensionless Linux binary in `bin/` before the `.exe` — run from cmd/PowerShell or inside WSL |
| `socks5 proxy needs PySocks` | `pip install 'requests[socks]'` |
| empty `sslscan.txt` after Ctrl+C | scan was mid-flight; logs are line-buffered so earlier lines persist — `--rescan` |
| target rate-limits you | default is ffuf `-t 50` + nuclei `-as`; public sites will throttle — use `--safe` / `--rate N`, or tune `TEMPLATES` |
| `invalid --rate` | `--rate` takes a whole number from 1 to 50 |
| `--safe` scan takes forever | that is the point — ffuf has to go through the whole wordlist at ≤ N requests/second. Use a smaller `-w` list or a higher `--rate` (only with the owner's OK) |
| `--safe` ffuf stopped early | `-se -sf` ended it because requests kept failing or ~all answers were 403 — usually a WAF or ban. Wait, check the target is up, then run again with a lower `--rate` |
| `--help` shows no panels or colors | `rich` isn't installed — `pip install -r requirements.txt` |