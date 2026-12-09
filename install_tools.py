#!/usr/bin/env python3
"""Basic Necessary Tools installer — fetches ffuf / nuclei / sslscan / the IIS scanner jar.

ffuf + nuclei install from official GitHub release binaries into ./bin
(no root needed; basic_necessary_tools.py prepends ./bin to PATH automatically).

sslscan:
  - Windows: prebuilt sslscan.exe from the rbsec/sslscan GitHub release zip
  - Linux: builds from source (gcc/make/openssl headers) or falls back to apt

iis:
  - downloads iis_shortname_scanner.jar (irsdl/IIS-ShortName-Scanner, the
    jar lives in the repo's release/ folder) into ./bin
  - needs Java at run time; this installer only checks for it and tells you
    how to install it (it never installs Java itself)

nikto:
  - gets sullo/nikto (a Perl script, not a binary) into ./bin/nikto/ with
    `git clone --depth 1`, or from the GitHub tarball when git is missing
  - needs Perl at run time plus the perl module XML::Writer (and Net::SSLeay
    for https targets); this installer only checks for them and prints the
    install command (it never installs Perl or modules itself)
  - on Debian/Kali `sudo apt install nikto` also works: it is found on PATH

Usage:
    python3 install_tools.py              # install whatever is missing
    python3 install_tools.py --all        # force (re)install of everything
    python3 install_tools.py ffuf nuclei  # install specific tools
    python3 install_tools.py iis          # just the IIS short name scanner jar
    python3 install_tools.py nikto        # just nikto
"""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BIN_DIR = HERE / "bin"
IS_WIN = os.name == "nt"
ARCH = {"AMD64": "amd64", "x86_64": "amd64", "aarch64": "arm64", "ARM64": "arm64"}.get(
    platform.machine(), "amd64"
)

RELEASES = {
    "ffuf": ("ffuf/ffuf",
             rf"windows_{ARCH}\.zip$" if IS_WIN else rf"linux_{ARCH}\.tar\.gz$"),
    "nuclei": ("projectdiscovery/nuclei",
               rf"windows_{ARCH}\.zip$" if IS_WIN else rf"linux_{ARCH}\.zip$"),
}
SSLSCAN_REPO = "rbsec/sslscan"
IIS_REPO = "irsdl/IIS-ShortName-Scanner"
IIS_JAR = "iis_shortname_scanner.jar"
IIS_JAR_URL = f"https://raw.githubusercontent.com/{IIS_REPO}/master/release/{IIS_JAR}"
IIS_RELEASE_PAGE = f"https://github.com/{IIS_REPO}/tree/master/release"
NIKTO_REPO = "sullo/nikto"
NIKTO_DIR = BIN_DIR / "nikto"
NIKTO_SCRIPT = NIKTO_DIR / "program" / "nikto.pl"
NIKTO_GIT = f"https://github.com/{NIKTO_REPO}"
NIKTO_TARBALL = f"https://github.com/{NIKTO_REPO}/archive/refs/heads/main.tar.gz"
TOOLS = ("ffuf", "sslscan", "nuclei", "iis", "nikto")


def log(m): print(f"[*] {m}")
def ok(m): print(f"[+] {m}")
def err(m): print(f"[-] {m}")


def api_latest(repo):
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases/latest",
        headers={"User-Agent": "basic-necessary-tools-installer",
                 "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "basic-necessary-tools-installer"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        got = 0
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            f.write(chunk)
            got += len(chunk)
            if total:
                print(f"\r    {got * 100 // total:3d}% ({got // 1024} KiB)", end="", flush=True)
    if total:
        print()


def extract_binary(archive, want_name, dest):
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            member = next(
                n for n in z.namelist() if Path(n).name.lower() == want_name.lower()
            )
            dest.write_bytes(z.read(member))
    else:
        with tarfile.open(archive) as t:
            member = next(
                m for m in t.getmembers() if Path(m.name).name == want_name
            )
            dest.write_bytes(t.extractfile(member).read())
    dest.chmod(0o755)


def install_release(tool):
    repo, pattern = RELEASES[tool]
    log(f"{tool}: fetching latest release from {repo}…")
    rel = api_latest(repo)
    tag = rel.get("tag_name", "?")
    asset = next(
        (a for a in rel.get("assets", []) if re.search(pattern, a.get("name", ""), re.I)),
        None,
    )
    if not asset:
        plat = "windows" if IS_WIN else "linux"
        err(f"{tool}: no {plat}_{ARCH} asset in {tag}")
        return False
    log(f"{tool}: {tag} → {asset['name']}")
    with tempfile.TemporaryDirectory() as td:
        arc = Path(td) / asset["name"]
        download(asset["browser_download_url"], arc)
        exe = f"{tool}.exe" if IS_WIN else tool
        extract_binary(arc, exe, BIN_DIR / exe)
    ok(f"{tool} {tag} → {BIN_DIR / exe}")
    return True


def _have_ssl_headers():
    return any(
        Path(p).exists()
        for p in ("/usr/include/openssl/ssl.h", "/usr/local/include/openssl/ssl.h")
    )


def install_sslscan():
    if IS_WIN:  # prebuilt cross-compiled sslscan.exe in the release zip
        log("sslscan: fetching latest release from rbsec/sslscan…")
        rel = api_latest(SSLSCAN_REPO)
        tag = rel.get("tag_name", "?")
        asset = next(
            (a for a in rel.get("assets", []) if a.get("name", "").endswith(".zip")),
            None,
        )
        if not asset:
            err(f"sslscan: no windows zip in {tag}")
            return False
        log(f"sslscan: {tag} → {asset['name']}")
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / asset["name"]
            download(asset["browser_download_url"], arc)
            extract_binary(arc, "sslscan.exe", BIN_DIR / "sslscan.exe")
        ok(f"sslscan {tag} → {BIN_DIR / 'sslscan.exe'}")
        return True
    if all(shutil.which(x) for x in ("git", "make", "gcc")) and _have_ssl_headers():
        log("sslscan: building latest from source…")
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "sslscan"
            rc = subprocess.call(
                ["git", "clone", "--depth", "1",
                 f"https://github.com/{SSLSCAN_REPO}", str(src)]
            )
            if rc == 0 and subprocess.call(["make", "-j4"], cwd=src) == 0 \
                    and (src / "sslscan").exists():
                shutil.copy2(src / "sslscan", BIN_DIR / "sslscan")
                (BIN_DIR / "sslscan").chmod(0o755)
                ok(f"sslscan (git build) → {BIN_DIR / 'sslscan'}")
                return True
            err("sslscan: source build failed — trying apt")
    if shutil.which("apt-get"):
        log("sslscan: installing via apt (sudo may prompt)…")
        rc = subprocess.call(
            "sudo apt-get update -y && sudo apt-get install -y sslscan", shell=True
        )
        if rc == 0 and shutil.which("sslscan"):
            ok("sslscan installed via apt")
            return True
    err("sslscan: failed — need gcc/make/libssl-dev or apt with sudo")
    return False


def _is_iis_jar(path):
    """Sanity check: a real jar whose Main-Class is the IIS short name scanner."""
    try:
        with zipfile.ZipFile(path) as z:
            return b"IISShortNameScannerTool" in z.read("META-INF/MANIFEST.MF")
    except (zipfile.BadZipFile, KeyError, OSError):
        return False


def _java_hint():
    if shutil.which("java"):
        return
    if IS_WIN:
        err("iis: Java not found — install a JRE (e.g. winget install EclipseAdoptium.Temurin.21.JRE)")
    else:
        err("iis: Java not found — install a JRE (sudo apt install default-jre)")


def install_iis():
    log(f"iis: downloading {IIS_JAR} from {IIS_REPO}…")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / IIS_JAR
        try:
            download(IIS_JAR_URL, tmp)
        except Exception as e:
            err(f"iis: download failed ({e}) — get the jar manually from {IIS_RELEASE_PAGE}")
            return False
        if not _is_iis_jar(tmp):
            err(f"iis: downloaded file is not the IIS scanner jar — get it manually from {IIS_RELEASE_PAGE}")
            return False
        BIN_DIR.mkdir(exist_ok=True)
        shutil.copy2(tmp, BIN_DIR / IIS_JAR)
    ok(f"iis → {BIN_DIR / IIS_JAR}")
    _java_hint()
    return True


def _safe_extract_tar(archive, dest):
    """Extract a tarball into dest without its top-level folder.

    Refuses members that would land outside dest; links and devices are skipped."""
    dest = Path(dest).resolve()
    with tarfile.open(archive) as t:
        for m in t.getmembers():
            parts = Path(m.name).parts[1:]  # drop the "nikto-main/" prefix
            if not parts:
                continue
            target = dest.joinpath(*parts).resolve()
            if dest not in target.parents:
                raise RuntimeError(f"unsafe path in archive: {m.name}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(t.extractfile(m).read())


def _perl_hints():
    """Nikto needs perl + XML::Writer (+ Net::SSLeay for https) — check and explain."""
    perl = shutil.which("perl")
    if not perl:
        if IS_WIN:
            err("nikto: Perl not found — install Strawberry Perl (https://strawberryperl.com) and reopen the terminal")
        else:
            err("nikto: Perl not found — install it (Debian/Kali: sudo apt install perl)")
        return
    for mod, pkg, why in (("XML::Writer", "libxml-writer-perl", "required"),
                          ("Net::SSLeay", "libnet-ssleay-perl", "needed to scan https targets")):
        rc = subprocess.call([perl, f"-M{mod}", "-e1"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if rc != 0:
            err(f"nikto: perl module {mod} is missing ({why}) — "
                + (f"cpanm {mod}" if IS_WIN else f"sudo apt install {pkg}   (or: cpanm {mod})"))


def install_nikto():
    if NIKTO_DIR.exists():
        if not NIKTO_SCRIPT.is_file():  # not ours — never delete something we didn't create
            err(f"nikto: {NIKTO_DIR} exists but is not a nikto checkout — remove or rename it and retry")
            return False
        shutil.rmtree(NIKTO_DIR, ignore_errors=True)  # reinstall = fresh copy
    BIN_DIR.mkdir(exist_ok=True)
    done = False
    if shutil.which("git"):
        log(f"nikto: git clone {NIKTO_GIT}…")
        rc = subprocess.call(["git", "clone", "--depth", "1", NIKTO_GIT, str(NIKTO_DIR)])
        done = rc == 0 and NIKTO_SCRIPT.is_file()
        if not done:
            err("nikto: git clone failed — trying the tarball")
            shutil.rmtree(NIKTO_DIR, ignore_errors=True)
    if not done:
        log("nikto: downloading the GitHub tarball…")
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "nikto.tar.gz"
            try:
                download(NIKTO_TARBALL, arc)
                _safe_extract_tar(arc, NIKTO_DIR)
            except Exception as e:
                err(f"nikto: download failed ({e}) — get it from {NIKTO_GIT} and put it in {NIKTO_DIR}")
                shutil.rmtree(NIKTO_DIR, ignore_errors=True)
                return False
    if not NIKTO_SCRIPT.is_file():
        err(f"nikto: {NIKTO_SCRIPT} not found after install")
        return False
    ok(f"nikto → {NIKTO_DIR}")
    _perl_hints()
    return True


def is_installed(tool):
    if tool == "nikto":
        return NIKTO_SCRIPT.is_file() or bool(shutil.which("nikto"))
    if tool == "iis":
        return (BIN_DIR / IIS_JAR).is_file()
    exe = tool + (".exe" if IS_WIN else "")
    return bool(shutil.which(tool) or (BIN_DIR / exe).exists())


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    force = "--all" in sys.argv
    wanted = args or list(TOOLS)
    BIN_DIR.mkdir(exist_ok=True)
    log(f"install dir: {BIN_DIR}  (auto-added to PATH by basic_necessary_tools.py)")
    results = {}
    for t in wanted:
        if t not in TOOLS:
            err(f"unknown tool: {t}")
            continue
        if not force and is_installed(t):
            ok(f"{t}: already installed")
            if t == "iis":
                _java_hint()
            elif t == "nikto":
                _perl_hints()
            results[t] = True
            continue
        try:
            if t == "sslscan":
                results[t] = install_sslscan()
            elif t == "iis":
                results[t] = install_iis()
            elif t == "nikto":
                results[t] = install_nikto()
            else:
                results[t] = install_release(t)
        except Exception as e:  # network/DNS/HTTP failures → clean error, keep going
            err(f"{t}: {e}")
            results[t] = False
    print()
    for t, done in results.items():
        print(("  [ok] " if done else "  [--] ") + t)
    sys.exit(0 if results and all(results.values()) else 1)


if __name__ == "__main__":
    main()