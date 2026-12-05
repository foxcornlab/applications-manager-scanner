#!/usr/bin/env python3
"""Detection-only triage for the ManageEngine Applications Manager
management-socket flaws published 4 Dec 2026.

CVE-2026-121827 is an unauthenticated remote code execution flaw,
CVSS 3.1 9.8 Critical (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,
CWE-306). Applications Manager opened a management socket on all
network interfaces that processed requests without authentication,
and some operations on that socket ran a string from the request as
an operating system command; other operations returned the internal
authorization database or wrote files to arbitrary paths. An
unauthenticated attacker with network access to the socket could run
commands as the Applications Manager service account, read stored
credentials and product configuration, and write server files. The
vendor's own advisory labels the issue High while NVD scores it 9.8
Critical: the scores disagree, the affected range does not, and this
scanner follows the vendor's ranges and NVD's score. Fixed 3 Nov
2026, NVD published 4 Dec 2026 12:18 UTC, reported by Joe Pravder.

CVE-2026-125736 is the sibling flaw on the same socket family, CVSS
3.1 7.5 High (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H, CWE-521): a
default account password in the challenge-response mechanism of the
management shutdown socket let an unauthenticated network attacker
shut the server down. Fixed in build 182100 on 26 Aug 2026, NVD
published 4 Dec 2026 12:18 UTC, reported by dalt4sec. It is a
denial of service, not code execution, but it rides the same
exposed socket, and a build patched for one sibling can still be
open to the other, so both grade here.

Detection only. This scanner never sends a payload, never submits a
form, never completes a login and never sends a crafted request of
any kind. It grades a build number against the fix tables, reads the
build out of a local install (startup logs, install.txt, the About
dialog's source of truth), fingerprints a live web console with
plain GETs, does a bare TCP connect (no bytes sent) to the
documented shutdown port to tell whether that socket is reachable
from the network, and hunts the install's logs for shutdown and
WebNMS socket lines worth a human look. The vendor never published
the port number of the CVE-2026-121827 management socket itself,
so the socket probe covers the documented shutdown port only
(am.shutdown.port, 12000 by default) and the 121827 verdict rests
on the build grade, never on the probe.

No public version-grading scanner was indexed for either CVE when
this tool was written, no Nuclei template existed for either one,
and no public proof of concept was found. No exploitation had been
confirmed and neither CVE was in CISA KEV at the time of writing.
That is the gap this scanner fills.
"""

import argparse
import gzip
import json
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# The advisory table: two CVEs, both NVD-published 4 Dec 2026, both in
# Zoho's December 2026 batch. Ranges are the vendor's own words; the
# vendor labels 121827 High while NVD scores it 9.8 Critical.
# ---------------------------------------------------------------------------

# (cve, cvss31, cwe, vendor_severity, short description)
ADVISORIES = [
    ("CVE-2026-121827", "9.8", "CWE-306", "High",
     "unauthenticated remote code execution through the management "
     "socket: operations on the socket ran a request string as an OS "
     "command, returned the internal authorization database, or wrote "
     "files to arbitrary paths"),
    ("CVE-2026-125736", "7.5", "CWE-521", "High",
     "unauthenticated shutdown through the management shutdown "
     "socket: a default account password in the challenge-response "
     "mechanism let a network attacker shut the server down"),
]

CVE_BY_ID = {entry[0]: entry for entry in ADVISORIES}

# Fix tables, as build-number ranges. A build is a plain six-digit
# integer: 182800, 182900, 183001. "affected" is the vendor's range;
# "fixed" is a list of (low, high) inclusive ranges. Anything in a
# fixed range grades PATCHED, anything at or below the affected
# ceiling and outside every fixed range grades VULNERABLE, anything
# between the ceiling and the first fixed floor grades UNKNOWN:
# no public build is known in those gaps (182801-182899 for
# 121827, 182010-182099 for 125736), and guessing would be worse
# than saying so.
FIX_TABLES = {
    "CVE-2026-121827": {
        "affected_ceiling": 182800,
        "fixed_ranges": [(182006, 182009), (182900, 999999)],
        "fixed_on": "3 Nov 2026",
        "fixed_label": "182900 and above, 182006 to 182009",
    },
    "CVE-2026-125736": {
        "affected_ceiling": 182000,
        "fixed_ranges": [(181104, 181109), (182001, 182009),
                         (182100, 999999)],
        "fixed_on": "26 Aug 2026",
        "fixed_label": "182100 and above, 182001 to 182009, "
                       "181104 to 181109",
    },
}

# Newest public build at the time of writing (21 Nov 2026). A build
# at or above 182900 is patched for 121827; 183001 is the current
# service-pack build.
CURRENT_BUILD = 183001
CURRENT_BUILD_LABEL = "183001 (21 Nov 2026)"

USER_AGENT = ("applications-manager-scanner/1.0 (detection-only; "
              "CVE-2026-121827, CVE-2026-125736)")

# Default ports, all from the vendor's own documentation. Web
# console: 9090 HTTP, 8443 HTTPS. Shutdown socket: am.shutdown.port,
# 12000 by default, configurable in conf/AMServer.properties.
DEFAULT_HTTP_PORT = 9090
DEFAULT_HTTPS_PORT = 8443
DEFAULT_SHUTDOWN_PORT = 12000

# A build number: four to six digits when named ("Build 8010" on
# the old lines, "Build 182800" on the 2026 lines), six digits bare.
# Four digits only count when the word "Build" names them: a bare
# four-digit run would match a year.
BUILD_RE = re.compile(
    r"(?:[Bb]uild(?:\s*(?:No\.?|Number|#))?\s*[:#]?\s*)?(\d{4,6})\b")
# Tighter: a build standing next to the word "Build", or a bare
# six-digit number on a line that names the product or a version.
BUILD_NAMED_RE = re.compile(
    r"[Bb]uild(?:\s*(?:No\.?|Number|#))?\s*[:#]?\s*(\d{4,6})\b")
BUILD_BARE_RE = re.compile(r"\b(\d{6})\b")

# Lines in a startup log that carry the build. The vendor's own
# instruction for finding a build number is to check the stderr or
# StartUpLogs_out files under the logs folder.
LOG_BUILD_PATTERNS = (
    re.compile(r"[Bb]uild(?:\s*(?:No\.?|Number|#))?\s*[:#]?\s*(\d{4,6})"),
    re.compile(r"Applications Manager[^0-9]{0,40}?(\d{6})"),
    re.compile(r"version[^0-9]{0,30}?(\d{6})", re.IGNORECASE),
)


def parse_build(raw):
    """Parse a build number out of a string.

    Returns (build_int, display) or (None, None). Accepts "182800",
    "Build 182800", "Build No. 182800", "18.2.0 (Build 182800)" and
    "v182800". A bare five-digit number is accepted; anything with
    no 5-6 digit run is not a build ("latest", garbage).
    """
    if raw is None:
        return None, None
    text = str(raw).strip()
    match = BUILD_NAMED_RE.search(text)
    if match:
        return int(match.group(1)), match.group(1)
    match = BUILD_BARE_RE.search(text)
    if match:
        return int(match.group(1)), match.group(1)
    match = re.search(r"\b(\d{5})\b", text)
    if match:
        return int(match.group(1)), match.group(1)
    return None, None


def grade_cve(cve_id, build):
    """Grade one build against one CVE.

    Returns (verdict, detail). PATCHED inside a fixed range,
    VULNERABLE at or below the affected ceiling and outside every
    fixed range, UNKNOWN in the gap between the ceiling and the
    first fixed floor, where no public build is known.
    """
    entry = CVE_BY_ID[cve_id]
    (_cve, cvss31, _cwe, _sev, desc) = entry
    table = FIX_TABLES[cve_id]
    for low, high in table["fixed_ranges"]:
        if low <= build <= high:
            return ("PATCHED",
                    "build %d is in the fixed range %s for %s "
                    "(CVSS %s, %s); fixed %s"
                    % (build, table["fixed_label"], cve_id, cvss31,
                       desc, table["fixed_on"]))
    if build <= table["affected_ceiling"]:
        return ("VULNERABLE",
                "build %d is at or below %d, the affected ceiling "
                "for %s (CVSS %s, %s), and outside every fixed "
                "range. Fixed in %s; upgrade now (current build %s)"
                % (build, table["affected_ceiling"], cve_id, cvss31,
                   desc, table["fixed_label"], CURRENT_BUILD_LABEL))
    first_fixed = min(low for low, _high in table["fixed_ranges"]
                      if low > table["affected_ceiling"])
    return ("UNKNOWN",
            "build %d sits between the affected ceiling (%d) and "
            "the next fixed floor (%d) for %s: no public build is "
            "known in that gap, so it cannot be graded. Confirm "
            "the build against the vendor advisory and upgrade to "
            "%s if it predates the fix"
            % (build, table["affected_ceiling"], first_fixed, cve_id,
               table["fixed_label"]))


def grade_all(build):
    """Grade one build against both CVEs.

    Returns (overall_verdict, per_cve list). Overall is VULNERABLE
    if either CVE is, UNKNOWN if either is unknown and none is
    vulnerable, PATCHED only when both are patched.
    """
    per_cve = []
    for entry in ADVISORIES:
        verdict, detail = grade_cve(entry[0], build)
        per_cve.append({"cve": entry[0], "cvss31": entry[1],
                        "cwe": entry[2],
                        "vendor_severity": entry[3],
                        "fixed": FIX_TABLES[entry[0]]["fixed_label"],
                        "verdict": verdict, "detail": detail})
    order = {"VULNERABLE": 2, "UNKNOWN": 1, "PATCHED": 0}
    overall = "PATCHED"
    for item in per_cve:
        if order[item["verdict"]] > order[overall]:
            overall = item["verdict"]
    return overall, per_cve


def _overall_detail(build, overall, per_cve):
    vuln = [c["cve"] for c in per_cve if c["verdict"] == "VULNERABLE"]
    if overall == "PATCHED":
        return ("build %d is patched for both socket CVEs "
                "(fixed in %s for CVE-2026-121827 and %s for "
                "CVE-2026-125736)"
                % (build, FIX_TABLES["CVE-2026-121827"]["fixed_label"],
                   FIX_TABLES["CVE-2026-125736"]["fixed_label"]))
    if overall == "UNKNOWN":
        return ("build %d cannot be graded cleanly: %s"
                % (build, per_cve[0]["detail"] if per_cve else
                   "no build to grade"))
    return ("build %d is vulnerable to %s. Upgrade to build %s or "
            "later to close both socket flaws; a build patched for "
            "the shutdown flaw alone is still open to the RCE"
            % (build, ", ".join(vuln), CURRENT_BUILD))


# ---------------------------------------------------------------------------
# HTTP helpers: plain GETs only, never a POST, never a payload
# ---------------------------------------------------------------------------

def _http_get(url):
    """One plain GET. Returns (status, headers, body, final_url)."""
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", USER_AGENT)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read(262144), resp.url
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(262144)
        except Exception:
            body = b""
        return exc.code, exc.headers, body, getattr(exc, "url", url)
    except Exception as exc:  # DNS failure, refused, timeout
        return None, {}, ("error: %s" % exc).encode(), url


# Markers that say "this is Applications Manager's web console".
# The login page carries the product title and the login form; the
# build number is only sometimes in the page, and the probe says so
# when it is not.
CONSOLE_MARKERS = (
    "manageengine applications manager",
    "applications manager",
    "appmanager",
)


def _markers_in(text):
    low = text.lower()
    found = []
    if "manageengine applications manager" in low:
        found.append("page names 'ManageEngine Applications Manager'")
    if "appmanager" in low:
        found.append("page references 'AppManager'")
    if "login" in low and ("username" in low or "password" in low):
        found.append("login form on the page")
    if "forgot password" in low:
        found.append("'Forgot Password' link (Applications Manager "
                     "login page)")
    return found


def _build_in_page(text):
    """Try to read a build number out of a console page.

    Returns (build_int, display, source_note) or (None, None, None).
    The login page does not reliably disclose the build; this is a
    best-effort read, and a miss is reported as a miss, not a
    clean bill of health.
    """
    match = BUILD_NAMED_RE.search(text)
    if match:
        return int(match.group(1)), match.group(1), \
            "build named on the console page"
    # A bare six-digit build in a version line, e.g. "Version 18.2.0
    # 182800" or a footer carrying the build alone.
    match = re.search(
        r"[Vv]ersion[^0-9]{0,40}?(\d{6})\b", text)
    if match:
        return int(match.group(1)), match.group(1), \
            "build in a version string on the console page"
    return None, None, None


def probe_socket(host, port, timeout=5):
    """Bare TCP connect to the shutdown socket. Sends no bytes.

    Returns (reachable, detail). A connect that succeeds means the
    socket accepts connections from this network position; a
    refusal means nothing is listening there (or it is firewalled);
    a timeout is inconclusive. This says nothing about
    CVE-2026-121827's own socket, whose port the vendor never
    published: it is the CVE-2026-125736 shutdown-socket exposure
    check, and the RCE verdict still rests on the build grade.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    except ConnectionRefusedError:
        return False, ("TCP connect to %s:%d refused: nothing is "
                       "listening on the shutdown port from here"
                       % (host, port))
    except socket.timeout:
        return None, ("TCP connect to %s:%d timed out: filtered or "
                      "unreachable from here, inconclusive"
                      % (host, port))
    except OSError as exc:
        return None, ("TCP connect to %s:%d failed (%s): inconclusive"
                      % (host, port, exc))
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return True, ("TCP connect to %s:%d succeeded: the shutdown "
                  "socket accepts connections from this network "
                  "position — restrict it to localhost or a "
                  "management network" % (host, port))


def probe_url(base_url, socket_port=None, check_socket=True):
    """Probe a live Applications Manager web console.

    At most two plain GETs (http then https on the given base, or
    the single URL given) plus one bare TCP connect to the shutdown
    port. The console does not reliably disclose its build, so a
    probe that finds the console but no build grades UNKNOWN and
    says to grade locally; a build found on the page is graded.
    """
    base = base_url.rstrip("/")
    result = {"target": base_url, "mode": "url", "build": None,
              "build_source": None, "markers": [],
              "socket_reachable": None, "socket_detail": "",
              "verdict": "UNKNOWN", "detail": "", "per_cve": []}
    status, headers, body, _final = _http_get(base + "/")
    text = body.decode("utf-8", "replace") \
        if isinstance(body, bytes) else str(body)
    if status is None:
        result["detail"] = "could not reach %s (%s)" % (base_url,
                                                       text[:120])
        return result
    markers = _markers_in(text)
    result["markers"] = markers
    is_console = any(m in text.lower() for m in CONSOLE_MARKERS)
    if not is_console:
        result["detail"] = (
            "%s answers HTTP %s but nothing on the page names "
            "Applications Manager: this does not look like its web "
            "console. Check the host and the port (web console "
            "defaults: HTTP %d, HTTPS %d)"
            % (base, status, DEFAULT_HTTP_PORT, DEFAULT_HTTPS_PORT))
        return result
    build, display, source = _build_in_page(text)
    host = urllib.parse.urlparse(base).hostname or ""
    port = socket_port if socket_port is not None \
        else DEFAULT_SHUTDOWN_PORT
    if check_socket and host:
        reachable, detail = probe_socket(host, port)
        result["socket_reachable"] = reachable
        result["socket_detail"] = detail
    if build is not None:
        result["build"] = display
        result["build_source"] = source
        overall, per_cve = grade_all(build)
        result["verdict"] = overall
        result["per_cve"] = per_cve
        result["detail"] = _overall_detail(build, overall, per_cve)
        if result["socket_detail"]:
            result["detail"] += " " + result["socket_detail"]
        return result
    result["detail"] = (
        "this is an Applications Manager web console (%s), but the "
        "page discloses no build number, so neither CVE can be "
        "graded from this probe. Grade the build locally with "
        "--local-dir (build in logs/StartUpLogs_out or "
        "conf/install.txt) or --build"
        % "; ".join(markers) if markers else
        "this is an Applications Manager web console, but the page "
        "discloses no build number, so neither CVE can be graded "
        "from this probe. Grade the build locally with "
        "--local-dir (build in logs/StartUpLogs_out or "
        "conf/install.txt) or --build")
    if result["socket_detail"]:
        result["detail"] += " " + result["socket_detail"]
    return result


# ---------------------------------------------------------------------------
# Local install: startup logs, install.txt, AMServer.properties
# ---------------------------------------------------------------------------

# Files worth reading for a build number, in order. The vendor's own
# instruction is to check logs/stderr or logs/StartUpLogs_out.
BUILD_FILES = (
    "logs/StartUpLogs_out",
    "logs/stderr",
    "logs/serverout.txt",
    "conf/install.txt",
    "logs/StartUpLogs_out.txt",
    "logs/stderr.txt",
)


def _build_from_text(text, source):
    """First build number found in text, or (None, None, None)."""
    for pattern in LOG_BUILD_PATTERNS:
        match = pattern.search(text)
        if match:
            try:
                build = int(match.group(1))
            except ValueError:
                continue
            return build, match.group(1), source
    return None, None, None


def _shutdown_port_from_properties(install_dir):
    """Read am.shutdown.port out of conf/AMServer.properties.

    Returns the port int, or DEFAULT_SHUTDOWN_PORT when the file or
    the key is absent.
    """
    path = Path(install_dir) / "conf" / "AMServer.properties"
    try:
        text = path.read_text(errors="replace")
    except Exception:
        return DEFAULT_SHUTDOWN_PORT
    match = re.search(r"(?m)^\s*am\.shutdown\.port\s*=\s*(\d+)\s*$",
                      text)
    if match:
        try:
            return int(match.group(1))
        except ValueError:
            return DEFAULT_SHUTDOWN_PORT
    return DEFAULT_SHUTDOWN_PORT


def _find_install_dir(explicit=None):
    """Resolve the install dir: explicit, then common locations."""
    if explicit:
        return Path(explicit)
    candidates = (
        "/opt/ManageEngine/AppManager",
        "/opt/ManageEngine/ApplicationsManager",
        "/opt/AppManager",
        "/usr/local/ManageEngine/AppManager",
        str(Path.home() / "ManageEngine" / "AppManager"),
    )
    for cand in candidates:
        path = Path(cand)
        if (path / "conf").is_dir() or (path / "logs").is_dir():
            return path
    return None


def check_local_dir(install_dir, check_socket=False):
    """Grade a local Applications Manager install.

    Reads the build from the startup logs or install.txt, reads the
    shutdown port from conf/AMServer.properties, and optionally
    checks whether that socket is reachable on localhost. Returns a
    result dict.
    """
    result = {"target": str(install_dir), "mode": "local-dir",
              "build": None, "build_source": None, "markers": [],
              "socket_reachable": None, "socket_detail": "",
              "verdict": "UNKNOWN", "detail": "", "per_cve": []}
    root = Path(install_dir)
    if not root.is_dir():
        result["detail"] = ("no such directory: %s. Pass the "
                            "Applications Manager home directory "
                            "(the one holding conf/ and logs/)"
                            % install_dir)
        return result
    shutdown_port = _shutdown_port_from_properties(root)
    result["shutdown_port"] = shutdown_port
    found = None
    tried = []
    for name in BUILD_FILES:
        path = root / name
        if not path.is_file():
            continue
        tried.append(name)
        try:
            text = path.read_text(errors="replace")
        except Exception:
            continue
        build, display, _src = _build_from_text(text, name)
        if build is not None:
            found = (build, display, name)
            break
    if found is None:
        result["detail"] = (
            "no build number found in %s under %s. The build is "
            "shown in the web client's About dialog (Hello [admin] "
            "-> About -> License Information) — pass it with "
            "--build" % (", ".join(tried) if tried else
                         "logs/StartUpLogs_out, logs/stderr, "
                         "conf/install.txt (none present)",
                         install_dir))
        return result
    build, display, source = found
    result["build"] = display
    result["build_source"] = ("build %s in %s" % (display, source))
    overall, per_cve = grade_all(build)
    result["verdict"] = overall
    result["per_cve"] = per_cve
    result["detail"] = _overall_detail(build, overall, per_cve)
    if check_socket:
        reachable, detail = probe_socket("127.0.0.1", shutdown_port)
        result["socket_reachable"] = reachable
        result["socket_detail"] = detail
        result["detail"] += " " + detail
    return result


def check_local(check_socket=False):
    """Grade the Applications Manager installed on this host."""
    result = {"target": "this host", "mode": "local", "build": None,
              "build_source": None, "markers": [],
              "socket_reachable": None, "socket_detail": "",
              "verdict": "UNKNOWN", "detail": "", "per_cve": []}
    found = _find_install_dir()
    if found is None:
        result["detail"] = (
            "no Applications Manager install found in the usual "
            "places (/opt/ManageEngine/AppManager and siblings). "
            "Pass the install home with --local-dir, or grade a "
            "build directly with --build")
        return result
    return check_local_dir(found, check_socket=check_socket)


# ---------------------------------------------------------------------------
# Log hunt: shutdown and WebNMS socket lines, reported verbatim
# ---------------------------------------------------------------------------

# The hunt is a heuristic, not a verdict: these lines are the ones a
# human should look at after a socket attack — an unexpected
# shutdown (what CVE-2026-125736 does) and WebNMS management-socket
# errors (the socket CVE-2026-121827 rides). Lines are reported
# verbatim with file and line number; the scanner does not claim
# exploitation from them.
LOG_HUNT_PATTERNS = (
    re.compile(r"shutdown", re.IGNORECASE),
    re.compile(r"webnms", re.IGNORECASE),
    re.compile(r"management\s+socket", re.IGNORECASE),
    re.compile(r"challenge-response", re.IGNORECASE),
)

LOG_FILE_SUFFIXES = {".log", ".txt", ".out", ".gz"}


def _iter_log_files(log_dir):
    root = Path(log_dir)
    if root.is_file():
        yield root
        return
    if not root.is_dir():
        return
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        # Extensionless startup logs (StartUpLogs_out, stderr) are
        # logs too: the vendor's own build-number instruction names
        # them, and they carry no suffix.
        if path.suffix.lower() in LOG_FILE_SUFFIXES \
                or not path.suffix \
                or path.name.lower() in {"startuplogs_out", "stderr",
                                         "serverout", "stdout"}:
            yield path


def _read_lines(path):
    try:
        if path.suffix.lower() == ".gz" or str(path).endswith(".gz"):
            with gzip.open(path, "rt", errors="replace") as handle:
                yield from handle
            return
        with open(path, "r", errors="replace") as handle:
            yield from handle
    except Exception:
        return


def hunt_logs(log_path, max_hits=50):
    """Hunt a log file or directory for socket-attack lines.

    Returns (hits, files_scanned, notes). Each hit is a dict with
    file, line number and the verbatim line. Hits are review items:
    they never change the build verdict on their own.
    """
    hits = []
    files = 0
    for path in _iter_log_files(log_path):
        files += 1
        for number, line in enumerate(_read_lines(path), start=1):
            if any(p.search(line) for p in LOG_HUNT_PATTERNS):
                hits.append({"file": str(path), "line": number,
                             "text": line.rstrip("\n")[:500]})
                if len(hits) >= max_hits:
                    break
        if len(hits) >= max_hits:
            break
    notes = ["scanned %d log file(s) under %s" % (files, log_path)]
    if len(hits) >= max_hits:
        notes.append("hit cap (%d) reached: there may be more lines; "
                     "narrow the log range" % max_hits)
    if not hits:
        notes.append("no shutdown / WebNMS / management-socket lines "
                     "found: nothing in these logs points at the "
                     "socket flaws")
    return hits, files, notes


# ---------------------------------------------------------------------------
# Inventory mode
# ---------------------------------------------------------------------------

def run_inventory(entries):
    """Grade a fleet. Each entry: {name, url, build, local_dir}.

    Returns a list of result dicts.
    """
    results = []
    for entry in entries:
        name = entry.get("name") or entry.get("host") or "?"
        if entry.get("url"):
            result = probe_url(entry["url"],
                               socket_port=entry.get("socket_port"))
        elif entry.get("local_dir"):
            result = check_local_dir(entry["local_dir"])
        elif entry.get("build") is not None:
            build, display = parse_build(str(entry["build"]))
            if build is None:
                result = {"target": str(entry["build"]), "mode": "build",
                          "build": None, "build_source": "inventory",
                          "markers": [], "verdict": "UNKNOWN",
                          "detail": ("%r is not a build number"
                                     % entry["build"]),
                          "per_cve": []}
            else:
                overall, per_cve = grade_all(build)
                result = {"target": str(entry["build"]), "mode": "build",
                          "build": display,
                          "build_source": "inventory", "markers": [],
                          "verdict": overall,
                          "detail": _overall_detail(build, overall,
                                                    per_cve),
                          "per_cve": per_cve}
        else:
            result = {"target": name, "mode": "inventory", "build": None,
                      "build_source": None, "markers": [],
                      "verdict": "UNKNOWN",
                      "detail": "inventory entry has no url, build "
                                "or local_dir",
                      "per_cve": []}
        result["name"] = name
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def _advisory_table():
    lines = [
        "ManageEngine Applications Manager management-socket flaws — "
        "both NVD-published 4 Dec 2026 12:18 UTC, both in Zoho's "
        "December 2026 batch of 11 fixes. No exploitation confirmed "
        "and no CISA KEV entry for either CVE at the time of "
        "writing; no public proof of concept or Nuclei template was "
        "found for either one.",
        "",
        "  CVE               CVSS 3.1  CWE      affected         "
        "fixed in",
    ]
    for entry in ADVISORIES:
        cve, cvss31, cwe, _sev, _desc = entry
        table = FIX_TABLES[cve]
        lines.append("  %-17s %-9s %-8s <= %-13d %s" % (
            cve, cvss31, cwe, table["affected_ceiling"],
            table["fixed_label"]))
    lines.append("")
    lines.append("Fixed: CVE-2026-121827 in build 182900 (3 Nov "
                 "2026); CVE-2026-125736 in build 182100 (26 Aug "
                 "2026). Current build %s." % CURRENT_BUILD_LABEL)
    lines.append("")
    lines.append("Traps: the 182006-182009 service-pack line is "
                 "fixed for BOTH flaws, so 182006 grades PATCHED "
                 "across the board; a build fixed for the shutdown "
                 "flaw alone is still open to the RCE — 182500 is "
                 "patched for CVE-2026-125736 (>= 182100) and "
                 "vulnerable to CVE-2026-121827 (<= 182800); "
                 "182800 is patched for the shutdown flaw and "
                 "vulnerable to the RCE; the vendor calls 121827 "
                 "High while NVD scores it 9.8 Critical — the "
                 "ranges agree, the labels do not; a bare TCP "
                 "connect to the shutdown port proves reachability, "
                 "not the RCE socket, whose port the vendor never "
                 "published; the console login page does not "
                 "reliably disclose the build, so a remote probe "
                 "that finds the console but no build grades "
                 "UNKNOWN and says to grade locally.")
    return "\n".join(lines)


ADVISORY_TABLE = _advisory_table()


def format_result(result):
    """One human-readable block for a result dict."""
    lines = []
    name = result.get("name")
    lines.append("[%s] %s" % (result["verdict"],
                              name or result["target"]))
    if result.get("build"):
        lines.append("  build: %s (from %s)"
                     % (result["build"],
                        result.get("build_source") or "unknown source"))
    if result.get("shutdown_port"):
        lines.append("  shutdown port: %d (am.shutdown.port)"
                     % result["shutdown_port"])
    if result.get("markers"):
        lines.append("  markers: %s" % "; ".join(result["markers"]))
    if result.get("socket_reachable") is not None:
        lines.append("  shutdown socket: %s"
                     % ("reachable from here"
                        if result["socket_reachable"] else
                        "not reachable from here"))
    if result.get("socket_detail"):
        lines.append("  socket: %s" % result["socket_detail"])
    if result.get("log_hits") is not None:
        hits = result["log_hits"]
        lines.append("  log hunt: %d hit(s)" % len(hits))
        for hit in hits[:10]:
            lines.append("    %s:%s: %s" % (hit["file"], hit["line"],
                                            hit["text"][:200]))
        if len(hits) > 10:
            lines.append("    ... and %d more" % (len(hits) - 10))
    if result.get("scan_notes"):
        for note in result["scan_notes"]:
            lines.append("  note: %s" % note)
    for item in result.get("per_cve", []):
        lines.append("  %-17s %-5s %-11s %s" % (
            item["cve"], item["cvss31"], item["verdict"],
            "fixed in " + item["fixed"] if item["verdict"] != "PATCHED"
            else "patched"))
    lines.append("  %s" % result["detail"])
    return "\n".join(lines)


def worst_verdict(results):
    order = {"VULNERABLE": 2, "UNKNOWN": 1, "PATCHED": 0}
    worst = "PATCHED"
    for result in results:
        if order.get(result["verdict"], 1) > order[worst]:
            worst = result["verdict"]
    return worst


def exit_code_for(verdict):
    return {"PATCHED": 0, "VULNERABLE": 1, "UNKNOWN": 2}.get(verdict, 2)


def _grade_build_result(raw, source, name=None):
    build, display = parse_build(raw)
    if build is None:
        result = {"target": raw, "mode": "build", "build": None,
                  "build_source": source, "markers": [],
                  "verdict": "UNKNOWN",
                  "detail": ("%r is not a build number: give a "
                             "six-digit build such as 182800"
                             % raw.strip()),
                  "per_cve": []}
    else:
        overall, per_cve = grade_all(build)
        result = {"target": raw, "mode": "build", "build": display,
                  "build_source": source, "markers": [],
                  "verdict": overall,
                  "detail": _overall_detail(build, overall, per_cve),
                  "per_cve": per_cve}
    if name:
        result["name"] = name
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only triage for the ManageEngine "
                    "Applications Manager management-socket flaws of "
                    "4 Dec 2026 (CVE-2026-121827 unauthenticated RCE "
                    "9.8, CVE-2026-125736 shutdown-socket DoS 7.5). "
                    "Plain reads only: no payloads, no form submits, "
                    "no logins, no crafted requests — the only "
                    "socket contact is a bare TCP connect that sends "
                    "no bytes.")
    parser.add_argument("--build", "--version", metavar="BUILD",
                        dest="build",
                        help="grade a build number, e.g. 182800 or "
                             "'Build 182800'")
    parser.add_argument("--build-file", metavar="FILE",
                        help="grade one build per line (optionally "
                             "'name build')")
    parser.add_argument("--local", action="store_true",
                        help="grade the Applications Manager install "
                             "on this host (usual /opt locations)")
    parser.add_argument("--local-dir", metavar="DIR",
                        help="grade an install directory: build from "
                             "logs/StartUpLogs_out, logs/stderr or "
                             "conf/install.txt, shutdown port from "
                             "conf/AMServer.properties")
    parser.add_argument("--url", metavar="URL",
                        help="probe a live console (plain GETs of the "
                             "login page — reports the console and "
                             "grades the build only when the page "
                             "discloses one)")
    parser.add_argument("--socket-port", metavar="PORT", type=int,
                        default=None,
                        help="shutdown-socket port to probe (default "
                             "12000, or am.shutdown.port from the "
                             "local install)")
    parser.add_argument("--no-socket", action="store_true",
                        help="skip the shutdown-socket reachability "
                             "probe")
    parser.add_argument("--check-socket-local", action="store_true",
                        help="with --local / --local-dir, also probe "
                             "the shutdown socket on localhost")
    parser.add_argument("--log-dir", "--access-log", metavar="PATH",
                        dest="log_path",
                        help="hunt a log file or a logs directory for "
                             "shutdown / WebNMS / management-socket "
                             "lines worth a human look")
    parser.add_argument("--inventory-json", metavar="FILE",
                        help="grade a fleet from a JSON list")
    parser.add_argument("--list", action="store_true",
                        help="print the advisory table and exit")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    args = parser.parse_args(argv)

    if args.list:
        print(ADVISORY_TABLE)
        return 0

    results = []
    if args.build:
        results.append(_grade_build_result(args.build,
                                           "command line"))
    if args.build_file:
        try:
            lines = Path(args.build_file).read_text(
                errors="replace").splitlines()
        except Exception as exc:
            print("error: could not read %s: %s"
                  % (args.build_file, exc), file=sys.stderr)
            return 3
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            label = fields[0] if len(fields) > 1 else None
            raw = fields[-1]
            results.append(_grade_build_result(raw, args.build_file,
                                               label))
    if args.local:
        results.append(check_local(
            check_socket=args.check_socket_local))
    if args.local_dir:
        results.append(check_local_dir(
            args.local_dir, check_socket=args.check_socket_local))
    if args.url:
        results.append(probe_url(args.url,
                                 socket_port=args.socket_port,
                                 check_socket=not args.no_socket))
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except Exception as exc:
            print("error: could not read %s: %s"
                  % (args.inventory_json, exc), file=sys.stderr)
            return 3
        results.extend(run_inventory(entries))

    if args.log_path:
        hits, _files, notes = hunt_logs(args.log_path)
        if results:
            results[0]["log_hits"] = hits
            results[0].setdefault("scan_notes", []).extend(notes)
            if hits and results[0]["verdict"] == "PATCHED":
                results[0]["scan_notes"].append(
                    "log hits do not change the build verdict: "
                    "review them by hand")
        else:
            results.append({"target": str(args.log_path),
                            "mode": "log-hunt", "build": None,
                            "build_source": None, "markers": [],
                            "verdict": "PATCHED" if not hits
                                       else "UNKNOWN",
                            "detail": ("no shutdown / WebNMS / "
                                       "management-socket lines in "
                                       "these logs" if not hits else
                                       "%d line(s) worth a human look "
                                       "— see the hits above; the "
                                       "build grade is what decides "
                                       "the verdict, so grade it with "
                                       "--build or --local-dir"
                                       % len(hits)),
                            "per_cve": [], "log_hits": hits,
                            "scan_notes": notes})

    if not results:
        parser.print_usage(sys.stderr)
        print("error: give one of --build, --build-file, --local, "
              "--local-dir, --url, --log-dir or --inventory-json",
              file=sys.stderr)
        return 3

    worst = worst_verdict(results)
    if args.json:
        print(json.dumps({"cves": [e[0] for e in ADVISORIES],
                          "results": results}, indent=2, default=str))
    else:
        for result in results:
            print(format_result(result))
            print()
    return exit_code_for(worst)


if __name__ == "__main__":
    sys.exit(main())
