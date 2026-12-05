#!/usr/bin/env python3
"""Tests for applications_manager_scanner.py.

Covers build parsing and grading (including the 182006-182009
fixed line, the 182500 / 182800 one-sibling-patched trap, and the
182801-182899 / 182010-182099 gaps where no public build is
known), live probing against mock Applications Manager consoles
(build disclosed vulnerable, build disclosed patched, build hidden,
non-AppManager page, unreachable host), the bare TCP shutdown-port
probe (open, refused), local install inspection (startup logs,
install.txt, AMServer.properties shutdown port, missing dir, no
build), log hunting (plain and gzipped), inventory mode and CLI
exit codes.
"""

import gzip
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import applications_manager_scanner as scanner

RCE = "CVE-2026-121827"
DOS = "CVE-2026-125736"


def make_handler(mode):
    """Build a mock Applications Manager (or non-AppManager) handler.

    Modes: vuln (page names build 182800), patched (page names
    build 182900), hidden (console page, no build), non_appman,
    redirect.
    """
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if mode == "non_appman":
                body = (b"<html><head><title>Some Other Product"
                        b"</title></head><body>hello</body></html>")
                self._send(200, body)
                return
            if mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            title = ("<title>ManageEngine Applications Manager"
                     "</title>")
            if mode == "vuln":
                footer = ("<div>Version 18.2.0 Build 182800</div>")
            elif mode == "patched":
                footer = ("<div>Version 18.2.0 Build 182900</div>")
            else:  # hidden
                footer = "<div>Welcome</div>"
            body = ("<html><head>%s</head><body>"
                    "<form>username password</form>"
                    "<a>Forgot Password</a>%s"
                    "</body></html>" % (title, footer)).encode()
            self._send(200, body)

        def _send(self, status, body):
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def run_server(mode):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(mode))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class TestParseBuild(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(scanner.parse_build("182800"), (182800, "182800"))

    def test_build_prefix(self):
        self.assertEqual(scanner.parse_build("Build 182800"),
                         (182800, "182800"))
        self.assertEqual(scanner.parse_build("Build No. 182006"),
                         (182006, "182006"))

    def test_version_line(self):
        self.assertEqual(
            scanner.parse_build("18.2.0 (Build 182800)"),
            (182800, "182800"))

    def test_garbage(self):
        self.assertEqual(scanner.parse_build("latest"), (None, None))
        self.assertEqual(scanner.parse_build(""), (None, None))
        self.assertEqual(scanner.parse_build(None), (None, None))

    def test_five_digit(self):
        self.assertEqual(scanner.parse_build("Build 8010"),
                         (8010, "8010"))


class TestGradeRCE(unittest.TestCase):
    def test_vulnerable_ceiling(self):
        verdict, _ = scanner.grade_cve(RCE, 182800)
        self.assertEqual(verdict, "VULNERABLE")

    def test_vulnerable_old(self):
        verdict, _ = scanner.grade_cve(RCE, 179400)
        self.assertEqual(verdict, "VULNERABLE")

    def test_patched_main_line(self):
        for build in (182900, 183000, 183001, 190000):
            verdict, _ = scanner.grade_cve(RCE, build)
            self.assertEqual(verdict, "PATCHED", build)

    def test_patched_service_pack_line(self):
        for build in (182006, 182007, 182008, 182009):
            verdict, _ = scanner.grade_cve(RCE, build)
            self.assertEqual(verdict, "PATCHED", build)

    def test_service_pack_line_edges_vulnerable(self):
        # 182005 is below the fixed line and below the ceiling.
        verdict, _ = scanner.grade_cve(RCE, 182005)
        self.assertEqual(verdict, "VULNERABLE")
        # 182010 is above the fixed line, still below the ceiling.
        verdict, _ = scanner.grade_cve(RCE, 182010)
        self.assertEqual(verdict, "VULNERABLE")

    def test_gap_unknown(self):
        for build in (182801, 182850, 182899):
            verdict, detail = scanner.grade_cve(RCE, build)
            self.assertEqual(verdict, "UNKNOWN", build)
            self.assertIn("no public build", detail)


class TestGradeShutdown(unittest.TestCase):
    def test_vulnerable_ceiling(self):
        verdict, _ = scanner.grade_cve(DOS, 182000)
        self.assertEqual(verdict, "VULNERABLE")

    def test_patched_main_line(self):
        for build in (182100, 182500, 182800, 183001):
            verdict, _ = scanner.grade_cve(DOS, build)
            self.assertEqual(verdict, "PATCHED", build)

    def test_patched_service_pack_lines(self):
        for build in (181104, 181109, 182001, 182009):
            verdict, _ = scanner.grade_cve(DOS, build)
            self.assertEqual(verdict, "PATCHED", build)

    def test_service_pack_line_edges(self):
        verdict, _ = scanner.grade_cve(DOS, 181103)
        self.assertEqual(verdict, "VULNERABLE")
        verdict, _ = scanner.grade_cve(DOS, 181110)
        self.assertEqual(verdict, "VULNERABLE")

    def test_gap_unknown(self):
        for build in (182010, 182050, 182099):
            verdict, _ = scanner.grade_cve(DOS, build)
            self.assertEqual(verdict, "UNKNOWN", build)


class TestGradeAll(unittest.TestCase):
    def test_trap_182500(self):
        # Patched for the shutdown flaw, still open to the RCE.
        overall, per_cve = scanner.grade_all(182500)
        self.assertEqual(overall, "VULNERABLE")
        by_cve = {c["cve"]: c["verdict"] for c in per_cve}
        self.assertEqual(by_cve[RCE], "VULNERABLE")
        self.assertEqual(by_cve[DOS], "PATCHED")

    def test_trap_182800(self):
        overall, per_cve = scanner.grade_all(182800)
        self.assertEqual(overall, "VULNERABLE")
        by_cve = {c["cve"]: c["verdict"] for c in per_cve}
        self.assertEqual(by_cve[RCE], "VULNERABLE")
        self.assertEqual(by_cve[DOS], "PATCHED")

    def test_service_pack_line_clean(self):
        overall, _ = scanner.grade_all(182006)
        self.assertEqual(overall, "PATCHED")

    def test_current_build_clean(self):
        overall, _ = scanner.grade_all(183001)
        self.assertEqual(overall, "PATCHED")

    def test_old_build_both_vulnerable(self):
        overall, _ = scanner.grade_all(179400)
        self.assertEqual(overall, "VULNERABLE")


class TestProbeUrl(unittest.TestCase):
    def test_vuln_console_build_disclosed(self):
        server, url = run_server("vuln")
        try:
            result = scanner.probe_url(url, check_socket=False)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["build"], "182800")
        self.assertTrue(result["markers"])

    def test_patched_console_build_disclosed(self):
        server, url = run_server("patched")
        try:
            result = scanner.probe_url(url, check_socket=False)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "PATCHED")
        self.assertEqual(result["build"], "182900")

    def test_hidden_build_grades_unknown(self):
        server, url = run_server("hidden")
        try:
            result = scanner.probe_url(url, check_socket=False)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIsNone(result["build"])
        self.assertIn("no build number", result["detail"])
        self.assertTrue(result["markers"])

    def test_non_appmanager(self):
        server, url = run_server("non_appman")
        try:
            result = scanner.probe_url(url, check_socket=False)
        finally:
            server.shutdown()
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("does not look like", result["detail"])

    def test_unreachable(self):
        result = scanner.probe_url("http://127.0.0.1:%d" % free_port(),
                                   check_socket=False)
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("could not reach", result["detail"])


class TestProbeSocket(unittest.TestCase):
    def test_open_port(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            reachable, detail = scanner.probe_socket("127.0.0.1", port)
        finally:
            listener.close()
        self.assertTrue(reachable)
        self.assertIn("accepts connections", detail)

    def test_refused_port(self):
        reachable, detail = scanner.probe_socket("127.0.0.1",
                                                 free_port())
        self.assertFalse(reachable)
        self.assertIn("refused", detail)

    def test_socket_probe_sends_no_bytes(self):
        # A listener that records anything received: the probe must
        # connect and send nothing.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        received = []

        def accept_once():
            try:
                conn, _addr = listener.accept()
                conn.settimeout(2)
                try:
                    data = conn.recv(1024)
                except socket.timeout:
                    data = b""
                received.append(data)
                conn.close()
            except Exception:
                pass

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        try:
            scanner.probe_socket("127.0.0.1", port)
        finally:
            listener.close()
        thread.join(timeout=5)
        self.assertEqual(received, [b""])


class TestLocalDir(unittest.TestCase):
    def _install(self, files):
        tmp = tempfile.mkdtemp()
        for rel, content in files.items():
            path = Path(tmp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return tmp

    def test_build_from_startup_log(self):
        home = self._install({
            "logs/StartUpLogs_out":
                "Starting Applications Manager ...\n"
                "Build Number : 182800\nStarted.\n",
        })
        result = scanner.check_local_dir(home)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["build"], "182800")
        self.assertIn("StartUpLogs_out", result["build_source"])

    def test_build_from_install_txt(self):
        home = self._install({
            "conf/install.txt":
                "serverType=STANDALONE\n"
                "Applications Manager Build 182900\n",
        })
        result = scanner.check_local_dir(home)
        self.assertEqual(result["verdict"], "PATCHED")
        self.assertEqual(result["build"], "182900")

    def test_shutdown_port_from_properties(self):
        home = self._install({
            "logs/StartUpLogs_out": "Build 182900\n",
            "conf/AMServer.properties":
                "am.webserver.port=9090\nam.shutdown.port=12001\n",
        })
        result = scanner.check_local_dir(home)
        self.assertEqual(result["shutdown_port"], 12001)

    def test_shutdown_port_default_when_absent(self):
        home = self._install({
            "logs/StartUpLogs_out": "Build 182900\n",
        })
        result = scanner.check_local_dir(home)
        self.assertEqual(result["shutdown_port"], 12000)

    def test_missing_dir(self):
        result = scanner.check_local_dir("/nonexistent/appmanager")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("no such directory", result["detail"])

    def test_no_build_found(self):
        home = self._install({
            "logs/StartUpLogs_out": "Starting up, nothing here.\n",
        })
        result = scanner.check_local_dir(home)
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertIn("no build number", result["detail"])

    def test_local_socket_check(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        home = self._install({
            "logs/StartUpLogs_out": "Build 182900\n",
            "conf/AMServer.properties":
                "am.shutdown.port=%d\n" % port,
        })
        try:
            result = scanner.check_local_dir(home, check_socket=True)
        finally:
            listener.close()
        self.assertTrue(result["socket_reachable"])


class TestLogHunt(unittest.TestCase):
    def test_hits_plain_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serverout.txt"
            log.write_text(
                "2026-12-04 10:00:00 normal startup\n"
                "2026-12-04 10:05:00 WebNMS socket error on "
                "management socket\n"
                "2026-12-04 10:06:00 Shutdown initiated by remote "
                "request\n")
            hits, files, _notes = scanner.hunt_logs(str(log))
            self.assertEqual(files, 1)
            self.assertEqual(len(hits), 2)
            self.assertIn("WebNMS", hits[0]["text"])

    def test_hits_gzipped_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serverout.log.gz"
            with gzip.open(log, "wt") as handle:
                handle.write("all quiet\n"
                             "unexpected shutdown at midnight\n")
            hits, files, _notes = scanner.hunt_logs(str(log))
            self.assertEqual(len(hits), 1)
            self.assertIn("shutdown", hits[0]["text"])

    def test_no_hits(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "clean.log"
            log.write_text("monitor added\npoll complete\n")
            hits, _files, notes = scanner.hunt_logs(str(log))
            self.assertEqual(hits, [])
            self.assertTrue(any("no shutdown" in n for n in notes))

    def test_log_dir_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.log").write_text("WebNMS error\n")
            (Path(tmp) / "b.log").write_text("nothing\n")
            hits, files, _notes = scanner.hunt_logs(tmp)
            self.assertEqual(files, 2)
            self.assertEqual(len(hits), 1)


class TestInventoryAndCli(unittest.TestCase):
    def test_inventory_mixed(self):
        server, url = run_server("vuln")
        try:
            results = scanner.run_inventory([
                {"name": "prod", "url": url},
                {"name": "old", "build": "182800"},
                {"name": "new", "build": "183001"},
                {"name": "empty"},
            ])
        finally:
            server.shutdown()
        by_name = {r["name"]: r["verdict"] for r in results}
        self.assertEqual(by_name["prod"], "VULNERABLE")
        self.assertEqual(by_name["old"], "VULNERABLE")
        self.assertEqual(by_name["new"], "PATCHED")
        self.assertEqual(by_name["empty"], "UNKNOWN")

    def test_cli_exit_codes(self):
        self.assertEqual(scanner.main(["--build", "182800"]), 1)
        self.assertEqual(scanner.main(["--build", "182900"]), 0)
        self.assertEqual(scanner.main(["--build", "182850"]), 2)
        self.assertEqual(scanner.main([]), 3)
        self.assertEqual(scanner.main(["--build", "garbage"]), 2)
        self.assertEqual(scanner.main(["--list"]), 0)

    def test_cli_build_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                        delete=False) as handle:
            handle.write("# fleet\nprod 182800\nnew 183001\n")
            name = handle.name
        try:
            self.assertEqual(scanner.main(["--build-file", name]), 1)
        finally:
            os.unlink(name)

    def test_advisory_table_names_both_cves(self):
        self.assertIn(RCE, scanner.ADVISORY_TABLE)
        self.assertIn(DOS, scanner.ADVISORY_TABLE)
        self.assertIn("182006", scanner.ADVISORY_TABLE)


if __name__ == "__main__":
    unittest.main()
