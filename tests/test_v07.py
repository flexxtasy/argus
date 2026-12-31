"""v0.7: evidence ledger, watch, and the safety holes closed on the way.

Most of these tests try to cheat: invent a quote, cite the wrong host, edit
the ledger, print the proof yourself. No network, no model, no nmap.
"""
import contextlib
import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import arguslib.agent as agent
import arguslib.commands as commands
import arguslib.evidence as EV
import arguslib.state as S
import arguslib.tools as tools
import arguslib.watch as W

SCAN = "PORT   STATE SERVICE\n22/tcp open  ssh\n80/tcp open  http"


def finding(**kw):
    return {"title": "SSH open", "target": "10.0.0.5", "severity": "low",
            "evidence_id": "E1", "quote": "22/tcp open ssh", **kw}


class Tmp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.path = self.dir / "s.jsonl"
        for name, val in (("WATCH_DIR", self.dir / "watch"), ("EVIDENCE_DIR", self.dir),
                          ("EVIDENCE", None)):
            p = mock.patch.object(S, name, val)
            p.start()
            self.addCleanup(p.stop)


class TestLedger(Tmp):
    def led(self):
        led = EV.Ledger(self.path)
        led.observe("nmap", {"target": "10.0.0.5"}, SCAN)
        return led

    def test_real_quote_is_accepted_despite_spacing(self):
        led = self.led()
        self.assertTrue(led.file_finding(finding()).startswith("ACCEPTED F1"))
        self.assertEqual(led.counts(), (1, 1))
        self.assertEqual(EV.audit(self.path), [])

    def test_cheating_is_rejected(self):
        led = self.led()
        for bad in ({"quote": "23/tcp open telnet"}, {"quote": "open"},
                    {"evidence_id": "E7"}, {"target": "10.0.0.6"},
                    {"target": "10.0.0"}, {"target": "0.0.0.5"},
                    {"severity": "apocalyptic"}):
            self.assertTrue(led.file_finding(finding(**bad)).startswith("REJECTED"), bad)
        self.assertEqual(led.counts(), (1, 0))

    def test_target_prefix_does_not_match_longer_ip(self):
        led = EV.Ledger(self.path)
        led.observe("nmap", {"target": "10.0.0.50"}, SCAN)
        self.assertIn("never touched", led.file_finding(finding()))

    def test_host_and_port_target(self):
        led = self.led()
        self.assertIn("ACCEPTED", led.file_finding(finding(target="10.0.0.5:22")))
        self.assertIn("not about port", led.file_finding(finding(target="10.0.0.5:80")))
        self.assertIn("never touched", led.file_finding(finding(target="10.0.0.6:22")))

    def test_self_written_text_is_not_evidence(self):
        led = EV.Ledger(self.path)
        led.observe("shell", {"command": "echo '22/tcp open ssh'"}, "22/tcp open ssh")
        led.observe("write_file", {"content": "root login enabled"}, "wrote")
        led.observe("read_file", {"path": "x"}, "root login enabled")
        self.assertIn("wrote yourself", led.file_finding(finding()))
        self.assertIn("wrote yourself", led.file_finding(
            finding(evidence_id="E2", quote="root login enabled")))

    def test_grep_pattern_equal_to_output_is_fine(self):
        led = EV.Ledger(self.path)
        led.observe("shell", {"command": "grep 'PermitRootLogin yes' f"}, "PermitRootLogin yes")
        self.assertIn("ACCEPTED", led.file_finding(finding(quote="PermitRootLogin yes")))

    def test_memory_and_subagents_are_not_evidence(self):
        led = EV.Ledger(self.path)
        for t in ("remember", "delegate", "load_skill", "search_history"):
            self.assertEqual(led.observe(t, {}, "22/tcp open ssh"), "")

    def test_failed_call_proves_nothing(self):
        led = EV.Ledger(self.path)
        led.observe("http", {"url": "http://10.0.0.5/"}, "ERROR: connection refused")
        self.assertIn("failed call", led.file_finding(finding(quote="connection refused")))

    def test_edits_removals_and_reordering_are_caught(self):
        self.led().file_finding(finding())
        good = self.path.read_text().splitlines()
        for lines in ([good[0].replace("80/tcp", "81/tcp"), good[1]],
                      [good[1]], good[::-1]):
            self.path.write_text("\n".join(lines) + "\n")
            self.assertTrue(EV.audit(self.path))

    def test_resume_continues_the_chain(self):
        self.led()
        led = EV.Ledger(self.path)
        self.assertEqual(led.observe("nmap", {}, "x"), "E2")
        self.assertEqual(EV.audit(self.path), [])

    def test_parallel_calls_keep_the_chain(self):
        led = EV.Ledger(self.path)
        ts = [threading.Thread(target=led.observe, args=("shell", {}, str(i)))
              for i in range(40)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(EV.audit(self.path), [])
        self.assertEqual(len({r["id"] for r in EV.read(self.path)}), 40)

    def test_file_is_private(self):
        self.led()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_bad_citations(self):
        self.assertEqual(self.led().bad_citations("ssh [E1], telnet [E9] [E12]"),
                         ["E9", "E12"])

    def test_report_shows_quote_and_command_and_cannot_break_fence(self):
        led = EV.Ledger(self.path)
        led.observe("shell", {"command": "cat motd"}, "```evil banner```")
        led.file_finding(finding(quote="```evil banner```"))
        r = EV.report(self.path)
        self.assertIn("````text\n```evil banner```\n````", r)
        self.assertIn("shell: cat motd", r)
        self.assertIn("Ledger intact", r)

    def test_recheck(self):
        led = self.led()
        led.file_finding(finding())
        led.observe("shell", {"command": "ss"}, "127.0.0.1:631 cups")
        led.file_finding(finding(evidence_id="E2", quote="127.0.0.1:631 cups"))
        for out, want in ((SCAN, "still"), ("80/tcp open http", "gone"),
                          ("ERROR: nmap not installed", "unknown")):
            rows = EV.recheck(self.path, {"nmap": lambda a: out})
            self.assertEqual([r[1] for r in rows], [want, "unknown"])

    def test_recheck_refused_connection_means_gone(self):
        led = EV.Ledger(self.path)
        led.observe("http", {"url": "http://10.0.0.5/"}, "HTTP 200\nServer: old/1.0")
        led.file_finding(finding(quote="Server: old/1.0"))
        rows = EV.recheck(self.path, {"http": lambda a: "ERROR: URLError: Connection refused"})
        self.assertEqual(rows[0][1], "gone")
        rows = EV.recheck(self.path, {"http": lambda a: "ERROR: URLError: timed out"})
        self.assertEqual(rows[0][1], "unknown")


class TestTurnIntegration(Tmp):
    def test_model_gets_ids_and_can_prove(self):
        S.EVIDENCE = EV.Ledger(self.path)
        replies = iter([
            ("", [{"id": "1", "name": "nmap", "args": '{"target": "10.0.0.5"}'}], {}),
            ("", [{"id": "2", "name": "finding", "args": json.dumps(finding())}], {}),
            ("SSH is open [E1]", [], {})])
        msgs = [{"role": "user", "content": "scan"}]
        with mock.patch.object(agent, "chat", lambda *a, **k: next(replies)), \
             mock.patch.dict(tools.DISPATCH, {"nmap": lambda a: SCAN}):
            agent.run_turn("", "", "m", msgs, quiet=True)
        out = [m["content"] for m in msgs if m["role"] == "tool"]
        self.assertTrue(out[0].startswith("[E1]\n"))
        self.assertTrue(out[1].startswith("ACCEPTED"))


def xml(ports, exit="success"):
    ps = "".join(f'<port protocol="tcp" portid="{p}"><state state="{st}"/>'
                 f'<service name="{n}"/></port>' for p, st, n in ports)
    return (f'<nmaprun><host><address addr="10.0.0.5"/><ports>{ps}</ports></host>'
            f'<runstats><finished exit="{exit}"/></runstats></nmaprun>')


class TestWatch(Tmp):
    A = {"10.0.0.5": {"22/tcp": "ssh", "80/tcp": "http"}}

    def run_scans(self, *results, **kw):
        it = iter(results)
        with mock.patch.object(W, "scan", lambda *a: next(it)):
            return W.check("10.0.0.5", **kw)

    def test_parse_keeps_open_only(self):
        self.assertEqual(W.parse(xml([(22, "open", "ssh"), (23, "closed", "telnet")])),
                         {"10.0.0.5": {"22/tcp": "ssh"}})

    def test_unfinished_scan_is_an_error_not_a_change(self):
        for bad in ("", "<nmaprun/>", xml([], exit="error")):
            with self.assertRaises(W.WatchError):
                W.parse(bad)

    def test_baseline_quiet_change_accept(self):
        B = {"10.0.0.5": {"22/tcp": "ssh", "4444/tcp": "unknown"}}
        self.assertEqual(self.run_scans(self.A)["status"], "baseline")
        self.assertEqual(self.run_scans(self.A)["status"], "quiet")
        r = self.run_scans(B, B)
        self.assertEqual([c[:3] for c in r["changes"]],
                         [["closed", "10.0.0.5", "80/tcp"], ["opened", "10.0.0.5", "4444/tcp"]])
        self.assertEqual(self.run_scans(B, B)["status"], "changed")  # until accepted
        self.run_scans(B, accept=True)
        self.assertEqual(self.run_scans(B)["status"], "quiet")

    def test_one_flaky_scan_is_not_reported(self):
        self.run_scans(self.A)
        self.assertEqual(self.run_scans({}, self.A)["status"], "quiet")

    def test_dark_host_and_empty_baseline(self):
        self.run_scans(self.A)
        self.assertEqual(self.run_scans({}, {})["changes"][0][0], "dark")
        with self.assertRaises(W.WatchError):
            self.run_scans({}, accept=True)

    def test_different_options_are_refused(self):
        self.run_scans(self.A)
        with self.assertRaises(W.WatchError):
            self.run_scans(self.A, ports="1-10")

    def test_all_ports_is_remembered(self):
        self.run_scans(self.A, ports=W.ALL_PORTS)
        self.assertEqual(self.run_scans(self.A)["ports"], W.ALL_PORTS)

    def test_scope_and_option_injection(self):
        for t in ("8.8.8.8", "-iL/etc/passwd"):
            with self.assertRaises(W.WatchError):
                W.scan(t)

    def test_quiet_watch_never_calls_the_model(self):
        self.run_scans(self.A)
        with mock.patch.object(W, "scan", lambda *a: self.A), \
             mock.patch.object(commands, "explain") as ex, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(commands.cmd_watch(["10.0.0.5", "--explain"]), 0)
        ex.assert_not_called()

    def test_model_down_still_alerts(self):
        self.run_scans(self.A)
        buf = io.StringIO()
        with mock.patch.object(W, "scan", lambda *a: {}), \
             mock.patch.object(commands, "explain", side_effect=SystemExit("down")), \
             contextlib.redirect_stdout(buf):
            self.assertEqual(commands.cmd_watch(["10.0.0.5", "--explain"]), 3)
        self.assertIn("dark", buf.getvalue())


class TestSafety(Tmp):
    def test_partial_scan_says_so(self):
        done = mock.Mock(stdout=SCAN, stderr="", returncode=0)
        with mock.patch.object(tools.shutil, "which", return_value="/nmap"), \
             mock.patch.object(tools.subprocess, "run", return_value=done):
            for extra, partial in (({}, True), ({"profile": "service"}, True),
                                   ({"ports": "22"}, False), ({"profile": "full"}, False)):
                out = tools.t_nmap({"target": "127.0.0.1", **extra})
                self.assertEqual("[coverage:" in out, partial, extra)

    def test_search_pattern_is_never_shell(self):
        f = self.dir / "pwned"
        (self.dir / "a.txt").write_text("hello world\n")
        for rg in (tools.shutil.which("rg"), None):
            with mock.patch.object(tools.shutil, "which", return_value=rg):
                tools.t_search({"pattern": f"x; touch {f}", "path": str(self.dir)})
                self.assertFalse(f.exists())
                self.assertIn("hello world", tools.t_search(
                    {"pattern": "hello world", "path": str(self.dir)}))

    def test_shell_scans_obey_scope(self):
        for cmd in ("nmap -sV 8.8.8.8", "cd /tmp && nmap 1.1.1.0/24",
                    "ffuf -u http://8.8.8.8/FUZZ -w words.txt",
                    "hydra -l a -P p.txt ssh://8.8.8.8", "/usr/bin/nmap 8.8.8.8"):
            out, ran = agent.exec_tool("shell", {"command": cmd})
            self.assertFalse(ran, cmd)
            self.assertIn("REFUSED", out)
        with mock.patch.object(tools.socket, "getaddrinfo", side_effect=OSError):
            for cmd in ("nmap -oX out.xml 10.0.0.5", "ping 8.8.8.8", "cat nmap.txt"):
                self.assertEqual(tools.shell_scope_violation(cmd), "", cmd)

    def test_python_cannot_dodge_scope_or_gate(self):
        self.assertFalse(agent.exec_tool("run_python", {"code": "sh('nmap 8.8.8.8')"})[1])
        with self.assertRaises(SystemExit):
            agent.exec_tool("run_python", {"code": "sh('rm -rf /x')"},
                            abort_fn=lambda c: sys.exit(2))

    def test_enter_does_not_approve_destruction(self):
        with contextlib.redirect_stdout(io.StringIO()), \
             mock.patch.dict(tools.DISPATCH, {"shell": lambda a: "ran"}):
            for cmd, ran in (("rm -rf /x", False), ("ls", True)):
                self.assertEqual(agent.exec_tool("shell", {"command": cmd}, None,
                                                 lambda: "", True)[1], ran)

    def test_nse_paths_and_odd_urls_refused(self):
        with mock.patch.object(tools.shutil, "which", return_value="/nmap"):
            self.assertIn("REFUSED", tools.t_nmap({"target": "127.0.0.1", "script": "/tmp/x.nse"}))
        self.assertIn("REFUSED", tools.t_http({"url": "file:///etc/passwd"}))
        self.assertIn("ERROR", tools.t_skill({"name": "../README"}))

    def test_redirect_out_of_scope_is_refused(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://8.8.8.8/")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        out = tools.t_http({"url": f"http://127.0.0.1:{srv.server_port}/"})
        self.assertTrue(out.startswith("REFUSED"), out)

    def test_private_skill_wins(self):
        (self.dir / "red-team.md").write_text("description: mine\n")
        with mock.patch.object(S, "USER_SKILLS_DIR", self.dir):
            self.assertIn("mine", tools.t_skill({"name": "red-team"}))
            self.assertIn("- red-team: mine", agent.skill_index())


if __name__ == "__main__":
    unittest.main()
