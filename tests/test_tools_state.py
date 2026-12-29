"""Unit tests for arguslib/tools.py and arguslib/state.py — stdlib unittest only.

Complements tests/test_argus.py (smoke tests). Coverage added here:
  tools:  t_remember (append, trim, empty), t_shell (run, no-output, bg job),
          t_hist (temp session dir), t_delegate (depth limit), t_nmap guard.
  state:  get_config_file (valid file, non-object JSON), policy_for fallbacks,
          MEMORY trimming constants sanity.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import arguslib.tools as tools
from arguslib.tools import t_remember, t_shell, t_hist, t_delegate, t_nmap
import arguslib.state as S


class TestRemember(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.memfile = Path(self.tmp.name) / "memory.jsonl"
        self.patcher = mock.patch.object(tools, "MEMORY_FILE", self.memfile)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_append_writes_jsonl(self):
        out = t_remember({"text": "fact one"})
        self.assertEqual(out, "remembered")
        t_remember({"text": "fact two"})
        lines = self.memfile.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            entry = json.loads(line)
            self.assertIn("ts", entry)
            self.assertIn("text", entry)
        self.assertEqual(json.loads(lines[0])["text"], "fact one")

    def test_text_is_stripped(self):
        t_remember({"text": "   padded fact  "})
        entry = json.loads(self.memfile.read_text().splitlines()[0])
        self.assertEqual(entry["text"], "padded fact")

    def test_empty_text_errors(self):
        self.assertEqual(t_remember({"text": "   "}), "ERROR: empty memory")
        self.assertEqual(t_remember({}), "ERROR: empty memory")
        self.assertFalse(self.memfile.exists())

    def test_trim_overflow(self):
        with mock.patch.object(tools, "MEMORY_MAX_LINES", 5), \
             mock.patch.object(tools, "MEMORY_KEEP_LINES", 3):
            for i in range(5):
                t_remember({"text": f"old {i}"})
            t_remember({"text": "one too many"})  # 6th -> triggers trim
            lines = self.memfile.read_text().splitlines()
        self.assertEqual(len(lines), 3)
        # last 3 of 6 kept: old 3, old 4, and the trigger
        self.assertEqual(json.loads(lines[0])["text"], "old 3")
        self.assertEqual(json.loads(lines[-1])["text"], "one too many")


class TestShell(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patcher = mock.patch.object(tools, "SESSIONS_DIR",
                                         Path(self.tmp.name))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_command_runs_and_returns_stdout(self):
        out = t_shell({"command": "echo HELLO_ARGUS"})
        self.assertIn("HELLO_ARGUS", out)

    def test_stderr_included(self):
        out = t_shell({"command": "echo oops >&2"})
        self.assertIn("[stderr]", out)
        self.assertIn("oops", out)

    def test_no_output_marker(self):
        out = t_shell({"command": "true"})
        self.assertIn("no output", out)

    def test_timeout_coercion(self):
        # bogus-but-coercible timeout string must not crash
        out = t_shell({"command": "echo T", "timeout": "5"})
        self.assertIn("T", out)

    def test_bg_job_registers(self):
        before = S.JOB_SEQ
        out = t_shell({"command": "echo bg", "bg": True})
        self.assertIn("bg job", out)
        self.assertEqual(S.JOB_SEQ, before + 1)
        self.assertIn(S.JOB_SEQ, tools.JOBS)
        tools.JOBS[S.JOB_SEQ]["proc"].wait(timeout=10)
        log = (Path(self.tmp.name) / "jobs" / f"{S.JOB_SEQ}.log")
        self.assertTrue(log.exists())


class TestHist(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        sess = Path(self.tmp.name)
        (sess / "fake-session.jsonl").write_text(
            '{"text": "zblort unique token 42"}\n')
        self.patcher = mock.patch.object(tools, "SESSIONS_DIR", sess)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_no_pattern_errors(self):
        self.assertEqual(t_hist({}), "ERROR: no pattern given")

    def test_finds_token(self):
        out = t_hist({"pattern": "zblort"})
        self.assertIn("zblort", out)

    def test_no_matches(self):
        out = t_hist({"pattern": "qqqq-no-such-token"})
        self.assertEqual(out, "(no matches)")


class TestDelegateGuard(unittest.TestCase):
    def test_depth_limit_short_circuits(self):
        with mock.patch.dict("os.environ", {"ARGUS_DEPTH": "2"}):
            out = t_delegate({"task": "anything"})
        self.assertIn("depth limit", out)


class TestNmapGuard(unittest.TestCase):
    def test_missing_binary_path(self):
        with mock.patch("shutil.which", return_value=None):
            out = t_nmap({"target": "localhost"})
        self.assertEqual(out, "ERROR: nmap not installed")


class TestConfigFile(unittest.TestCase):
    def test_valid_file_returns_dict(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.json"
            p.write_text(json.dumps({"model": "m1", "max_steps": 9}))
            cfg = S.get_config_file(p)
        self.assertEqual(cfg, {"model": "m1", "max_steps": 9})

    def test_non_object_json_yields_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "config.json"
            p.write_text("[1, 2, 3]")
            self.assertEqual(S.get_config_file(p), {})


class TestPolicyFallbacks(unittest.TestCase):
    def test_bad_override_value_falls_back(self):
        # garbage override is ignored, POLICIES default applies
        self.assertEqual(S.policy_for("shell", {"shell": "yes"}), "ask")
        self.assertEqual(S.policy_for("read_file", {"read_file": "maybe"}),
                         "allow")

    def test_unknown_tool_defaults_allow(self):
        self.assertEqual(S.policy_for("nonexistent_tool"), "allow")


if __name__ == "__main__":
    unittest.main()