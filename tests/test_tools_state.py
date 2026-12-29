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



class TestPruneMemory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.memfile = Path(self.tmp.name) / "memory.jsonl"

    def write_lines(self, *texts):
        rows = []
        for i, t in enumerate(texts):
            rows.append(json.dumps({"ts": f"2026-01-01T00:00:{i:02d}+00:00",
                                    "text": t}))
        self.memfile.write_text("\n".join(rows) + "\n")
        return len(rows)

    def texts(self, lines):
        return [json.loads(l)["text"] for l in lines]

    def test_dedupe_keeps_newest(self):
        self.write_lines("ip is 1.1.1.1", "pi-hole at .2", "ip is 1.1.1.1")
        before = self.memfile.read_text()
        out = S.prune_memory(self.memfile)
        self.assertEqual(self.texts(out), ["pi-hole at .2", "ip is 1.1.1.1"])  # newest occurrence wins, order preserved
        # the SURVIVING line is the newer one (line 3, ts 00:00:02)
        self.assertIn("00:00:02", self.memfile.read_text())
        self.assertNotIn("00:00:00", self.memfile.read_text())
        # file actually rewritten
        self.assertEqual(self.memfile.read_text().count("\n"), 2)

    def test_no_duplicates_no_rewrite(self):
        self.write_lines("a", "b", "c")
        st = self.memfile.stat()
        out = S.prune_memory(self.memfile)
        self.assertEqual(self.texts(out), ["a", "b", "c"])
        st2 = self.memfile.stat()
        self.assertEqual((st.st_mtime_ns, st.st_size),
                         (st2.st_mtime_ns, st2.st_size))

    def test_cap_drops_oldest(self):
        self.write_lines("f1", "f2", "f3", "f4", "f5")
        with mock.patch.object(S, "MEMORY_MAX_LINES", 5), \
             mock.patch.object(S, "MEMORY_KEEP_LINES", 3):
            # add two more -> 7 lines, over the 5 cap -> trim to newest 3
            with self.memfile.open("a") as fh:
                fh.write(json.dumps({"ts": "x", "text": "f6"}) + "\n")
                fh.write(json.dumps({"ts": "y", "text": "f7"}) + "\n")
            out = S.prune_memory(self.memfile)
        self.assertEqual(self.texts(out), ["f5", "f6", "f7"])

    def test_missing_file(self):
        self.assertEqual(S.prune_memory(Path(self.tmp.name) / "nope.jsonl"), [])
        self.assertEqual(S.load_memory(Path(self.tmp.name) / "nope.jsonl"), [])

    def test_blank_lines_dropped(self):
        self.memfile.write_text('{"ts":"1","text":"a"}\n\n\n{"ts":"2","text":"b"}\n')
        out = S.prune_memory(self.memfile)
        self.assertEqual(self.texts(out), ["a", "b"])

    def test_raw_nonjson_dedupe(self):
        # unparseable lines dedupe on the stripped raw text
        self.memfile.write_text("dup line\nother\ndup line\n")
        out = S.prune_memory(self.memfile)
        self.assertEqual(out, ["other", "dup line"])

    def test_load_memory_prunes_by_default(self):
        self.write_lines("x", "x")
        out = S.load_memory(self.memfile)
        self.assertEqual(len(out), 1)
        self.assertEqual(len(self.memfile.read_text().splitlines()), 1)

    def test_load_memory_no_prune(self):
        self.write_lines("x", "x")
        out = S.load_memory(self.memfile, prune=False)
        self.assertEqual(len(out), 2)  # file untouched, dupes intact

    def test_env_override(self):
        import os
        self.assertEqual(S._env_int("ARGUS_MEMORY_MAX_NOPE", 200), 200)
        with mock.patch.dict(os.environ, {"ARGUS_MEMORY_MAX": "10"}):
            self.assertEqual(S._env_int("ARGUS_MEMORY_MAX", 200), 10)
        with mock.patch.dict(os.environ, {"ARGUS_MEMORY_MAX": "junk"}):
            self.assertEqual(S._env_int("ARGUS_MEMORY_MAX", 200), 200)


if __name__ == "__main__":
    unittest.main()