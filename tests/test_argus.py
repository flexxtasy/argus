"""Smoke tests for arguslib — stdlib unittest only, no network."""
import argparse
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arguslib.tools import trunc, coerce_args, DISPATCH, TOOLS, t_read
from arguslib.state import DESTRUCTIVE_RE, policy_for, get_config_file
from arguslib.agent import exec_tool, repl_complete, resolve_settings
from arguslib.render import _unclosed, status_line


class TestTrunc(unittest.TestCase):
    def test_short_passthrough(self):
        self.assertEqual(trunc("hello"), "hello")

    def test_long_truncated(self):
        s = "a" * 10000
        out = trunc(s)
        self.assertLess(len(out), len(s))
        self.assertTrue(out.startswith("a"))
        self.assertTrue(out.endswith("a"))

    def test_marker_present(self):
        out = trunc("x" * 10000)
        self.assertTrue("…" in out or "..." in out or "chars" in out)

    def test_boundary(self):
        s = "b" * 4000
        self.assertEqual(trunc(s), s)  # exactly at budget: unchanged


class TestCoerceArgs(unittest.TestCase):
    def test_int_coercion(self):
        # shell has string 'timeout' in some models; find an int field
        schema = next(t for t in TOOLS if t["function"]["name"] == "shell")
        args, err = coerce_args("shell", {"command": "echo hi", "timeout": "30"})
        self.assertIsNone(err)
        self.assertIn(args.get("timeout"), (30, "30"))

    def test_required_missing(self):
        # read_file requires path
        args, err = coerce_args("read_file", {})
        self.assertIsNotNone(err)

    def test_unknown_tool(self):
        args, err = coerce_args("no_such_tool", {"x": 1})
        self.assertIsNone(err)  # pass-through, handler handles it


class TestDestructiveRe(unittest.TestCase):
    def test_matches(self):
        for c in ["rm -rf /tmp/x", "mkfs.ext4 /dev/sda1",
                  "git push --force", "sudo reboot", "dd if=/dev/zero"]:
            self.assertTrue(DESTRUCTIVE_RE.search(c), c)

    def test_no_match(self):
        for c in ["ls -la", "echo hi", "git status", "cat foo"]:
            self.assertIsNone(DESTRUCTIVE_RE.search(c), c)


class TestUnclosed(unittest.TestCase):
    def test_balanced(self):
        self.assertFalse(_unclosed('a "b" c'))
        self.assertFalse(_unclosed("plain"))

    def test_unbalanced(self):
        self.assertTrue(_unclosed('say "hello'))
        self.assertTrue(_unclosed("f(a"))
        self.assertTrue(_unclosed('say "abc'))


class TestStatusLine(unittest.TestCase):
    def test_renders(self):
        out = status_line("test-model", {"ctx": 100, "prompt_tokens": 42, "completion_tokens": 7}, 3, 1.5)
        self.assertIsInstance(out, str)
        self.assertIn("test-model", out)


class TestDispatch(unittest.TestCase):
    def test_all_tools_have_handlers(self):
        for t in TOOLS:
            self.assertIn(t["function"]["name"], DISPATCH,
                          t["function"]["name"])

    def test_t_read(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("needle-in-haystack")
            p = f.name
        try:
            out = t_read({"path": p})
            self.assertIn("needle-in-haystack", out)
        finally:
            os.unlink(p)


# ---- streaming tests (added for SSE streaming support) ----
import io
import json as _json

from arguslib import llm as L
from arguslib import state as S


def _sse_bytes(chunks):
    lines = [("data: " + _json.dumps(c) + "\n\n").encode() for c in chunks]
    lines.append(b"data: [DONE]\n\n")
    return io.BytesIO(b"".join(lines))


class TestSSEParser(unittest.TestCase):
    def test_assembles_content_and_tool_calls(self):
        chunks = [
            {"choices": [{"delta": {"content": "Hello "}}]},
            {"choices": [{"delta": {"content": "world"}}]},
            {"choices": [{"delta": {"tool_calls": [
                {"index": 0, "id": "call_1",
                 "function": {"name": "shell", "arguments": '{"com'}}]}}]},
            {"choices": [{"delta": {"tool_calls": [
                {"index": 0,
                 "function": {"arguments": 'mand": "echo hi"}'}}]}}]},
            {"choices": [{"delta": {}}],
             "usage": {"prompt_tokens": 5, "completion_tokens": 9}},
        ]
        old = S.LIVE_STREAM
        S.LIVE_STREAM = False
        try:
            content, calls, usage = L._parse_stream(_sse_bytes(chunks))
        finally:
            S.LIVE_STREAM = old
        self.assertEqual(content, "Hello world")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["id"], "call_1")
        self.assertEqual(calls[0]["name"], "shell")
        self.assertEqual(_json.loads(calls[0]["args"]),
                         {"command": "echo hi"})
        self.assertEqual(usage["prompt_tokens"], 5)


class TestStreamParity(unittest.TestCase):
    """Streaming and non-streaming parsing of the same reply agree."""
    def test_identical_final_messages(self):
        sse = [
            {"choices": [{"delta": {"content": "two "}}]},
            {"choices": [{"delta": {"content": "plus two = four"}}]},
            {"choices": [{"delta": {}}],
             "usage": {"prompt_tokens": 7, "completion_tokens": 11}},
        ]
        one = {"choices": [{"message": {"content": "two plus two = four",
                                        "tool_calls": None}}],
               "usage": {"prompt_tokens": 7, "completion_tokens": 11}}
        old = S.LIVE_STREAM
        S.LIVE_STREAM = False
        try:
            sc, scalls, susage = L._parse_stream(_sse_bytes(sse))
            oc, ocalls, ousage = L._parse_one(io.BytesIO(
                _json.dumps(one).encode()))
        finally:
            S.LIVE_STREAM = old
        self.assertEqual(sc, oc)
        self.assertEqual(scalls, ocalls)
        self.assertEqual(susage, ousage)


if __name__ == "__main__":
    unittest.main()

class TestPolicy(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(policy_for("shell"), "ask")
        self.assertEqual(policy_for("read_file"), "allow")
        self.assertEqual(policy_for("run_python"), "ask")
        self.assertEqual(policy_for("unknown_tool"), "allow")

    def test_override_layering(self):
        self.assertEqual(policy_for("shell", {"shell": "deny"}), "deny")
        self.assertEqual(policy_for("shell", {"shell": "allow"}), "allow")
        self.assertEqual(policy_for("read_file", {"shell": "deny"}), "allow")
        # garbage override value falls back to the built-in policy
        self.assertEqual(policy_for("shell", {"shell": "bogus"}), "ask")

    def test_deny_path_not_executed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "out.txt"
            res, ran = exec_tool("write_file",
                                 {"path": str(p), "content": "hi"},
                                 {"write_file": "deny"})
            self.assertIn("denied by policy", res)
            self.assertFalse(ran)
            self.assertFalse(p.exists())  # tool really did not run

    def test_ask_forced_yes_and_no(self):
        res, ran = exec_tool("shell", {"command": "echo hi"}, None,
                             ask_fn=lambda: "n", gate=True)
        self.assertIn("skipped", res)
        self.assertFalse(ran)
        res, ran = exec_tool("shell", {"command": "echo hi"}, None,
                             ask_fn=lambda: "y", gate=True)
        self.assertIn("hi", res)
        self.assertTrue(ran)

    def test_ask_without_gate_runs(self):
        # gate off (piped stdin / --yes) -> ask falls back to allow
        res, ran = exec_tool("shell", {"command": "echo hi"}, None, gate=False)
        self.assertIn("hi", res)
        self.assertTrue(ran)


class TestCompleter(unittest.TestCase):
    def test_flag_completion(self):
        self.assertEqual(repl_complete("--allo", 0), "--allow")
        self.assertIsNone(repl_complete("--zzz", 0))

    def test_tool_completion(self):
        self.assertEqual(repl_complete("she", 0), "shell")

    def test_empty_line(self):
        self.assertIsNotNone(repl_complete("", 0))
        self.assertIsNone(repl_complete("", 999))


class TestConfigFile(unittest.TestCase):
    def test_missing_file(self):
        self.assertEqual(get_config_file("/nonexistent/argus/cfg.json"), {})

    def test_precedence_flags_over_file(self):
        with tempfile.TemporaryDirectory() as d:
            cfgp = Path(d) / "config.json"
            cfgp.write_text(json.dumps({"model": "m-file", "max_steps": 7}))
            cfg = get_config_file(cfgp)
            args = argparse.Namespace(model=None, base_url=None, api_key=None,
                                      max_steps=None)
            resolve_settings(args, cfg)
            self.assertEqual(args.model, "m-file")
            self.assertEqual(args.max_steps, 7)
            # CLI flags win over the file
            args2 = argparse.Namespace(model="m-flag", base_url=None,
                                       api_key=None, max_steps=3)
            resolve_settings(args2, cfg)
            self.assertEqual(args2.model, "m-flag")
            self.assertEqual(args2.max_steps, 3)

    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as d:
            cfgp = Path(d) / "config.json"
            cfgp.write_text("not json{")
            self.assertEqual(get_config_file(cfgp), {})


# ---- compaction tests (token trigger + marker-persisted resume) ----
from arguslib import agent as agent_mod
from arguslib.agent import compact, load_session
from arguslib.state import COMPACT_THRESHOLD, COMPACT_TOKENS, SUMMARY_MARK as MARK


class TestCompaction(unittest.TestCase):
    def _msgs(self, pairs):
        m = [{"role": "system", "content": "sys"}]
        for i in range(pairs):
            m.append({"role": "user", "content": f"u{i}" + "x" * 50})
            m.append({"role": "assistant", "content": f"a{i}"})
        return m

    def test_count_guard_blocks_short_history(self):
        def chat(*a, **k):
            return "SUM", [], {}
        old = agent_mod.chat
        agent_mod.chat = chat
        try:
            self.assertFalse(compact("b", "k", "m", self._msgs(4)))
        finally:
            agent_mod.chat = old

    def test_compact_writes_marker_to_session_file(self):
        tmp = Path(tempfile.mkdtemp()) / "s.jsonl"

        def chat(*a, **k):
            return "SUM", [], {}
        old = agent_mod.chat
        agent_mod.chat = chat
        try:
            with open(tmp, "w") as fh:
                did = compact("b", "k", "m", self._msgs(20), fh)
        finally:
            agent_mod.chat = old
        self.assertTrue(did)
        rows = [json.loads(l) for l in open(tmp)]
        self.assertEqual(rows[0], {"role": "user", "content": MARK})
        self.assertEqual(rows[1]["content"], "SUM")

    def test_token_trigger_fires_on_short_but_huge_window(self):
        # 22 messages, tiny content: the count trigger would NOT fire, but
        # the recorded prompt tokens from the previous call blow COMPACT_TOKENS.
        tmp = Path(tempfile.mkdtemp()) / "s.jsonl"
        fh = open(tmp, "w")
        n = 0

        def chat(base, key, model, messages, tools=None, stream=False,
                 think=False, **kw):
            nonlocal n
            n += 1
            if n == 1:   # step 1: emit a tool call so step 2 re-checks
                return ("", [{"id": "t1", "name": "shell", "args": "{}"}],
                        {"prompt_tokens": COMPACT_TOKENS + 5000,
                         "completion_tokens": 10})
            if n == 2:   # the summarisation call
                return "SUM", [], {}
            return "done", [], {"prompt_tokens": 100,
                                "completion_tokens": 5}

        old_chat, old_exec = agent_mod.chat, agent_mod.exec_tool
        before = S.STATS["compactions"]
        agent_mod.chat, agent_mod.exec_tool = chat, lambda *a, **k: ("ok", True)
        try:
            answer, steps, usage = agent_mod.run_turn(
                "b", "k", "m", self._msgs(10), max_steps=3,
                quiet=True, session_fh=fh)
        finally:
            agent_mod.chat, agent_mod.exec_tool = old_chat, old_exec
            fh.close()
        self.assertEqual(answer, "done")
        self.assertEqual(S.STATS["compactions"], before + 1)
        rows = [json.loads(l) for l in open(tmp)]
        self.assertTrue(any(r.get("content") == MARK for r in rows))

    def test_load_session_resumes_after_last_marker(self):
        tmp = Path(tempfile.mkdtemp()) / "s.jsonl"
        rows = ([{"role": "user", "content": "old"}]
                + [{"role": "user", "content": MARK},
                   {"role": "assistant", "content": "sum1"}]
                + [{"role": "user", "content": "mid"}]
                + [{"role": "user", "content": MARK},
                   {"role": "assistant", "content": "sum2"},
                   {"role": "user", "content": "new"}])
        with open(tmp, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
        msgs = load_session(tmp)
        self.assertEqual(msgs[0]["content"], MARK)
        self.assertEqual(msgs[1]["content"], "sum2")
        self.assertEqual(msgs[-1]["content"], "new")
        self.assertNotIn("old", [m.get("content") for m in msgs])
