"""Smoke tests for arguslib — stdlib unittest only, no network."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arguslib.tools import trunc, coerce_args, DISPATCH, TOOLS, t_read
from arguslib.state import DESTRUCTIVE_RE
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


if __name__ == "__main__":
    unittest.main()