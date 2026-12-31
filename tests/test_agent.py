"""Unit tests for arguslib/agent.py (and the vision path in render.py).

Covers the code added this cycle:
  agent:        telemetry_totals (all-time /tokens math), append_telemetry
                (one JSON line per turn, full schema), memory_tail (the
                /mem newest-N logic), skill_index (frontmatter parsing,
                real skills dir), resolve_settings (vision flag layering).
  render.py:    _attach_image (vision data-url path, OCR/text fallback,
                >3MB fallback even with vision on).

Style mirrors tests/test_tools_state.py: unittest + tempfile/mock, one
independent fixture per test via setUp.
"""
import base64
import json
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import arguslib.agent as agent
import arguslib.state as S
from arguslib.agent import (append_telemetry, memory_tail, resolve_settings,
                            skill_index, telemetry_totals)
from arguslib.render import VISION_MAX_BYTES, _attach_image

# A real, valid 1x1 PNG (red pixel) — decoded from its well-known b64.
MINIMAL_PNG_B64 = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUl"
                   "EQVR42mNk+P8AAHAJ2MFCu0mYkQAAAABJRU5ErkJggg==")


def _write_jsonl(path, entries):
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n")


class TestTelemetryTotals(unittest.TestCase):
    """telemetry_totals(path): /tokens all-time math."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "telemetry.jsonl"

    def test_sums_valid_lines(self):
        _write_jsonl(self.path, [
            {"prompt_tokens": 10, "completion_tokens": 1},
            {"prompt_tokens": 20, "completion_tokens": 2},
        ])
        self.assertEqual(telemetry_totals(self.path), (2, 30, 3))

    def test_malformed_lines_skipped_not_counted(self):
        self.path.write_text(
            json.dumps({"prompt_tokens": 5, "completion_tokens": 5}) + "\n"
            "garbage not json\n"
            + "\n")
        self.assertEqual(telemetry_totals(self.path), (1, 5, 5))

    def test_missing_file_is_zero(self):
        self.assertEqual(telemetry_totals(self.path), (0, 0, 0))

    def test_missing_token_fields_default_zero(self):
        _write_jsonl(self.path, [{"steps": 2},
                                 {"prompt_tokens": 7}])
        self.assertEqual(telemetry_totals(self.path), (2, 7, 0))


class TestAppendTelemetry(unittest.TestCase):
    """append_telemetry: one valid JSON line per turn with the full schema."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # nested dir on purpose: append must mkdir -p the parent
        self.tfile = Path(self.tmp.name) / "nested" / "telemetry.jsonl"
        patcher = mock.patch.object(S, "TELEMETRY_FILE", self.tfile)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_schema_and_values(self):
        usage = {"prompt_tokens": 5, "completion_tokens": 2}
        append_telemetry("sess1", "some-model", 3, usage, 1.23456)
        line = self.tfile.read_text().splitlines()[0]
        rec = json.loads(line)
        for key in ("ts", "session", "model", "steps", "prompt_tokens",
                    "completion_tokens", "elapsed", "compactions"):
            self.assertIn(key, rec)
        self.assertEqual(rec["session"], "sess1")
        self.assertEqual(rec["model"], "some-model")
        self.assertEqual(rec["steps"], 3)
        self.assertEqual(rec["prompt_tokens"], 5)
        self.assertEqual(rec["completion_tokens"], 2)
        self.assertEqual(rec["elapsed"], 1.23)  # rounded to 2dp

    def test_appends_not_overwrites(self):
        append_telemetry("a", "m", 1, {}, 0.1)
        append_telemetry("b", "m", 1, {}, 0.2)
        lines = self.tfile.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["session"], "a")
        self.assertEqual(json.loads(lines[1])["session"], "b")


class TestMemoryTail(unittest.TestCase):
    """memory_tail(n): newest-N entries, json text field, raw fallback."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.memfile = Path(self.tmp.name) / "memory.jsonl"
        patcher = mock.patch.object(S, "MEMORY_FILE", self.memfile)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_newest_ten_only(self):
        _write_jsonl(self.memfile,
                     [{"text": f"fact {i}"} for i in range(15)])
        tail = memory_tail()
        self.assertEqual(len(tail), 10)
        self.assertEqual(tail[0], "fact 5")   # entries 0-4 dropped
        self.assertEqual(tail[-1], "fact 14")

    def test_raw_line_fallback(self):
        _write_jsonl(self.memfile, [{"text": "good"}])
        with self.memfile.open("a") as f:
            f.write("raw non-json line\n")
        tail = memory_tail()
        self.assertEqual(tail, ["good", "raw non-json line"])

    def test_missing_file_empty(self):
        self.assertEqual(memory_tail(), [])

    def test_json_without_text_field_falls_back_to_raw(self):
        _write_jsonl(self.memfile, [{"nope": 1}])
        self.assertEqual(memory_tail(), ['{"nope": 1}'])

    def test_custom_n(self):
        _write_jsonl(self.memfile,
                     [{"text": f"fact {i}"} for i in range(10)])
        self.assertEqual(memory_tail(n=3), ["fact 7", "fact 8", "fact 9"])


class TestSkillIndex(unittest.TestCase):
    """skill_index: frontmatter description parsing."""

    def test_parses_description_from_tmp_dir(self):
        with tempfile.TemporaryDirectory() as d:
            sd = Path(d)
            (sd / "demo-skill.md").write_text(
                "---\nname: demo-skill\n"
                "description: does testing and such\n---\n\n# body\n")
            (sd / "nodesc.md").write_text("# no frontmatter here\n")
            with mock.patch.object(agent, "SKILLS_DIR", sd):
                out = skill_index()
        self.assertIn("- demo-skill: does testing and such", out)
        self.assertIn("- nodesc: (no description)", out)

    def test_real_skills_dir_has_nixos_admin(self):
        out = skill_index()
        lines = [l for l in out.splitlines() if l.startswith("- nixos-admin:")]
        self.assertEqual(len(lines), 1)
        self.assertIn("rebuild", lines[0])

    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(agent, "SKILLS_DIR", Path(d)), \
                 mock.patch.object(S, "USER_SKILLS_DIR", Path(d)):
                self.assertEqual(skill_index(), "(none)")


class TestResolveSettings(unittest.TestCase):
    """resolve_settings: config layering, esp. the vision flag."""

    def setUp(self):
        self._saved_vision = S.VISION
        self.addCleanup(setattr, S, "VISION", self._saved_vision)

    def _args(self):
        return Namespace(model=None, base_url=None, api_key=None,
                         max_steps=None)

    def test_vision_true_in_cfg_sets_flag(self):
        args = resolve_settings(self._args(), {"vision": True})
        self.assertIs(S.VISION, True)
        self.assertIsInstance(args.max_steps, int)
        self.assertEqual(args.max_steps, agent.MAX_STEPS)

    def test_vision_absent_defaults_false(self):
        resolve_settings(self._args(), {})
        self.assertIs(S.VISION, False)

    def test_vision_false_explicit(self):
        S.VISION = True  # must be actively reset, not just left alone
        resolve_settings(self._args(), {"vision": False})
        self.assertIs(S.VISION, False)

    def test_cfg_model_filled_when_flag_missing(self):
        args = resolve_settings(self._args(), {"model": "cfg-model"})
        self.assertEqual(args.model, "cfg-model")


class TestAttachImage(unittest.TestCase):
    """_attach_image: vision data-url path vs OCR/text fallback."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.msgs = []
        self.fh = (Path(self.tmp.name) / "session.jsonl").open("w")
        self.addCleanup(self.fh.close)

    def _png(self, name="pic.png", size=None):
        f = Path(self.tmp.name) / name
        if size is None:
            f.write_bytes(base64.b64decode(MINIMAL_PNG_B64))
        else:
            f.write_bytes(b"\x00" * size)
        return f

    def test_vision_on_inline_data_url(self):
        f = self._png()
        with mock.patch.object(S, "VISION", True):
            _attach_image(f, self.msgs, self.fh)
        msg = self.msgs[-1]
        self.assertEqual(msg["role"], "user")
        content = msg["content"]
        self.assertIsInstance(content, list)
        types = [part["type"] for part in content]
        self.assertEqual(types, ["text", "image_url"])
        self.assertIn(f"[pasted image saved to {f}]", content[0]["text"])
        url = content[1]["image_url"]["url"]
        self.assertTrue(url.startswith("data:image/png;base64,"))
        self.assertEqual(url.split(",", 1)[1],
                         base64.b64encode(f.read_bytes()).decode())

    def test_vision_off_uses_text_path(self):
        f = self._png()
        with mock.patch.object(S, "VISION", False):
            _attach_image(f, self.msgs, self.fh)
        content = self.msgs[-1]["content"]
        self.assertIsInstance(content, str)  # plain note (+OCR), not parts

    def test_oversized_falls_back_even_with_vision(self):
        f = self._png(size=VISION_MAX_BYTES + 1)
        with mock.patch.object(S, "VISION", True):
            _attach_image(f, self.msgs, self.fh)
        self.assertIsInstance(self.msgs[-1]["content"], str)

    def test_session_file_receives_the_message(self):
        f = self._png()
        with mock.patch.object(S, "VISION", True):
            _attach_image(f, self.msgs, self.fh)
        self.fh.close()
        rec = json.loads(
            (Path(self.tmp.name) / "session.jsonl").read_text())
        self.assertEqual(rec["role"], "user")


class TestToolTimings(unittest.TestCase):
    """Feature 1: per-tool {name: {n, secs}} accumulation + telemetry field."""

    def test_run_turn_accumulates_tool_times(self):
        llm = [("", [{"id": "t1", "name": "shell",
                      "args": '{"command": "echo hi"}'}], None),
               ("done", [], {"prompt_tokens": 1, "completion_tokens": 1})]
        with mock.patch.object(agent, "chat", side_effect=llm):
            timings = {}
            answer, steps, _ = agent.run_turn(
                "b", "k", "m", [{"role": "user", "content": "hi"}],
                max_steps=3, quiet=True, timings=timings)
        self.assertEqual(answer, "done")
        self.assertEqual(timings["shell"]["n"], 1)
        self.assertIsInstance(timings["shell"]["secs"], float)
        self.assertGreaterEqual(timings["shell"]["secs"], 0.0)

    def test_telemetry_line_has_tools_field(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tfile = Path(tmp.name) / "telemetry.jsonl"
        with mock.patch.object(S, "TELEMETRY_FILE", tfile):
            append_telemetry("s", "m", 1, {}, 0.5,
                             {"shell": {"n": 2, "secs": 1.2345}})
        rec = json.loads(tfile.read_text().splitlines()[0])
        self.assertEqual(rec["tools"], {"shell": {"n": 2, "secs": 1.234}})

    def test_telemetry_tools_empty_when_none(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tfile = Path(tmp.name) / "telemetry.jsonl"
        with mock.patch.object(S, "TELEMETRY_FILE", tfile):
            append_telemetry("s", "m", 1, {}, 0.5)
        rec = json.loads(tfile.read_text().splitlines()[0])
        self.assertEqual(rec["tools"], {})


class TestJsonRepair(unittest.TestCase):
    """Feature 2: ONE malformed-args repair round, then error fallback."""

    def _turn(self, llm, msgs):
        with mock.patch.object(agent, "chat", side_effect=llm):
            return agent.run_turn("b", "k", "m", msgs,
                                  max_steps=4, quiet=True)

    def test_repair_round_asks_for_valid_json(self):
        llm = [("", [{"id": "t1", "name": "shell",
                      "args": '{"command": "echo hi}'}], None),
               ("", [{"id": "t2", "name": "shell",
                      "args": '{"command": "echo hi"}'}], None),
               ("done", [], {})]
        msgs = [{"role": "user", "content": "hi"}]
        answer, steps, _ = self._turn(llm, msgs)
        self.assertEqual(answer, "done")
        self.assertEqual(steps, 3)
        users = [m.get("content") for m in msgs if m["role"] == "user"]
        self.assertTrue(any(isinstance(c, str)
                            and "malformed args" in c
                            and "Re-emit it as valid JSON only." in c
                            for c in users))
        # the repaired call actually ran (no ERROR tool result)
        tool_results = [m["content"] for m in msgs if m["role"] == "tool"]
        self.assertTrue(all("ERROR" not in r for r in tool_results))

    def test_second_failure_falls_back_to_error_result(self):
        bad = '{"command": "echo hi}'
        llm = [("", [{"id": "t1", "name": "shell", "args": bad}], None),
               ("", [{"id": "t2", "name": "shell", "args": bad}], None),
               ("done", [], {})]
        msgs = [{"role": "user", "content": "hi"}]
        answer, steps, _ = self._turn(llm, msgs)
        self.assertEqual(answer, "done")
        self.assertEqual(steps, 3)
        tool_results = [m["content"] for m in msgs if m["role"] == "tool"]
        self.assertEqual(len(tool_results), 1)
        self.assertIn("ERROR", tool_results[0])


if __name__ == "__main__":
    unittest.main()