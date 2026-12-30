"""Extra tools tests: concurrent delegate execution (tools.py side).

Child runner is mocked (tools.subprocess.run) so these stay fast and
hermetic: we verify staggering, overlap, timeout, depth env, and answer
parsing without spawning real argus children."""

import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from arguslib import tools
from arguslib.tools import t_delegate


def _fake_proc(stdout="{}", stderr=""):
    return SimpleNamespace(stdout=stdout, stderr=stderr)


class _Recorder:
    """Fake subprocess.run: records monotonic start times, sleeps `dur`
    seconds (simulating a child), optionally raises/returns canned data."""

    def __init__(self, dur=0.0, result=None, raise_exc=None):
        self.dur = dur
        self.result = result
        self.raise_exc = raise_exc
        self.starts = []
        self.envs = []
        self._lock = threading.Lock()

    def __call__(self, args, **kw):
        with self._lock:
            self.starts.append(time.monotonic())
            self.envs.append(kw.get("env"))
        if self.dur:
            time.sleep(self.dur)
        if self.raise_exc:
            raise self.raise_exc
        return self.result


class TestConcurrentDelegate(unittest.TestCase):
    def _run_two(self, rec, gap):
        old_gap = tools.DELEGATE_START_GAP
        tools.DELEGATE_START_GAP = gap
        self.addCleanup(setattr, tools, "DELEGATE_START_GAP", old_gap)
        t0 = time.monotonic()
        threads = [threading.Thread(target=t_delegate,
                                    args=({"task": f"job{i}"},))
                   for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        elapsed = time.monotonic() - t0
        return elapsed

    def test_concurrent_children_overlap(self):
        """Two delegate calls in one turn must run concurrently, not
        serialize: with a 0-gap and 0.15s children, total must be well
        under 2x the child duration."""
        rec = _Recorder(dur=0.15, result=_fake_proc("{}"))
        with mock.patch.object(tools.subprocess, "run", rec), \
                mock.patch.dict("os.environ", {"ARGUS_DEPTH": "0"},
                               clear=False):
            elapsed = self._run_two(rec, gap=0.0)
        self.assertEqual(len(rec.starts), 2)
        self.assertLess(elapsed, 0.28,
                        f"children serialized ({elapsed:.3f}s)")

    def test_launches_are_staggered(self):
        """Back-to-back launches get separated by >= DELEGATE_START_GAP so
        the children's second-resolution session stamps cannot collide."""
        rec = _Recorder(dur=0.3, result=_fake_proc("{}"))
        with mock.patch.object(tools.subprocess, "run", rec), \
                mock.patch.dict("os.environ", {}, clear=False):
            self._run_two(rec, gap=0.25)
        self.assertEqual(len(rec.starts), 2)
        gap = rec.starts[1] - rec.starts[0]
        self.assertGreaterEqual(gap, 0.24,
                                f"launch gap too small: {gap:.3f}s")

    def test_timeout_enforced(self):
        rec = _Recorder(raise_exc=tools.subprocess.TimeoutExpired("cmd", 900))
        with mock.patch.object(tools.subprocess, "run", rec), \
                mock.patch.dict("os.environ", {"ARGUS_DEPTH": "0"},
                               clear=False):
            out = t_delegate({"task": "slow"})
        self.assertIn("timed out", out)

    def test_depth_incremented_for_child(self):
        rec = _Recorder(result=_fake_proc("{}"))
        with mock.patch.object(tools.subprocess, "run", rec), \
                mock.patch.dict("os.environ", {"ARGUS_DEPTH": "1"},
                               clear=False):
            t_delegate({"task": "deeper"})
        env = rec.envs[0]
        self.assertEqual(env["ARGUS_DEPTH"], "2")

    def test_depth_cap_short_circuits_without_spawning(self):
        rec = _Recorder(result=_fake_proc("{}"))
        with mock.patch.object(tools.subprocess, "run", rec), \
                mock.patch.dict("os.environ", {"ARGUS_DEPTH": "2"},
                               clear=False):
            out = t_delegate({"task": "nope"})
        self.assertIn("depth limit", out)
        self.assertEqual(rec.starts, [])

    def test_answer_and_usage_parsed(self):
        import json as _json
        payload = _json.dumps({"answer": "zblort42 final",
                               "usage": {"completion_tokens": 7},
                               "session": "/tmp/sessions/abc.jsonl"})
        rec = _Recorder(result=_fake_proc(payload + "\n"))
        with mock.patch.object(tools.subprocess, "run", rec), \
                mock.patch.dict("os.environ", {"ARGUS_DEPTH": "0"},
                               clear=False):
            out = t_delegate({"task": "q"})
        self.assertIn("7 completion", out)
        self.assertIn("abc.jsonl", out)
        self.assertIn("zblort42 final", out)


if __name__ == "__main__":
    unittest.main()