"""Tests for arguslib.llm — retry/backoff and cheap-model routing."""

import io
import json as _json
import unittest
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arguslib import llm as L
from arguslib import state as S


class FakeResp:
    """Minimal stand-in for a urlopen() response: context manager with
    read() (json.load friendly) and line iteration (SSE friendly)."""

    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._body

    def __iter__(self):
        return iter(self._body.split(b"\n"))


def _http_err(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("http://x/v1/chat/completions", code,
                                  "boom", {}, io.BytesIO(b"server said no"))


def _one(content="hi", tool_calls=None, usage=None) -> bytes:
    msg = {"content": content, "tool_calls": tool_calls}
    data = {"choices": [{"message": msg}]}
    if usage:
        data["usage"] = usage
    return _json.dumps(data).encode()


def _sse(chunks) -> bytes:
    lines = [("data: " + _json.dumps(c) + "\n\n").encode() for c in chunks]
    lines.append(b"data: [DONE]\n\n")
    return b"".join(lines)


class LlmTestBase(unittest.TestCase):
    def setUp(self):
        self._saved = (L.RETRY_MAX, L.RETRY_BACKOFF, L.CHEAP_MODEL)
        self.sleeps: list[float] = []
        real_sleep = L.time.sleep
        base = self

        def _rec(s):  # record sleeps without touching the real clock
            base.sleeps.append(s)

        self._real_sleep = real_sleep
        L.time.sleep = _rec

    def tearDown(self):
        L.RETRY_MAX, L.RETRY_BACKOFF, L.CHEAP_MODEL = self._saved
        L.time.sleep = self._real_sleep

    def patch_post(self, *results):
        """Monkeypatch L._post to yield results (items or exceptions) in
        order; records every payload it sees."""
        self.payloads: list[dict] = []
        items = list(results)
        orig = L._post

        def fake(base, key, payload):
            self.payloads.append(payload)
            item = items.pop(0) if items else items_ok[-1]
            if isinstance(item, Exception):
                raise item
            return item

        items_ok = items
        old = L._post
        L._post = fake
        self.addCleanup(lambda: setattr(L, "_post", old))
        return fake


class TestRetryBackoff(LlmTestBase):
    def test_http500_retried_then_success(self):
        self.patch_post(_http_err(500), FakeResp(_one("ok now")))
        content, calls, _ = L.chat("b", "k", "m", [{"role": "user",
                                                    "content": "x"}],
                                   stream=False)
        self.assertEqual(content, "ok now")
        self.assertEqual(self.sleeps, [2.0])
        self.assertEqual(len(self.payloads), 2)

    def test_http429_retried(self):
        self.patch_post(_http_err(429), FakeResp(_one()))
        L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(self.sleeps, [2.0])

    def test_exponential_backoff_2_4_8(self):
        self.patch_post(*[_http_err(500)] * 4)
        with self.assertRaises(SystemExit):
            L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(self.sleeps, [2.0, 4.0, 8.0])  # 1 attempt + 3 retries

    def test_urlerror_retried(self):
        self.patch_post(urllib.error.URLError("reset"), FakeResp(_one()))
        content, _, _ = L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(content, "hi")
        self.assertEqual(self.sleeps, [2.0])

    def test_retry_max_configurable(self):
        L.configure({"retry_max": 1, "retry_backoff": 5})
        self.patch_post(*[_http_err(500)] * 3)
        with self.assertRaises(SystemExit):
            L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(self.sleeps, [5.0])  # 1 retry only, new base delay

    def test_empty_response_retried(self):
        self.patch_post(FakeResp(_one("")), FakeResp(_one("filled")))
        content, calls, _ = L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(content, "filled")
        self.assertEqual(self.sleeps, [2.0])
        self.assertEqual(calls, [])

    def test_empty_content_with_tool_calls_not_retried(self):
        tc = [{"id": "c1", "name": "shell",
               "function": {"name": "shell", "arguments": "{}"}}]
        self.patch_post(FakeResp(_one("", tool_calls=tc)))
        content, calls, _ = L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(calls[0]["name"], "shell")
        self.assertEqual(self.sleeps, [])

    def test_fail_fast_400_no_retry(self):
        self.patch_post(_http_err(400))
        with self.assertRaises(SystemExit) as ctx:
            L.chat("b", "k", "m", [], stream=False)
        self.assertIn("400", str(ctx.exception))
        self.assertEqual(len(self.payloads), 1)
        self.assertEqual(self.sleeps, [])

    def test_fail_fast_401_auth_no_retry(self):
        self.patch_post(_http_err(401))
        with self.assertRaises(SystemExit):
            L.chat("b", "k", "m", [], stream=False)
        self.assertEqual(len(self.payloads), 1)
        self.assertEqual(self.sleeps, [])

    def test_exhausted_endpoint_unreachable(self):
        self.patch_post(*[urllib.error.URLError("down")] * 10)
        with self.assertRaises(SystemExit) as ctx:
            L.chat("b", "k", "m", [], stream=False)
        self.assertIn("endpoint unreachable", str(ctx.exception))
        self.assertEqual(len(self.payloads), 4)  # 3 default attempts total? no: RETRY_MAX+1


class TestCheapModelRouting(LlmTestBase):
    def test_configure_reads_cheap_model(self):
        L.configure({"cheap_model": "  tiny-model  ", "retry_max": 7,
                     "unknown_key": 1})
        self.assertEqual(L.CHEAP_MODEL, "tiny-model")
        self.assertEqual(L.RETRY_MAX, 7)

    def test_compact_role_routes_to_cheap_model(self):
        L.configure({"cheap_model": "tiny-model"})
        msgs = [{"role": "user", "content": "summarize"}]
        self.patch_post(FakeResp(_one("summary")))
        L.chat("b", "k", "big-model", msgs, role="compact", stream=False)
        self.assertEqual(self.payloads[0]["model"], "tiny-model")

    def test_main_role_ignores_cheap_model(self):
        L.configure({"cheap_model": "tiny-model"})
        msgs = [{"role": "user", "content": "hi"}]
        self.patch_post(FakeResp(_one()))
        L.chat("b", "k", "big-model", msgs, stream=False)
        self.assertEqual(self.payloads[0]["model"], "big-model")

    def test_compact_falls_back_without_cheap_model(self):
        L.configure({})  # CHEAP_MODEL stays ""
        msgs = [{"role": "user", "content": "hi"}]
        self.patch_post(FakeResp(_one()))
        L.chat("b", "k", "big-model", msgs, role="compact", stream=False)
        self.assertEqual(self.payloads[0]["model"], "big-model")

    def test_chat_compact_helper(self):
        L.configure({"cheap_model": "tiny-model"})
        msgs = [{"role": "user", "content": "hi"}]
        self.patch_post(FakeResp(_one("sum")))
        content, _, _ = L.chat_compact("b", "k", "big-model", msgs)
        self.assertEqual(content, "sum")
        self.assertEqual(self.payloads[0]["model"], "tiny-model")
        self.assertFalse(self.payloads[0]["stream"])  # compaction: no streaming

    def test_chat_compact_explicit_stream_wins(self):
        L.configure({"cheap_model": "tiny-model"})
        msgs = [{"role": "user", "content": "hi"}]
        self.patch_post(FakeResp(_sse([{"choices": [
            {"delta": {"content": "s"}}]}])))
        old = S.LIVE_STREAM
        S.LIVE_STREAM = False
        try:
            content, _, _ = L.chat_compact("b", "k", "m", msgs, stream=True)
        finally:
            S.LIVE_STREAM = old
        self.assertEqual(content, "s")
        self.assertTrue(self.payloads[0]["stream"])


class TestBackwardCompat(LlmTestBase):
    def test_chat_signature_backward_compatible(self):
        # positional tools + stream/think kwargs must still work
        self.patch_post(FakeResp(_one("x")))
        content, calls, _ = L.chat("b", "k", "m", [], [], stream=False)
        self.assertEqual(content, "x")
        self.assertEqual(calls, [])

    def test_cfg_kwarg_applied(self):
        self.patch_post(FakeResp(_one("x")))
        L.chat("b", "k", "m", [], cfg={"retry_max": 9}, stream=False)
        self.assertEqual(L.RETRY_MAX, 9)


if __name__ == "__main__":
    unittest.main()