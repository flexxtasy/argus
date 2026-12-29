"""Argus — llm."""

import json

import os

import re

import sys

import time

import urllib.error

import urllib.request

from pathlib import Path

import arguslib.state as S

from arguslib.render import _sline, _swrite, cth, cw


def _hermes_key() -> str | None:
    """Reuse the Strata key already sitting in ~/.hermes/.env, if present."""
    envf = Path.home() / ".hermes" / ".env"
    if not envf.exists():
        return None
    for line in envf.read_text(errors="replace").splitlines():
        line = line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        if re.match(r"^HERMES_CUSTOM_.*API_KEY$", line.split("=", 1)[0]):
            return line.split("=", 1)[1].strip().strip("\"'")
    return None


def get_config(args) -> tuple[str, str, str]:
    base = (args.base_url or os.environ.get("ARGUS_BASE_URL")
            or "http://localhost:8080/v1").rstrip("/")
    key = args.api_key or os.environ.get("ARGUS_API_KEY") or _hermes_key() or ""
    model = args.model or os.environ.get("ARGUS_MODEL")
    if not model:
        try:
            req = urllib.request.Request(base + "/models",
                                         headers={"Authorization": f"Bearer {key}"})
            with urllib.request.urlopen(req, timeout=10) as r:
                model = json.load(r)["data"][0]["id"]
        except Exception:
            model = "qwen4-35b-a3b-custom-uncensored"
    return base, key, model


def _post(base: str, key: str, payload: dict):
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {key}"},
        method="POST")
    return urllib.request.urlopen(req, timeout=600)


def chat(base: str, key: str, model: str, messages: list, tools: list,
         stream: bool = True, think: bool = False):
    """One completion call. Returns (content, tool_calls, usage)."""
    S.ANSWER_BUF.clear()
    payload: dict = {"model": model, "messages": messages, "stream": stream}
    if tools:
        payload["tools"] = tools
    if think:
        payload["reasoning_effort"] = "high"
    if stream:
        payload["stream_options"] = {"include_usage": True}

    last_err: Exception | None = None
    for attempt in range(3):
        try:
            with _post(base, key, payload) as r:
                return _parse_stream(r) if stream else _parse_one(r)
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:400]
            if e.code >= 500 and attempt < 2:
                last_err = e
                time.sleep(2 * (attempt + 1))
                continue
            raise SystemExit(f"argus: HTTP {e.code}: {body}")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt < 2:
                last_err = e
                time.sleep(2 * (attempt + 1))
                continue
            raise SystemExit(f"argus: endpoint unreachable ({e}). "
                             f"Is the model server up? base={base}")
    raise SystemExit(f"argus: retries exhausted ({last_err})")


def _parse_stream(resp):
    content_parts: list[str] = []
    tc: dict[int, dict] = {}
    usage = None
    thinking = False
    started = False
    for raw in resp:
        line = raw.decode("utf-8", "replace").strip()
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            break
        try:
            chunk = json.loads(data)
        except json.JSONDecodeError:
            continue
        if chunk.get("usage"):
            usage = chunk["usage"]
        for ch in chunk.get("choices", []):
            d = ch.get("delta") or {}
            if d.get("reasoning_content") and S.LIVE_STREAM:
                if not thinking:
                    thinking = True
                    _sline()
                    _swrite(cth("  » thinking "))
                _swrite(cth(d["reasoning_content"]))
                _flush_throttled()
            if d.get("content"):
                content_parts.append(d["content"])
                S.ANSWER_BUF.append(d["content"])
                if S.LIVE_STREAM:
                    if thinking:
                        thinking = False
                        _sline()
                    elif not started:
                        _sline()
                    started = True
                    _swrite(cw(d["content"]))
                    _flush_throttled()
            for t in d.get("tool_calls") or []:
                i = t.get("index", 0)
                e = tc.setdefault(i, {"id": "", "name": "", "parts": []})
                if t.get("id"):
                    e["id"] = t["id"]
                fn = t.get("function") or {}
                if fn.get("name"):
                    e["name"] = fn["name"]
                if fn.get("arguments"):
                    e["parts"].append(fn["arguments"])
    if S.LIVE_STREAM:
        _sline()
    calls = [{"id": e["id"] or f"call_{i}", "name": e["name"],
              "args": "".join(e["parts"])}
             for i, e in sorted(tc.items()) if e["name"]]
    return "".join(content_parts), calls, usage


def _parse_one(resp):
    data = json.load(resp)
    msg = data["choices"][0]["message"]
    calls = []
    for t in msg.get("tool_calls") or []:
        calls.append({"id": t.get("id", ""), "name": t["function"]["name"],
                      "args": t["function"].get("arguments", "")})
    return msg.get("content") or "", calls, data.get("usage")


_LAST_FLUSH = 0.0


def _flush_throttled():
    global _LAST_FLUSH
    now = time.monotonic()
    if now - _LAST_FLUSH > 0.033:
        _LAST_FLUSH = now
        sys.stdout.flush()
