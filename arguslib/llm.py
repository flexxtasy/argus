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
    served = discover_model(base, key)
    if served:
        S.set_context_window(served.get("context_length")
                             or served.get("max_model_len"))
    if not model:
        model = (served or {}).get("id") or "local"
    return base, key, model


def discover_model(base: str, key: str) -> dict | None:
    """The first model the endpoint serves (/v1/models data[0]), or None.
    Its context_length sizes the window bar and the compaction trigger."""
    try:
        req = urllib.request.Request(base + "/models",
                                     headers={"Authorization": f"Bearer {key}"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.load(r).get("data") or []
        return data[0] if data and isinstance(data[0], dict) else None
    except Exception:
        return None


# ---- retry + cheap-model config (keys from the config file; see configure) ----
RETRY_MAX = 3            # retries AFTER the first attempt (config: retry_max)
RETRY_BACKOFF = 2.0      # base seconds; sleep = retry_backoff * 2**n (config: retry_backoff)
CHEAP_MODEL = ""         # smaller local model for compaction (config: cheap_model)


def configure(cfg: dict | None) -> None:
    """Apply a config dict (as returned by S.get_config_file) to llm settings:
    retry_max, retry_backoff, cheap_model.  Unknown keys are ignored."""
    global RETRY_MAX, RETRY_BACKOFF, CHEAP_MODEL
    cfg = cfg or {}
    if cfg.get("retry_max") is not None:
        RETRY_MAX = int(cfg["retry_max"])
    if cfg.get("retry_backoff") is not None:
        RETRY_BACKOFF = float(cfg["retry_backoff"])
    if cfg.get("cheap_model") is not None:
        CHEAP_MODEL = str(cfg["cheap_model"]).strip()


def _post(base: str, key: str, payload: dict):
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {key}"},
        method="POST")
    return urllib.request.urlopen(req, timeout=600)


def chat(base: str, key: str, model: str, messages: list, tools=None,
         stream: bool = True, think: bool = False,
         cfg: dict | None = None, role: str = "main", effort: str | None = None):
    """One completion call. Returns (content, tool_calls, usage).

    Retries up to RETRY_MAX times with exponential backoff
    (RETRY_BACKOFF * 2**n) on HTTP 429, HTTP 5xx, connection errors, and
    empty responses; fails fast on other 4xx (incl. auth).  An optional cfg
    dict is applied once via configure().  role="compact" routes the call to
    CHEAP_MODEL when one is configured, else falls back to the main model.
    """
    if cfg:
        configure(cfg)
    if role == "compact" and CHEAP_MODEL:
        model = CHEAP_MODEL
    # Always name an effort: Strata's NemoChonk (and Qwen4) default to HIGH
    # when a request names none, which costs tokens on every step.
    if think:
        effort = "high"
    elif effort is None:
        effort = S.COMPACT_EFFORT if role == "compact" else S.REASONING_EFFORT
    S.ANSWER_BUF.clear()
    payload: dict = {"model": model, "messages": messages, "stream": stream}
    if tools:
        payload["tools"] = tools
    if effort:
        payload["reasoning_effort"] = effort
    if stream:
        payload["stream_options"] = {"include_usage": True}

    last_err: Exception | None = None
    for attempt in range(RETRY_MAX + 1):
        try:
            with _post(base, key, payload) as r:
                result = _parse_stream(r) if stream else _parse_one(r)
            if not result[0] and not result[1] and attempt < RETRY_MAX:
                last_err = ValueError("empty response")
                time.sleep(RETRY_BACKOFF * (2 ** attempt))
                continue
            return result
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:400]
            if (e.code == 429 or e.code >= 500) and attempt < RETRY_MAX:
                last_err = e
                time.sleep(RETRY_BACKOFF * (2 ** attempt))
                continue
            raise SystemExit(f"argus: HTTP {e.code}: {body}")
        except (urllib.error.URLError, TimeoutError, ConnectionResetError) as e:
            if attempt < RETRY_MAX:
                last_err = e
                time.sleep(RETRY_BACKOFF * (2 ** attempt))
                continue
            raise SystemExit(f"argus: endpoint unreachable ({e}). "
                             f"Is the model server up? base={base}")
    raise SystemExit(f"argus: retries exhausted ({last_err})")


def chat_compact(base: str, key: str, model: str, messages: list,
                 tools=None, **kw):
    """Completion call meant for summarization/compaction: streams off by
    default and routes to CHEAP_MODEL when one is configured (else the main
    model).  Lets agent.py opt in without knowing model names."""
    kw.setdefault("stream", False)
    kw.pop("role", None)
    return chat(base, key, model, messages, tools or [], role="compact", **kw)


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