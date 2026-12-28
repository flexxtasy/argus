#!/usr/bin/env python3
"""Argus - a tiny from-scratch agent harness. Python stdlib only, zero deps.

Works with any OpenAI-compatible endpoint (Strata, llama.cpp, Ollama, OpenAI).

Usage:
  argus.py "prompt"              one-shot
  argus.py                       interactive REPL
  argus.py --continue           resume the most recent session
  argus.py --resume PATH        resume a specific session file
  argus.py --json "prompt"      machine-readable output (for scripting)

Env:
  ARGUS_BASE_URL   default http://127.0.0.1:8080/v1
  ARGUS_API_KEY    falls back to HERMES_CUSTOM_*_API_KEY in ~/.hermes/.env
  ARGUS_MODEL      falls back to the first model served by the endpoint
  NO_COLOR         disable ANSI colors
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SKILLS_DIR = ROOT / "skills"
SESSIONS_DIR = ROOT / "sessions"
MEMORY_FILE = ROOT / "memory.jsonl"

TRUNC_HEAD = 1200
TRUNC_TAIL = 2800
SHELL_TIMEOUT = 120
MAX_STEPS = 30
MEMORY_MAX_LINES = 200
MEMORY_KEEP_LINES = 150
COMPACT_THRESHOLD = 36   # messages before auto-compaction kicks in
COMPACT_KEEP = 12        # recent messages kept verbatim through compaction
TOOL_BUDGET = 24000      # chars of tool output per turn before collapsing
CONTEXT_WINDOW = 262144   # Strata serves 262K context
DELEGATE_TIMEOUT = 900    # seconds a sub-agent may run before we cut it loose
DELEGATE_MAX_DEPTH = 2    # sub-agents may delegate once more, no deeper
APPROVE_GATE = False      # REPL gate: destructive shell cmds need a y/n line
INBOX: "queue.Queue" = queue.Queue()   # reader thread -> main loop -> gate
JOBS: dict = {}           # bg job id -> {proc, cmd, file, t0}
JOBS_LOCK = threading.Lock()
JOB_SEQ = 0
DESTRUCTIVE_RE = re.compile(
    r"(rm\s+-[rf]{1,2}\b|mkfs\b|dd\s+if=|reboot\b|shutdown\b|poweroff\b|"
    r"iptables\s+-F|pkill\s+-9|kill\s+-9|truncate\s|chmod\s+-R\s+777|"
    r"git\s+push\s+--force|>\s*/dev/sd|mv\s+/)", re.I)
STATS = {"compactions": 0}
ANSWER_BUF: list[str] = []   # final-answer stream chunks (rendered in box)
LIVE_STREAM = True           # stream tokens live (REPL and one-shot)

SUPPORTS_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

# Sisyphus grayscale skin. Truecolor when COLORTERM advertises
# truecolor/24bit, 256-color fallback otherwise.
_TRUECOLOR = bool(re.search(r"truecolor|24bit",
                            os.environ.get("COLORTERM", ""), re.I))


def c(code: int, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if SUPPORTS_COLOR else s


def _paint(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if SUPPORTS_COLOR else s


def _cb(code256: int, hexcode: str, s: str, bg: bool = False,
         bold: bool = False) -> str:
    """Sisyphus grayscale painter: 38;2;r;g;b truecolor when available,
    closest 256-color code otherwise. bg=True paints the background."""
    if not SUPPORTS_COLOR:
        return s
    if _TRUECOLOR:
        h = hexcode.lstrip("#")
        rgb = ";".join(str(int(h[i:i + 2], 16)) for i in (0, 2, 4))
        pre = f"{'1;' if bold else ''}{'48' if bg else '38'};2;{rgb}"
        return f"\033[{pre}m{s}\033[0m"
    code = f"{48 if bg else 38};5;{code256}"
    return f"\033[{'1;' if bold else ''}{code}m{s}\033[0m"


def cw(s: str) -> str:  # strong — logo, prompt, box title (bold #F5F5F5)
    return _cb(255, "#F5F5F5", s, bold=True)


def cg(s: str) -> str:  # body gray — tool previews, status, welcome
    return _cb(255, "#D3D3D3", s)


def cth(s: str) -> str:  # thinking stream — darker than cg (#909090)
    return _cb(245, "#909090", s)


def cd(s: str) -> str:  # dim — meta lines (#6D6D6D)
    return _cb(242, "#6D6D6D", s)


def cbr(s: str) -> str:  # rules/borders (#B7B7B7)
    return _cb(250, "#B7B7B7", s)


# ---------------------------------------------------------------- UI / branding

_LOGO_GLYPHS = {
    "A": ["     _    ", "    / \\   ", "   / _ \\  ", "  / ___ \\ ", " /_/   \\_\\ "],
    "R": [" ____  ", "|  _ \\ ", "| |_) |", "|  _ < ", "|_| \\_\\ "],
    "G": ["  __ _ ", " / _` |", "| (_| |", " \\__, |", " |___/ "],
    "U": [" _   _ ", "| | | |", "| |_| |", " \\___/ "],
    "S": [" ___ ", "/ __|", "\\__ \\", "|___/"],
}


def _render(word: str) -> str:
    """Render wordmark lines, baseline-aligned (short glyphs pad on top)."""
    h = max(len(g) for g in _LOGO_GLYPHS.values())
    rows = []
    for i in range(h):
        row = ""
        for ch in word:
            g = _LOGO_GLYPHS[ch]
            pad = h - len(g)
            row += (" " * pad if i < pad else g[i - pad]) + "  "
        rows.append(row.rstrip())
    return "\n".join("  " + r for r in rows)


EYE = (' ╭─────────────────────╮\n'
       ' │ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ │\n'
       ' │ ● ● ● ● ● ● ● ● ● ● │\n'
       ' ╰─────────────────────╯')

LOGO = _render("ARGUS")


def bar(frac: float, width: int = 20) -> str:
    frac = max(0.0, min(1.0, frac))
    n = int(round(frac * width))
    return "█" * n + "░" * (width - n)


def _ladder(pct: float) -> tuple[int, str]:
    """Threshold ladder for bar colors: <50 good, <80 warn, <95 bad, else crit."""
    if pct < 50:
        return 250, "#B7B7B7"
    if pct < 80:
        return 252, "#D3D3D3"
    if pct < 95:
        return 254, "#E7E7E7"
    return 255, "#F5F5F5"


def status_line(model: str, usage: dict, steps: int, elapsed: float) -> str:
    """Hermes-style status line: ☤ model │ ctx │ acc │ tok/s │ steps │ ⏲ time.

    Segments join with ' │ ' at width >= 76, else ' · '. The whole line sits
    on a #202020 bar; ctx/acc bars follow the _ladder threshold colors.
    """
    fill = usage["prompt_tokens"] / CONTEXT_WINDOW
    acc = max(40, round(100 - 30 * fill - 4 * STATS["compactions"]))
    tps = (usage["completion_tokens"] / elapsed) if elapsed > 0.1 else 0.0
    win = f"{CONTEXT_WINDOW / 1000:.0f}K"
    used = f"{usage['prompt_tokens'] / 1000:.1f}K"
    pct = fill * 100.0

    def painted_bar(frac: float, width: int) -> str:
        code, hx = _ladder(frac * 100.0)
        return _cb(code, hx, bar(frac, width))

    w = shutil.get_terminal_size().columns
    sep = " │ " if w >= 76 else " · "
    segs = [
        cw(f"☤ {model}"),
        cd(f"ctx {used}/{win}") + " " + painted_bar(fill, 20)
        + " " + cd(f"{pct:.1f}%"),
        cd("acc ") + painted_bar(acc / 100.0, 10) + cd(f" {acc}%"),
        cd(f"↑ {tps:.1f} tok/s"),
        cd(f"steps={steps}"),
        cd(f"⏲ {elapsed:.1f}s"),
    ]
    line = sep.join(segs)
    plain = len(re.sub(r"\x1b\[[0-9;]*m", "", line))
    line += " " * max(0, w - plain)
    return _cb(234, "#202020", line, bg=True)


def _rule_top() -> str:
    """Hermes HORIZONTALS panel: opening title rule (printed before streaming)."""
    w = shutil.get_terminal_size().columns
    return cbr("──") + cw(" ARGUS ") + cbr("─" * max(0, w - 9))


def _rule_bottom() -> str:
    w = shutil.get_terminal_size().columns
    return cbr("─" * w)


def banner(model: str, base: str) -> str:
    n_mem = (len(MEMORY_FILE.read_text(errors="replace").splitlines())
             if MEMORY_FILE.exists() else 0)
    n_sk = len(list(SKILLS_DIR.glob("*.md")))
    art = [l.rstrip() for l in (EYE + "\n" + LOGO).split("\n")]
    w = max(len(l) for l in art)
    lines = [cw("  " + l.center(w)) for l in art]
    lines.append(cw("  ARGUS v0.3.6 — the all-seeing agent harness (stdlib only)"))
    lines.append(cd(f"  model={model}  endpoint={base}  "
                    f"skills={n_sk}  memory={n_mem} entries"))
    return "\n".join(lines)


def _clip_copy(text: str) -> bool:
    """Copy text to the system clipboard (Wayland first, then X11/mac).

    stdout/stderr go to DEVNULL, NOT capture_output: wl-copy/xclip fork a
    background clipboard server that inherits the stdout pipe, so waiting on
    the pipe for EOF deadlocks (the server holds it open forever).
    """
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["pbcopy"]):
        if shutil.which(cmd[0]):
            p = subprocess.run(cmd, input=text, text=True,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            if p.returncode == 0:
                return True
    # OSC 52 fallback (SSH/tmux): ask the terminal itself to set the
    # clipboard — 52;c;<base64 of text>, BEL-terminated.
    b64 = base64.b64encode(text.encode()).decode()
    sys.stdout.write(f"\033]52;c;{b64}\a")
    sys.stdout.flush()
    return True


def _clip_image():
    """Grab an image off the clipboard; save under sessions/images/."""
    for args in (["wl-paste", "--type", "image/png"],
                 ["xclip", "-selection", "clipboard", "-t", "image/png", "-o"]):
        if not shutil.which(args[0]):
            continue
        p = subprocess.run(args, capture_output=True)
        if p.returncode == 0 and len(p.stdout) > 8:
            d = SESSIONS_DIR / "images"
            d.mkdir(exist_ok=True)
            f = d / f"clip-{datetime.now().strftime('%Y%m%d-%H%M%S')}.png"
            f.write_bytes(p.stdout)
            return f
    return None


def _do_copy(msgs) -> bool:
    """Copy the last assistant answer to the system clipboard."""
    last = next((m["content"] for m in reversed(msgs)
                 if m.get("role") == "assistant" and m.get("content")), "")
    return _clip_copy(last)


def _do_paste():
    """Clipboard contents: Path when an image is attached (saved under
    sessions/images), str when it is text, None when empty."""
    img = _clip_image()
    if img is not None:
        return img
    for args in (["wl-paste"], ["xclip", "-selection", "clipboard", "-o"]):
        if not shutil.which(args[0]):
            continue
        p = subprocess.run(args, capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout
    return None


def _attach_image(f, msgs, fh):
    """Append the '[pasted image saved to ...]' user note (OCR text added
    when tesseract is around) and announce it. Shared by /img and the
    Ctrl+V paste sentinel."""
    note = f"[pasted image saved to {f}]"
    if shutil.which("tesseract"):
        p = subprocess.run(["tesseract", str(f), "-"],
                           capture_output=True, text=True)
        if p.stdout.strip():
            note += "\nOCR:\n" + p.stdout.strip()[:1500]
    msgs.append({"role": "user", "content": note})
    fh.write(json.dumps(msgs[-1]) + "\n")
    fh.flush()
    print(cg(f"  image attached: {f}"))


def _unclosed(s: str) -> bool:
    """True when a line has unbalanced (){}[] or quotes — paste continuation.

    A quote only OPENS at string start, after whitespace, or after an
    opening bracket — so contractions (don't, it's) never trigger it.
    """
    stack, q = [], None
    pairs = {")": "(", "]": "[", "}": "{"}
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in " \t([{"):
            q = ch
        elif ch in "([{":
            stack.append(ch)
        elif ch in pairs and stack and stack[-1] == pairs[ch]:
            stack.pop()
    return bool(stack) or q is not None


# ---------------------------------------------------------------- config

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
            or "http://127.0.0.1:8080/v1").rstrip("/")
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


# ---------------------------------------------------------------- LLM transport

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
    ANSWER_BUF.clear()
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
            if d.get("reasoning_content") and LIVE_STREAM:
                if not thinking:
                    thinking = True
                    sys.stdout.write(cth("  » thinking "))
                sys.stdout.write(cth(d["reasoning_content"]))
                sys.stdout.flush()
            if d.get("content"):
                content_parts.append(d["content"])
                ANSWER_BUF.append(d["content"])
                if LIVE_STREAM:
                    if thinking:
                        thinking = False
                        sys.stdout.write("\n")
                    sys.stdout.write(cw(d["content"]))
                    sys.stdout.flush()
            for t in d.get("tool_calls") or []:
                i = t.get("index", 0)
                e = tc.setdefault(i, {"id": "", "name": "", "args": ""})
                if t.get("id"):
                    e["id"] = t["id"]
                fn = t.get("function") or {}
                if fn.get("name"):
                    e["name"] = fn["name"]
                if fn.get("arguments"):
                    e["args"] += fn["arguments"]
    if LIVE_STREAM:
        sys.stdout.write("\n")
    calls = [{"id": e["id"] or f"call_{i}", "name": e["name"], "args": e["args"]}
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


# ---------------------------------------------------------------- tools

def trunc(s: str, head: int = TRUNC_HEAD, tail: int = TRUNC_TAIL) -> str:
    if len(s) <= head + tail:
        return s
    return (s[:head] + f"\n...[{len(s) - head - tail} chars truncated]...\n"
            + s[-tail:])


def coerce_args(name: str, args: dict):
    """Hermes-style schema-guided repair: coerce string-typed ints/bools/arrays
    the model emitted wrong, and refuse missing required fields BY NAME before
    the handler runs. Originals kept when a repair is not unambiguous."""
    schema = next((t for t in TOOLS if t["function"]["name"] == name), None)
    if schema is None or not isinstance(args, dict):
        return args, None
    params = schema["function"]["parameters"]
    props = params.get("properties") or {}
    for r in params.get("required") or []:
        if r not in args:
            return args, f"ERROR: missing required arg '{r}' for tool '{name}'"
    for k, v in list(args.items()):
        p = props.get(k)
        if not isinstance(p, dict):
            continue
        typ = p.get("type")
        if typ == "integer" and isinstance(v, str):
            try:
                args[k] = int(v)
            except ValueError:
                pass
        elif typ == "number" and isinstance(v, str):
            try:
                args[k] = float(v)
            except ValueError:
                pass
        elif typ == "boolean" and isinstance(v, str):
            args[k] = v.strip().lower() in ("1", "true", "yes", "on")
        elif typ == "array" and not isinstance(v, (list, tuple)):
            if isinstance(v, str) and v.strip().startswith("["):
                try:
                    parsed = json.loads(v)
                    if isinstance(parsed, list):
                        args[k] = parsed
                        continue
                except json.JSONDecodeError:
                    pass
            args[k] = [v]
    return args, None


def t_shell(a: dict) -> str:
    cmd = a.get("command", "")
    timeout = min(int(a.get("timeout") or SHELL_TIMEOUT), 600)
    if a.get("bg"):
        global JOB_SEQ
        with JOBS_LOCK:
            JOB_SEQ += 1
            jid = JOB_SEQ
        jdir = SESSIONS_DIR / "jobs"
        jdir.mkdir(exist_ok=True)
        lf = (jdir / f"{jid}.log").open("w")
        p = subprocess.Popen(cmd, shell=True, stdout=lf,
                             stderr=subprocess.STDOUT, text=True, cwd=str(ROOT))
        JOBS[jid] = {"proc": p, "cmd": cmd, "file": lf, "t0": time.time()}
        return f"[bg job {jid} started: {cmd[:100]}]"
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"(timed out after {timeout}s)"
    out = p.stdout or ""
    if p.stderr:
        out += ("\n[stderr]\n" + p.stderr)
    if not out.strip():
        out = f"(exit {p.returncode}, no output)"
    return trunc(out)


def t_jobs(a: dict) -> str:
    action = a.get("action", "list")
    if action == "list":
        if not JOBS:
            return "(no jobs)"
        lines = []
        for jid, j in JOBS.items():
            state = ("running" if j["proc"].poll() is None
                     else f"exit {j['proc'].returncode}")
            lines.append(f"{jid}: {state}  {j['cmd'][:80]}")
        return "\n".join(lines)
    jid = int(a.get("id", -1))
    j = JOBS.get(jid)
    if j is None:
        return f"ERROR: no job {jid}"
    if action == "kill":
        j["proc"].terminate()
        return f"job {jid} terminated"
    if j["proc"].poll() is None:
        return f"job {jid} still running ({time.time() - j['t0']:.0f}s)"
    j["file"].close()
    text = Path(j["file"].name).read_text(errors="replace")
    return (f"job {jid} exit {j['proc'].returncode}\n"
            + trunc(text or "(no output)"))


NMAP_PROFILES = {"top1000": [], "full": ["-p-"],
                 "udp": ["-sU", "--top-ports", "100"],
                 "service": ["-sV", "--version-light"], "ping": ["-sn"],
                 "vuln": ["--script", "vuln"]}


def t_nmap(a: dict) -> str:
    if not shutil.which("nmap"):
        return "ERROR: nmap not installed"
    flags = NMAP_PROFILES.get(str(a.get("profile", "top1000")), [])
    cmd = ["nmap", "-Pn"] + flags
    if a.get("ports"):
        cmd += ["-p", str(a["ports"])]
    if a.get("script"):
        cmd += ["--script", str(a["script"])]
    cmd.append(a["target"])
    timeout = min(int(a.get("timeout") or 300), 600)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"(nmap timed out after {timeout}s)"
    out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
    return trunc(out or f"(exit {p.returncode}, no output)")


def t_http(a: dict) -> str:
    req = urllib.request.Request(a["url"], method=a.get("method", "GET"),
                                 headers={"User-Agent": "argus/0.3.6 pentest recon"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            status, headers = r.status, dict(r.headers)
            body = r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, headers = e.code, dict(e.headers)
        body = e.read(2000).decode("utf-8", "replace")
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"
    hs = "\n".join(f"{k}: {v}" for k, v in list(headers.items())[:14])
    return (f"HTTP {status}\n{hs}\n--- body ---\n"
            + trunc(body, 600, 1400))


def t_read(a: dict) -> str:
    path = Path(a["path"]).expanduser()
    if not path.exists():
        return f"ERROR: no such file: {path}"
    lines = path.read_text(errors="replace").splitlines()
    offset = max(int(a.get("offset") or 1), 1)
    limit = min(int(a.get("limit") or 200), 2000)
    chunk = lines[offset - 1: offset - 1 + limit]
    body = "\n".join(chunk) if chunk else "(empty range)"
    return trunc(f"{path} — lines {offset}-{offset + len(chunk) - 1} of {len(lines)}\n"
                 + body)


def t_write(a: dict) -> str:
    path = Path(a["path"]).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(a.get("content", ""))
    return f"wrote {path} ({path.stat().st_size} bytes)"


def t_search(a: dict) -> str:
    pattern = a["pattern"]
    path = a.get("path") or "."
    limit = min(int(a.get("limit") or 50), 200)
    rg = shutil.which("rg")
    if rg:
        cmd = [rg, "-n", "--no-heading", "--max-columns", "200", pattern, path]
        if a.get("glob"):
            cmd += ["-g", a["glob"]]
        cmd += ["|", "head", "-n", str(limit)]
    else:
        cmd = ["grep", "-rn", "--line-number", pattern, path,
               "|", "head", "-n", str(limit)]
        if a.get("glob"):
            cmd += ["--include", a["glob"]]
    p = subprocess.run(" ".join(cmd), shell=True, capture_output=True, text=True)
    out = (p.stdout or "") + (p.stderr or "")
    return trunc(out or "(no matches)")


def t_skill(a: dict) -> str:
    name = a.get("name", "").strip().lower()
    f = SKILLS_DIR / f"{name}.md"
    if not f.exists():
        return f"ERROR: no skill '{name}'. Available: {skill_names()}"
    return trunc(f.read_text(errors="replace"), 3000, 5000)


def t_remember(a: dict) -> str:
    text = a.get("text", "").strip()
    if not text:
        return "ERROR: empty memory"
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "text": text}
    with MEMORY_FILE.open("a") as fh:
        fh.write(json.dumps(entry) + "\n")
    lines = MEMORY_FILE.read_text().splitlines()
    if len(lines) > MEMORY_MAX_LINES:
        MEMORY_FILE.write_text("\n".join(lines[-MEMORY_KEEP_LINES:]) + "\n")
    return "remembered"


PY_NS: dict = {}


def _py_init():
    """Pre-wire helpers into the persistent Python namespace (Lyla's
    execute_code pattern: one call instead of many round-trips)."""
    if PY_NS:
        return

    def sh(cmd, timeout=120):
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=timeout)
        out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
        if p.returncode:
            out = f"[exit {p.returncode}]\n" + out
        return out or "(no output)"

    def read(path, offset=1, limit=200):
        return t_read({"path": str(path), "offset": offset, "limit": limit})

    def grep(pattern, path=".", glob=None, limit=50):
        return t_search({"pattern": pattern, "path": path, "glob": glob,
                         "limit": limit})

    def remember(text):
        return t_remember({"text": text})

    PY_NS.update({"sh": sh, "read": read, "grep": grep, "remember": remember})


def t_python(a: dict) -> str:
    _py_init()
    code = a.get("code", "")
    if not code.strip():
        return "ERROR: no code provided"
    buf = io.StringIO()
    old = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = buf
    err = None
    try:
        exec(code, PY_NS)
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
    finally:
        sys.stdout, sys.stderr = old
    out = buf.getvalue()
    if err:
        out += f"\n[error] {err}\n"
    return trunc(out or "(no output)")


def t_hist(a: dict) -> str:
    pat = a.get("pattern", "")
    if not pat:
        return "ERROR: no pattern given"
    limit = min(int(a.get("limit") or 20), 100)
    q = shlex.quote(pat)
    rg = shutil.which("rg")
    if rg:
        cmd = (f"{rg} -n --no-heading --max-columns 160 {q} {SESSIONS_DIR}"
               f" | head -n {limit}")
    else:
        cmd = f"grep -rn {q} {SESSIONS_DIR} | head -n {limit}"
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return trunc((p.stdout or "") + (p.stderr or "") or "(no matches)")


def t_delegate(a: dict) -> str:
    """Fresh-context sub-agent: own conversation, own tools, own session file.
    Only its final answer comes back here, so the parent context stays lean."""
    task = a["task"]
    depth = int(os.environ.get("ARGUS_DEPTH", "0"))
    if depth >= DELEGATE_MAX_DEPTH:
        return "(delegate depth limit reached — solve it in this agent)"
    me = ROOT / "argus.py"
    env = dict(os.environ, ARGUS_DEPTH=str(depth + 1))
    try:
        pr = subprocess.run([sys.executable, str(me), task, "--json"],
                            capture_output=True, text=True,
                            timeout=DELEGATE_TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        return f"(sub-agent timed out after {DELEGATE_TIMEOUT}s)"
    try:
        d = json.loads(pr.stdout.strip().splitlines()[-1])
        u = d.get("usage", {})
        return (f"[sub-agent done: {u.get('completion_tokens', '?')} completion "
                f"tokens, session {Path(d['session']).name}]\n"
                + trunc(d.get("answer", ""), 1500, 3500))
    except Exception:
        return trunc((pr.stdout or "") + (pr.stderr or "") or "(sub-agent failed)")


DISPATCH = {"shell": t_shell, "read_file": t_read, "write_file": t_write,
            "search": t_search, "load_skill": t_skill, "remember": t_remember,
            "run_python": t_python, "search_history": t_hist,
            "delegate": t_delegate, "jobs": t_jobs, "nmap": t_nmap,
            "http": t_http}


def _schema(name, desc, props, required):
    return {"type": "function", "function": {
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props,
                       "required": required}}}


TOOLS = [
    _schema("shell", "Run a bash command on the local box. Chain commands "
            "with && or ; in ONE call instead of round-tripping. bg:true "
            "detaches long jobs (nmap, scans, cracks) — poll with jobs.",
            {"command": {"type": "string", "description": "the bash command"},
             "timeout": {"type": "integer", "description": "seconds (default 120)"},
             "bg": {"type": "boolean", "description": "run detached in background"}},
            ["command"]),
    _schema("read_file", "Read a text file. offset is the 1-based start line.",
            {"path": {"type": "string"}, "offset": {"type": "integer"},
             "limit": {"type": "integer"}},
            ["path"]),
    _schema("write_file", "Overwrite a whole file (parent dirs auto-created).",
            {"path": {"type": "string"}, "content": {"type": "string"}},
            ["path", "content"]),
    _schema("search", "Ripgrep-style content search. Returns path:line:content.",
            {"pattern": {"type": "string"}, "path": {"type": "string"},
             "glob": {"type": "string"}, "limit": {"type": "integer"}},
            ["pattern"]),
    _schema("load_skill", "Load a skill playbook by name. The Skills index in "
            "the system prompt lists available names + descriptions.",
            {"name": {"type": "string"}},
            ["name"]),
    _schema("remember", "Store one durable fact (topology, gotchas, "
            "preferences). Keep it short; it is re-injected every turn.",
            {"text": {"type": "string"}},
            ["text"]),
    _schema("run_python", "Run Python with helpers pre-wired: sh(cmd,timeout=120), "
            "read(path,offset=1,limit=200), grep(pattern,path='.',glob=None,limit=50), "
            "remember(text). Variables persist across calls this session. PREFER this "
            "for 3+ related checks — one call beats many round-trips.",
            {"code": {"type": "string"}},
            ["code"]),
    _schema("search_history", "Grep past session transcripts (sessions/*.jsonl) for "
            "a pattern. Use to recall earlier decisions or facts.",
            {"pattern": {"type": "string"}, "limit": {"type": "integer"}},
            ["pattern"]),
    _schema("delegate", "Hand a SELF-CONTAINED subtask to a fresh-context "
            "sub-agent (same tools, own conversation). Returns only its final "
            "answer. Use for research, scraping, bulk file work — not quick "
            "checks; the point is keeping THIS context small.",
            {"task": {"type": "string",
                      "description": "full task spec: goal, inputs, expected output"}},
            ["task"]),
    _schema("jobs", "Manage background shell jobs started with shell bg:true. "
            "action=list|poll|kill; id is the job number from the start message.",
            {"action": {"type": "string",
                        "enum": ["list", "poll", "kill"]},
             "id": {"type": "integer"}},
            ["action"]),
    _schema("nmap", "Nmap scan. profile: top1000|full|udp|service|ping|vuln. "
            "ports like '80,443,8080' or '1-1000'; script for --script.",
            {"target": {"type": "string"}, "profile": {"type": "string"},
             "ports": {"type": "string"}, "script": {"type": "string"},
             "timeout": {"type": "integer"}},
            ["target"]),
    _schema("http", "HTTP recon fetch: status line, response headers, body "
            "head. Follows redirects. Good for server banners and auth walls.",
            {"url": {"type": "string"}, "method": {"type": "string"}},
            ["url"]),
]


# ---------------------------------------------------------------- skills / memory

def skill_names() -> str:
    return ", ".join(sorted(f.stem for f in SKILLS_DIR.glob("*.md")))


def skill_index() -> str:
    out = []
    for f in sorted(SKILLS_DIR.glob("*.md")):
        text = f.read_text(errors="replace")
        m = re.search(r"^description:\s*(.+)$", text, re.M)
        out.append(f"- {f.stem}: {m.group(1).strip() if m else '(no description)'}")
    return "\n".join(out) or "(none)"


def read_memory_tail(limit: int = 3000) -> str:
    if not MEMORY_FILE.exists():
        return ""
    text = MEMORY_FILE.read_text(errors="replace")
    if len(text) > limit:
        text = text[-limit:]
        text = text[text.find("\n") + 1:]
    bullets = []
    for line in text.splitlines():
        try:
            bullets.append("- " + json.loads(line)["text"])
        except (json.JSONDecodeError, KeyError):
            pass
    return "\n".join(bullets)


BASE_PROMPT = """You are Argus — Ramiro's from-scratch agent harness: his homelab \
manager, security-practice partner (NCL, blue/red team), and school aide.

Rules:
- Direct and complete. No filler, no moralizing. Quote real tool output; \
never invent results.
- Plain text only: no markdown headers, no **bold**, no code fences. Use \
indentation and blank lines.
- Batch: prefer ONE run_python call (helpers sh/read/grep/remember) for 3+
  related checks, or ONE shell call chaining commands (&&, ;) — never many
  round-trips.
- delegate: hand a self-contained subtask (research, scraping, bulk file work) to a fresh-context sub-agent; only its final answer returns here.
- Long jobs (nmap scans, dir busting, cracks): shell with bg:true, then jobs(action=poll, id=N) until done. Never block a turn on a slow scan.
- Pentest flow: recon (http recon, nmap ping) → scan (nmap service/vuln) → enum (gobuster/ffuf/hydra via shell) → exploit → post-exploit → write the report under reports/.
- If you say you wrote or changed a file, you must have actually called the
  tool this turn. A claim about a write is a claim about a tool call.
- Tool output is truncated head+tail at 4000 chars. If you need the middle, \
rerun with a narrower filter.
- When a task matches a skill below, call load_skill FIRST.
- remember() durable facts (topology, gotchas, preferences).
- Separate what you verified from what you assume.

Host: NixOS desktop. Ryzen 7 8700F, 62GB RAM, RTX 5070 Ti 16GB. Local model \
served via Strata (OpenAI-compatible) on 127.0.0.1:8080."""


def system_prompt(extra: str = "") -> str:
    parts = [BASE_PROMPT]
    idx = skill_index()
    if idx != "(none)":
        parts.append("## Skills (load with load_skill)\n" + idx)
    mem = read_memory_tail()
    if mem:
        parts.append("## Memory (durable facts, newest last)\n" + mem)
    if extra:
        parts.append("## Extra instructions\n" + extra)
    return "\n\n".join(parts)


TOOL_PLACEHOLDER = "[earlier tool output — used, collapsed to keep this turn in budget]"


def trim_turn_tools(messages):
    """Collapse oldest tool outputs within the current turn once they exceed
    TOOL_BUDGET chars (Lyla's _trim_current_turn lesson: an unbounded tool-heavy
    turn gets front-truncated, eating the system prompt)."""
    last_user = max((i for i, m in enumerate(messages)
                     if m.get("role") == "user"), default=0)
    tool_msgs = [m for m in messages[last_user:] if m.get("role") == "tool"]
    total = sum(len(str(m.get("content") or "")) for m in tool_msgs)
    if total <= TOOL_BUDGET:
        return
    for m in tool_msgs:
        if total <= TOOL_BUDGET:
            break
        content = str(m.get("content") or "")
        if content == TOOL_PLACEHOLDER:
            continue
        total += len(TOOL_PLACEHOLDER) - len(content)
        m["content"] = TOOL_PLACEHOLDER


def compact(base, key, model, messages):
    """Summarize older turns instead of dropping them (Lyla's
    _compact_history). Previous summaries fold into the new one, so it can
    repeat indefinitely without losing the earliest context."""
    if len(messages) < COMPACT_THRESHOLD:
        return False
    keep = messages[-COMPACT_KEEP:]
    while keep and keep[0].get("role") != "user":
        keep.pop(0)
    older = messages[1:len(messages) - len(keep)]
    if len(older) < 6:
        return False
    convo = "\n".join(f"{m.get('role')}: {(m.get('content') or '')[:400]}"
                      for m in older)
    try:
        summary, _, _ = chat(base, key, model, [
            {"role": "system", "content":
             "Summarize this agent-conversation fragment: keep decisions, facts, "
             "paths, numbers, open loops. Max 200 words, plain text."},
            {"role": "user", "content": convo}], [], stream=False)
    except SystemExit:
        return False
    if not summary.strip():
        return False
    messages[:] = [messages[0],
                   {"role": "user",
                    "content": "[Summary of earlier turns, provided for context.]"},
                   {"role": "assistant", "content": summary}] + keep
    STATS["compactions"] += 1
    return True


# ---------------------------------------------------------------- agent loop

def run_turn(base, key, model, messages, max_steps=MAX_STEPS, quiet=False,
             session_fh=None, think=False):
    usage = {"prompt_tokens": 0, "completion_tokens": 0}
    steps = 0
    boxed = LIVE_STREAM and not quiet
    if boxed:
        print(_rule_top())
    while steps < max_steps:
        steps += 1
        if len(messages) >= COMPACT_THRESHOLD:
            if compact(base, key, model, messages) and not quiet:
                print(cg("  [compacted older history to keep tokens lean]"))
        sysmsg = {"role": "system", "content": system_prompt()}
        if messages and messages[0].get("role") == "system":
            messages[0] = sysmsg
        else:
            messages.insert(0, sysmsg)
        content, calls, u = chat(base, key, model, messages, TOOLS,
                                 stream=not quiet, think=think)
        if u:
            usage["prompt_tokens"] += u.get("prompt_tokens", 0)
            usage["completion_tokens"] += u.get("completion_tokens", 0)
        if not calls:
            messages.append({"role": "assistant", "content": content})
            if session_fh:
                session_fh.write(json.dumps({"role": "assistant",
                                             "content": content}) + "\n")
                session_fh.flush()
            if boxed:
                print(_rule_bottom())
            return content, steps, usage
        tc_list = []
        for tc in calls:
            tc_list.append({"id": tc["id"], "type": "function",
                            "function": {"name": tc["name"],
                                         "arguments": tc["args"]}})
        messages.append({"role": "assistant", "content": content or None,
                         "tool_calls": tc_list})
        if session_fh:
            session_fh.write(json.dumps(messages[-1]) + "\n")
            session_fh.flush()
        for tc in calls:
            if not quiet:
                arg_preview = tc["args"][:120].replace("\n", " ")
                print(cg(f"  -> {tc['name']}: {arg_preview}"))
            try:
                a = json.loads(tc["args"]) if tc["args"].strip() else {}
                a, cerr = coerce_args(tc["name"], a)
                if cerr:
                    result = cerr
                elif (tc["name"] == "shell" and APPROVE_GATE
                        and DESTRUCTIVE_RE.search(a.get("command", ""))):
                    print(cg("  [!] destructive command — approve? "
                             "(your next line answers y/n)"))
                    ans = (INBOX.get() or "").strip().lower()
                    result = (DISPATCH["shell"](a) if ans in ("y", "yes", "")
                              else "(skipped: user did not approve)")
                else:
                    result = DISPATCH[tc["name"]](a)
            except KeyError:
                result = f"ERROR: unknown tool '{tc['name']}'"
            except json.JSONDecodeError as e:
                result = f"ERROR: bad JSON args ({e}). Retry the call."
            except Exception as e:  # tool-level crash should not kill the turn
                result = f"ERROR: {type(e).__name__}: {e}"
            messages.append({"role": "tool", "tool_call_id": tc["id"],
                             "content": result})
            if session_fh:
                session_fh.write(json.dumps(messages[-1]) + "\n")
                session_fh.flush()
            if not quiet:
                preview = result[:200].replace("\n", " ")
                print(cg(f"     {preview}"))
        trim_turn_tools(messages)
    if boxed:
        print(_rule_bottom())
    return "(reached max steps without a final answer)", steps, usage


# ---------------------------------------------------------------- sessions

def new_session(model: str, base: str) -> Path:
    SESSIONS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return SESSIONS_DIR / f"{stamp}.jsonl"


def load_session(path: Path) -> list:
    msgs = []
    for line in path.read_text(errors="replace").splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "role" in obj:
            msgs.append(obj)
    return msgs


def doctor(base, key, model):
    """Self-diagnostics: the harness checks itself before you trust it."""
    fails = 0
    print(f"argus doctor — base={base} model={model}")
    try:
        req = urllib.request.Request(base + "/models",
                                     headers={"Authorization": f"Bearer {key}"})
        with urllib.request.urlopen(req, timeout=10) as r:
            ids = [d["id"] for d in json.load(r)["data"]]
        print(f"  PASS endpoint reachable — serving: {', '.join(ids[:3])}")
    except Exception as e:
        fails += 1
        print(f"  FAIL endpoint: {e}")
    if key:
        print(f"  PASS api key present ({len(key)} chars)")
    else:
        fails += 1
        print("  FAIL no api key (ARGUS_API_KEY or HERMES_CUSTOM_* in ~/.hermes/.env)")
    skills = sorted(SKILLS_DIR.glob("*.md"))
    bad = [f.stem for f in skills
           if not re.search(r"^description:\s*\S", f.read_text(errors="replace"), re.M)]
    tag = "PASS" if not bad else "WARN"
    extra = f" (missing description: {', '.join(bad)})" if bad else ""
    print(f"  {tag} skills: {len(skills)} indexed{extra}")
    if MEMORY_FILE.exists():
        n = len(MEMORY_FILE.read_text(errors="replace").splitlines())
        print(f"  PASS memory: {n} entries")
    else:
        print("  PASS memory: empty (created on first remember)")
    try:
        SESSIONS_DIR.mkdir(exist_ok=True)
        tf = SESSIONS_DIR / ".doctor"
        tf.write_text("x")
        tf.unlink()
        print(f"  PASS sessions dir writable ({SESSIONS_DIR})")
    except Exception as e:
        fails += 1
        print(f"  FAIL sessions dir: {e}")
    print(f"  PASS python {sys.version.split()[0]}")
    print("doctor: " + ("HEALTHY" if fails == 0 else f"{fails} failure(s)"))
    return 0 if fails == 0 else 1


# ---------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(
        prog="argus", description="Argus — tiny from-scratch agent harness")
    ap.add_argument("prompt", nargs="?", help="one-shot prompt; omit for REPL")
    ap.add_argument("--continue", dest="cont", action="store_true",
                    help="resume the most recent session")
    ap.add_argument("--resume", metavar="PATH", help="resume a session file")
    ap.add_argument("--model")
    ap.add_argument("--base-url")
    ap.add_argument("--api-key")
    ap.add_argument("--max-steps", type=int, default=MAX_STEPS)
    ap.add_argument("--system", default="", help="extra system instructions")
    ap.add_argument("--json", dest="as_json", action="store_true",
                    help="emit one JSON result line (for scripting)")
    ap.add_argument("--think", action="store_true",
                    help="high reasoning_effort (slower, deeper — NCL hard mode)")
    ap.add_argument("--yes", action="store_true",
                    help="auto-approve destructive shell commands (skip gate)")
    ap.add_argument("--doctor", action="store_true",
                    help="run self-diagnostics and exit")
    args = ap.parse_args()

    base, key, model = get_config(args)
    if args.doctor:
        sys.exit(doctor(base, key, model))

    # session setup
    if args.resume:
        sess = Path(args.resume).expanduser()
        msgs = load_session(sess)
        if not msgs:
            raise SystemExit(f"argus: empty/unreadable session {sess}")
        fh = sess.open("a")
    elif args.cont:
        sess = max(SESSIONS_DIR.glob("*.jsonl"), key=lambda p: p.stat().st_mtime,
                   default=None)
        if sess is None:
            raise SystemExit("argus: no sessions yet")
        msgs = load_session(sess)
        fh = sess.open("a")
    else:
        sess = new_session(model, base)
        msgs = [{"role": "system", "content": system_prompt(args.system)}]
        fh = sess.open("w")
        fh.write(json.dumps({"meta": {"model": model, "base": base,
                                      "started": sess.stem}}) + "\n")

    if not args.prompt and not args.cont and not args.resume:
        # fresh REPL: nothing to run yet
        pass

    quiet = args.as_json

    def run(prompt: str):
        t0 = time.time()
        msgs.append({"role": "user", "content": prompt})
        fh.write(json.dumps(msgs[-1]) + "\n")
        fh.flush()
        answer, steps, usage = run_turn(base, key, model, msgs, args.max_steps,
                                        quiet, fh, args.think)
        return answer, steps, usage, time.time() - t0

    if args.prompt:
        answer, steps, usage, el = run(args.prompt)
        if args.as_json:
            print(json.dumps({"answer": answer, "steps": steps,
                              "session": str(sess), "usage": usage}))
        else:
            print("\n" + status_line(model, usage, steps, el))
        return

    # REPL
    readline = None
    try:
        import readline  # noqa: F401  (history + line editing)
        # Hermes-style keybindings: Ctrl+V / Ctrl+Y insert sentinels the
        # input loop scans for, so paste/copy never need a slash command.
        # GNU readline wants  "\C-v": "@@paste@@";  libedit wants  bind -s ^v @@paste@@
        if getattr(readline, "backend", "readline") == "editline":
            readline.parse_and_bind("bind -s ^v @@paste@@")
            readline.parse_and_bind("bind -s ^y @@copy@@")
        else:
            readline.parse_and_bind(r'"\C-v": "@@paste@@"')
            readline.parse_and_bind(r'"\C-y": "@@copy@@"')
        hist = SESSIONS_DIR / ".repl-history"
        try:
            readline.read_history_file(str(hist))
        except (OSError, ValueError):
            pass  # first run / empty file
        readline.set_history_length(500)
    except ImportError:
        pass
    print(banner(model, base))
    print(cd(f"  session: {sess}   (/quit to exit, /compact to compact now)"))
    print(cg("Welcome to Argus! Type your message or /help for commands."))
    # Reader thread owns stdin: the user can type the NEXT question while a
    # turn is still streaming. Lines queue up and are answered in order, so
    # an interrupting question never blocks the stream and never gets lost.
    global APPROVE_GATE
    APPROVE_GATE = sys.stdin.isatty() and not args.yes

    def _reader():
        try:
            while True:
                ln = input(cw("❯ "))
                while _unclosed(ln):  # multi-line paste: keep reading
                    ln += "\n" + input(cg("   ... "))
                INBOX.put(ln)
        except (EOFError, KeyboardInterrupt):
            INBOX.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    while True:
        try:
            line = INBOX.get()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if line is None:
            break
        line = line.strip()
        if not line:
            continue
        # Sentinel pass: keybinding tokens may sit ANYWHERE in the assembled
        # line (continuation lines included). One pass only; replaced text
        # is never re-scanned, so nothing double-processes.
        copy_pending = False
        for tok in ("@@copy@@", "/copy"):
            if tok in line:
                line = line.replace(tok, "").strip()
                copy_pending = True
                break
        if "@@paste@@" in line:
            v = _do_paste()
            if v is None:
                print(cd("  (clipboard is empty)"))
                line = line.replace("@@paste@@", "")
            elif isinstance(v, Path):
                _attach_image(v, msgs, fh)
                line = line.replace("@@paste@@", "").strip()
            else:
                line = line.replace("@@paste@@", v).strip()
        if copy_pending and not line:
            if _do_copy(msgs):
                print("copied last answer to clipboard")
            else:
                print("clipboard copy failed (need wl-copy, xclip or OSC 52)")
            continue
        if not line:
            continue
        if line == "/compact":
            did = compact(base, key, model, msgs)
            print("compacted older history" if did else "nothing to compact yet")
            continue
        if line == "/img":
            v = _do_paste()
            if v is None:
                print("no image on clipboard — copy an image first")
                continue
            if isinstance(v, Path):
                _attach_image(v, msgs, fh)
                continue
            line = v  # clipboard held text: send it as a normal message
        if line == "/help":
            print(cw("  [?] Available Commands"))
            print(cg("  /compact  compact older history\n"
                     "  /copy     copy last answer to clipboard\n"
                     "  /img      attach clipboard image (OCR if tesseract)\n"
                     "  /quit     exit"))
            print(cd("  tip: prefix a task with \"delegate:\" to hand it "
                     "to a fresh-context sub-agent"))
            print(cd("  bg jobs: shell bg:true starts one; jobs poll/list/kill"))
            print(cd("  gate:    [!] destructive cmd — your next line is y/n"))
            print(cd("  keys:  Ctrl+V paste (text or image) / "
                     "Ctrl+Y copy last answer / Ctrl+C interrupt turn"))
            continue
        if line in ("/quit", "/exit", "quit", "exit"):
            break
        try:
            answer, steps, usage, el = run(line)
            if (usage.get("prompt_tokens", 0) / CONTEXT_WINDOW > 0.80
                    and len(msgs) > COMPACT_THRESHOLD
                    and compact(base, key, model, msgs)):
                print(cd("  [context heavy — compacted older history]"))
            print(status_line(model, usage, steps, el))
        except KeyboardInterrupt:
            print()
            print(cd("  interrupted - session kept"))
            continue
        if copy_pending:
            if _do_copy(msgs):
                print("copied last answer to clipboard")
            else:
                print("clipboard copy failed (need wl-copy, xclip or OSC 52)")
    if readline is not None:
        try:
            readline.write_history_file(str(SESSIONS_DIR / ".repl-history"))
        except (OSError, ValueError):
            pass
    fh.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n(interrupted)")
        sys.exit(130)
