"""Argus — state."""

import json

import os

import queue

import re

import sys

import threading

from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


SKILLS_DIR = ROOT / "skills"


SESSIONS_DIR = ROOT / "sessions"
EVIDENCE_DIR = ROOT / "evidence"      # hash-chained ledgers, one per session
WATCH_DIR = ROOT / "watch"            # network baselines for `argus watch`
# Private playbooks (your topology, your hosts) live outside the repo and win
# over a public skill of the same name.
USER_SKILLS_DIR = Path.home() / ".config" / "argus" / "skills"
EVIDENCE = None                       # the session's evidence.Ledger (set by main)


MEMORY_FILE = ROOT / "memory.jsonl"


TELEMETRY_FILE = ROOT / "telemetry.jsonl"


TRUNC_HEAD = 1200


TRUNC_TAIL = 2800


SHELL_TIMEOUT = 120


MAX_STEPS = 30


def _env_int(name, default):
    """Int config: env var wins, else the module default. Bad values fall back."""
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return int(default)


MEMORY_MAX_LINES = _env_int("ARGUS_MEMORY_MAX", 200)


MEMORY_KEEP_LINES = min(_env_int("ARGUS_MEMORY_KEEP", 150), MEMORY_MAX_LINES)


COMPACT_THRESHOLD = 36   # messages before auto-compaction kicks in


COMPACT_KEEP = 12        # recent messages kept verbatim through compaction


COMPACT_TOKENS = 120_000  # prompt-token trigger: compact before the window fills up


CHARS_PER_TOKEN = 4       # rough estimator for the cold start (no usage yet)


SUMMARY_MARK = "[Summary of earlier turns, provided for context.]"


TOOL_BUDGET = 24000      # chars of tool output per turn before collapsing


CONTEXT_WINDOW = 262144   # default; replaced by the endpoint's context_length (set_context_window)


def set_context_window(n) -> None:
    """Adopt the window the endpoint reports (/v1/models context_length) and
    keep the compaction trigger safely below it (85%, capped at 120K)."""
    global CONTEXT_WINDOW, COMPACT_TOKENS
    try:
        n = int(n)
    except (TypeError, ValueError):
        return
    if n > 0:
        CONTEXT_WINDOW = n
        COMPACT_TOKENS = min(120_000, int(n * 0.85))


VERSION = "0.7.0"


REASONING_EFFORT = "medium"   # sent on every call (config: reasoning_effort; --think = high)


COMPACT_EFFORT = "none"       # summaries need no thinking


# Targets the nmap/http tools may touch (config: scope). CIDRs, exact
# hostnames, or "*" for anything. Default: loopback + private ranges only.
SCOPE = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
         "::1/128", "fc00::/7"]


JOB_WAIT_MAX = 600        # cap for jobs(action=wait, timeout=N)


PY_TIMEOUT = 120          # run_python wall-clock limit (pure-Python code)


DELEGATE_TIMEOUT = 900    # seconds a sub-agent may run before we cut it loose


DELEGATE_MAX_DEPTH = 2    # sub-agents may delegate once more, no deeper


APPROVE_GATE = False      # REPL gate: destructive shell cmds need a y/n line


INBOX: "queue.Queue" = queue.Queue()   # reader thread -> main loop -> gate

READER_OWNED = False             # True once the REPL reader thread owns stdin


JOBS: dict = {}           # bg job id -> {proc, cmd, file, t0}


JOBS_LOCK = threading.Lock()


JOB_SEQ = 0


DESTRUCTIVE_RE = re.compile(
    r"(\brm\s+(?:-{1,2}[\w-]+\s+)*-(?:[a-z]*[rf][a-z]*|-recursive|-force)\b|"
    r"mkfs\b|wipefs\b|shred\b|dd\s+if=|reboot\b|shutdown\b|poweroff\b|"
    r"find\b[^|;&]*\s-delete\b|"
    r"iptables\s+-F|pkill\s+-9|kill\s+-9|truncate\s|chmod\s+-R\s+777|"
    r"chown\s+-R\s+\S+\s+/(?:\s|$)|systemctl\s+(?:stop|disable|mask)\b|"
    r"git\s+push\s+(?:-f\b|--force)|git\s+reset\s+--hard|"
    r">\s*/dev/sd|>\s*/etc/|mv\s+/|:\(\)\s*\{)", re.I)


STATS = {"compactions": 0}


ANSWER_BUF: list[str] = []   # final-answer stream chunks (rendered in box)


LIVE_STREAM = True           # stream tokens live (REPL and one-shot)
VISION = False                # send images inline as base64 (config: vision: true)



SUPPORTS_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


CONFIG_FILE = Path.home() / ".config" / "argus" / "config.json"


def get_config_file(path=None):
    """Load the config file (default ~/.config/argus/config.json — JSON object
    with optional keys: model, base_url, api_key, max_steps).
    Missing file, bad JSON, or non-object -> {} so callers just use defaults."""
    p = Path(path) if path is not None else CONFIG_FILE
    try:
        cfg = json.loads(p.read_text(errors="replace"))
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


POLICIES = {
    "shell": "ask", "run_python": "ask", "delegate": "ask", "write_file": "ask",
    "read_file": "allow", "search": "allow", "search_history": "allow",
    "load_skill": "allow", "remember": "allow", "jobs": "allow",
    "nmap": "allow", "http": "allow", "finding": "allow",
}


def policy_for(tool_name, overrides=None):
    """Effective policy for a tool: CLI overrides layer on top of POLICIES;
    unknown tools default to 'allow'."""
    if overrides:
        v = overrides.get(tool_name)
        if v in ("allow", "ask", "deny"):
            return v
    return POLICIES.get(tool_name, "allow")


def _memory_key(line: str) -> str:
    """Dedupe key for one JSONL memory line: the parsed 'text' field when
    the line is parseable JSON, else the stripped raw line."""
    try:
        return json.loads(line).get("text", line.strip())
    except (json.JSONDecodeError, AttributeError):
        return line.strip()


def prune_memory(path=None) -> list:
    """Prune memory.jsonl: drop exact-duplicate texts (keeping the newest
    occurrence, order otherwise preserved) and cap the file by dropping the
    oldest entries when it exceeds MEMORY_MAX_LINES (survivors: the newest
    MEMORY_KEEP_LINES). Writes back only when something changed.
    Returns the surviving raw JSONL lines (newest last)."""
    p = Path(path) if path is not None else MEMORY_FILE
    if not p.exists():
        return []
    lines = [l for l in p.read_text(errors="replace").splitlines() if l.strip()]
    changed = False
    # dedupe: last occurrence of each text wins, at its (newest) position
    pos: dict = {}
    for i, l in enumerate(lines):
        pos[_memory_key(l)] = i
    if len(pos) != len(lines):
        keep = sorted(pos.values())
        lines = [lines[i] for i in keep]
        changed = True
    # cap: keep the newest MEMORY_KEEP_LINES when over MEMORY_MAX_LINES
    if len(lines) > MEMORY_MAX_LINES:
        lines = lines[-MEMORY_KEEP_LINES:]
        changed = True
    if changed:
        p.write_text("\n".join(lines) + "\n")
    return lines


def load_memory(path=None, prune: bool = True) -> list:
    """Canonical memory loader for prompt injection: prunes the file
    (write-back) so the injected tail shrinks over time, then returns the
    surviving raw JSONL lines. Signatures stay backward compatible; agents
    and tools keep reading MEMORY_FILE directly."""
    p = Path(path) if path is not None else MEMORY_FILE
    if prune:
        return prune_memory(p)
    if p.exists():
        return p.read_text(errors="replace").splitlines()
    return []


# Best-effort prune at import: every process starts from a compacted memory,
# so read_memory_tail()/memory_tail() in agent.py inject a shrunken file
# without needing an edit there. Silent on failure (immutable store, perms).
try:
    prune_memory()
except OSError:
    pass
