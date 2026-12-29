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


MEMORY_FILE = ROOT / "memory.jsonl"


TELEMETRY_FILE = ROOT / "telemetry.jsonl"


TRUNC_HEAD = 1200


TRUNC_TAIL = 2800


SHELL_TIMEOUT = 120


MAX_STEPS = 30


MEMORY_MAX_LINES = 200


MEMORY_KEEP_LINES = 150


COMPACT_THRESHOLD = 36   # messages before auto-compaction kicks in


COMPACT_KEEP = 12        # recent messages kept verbatim through compaction


COMPACT_TOKENS = 120_000  # prompt-token trigger: compact before the window fills up


CHARS_PER_TOKEN = 4       # rough estimator for the cold start (no usage yet)


SUMMARY_MARK = "[Summary of earlier turns, provided for context.]"


TOOL_BUDGET = 24000      # chars of tool output per turn before collapsing


CONTEXT_WINDOW = 262144   # Strata serves 262K context


DELEGATE_TIMEOUT = 900    # seconds a sub-agent may run before we cut it loose


DELEGATE_MAX_DEPTH = 2    # sub-agents may delegate once more, no deeper


APPROVE_GATE = False      # REPL gate: destructive shell cmds need a y/n line


INBOX: "queue.Queue" = queue.Queue()   # reader thread -> main loop -> gate

READER_OWNED = False             # True once the REPL reader thread owns stdin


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
    "nmap": "allow", "http": "allow",
}


def policy_for(tool_name, overrides=None):
    """Effective policy for a tool: CLI overrides layer on top of POLICIES;
    unknown tools default to 'allow'."""
    if overrides:
        v = overrides.get(tool_name)
        if v in ("allow", "ask", "deny"):
            return v
    return POLICIES.get(tool_name, "allow")
