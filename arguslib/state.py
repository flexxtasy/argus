"""Argus — state."""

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
