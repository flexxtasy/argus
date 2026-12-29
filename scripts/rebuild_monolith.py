#!/usr/bin/env python3
"""Rebuild the monolithic pre-split argus.py snapshot from arguslib/*.py.

Used by split_argus.py on re-runs: the original single file was consumed by
the first split, so this regenerates an equivalent snapshot (same nodes,
same order) for the splitter to parse.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORDER = {
    "state": ["ROOT", "SKILLS_DIR", "SESSIONS_DIR", "MEMORY_FILE",
              "TRUNC_HEAD", "TRUNC_TAIL", "SHELL_TIMEOUT", "MAX_STEPS",
              "MEMORY_MAX_LINES", "MEMORY_KEEP_LINES", "COMPACT_THRESHOLD",
              "COMPACT_KEEP", "TOOL_BUDGET", "CONTEXT_WINDOW",
              "DELEGATE_TIMEOUT", "DELEGATE_MAX_DEPTH", "APPROVE_GATE",
              "INBOX", "JOBS", "JOBS_LOCK", "JOB_SEQ", "DESTRUCTIVE_RE",
              "STATS", "ANSWER_BUF", "LIVE_STREAM", "SUPPORTS_COLOR"],
    "render": ["_TRUECOLOR", "c", "_paint", "_CBP", "_cb", "cw", "cg", "cth",
               "cd", "cbr", "_OUT_TAIL", "_swrite", "_sline", "_LOGO_GLYPHS",
               "_render", "EYE", "LOGO", "bar", "_ladder", "status_line",
               "_rule_top", "_rule_bottom", "banner", "_clip_copy",
               "_clip_image", "_do_copy", "_do_paste", "_attach_image",
               "_unclosed"],
    "llm": ["_hermes_key", "get_config", "_post", "chat", "_parse_stream",
            "_parse_one", "_LAST_FLUSH", "_flush_throttled"],
    "tools": ["trunc", "coerce_args", "t_shell", "t_jobs", "NMAP_PROFILES",
              "t_nmap", "t_http", "t_read", "t_write", "t_search", "t_skill",
              "t_remember", "PY_NS", "_py_init", "t_python", "t_hist",
              "t_delegate", "DISPATCH", "_schema", "TOOLS"],
    "agent": ["skill_names", "skill_index", "read_memory_tail", "BASE_PROMPT",
              "system_prompt", "TOOL_PLACEHOLDER", "trim_turn_tools", "compact",
              "run_turn", "new_session", "load_session", "doctor", "main"],
}
text_of = {}
for mod, names in ORDER.items():
    src = (ROOT / "arguslib" / f"{mod}.py").read_text()
    tree = ast.parse(src)
    lines = src.splitlines()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            text_of[n.name] = "\n".join(lines[n.lineno - 1:n.end_lineno])

HEADER = '''#!/usr/bin/env python3
"""Argus - a tiny from-scratch agent harness (pre-split monolith snapshot).

Rebuilt by scripts/rebuild_monolith.py from arguslib/*.py; consumed by
scripts/split_argus.py. Not the entry point: argus.py is the thin launcher.
"""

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
'''

parts = [HEADER]
for mod, names in ORDER.items():
    parts.append("\n\n\n".join(text_of[n] for n in names))
parts.append('''if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\\n(interrupted)")
        sys.exit(130)''')
out = "\n\n\n".join(parts) + "\n"
(ROOT / "scripts" / "argus.pre-split.py").write_text(out)
ast.parse(out)
print(f"rebuilt scripts/argus.pre-split.py ({len(out.splitlines())} lines)")