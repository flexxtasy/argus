#!/usr/bin/env python3
"""One-shot splitter: argus.py -> arguslib/{state,render,llm,tools,agent}.py.

AST-driven: extracts top-level nodes by name, computes cross-references,
emits correct import headers, and applies the S.<global> rewrite for
cross-module mutable globals (JOB_SEQ, APPROVE_GATE, LIVE_STREAM, ANSWER_BUF).
Idempotent: safe to re-run.
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "scripts" / "argus.pre-split.py"
if not SRC.exists():
    SRC = ROOT / "argus.py"
src = SRC.read_text()
lines = src.splitlines()
tree = ast.parse(src)

# ---- classify top-level nodes ------------------------------------------------
members = {}          # name -> module
nodes = {}            # name -> (lineno, end_lineno)
for n in tree.body:
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        names = [n.name]
    elif isinstance(n, ast.Assign):
        names = [ast.unparse(t) for t in n.targets]
    elif isinstance(n, ast.AnnAssign):
        names = [ast.unparse(n.target)]
    else:
        continue
    for nm in names:
        if nm in members:
            sys.exit(f"duplicate top-level name: {nm}")
        nodes[nm] = (n.lineno, n.end_lineno)

LAYOUT = {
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
for mod, names in LAYOUT.items():
    for nm in names:
        if nm not in nodes:
            sys.exit(f"{nm} not found in argus.py")
        if nm in members and members[nm] != mod:
            sys.exit(f"{nm} assigned twice: {members[nm]} and {mod}")
        members[nm] = mod
leftover = set(nodes) - set(members)
if leftover:
    sys.exit(f"unassigned top-level names: {sorted(leftover)}")

# ---- stdlib import lines (24-37) -------------------------------------------
IMPORT_LINES = lines[23:37]  # import json ... from pathlib import Path
IMPORT_ROOTS = {"json": "json", "os": "os", "queue": "queue", "re": "re",
                "shlex": "shlex", "shutil": "shutil", "subprocess": "subprocess",
                "sys": "sys", "threading": "threading", "time": "time",
                "urllib": "urllib.error", "urllib.request": "urllib.request",
                "datetime": "datetime", "timezone": "timezone",
                "Path": "Path"}

def module_ids(mod):
    ids = set()
    for nm in LAYOUT[mod]:
        a, b = nodes[nm]
        for node in ast.walk(ast.parse("\n".join(lines[a - 1:b]))):
            if isinstance(node, ast.Name):
                ids.add(node.id)
    return ids

def header(mod):
    ids = module_ids(mod)
    out = []
    for ln in IMPORT_LINES:
        s = ln.strip()
        if s.startswith("import "):
            roots = s[len("import "):].split(", ")
            if any(r.split(".")[0] in ids for r in roots):
                out.append(s)
        elif s.startswith("from "):
            m, _, names = s[len("from "):].partition(" import ")
            root = m.split(".")[0]
            want = [n.strip() for n in names.split(",")]
            if any(w in ids for w in want):
                out.append(s)
    return out

# ---- cross-module references -------------------------------------------------
SPECIALS = {  # name -> module that rewrites to S.<name>
    "JOB_SEQ": "tools",
    "APPROVE_GATE": "agent",
    "LIVE_STREAM": "llm",
    "ANSWER_BUF": "llm",
}
DROP_GLOBALS = {"tools": ["JOB_SEQ"], "agent": ["APPROVE_GATE"]}

def build(mod):
    ids = module_ids(mod)
    body = []
    for nm in LAYOUT[mod]:
        a, b = nodes[nm]
        body.append("\n".join(lines[a - 1:b]))
    text = "\n\n\n".join(body)
    needs_S = False
    imports = {}
    for nm, owner in members.items():
        if owner == mod or nm not in ids:
            continue
        if SPECIALS.get(nm) == mod:
            needs_S = True
            import re as _re
            # drop "global <nm>" lines and qualify references
            for g in DROP_GLOBALS.get(mod, []):
                text = _re.sub(rf"^[ \t]*global {g}\n", "", text, flags=_re.M)
            text = _re.sub(rf"(?<!S\.)\b{nm}\b", f"S.{nm}", text)
            continue
        imports.setdefault(owner, []).append(nm)
    hdr = [f'"""Argus — {mod}."""']
    hdr += header(mod)
    if needs_S:
        hdr.append("import arguslib.state as S")
    for owner in sorted(imports):
        hdr.append(f"from arguslib.{owner} import " + ", ".join(sorted(imports[owner])))
    if mod == "state":
        text = text.replace("ROOT = Path(__file__).resolve().parent",
                            "ROOT = Path(__file__).resolve().parent.parent")
    return "\n\n".join(hdr) + "\n\n\n" + text + "\n"

outdir = ROOT / "arguslib"
outdir.mkdir(exist_ok=True)
(outdir / "__init__.py").write_text("")
for mod in LAYOUT:
    (outdir / f"{mod}.py").write_text(build(mod))
    print(f"wrote arguslib/{mod}.py")

# ---- thin launcher -----------------------------------------------------------
(ROOT / "argus.py").write_text(
    '#!/usr/bin/env python3\n'
    '"""Argus — a tiny from-scratch agent harness. Thin launcher; logic in arguslib/."""\n'
    "import sys\n\n"
    "from arguslib.agent import main\n\n"
    '\nif __name__ == "__main__":\n'
    "    try:\n"
    "        main()\n"
    "    except KeyboardInterrupt:\n"
    '        print("\\n(interrupted)")\n'
    "        sys.exit(130)\n")
print("wrote argus.py (launcher)")