"""Argus — evidence ledger.

The model may say anything; it can only PROVE what a tool really printed.
Every observing tool call is appended to evidence/<session>.jsonl as a
hash-chained record (E1, E2, ...). A finding is accepted only when its quote
is found, by this code and not by the model, in the record it cites.

What this does not do: it cannot tell whether a severity is right, and the
hash chain exposes edits to a ledger but not a rewrite of the whole file.
"""
import hashlib
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

# Tools whose output is an observation. Memory, skills, sub-agent answers and
# past transcripts are the model's (or a person's) words, so they never count.
OBSERVING = ("nmap", "http", "shell", "run_python", "read_file", "search", "jobs")
SEVERITIES = ("critical", "high", "medium", "low", "info")
MIN_QUOTE = 6
GENESIS = "0" * 64
_AUTHORS = re.compile(r"\becho\b|\bprintf\b|\bprint\s*\(|<<|\btee\b|\.write")
_FAILED = ("ERROR", "REFUSED", "(nmap timed out", "(timed out")


def norm(s) -> str:
    """Collapse whitespace: models re-wrap columns, that is not a lie."""
    return " ".join(str(s).split())


def digest(prev: str, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True,
                           ensure_ascii=False)).encode()).hexdigest()


def failed(output: str) -> bool:
    return str(output).startswith(_FAILED)


def quote_problem(rec: dict, quote: str, target: str, written=()) -> str:
    """Why `quote` does not prove something about `target`; '' when it does."""
    q = norm(quote)
    if len(q) < MIN_QUOTE:
        return f"quote too short (need {MIN_QUOTE}+ characters of real output)"
    if failed(rec["output"]):
        return f"{rec['id']} is a failed call, it observed nothing"
    if q not in norm(rec["output"]):
        return f"quote not found in {rec['id']}: copy the text exactly"
    args = rec.get("args") or {}
    code = str(args.get("command") or args.get("code") or "")
    if q in norm(code) and _AUTHORS.search(code):
        return f"{rec['id']} printed text you wrote yourself, that is not an observation"
    if any(q in norm(w) for w in written):
        return "that text comes from a file you wrote yourself"
    if rec["tool"] in ("nmap", "http"):
        where = norm(json.dumps(args, ensure_ascii=False) + " " + rec["output"]).lower()
        host, port = norm(target).lower(), re.fullmatch(r"([^:/\s]+):(\d+)", norm(target))
        if port and rec["tool"] == "nmap":      # "10.0.0.5:22": check both halves
            host = port.group(1).lower()
            if not re.search(rf"(?<!\d){port.group(2)}/(?:tcp|udp)\b", q):
                return f"quote is not about port {port.group(2)}"
        t = re.escape(host)
        if not re.search(rf"(?<![\w.]){t}(?![\w]|\.\w)", where):
            return f"{rec['id']} never touched {target}"
    return ""


class Ledger:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.written = []           # write_file contents this process
        self.records = read(self.path)
        self.last = self.records[-1].get("hash", GENESIS) if self.records else GENESIS

    def _append(self, rec: dict) -> dict:
        rec["ts"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rec["prev"] = self.last
        rec["hash"] = digest(self.last, rec)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.last = rec["hash"]
        self.records.append(rec)
        return rec

    def _next(self, kind, letter) -> str:
        return f"{letter}{sum(r['kind'] == kind for r in self.records) + 1}"

    def observe(self, tool: str, args: dict, output: str) -> str:
        """Record one tool call; returns its id ('' when it is no evidence)."""
        if tool == "write_file":
            self.written.append(str(args.get("content", "")))
        if tool not in OBSERVING:
            return ""
        with self.lock:
            return self._append({"kind": "evidence", "id": self._next("evidence", "E"),
                                 "tool": tool, "args": args,
                                 "output": str(output)})["id"]

    def evidence(self, eid):
        eid = str(eid).strip().strip("[]").upper()
        return next((r for r in self.records
                     if r["kind"] == "evidence" and r["id"] == eid), None)

    def findings(self) -> list:
        return [r for r in self.records if r["kind"] == "finding"]

    def file_finding(self, a: dict) -> str:
        with self.lock:
            rec = self.evidence(a["evidence_id"])
            if rec is None:
                return f"REJECTED: no evidence {a['evidence_id']} in this session"
            sev = str(a.get("severity", "info")).lower()
            if sev not in SEVERITIES:
                return f"REJECTED: severity must be one of {', '.join(SEVERITIES)}"
            why = quote_problem(rec, a["quote"], a["target"], self.written)
            if why:
                return f"REJECTED: {why}. Gather real evidence or drop the claim."
            f = self._append({"kind": "finding", "id": self._next("finding", "F"),
                              "title": a["title"], "target": a["target"],
                              "severity": sev, "evidence": rec["id"],
                              "quote": norm(a["quote"]), "fix": a.get("fix", "")})
        return f"ACCEPTED {f['id']}: quote matched {rec['id']}"

    def counts(self) -> tuple:
        return (sum(r["kind"] == "evidence" for r in self.records),
                len(self.findings()))

    def bad_citations(self, answer: str) -> list:
        """[E9]-style citations in an answer that point at nothing."""
        cited = set(re.findall(r"\[(E\d+)\]", answer or ""))
        return sorted((c for c in cited if self.evidence(c) is None),
                      key=lambda c: int(c[1:]))


def read(path) -> list:
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def audit(path) -> list:
    """Re-check a ledger from disk. Returns a list of problems ([] = intact)."""
    try:
        recs = read(path)
    except (OSError, ValueError) as e:
        return [f"unreadable ledger: {e}"]
    if not recs:
        return ["empty ledger"]
    out, prev, seen = [], GENESIS, {}
    for n, r in enumerate(recs, 1):
        name = r.get("id", f"line {n}")
        if r.get("prev") != prev or r.get("hash") != digest(prev, r):
            out.append(f"{name}: hash chain broken (edited, removed or reordered)")
        prev = r.get("hash", "")
        if r.get("kind") == "evidence":
            seen[r["id"]] = r
        elif r.get("kind") == "finding":
            ev = seen.get(r["evidence"])
            why = (quote_problem(ev, r["quote"], r["target"]) if ev
                   else f"cites missing {r['evidence']}")
            if why:
                out.append(f"{name}: {why}")
    return out


def how(rec: dict) -> str:
    """One readable line: what was run to get this evidence."""
    a = rec.get("args") or {}
    main = a.get("command") or a.get("code") or a.get("url") or a.get("path")
    if main is None:
        main = " ".join(f"{k}={v}" for k, v in a.items())
    return f"{rec['tool']}: {main}"


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    f = "`" * max(3, longest + 1)
    return f"{f}text\n{text}\n{f}"


def report(path) -> str:
    recs = read(path)
    problems = audit(path)
    ev = {r["id"]: r for r in recs if r["kind"] == "evidence"}
    finds = sorted((r for r in recs if r["kind"] == "finding"),
                   key=lambda r: SEVERITIES.index(r["severity"]))
    out = [f"# Argus report: {Path(path).stem}", "",
           f"{len(finds)} proven finding(s) from {len(ev)} recorded observation(s). "
           + ("Ledger intact." if not problems else "**LEDGER PROBLEMS, do not trust:**")]
    out += [f"- {p}" for p in problems]
    out.append("")
    for f in finds:
        e = ev.get(f["evidence"])
        out += [f"## {f['id']} [{f['severity']}] {norm(f['title'])}", "",
                f"- Target: `{norm(f['target'])}`",
                f"- Evidence: {f['evidence']}, recorded {e['ts'] if e else '?'}", "",
                "Output that proves it:", "", _fence(f["quote"]), "",
                "How it was observed:", "", _fence(how(e) if e else "missing"), ""]
        if f["fix"]:
            out += [f"Suggested fix: {norm(f['fix'])}", ""]
    if not finds:
        out += ["No finding was proven in this session.", ""]
    out += ["---", "Argus checked that each quote exists in recorded tool output. "
            "Titles, severities and fixes are the model's judgement: review them."]
    return "\n".join(out)


def recheck(path, dispatch) -> list:
    """Repeat the scan behind each finding. Returns (finding, verdict, detail);
    verdict is still / gone / unknown. Only nmap and http are repeated: they
    are scope-checked and read-only, an old shell command may not be."""
    recs = read(path)
    ev = {r["id"]: r for r in recs if r["kind"] == "evidence"}
    cache, out = {}, []
    for f in (r for r in recs if r["kind"] == "finding"):
        e = ev.get(f["evidence"])
        if e is None or e["tool"] not in ("nmap", "http"):
            out.append((f, "unknown", "evidence came from a command, repeat it yourself"))
            continue
        if e["id"] not in cache:
            cache[e["id"]] = dispatch[e["tool"]](dict(e["args"]))
        now = cache[e["id"]]
        if e["tool"] == "http" and "Connection refused" in now[:200]:
            out.append((f, "gone", "connection refused, nothing is listening there now"))
        elif failed(now):
            out.append((f, "unknown", norm(now)[:120]))
        elif f["quote"] in norm(now):
            out.append((f, "still", "same output as before"))
        else:
            out.append((f, "gone", "that output no longer appears (fixed, changed or host down)"))
    return out
