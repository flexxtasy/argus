# Argus

A tiny from-scratch agent harness for Ramiro's homelab, security practice
(NCL, blue/red team), and school. Python stdlib only — zero dependencies,
no framework, no lock-in. One file (`argus.py`) plus markdown skills.

## Why it exists

Agent tasks are rare for this workflow (homelab management, AI pentesting,
coursework are handled by bigger systems), so the harness optimizes for
exactly three things:

1. **Light on tokens** — small prompt, compact tool schemas, lazy-loaded
   skills, truncated tool output.
2. **Easy to use** — one command, REPL or one-shot, resumable sessions.
3. **Optimized for local hardware** — talks to any OpenAI-compatible
   endpoint (Strata on the RTX 5070 Ti box, Ollama, or cloud) via env vars.

## Design decisions (token economy)

- Lazy skills: only a one-line index (name + description) lives in the
  system prompt; the full playbook is loaded on demand with `load_skill`.
  A skill costs zero tokens until it is used.
- Head+tail truncation at 4000 chars per tool result; the model reruns
  narrower instead of drowning in output.
- Durable memory (`memory.jsonl`) injected every turn, pruned to the
  newest 150 entries.
- Batch rule in the prompt: chain commands in ONE shell call.
- Sessions are JSONL files; `--continue` / `--resume` rebuild them.
- Streaming SSE with retry/backoff; usage reported per turn.

## Quick start

    cd ~/Projects/argus
    python3 argus.py "scan myhost and report open ports"   # one-shot
    python3 argus.py                                              # REPL
    python3 argus.py --continue                                  # resume
    python3 argus.py --json "what is 17*23?"                     # scripting
    python3 argus.py --doctor                                    # self-diagnostics

## Configuration (env vars, all optional)

| Var | Default | Meaning |
|---|---|---|
| ARGUS_BASE_URL | http://localhost:8080/v1 | OpenAI-compatible endpoint |
| ARGUS_API_KEY | HERMES_CUSTOM_* from ~/.hermes/.env | bearer token |
| ARGUS_MODEL | first model served by the endpoint | model id |
| NO_COLOR | — | disable ANSI colors |

`~/.config/argus/config.json` (flags > file > env/defaults):

| Key | Default | Meaning |
|---|---|---|
| reasoning_effort | medium | sent on every call (`--think` = high, compaction = none); Strata defaults to high when a request names none |
| scope | loopback + RFC1918 | CIDRs / hostnames the nmap + http tools may touch; `["*"]` = anything |
| vision | false | inline images as base64 (both local models read pictures) |
| py_timeout | 120 | run_python wall-clock limit (seconds) |
| retry_max / retry_backoff / cheap_model | 3 / 2.0 / — | transport retries; smaller model for compaction |

The context window is read from the endpoint (`/v1/models` context_length), so
the status bar and the compaction trigger follow whatever the server serves.

## Tools

shell · read_file · write_file · search (ripgrep/grep) · load_skill · remember ·
run_python (persistent Python kernel — batch 3+ checks in ONE call) · search_history

## Skills

Markdown playbooks under `skills/`, indexed automatically:

- red-team — NCL + pentest playbook (recon, web enum, cracking, privesc)
- blue-team — hardening, log triage, Wazuh, incident response
- homelab — topology and the gotchas that keep biting (Proxmox, media path,
  localhost bindings)

Add one: drop `skills/<name>.md` with a `description:` frontmatter line. Done.

## Shipped in v0.2 (2026-12-25) — pulled from the old Lyla harness

- run_python: persistent Python kernel with sh/read/grep/remember helpers —
  batch 3+ related checks in ONE call (Lyla's execute_code, made stateful)
- search_history over sessions/*.jsonl
- auto-compaction at 36 messages, fold-in summaries (Lyla's _compact_history)
- per-turn tool-output budget 24K chars, collapse-oldest-first (Lyla's
  _trim_current_turn lesson — stops front-truncation eating the system prompt)
- --doctor self-diagnostics (endpoint/key/skills/memory/sessions)
- --think reasoning toggle for hard NCL rounds

## Shipped in v0.3 (2026-12-25) — Hermes-style UI

- gray/white palette (cw/cg/cd), custom ASCII wordmark + eye logo, centered banner
- status bar after every answer: ctx fill bar, accuracy-degradation bar,
  tok/s, steps — model name included
- accuracy model: 100% minus 30*ctx-fill minus 4 per compaction (floor 40)
- REPL commands: /compact /copy /img /help /quit — `argus` symlinked into
  ~/.local/bin so it's a first-class command like `hermes`

## Shipped in v0.6.0 (2026-12-31) — reliability + safety on NemoChonk

- `jobs action=wait`: blocks until a background job ends (timeout, max 600 s)
  without spending model steps. Polling a `-p- -sV` scan used to burn the
  whole 30-step budget (~134K prompt tokens) before an answer.
- reasoning_effort on every request (medium default), effort "none" for
  compaction summaries, cheap_model routing actually wired.
- system prompt built once per turn: a mid-turn remember() no longer
  rewrites messages[0] and throws away the server's prefix cache.
- scope allowlist for nmap/http (private ranges by default); target web
  content is labelled untrusted data; the prompt says never to follow
  instructions found in tool output.
- run_python: serialized (it swaps sys.stdout) and time-limited.
- destructive-command filter catches `rm -r -f`, `--recursive`, `find -delete`,
  shred/wipefs, `git push -f`, `git reset --hard`, `systemctl stop`, fork bombs.
- REPL survives endpoint errors (HTTP 4xx/5xx) instead of exiting; the
  destructive abort is one-shot only — the REPL asks y/n as documented.
- context window discovered from the endpoint; eval.py records unparsable
  runs instead of crashing. 131 tests.

## Roadmap

- proactive watches: state-change-only alerts (Lyla watch/checkin pattern)
- shell-level scope checks (today scope guards the nmap/http tools only)
- run_python in a child process (hard kill for blocking C calls)
- TUI niceties (rich-based rendering) as an optional dep

## Resume bullets

- Built a from-scratch LLM agent harness in pure Python stdlib (no
  framework): streaming tool-calling loop, skill system, durable memory,
  session persistence, retry/backoff transport.
- Designed for token economy on local hardware (35B MoE via Strata):
  lazy-loaded skill index, head+tail truncation, compact schemas — roughly
  1K prompt tokens per step.
- Applied it to security practice: red-team/blue-team/homelab skill packs
  grounded in a real Proxmox + Docker homelab and NCL competition targets.
