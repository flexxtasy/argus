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
    python3 argus.py "scan 192.168.1.50 and report open ports"   # one-shot
    python3 argus.py                                              # REPL
    python3 argus.py --continue                                  # resume
    python3 argus.py --json "what is 17*23?"                     # scripting
    python3 argus.py --doctor                                    # self-diagnostics

## Configuration (env vars, all optional)

| Var | Default | Meaning |
|---|---|---|
| ARGUS_BASE_URL | http://127.0.0.1:8080/v1 | OpenAI-compatible endpoint |
| ARGUS_API_KEY | HERMES_CUSTOM_* from ~/.hermes/.env | bearer token |
| ARGUS_MODEL | first model served by the endpoint | model id |
| NO_COLOR | — | disable ANSI colors |

## Tools

shell · read_file · write_file · search (ripgrep/grep) · load_skill · remember ·
run_python (persistent Python kernel — batch 3+ checks in ONE call) · search_history

## Skills

Markdown playbooks under `skills/`, indexed automatically:

- red-team — NCL + pentest playbook (recon, web enum, cracking, privesc)
- blue-team — hardening, log triage, Wazuh, incident response
- homelab — topology and the gotchas that keep biting (Proxmox, media path,
  127.0.0.1 bindings)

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

## Roadmap (v0.4+)

- approval mode for destructive shell commands
- proactive watches: state-change-only alerts (Lyla watch/checkin pattern)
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
