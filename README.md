# Argus

**A network watchman that has to show its evidence.**

![Argus finding a new open port, proving it, and confirming the fix](assets/demo.svg)

AI agents are good at sounding sure. In security work that is a problem: a
confident report about a port nobody scanned is worse than no report. Argus is
a small security agent built around one rule: **the model can say anything, but
it can only prove what a tool really printed.**

It is written from scratch in Python with no dependencies, and runs on local
models through any OpenAI-compatible endpoint.

## What makes it different

**Findings need proof.** Each observing tool call is saved to a hash-chained
ledger as `E1`, `E2`, and so on. To file a finding, the model must cite one and
quote it. Ordinary code, not the model, checks that quote. An invented quote,
the wrong host, a failed scan, or text the model printed itself is rejected.

**It watches, and stays quiet.** `argus watch` learns what is normally open on
your network and reports only what changed. It scans twice before raising an
alert, and uses no AI tokens unless you ask it to explain a change.

**It checks your fix.** `argus recheck` repeats the scan behind each finding and
tells you whether the problem is still there.

**It stays in its lane.** Scans are limited to private addresses until you add
more. Redirects out of scope are blocked, and destructive commands need a yes.

## Quick start

Needs Python 3.10+ and `nmap`. Only scan systems you own or have permission to test.

```sh
git clone https://github.com/flexxtasy/argus && cd argus

# No AI model needed for this part
python3 argus.py watch 192.168.1.10            # first run saves the baseline
python3 argus.py watch 192.168.1.10            # later runs report changes
python3 argus.py watch 192.168.1.10 --accept   # the change was expected
python3 argus.py watch 192.168.1.10 --all-ports --accept   # cover every port

# With a model
export ARGUS_BASE_URL=http://localhost:8080/v1
python3 argus.py "check 192.168.1.10 for anything that should not be exposed"
python3 argus.py report                        # Markdown, each finding with its proof
python3 argus.py verify                        # was the evidence edited?
python3 argus.py recheck                       # did the fix work?
python3 argus.py                               # interactive chat
```

`watch` exits 0 when nothing changed, 3 on a change and 1 on an error, so it
fits in cron. Add `--explain` to have the model comment on a change.

## How a finding gets accepted

```
nmap / http / shell output ──> ledger (E1, E2, ...) ──> model reads it
                                   │                         │
                                   │      finding(E1, "22/tcp open ssh")
                                   ▼                         ▼
                             code looks for that exact quote in E1
                                   │
                         ACCEPTED F1   or   REJECTED: why
```

## Limits

- By default only the 1000 most common TCP ports are checked. Use `--all-ports`
  for the rest.
- A matched quote proves the text was seen. It does not prove the severity or
  the suggested fix is right. Review those yourself.
- The hash chain exposes edits to a ledger. It cannot stop someone who can
  rewrite the whole file.
- Scope and destructive-command checks on shell commands are pattern-based.
  They catch mistakes, not a determined attacker. Argus is not a sandbox.
- "Not seen" in `recheck` can also mean the host was down.

## Configuration

Optional, in `~/.config/argus/config.json`:

| Key | Default | Meaning |
|---|---|---|
| `base_url`, `model`, `api_key` | local endpoint, first model | which model to use |
| `scope` | loopback and private ranges | addresses Argus may scan |
| `reasoning_effort` | `medium` | how long the model thinks |
| `max_steps` | 30 | tool steps per question |

`ARGUS_BASE_URL`, `ARGUS_MODEL` and `ARGUS_API_KEY` work too. Put private
playbooks about your own network in `~/.config/argus/skills/`, outside the repo.

## Also inside

Streaming tool-call loop, parallel tools, background jobs, resumable sessions,
lazy-loaded skills, context compaction, retry with backoff, and an eval harness.

## Tests

```sh
python3 -m unittest discover -s tests
```

166 tests, no network or model needed. Many of them try to cheat the evidence
check: fake quotes, the wrong host, edited ledgers, self-printed proof.
