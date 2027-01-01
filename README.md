# Argus

**A security agent that has to show its evidence, and a sparring partner that trains you to find it.**

![A sparring round: Argus planted a backdoor account, the answer was sealed, and the reply is graded with the real log line and Wazuh findings](assets/demo-spar.svg)

AI agents are good at sounding sure. In security work that is a problem: a
confident report about a port nobody scanned is worse than no report. Argus is
a small security agent built around one rule: **the model can say anything, but
it can only prove what a tool really printed.**

It is written from scratch in Python with no dependencies, and runs on local
models through any OpenAI-compatible endpoint.

## Sparring: Argus attacks, you defend

`argus spar` turns Argus into a training partner for blue-team practice.

1. **Argus attacks in secret.** At a random moment it runs one realistic attack
   on a small practice box that reports to your Wazuh: SSH password guessing, a
   backdoor account, cron persistence, an SSH key backdoor or a web attack.
   Sometimes nothing happens at all, so you also learn to say "all clear."
2. **The answer is sealed.** The whole plan is written down and its SHA-256 is
   shown to you before anything happens, so Argus cannot change the answer
   after you reply.
3. **You hunt** in Wazuh and the logs, then run `argus spar answer`.
4. **Ordinary code grades you** against the sealed plan: what happened, when,
   and one detail. It shows the exact log line you could have found and every
   Wazuh finding raised in that window. If Wazuh raised nothing, that is a
   detection gap worth a rule.
5. **It adapts.** You meet every drill once before any repeats, and never the
   same drill twice in a row. After that, drills you miss come up more often;
   drills you ace get quieter and buried in more harmless noise. `argus spar stats` tracks your average,
   catch rate and time to detect.

```sh
argus spar start --within 30m      # something happens before the window closes
argus spar answer                  # say what you found, get graded
argus spar answer --coach          # plus three AI tips (labelled as opinion)
argus spar stats
```

### Where the AI is, and where it is not

| Part | Done by | Why |
|---|---|---|
| Choosing and running the attack | Fixed, tested scripts | An AI inventing attacks could break things or go out of bounds |
| Sealing the answer | SHA-256 of the plan | Proves the answer was fixed before you replied |
| Grading | Ordinary code against the sealed plan | Grades must be predictable, and an AI can be wrong or argued with |
| Coaching (`--coach`) | Your local LLM | Tips on where to look next time, labelled as AI opinion |
| `argus` agent mode | Your local LLM, with tool use | Investigates, runs tools, writes findings that code checks against real output |

In short: the AI coaches, but it never attacks and never grades.

Drills only touch the container labelled `argus.range=1`, check before changing
anything, and undo themselves after grading. The cron payloads point at
`203.0.113.7`, a documentation address that never routes anywhere.

Setup needs Docker and a Wazuh 5 manager. The range keeps its Wazuh identity in
a volume, so the token is needed once:

```sh
argus spar setup --agent-deb wazuh-agent_5.0.0_amd64.deb --token "$TOKEN"
```

Mint the token from your manager for the address `wazuh.manager` (it must be in
the manager certificate). To read findings, point `spar` in
`~/.config/argus/config.json` at the indexer container and your credentials file:

```json
{"spar": {"wazuh_indexer_container": "single-node-wazuh.indexer",
          "wazuh_credentials": "~/wazuh-docker/single-node/config/credentials/indexer.env"}}
```

The password is read from that file and passed on stdin, never on a command
line. Wazuh can take about 1.5 minutes to index login alerts, so if you answer
very quickly Argus waits before it calls anything a gap.

The seal stops Argus from changing the answer. It cannot stop you from opening
`spar/rounds/` early; that only cheats yourself.

## What makes it different

![Argus watch finding a new open port, proving it, and confirming the fix](assets/demo-watch.svg)

Demo video: [argus-watch.mp4](assets/demo-watch.mp4)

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

200 tests, no network, Docker or model needed. Many of them try to cheat the evidence
check: fake quotes, the wrong host, edited ledgers, self-printed proof.
