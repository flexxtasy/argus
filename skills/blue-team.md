---
name: blue-team
description: Blue-team playbook — hardening, log triage, Wazuh, incident response
---

# Blue-team playbook

## Hardening checklist (new host)
- SSH: key-only, `PermitRootLogin no`, non-default port optional; fail2ban or equivalents.
- Bind services to localhost + reverse proxy / tailscale — do NOT loosen to all-interfaces by reflex.
- Firewall: default deny inbound, allowlisted outbound; document every rule.
- Updates: unattended-upgrades or a scheduled sweep; reboot-needed tracking (check kernel vs running).
- Logging: rsyslog/journald → central collector (Wazuh) from day one.

## Log triage flow
1. Timebox: when did it start? correlating with deploys/updates beats guessing.
2. `journalctl -u <svc> --since ...` / `/var/log/` first-hand, not wrapper status.
3. A running container is not a running service — check the process inside.
4. Corroborate every "failing/dead" claim with a second command before declaring it.

## Wazuh (Ramiro's SIEM)
- Manager + agents; alerts live in the manager. Agents on the homelab VMs.
- Common detections: sshd failed logins, new SUIDs, file integrity (syscheck), rootcheck.
- Triage: alert → affected agent → raw log on the agent → correlate with recent changes.

## Incident basics
- Preserve first (logs, volatile data), then contain, then fix. Don't reboot a live incident before grabbing `last`, `w`, netstat.
- Write what you verified vs. assumed — same discipline as red team.
