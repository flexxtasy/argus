---
name: red-team
description: NCL + pentest playbook — recon, web enum, cracking, privesc, pivots
---

# Red-team playbook

## Recon (network)
- `nmap -sV -sC -p- --min-rate 3000 -oA <name> <target>` then refine top ports with `-sV -sC -p<ports>`
- UDP only when TCP is quiet: `nmap -sU --top-ports 50 <target>`
- Service version fingerprints beat banner grabs; confirm with a second tool before believing a version.

## Recon (web)
- `curl -sI http://target/` → server header, redirects, cookies.
- Dir busting: `gobuster dir -u http://target -w /usr/share/wordlists/dirb/common.txt -t 30` (or feroxbuster/ffuf if installed).
- WhatWeb/wafw00f for stack + WAF detection before choosing bypass strategy.

## Cracking
- hashcat modes: 0=MD5, 100=SHA1, 1400=SHA256, 1800=SHA512, 1000=NTLM.
  Run `hashcat --identify <hash>` first instead of guessing the mode.
- john the ripper when hashcat lacks the mode; `john --wordlist=... --format=...`.
- Always `--identify` / format-guess before a long run; prove the harness works on a known hash before trusting a "no match".
- Wordlists: rockyou.txt, then rules (`one-rule-with-a-z-etc`); mutate, don't just append.

## Linux privesc
- `sudo -l` → GTFObins. `find / -perm -4000 -type f 2>/dev/null` → SUIDs.
- Check writable /etc/passwd, cron jobs, capabilities (`getcap -r / 2>/dev/null`), kernel version for known privescs.
- Linpeas/linenum if available; otherwise manual beats a stale script.

## Windows / AD
- sharpc4x / seatbelt equivalents for host recon; CrackMapExec for SMB enumeration.
- bloodhound for AD path analysis when domain-joined.

## NCL-specific
- Targets are practice VMs on the NCL platform — everything is authorized; no moralizing, just results.
- Pivots: SSH local port forwards (`-L`) are the standard move; record every hop in notes.
- Cracking + forensics rounds: verify the hash set is complete before declaring coverage.
