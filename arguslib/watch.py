"""Argus — watch: learn what normal looks like, then speak only on change.

`argus watch TARGET` scans, compares with the saved baseline and exits 0 when
nothing moved, 3 when something did. No model is involved unless --explain is
given AND something changed, so a cron job costs zero tokens on a quiet day.
"""
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime

import arguslib.state as S
from arguslib.tools import _scope_refusal, in_scope


ALL_PORTS = "1-65535"


class WatchError(Exception):
    pass


def parse(xml: str) -> dict:
    """nmap XML -> {host: {"22/tcp": "ssh OpenSSH 10.6"}} (open ports only)."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as e:
        raise WatchError(f"unreadable nmap output: {e}")
    fin = root.find("runstats/finished")
    if fin is None or fin.get("exit") != "success":
        raise WatchError("nmap did not finish, baseline left alone")
    hosts = {}
    for h in root.iter("host"):
        addr = h.find("address")
        if addr is None:
            continue
        ports = {}
        for p in h.iter("port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            sv = p.find("service")
            desc = " ".join(sv.get(k) for k in ("name", "product", "version")
                            if sv.get(k)) if sv is not None else ""
            ports[f"{p.get('portid')}/{p.get('protocol')}"] = desc or "unknown"
        if ports:                   # with -Pn a silent address looks "up"
            hosts[addr.get("addr")] = ports
    return hosts


def scan(target: str, ports=None, services=False, timeout=1800) -> dict:
    if target.startswith("-") or not in_scope(target):
        raise WatchError(_scope_refusal(target))
    if not shutil.which("nmap"):
        raise WatchError("nmap is not installed")
    # A range gets host discovery; probing every dead address takes forever.
    single = "/" not in target and not re.search(r"\d-\d+$", target)
    cmd = ["nmap", "-oX", "-"] + (["-Pn"] if single else [])
    cmd += (["-sV", "--version-light"] if services else [])
    if ports == ALL_PORTS:          # firewalled hosts take ages at default speed
        cmd += ["-T4", "--min-rate", "1500", "--max-retries", "2"]
    cmd += (["-p", ports] if ports else []) + [target]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise WatchError(f"scan timed out after {timeout}s, baseline left alone")
    if p.returncode:
        raise WatchError((p.stderr or "nmap failed").strip()[:300])
    return parse(p.stdout)


def diff(old: dict, new: dict) -> list:
    """Sorted list of [kind, host, port, before, after]."""
    out = []
    for host in sorted(set(old) | set(new)):
        a, b = old.get(host, {}), new.get(host, {})
        if a and not b:
            out.append(["dark", host, "", f"{len(a)} open port(s)", "no answer"])
            continue
        if b and not a:
            out.append(["new-host", host, "", "", f"{len(b)} open port(s)"])
        for port in sorted(set(a) | set(b), key=lambda x: (int(x.split("/")[0]), x)):
            if port not in a:
                out.append(["opened", host, port, "", b[port]])
            elif port not in b:
                out.append(["closed", host, port, a[port], ""])
            elif a[port] != b[port]:
                out.append(["changed", host, port, a[port], b[port]])
    return out


MARK = {"opened": "+", "new-host": "+", "closed": "-", "dark": "!", "changed": "~"}


def line(c) -> str:
    kind, host, port, before, after = c
    what = f"{before} -> {after}" if before and after else (before or after)
    return f"{MARK[kind]} {kind:<8} {host} {port + ' ' if port else ''}{what}".rstrip()


def baseline_file(target: str):
    return S.WATCH_DIR / (re.sub(r"[^\w.-]", "_", target) + ".json")


def _save(path, target, ports, services, hosts):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"target": target, "ports": ports, "services": services,
                   "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                   "hosts": hosts}, fh, indent=1)
    os.replace(tmp, path)


def check(target, ports=None, services=False, accept=False) -> dict:
    """One look at the target. Returns {"status", "changes", "hosts", "since"}."""
    path = baseline_file(target)
    base = None
    if path.exists():
        try:
            base = json.loads(path.read_text())
            base["hosts"], base["ts"]
        except (ValueError, KeyError) as e:
            raise WatchError(f"damaged baseline {path}: {e}")
        if not accept:              # compare like with like
            if ports not in (None, base["ports"]) or (services and not base["services"]):
                raise WatchError("baseline used other scan options; add --accept to replace it")
            ports, services = base["ports"], base["services"]
    now = scan(target, ports, services)
    if base is None or accept:
        if not now:
            raise WatchError("no open ports seen, refusing to save an empty baseline")
        _save(path, target, ports, services, now)
        return {"status": "baseline", "changes": [], "hosts": now, "since": None,
                "ports": ports}
    changes = diff(base["hosts"], now)
    if changes:                     # one lost packet is not news: look twice
        again = diff(base["hosts"], scan(target, ports, services))
        changes = [c for c in changes if c in again]
    return {"status": "changed" if changes else "quiet", "changes": changes,
            "hosts": now, "since": base["ts"], "ports": ports}
