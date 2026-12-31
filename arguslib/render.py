"""Argus — render."""

import json
import base64
import time

import os

import re

import shutil

import subprocess

import sys

from datetime import datetime, timezone

import arguslib.state as S
from arguslib.state import CONTEXT_WINDOW, MEMORY_FILE, SESSIONS_DIR, SKILLS_DIR, STATS, SUPPORTS_COLOR


_TRUECOLOR = bool(re.search(r"truecolor|24bit",
                            os.environ.get("COLORTERM", ""), re.I))


def c(code: int, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if SUPPORTS_COLOR else s


def _paint(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if SUPPORTS_COLOR else s


_CBP: dict = {}  # (code256, hexcode, bg, bold) -> escape prefix


def _cb(code256: int, hexcode: str, s: str, bg: bool = False,
         bold: bool = False) -> str:
    """Sisyphus grayscale painter: 38;2;r;g;b truecolor when available,
    closest 256-color code otherwise. bg=True paints the background.
    The escape prefix is cached per palette entry (painters run per
    streamed chunk, so re-parsing the hex on every chunk was hot-path)."""
    if not SUPPORTS_COLOR:
        return s
    k = (code256, hexcode, bg, bold)
    pre = _CBP.get(k)
    if pre is None:
        if _TRUECOLOR:
            h = hexcode.lstrip("#")
            rgb = ";".join(str(int(h[i:i + 2], 16)) for i in (0, 2, 4))
            pre = f"{'1;' if bold else ''}{'48' if bg else '38'};2;{rgb}"
        else:
            pre = f"{'1;' if bold else ''}{48 if bg else 38};5;{code256}"
        _CBP[k] = pre
    return f"\033[{pre}m{s}\033[0m"


def cw(s: str) -> str:  # strong — logo, prompt, box title. Peacock teal: Hera
    # set the eyes of Argus in the peacock's tail.
    return _cb(43, "#2EC4B6", s, bold=True)


def cg(s: str) -> str:  # body gray — tool previews, status, welcome
    return _cb(255, "#D3D3D3", s)


def cth(s: str) -> str:  # thinking stream — darker than cg (#909090)
    return _cb(245, "#909090", s)


def cd(s: str) -> str:  # dim — meta lines (#6D6D6D)
    return _cb(242, "#6D6D6D", s)


def cbr(s: str) -> str:  # rules/borders (#B7B7B7)
    return _cb(250, "#B7B7B7", s)


_OUT_TAIL = ""  # last two chars written to stdout


def _swrite(s: str) -> None:
    """stdout.write with tail tracking for _sline()."""
    global _OUT_TAIL
    sys.stdout.write(s)
    _OUT_TAIL = (_OUT_TAIL + s)[-2:]


def _sline() -> None:
    """Ensure a fresh line: emit \n unless stdout already ended with one."""
    global _OUT_TAIL
    if _OUT_TAIL and not _OUT_TAIL.endswith("\n"):
        sys.stdout.write("\n")
        _OUT_TAIL += "\n"


_LOGO_GLYPHS = {
    "A": ["     _    ", "    / \\   ", "   / _ \\  ", "  / ___ \\ ", " /_/   \\_\\ "],
    "R": [" ____  ", "|  _ \\ ", "| |_) |", "|  _ < ", "|_| \\_\\ "],
    "G": ["  __ _ ", " / _` |", "| (_| |", " \\__, |", " |___/ "],
    "U": [" _   _ ", "| | | |", "| |_| |", " \\___/ "],
    "S": [" ___ ", "/ __|", "\\__ \\", "|___/"],
}


def _render(word: str) -> str:
    """Render wordmark lines, baseline-aligned (short glyphs pad on top)."""
    h = max(len(g) for g in _LOGO_GLYPHS.values())
    rows = []
    for i in range(h):
        row = ""
        for ch in word:
            g = _LOGO_GLYPHS[ch]
            pad = h - len(g)
            row += (" " * pad if i < pad else g[i - pad]) + "  "
        rows.append(row.rstrip())
    return "\n".join("  " + r for r in rows)


EYE = (       ' ╭─────────────────────────────────────────────────╮\n'
       ' │          ◦  ◦  ◦  ◦  ◦  ◦  ◦  ◦  ◦  ◦           │\n'
       ' │        ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉        │\n'
       ' │      ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉      │\n'
       ' │           ◉ ◉ ◉ ◉ ◉ ◉ ⬤⬤⬤ ◉ ◉ ◉ ◉ ◉ ◉           │\n'
       ' │      ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉      │\n'
       ' │        ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉ ◉        │\n'
       ' │          ◦  ◦  ◦  ◦  ◦  ◦  ◦  ◦  ◦  ◦           │\n'
       ' ╰─────────────────────────────────────────────────╯')


LOGO = _render("ARGUS")


def bar(frac: float, width: int = 20) -> str:
    frac = max(0.0, min(1.0, frac))
    n = int(round(frac * width))
    return "█" * n + "░" * (width - n)


def _ladder(pct: float) -> tuple[int, str]:
    """Threshold ladder for bar colors: <50 good, <80 warn, <95 bad, else crit."""
    if pct < 50:
        return 250, "#B7B7B7"
    if pct < 80:
        return 252, "#D3D3D3"
    if pct < 95:
        return 254, "#E7E7E7"
    return 255, "#F5F5F5"


def status_line(model: str, usage: dict, steps: int, elapsed: float) -> str:
    """Status line: ◉ model │ ctx │ evidence/proven │ tok/s │ steps │ time.

    Segments join with ' │ ' at width >= 76, else ' · '. The whole line sits
    on a #202020 bar; the ctx bar follows the _ladder threshold colors.
    """
    fill = usage["prompt_tokens"] / S.CONTEXT_WINDOW
    seen, proven = S.EVIDENCE.counts() if S.EVIDENCE else (0, 0)
    tps = (usage["completion_tokens"] / elapsed) if elapsed > 0.1 else 0.0
    win = f"{S.CONTEXT_WINDOW / 1000:.0f}K"
    used = f"{usage['prompt_tokens'] / 1000:.1f}K"
    pct = fill * 100.0

    def painted_bar(frac: float, width: int) -> str:
        code, hx = _ladder(frac * 100.0)
        return _cb(code, hx, bar(frac, width))

    w = shutil.get_terminal_size().columns
    sep = " │ " if w >= 76 else " · "
    segs = [
        cw(f"◉ {model}"),
        cd(f"ctx {used}/{win}") + " " + painted_bar(fill, 20)
        + " " + cd(f"{pct:.1f}%"),
        cd(f"{seen} evidence, {proven} proven"),
        cd(f"↑ {tps:.1f} tok/s"),
        cd(f"steps={steps}"),
        cd(f"⏲ {elapsed:.1f}s"),
    ]
    line = sep.join(segs)
    plain = len(re.sub(r"\x1b\[[0-9;]*m", "", line))
    line += " " * max(0, w - plain)
    return _cb(234, "#202020", line, bg=True)


def _rule_top() -> str:
    """Opening title rule (printed before streaming)."""
    w = shutil.get_terminal_size().columns
    return cbr("──") + cw(" ARGUS ") + cbr("─" * max(0, w - 9))


def _rule_bottom() -> str:
    w = shutil.get_terminal_size().columns
    return cbr("─" * w)


def banner(model: str, base: str) -> str:
    n_mem = (len(MEMORY_FILE.read_text(errors="replace").splitlines())
             if MEMORY_FILE.exists() else 0)
    n_sk = len({f.stem for d in (SKILLS_DIR, S.USER_SKILLS_DIR) for f in d.glob("*.md")})
    art = [l.rstrip() for l in (EYE + "\n" + LOGO).split("\n")]
    w = max(len(l) for l in art)
    lines = [cw("  " + l.center(w)) for l in art]
    lines.append(cw(f"  ARGUS v{S.VERSION} — the watchman that shows its evidence"))
    lines.append(cd(f"  model={model}  endpoint={base}  "
                    f"skills={n_sk}  memory={n_mem} entries"))
    return "\n".join(lines)


def _clip_copy(text: str) -> bool:
    """Copy text to the system clipboard (Wayland first, then X11/mac).

    stdout/stderr go to DEVNULL, NOT capture_output: wl-copy/xclip fork a
    background clipboard server that inherits the stdout pipe, so waiting on
    the pipe for EOF deadlocks (the server holds it open forever).
    """
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["pbcopy"]):
        if shutil.which(cmd[0]):
            p = subprocess.run(cmd, input=text, text=True,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            if p.returncode == 0:
                return True
    # OSC 52 fallback (SSH/tmux): ask the terminal itself to set the
    # clipboard — 52;c;<base64 of text>, BEL-terminated.
    b64 = base64.b64encode(text.encode()).decode()
    sys.stdout.write(f"\033]52;c;{b64}\a")
    sys.stdout.flush()
    return True


def _clip_image():
    """Grab an image off the clipboard; save under sessions/images/."""
    for args in (["wl-paste", "--type", "image/png"],
                 ["xclip", "-selection", "clipboard", "-t", "image/png", "-o"]):
        if not shutil.which(args[0]):
            continue
        p = subprocess.run(args, capture_output=True)
        if p.returncode == 0 and len(p.stdout) > 8:
            d = SESSIONS_DIR / "images"
            d.mkdir(exist_ok=True)
            f = d / f"clip-{datetime.now().strftime('%Y%m%d-%H%M%S')}.png"
            f.write_bytes(p.stdout)
            return f
    return None


def _do_copy(msgs) -> bool:
    """Copy the last assistant answer to the system clipboard."""
    last = next((m["content"] for m in reversed(msgs)
                 if m.get("role") == "assistant" and m.get("content")), "")
    return _clip_copy(last)


def _do_paste():
    """Clipboard contents: Path when an image is attached (saved under
    sessions/images), str when it is text, None when empty."""
    img = _clip_image()
    if img is not None:
        return img
    for args in (["wl-paste"], ["xclip", "-selection", "clipboard", "-o"]):
        if not shutil.which(args[0]):
            continue
        p = subprocess.run(args, capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout
    return None


_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
         ".gif": "image/gif", ".webp": "image/webp"}
VISION_MAX_BYTES = 3 * 1024 * 1024  # only inline images <=3MB as base64


def _attach_image(f, msgs, fh):
    """Append the '[pasted image saved to ...]' user note and announce it.
    Vision on (S.VISION) + file <=3MB: inline the image as a base64 data-url
    part (no OCR). Otherwise fall back to the OCR path (tesseract when
    available). Shared by /img and the Ctrl+V paste sentinel."""
    note = f"[pasted image saved to {f}]"
    if S.VISION and f.exists() and f.stat().st_size <= VISION_MAX_BYTES:
        b64 = base64.b64encode(f.read_bytes()).decode()
        mime = _MIME.get(f.suffix.lower(), "image/png")
        msgs.append({"role": "user", "content": [
            {"type": "text", "text": note},
            {"type": "image_url",
             "image_url": {"url": f"data:{mime};base64,{b64}"}}]})
    else:
        if shutil.which("tesseract"):
            p = subprocess.run(["tesseract", str(f), "-"],
                               capture_output=True, text=True)
            if p.stdout.strip():
                note += "\nOCR:\n" + p.stdout.strip()[:1500]
        msgs.append({"role": "user", "content": note})
    fh.write(json.dumps(msgs[-1]) + "\n")
    fh.flush()
    print(cg(f"  image attached: {f}"))


def _unclosed(s: str) -> bool:
    """True when a line has unbalanced (){}[] or quotes — paste continuation.

    A quote only OPENS at string start, after whitespace, or after an
    opening bracket — so contractions (don't, it's) never trigger it.
    """
    stack, q = [], None
    pairs = {")": "(", "]": "[", "}": "{"}
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in " \t([{"):
            q = ch
        elif ch in "([{":
            stack.append(ch)
        elif ch in pairs and stack and stack[-1] == pairs[ch]:
            stack.pop()
    return bool(stack) or q is not None
