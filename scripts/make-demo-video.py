#!/usr/bin/env python3
"""make-demo-video.py — pty capture -> PIL frames -> ffmpeg mp4.

Usage:
  ~/pdfenv/bin/python make-demo-video.py OUT.mp4 [-- cmd args...]
      [--rows R] [--cols C] [--fps F] [--pause S] [--dwell S]
      [--maxdwell S] [--speed X]

Runs CMD under a pty, records timestamped output chunks, groups lines into
"screens" at silence pauses, renders each screen as a grayscale terminal
frame (argus palette), then encodes an mp4 holding each screen for
dwell seconds. Stdlib + PIL only; ffmpeg from ARGUS_FFMPEG or PATH.
"""
import argparse
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time

from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES = [
    "/nix/store/hhympj9v76ahm8y3sqyvai7m2blpl0bv-nerd-fonts-jetbrains-mono-3.5.0+2.304/share/fonts/truetype/NerdFonts/JetBrainsMono/JetBrainsMonoNLNerdFontMono-Regular.ttf",
]
ANSI = re.compile(
    r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[>=()#]|[\x00-\x08\x0b-\x1f\x7f]"
)
BG = (13, 13, 13)
FG = (211, 211, 211)
DIM = (109, 109, 109)


def clean(s: str) -> str:
    s = ANSI.sub("", s)
    return s.replace("\r\n", "\n").replace("\r", "\n")


def find_font() -> str:
    for p in FONT_CANDIDATES:
        if os.path.exists(p):
            return p
    for root in ("/nix/store", os.path.expanduser("~/.local/share/fonts")):
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for f in files:
                if "JetBrainsMonoNLNerdFontMono-Regular" in f:
                    return os.path.join(dirpath, f)
            # don't walk the whole store every time; shallow check only
            break
    raise SystemExit("no JetBrains Mono NL font found")


def wrap(lines, cols):
    out = []
    for ln in lines:
        ln = ln.rstrip("\n")
        while len(ln) > cols:
            out.append(ln[:cols])
            ln = ln[cols:]
        out.append(ln)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--rows", type=int, default=30)
    ap.add_argument("--cols", type=int, default=100)
    ap.add_argument("--fps", type=float, default=4.0)
    ap.add_argument("--pause", type=float, default=1.0,
                    help="seconds of silence that ends a screen")
    ap.add_argument("--dwell", type=float, default=2.0,
                    help="min hold per screen")
    ap.add_argument("--maxdwell", type=float, default=8.0)
    ap.add_argument("--speed", type=float, default=1.0,
                    help="replay speedup (2 = twice as fast)")
    ap.add_argument("--ffmpeg", default=os.environ.get("ARGUS_FFMPEG"))
    # argparse REMAINDER swallows flags that follow the first positional,
    # so split argv on the first "--" and parse only the option half.
    argv = sys.argv[1:]
    if "--" in argv:
        i = argv.index("--")
        opt_argv, cmd = argv[:i], argv[i + 1:]
    else:
        opt_argv, cmd = argv, []
    a = ap.parse_args(opt_argv)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        ap.error("no command given")

    # ---- capture ----
    pid, fd = os.forkpty()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    chunks = []  # (arrival_time, text)
    last = time.time()
    t0 = last
    while True:
        r, _, _ = select.select([fd], [], [], 0.2)
        now = time.time()
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                break  # slave closed -> child exited (EIO/EOF)
            chunks.append((now, data.decode("utf-8", "replace")))
            last = now
    os.close(fd)

    # ---- build timeline of lines with arrival times ----
    text = "".join(clean(c[1]) for c in chunks)
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    # assign arrival times proportionally per chunk boundary
    times = []
    ti = 0
    for ci, (t, c) in enumerate(chunks):
        cl = clean(c).split("\n")
        for k in range(len(cl) - 1):
            times.append(t)
        # leftover carries into next chunk
    # simpler: recompute by walking chunks again
    times = []
    pending = ""
    for t, c in chunks:
        cc = clean(c)
        parts = (pending + cc).split("\n")
        pending = parts.pop()
        times.extend([t] * len(parts))
    times.append(last)  # for the final partial line
    # pad/trim to line count
    while len(times) < len(lines):
        times.append(times[-1] if times else t0)
    times = times[: len(lines)]

    # ---- group into screens at pauses ----
    screens = []  # (list_of_lines, hold_seconds)
    cur = []
    prev_t = t0
    for ln, t in zip(lines, times):
        if cur and (t - prev_t) > a.pause:
            screens.append((cur, max(a.dwell, min(t - prev_t, a.maxdwell))))
            cur = []
        cur.append(ln)
        prev_t = t
    if cur:
        screens.append((cur, max(a.dwell, min(a.pause, a.maxdwell))))
    if not screens:
        screens = [(["(no output)"], a.dwell)]

    # ---- render frames ----
    fontpath = find_font()
    font = ImageFont.truetype(fontpath, 16)
    bb = font.getbbox("M")
    cw, ch = bb[2] - bb[0] + 2, bb[3] - bb[1] + 6
    W, H = a.cols * cw, a.rows * ch
    tmp = a.out + ".frames"
    os.makedirs(tmp, exist_ok=True)
    n = 0
    for slines, hold in screens:
        wl = wrap(slines, a.cols)[-a.rows:]  # keep last rows
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        y = 3
        for ln in wl:
            d.text((4, y), ln, font=font, fill=FG if ln.strip() else DIM)
            y += ch
        for _ in range(max(1, round(hold / a.speed * a.fps))):
            img.save(os.path.join(tmp, f"f_{n:06d}.png"))
            n += 1

    # ---- encode ----
    ffmpeg = a.ffmpeg or shutil.which("ffmpeg")
    if not ffmpeg:
        raise SystemExit("ffmpeg not found (set ARGUS_FFMPEG)")
    subprocess.run(
        [ffmpeg, "-y", "-framerate", str(a.fps), "-i", os.path.join(tmp, "f_%06d.png"),
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "26",
         "-preset", "veryfast", a.out],
        check=True, capture_output=True)
    shutil.rmtree(tmp, ignore_errors=True)
    sz = os.path.getsize(a.out)
    print(f"OK {a.out} frames={n} size={sz/1e6:.2f}MB")


if __name__ == "__main__":
    main()
