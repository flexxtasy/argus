#!/usr/bin/env python3
"""Turn a text transcript on stdin into a terminal-style SVG on stdout."""
import html
import sys

lines = sys.stdin.read().rstrip("\n").split("\n")
W, LH, TOP = 1020, 22, 58
H = TOP + LH * len(lines) + 16


def colour(l):
    if l.startswith("$"):
        return "#F5F5F5"
    if l.startswith("◉"):
        return "#2EC4B6"
    if l.lstrip().startswith(("+", "!", "REJECTED")):
        return "#FFB454"
    return "#A9B4BE"


print(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" '
      f'role="img" aria-label="Argus terminal demo"><rect width="{W}" height="{H}" rx="10" fill="#10161C"/>'
      '<circle cx="24" cy="22" r="6" fill="#FF5F57"/><circle cx="44" cy="22" r="6" fill="#FEBC2E"/>'
      '<circle cx="64" cy="22" r="6" fill="#28C840"/>'
      '<g font-family="ui-monospace,Menlo,Consolas,monospace" font-size="14" xml:space="preserve">')
for i, l in enumerate(lines):
    print(f'<text x="24" y="{TOP + i * LH}" fill="{colour(l)}">{html.escape(l)}</text>')
print("</g></svg>")
