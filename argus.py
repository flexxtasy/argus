#!/usr/bin/env python3
"""Argus — a tiny from-scratch agent harness. Thin launcher; logic in arguslib/."""
import sys

from arguslib.agent import main


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n(interrupted)")
        sys.exit(130)
