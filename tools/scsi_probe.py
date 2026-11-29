#!/usr/bin/env python3
"""Compatibility wrapper for `anchuan-ctl probe`."""

from __future__ import annotations

import sys

from anchuan_sccii.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["probe", *sys.argv[1:]]))
