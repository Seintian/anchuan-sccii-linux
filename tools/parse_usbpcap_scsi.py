#!/usr/bin/env python3
"""Compatibility wrapper for `anchuan-ctl parse-capture`."""

from __future__ import annotations

import sys

from anchuan_sccii.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["parse-capture", *sys.argv[1:]]))
