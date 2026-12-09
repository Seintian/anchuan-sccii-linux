"""Command-line interface (`anchuan-ctl`) for Anchuan SCCII USB Key diagnostics and protocol tools."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from anchuan_sccii.cli.common import _open_transport, _parse_timeout_ms, _parse_usb_hex_id, _read_secret
from anchuan_sccii.cli.parser import build_parser
from anchuan_sccii.cli.spec import PROTOCOL_SPEC_SUMMARY
from anchuan_sccii.exceptions import AnchuanError


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except AnchuanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"OS Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1


__all__ = [
    "PROTOCOL_SPEC_SUMMARY",
    "_open_transport",
    "_parse_timeout_ms",
    "_parse_usb_hex_id",
    "_read_secret",
    "build_parser",
    "main",
]
