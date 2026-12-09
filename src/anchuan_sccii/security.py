"""Security primitives: constant-time comparison and best-effort memory zeroization."""

from __future__ import annotations

import ctypes
import hmac
from types import TracebackType


def constant_time_equals(a: bytes | str, b: bytes | str) -> bool:
    """Compare two secrets in constant time using `hmac.compare_digest`."""
    if isinstance(a, str) and isinstance(b, str):
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    if isinstance(a, bytes) and isinstance(b, bytes):
        return hmac.compare_digest(a, b)
    raise TypeError("constant_time_equals requires both arguments to be str or both bytes.")


def wipe_bytearray(buf: bytearray) -> None:
    """Overwrite a mutable `bytearray` with zeros in-place (best-effort CPython zeroization)."""
    length = len(buf)
    if length == 0:
        return
    raw_buf = (ctypes.c_char * length).from_buffer(buf)
    ctypes.memset(ctypes.addressof(raw_buf), 0, length)


def wipe_ctypes_buffer(buf: ctypes.Array[ctypes.c_char] | None) -> None:
    """Overwrite an unmanaged ctypes char buffer with zeros in-place."""
    if buf is None:
        return
    size = ctypes.sizeof(buf)
    if size > 0:
        ctypes.memset(ctypes.addressof(buf), 0, size)


class SecureBuffer:
    """Context manager wrapping a mutable `bytearray` that is zeroized on exit."""

    __slots__ = ("_buf",)

    def __init__(self, initial: bytes | bytearray) -> None:
        self._buf = bytearray(initial)

    @property
    def data(self) -> bytearray:
        """Direct access to the underlying mutable secret buffer."""
        return self._buf

    def to_bytes(self) -> bytes:
        """Return an immutable snapshot of the current buffer contents."""
        return bytes(self._buf)

    def wipe(self) -> None:
        """Explicitly zeroize the underlying buffer in-place."""
        wipe_bytearray(self._buf)

    def __enter__(self) -> SecureBuffer:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.wipe()


__all__ = [
    "SecureBuffer",
    "constant_time_equals",
    "wipe_bytearray",
    "wipe_ctypes_buffer",
]
