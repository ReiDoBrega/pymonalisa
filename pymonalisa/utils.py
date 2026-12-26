"""Utility helpers."""

from __future__ import annotations


class Utils:
    """Small conversion helpers."""

    @staticmethod
    def bytes_to_int(data: bytes) -> int:
        """Convert big-endian bytes to an integer."""
        return int.from_bytes(data, "big")


__all__ = ("Utils",)
