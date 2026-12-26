"""Lightweight CDM session record holding ticket and extracted keys."""

from __future__ import annotations

import os
from typing import Optional

from pymonalisa.key import Key
from pymonalisa.ticket import Ticket


class Session:
    """Open CDM session state."""
    def __init__(self, number: int):
        """Create a session with a random identifier and empty key list."""
        self.number: int = number
        self.id: bytes = os.urandom(16)
        self.ticket: Optional[Ticket] = None
        self.keys: list[Key] = []


__all__ = ("Session",)
