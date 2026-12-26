"""Content key model returned by the CDM license parser."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pymonalisa.exceptions import InvalidKey


class Key:
    """Content key object with type, KID, key bytes, and optional IV."""
    class Types(Enum):
        """Supported key type enum."""
        CONTENT = "CONTENT"

        def __str__(self) -> str:
            """Return the key type name."""
            return self.name

    def __init__(self, type: Types, kid: bytes, key: bytes, iv: Optional[bytes] = None):
        """
        Initialize a content key.

        Parameters:
            type: The type of the key.
            kid: The 16-byte key identifier.
            key: The 16-byte content key.
            iv: The 16-byte initialization vector, if the license provided one.

        Raises:
            InvalidKey: If the type is not a key type, or the KID, key, or IV is not 16 bytes.
        """
        if not isinstance(type, Key.Types):
            raise InvalidKey(f"Invalid key type: {type}")
        if not isinstance(kid, (bytes, bytearray, memoryview)):
            raise InvalidKey(f"Invalid KID type: {kid.__class__.__name__}")
        if len(kid) != 16:
            raise InvalidKey(f"Invalid KID length, expected 16 bytes, got {len(kid)}")
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise InvalidKey(f"Invalid key type: {key.__class__.__name__}")
        if len(key) != 16:
            raise InvalidKey(f"Invalid key length, expected 16 bytes, got {len(key)}")
        if iv is not None and not isinstance(iv, (bytes, bytearray, memoryview)):
            raise InvalidKey(f"Invalid IV type: {iv.__class__.__name__}")
        if iv is not None and len(iv) != 16:
            raise InvalidKey(f"Invalid IV length, expected 16 bytes, got {len(iv)}")
        self._type: Key.Types = type
        self._kid: bytes = bytes(kid)
        self._key: bytes = bytes(key)
        self._iv: Optional[bytes] = bytes(iv) if iv is not None else None

    def __repr__(self) -> str:
        """Return a redacted key representation."""
        iv = "<redacted>" if self._iv is not None else None
        return f"<Key type={self._type.name} kid={self._kid.hex()} key=<redacted> iv={iv}>"

    @property
    def type(self) -> Types:
        """The type of the key."""
        return self._type

    @property
    def kid(self) -> bytes:
        """The 16-byte key identifier."""
        return self._kid

    @property
    def key(self) -> bytes:
        """The 16-byte content key."""
        return self._key

    @property
    def iv(self) -> Optional[bytes]:
        """The 16-byte initialization vector, if the license provided one."""
        return self._iv

    def dump(self) -> dict[str, Optional[str]]:
        """Dump the key as a dictionary of hexadecimal strings."""
        return {
            "type": self._type.name,
            "kid": self._kid.hex(),
            "key": self._key.hex(),
            "iv": self._iv.hex() if self._iv is not None else None,
        }


__all__ = ("Key",)
