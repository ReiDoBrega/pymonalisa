from __future__ import annotations

import base64
import binascii
import re
import struct
from typing import Optional
from typing import Union

from pymonalisa.exceptions import InvalidLicenseMessage
from pymonalisa.exceptions import UnsupportedLicenseGeneration

_DCID_PATTERN = re.compile(
    r"(?:H[0-9A-Z]+)?DCID-[A-Z0-9]+-[A-Z0-9]+-"
    r"\d{8}-\d{6}-[A-Z0-9]+-\d{10}-[A-Z0-9]+"
)
_GENERATION_BY_B64_LENGTH = {392: 3, 728: 5}
_GENERATION_BY_RAW_LENGTH = {294: 3, 546: 5}
_BLOCK_LENGTHS = {3: (32, 48), 5: (128, 48)}
# Extended generation 3 tickets (for example 354 raw / 472 base64 characters) carry the
# same TLV groups as the canonical 294-byte ticket plus optional per-field descriptors.
# They are recognised structurally: the 14-byte header leads with the generation byte
# (3 or 5), and the primary/AES blocks must have the exact generation 3 lengths.
_EXTENDED_HEADER_LENGTH = 18


class Ticket:
    """Parsed MonaLisa ticket carrying LicenseVersion, DCID, primary block, and AES block."""
    def __init__(self, ticket: Union[str, bytes]):
        """
        Initialize a MonaLisa ticket.

        A ticket is the MonaLisa license message. There is no license challenge
        round-trip: the caller already holds a ticket, and the CDM unwraps it
        locally against a device of the same generation. A ticket carries a header with
        a content identifier, a primary block, and an AES block. On generation 3 the
        primary block is white-box key material; on generation 5 it is wrapped material
        unwrapped with the device state. This class only parses and validates the
        structure; key extraction happens in the CDM.

        The generation is detected structurally. A canonical base64 length of 392
        characters is generation 3 and 728 characters is generation 5, equivalently raw
        lengths of 294 and 546 bytes. The TLV structure is then cross-checked, so a
        right-length blob that is not a ticket is malformed rather than a new
        generation. The header region before the first TLV group is not interpreted
        apart from the DCID search. A DCID matching the standard MonaLisa pattern,
        including an optional prefix such as ``H5``, is exposed as the complete
        raw string through :attr:`dcid`; :meth:`info` returns a complete metadata
        summary.
        Ticket bytes are never echoed in representations or error messages.

        Parameters:
            ticket: The ticket as canonical base64 text or raw bytes. Bytes input is
                first tried as ASCII base64 text of a supported length, and otherwise
                treated as raw ticket bytes.

        Raises:
            TypeError: If the ticket is neither text nor bytes.
            InvalidLicenseMessage: If the ticket text is not canonical base64, or the
                TLV structure or block lengths do not fit the detected generation.
            UnsupportedLicenseGeneration: If the ticket length matches no supported
                generation.
        """
        raw = Ticket.normalize(ticket)
        generation = _GENERATION_BY_RAW_LENGTH.get(len(raw))
        if generation is None:
            generation = Ticket.extended_generation(raw)
        primary_block, aes_block = Ticket.parse_tlv(raw)
        expected_primary, expected_aes = _BLOCK_LENGTHS[generation]
        if len(primary_block) != expected_primary or len(aes_block) != expected_aes:
            raise InvalidLicenseMessage(
                f"Ticket block lengths do not match generation {generation}: "
                f"primary {len(primary_block)} bytes, AES {len(aes_block)} bytes"
            )
        match = _DCID_PATTERN.search(raw.decode("ascii", errors="ignore"))
        self._generation: int = generation
        self._raw: bytes = raw
        self._dcid: Optional[str] = match.group(0) if match is not None else None
        self._primary_block: bytes = primary_block
        self._aes_block: bytes = aes_block

    def __repr__(self) -> str:
        """Return a redacted ticket representation."""
        return f"<Ticket generation={self._generation} dcid={self._dcid!r}>"

    def __str__(self) -> str:
        """Return a human-readable ticket description without secret material."""
        if self._dcid:
            return f"Ticket (generation {self._generation}, dcid {self._dcid})"
        return f"Ticket (generation {self._generation})"

    @classmethod
    def parse(cls, ticket: Union[str, bytes]) -> Ticket:
        """
        Parse a ticket from base64 text or raw bytes.

        Parameters:
            ticket: The ticket as canonical base64 text or raw bytes.

        Raises:
            TypeError: If the ticket is neither text nor bytes.
            InvalidLicenseMessage: If the ticket is malformed.
            UnsupportedLicenseGeneration: If the ticket length matches no supported
                generation.
        """
        return cls(ticket)

    @property
    def license_version(self) -> int:
        """The DRM license version of the ticket, 3 or 5."""
        return self._generation

    @property
    def generation(self) -> int:
        """Alias of license_version."""
        return self._generation

    @property
    def dcid(self) -> Optional[str]:
        """The full raw DCID token from the ticket header, including any H5-style prefix."""
        return self._dcid

    def info(self) -> dict[str, object]:
        """Return a display-friendly summary of ticket header and block metadata."""
        return {
            "license_version": self._generation,
            "length": len(self._raw),
            "dcid": self._dcid,
            "primary_block_length": len(self._primary_block),
            "aes_block_length": len(self._aes_block),
        }

    @property
    def primary_block(self) -> bytes:
        """The primary TLV payload, 32 bytes on generation 3 and 128 on generation 5."""
        return self._primary_block

    @property
    def aes_block(self) -> bytes:
        """The AES TLV payload, 48 bytes on both generations."""
        return self._aes_block

    def dump(self) -> bytes:
        """Dump the ticket as raw bytes."""
        return self._raw

    def dumps(self) -> str:
        """Dump the ticket as canonical base64 text."""
        return base64.b64encode(self._raw).decode("ascii")

    @staticmethod
    def normalize(ticket: Union[str, bytes]) -> bytes:
        """Normalize canonical base64 text or raw bytes into ticket bytes."""
        if isinstance(ticket, str):
            text = ticket.strip()
            raw = Ticket.canonical_b64_raw(text)
            if raw is None:
                raise InvalidLicenseMessage(f"Ticket text is not canonical base64: {len(text)} characters")
            if len(text) not in _GENERATION_BY_B64_LENGTH and len(raw) < _EXTENDED_HEADER_LENGTH:
                raise UnsupportedLicenseGeneration(f"Unsupported ticket generation: {len(text)} base64 characters")
            return raw
        if isinstance(ticket, (bytes, bytearray, memoryview)):
            data = bytes(ticket)
            decoded: Optional[str]
            try:
                decoded = data.strip().decode("ascii")
            except UnicodeDecodeError:
                decoded = None
            if decoded is not None:
                raw = Ticket.canonical_b64_raw(decoded)
                if raw is not None and len(decoded) in _GENERATION_BY_B64_LENGTH:
                    return raw
                if raw is not None and len(data) not in _GENERATION_BY_RAW_LENGTH:
                    if len(raw) < _EXTENDED_HEADER_LENGTH:
                        raise UnsupportedLicenseGeneration(
                            f"Unsupported ticket generation: {len(decoded)} base64 characters"
                        )
                    return raw
            if len(data) in _GENERATION_BY_RAW_LENGTH:
                return data
            if len(data) >= _EXTENDED_HEADER_LENGTH:
                return data
            raise UnsupportedLicenseGeneration(f"Unsupported ticket generation: {len(data)} raw bytes")
        raise TypeError(f"Invalid ticket type: {ticket.__class__.__name__}")

    @staticmethod
    def extended_generation(raw: bytes) -> int:
        """Detect the LicenseVersion of an extended ticket layout."""
        if len(raw) < _EXTENDED_HEADER_LENGTH:
            raise UnsupportedLicenseGeneration(f"Unsupported ticket generation: {len(raw)} raw bytes")
        version = raw[4]
        if version not in _BLOCK_LENGTHS:
            raise UnsupportedLicenseGeneration(f"Unsupported ticket generation: version {version}")
        primary_block, aes_block = Ticket.parse_tlv(raw)
        expected_primary, expected_aes = _BLOCK_LENGTHS[version]
        if len(primary_block) != expected_primary or len(aes_block) != expected_aes:
            raise InvalidLicenseMessage(
                f"Ticket block lengths do not match generation {version}: "
                f"primary {len(primary_block)} bytes, AES {len(aes_block)} bytes"
            )
        return version

    @staticmethod
    def canonical_b64_raw(text: str) -> Optional[bytes]:
        """Decode canonical base64 and reject non-canonical text."""
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            return None
        if base64.b64encode(raw).decode("ascii") != text:
            return None
        return raw

    @staticmethod
    def parse_tlv(raw: bytes) -> tuple[bytes, bytes]:
        """Extract the primary and AES TLV blocks from a ticket."""
        if len(raw) < 8:
            raise InvalidLicenseMessage(f"Ticket is too short: {len(raw)} bytes")
        try:
            start = raw.find(b"\x03\x02", 4 + struct.unpack_from(">I", raw, 0)[0])
            if start < 0:
                raise InvalidLicenseMessage("Ticket primary group was not found")
            total1 = struct.unpack_from(">H", raw, start + 2)[0]
            if start + 7 > len(raw) or raw[start + 4] != 0x40:
                raise InvalidLicenseMessage("Ticket primary field tag is invalid")
            size1 = min(total1 - 3, struct.unpack_from(">H", raw, start + 5)[0])
            if size1 < 0 or start + 7 + size1 > len(raw):
                raise InvalidLicenseMessage("Ticket primary field is truncated")
            primary_block = raw[start + 7 : start + 7 + size1]
            second = start + 4 + total1
            if raw[second : second + 2] != b"\x03\x03":
                raise InvalidLicenseMessage("Ticket AES group was not found")
            total2 = struct.unpack_from(">H", raw, second + 2)[0]
            if second + 4 + total2 > len(raw):
                raise InvalidLicenseMessage("Ticket AES group is truncated")
            if second + 7 > len(raw) or raw[second + 4] != 0x01:
                raise InvalidLicenseMessage("Ticket AES field tag is invalid")
            size2 = min(total2 - 3, struct.unpack_from(">H", raw, second + 5)[0])
            if size2 < 0 or second + 7 + size2 > len(raw):
                raise InvalidLicenseMessage("Ticket AES field is truncated")
            return primary_block, raw[second + 7 : second + 7 + size2]
        except (struct.error, IndexError) as e:
            raise InvalidLicenseMessage("Ticket TLV structure is invalid") from e


__all__ = ("Ticket",)
