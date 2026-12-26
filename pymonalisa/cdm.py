"""MonaLisa CDM for LicenseVersion 3 and LicenseVersion 5 devices.

Each :class:`Cdm` instance wraps exactly one device, and that device belongs to
one LicenseVersion. There is no single combined device supporting both
LicenseVersions: a LicenseVersion 3 ticket paired with a version 5 device (or
the reverse) is rejected during license parsing. The CDM keeps the MonaLisa ticket flow local and offline: tickets are
already issued by the caller, so there is no challenge round trip and no network
request in this module.
"""

from __future__ import annotations

import logging
from typing import Optional, Union

from pymonalisa.device import Device
from pymonalisa.key import Key
from pymonalisa.session import Session
from pymonalisa.ticket import Ticket
from pymonalisa.exceptions import (
    CryptoError,
    GenerationMismatch,
    InvalidDevice,
    InvalidLicenseMessage,
    InvalidSession,
    NoKeysLoaded,
    TooManySessions,
)


class Cdm:
    """Unwrap MonaLisa LicenseVersion 3 or LicenseVersion 5 tickets locally.

    A CDM owns one :class:`~pymonalisa.device.Device` and creates short-lived
    sessions for license parsing. MonaLisa does not use a network license server
    exchange in this implementation: the caller supplies a raw ticket string (or
    raw ticket bytes), :meth:`parse_license` validates that the ticket generation
    matches the device, and the extracted content key is stored in the session.
    The extraction path is selected by generation:

    * LicenseVersion 5 uses the device RSA modulus ``n`` and collapsed exponent
      ``d = d1 * (t0 + d2)`` to unwrap the 128-byte primary block, then AES-CBC
      decrypts the 48-byte AES block to recover the key and KID.
    * LicenseVersion 3 uses the device 48-byte keystream mask to transform the
      32-byte primary block after AES-CBC decrypting it with the 48-byte AES
      block, validating the outer and inner CRC16 values.

    The CDM itself is not thread-safe; callers that share one instance across
    threads must serialize access. Sessions are identified by random 16-byte
    identifiers, hold at most the ticket and its keys, and are removed with
    :meth:`close`.
    """

    MAX_NUM_OF_SESSIONS: int = 16

    def __init__(self, device: Device):
        """
        Create a CDM backed by one LicenseVersion 3 or LicenseVersion 5 device.

        Parameters:
            device: A loaded :class:`~pymonalisa.device.Device`. The device keeps
                its own LicenseVersion and crypto material; this CDM never mixes
                v3 and v5 state.

        Raises:
            InvalidDevice: If ``device`` is not a :class:`Device` instance.
        """
        if not isinstance(device, Device):
            raise InvalidDevice(f"Invalid device type: {device.__class__.__name__}")
        self._device = device
        self._sessions: dict[bytes, Session] = {}
        self._session_counter = 0

    def __repr__(self) -> str:
        """Return a compact representation with the real device level and session count."""
        return f"<Cdm security_level={self.security_level} device_type={self.device_type} sessions={len(self._sessions)}>"

    def __str__(self) -> str:
        """Return a human-readable CDM description with the real device profile."""
        return f"Cdm ({self.device_type}, {self.security_level}, {len(self._sessions)} open sessions)"

    @classmethod
    def from_device(cls, device: Device) -> "Cdm":
        """
        Create a CDM from a loaded Device instance.

        Parameters:
            device: The already loaded device to bind to the new CDM.

        Returns:
            A new :class:`Cdm` using the same device.
        """
        return cls(device)

    @property
    def device(self) -> Device:
        """Return the device backing this CDM."""
        return self._device

    @property
    def device_type(self) -> str:
        """Return the device profile label from the backing device (android-tv/android-phone)."""
        return self._device.device_type

    @property
    def security_level(self) -> str:
        """Return the backing device LicenseVersion label, ``v3`` or ``v5``."""
        return self._device.security_level

    def open(self) -> bytes:
        """
        Open a new CDM session and return its random 16-byte identifier.

        A session starts empty. The caller passes its identifier to
        :meth:`parse_license`, :meth:`get_license_challenge`, :meth:`get_keys`,
        and :meth:`close`.

        Raises:
            TooManySessions: If :attr:`MAX_NUM_OF_SESSIONS` sessions are open.
        """
        if len(self._sessions) >= self.MAX_NUM_OF_SESSIONS:
            logging.getLogger(__name__).warning("Too many sessions are open, maximum is %d", self.MAX_NUM_OF_SESSIONS)
            raise TooManySessions(f"Too many sessions are open, maximum is {self.MAX_NUM_OF_SESSIONS}")
        self._session_counter += 1
        session = Session(self._session_counter)
        while session.id in self._sessions:
            session = Session(self._session_counter)
        self._sessions[session.id] = session
        return session.id

    def close(self, session_id: bytes) -> None:
        """
        Close a session and release its ticket and keys.

        Parameters:
            session_id: Identifier returned by :meth:`open`.

        Raises:
            InvalidSession: If no open session has that identifier.
        """
        session = self.resolve_session(session_id)
        del self._sessions[session.id]

    def resolve_session(self, session_id: bytes) -> Session:
        """
        Look up an open session by identifier.

        Parameters:
            session_id: Identifier returned by :meth:`open`; bytes-like values
                are normalized to bytes before lookup.

        Returns:
            The matching :class:`~pymonalisa.session.Session`.

        Raises:
            InvalidSession: If the identifier is invalid or no longer open.
        """
        if isinstance(session_id, (bytearray, memoryview)):
            session_id = bytes(session_id)
        if not isinstance(session_id, bytes) or session_id not in self._sessions:
            logging.getLogger(__name__).warning("No session is open with the specified identifier")
            raise InvalidSession("No session is open with the specified identifier")
        return self._sessions[session_id]

    def get_license_challenge(self, session_id: bytes, ticket: Union[str, bytes, Ticket]) -> bytes:
        """
        Validate and normalize a ticket for a session.

        MonaLisa has no network license challenge. This method exists for
        compatibility with a CDM-style flow: it parses the ticket, stores it on
        the session, clears any old keys, and returns the raw ticket bytes.

        Parameters:
            session_id: Identifier returned by :meth:`open`.
            ticket: Raw ticket string, raw bytes, or an existing :class:`Ticket`.

        Returns:
            The normalized raw ticket bytes.

        Raises:
            InvalidSession: If the session is not open.
            InvalidLicenseMessage: If the ticket is malformed.
            UnsupportedLicenseGeneration: If the ticket generation is unsupported.
        """
        session = self.resolve_session(session_id)
        ticket_obj = ticket if isinstance(ticket, Ticket) else Ticket(ticket)
        session.ticket = ticket_obj
        session.keys = []
        return ticket_obj.dump()

    def parse_license(self, session_id: bytes, ticket: Union[str, bytes, Ticket]) -> None:
        """
        Unwrap a ticket into the session content key and KID.

        The ticket generation must match the device LicenseVersion. On success
        the session stores one ``CONTENT`` key whose ``key`` is the extracted
        content key and whose ``kid``/``iv`` hold the ticket's second 16-byte
        block (the MonaLisa KID), not the DCID-derived structural key id.

        Parameters:
            session_id: Identifier returned by :meth:`open`.
            ticket: Raw ticket string, raw bytes, or an existing :class:`Ticket`.

        Raises:
            InvalidSession: If the session is not open.
            GenerationMismatch: If the ticket LicenseVersion differs from the
                device LicenseVersion.
            InvalidLicenseMessage: If the ticket cannot be unwrapped or has
                invalid padding, RSA range, or CRC values.
        """
        session = self.resolve_session(session_id)
        ticket_obj = ticket if isinstance(ticket, Ticket) else Ticket(ticket)
        if ticket_obj.license_version != self._device.license_version:
            raise GenerationMismatch(
                f"Ticket LicenseVersion {ticket_obj.license_version} does not match device LicenseVersion {self._device.license_version}"
            )
        try:
            key, iv = self.monalisa(ticket_obj)
        except CryptoError as exc:
            logging.getLogger(__name__).warning("Ticket extraction failed for generation %d", ticket_obj.generation)
            raise InvalidLicenseMessage(f"Ticket extraction failed for generation {ticket_obj.generation}") from exc
        session.ticket = ticket_obj
        session.keys = [Key(type=Key.Types.CONTENT, kid=iv, key=key, iv=iv)]

    def get_keys(self, session_id: bytes, type_: Optional[Key.Types] = None) -> list[Key]:
        """
        Return keys loaded in a session, optionally filtered by key type.

        Parameters:
            session_id: Identifier returned by :meth:`open`.
            type_: Optional :class:`Key.Types` filter; ``None`` returns all keys.

        Raises:
            InvalidSession: If the session is not open.
            InvalidLicenseMessage: If the supplied filter is not a Key.Types.
            NoKeysLoaded: If :meth:`parse_license` has not loaded keys yet.
        """
        session = self.resolve_session(session_id)
        if type_ is not None and not isinstance(type_, Key.Types):
            raise InvalidLicenseMessage(f"Invalid key type filter: {type_}")
        if not session.keys:
            logging.getLogger(__name__).warning("No keys loaded for session %d", session.number)
            raise NoKeysLoaded("No license was parsed for this session; no keys are available")
        if type_ is None:
            return list(session.keys)
        return [key for key in session.keys if key.type is type_]

    def monalisa(self, ticket: Ticket) -> tuple[bytes, bytes]:
        """
        Dispatch ticket extraction according to the ticket LicenseVersion.

        Parameters:
            ticket: Parsed :class:`Ticket` with a supported generation.

        Returns:
            ``(key, kid)`` as two 16-byte values.

        Raises:
            InvalidLicenseMessage: If the generation is not 3 or 5.
        """
        if ticket.license_version == 5:
            return self.MonalisaV5(ticket)
        if ticket.license_version == 3:
            return self.MonalisaV3(ticket)
        raise InvalidLicenseMessage(f"Unsupported ticket generation: {ticket.generation}")

    def MonalisaV5(self, ticket: Ticket) -> tuple[bytes, bytes]:
        """
        Unwrap a LicenseVersion 5 ticket with compact ``n`` and collapsed exponent ``d``.

        The 128-byte primary block is treated as a big-endian RSA integer and
        raised to ``d`` modulo ``n``. The resulting block must carry PKCS#1 v1.5
        type-2 padding and a 32-byte payload. That payload is the AES-CBC key for
        the 48-byte AES block with a zero IV. After PKCS#7 unpadding, the first
        16 bytes XOR ``0x30`` become the content key and the next 16 bytes become
        the KID.

        Parameters:
            ticket: Parsed LicenseVersion 5 ticket.

        Returns:
            ``(key, kid)`` as two 16-byte values.

        Raises:
            InvalidLicenseMessage: If the RSA representative is out of range,
                the PKCS#1 padding is invalid, or the decrypted payload is short.
            CryptoError: If AES/PKCS#7 processing fails.
        """
        modulus = self._device.modulus
        ciphertext = int.from_bytes(ticket.primary_block, "big")
        if ciphertext >= modulus:
            raise InvalidLicenseMessage("Ciphertext representative is out of range")
        message = pow(ciphertext, self._device.exponent, modulus).to_bytes(128, "big")
        if message[:2] != b"\x00\x02":
            raise InvalidLicenseMessage("Invalid PKCS#1 v1.5 header")
        separator = message.find(b"\x00", 2)
        if separator < 10:
            raise InvalidLicenseMessage("Invalid PKCS#1 v1.5 padding")
        payload = message[separator + 1 :]
        if len(payload) != 32:
            raise InvalidLicenseMessage(f"Invalid RSA payload length, expected 32 bytes, got {len(payload)}")
        plain = Cdm.pkcs7_unpad(Cdm.aes_cbc_decrypt(payload, bytes(16), ticket.aes_block))
        if len(plain) < 32:
            raise InvalidLicenseMessage(f"Generation 5 plaintext is too short: {len(plain)} bytes")
        key = bytes(byte ^ 0x30 for byte in plain[:16])
        return key, bytes(plain[16:32])

    def MonalisaV3(self, ticket: Ticket) -> tuple[bytes, bytes]:
        """
        Unwrap a LicenseVersion 3 ticket with the compact keystream mask.

        The 32-byte primary block is AES-CBC decrypted with a zero key and the
        48-byte AES block as IV, then PKCS#7 unpadded and checked with the outer
        CRC16. The body is XORed with the device mask, and the transformed body
        is checked with the inner CRC16 before returning key and KID.

        Parameters:
            ticket: Parsed LicenseVersion 3 ticket.

        Returns:
            ``(key, kid)`` as two 16-byte values.

        Raises:
            InvalidLicenseMessage: If the ticket is too short, the mask is too
                small for the body, or either CRC16 mismatch fails.
            CryptoError: If AES/PKCS#7 processing fails.
        """
        plain = Cdm.pkcs7_unpad(Cdm.aes_cbc_decrypt(ticket.primary_block, b"0" * 16, ticket.aes_block))
        if len(plain) < 34:
            raise InvalidLicenseMessage(f"Generation 3 plaintext is too short: {len(plain)} bytes")
        body, trailer = plain[:-2], plain[-2:]
        if Cdm.crc16(body) != int.from_bytes(trailer, "little"):
            raise InvalidLicenseMessage("Generation 3 outer CRC mismatch")
        if len(body) > len(self._device.mask):
            raise InvalidLicenseMessage(
                f"Generation 3 ticket needs {len(body)} mask bytes, device carries {len(self._device.mask)}"
            )
        out = bytes(a ^ b for a, b in zip(body, self._device.mask))
        if len(out) < 34:
            raise InvalidLicenseMessage("Generation 3 transform output is too short")
        if Cdm.crc16(out[:-2]) != int.from_bytes(out[-2:], "little"):
            raise InvalidLicenseMessage("Generation 3 inner CRC mismatch")
        return out[:16], out[16:32]

    @staticmethod
    def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        """Decrypt AES-CBC data in pure Python without external crypto dependencies."""
        if len(key) not in (16, 24, 32):
            raise CryptoError(f"Invalid AES key length, expected 16, 24, or 32 bytes, got {len(key)}")
        if len(iv) != 16:
            raise CryptoError(f"Invalid AES-CBC IV length, expected 16 bytes, got {len(iv)}")
        if not data or len(data) % 16:
            raise CryptoError(f"Invalid AES-CBC data length, expected a non-zero multiple of 16, got {len(data)}")
        sbox, inverse_sbox = Cdm.build_sboxes()
        round_keys = Cdm.expand_key(key, sbox)
        out = bytearray()
        previous = iv
        for offset in range(0, len(data), 16):
            block = data[offset : offset + 16]
            decrypted = Cdm.decrypt_block(inverse_sbox, round_keys, block)
            out += bytes(a ^ b for a, b in zip(decrypted, previous))
            previous = block
        return bytes(out)

    @staticmethod
    def expand_key(key: bytes, sbox: bytes) -> list[bytes]:
        """Expand an AES key into round keys."""
        rcon = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
        words = [list(key[index : index + 4]) for index in range(0, len(key), 4)]
        key_words = len(words)
        rounds = key_words + 6
        for index in range(key_words, 4 * (rounds + 1)):
            temp = list(words[index - 1])
            if index % key_words == 0:
                temp = [
                    sbox[temp[1]] ^ rcon[index // key_words - 1],
                    sbox[temp[2]],
                    sbox[temp[3]],
                    sbox[temp[0]],
                ]
            elif key_words > 6 and index % key_words == 4:
                temp = [sbox[byte] for byte in temp]
            words.append([words[index - key_words][j] ^ temp[j] for j in range(4)])
        round_keys: list[bytes] = []
        for round_index in range(rounds + 1):
            round_key = bytearray()
            for word in words[4 * round_index : 4 * round_index + 4]:
                round_key.extend(word)
            round_keys.append(bytes(round_key))
        return round_keys

    @staticmethod
    def decrypt_block(inverse_sbox: bytes, round_keys: list[bytes], block: bytes) -> bytes:
        """Decrypt one 16-byte AES block using the expanded round keys."""
        state = [a ^ b for a, b in zip(block, round_keys[-1])]
        for round_index in range(len(round_keys) - 2, 0, -1):
            state = [inverse_sbox[state[row + 4 * ((column - row) % 4)]] for column in range(4) for row in range(4)]
            state = [a ^ b for a, b in zip(state, round_keys[round_index])]
            mixed: list[int] = []
            for column in range(4):
                a0, a1, a2, a3 = state[4 * column : 4 * column + 4]
                mixed += [
                    Cdm.gf_mul(a0, 14) ^ Cdm.gf_mul(a1, 11) ^ Cdm.gf_mul(a2, 13) ^ Cdm.gf_mul(a3, 9),
                    Cdm.gf_mul(a0, 9) ^ Cdm.gf_mul(a1, 14) ^ Cdm.gf_mul(a2, 11) ^ Cdm.gf_mul(a3, 13),
                    Cdm.gf_mul(a0, 13) ^ Cdm.gf_mul(a1, 9) ^ Cdm.gf_mul(a2, 14) ^ Cdm.gf_mul(a3, 11),
                    Cdm.gf_mul(a0, 11) ^ Cdm.gf_mul(a1, 13) ^ Cdm.gf_mul(a2, 9) ^ Cdm.gf_mul(a3, 14),
                ]
            state = mixed
        state = [inverse_sbox[state[row + 4 * ((column - row) % 4)]] for column in range(4) for row in range(4)]
        return bytes(a ^ b for a, b in zip(state, round_keys[0]))

    @staticmethod
    def build_sboxes() -> tuple[bytes, bytes]:
        """Build the AES forward and inverse substitution boxes."""
        sbox = bytearray(256)
        inverse_sbox = bytearray(256)
        for value in range(256):
            inverse = 0
            if value != 0:
                inverse = 1
                base = value
                exponent = 254
                while exponent:
                    if exponent & 1:
                        inverse = Cdm.gf_mul(inverse, base)
                    base = Cdm.gf_mul(base, base)
                    exponent >>= 1
            substituted = inverse
            for shift in (1, 2, 3, 4):
                substituted ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
            substituted = (substituted ^ 0x63) & 0xFF
            sbox[value] = substituted
            inverse_sbox[substituted] = value
        return bytes(sbox), bytes(inverse_sbox)

    @staticmethod
    def gf_mul(a: int, b: int) -> int:
        """Multiply two bytes in the AES GF(2^8) field."""
        result = 0
        while b:
            if b & 1:
                result ^= a
            a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF
            b >>= 1
        return result

    @staticmethod
    def pkcs7_unpad(data: bytes) -> bytes:
        """
        Validate and remove PKCS#7 padding.

        Parameters:
            data: Padded data whose length is a non-zero multiple of 16 bytes.

        Returns:
            The original unpadded bytes.

        Raises:
            CryptoError: If the length or padding bytes are invalid.
        """
        if not data or len(data) % 16:
            raise CryptoError(f"Invalid padded data length, expected a non-zero multiple of 16, got {len(data)}")
        pad_length = data[-1]
        if pad_length < 1 or pad_length > 16 or pad_length > len(data):
            raise CryptoError("Invalid PKCS#7 padding")
        if data[-pad_length:] != bytes([pad_length]) * pad_length:
            raise CryptoError("Invalid PKCS#7 padding")
        return data[:-pad_length]

    @staticmethod
    def crc16(data: bytes) -> int:
        """
        Calculate the CRC16/CCITT checksum used by LicenseVersion 3 tickets.

        Parameters:
            data: Bytes to checksum.

        Returns:
            The 16-bit CRC as an integer.
        """
        crc = 0xFFFF
        for byte in data:
            crc ^= byte << 8
            for _ in range(8):
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
        return crc


__all__ = ("Cdm",)
