"""Compact MonaLisa device files (.mld) for separate LicenseVersion 3 and 5 devices.

There is one binary container per LicenseVersion. No JSON is used, and a file
never mixes v3 and v5 crypto state. All integers are big-endian.

MLD5 (LicenseVersion 5)
    magic      4 bytes  b"MLD5"
    version    1 byte   5
    n length   2 bytes  uint16 big-endian
    n          N bytes  RSA modulus
    d length   2 bytes  uint16 big-endian
    d          D bytes  collapsed exponent d1 * (t0 + d2)
    meta len   2 bytes  uint16 big-endian
    meta       K bytes  TLV metadata
    crc32      4 bytes  CRC32 of all preceding bytes

MLD3 (LicenseVersion 3)
    magic      4 bytes  b"MLD3"
    version    1 byte   5
    payload len 2 bytes uint16 big-endian
    payload    P bytes  uint16 meta_len + meta TLV + mask bytes
    crc32      4 bytes  CRC32 of all preceding bytes

The metadata TLV is ``uint16 count`` followed by repeated
``uint16 name_len, name UTF-8, uint32 value_len, value UTF-8`` entries. It keeps
readable device-blob style fields (architecture_name, company_name, model_name,
build_info, device_name, product_name, monalisa_drm_version, apk_version,
package_name) while sensitive identity values stay only in the filename hash.

Only ``n``/``d`` (v5) or ``mask`` (v3) are required to unwrap a ticket; metadata
is descriptive and profile metadata is filled automatically at creation time.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path
from typing import Any, Optional, Union

from pymonalisa.exceptions import InvalidDevice
from pymonalisa.exceptions import InvalidMldError
from pymonalisa.exceptions import UnsupportedMldError

MAGIC_V5 = b"MLD5"
MAGIC_V3 = b"MLD3"
VERSION = 5
DEFAULT_IDENTITY = {
    3: {
        "k_uid": "fddfc2bf81026f025b5c1371f19da012",
        "ccsn": "c665dfa2f8cdabf239867216ac758a8a",
        "k_ver": "7.3.6",
        "src": "02022001010037000000",
        "agent_type": "366",
    },
    5: {
        "k_uid": "fddfc2bf81026f025b5c1371f19da012",
        "ccsn": "0292f8d3e8b9b046fa7ac35a47d0288c",
        "k_ver": "10.7.0",
        "src": "04022001010037000000",
        "agent_type": "446",
    },
}

DEFAULT_METADATA = {
    3: {
        "architecture_name": "arm64-v8a",
        "company_name": "monalisa",
        "model_name": "android-tv",
        "build_info": "3.0.6",
        "device_name": "android-tv",
        "product_name": "android-tv",
        "monalisa_drm_version": "3.0.6",
        "apk_version": "3.0.6",
        "package_name": "",
    },
    5: {
        "architecture_name": "arm64-v8a",
        "company_name": "monalisa",
        "model_name": "android-tv",
        "build_info": "10.11.6",
        "device_name": "android-tv",
        "product_name": "android-tv",
        "monalisa_drm_version": "5.2.8",
        "apk_version": "10.11.6",
        "package_name": "com.monalisa.android.tv",
    },
}


class DeviceFormat:
    """Binary codec and metadata TLV helpers for ``MLD5`` and ``MLD3`` files.

    This class owns the low-level wire layout: parsing and building the device
    containers, validating masks and integers, encoding metadata TLV tables, and
    generating the automatic filename. :class:`Device` wraps these helpers with a
    stateful object that exposes either v5 RSA fields or a v3 mask depending on
    the LicenseVersion.
    """

    @staticmethod
    def check_mask(mask: Any) -> bytes:
        """Validate and return the raw v3 keystream mask bytes."""
        if not isinstance(mask, (bytes, bytearray, memoryview)):
            raise InvalidDevice("v3 mask must be bytes")
        raw = bytes(mask)
        if len(raw) < 32 or len(raw) > 256 or len(raw) % 16:
            raise InvalidDevice("v3 mask must be 32..256 bytes and a multiple of 16")
        return raw

    @staticmethod
    def check_int(value: Any, name: str) -> int:
        """Validate a positive integer field."""
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise InvalidDevice(f"{name} must be a positive integer")
        return value

    @staticmethod
    def bigint_bytes(value: Any, name: str) -> bytes:
        """Convert a positive integer or MonaLisa bigint buffer into big-endian bytes."""
        if isinstance(value, (bytes, bytearray, memoryview)):
            raw = bytes(value)
            if len(raw) >= 5 and raw[0:1] == b"+":
                length = struct.unpack_from("<I", raw, 1)[0]
                if len(raw) < 5 + length:
                    raise InvalidDevice(f"{name} state buffer is truncated")
                value = int.from_bytes(raw[5 : 5 + length], "big")
        number = DeviceFormat.check_int(value, name)
        return number.to_bytes((number.bit_length() + 7) // 8 or 1, "big")

    @staticmethod
    def derive_from_state(state: dict[Any, Any]) -> tuple[int, int]:
        """
        Collapse the four v5 state values into modulus ``n`` and exponent ``d``.

        The APK state exposes ``n``, ``t0``, ``d1`` and ``d2`` as MonaLisa bigint
        buffers (``b'+'`` followed by a little-endian uint32 length and big-endian
        magnitude). Only these four values are required to reconstruct the v5
        unwrap key: ``d = d1 * (t0 + d2)``.

        Parameters:
            state: Mapping keyed by bytes (optionally with trailing NUL) or
                strings containing the four bigint buffers.

        Returns:
            ``(n, d)`` as Python integers.

        Raises:
            InvalidDevice: If a state value is missing, malformed, or invalid.
        """
        def read(name: bytes) -> int:
            raw = state.get(name + b"\x00", state.get(name))
            if raw is None:
                raise InvalidDevice(f"v5 state is missing {name.decode('ascii')}")
            if not isinstance(raw, (bytes, bytearray, memoryview)):
                raise InvalidDevice("v5 state value must be bytes")
            data = bytes(raw)
            if len(data) < 5 or data[0:1] != b"+":
                raise InvalidDevice("v5 state value is not a positive bigint buffer")
            length = struct.unpack_from("<I", data, 1)[0]
            if len(data) < 5 + length:
                raise InvalidDevice("v5 state bigint is truncated")
            return int.from_bytes(data[5 : 5 + length], "big")

        n = read(b"n")
        t0 = read(b"t0")
        d2 = read(b"d2")
        d1 = read(b"d1")
        return n, d1 * (t0 + d2)

    @staticmethod
    def pack_metadata(metadata: Optional[dict[str, Any]]) -> bytes:
        """
        Encode metadata as a binary length-prefixed TLV table.

        Parameters:
            metadata: Optional mapping of field names to values; values are
                converted to strings and encoded as UTF-8.

        Returns:
            The TLV payload without an outer length prefix.

        Raises:
            InvalidDevice: If a key or value exceeds the TLV size limits.
        """
        items = [(str(key), str(value)) for key, value in dict(metadata or {}).items()]
        body = bytearray(struct.pack(">H", len(items)))
        for key, value in items:
            key_bytes = key.encode("utf-8")
            value_bytes = value.encode("utf-8")
            if len(key_bytes) > 65535 or len(value_bytes) > 4294967295:
                raise InvalidDevice("Metadata field is too large")
            body += struct.pack(">H", len(key_bytes)) + key_bytes
            body += struct.pack(">I", len(value_bytes)) + value_bytes
        return bytes(body)

    @staticmethod
    def unpack_metadata(data: bytes) -> dict[str, str]:
        """
        Decode a binary metadata TLV table.

        Parameters:
            data: Exact TLV payload bytes without outer container framing.

        Returns:
            A dictionary of UTF-8 field names to UTF-8 string values.

        Raises:
            InvalidMldError: If any entry is truncated or trailing bytes remain.
        """
        if len(data) < 2:
            raise InvalidMldError("Metadata TLV is truncated")
        raw = data
        pos = 0
        count = struct.unpack_from(">H", raw, pos)[0]
        pos += 2
        result: dict[str, str] = {}
        for _ in range(count):
            if pos + 2 > len(raw):
                raise InvalidMldError("Metadata TLV key length is truncated")
            key_len = struct.unpack_from(">H", raw, pos)[0]
            pos += 2
            if pos + key_len + 4 > len(raw):
                raise InvalidMldError("Metadata TLV key is truncated")
            key = raw[pos : pos + key_len].decode("utf-8")
            pos += key_len
            value_len = struct.unpack_from(">I", raw, pos)[0]
            pos += 4
            if pos + value_len > len(raw):
                raise InvalidMldError("Metadata TLV value is truncated")
            value = raw[pos : pos + value_len].decode("utf-8")
            pos += value_len
            result[key] = value
        if pos != len(raw):
            raise InvalidMldError("Metadata TLV has trailing bytes")
        return result

    @staticmethod
    def check_crc(blob: bytes) -> None:
        """Verify the trailing CRC32 checksum of a device blob."""
        if len(blob) < 4:
            raise InvalidMldError("Device blob is truncated")
        expected = struct.unpack_from(">I", blob, len(blob) - 4)[0]
        if expected != (zlib.crc32(blob[:-4]) & 0xFFFFFFFF):
            raise InvalidMldError("Device checksum mismatch")

    @staticmethod
    def parse_v5(blob: bytes) -> tuple[int, int, dict[str, str]]:
        """
        Parse an MLD5 blob into modulus, exponent, and metadata.

        Parameters:
            blob: Complete binary MLD5 file content including trailing CRC32.

        Returns:
            ``(modulus, exponent, metadata)``.

        Raises:
            InvalidMldError: If the container, CRC32, or metadata is malformed.
            UnsupportedMldError: If the container version byte is not supported.
        """
        if len(blob) < 5 + 2 + 2 + 2 + 4:
            raise InvalidMldError("Device blob is truncated")
        if blob[4] != VERSION:
            raise UnsupportedMldError(f"Unsupported device version: {blob[4]}")
        DeviceFormat.check_crc(blob)
        pos = 5
        n_len = struct.unpack_from(">H", blob, pos)[0]; pos += 2
        if pos + n_len + 2 > len(blob) - 4:
            raise InvalidMldError("v5 modulus is truncated")
        modulus = int.from_bytes(blob[pos : pos + n_len], "big"); pos += n_len
        d_len = struct.unpack_from(">H", blob, pos)[0]; pos += 2
        if pos + d_len + 2 > len(blob) - 4:
            raise InvalidMldError("v5 exponent is truncated")
        exponent = int.from_bytes(blob[pos : pos + d_len], "big"); pos += d_len
        meta_len = struct.unpack_from(">H", blob, pos)[0]; pos += 2
        if pos + meta_len != len(blob) - 4:
            raise InvalidMldError("Metadata length is invalid")
        metadata = DeviceFormat.unpack_metadata(blob[pos : pos + meta_len]) if meta_len else {}
        return DeviceFormat.check_int(modulus, "modulus"), DeviceFormat.check_int(exponent, "exponent"), metadata

    @staticmethod
    def parse_v3(blob: bytes) -> tuple[bytes, dict[str, str]]:
        """
        Parse an MLD3 blob into mask and metadata.

        Parameters:
            blob: Complete binary MLD3 file content including trailing CRC32.

        Returns:
            ``(mask, metadata)`` where mask is the raw v3 keystream mask.

        Raises:
            InvalidMldError: If the container, CRC32, metadata, or mask is invalid.
            UnsupportedMldError: If the container version byte is not supported.
        """
        if len(blob) < 5 + 2 + 4:
            raise InvalidMldError("Device blob is truncated")
        if blob[4] != VERSION:
            raise UnsupportedMldError(f"Unsupported device version: {blob[4]}")
        DeviceFormat.check_crc(blob)
        pos = 5
        payload_len = struct.unpack_from(">H", blob, pos)[0]; pos += 2
        if pos + payload_len != len(blob) - 4:
            raise InvalidMldError("v3 payload length is invalid")
        payload = blob[pos : pos + payload_len]
        if len(payload) < 2:
            raise InvalidMldError("v3 metadata length is truncated")
        meta_len = struct.unpack_from(">H", payload, 0)[0]
        payload_pos = 2
        if payload_pos + meta_len > len(payload):
            raise InvalidMldError("v3 metadata is truncated")
        metadata = DeviceFormat.unpack_metadata(payload[payload_pos : payload_pos + meta_len]) if meta_len else {}
        mask = DeviceFormat.check_mask(payload[payload_pos + meta_len :])
        return mask, metadata

    @staticmethod
    def build_v5(modulus: Any, exponent: Any, metadata: Optional[dict[str, Any]] = None) -> bytes:
        """
        Build a binary MLD5 device blob with built-in metadata.

        Parameters:
            modulus: RSA modulus ``n`` as int, bytes, or MonaLisa bigint buffer.
            exponent: Collapsed exponent ``d`` in the same accepted forms.
            metadata: Optional metadata mapping; defaults to ``DEFAULT_METADATA[5]``.

        Returns:
            Complete MLD5 bytes with trailing CRC32.
        """
        n_bytes = DeviceFormat.bigint_bytes(modulus, "modulus")
        d_bytes = DeviceFormat.bigint_bytes(exponent, "exponent")
        meta = DeviceFormat.pack_metadata(metadata if metadata is not None else DEFAULT_METADATA[5])
        body = bytearray(MAGIC_V5 + bytes([VERSION]))
        body += struct.pack(">H", len(n_bytes)) + n_bytes
        body += struct.pack(">H", len(d_bytes)) + d_bytes
        body += struct.pack(">H", len(meta)) + meta
        body += struct.pack(">I", zlib.crc32(bytes(body)) & 0xFFFFFFFF)
        return bytes(body)

    @staticmethod
    def build_v3(mask: Any, metadata: Optional[dict[str, Any]] = None) -> bytes:
        """
        Build a binary MLD3 device blob with metadata embedded in the mask payload.

        The payload is ``uint16 meta_len + meta TLV + mask``. Metadata is placed
        before the mask inside the same payload length-delimited section.

        Parameters:
            mask: Raw v3 keystream mask bytes.
            metadata: Optional metadata mapping; defaults to ``DEFAULT_METADATA[3]``.

        Returns:
            Complete MLD3 bytes with trailing CRC32.
        """
        mask_bytes = DeviceFormat.check_mask(mask)
        meta = DeviceFormat.pack_metadata(metadata if metadata is not None else DEFAULT_METADATA[3])
        payload = struct.pack(">H", len(meta)) + meta + mask_bytes
        body = bytearray(MAGIC_V3 + bytes([VERSION]))
        body += struct.pack(">H", len(payload)) + payload
        body += struct.pack(">I", zlib.crc32(bytes(body)) & 0xFFFFFFFF)
        return bytes(body)


    @staticmethod
    def default_filename(license_version: int, metadata: Optional[dict[str, Any]] = None, identity: Optional[dict[str, Any]] = None) -> str:
        """
        Build the automatic device filename from its profile and identity.

        The format is::

            monalisa_<model>_v<drm_version>-<crc32_identity>_<ccsn[:4]>_lv<version>.mld

        The CRC32 covers the model, DRM version, and identity fields so identical
        profiles resolve to the same filename without storing sensitive identity
        values in the blob itself.
        """
        if license_version not in (3, 5):
            raise InvalidDevice("license_version must be 3 or 5")
        meta = dict(DEFAULT_METADATA[license_version])
        meta.update(metadata or {})
        identity_data = dict(DEFAULT_IDENTITY[license_version])
        identity_data.update(identity or {})
        model = meta["model_name"]
        version = meta["monalisa_drm_version"]
        ccsn = identity_data["ccsn"]
        k_uid = identity_data["k_uid"]
        raw = "|".join([
            model, version, k_uid, ccsn,
            identity_data["k_ver"], identity_data["src"], identity_data["agent_type"],
        ]).encode("utf-8")
        digest = zlib.crc32(raw) & 0xFFFFFFFF
        return f"monalisa_{model}_v{version}-{digest:08x}_{ccsn[:4]}_lv{license_version}.mld"


class Device:
    """A loaded MonaLisa device for exactly one LicenseVersion: 3 or 5.

    A device is built from a binary ``MLD5`` or ``MLD3`` blob. It exposes only
    the crypto parameters needed by that LicenseVersion:

    * v5: ``modulus`` (``n``) and ``exponent`` (collapsed ``d``); best for 4K/UHD.
    * v3: 48-byte ``mask``; used for some lower-resolution or legacy tickets.

    Metadata is descriptive and follows device-blob style fields. Sensitive
    identity values used to build the filename hash (``ccsn``, ``k_uid``, etc.)
    are not stored in the blob. The device serializes back to the exact bytes it
    was loaded from, so :meth:`dumps` / :meth:`dump` round-trip the file without
    rewriting metadata. Use :meth:`inspect` for a JSON-friendly summary.
    """

    format = "pymonalisa.mld-2"

    def __init__(
        self,
        data: Optional[bytes] = None,
        *,
        license_version: Optional[int] = None,
        modulus: Any = None,
        exponent: Any = None,
        mask: Any = None,
        metadata: Optional[dict[str, Any]] = None,
    ):
        """
        Create a device from a binary blob or explicit LicenseVersion crypto parameters.

        Parameters:
            data: Complete raw MLD5/MLD3 bytes when loading an existing device.
            license_version: ``3`` or ``5`` when building from parameters.
            modulus: v5 RSA modulus ``n`` (int, bytes, or MonaLisa bigint buffer).
            exponent: v5 collapsed exponent ``d`` in the same accepted forms.
            mask: v3 raw keystream mask bytes.
            metadata: Optional metadata mapping for a newly built device.

        Raises:
            InvalidDevice: If the requested LicenseVersion lacks required
                parameters or metadata fields are invalid.
            InvalidMldError: If the data magic, framing, or CRC32 is invalid.
            UnsupportedMldError: If an MLD version byte is unsupported.
        """
        if data is None:
            if license_version == 5:
                if modulus is None or exponent is None:
                    raise InvalidDevice("LicenseVersion 5 needs modulus and exponent")
                data = DeviceFormat.build_v5(modulus, exponent, metadata)
            elif license_version == 3:
                if mask is None:
                    raise InvalidDevice("LicenseVersion 3 needs mask")
                data = DeviceFormat.build_v3(mask, metadata)
            else:
                raise InvalidDevice("license_version must be 3 or 5")
        blob = bytes(data)
        if blob.startswith(MAGIC_V5):
            n, d, meta = DeviceFormat.parse_v5(blob)
            self._license_version = 5
            self.modulus = n
            self.exponent = d
            self.mask = b""
            self.metadata = meta
        elif blob.startswith(MAGIC_V3):
            m, meta = DeviceFormat.parse_v3(blob)
            self._license_version = 3
            self.modulus = 0
            self.exponent = 0
            self.mask = m
            self.metadata = meta
        else:
            raise InvalidMldError("Unknown device magic (expected MLD5 or MLD3)")
        self._data = blob
        self._sha256 = hashlib.sha256(blob).hexdigest()

    @classmethod
    def loads(cls, data: Union[bytes, bytearray, memoryview]) -> "Device":
        """
        Load a device from raw binary data.

        Parameters:
            data: Complete raw MLD5/MLD3 bytes.

        Returns:
            A parsed :class:`Device`.
        """
        return cls(bytes(data))

    @classmethod
    def load(cls, path: Union[str, Path]) -> "Device":
        """
        Load a device from a file path.

        Parameters:
            path: Path to an MLD5 or MLD3 file.

        Returns:
            A parsed :class:`Device`.

        Raises:
            InvalidDevice: If the file cannot be read.
            InvalidMldError: If the file is not a valid device container.
        """
        source = Path(path)
        try:
            data = source.read_bytes()
        except OSError as exc:
            raise InvalidDevice(f"Device file could not be read: {source.name}") from exc
        return cls(data)

    @classmethod
    def from_state(cls, state: dict[Any, Any], metadata: Optional[dict[str, Any]] = None) -> "Device":
        """
        Create a LicenseVersion 5 device from a MonaLisa APK state dictionary.

        The state must contain the four bigint buffers accepted by
        :meth:`DeviceFormat.derive_from_state`: ``n``, ``t0``, ``d1``, and
        ``d2``. The resulting device stores compact ``n`` and ``d = d1*(t0+d2)``.

        Parameters:
            state: Mapping from the native APK state table.
            metadata: Optional metadata mapping for the new device.

        Returns:
            A LicenseVersion 5 :class:`Device`.
        """
        n, d = DeviceFormat.derive_from_state(state)
        return cls(license_version=5, modulus=n, exponent=d, metadata=metadata)

    def dumps(self) -> bytes:
        """Return the raw binary device blob."""
        return self._data

    def dump(self, path: Union[str, Path], overwrite: bool = False) -> Path:
        """Write the binary device blob to a file."""
        destination = Path(path)
        if destination.is_dir():
            raise InvalidDevice(f"Device destination is a directory: {destination.name}")
        if destination.exists() and not overwrite:
            raise InvalidDevice(f"Device file already exists: {destination.name}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(self._data)
        return destination

    @property
    def license_version(self) -> int:
        """Return the LicenseVersion supported by this device, 3 or 5."""
        return self._license_version

    @property
    def generation(self) -> int:
        """Compatibility alias of license_version."""
        return self._license_version

    @property
    def security_level(self) -> str:
        """Return the security level label, such as v3 or v5."""
        return f"v{self._license_version}"

    @property
    def device_type(self) -> str:
        """Return the device profile label from metadata (android-tv/android-phone)."""
        return self.metadata.get("model_name") or self.metadata.get("device_name") or "unknown"

    @property
    def is_v3(self) -> bool:
        """Return True when the device is a LicenseVersion 3 device."""
        return self._license_version == 3

    @property
    def is_v5(self) -> bool:
        """Return True when the device is a LicenseVersion 5 device."""
        return self._license_version == 5

    @property
    def sha256(self) -> str:
        """Return the SHA-256 digest of the raw device blob."""
        return self._sha256

    def inspect(self) -> dict[str, Any]:
        """
        Return a readable summary of device fields, crypto sizes, and metadata.

        Returns:
            A dictionary containing format, LicenseVersion, security level,
            profile type, blob size and SHA-256, plus ``modulus_bits`` and
            ``exponent_bits`` for v5 or ``v3_mask_bytes`` for v3. Metadata is
            included when present.
        """
        result: dict[str, Any] = {
            "format": self.format,
            "license_version": self._license_version,
            "security_level": self.security_level,
            "device_type": self.device_type,
            "size": len(self._data),
            "sha256": self._sha256,
        }
        if self.is_v5:
            result["modulus_bits"] = self.modulus.bit_length()
            result["exponent_bits"] = self.exponent.bit_length()
        else:
            result["v3_mask_bytes"] = len(self.mask)
        if self.metadata:
            result["metadata"] = self.metadata
        return result

    def __repr__(self) -> str:
        """Return a concise device summary."""
        if self.is_v5:
            return f"Device(license_version=5, modulus_bits={self.modulus.bit_length()})"
        return f"Device(license_version=3, v3_mask_bytes={len(self.mask)})"

    def __eq__(self, other: object) -> bool:
        """Compare two devices by their exact blob bytes."""
        if not isinstance(other, Device):
            return NotImplemented
        return self._data == other._data


__all__ = ("Device", "DeviceFormat")


DEVICE_PROFILES = {
    ("android-tv", 5): {
        "metadata": DEFAULT_METADATA[5],
        "identity": DEFAULT_IDENTITY[5],
    },
    ("android-phone", 5): {
        "metadata": {
            "architecture_name": "arm64-v8a",
            "company_name": "monalisa",
            "model_name": "android-phone",
            "build_info": "8.12.0",
            "device_name": "android-phone",
            "product_name": "android-phone",
            "monalisa_drm_version": "5.4.0",
            "apk_version": "8.12.0",
            "package_name": "com.monalisa.android",
        },
        "identity": {
            "k_uid": "df966533b4b92eb261ec0182e2acb7f2110c",
            "ccsn": "913b137e1dee89b3834b5e48c4a82040",
            "k_ver": "10.7.0",
            "src": "04022001010037000000",
            "agent_type": "446",
        },
    },
    ("android-phone", 3): {
        "metadata": {
            "architecture_name": "arm64-v8a",
            "company_name": "monalisa",
            "model_name": "android-phone",
            "build_info": "8.12.0",
            "device_name": "android-phone",
            "product_name": "android-phone",
            "monalisa_drm_version": "3.0.5",
            "apk_version": "8.12.0",
            "package_name": "com.monalisa.android",
        },
        "identity": {
            "k_uid": "df966533b4b92eb261ec0182e2acb7f2110c",
            "ccsn": "c665dfa2f8cdabf239867216ac758a8a",
            "k_ver": "7.3.6",
            "src": "02022001010037000000",
            "agent_type": "366",
        },
    },
}


def device_profile(device_type: str, license_version: int) -> tuple[dict[str, str], dict[str, str]]:
    """
    Return metadata and identity defaults for an APK device profile and LicenseVersion.

    Supported profiles are ``android-tv`` (LicenseVersion 5 only) and
    ``android-phone`` (LicenseVersion 3 and 5). The metadata is stored in the
    device blob; the identity mapping is used only to derive the automatic
    filename and is never written into the device blob.

    Parameters:
        device_type: Profile name, for example ``android-tv``.
        license_version: Device LicenseVersion, 3 or 5.

    Returns:
        ``(metadata, identity)`` dictionaries for the profile.

    Raises:
        InvalidDevice: If the profile or LicenseVersion is unknown.
    """
    key = (str(device_type).strip().lower(), int(license_version))
    if key not in DEVICE_PROFILES:
        raise InvalidDevice(f"Unknown device profile: {device_type} LicenseVersion {license_version}")
    profile = DEVICE_PROFILES[key]
    return dict(profile["metadata"]), dict(profile["identity"])

