"""Client for a remote pymonalisa serve instance."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Any
from typing import Optional
from typing import Union
from urllib.parse import quote

from pymonalisa.device import Device
from pymonalisa.exceptions import InvalidSession
from pymonalisa.exceptions import NoKeysLoaded
from pymonalisa.exceptions import RemoteCdmError
from pymonalisa.key import Key


class RemoteCdm:
    """
    A CDM whose device lives on a pymonalisa serve server.

    This is an early-stage, initial research project. It is incomplete and experimental, APIs may
    change without notice, and no guarantees are made. The device itself stays on the server; only
    its structural identity is known locally. MonaLisa has no license-challenge round-trip and no
    service certificate, so the challenge call validates and normalises the ticket on the server
    and returns the structural challenge data. The secret is sent in the X-Secret header and is
    never logged.
    """

    def __init__(
        self,
        device_type: str,
        system_id: int,
        security_level: int,
        host: str,
        secret: str,
        device_name: str,
        *,
        timeout: float = 10.0,
    ):
        """Create a client bound to one remote device name and secret."""
        self._device_type = str(getattr(device_type, "value", device_type))
        self._system_id = int(system_id)
        self._security_level = int(security_level)
        # normalise the host into a base url
        normalized_host = str(host).strip().rstrip("/")
        if not normalized_host:
            raise RemoteCdmError("host is required")
        if "://" not in normalized_host:
            normalized_host = f"http://{normalized_host}"
        self._host = normalized_host
        if not secret:
            raise RemoteCdmError("secret is required")
        self._secret = secret
        if not device_name:
            raise RemoteCdmError("device_name is required")
        self._device_name = device_name
        self._timeout = timeout

    def __repr__(self) -> str:
        """Return a concise remote CDM representation."""
        return (
            f"RemoteCdm(device_type={self._device_type!r}, system_id={self._system_id}, "
            f"security_level={self._security_level}, host={self._host!r}, "
            f"device_name={self._device_name!r})"
        )

    def __str__(self) -> str:
        """Return a human-readable remote CDM description."""
        return f"RemoteCdm {self._device_name} ({self._device_type}, level {self._security_level}) at {self._host}"

    @classmethod
    def from_device(
        cls,
        device: Device,
        host: str,
        secret: str,
        device_name: str,
        *,
        timeout: float = 10.0,
    ) -> RemoteCdm:
        """
        Create a remote CDM matching a local device's identity.

        Only the device type and generation are read locally; the server must serve a device under
        the given name.

        Parameters:
            device: The local device whose structural identity is mirrored.
            host: Base URL or host of the serve server.
            secret: The user's serve secret, sent in the X-Secret header.
            device_name: Name of the device on the serve server.
            timeout: Request timeout in seconds.

        Raises:
            RemoteCdmError: If the host, secret, or device name is empty.
        """
        license_version = int(getattr(device, "license_version", device.generation))
        security_level = license_version
        system_id = license_version
        device_type = str(getattr(device, "device_type", f"v{license_version}"))
        return cls(
            device_type,
            system_id,
            security_level,
            host,
            secret,
            device_name,
            timeout=timeout,
        )

    @property
    def device_type(self) -> str:
        """Device profile label, for example android-tv or android-phone."""
        return self._device_type

    @property
    def system_id(self) -> int:
        """Device generation acting as the system identifier."""
        return self._system_id

    @property
    def security_level(self) -> int:
        """Device level, 3 or 5."""
        return self._security_level

    @property
    def host(self) -> str:
        """Base URL of the serve server."""
        return self._host

    @property
    def device_name(self) -> str:
        """Name of the device on the serve server."""
        return self._device_name

    def open(self) -> bytes:
        """
        Open a session on the server.

        Raises:
            RemoteCdmError: If the request fails or the response is malformed.
        """
        data = self.request("GET", f"/{quote(self._device_name)}/open")
        session_id = data.get("session_id") if isinstance(data, dict) else None
        if not isinstance(session_id, str):
            raise RemoteCdmError("server did not return a session_id")
        try:
            return bytes.fromhex(session_id)
        except ValueError as exc:
            raise RemoteCdmError("server returned an invalid session_id") from exc

    def close(self, session_id: Union[bytes, str]) -> None:
        """
        Close a session on the server.

        Parameters:
            session_id: The session identifier returned by open.

        Raises:
            InvalidSession: If the session is not open on the server.
            RemoteCdmError: If the request fails for another reason.
        """
        session_hex = session_id.hex() if isinstance(session_id, (bytes, bytearray)) else str(session_id)
        self.request("GET", f"/{quote(self._device_name)}/close/{quote(session_hex)}")

    def get_license_challenge(self, session_id: Union[bytes, str], ticket: Union[str, bytes]) -> dict:
        """
        Validate and normalise a ticket on the server.

        Parameters:
            session_id: The session identifier returned by open.
            ticket: The ticket as a base64 string or raw bytes.

        Raises:
            InvalidSession: If the session is not open on the server.
            RemoteCdmError: If the request fails or the ticket is rejected.
        """
        session_hex = session_id.hex() if isinstance(session_id, (bytes, bytearray)) else str(session_id)
        if isinstance(ticket, (bytes, bytearray)):
            try:
                ticket_text = bytes(ticket).decode("ascii").strip()
            except UnicodeDecodeError:
                ticket_text = base64.b64encode(bytes(ticket)).decode("ascii")
            else:
                if any(char.isspace() for char in ticket_text):
                    ticket_text = base64.b64encode(bytes(ticket)).decode("ascii")
        else:
            ticket_text = str(ticket).strip()
        data = self.request(
            "POST",
            f"/{quote(self._device_name)}/get_license_challenge",
            {"session_id": session_hex, "ticket": ticket_text},
        )
        if not isinstance(data, dict):
            raise RemoteCdmError("server returned a malformed challenge")
        return data

    def parse_license(self, session_id: Union[bytes, str], ticket: Union[str, bytes]) -> None:
        """
        Extract keys from a ticket into the server session.

        Parameters:
            session_id: The session identifier returned by open.
            ticket: The ticket as a base64 string or raw bytes.

        Raises:
            InvalidSession: If the session is not open on the server.
            RemoteCdmError: If the request fails or the ticket is rejected.
        """
        session_hex = session_id.hex() if isinstance(session_id, (bytes, bytearray)) else str(session_id)
        if isinstance(ticket, (bytes, bytearray)):
            try:
                ticket_text = bytes(ticket).decode("ascii").strip()
            except UnicodeDecodeError:
                ticket_text = base64.b64encode(bytes(ticket)).decode("ascii")
            else:
                if any(char.isspace() for char in ticket_text):
                    ticket_text = base64.b64encode(bytes(ticket)).decode("ascii")
        else:
            ticket_text = str(ticket).strip()
        self.request(
            "POST",
            f"/{quote(self._device_name)}/parse_license",
            {"session_id": session_hex, "ticket": ticket_text},
        )

    def get_keys(self, session_id: Union[bytes, str], type_: Optional[Union[Key.Types, str]] = None) -> list[Key]:
        """
        Return the keys loaded in a server session.

        Key material crosses the wire only to this authenticated caller; treat the connection
        accordingly, for example localhost or a trusted proxy.

        Parameters:
            session_id: The session identifier returned by open.
            type_: Only return keys of this type, or all keys when omitted.

        Raises:
            InvalidSession: If the session is not open on the server.
            NoKeysLoaded: If no license was parsed for the session.
            RemoteCdmError: If the request fails or the response is malformed.
        """
        session_hex = session_id.hex() if isinstance(session_id, (bytes, bytearray)) else str(session_id)
        if type_ is None:
            type_name = "ALL"
        else:
            type_name = str(getattr(type_, "name", type_)).upper()
        data = self.request(
            "POST",
            f"/{quote(self._device_name)}/get_keys/{quote(type_name)}",
            {"session_id": session_hex},
        )
        entries = data.get("keys", []) if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise RemoteCdmError("server returned malformed key data")
        keys = []
        for entry in entries:
            try:
                entry_type = str(entry.get("type", "CONTENT")).upper()
                kid = entry.get("kid", entry.get("key_id", entry.get("id")))
                key_value = entry.get("key", entry.get("content_key"))
                iv = entry.get("iv")
                keys.append(
                    Key(
                        getattr(Key.Types, entry_type),
                        bytes.fromhex(str(kid)),
                        bytes.fromhex(str(key_value)),
                        bytes.fromhex(str(iv)) if iv else None,
                    )
                )
            except (AttributeError, TypeError, ValueError) as exc:
                raise RemoteCdmError("server returned malformed key data") from exc
        if type_ is None or isinstance(type_, str):
            return keys
        return [key for key in keys if getattr(key, "type", getattr(key, "type_", None)) is type_]

    def request(self, method: str, path: str, payload: Optional[dict] = None) -> Any:
        """
        Send one authenticated request and return the envelope data.

        Parameters:
            method: The HTTP method, GET or POST.
            path: The request path on the serve server.
            payload: The JSON body for POST requests, when any.

        Raises:
            InvalidSession: If the server reports an unknown session.
            NoKeysLoaded: If the server reports no keys for the session.
            RemoteCdmError: On transport failure or any other server error.
        """
        data = None
        headers = {"X-Secret": self._secret, "Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(f"{self._host}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                body = response.read()
                status = int(response.status)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            status = int(exc.code)
        except (urllib.error.URLError, OSError) as exc:
            raise RemoteCdmError(f"remote CDM request failed: {type(exc).__name__}") from exc
        try:
            envelope = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RemoteCdmError("server returned a non-JSON response") from exc
        if not isinstance(envelope, dict) or "status" not in envelope or "data" not in envelope:
            raise RemoteCdmError("server returned a malformed response")
        envelope_status = envelope.get("status")
        if not isinstance(envelope_status, int):
            envelope_status = status
        if envelope_status >= 400 or status >= 400:
            message = str(envelope.get("message") or f"server returned HTTP {status}")
            if "InvalidSession" in message:
                raise InvalidSession(message)
            if "NoKeysLoaded" in message:
                raise NoKeysLoaded(message)
            raise RemoteCdmError(f"remote CDM request failed ({envelope_status}): {message}")
        return envelope.get("data")


__all__ = ("RemoteCdm",)
