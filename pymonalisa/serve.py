"""HTTP server exposing configured MonaLisa devices to RemoteCdm clients."""

import base64
import hmac
import json
import logging
import socket
import threading
import time
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any
from typing import Optional
from typing import Union
from urllib.parse import unquote
from urllib.parse import urlsplit

from pymonalisa import __version__ as PACKAGE_VERSION
from pymonalisa.cdm import Cdm
from pymonalisa.device import Device
from pymonalisa.exceptions import InvalidSession
from pymonalisa.exceptions import NoKeysLoaded
from pymonalisa.exceptions import PyMonaLisaError
from pymonalisa.exceptions import ServeConfigError
from pymonalisa.key import Key
from pymonalisa.ticket import Ticket

routes = [
    ("GET", "/", "ping"),
    ("GET", "/{device}/open", "open_"),
    ("GET", "/{device}/close/{session_id}", "close"),
    ("POST", "/{device}/get_license_challenge", "get_license_challenge"),
    ("POST", "/{device}/parse_license", "parse_license"),
    ("POST", "/{device}/get_keys/{key_type}", "get_keys"),
]


def startup(config: dict) -> dict:
    """Normalize config, load devices, bind the HTTP server, and start its accept thread."""
    normalized = load_config(config)
    devices = {}
    cdms = {}
    for name, device_path in normalized["devices"].items():
        devices[name] = Device.load(device_path)
        cdms[name] = Cdm.from_device(devices[name])
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((normalized["host"], normalized["port"]))
        server.listen(128)
    except OSError:
        server.close()
        raise
    handle = {
        "config": normalized,
        "devices": devices,
        "cdms": cdms,
        "sessions": {},
        "lock": threading.Lock(),
        "server": server,
        "host": normalized["host"],
        "port": int(server.getsockname()[1]),
        "stop": threading.Event(),
        "thread": None,
    }

    def prune_sessions() -> None:
        now = time.monotonic()
        for session_hex, session in list(handle["sessions"].items()):
            if session["expires_at"] <= now:
                try:
                    handle["cdms"][session["device_name"]].close(session["session_id"])
                except PyMonaLisaError:
                    pass
                del handle["sessions"][session_hex]

    def resolve_session(user: dict, device_name: str, session_id: Any) -> dict:
        if not isinstance(session_id, str) or not session_id:
            raise InvalidSession("session_id is required")
        prune_sessions()
        session: dict = handle["sessions"].get(session_id)
        if session is None or session["device_name"] != device_name or session["username"] != user["username"]:
            raise InvalidSession("no session is open with the specified identifier")
        session["expires_at"] = time.monotonic() + 3600
        return session

    def error(status: int, message: str) -> tuple:
        return status, {"status": status, "message": message, "data": None}

    def handle_request(method: str, raw_path: str, headers: dict, body: bytes) -> tuple:
        # a cdm is not thread-safe, so requests are serialised
        with handle["lock"]:
            user = authentication(handle, headers)
            if user is None:
                return error(401, "unauthorized")
            segments = [unquote(part) for part in urlsplit(raw_path).path.split("/") if part]
            path_matched = False
            for route_method, pattern, handler_name in routes:
                pattern_segments = [part for part in pattern.split("/") if part]
                if len(pattern_segments) != len(segments):
                    continue
                params = {}
                matched = True
                for pattern_part, segment in zip(pattern_segments, segments):
                    if pattern_part.startswith("{") and pattern_part.endswith("}"):
                        params[pattern_part[1:-1]] = segment
                    elif pattern_part != segment:
                        matched = False
                        break
                if not matched:
                    continue
                path_matched = True
                if route_method != method:
                    continue
                payload = {}
                if method == "POST" and body:
                    try:
                        payload = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        return error(400, "request body must be json")
                    if not isinstance(payload, dict):
                        return error(400, "request body must be a json object")
                device_name = params.get("device")
                if device_name is not None:
                    if device_name not in handle["devices"]:
                        return error(404, "unknown device")
                    if device_name not in user["devices"]:
                        return error(403, "user may not use this device")
                if handler_name != "ping" and device_name is None:
                    return error(404, "unknown device")
                try:
                    if handler_name == "ping":
                        return ping(handle, user)
                    assert device_name is not None
                    if handler_name == "open_":
                        return open_(handle, user, device_name)
                    if handler_name == "close":
                        return close(handle, user, device_name, params["session_id"])
                    if handler_name == "get_license_challenge":
                        return get_license_challenge(handle, user, device_name, payload)
                    if handler_name == "parse_license":
                        return parse_license(handle, user, device_name, payload)
                    return get_keys(handle, user, device_name, params["key_type"], payload)
                except NoKeysLoaded as exc:
                    return error(409, f"NoKeysLoaded: {exc}")
                except InvalidSession as exc:
                    return error(404, f"InvalidSession: {exc}")
                except PyMonaLisaError as exc:
                    return error(400, f"{type(exc).__name__}: {exc}")
            if path_matched:
                return error(405, "method not allowed")
            return error(404, "unknown route")

    def read_request(connection: socket.socket) -> Optional[tuple]:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(65536)
            if not chunk:
                return None
            data += chunk
            if len(data) > 65536:
                raise ValueError("request head is too large")
        head, _separator, body = data.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            raise ValueError("request line is invalid")
        method, raw_path = parts[0].upper(), parts[1]
        headers = {}
        for line in lines[1:]:
            name, separator, value = line.partition(":")
            if separator:
                headers[name.strip().lower()] = value.strip()
        try:
            length = int(headers.get("content-length") or 0)
        except ValueError:
            raise ValueError("content-length is invalid")
        if length < 0 or length > 1048576:
            raise ValueError("request body is too large")
        while len(body) < length:
            chunk = connection.recv(min(65536, length - len(body)))
            if not chunk:
                break
            body += chunk
        return method, raw_path, headers, body[:length]

    def send_response(connection: socket.socket, status: int, payload: dict) -> None:
        data = json.dumps(payload).encode("utf-8")
        reasons = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            409: "Conflict",
            500: "Internal Server Error",
        }
        head = (
            f"HTTP/1.1 {status} {reasons.get(status, 'Error')}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(data)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        )
        connection.sendall(head.encode("iso-8859-1") + data)

    def handle_connection(connection: socket.socket) -> None:
        log = logging.getLogger("serve")
        try:
            request = read_request(connection)
            if request is None:
                return
            method, raw_path, headers, body = request
            status, payload = handle_request(method, raw_path, headers, body)
        except Exception as exc:
            # request data can carry secrets and tickets, so only the error type is logged
            log.error("serve request failed: %s", type(exc).__name__)
            status, payload = error(500, "internal server error")
        try:
            send_response(connection, status, payload)
        except OSError:
            pass
        finally:
            connection.close()

    def accept_loop() -> None:
        log = logging.getLogger("serve")
        while not handle["stop"].is_set():
            handle["server"].settimeout(0.5)
            try:
                connection, _address = handle["server"].accept()
            except TimeoutError:
                continue
            except OSError:
                break
            thread = threading.Thread(target=handle_connection, args=(connection,), daemon=True)
            thread.start()
        log.debug("serve accept loop stopped")

    handle["prune_sessions"] = prune_sessions
    handle["resolve_session"] = resolve_session
    thread = threading.Thread(target=accept_loop, name="pymonalisa-serve", daemon=True)
    handle["thread"] = thread
    thread.start()
    log = logging.getLogger("serve")
    log.info("Serving %d device(s) on %s:%d", len(devices), handle["host"], handle["port"])
    return handle


def cleanup(server: dict) -> None:
    """Stop the server thread, close the socket, and clear open sessions."""
    server["stop"].set()
    try:
        server["server"].close()
    except OSError:
        pass
    thread = server.get("thread")
    if thread is not None and thread is not threading.current_thread():
        thread.join(timeout=2)
    with server["lock"]:
        for session in list(server["sessions"].values()):
            try:
                server["cdms"][session["device_name"]].close(session["session_id"])
            except PyMonaLisaError:
                pass
        server["sessions"].clear()


def ping(server: dict, user: dict) -> tuple:
    """Return service metadata and the caller device list."""
    try:
        version = package_version("pymonalisa")
    except PackageNotFoundError:
        version = PACKAGE_VERSION
    data = {
        "service": "pymonalisa",
        "version": version,
        "devices": [name for name in sorted(server["devices"]) if name in user["devices"]],
        "force_privacy_mode": server["config"]["force_privacy_mode"],
    }
    return 200, {"status": 200, "message": "ok", "data": data}


def open_(server: dict, user: dict, device_name: str) -> tuple:
    """Open a CDM session for a named device."""
    server["prune_sessions"]()
    session_id = server["cdms"][device_name].open()
    server["sessions"][session_id.hex()] = {
        "device_name": device_name,
        "username": user["username"],
        "session_id": session_id,
        "expires_at": time.monotonic() + 3600,
    }
    device = server["devices"][device_name]
    data = {
        "session_id": session_id.hex(),
        "device": device_name,
        "device_type": str(device.device_type),
        "generation": device.generation,
        "security_level": device.security_level,
    }
    return 200, {"status": 200, "message": "ok", "data": data}


def close(server: dict, user: dict, device_name: str, session_id: str) -> tuple:
    """Close a CDM session for a named device."""
    session = server["resolve_session"](user, device_name, session_id)
    server["cdms"][device_name].close(session["session_id"])
    del server["sessions"][session["session_id"].hex()]
    return 200, {"status": 200, "message": "ok", "data": {"closed": True}}


def get_license_challenge(server: dict, user: dict, device_name: str, payload: dict) -> tuple:
    """Validate a ticket and return the structural challenge response."""
    session = server["resolve_session"](user, device_name, payload.get("session_id"))
    ticket_value = payload.get("ticket", payload.get("license"))
    if not isinstance(ticket_value, str) or not ticket_value.strip():
        raise PyMonaLisaError("ticket is required")
    ticket = Ticket(ticket_value.strip())
    challenge = server["cdms"][device_name].get_license_challenge(session["session_id"], ticket)
    if isinstance(challenge, str):
        challenge = challenge.encode("utf-8")
    data = {
        "generation": ticket.generation,
        "ticket_length": len(challenge),
        "challenge": base64.b64encode(challenge).decode("ascii"),
    }
    if not server["config"]["force_privacy_mode"]:
        data["dcid"] = ticket.dcid
    return 200, {"status": 200, "message": "ok", "data": data}


def parse_license(server: dict, user: dict, device_name: str, payload: dict) -> tuple:
    """Unwrap a ticket into the server-side session."""
    session = server["resolve_session"](user, device_name, payload.get("session_id"))
    ticket_value = payload.get("ticket", payload.get("license"))
    if not isinstance(ticket_value, str) or not ticket_value.strip():
        raise PyMonaLisaError("ticket is required")
    ticket = Ticket(ticket_value.strip())
    cdm = server["cdms"][device_name]
    cdm.parse_license(session["session_id"], ticket)
    data = {"parsed": True, "key_count": len(cdm.get_keys(session["session_id"]))}
    return 200, {"status": 200, "message": "ok", "data": data}


def get_keys(server: dict, user: dict, device_name: str, key_type: str, payload: dict) -> tuple:
    """Return session keys as JSON-safe dictionaries."""
    session = server["resolve_session"](user, device_name, payload.get("session_id"))
    wanted_name = key_type.upper()
    if wanted_name in ("ALL", "NONE"):
        wanted = None
    else:
        wanted = getattr(Key.Types, wanted_name, None)
        if wanted is None:
            raise PyMonaLisaError(f"unknown key type: {key_type}")
    keys = server["cdms"][device_name].get_keys(session["session_id"], wanted)
    return 200, {"status": 200, "message": "ok", "data": [key.dump() for key in keys]}


def authentication(server: dict, headers: dict) -> Optional[dict]:
    """Authenticate a request from its X-Secret or Bearer token header."""
    secret = headers.get("x-secret")
    if secret is None:
        authorization = headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            secret = authorization[7:].strip()
    if not secret:
        return None
    # constant-time comparison so secrets do not leak through timing
    for configured, user in server["config"]["users"].items():
        if hmac.compare_digest(configured, secret):
            return {"username": user["username"], "devices": list(user["devices"])}
    return None


def load_config(config: Union[str, Path, dict]) -> dict:
    """Load and validate a serve.yml or serve config mapping."""
    def strip_comment(line: str) -> str:
        quote = None
        for index, char in enumerate(line):
            if quote:
                if char == quote:
                    quote = None
            elif char in ("'", '"'):
                quote = char
            elif char == "#" and (index == 0 or line[index - 1] in " \t"):
                return line[:index]
        return line

    def split_key(content: str) -> Optional[tuple]:
        quote = None
        for index, char in enumerate(content):
            if quote:
                if char == quote:
                    quote = None
            elif char in ("'", '"'):
                quote = char
            elif char == ":" and (index + 1 == len(content) or content[index + 1] == " "):
                key = content[:index].strip()
                if not key:
                    return None
                if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
                    key = key[1:-1]
                return key, content[index + 1 :].strip()
        return None

    def parse_scalar(text: str) -> Any:
        if text.startswith("[") and text.endswith("]"):
            inner = text[1:-1].strip()
            if not inner:
                return []
            return [parse_scalar(part.strip()) for part in inner.split(",")]
        if text.startswith(("&", "*", "!", "|", ">")):
            raise ServeConfigError("anchors, tags, and block scalars are not supported in serve config")
        if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
            return text[1:-1]
        lowered = text.lower()
        if lowered in ("true", "yes"):
            return True
        if lowered in ("false", "no"):
            return False
        if lowered in ("null", "~", "none"):
            return None
        try:
            return int(text)
        except ValueError:
            return text

    def parse_block(lines: list, index: int, indent: int) -> tuple:
        if index >= len(lines):
            return None, index
        if lines[index][1].startswith("- ") or lines[index][1] == "-":
            return parse_sequence(lines, index, indent)
        return parse_mapping(lines, index, indent)

    def parse_sequence(lines: list, index: int, indent: int) -> tuple:
        items = []
        while index < len(lines):
            line_indent, content = lines[index]
            if line_indent != indent or not (content.startswith("- ") or content == "-"):
                break
            rest = content[1:].strip()
            if not rest:
                if index + 1 < len(lines) and lines[index + 1][0] > indent:
                    value, index = parse_block(lines, index + 1, lines[index + 1][0])
                    items.append(value)
                else:
                    items.append(None)
                    index += 1
            elif split_key(rest) is not None:
                item_indent = indent + 2
                lines[index] = (item_indent, rest)
                value, index = parse_mapping(lines, index, item_indent)
                items.append(value)
            else:
                items.append(parse_scalar(rest))
                index += 1
        return items, index

    def parse_mapping(lines: list, index: int, indent: int) -> tuple:
        mapping = {}
        while index < len(lines):
            line_indent, content = lines[index]
            if line_indent != indent:
                break
            split = split_key(content)
            if split is None:
                raise ServeConfigError("serve config line is not a mapping entry")
            key, rest = split
            if key in mapping:
                raise ServeConfigError(f"duplicate serve config key: {key}")
            if rest:
                mapping[key] = parse_scalar(rest)
                index += 1
            elif index + 1 < len(lines) and lines[index + 1][0] > indent:
                value, index = parse_block(lines, index + 1, lines[index + 1][0])
                mapping[key] = value
            elif index + 1 < len(lines) and lines[index + 1][0] == indent and lines[index + 1][1].startswith("- "):
                value, index = parse_sequence(lines, index + 1, indent)
                mapping[key] = value
            else:
                mapping[key] = None
                index += 1
        return mapping, index

    def parse_yaml(text: str) -> Any:
        lines = []
        for raw in text.splitlines():
            stripped = strip_comment(raw).rstrip()
            if not stripped.strip():
                continue
            indent = len(stripped) - len(stripped.lstrip(" "))
            if "\t" in stripped[: indent + 1]:
                raise ServeConfigError("tabs are not supported in serve config")
            lines.append((indent, stripped.strip()))
        if not lines:
            raise ServeConfigError("serve config is empty")
        value, index = parse_block(lines, 0, lines[0][0])
        if index != len(lines):
            raise ServeConfigError("serve config has trailing unparsed lines")
        return value

    def normalize_config(value: Any, base_dir: Optional[Path] = None) -> dict:
        if not isinstance(value, dict):
            raise ServeConfigError("serve config must be a mapping")
        devices = {}
        raw_devices = value.get("devices")
        entries: list = []
        if isinstance(raw_devices, dict):
            for name, entry in raw_devices.items():
                if isinstance(entry, dict):
                    entries.append((str(name), entry.get("path")))
                else:
                    entries.append((str(name), entry))
        elif isinstance(raw_devices, list):
            for entry in raw_devices:
                if isinstance(entry, dict):
                    entries.append((entry.get("name"), entry.get("path")))
                elif isinstance(entry, str):
                    entries.append((Path(entry).stem, entry))
                else:
                    raise ServeConfigError("each device entry must be a path or a mapping")
        if not entries:
            raise ServeConfigError("serve config needs a non-empty devices list")
        for name, device_path in entries:
            if not isinstance(name, str) or not name:
                raise ServeConfigError("each device entry needs a name")
            if not isinstance(device_path, (str, Path)) or not str(device_path):
                raise ServeConfigError(f"device {name} needs a path")
            if name in devices:
                raise ServeConfigError(f"duplicate device name: {name}")
            resolved = Path(device_path)
            if base_dir is not None and not resolved.is_absolute():
                resolved = base_dir / resolved
            devices[name] = str(resolved)
        users = {}
        raw_users = value.get("users")
        if not isinstance(raw_users, dict) or not raw_users:
            raise ServeConfigError("serve config needs a non-empty users mapping")
        for secret, entry in raw_users.items():
            if not isinstance(entry, dict):
                raise ServeConfigError("each user entry must be a mapping")
            username = entry.get("username")
            allowed = entry.get("devices")
            if not isinstance(username, str) or not username:
                raise ServeConfigError("each user entry needs a username")
            if isinstance(allowed, str):
                allowed = [allowed]
            if not isinstance(allowed, list) or not allowed:
                raise ServeConfigError(f"user {username} needs a non-empty devices list")
            if any(name not in devices for name in allowed):
                raise ServeConfigError(f"user {username} references unknown devices")
            users[str(secret)] = {"username": username, "devices": [str(name) for name in allowed]}
        force_privacy_mode = value.get("force_privacy_mode", False)
        if not isinstance(force_privacy_mode, bool):
            raise ServeConfigError("force_privacy_mode must be a boolean")
        host = value.get("host", "127.0.0.1")
        if not isinstance(host, str) or not host:
            raise ServeConfigError("host must be a non-empty string")
        port = value.get("port", 8080)
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ServeConfigError("port must be an integer between 0 and 65535")
        return {
            "devices": devices,
            "users": users,
            "force_privacy_mode": force_privacy_mode,
            "host": host,
            "port": port,
        }

    # a mapping is normalised directly, a path is read and parsed first
    if isinstance(config, dict):
        return normalize_config(config)
    config_path = Path(config)
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ServeConfigError(f"serve config could not be read: {config_path.name}") from exc
    return normalize_config(parse_yaml(text), base_dir=config_path.parent)


def run(config: dict) -> None:
    """Block and serve HTTP requests until interrupted."""
    log = logging.getLogger("serve")
    if config.get("host") in ("0.0.0.0", "::"):
        log.warning(
            "binding %s exposes key extraction to the network; only do this behind a trusted proxy or firewall",
            config.get("host"),
        )
    server = startup(config)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log.info("Serve interrupted")
    finally:
        cleanup(server)
