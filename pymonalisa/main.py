"""Command-line interface for pymonalisa."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Optional

import click
import cloup
from loggpy import Logger
from loggpy import logging

from pymonalisa import __version__
from pymonalisa.cdm import Cdm
from pymonalisa.device import Device
from pymonalisa.device import DeviceFormat
from pymonalisa.device import device_profile
from pymonalisa.exceptions import PyMonaLisaError
from pymonalisa.serve import load_config
from pymonalisa.serve import run as serve_run
from pymonalisa.ticket import Ticket


@cloup.group(
    name="pymonalisa",
    invoke_without_command=True,
    context_settings=cloup.Context.settings(
        help_option_names=["-h", "--help"],
        max_content_width=116,
        align_option_groups=False,
        align_sections=True,
        formatter_settings=cloup.HelpFormatter.settings(
            indent_increment=3,
            col1_max_width=50,
            col_spacing=3,
            theme=cloup.HelpTheme(
                invoked_command=cloup.Style(fg="cyan"),
                heading=cloup.Style(fg="bright_white", bold=True),
                col1=cloup.Style(fg="bright_green"),
            ),
        ),
    ),
    help=click.style(
        text="A Python library to decrypt MonaLisa DRM License Tickets",
        fg="green",
        dim=True,
        bold=True,
    ),
    epilog=click.style(
        text="""
            \b
            Made for fun only by ReiDoBrega.
            """,
        fg="blue",
        bold=True,
        italic=True,
    ),
)
@cloup.option("-v", "--version", is_flag=True, default=False, help="Print version information.")
@cloup.option("-d", "--debug", is_flag=True, default=False, help="Enable DEBUG level logs.")
def main(version: bool, debug: bool) -> None:
    """Python MonaLisa CDM implementation."""

    Logger.mount(level=logging.DEBUG if debug else logging.INFO)
    log = Logger("pymonalisa")

    current_year = datetime.now().year
    copyright_years = f"2025-{current_year}" if current_year > 2025 else "2025"

    log.info("pymonalisa version %s Copyright (c) %s pymonalisa Team", __version__, copyright_years)
    log.info("MonaLisa Content Decryption Module for Python")
    log.info("Run 'pymonalisa --help' for help")

    if version:
        return


@main.command(name="inspect")
@cloup.argument("device_path", type=cloup.Path(exists=True, dir_okay=False, path_type=Path))
def inspect_(device_path: Path) -> None:
    """Inspect a LicenseVersion 3 or 5 .mld device."""
    log = logging.getLogger("inspect")
    try:
        loaded = Device.load(device_path)
        info = loaded.inspect()
    except (PyMonaLisaError, OSError, ValueError) as exc:
        log.error("[-] %s", exc)
        return
    log.info("Device: %s (LicenseVersion %s)", device_path.name, loaded.license_version)
    for key, value in info.items():
        if key == "metadata" and isinstance(value, dict):
            for meta_key, meta_value in value.items():
                log.info(" + %s: %s", meta_key, meta_value)
        else:
            log.info(" + %s: %s", key.replace("_", " ").title(), value)


@main.command(name="ticket")
@cloup.argument("license_data", type=str)
def ticket_(license_data: str) -> None:
    """Display LicenseVersion, DCID, and block sizes for a raw ticket string."""
    log = logging.getLogger("ticket")
    try:
        parsed = Ticket(license_data.strip())
        info = parsed.info()
    except (PyMonaLisaError, ValueError) as exc:
        log.error("[-] %s", exc)
        return
    log.info("Ticket LicenseVersion: %s", info["license_version"])
    log.info("Ticket Length: %s bytes", info["length"])
    if info["dcid"]:
        log.info("Ticket DCID: %s", info["dcid"])
    else:
        log.info("Ticket DCID: none")
    log.info(" + Primary Block: %s bytes", info["primary_block_length"])
    log.info(" + AES Block: %s bytes", info["aes_block_length"])


@main.command(name="create-device")
@cloup.option("-l", "--license-version", type=cloup.Choice(["3", "5"]), required=True, help="LicenseVersion: 3 or 5.")
@cloup.option("-t", "--device-type", type=cloup.Choice(["android-tv", "android-phone"]), default=None, help="Device profile (default: android-tv for v5, android-phone for v3).")
@cloup.option("--modulus", "modulus_hex", default="", help="v5 modulus n as hex.")
@cloup.option("--exponent", "exponent_hex", default="", help="v5 collapsed exponent d as hex.")
@cloup.option("--mask", "mask_hex", default="", help="v3 unwrap mask as hex.")
@cloup.option("-o", "--output", type=cloup.Path(path_type=Path), default=Path("."), show_default=True, help="Output directory or .mld file.")
@cloup.option("--force", is_flag=True, default=False, help="Overwrite an existing output file.")
def create_device(
    license_version: str,
    device_type: Optional[str],
    modulus_hex: str,
    exponent_hex: str,
    mask_hex: str,
    output: Path,
    force: bool,
) -> None:
    """Create a LicenseVersion 3 or 5 .mld device with built-in metadata."""
    log = logging.getLogger("create-device")
    try:
        license_number = int(license_version)
        if device_type is None:
            device_type = "android-tv" if license_number == 5 else "android-phone"
        metadata, identity = device_profile(device_type, license_number)
        if license_number == 5:
            if not modulus_hex or not exponent_hex:
                raise ValueError("LicenseVersion 5 needs --modulus and --exponent")
            device = Device(
                license_version=5,
                modulus=int(modulus_hex.strip(), 16),
                exponent=int(exponent_hex.strip(), 16),
                metadata=metadata,
            )
        else:
            if not mask_hex:
                raise ValueError("LicenseVersion 3 needs --mask")
            device = Device(
                license_version=3,
                mask=bytes.fromhex(mask_hex.strip()),
                metadata=metadata,
            )
        name = DeviceFormat.default_filename(license_number, metadata=metadata, identity=identity)
        out_path = output if output.suffix == ".mld" else output / name
        if out_path.exists() and not force:
            log.error("A file already exists at the path '%s', cannot overwrite.", out_path)
            return
        device.dump(out_path, overwrite=force)
    except (PyMonaLisaError, OSError, ValueError) as exc:
        log.error("[-] %s", exc)
        return
    log.info("Created MonaLisa %s LicenseVersion %s Device (.mld), %s", device_type, license_version, out_path.name)
    log.info(" + Security Level: v%s", license_version)
    log.info(" + Size: %s bytes", len(device.dumps()))
    log.info(" + Saved to: %s", out_path.absolute())


@main.command(name="license")
@cloup.argument("license_data", type=str)
@cloup.argument("device_path", type=cloup.Path(exists=True, dir_okay=False, path_type=Path))
@cloup.option_group(
    "Key filtering options",
    cloup.option(
        "-t",
        "--key-type",
        type=cloup.Choice(["CONTENT", "FULL"], case_sensitive=False),
        default="CONTENT",
        help="Filter keys by type",
    ),
)
def license_(
    license_data: str,
    device_path: Path,
    key_type: Optional[str],
) -> None:
    """
    Process a MonaLisa encoded license and extract decryption keys.

    LICENSE_DATA: Base64 encoded MonaLisa license string
    DEVICE_PATH: Path to MonaLisa device file (.mld)
    """
    log = logging.getLogger("license")
    try:
        loaded = Device.load(device_path)
        log.info("Loaded Device: %s", device_path.name)
        ticket_obj = Ticket(license_data.strip())
        log.info("Loaded Ticket: LicenseVersion %s", ticket_obj.license_version)
        if ticket_obj.dcid:
            log.info("Ticket DCID: %s", ticket_obj.dcid)
        cdm = Cdm.from_device(loaded)
        log.info("Loaded CDM")
        session_id = cdm.open()
        log.info("Opened CDM Session: %s", session_id.hex())
        try:
            cdm.parse_license(session_id, ticket_obj)
            log.info("License Parsed Successfully")
            keys = cdm.get_keys(session_id)
        finally:
            cdm.close(session_id)
    except (PyMonaLisaError, OSError, ValueError) as exc:
        log.error("[-] %s", exc)
        return
    log.info("Loaded %s Key(s)", len(keys))
    for key in keys:
        if key_type and key_type.upper() == "CONTENT":
            log.info("%s", key.key.hex())
        else:
            log.info("%s:%s", key.kid.hex(), key.key.hex())


@main.command(name="serve")
@cloup.argument("config_path", type=cloup.Path(exists=True, dir_okay=False, path_type=Path))
@cloup.option("-H", "--host", type=str, default="127.0.0.1", show_default=True, help="Bind host.")
@cloup.option("-p", "--port", type=cloup.IntRange(0, 65535), default=8080, show_default=True, help="Bind port.")
def serve_(config_path: Path, host: str, port: int) -> None:
    """Serve configured MonaLisa devices to RemoteCdm clients."""
    log = logging.getLogger("serve")
    try:
        config = load_config(config_path)
        config["host"] = host
        config["port"] = port
        serve_run(config)
    except (PyMonaLisaError, OSError, ValueError) as exc:
        log.error("[-] %s", exc)
        return
