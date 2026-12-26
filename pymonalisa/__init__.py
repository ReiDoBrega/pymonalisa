"""MonaLisa CDM package with separate LicenseVersion 3 and 5 devices.

Each device file belongs to one LicenseVersion (``MLD3`` or ``MLD5``); a
``Cdm`` binds to one loaded device and rejects tickets from another LicenseVersion.
The public API exposes the device loader, ticket parser, CDM, key/session models,
and the optional RemoteCdm client.
"""

from pymonalisa.cdm import Cdm
from pymonalisa.device import Device
from pymonalisa.device import DeviceFormat
from pymonalisa.device import device_profile
from pymonalisa.key import Key
from pymonalisa.remotecdm import RemoteCdm
from pymonalisa.session import Session
from pymonalisa.ticket import Ticket

__version__ = "0.2.1"
__authors__ = ["ReiDoBrega"]

__all__ = [
    "Cdm",
    "Device",
    "DeviceFormat",
    "Key",
    "RemoteCdm",
    "Session",
    "Ticket",
    "device_profile",
]
