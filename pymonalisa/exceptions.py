"""Exception hierarchy used by the MonaLisa CDM and device codecs."""


class PyMonaLisaError(Exception):
    """Base exception for all pymonalisa errors."""


class TooManySessions(PyMonaLisaError):
    """The CDM already has the maximum number of open sessions."""


class InvalidSession(PyMonaLisaError):
    """No open session exists for the supplied identifier."""


class InvalidDevice(PyMonaLisaError):
    """A device is invalid, incomplete, or uses an unknown profile."""


class InvalidLicenseMessage(PyMonaLisaError):
    """A ticket or license message is invalid or cannot be unwrapped."""


class UnsupportedLicenseGeneration(PyMonaLisaError):
    """A ticket does not match a supported MonaLisa LicenseVersion."""


class GenerationMismatch(PyMonaLisaError):
    """A ticket LicenseVersion does not match the device LicenseVersion."""


class NoKeysLoaded(PyMonaLisaError):
    """No license has been parsed for the session yet."""


class InvalidKey(PyMonaLisaError):
    """A key, KID, IV, or key type is invalid."""


class CryptoError(PyMonaLisaError):
    """An AES or padding operation failed."""


class InvalidMldError(PyMonaLisaError):
    """A .mld device container or metadata table is malformed."""


class UnsupportedMldError(PyMonaLisaError):
    """A .mld container version is not supported."""


class RemoteCdmError(PyMonaLisaError):
    """A RemoteCdm request failed or returned malformed data."""


class ServeConfigError(PyMonaLisaError):
    """A serve configuration is invalid."""
