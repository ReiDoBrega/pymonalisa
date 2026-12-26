<p align="center">
  <img src="https://raw.githubusercontent.com/ReiDoBrega/pymonalisa/main/docs/images/pymonalisa-logo.png" alt="pymonalisa - MonaLisa DRM" width="520"><br>
  <sup><em>MonaLisa LicenseVersion 3 / 5 CDM in Python</em></sup>
</p>

# pymonalisa

A Python library and command-line tool to decrypt MonaLisa DRM license tickets using MonaLisa Content Decryption Module.

## Installation

```shell
pip install pymonalisa
```

Or run directly from a checkout:

```shell
python -m pymonalisa --help
```

## Devices

MonaLisa uses separate device files for each LicenseVersion:

- `MLD5` — LicenseVersion 5
- `MLD3` — LicenseVersion 3

A device file contains only the material needed by its LicenseVersion:

| LicenseVersion | Device fields | Ticket fields |
| --- | --- | --- |
| 5 | `n`, `d = d1 * (t0 + d2)` | `primary_block` (128 B), `aes_block` (48 B) |
| 3 | `mask` | `primary_block` (32 B), `aes_block` (48 B) |

Create a device with built-in profile metadata:

```shell
# LicenseVersion 5 (android-tv)
python -m pymonalisa create-device -l 5 -t android-tv --modulus "<hex n>" --exponent "<hex d>" -o LV5 --force

# LicenseVersion 5 (android-phone)
python -m pymonalisa create-device -l 5 -t android-phone --modulus "<hex n>" --exponent "<hex d>" -o LV5 --force

# LicenseVersion 3 (android-phone)
python -m pymonalisa create-device -l 3 -t android-phone --mask "<hex mask>" -o LV3 --force
```

Inspect a device:

```shell
python -m pymonalisa inspect LV5/monalisa_android-tv_v5.2.8-921150de_0292_lv5.mld
```

## License Processing

Process a MonaLisa ticket and extract its decryption key:

```shell
# LicenseVersion 5
python -m pymonalisa license \
  "AAAADgUwAAAAAAAAAAdrHAMmAQEASDVEQ0lELVYzLVAxLTIwMjYxMTE5LTIwMTA0NC1NRDc0N0RBNS0xNzg1MjE5MzM4LUU1QjU3RAEQcMHbn2aue/wLGYFpS2aNngMCAJhAAIAHTUK9DAGk0EO0+dsQv2E2ZiUYCpnHMJ40Yx/KrcIPsezDbKiqEvCOb6GQIgdfoWc+p59TJXrRLr0/fzJuznT3dq0NIb+qZzdvmxRF04LDpR5oXB0RbwrjF/M0Y/oqGEVSUKmoQaUZg3rPB4sT3TvwasTRXy9RpEANO1zNIuUTlgIQxPPew5UYQhKhOg3UrJqXLQQBAwMDADkBADA0rtlsn9hCzv/n++zHSoA7/Gb42wZEE5rhb6UR8rkmXooM6TRGhkU+4t7DGGTs5nQBAQECASADBACYQACADKDX7yXDcz8wsmj6TNUQZkH1Gk1uMaSqgSKYuQq7zSfxQ8qwUw/CllcWacND71fW9R5Phw111CK/Xf6HTHqbO4igdOzBwn4OXIrobkvLYflvLYn3hRfEK42BbltoKapFGynmrmEjElcNncuop9l+NDFhBEB04wBKXdkwaZ0iKM4DEIDB259mrnv8CxmBaUtmjZ4EAQMEBQATARBwwdufZq57/AsZgWlLZo2eAP8GADQBEIDB259mrnv8CxmBaUtmjZ4AIJEwY9jYp+l8XXNqgcZnYMcp8ETrxBvtsrUpVhMsxp3g" \
  LV5/monalisa_android-tv_v5.2.8-921150de_0292_lv5.mld

# LicenseVersion 3
python -m pymonalisa license \
  "AAAADgMAAAAAAAAAAAdoOMmrAQEASDVEQ0lELVYzLVAxLTIwMjMwNTE5LTExMzU1MS1NRDc0N0RBNS0xNzAxNDk5MTk0LUY3QzI0RQEQcMHbn2aue/wLGYFpS2aNngMCAClAACDF6L9MLTziyAJEb/De9Wt3hQTPrsn6OdgmKfKy3f1GJAIBIAQBAwMDADkBADAO6rMElVdCzn4qTDuh9OH2ZX0JzyFLg5MZybVnLFIt51pQEYzFJ5+SnH+TzvsWD0QBAQECASADBAApQAAg5gZwlMJTXUSXTTX2QyDtSSQ+9245sEfe2bkROLfWXB8DASEEAQMEBQAEAQEBAP8GACUBASEAIIqfKIZUu5hrDJMJF+t+7JPPlmzSFvd8we6/KiAdkhOU" \
  LV3/monalisa_android-phone_v3.0.5-b7bfbf64_c665_lv3.mld
```

Example output:

```text
2026-01-01 00:00:00 [I] pymonalisa : pymonalisa version 0.2.1 Copyright (c) 2025-2026 pymonalisa Team
2026-01-01 00:00:00 [I] pymonalisa : MonaLisa Content Decryption Module for Python
2026-01-01 00:00:00 [I] pymonalisa : Run 'pymonalisa --help' for help
2026-01-01 00:00:00 [I] license : Loaded Device: monalisa_android-tv_v5.2.8-921150de_0292_lv5.mld
2026-01-01 00:00:00 [I] license : Loaded Ticket: LicenseVersion 5
2026-01-01 00:00:00 [I] license : Ticket DCID: H5DCID-V3-P1-20261119-201044-MD747DA5-1785219338-E5B57D
2026-01-01 00:00:00 [I] license : Loaded CDM
2026-01-01 00:00:00 [I] license : Opened CDM Session: <session id>
2026-01-01 00:00:00 [I] license : License Parsed Successfully
2026-01-01 00:00:00 [I] license : Loaded 1 Key(s)
2026-01-01 00:00:00 [I] license : f43e52a3167248fa31c4c31afede810c
```

Inspect a ticket without decrypting it:

```shell
python -m pymonalisa ticket "<ticket string>"
```

## Options

- `-v, --version`: Print version information
- `-d, --debug`: Enable DEBUG-level logs
- `create-device`: Build a LicenseVersion 3 or 5 device
- `inspect`: Inspect a `.mld` device
- `ticket`: Show ticket LicenseVersion, DCID, and block sizes
- `license`: Decrypt a ticket with a matching device
- `license -t, --key-type CONTENT|FULL`: Select key output format (default: CONTENT)
- `serve`: Serve configured devices to remote CDM clients

## Usage

Example Python code:

```python
from pymonalisa import Cdm, Device, Ticket

# Load the MonaLisa device
device = Device.load("LV5/monalisa_android-tv_v5.2.8-921150de_0292_lv5.mld")

# Parse the ticket
ticket = Ticket(
    "AAAADgUwAAAAAAAAAAdrHAMmAQEASDVEQ0lELVYzLVAxLTIwMjYxMTE5LTIwMTA0NC1NRDc0N0RBNS0xNzg1MjE5MzM4LUU1"
    "QjU3RAEQcMHbn2aue/wLGYFpS2aNngMCAJhAAIAHTUK9DAGk0EO0+dsQv2E2ZiUYCpnHMJ40Yx/KrcIPsezDbKiqEvCOb6GQ"
    "IgdfoWc+p59TJXrRLr0/fzJuznT3dq0NIb+qZzdvmxRF04LDpR5oXB0RbwrjF/M0Y/oqGEVSUKmoQaUZg3rPB4sT3TvwasTR"
    "Xy9RpEANO1zNIuUTlgIQxPPew5UYQhKhOg3UrJqXLQQBAwMDADkBADA0rtlsn9hCzv/n++zHSoA7/Gb42wZEE5rhb6UR8rkm"
    "XooM6TRGhkU+4t7DGGTs5nQBAQECASADBACYQACADKDX7yXDcz8wsmj6TNUQZkH1Gk1uMaSqgSKYuQq7zSfxQ8qwUw/CllcW"
    "acND71fW9R5Phw111CK/Xf6HTHqbO4igdOzBwn4OXIrobkvLYflvLYn3hRfEK42BbltoKapFGynmrmEjElcNncuop9l+NDFh"
    "BEB04wBKXdkwaZ0iKM4DEIDB259mrnv8CxmBaUtmjZ4EAQMEBQATARBwwdufZq57/AsZgWlLZo2eAP8GADQBEIDB259mrnv8"
    "CxmBaUtmjZ4AIJEwY9jYp+l8XXNqgcZnYMcp8ETrxBvtsrUpVhMsxp3g"
)

# Create CDM and open a session
cdm = Cdm.from_device(device)
session_id = cdm.open()

try:
    # Parse the license
    cdm.parse_license(session_id, ticket)

    # Get content keys
    for key in cdm.get_keys(session_id):
        print(f"{key.kid.hex()}:{key.key.hex()}")
finally:
    # Close the session
    cdm.close(session_id)
```

## Key Types

- `CONTENT`: content decryption key with its 16-byte KID

The extracted key is stored as `key.key` and the content KID as `key.kid`.

## LicenseVersion Flow

### LicenseVersion 5

1. `c = int.from_bytes(primary_block, "big")`
2. `message = pow(c, d, n).to_bytes(128, "big")`
3. PKCS#1 v1.5 unpad to a 32-byte AES payload.
4. AES-CBC decrypt `aes_block` with that payload and zero IV.
5. PKCS#7 unpad.
6. `key = plain[:16] XOR 0x30`, `kid = plain[16:32]`.

### LicenseVersion 3

1. AES-CBC decrypt `primary_block` with zero key and IV = `aes_block`.
2. PKCS#7 unpad and check outer CRC16.
3. XOR body with device `mask`, check inner CRC16.
4. `key = out[:16]`, `kid = out[16:32]`.

## Remote CDM

```shell
python -m pymonalisa serve serve.yml -H 127.0.0.1 -p 8080
```

`serve` and `RemoteCdm` use the same LicenseVersion device blobs. Send a raw ticket string
to `parse_license`. See `serve.example.yml` for the configuration mapping devices to names and users.

## Ticket Acquisition

To obtain a MonaLisa ticket for a given LicenseVersion, use the matching parameters in the manifest request:

| Parameter | LicenseVersion 3 | LicenseVersion 5 |
| --- | --- | --- |
| `dcdv` | `3` | `5` |
| `src` | `02022001010037000000` | `04022001010037000000` |
| `k_ver` | `7.3.6` | `10.7.0` |
| `agent_type` | `366` | `446` |
| `ccsn` | matching device `ccsn` | matching device `ccsn` |
| `k_uid` | matching device `k_uid` | matching device `k_uid` |
| `bid` | quality-dependent | `1020` for 4K |

The `ccsn` and `k_uid` values must match the device profile used to create the `.mld`:

| Profile | LicenseVersion | `ccsn` | `k_uid` |
| --- | --- | --- | --- |
| `android-tv` | 5 | `0292f8d3e8b9b046fa7ac35a47d0288c` | `fddfc2bf81026f025b5c1371f19da012` |
| `android-phone` | 5/3 | `913b137e1dee89b3834b5e48c4a82040` | `df966533b4b92eb261ec0182e2acb7f2110c` |

After receiving the ticket, decrypt it with a device of the same LicenseVersion. The content KID comes from the unwrapped ticket payload, not from the DCID.

## Device Blob Format

All integers are big-endian. Metadata is a binary TLV table with device-blob style fields:

```text
uint16 count
repeated: uint16 name_len, name UTF-8, uint32 value_len, value UTF-8
```

### `MLD5`

```text
"MLD5"  4 bytes
version 1 byte (5)
n_len   2 bytes, n bytes
d_len   2 bytes, d bytes
meta_len 2 bytes, meta TLV bytes
CRC32   4 bytes over everything before it
```

### `MLD3`

```text
"MLD3"  4 bytes
version 1 byte (5)
payload_len 2 bytes
payload = meta_len 2 bytes + meta TLV bytes + mask bytes
CRC32   4 bytes over everything before it
```

Metadata fields include `architecture_name`, `company_name`, `model_name`, `build_info`,
`device_name`, `product_name`, `monalisa_drm_version`, `apk_version`, and `package_name`.

## Notes

- LicenseVersion 3 and LicenseVersion 5 are supported.
- Each device supports exactly one LicenseVersion.
- The ticket LicenseVersion must match the device LicenseVersion.
- Ticket decryption is local; no license server request is made by the CDM.
- Ticket bodies are not echoed in errors or representations.

## License

This project is intended for educational and research purposes only, check the [LICENSE](LICENSE).

© 2026 ReiDoBrega
