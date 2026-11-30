# Architecture

U2CDKey runs on the Telink B87/TC32 receiver with 128 KiB external Flash and 32 KiB SRAM. The application exposes a FIDO USB HID interface. The bootloader and full-Flash maintenance agent provide the signed update transport.

## Flash layout

| Address range | Size | Contents |
| --- | --- | --- |
| `0x00000–0x05fff` | 24 KiB | Bootloader |
| `0x06000–0x07fff` | 8 KiB | Application manifests and update state |
| `0x08000–0x16fff` | 60 KiB | Application |
| `0x17000–0x1bfff` | 20 KiB | Credential/configuration journal, including spare sector |
| `0x1c000–0x1dfff` | 8 KiB | Two Large Blob banks |
| `0x1e000–0x1ffff` | 8 KiB | Receiver calibration/unit data |

## Credentials and persistence

Non-discoverable credentials use 64-byte AES-256-CCM handles bound to the RP. Resident records store these handles with variable-length RP/user metadata. RP records are shared between accounts from the same RP.

There are 64 logical resident slots. Long names and RP IDs consume more space, so the journal can fill before all slots are used. GetInfo reports an estimate based on maximum-size records; Credential Management reports available slots. Registration returns storage-full when either limit is reached.

Garbage collection copies live records to a spare sector, commits its header and then retires the source sector. Counter leases reserve blocks of 64 signature-counter values to reduce writes. Large Blob updates use a separate pair of banks.

## Boot and updates

The bootloader verifies the signed application manifest and image digest before handing control to the application. Application updates alternate manifest sectors and stage the version floor before erasing application sectors.

A full-Flash update first verifies an owner-signed manifest binding the target image, sector hashes and maintenance program. The program runs from SRAM, writes application/data sectors before bootloader sectors, and commits the boot header last. Preserve-state mode leaves the live store in place and verifies its digest before and after the write.

## Cryptography and peripherals

The target PKE driver handles P-256 and Edwards point operations. Monocypher supplies Ed25519 scalar and SHA-512 operations. AES-256 uses the BearSSL constant-time implementation with the mbedTLS CCM layer; hardware AES-128 is used for supported operations. HMAC/DRBG and dependency versions are listed in [SOURCES.md](../SOURCES.md).

USB polling and watchdog service continue during long operations. The application disables the unused radio path and retains USB suspend/resume handling. Runtime SWire disabling and reversible Flash block protection are applied during normal operation. The [security document](../SECURITY.md) describes the trust boundary.
