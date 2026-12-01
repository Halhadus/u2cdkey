# Architecture

U2CDKey runs on the Telink B87/TC32 receiver with 128 KiB external Flash and 32 KiB SRAM. The application exposes a FIDO USB HID interface. The bootloader and full-Flash maintenance agent provide the signed update transport.

## Flash layout

| Address range | Size | Contents |
| --- | --- | --- |
| `0x00000–0x06fff` | 28 KiB | Bootloader |
| `0x07000–0x08fff` | 8 KiB | Application manifests and update state |
| `0x09000–0x16fff` | 56 KiB | Application |
| `0x17000–0x1bfff` | 20 KiB | Credential/configuration journal, including spare sector |
| `0x1c000–0x1dfff` | 8 KiB | Two Large Blob banks |
| `0x1e000–0x1ffff` | 8 KiB | Receiver calibration/unit data |

## Credentials and persistence

Non-discoverable credentials use 64-byte AES-256-CCM handles bound to the RP. Resident records store these handles with variable-length RP/user metadata. RP records are shared between accounts from the same RP.

There are 64 logical resident slots. Long names and RP IDs consume more space, so the journal can fill before all slots are used. GetInfo reports an estimate based on maximum-size records; Credential Management reports available slots. Registration returns storage-full when either limit is reached.

Garbage collection copies live records to a spare sector, commits its header and then retires the source sector. Counter leases reserve blocks of 64 signature-counter values to reduce writes. Large Blob updates use a separate pair of banks.

## Boot and updates

The bootloader verifies the signed application manifest and image digest before handing control to the application. Application updates alternate manifest sectors and stage the version floor before erasing application sectors. Application and maintenance-agent transfer data share one 4 KiB SRAM sector buffer and are programmed at sector boundaries. An interrupted transfer restarts at BEGIN; incomplete sectors are never accepted as a bootable image.

A full-Flash update first verifies an owner-signed manifest binding the target image, sector hashes and maintenance program. The program runs from SRAM, writes application/data sectors before bootloader sectors, and commits the boot header last. Preserve-state mode leaves the live store in place and verifies its digest before and after the write.

## Cryptography and peripherals

P-256 uses the SDK PKE driver for point arithmetic, ECDSA and ECDH. Ed25519 uses the SDK Edwards PKE with Monocypher scalar/SHA-512 code and deterministic re-signing and constant-time signature comparison. Both signature paths check their output before returning it. The Ed25519 check detects mismatches between the two signing passes; it is not an independent signature verifier and does not detect all common-mode faults. Driver entry points enable their clock/reset domains; completion clears operands and restores the idle policy.

AES-256 uses BearSSL through the Mbed TLS CCM layer. Encrypted GetInfo metadata uses AES-128-CBC; a bounded accelerator operation is compared with the software result and its operands are cleared. The SRAM maintenance agent retains SDK PKE public-signature verification.

USB polling and watchdog service continue during long operations. The application disables the unused radio path and retains USB suspend/resume handling. Runtime SWire disabling and reversible Flash block protection are applied during normal operation. The [security document](../SECURITY.md) describes the trust boundary.

## Peripheral lifecycle

The bootloader, application and maintenance agent apply the same SPI/I2C/UART/SWire, PWM/QDEC, audio/DFIFO and idle DMA/AES/PKE reset/clock controls. RF TX/RX, RF DMA and RF interrupts are disabled; the shared modem/STimer clock domain remains available for timing. Receiver clock trials confirmed that disabling clock1 bit 0 stops STimer. USB-SWire access is disabled separately. The RBG is released only while collecting entropy. USB, MSPI, timer and algorithm-domain dependencies are preserved. Startup, USB reset and suspend/wake paths verify the applicable controls. A bus reset during a request defers session and operand cleanup until that request unwinds.

AES key registers and documented PKE operand words are cleared explicitly. AES reset also clears the observed chaining context. Reserved gaps in the operand banks are left untouched. Register readback failure latches a crypto fault.

Normal operation sets Flash BP to protect the lower 96 KiB. This includes the bootloader, manifest area, complete application and first journal sector. Scoped writers inspect BP and unlock only when the destination is protected, verify the result and restore the previous BP value. BP does not prevent reads or authenticate firmware.

## Link and encoding choices

Constant GetInfo fields are generated as CBOR by `tools/gen_info.py`; PIN state, policy, capacity and version remain runtime values. The generator's `--check` mode detects a stale header.

The build separates functions in the pinned SDK power-management object to allow section garbage collection without rewriting their instructions. Constant-time AES-256, both credential algorithms, all 64 logical slots, metadata limits and signed full-image replacement remain enabled.

## Shared runtime

Layout 6 stores the shared driver table at `0x2c00`. ABI 2 contains six SDK PKE entry points, four HMAC entry points and six SHA-256 context functions. Curve descriptors, operands and hash contexts belong to the caller; USB, PIN state and storage globals are not shared. The application validates the table before using it.

The bootloader's XIP code starts above the service table. An application's copied SRAM prefix must stay at or below `0x2800`, so it cannot shadow that code. The linker checks both boundaries. Signed application manifests carry ABI version `2` and the prefix length; incompatible requests are rejected before erase. Full-image updates can replace the bootloader, table, application and layout together.

## Encrypted metadata and schema 7

The device identifier and store-state seed are random values generated at initialization/reset. Persistent PIN tokens remain separate for PIN protocols 1 and 2. GetInfo uses the protocol selected by the most recent persistent-token request; this selection persists across reboot. Each encrypted field uses a fresh IV and its specified HKDF label.

The store state is reconstructed with HMAC-DRBG from per-reset seed material and the latest committed resident-record generation. Creation, deletion and user-information updates change that generation atomically with the record. GC copies its original generation. This avoids another Flash write or per-credential state payload.

Schema 7 adds 32 bytes to core configuration; credential/RP record sizes and metadata limits remain unchanged. Schema 6 is not silently reformatted. A device using an older layout/store needs an owner-authorized full replacement or a fresh installation.

The SDK driver uses a 12-byte scratch block at `0x840190`, between the vectors and RAM code. The linker reserves the same block in both root and application images, so SDK scratch writes cannot overlap either image's private data. ECDSA nonces are supplied by the caller; the shared signing entry rejects a null nonce. The Lab shared-driver probe reserves its corresponding scratch at the end of the native plugin arena.
