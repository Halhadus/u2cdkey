# U2CDKey

U2CDKey turns an **Ultimate 2C B87 USB receiver** into a FIDO2/U2F security key. It supports passkeys, ES256 and Ed25519 credentials, PIN verification, credential management and owner-signed firmware updates. The device identifies over USB as **U2CDKey**.

> **User presence is automatic.** The receiver has no button or touch sensor, so operations proceed without a touch. Standard PIN verification still applies when required by the client or authenticator policy.

The firmware includes a bootloader and update tools for replacing the application or the entire Flash image. The MCU and external Flash do not provide a secure element or immutable secure boot. See [Security](SECURITY.md) for the trust model.

## Getting started

The build and installation tools run on Linux x86-64 with Python 3.11 or later.

```sh
git clone https://github.com/Halhadus/u2cdkey.git
cd u2cdkey
python3 tools/setup_workspace.py
```

Setup installs the SDK, compiler and Python environment in `workspace/`. An external workspace can be selected with `U2C_WORKSPACE` or `--workspace`; see [workspace configuration](docs/workspace.md).

Follow [installation](docs/installation.md) for USB permissions, receiver detection and first installation. For a receiver already running U2CDKey, use [firmware updates](docs/updates.md).

## Documentation

- [Installation](docs/installation.md): dependencies, supported OEM images, Lab bridge and bootloader installation.
- [Using U2CDKey](docs/usage.md): PIN, passkeys, credential management, SSH and Linux disk unlock.
- [Firmware updates](docs/updates.md): application, bootloader, full-image replacement and clean reinstall.
- [Workspace](docs/workspace.md): keys, backups, paths and build output.
- [Architecture](docs/architecture.md): memory layout, storage, cryptography and USB service.
- [Development](docs/development.md) and [testing](docs/testing.md): builds, automated tests and receiver diagnostics.
- [Hardware capabilities](docs/hardware.md): measured interfaces, crypto behavior and unsupported security controls.
- [Feature decisions](docs/feature-decisions.md): implementation candidates and deferred applications.
- [Recovery](docs/recovery.md): interrupted transfers and restoration.

## Features

**Done**: implemented. **Partial**: implemented with the limits shown. **Deferred**: a candidate listed with its rationale in [feature decisions](docs/feature-decisions.md). **N/A**: unavailable on this hardware or outside the FIDO application.

[Hardware capabilities](docs/hardware.md) describes the measured peripheral, crypto, Flash and power behavior. [Testing](docs/testing.md) covers automated checks and tests on a receiver.

### Protocols and credentials

| Capability | Status | Implementation / limit |
| --- | --- | --- |
| USB FIDO HID | Done | CTAPHID INIT, PING, CBOR, MSG, CANCEL and KEEPALIVE; channel allocation, busy and timeout handling; 2048-byte messages. |
| FIDO2 / WebAuthn authenticator | Done | CTAP2 MakeCredential, GetAssertion and GetNextAssertion over USB HID. |
| CTAP 2.3 | Done | GetInfo advertises `FIDO_2_0`, `FIDO_2_1` and `FIDO_2_3`; optional capabilities are reported individually. No FIDO certification is claimed. |
| U2F / CTAP1 | Done | Version, registration, authentication and check-only requests over USB HID. |
| Legacy WebAuthn AppID compatibility | Partial | CTAP1 commands and RP/AppID hash binding; AppID routing and facet validation are handled by the client. |
| ES256 | Done | P-256 with SHA-256; COSE algorithm `-7`; SDK PKE point arithmetic, ECDSA signing and verification. |
| Ed25519 | Done | COSE algorithm `-8`; Edwards point and modular multiplication, fixed-count scalar normalization and Monocypher SHA-512; deterministic signatures are generated twice and compared before use. |
| Non-discoverable credentials | Done | 64-byte native authenticated credential handles bound to the RP; imported resident IDs retain their original length; registration does not consume a resident slot. |
| Discoverable credentials / passkeys | Done | 64 resident slots backed by variable-length records. Available capacity also depends on metadata size. |
| RP and user metadata | Done | 253-byte RP IDs, 64-byte RP/user/display names and 64-byte user IDs; UTF-8 truncation respects code-point boundaries. |
| Discoverable account selection | Done | RP-scoped discovery and GetNextAssertion, filtered by credential protection and UV policy. |
| ExcludeList / allowList | Done | Up to 32 descriptors, with RP binding, handle authentication and duplicate-registration checks. |
| Encrypted credential archives | Done | PIN-authorized export/import of eligible resident credentials; preserves credential IDs, keys and extension secrets. No background synchronization. |
| Signature counters | Done | Device-bound credentials use persistent counter leases of 64 values; reboots may skip unused values. Backup-eligible credentials use a zero counter. |
| Attestation | Partial | FIDO2 packed self-attestation and `none` selection; U2F local attestation certificate. No manufacturer certificate chain or MDS entry. |
| Attestation format preference | Done | Selection between the supported `packed` and `none` formats. |
| Enterprise attestation / serial identity | N/A | Not implemented; no enterprise attestation or public hardware serial interface. |
| Selection command | Done | Acknowledged immediately under automatic user presence. |
| FIDO over USB CCID | Deferred | Unsupported; USB HID is the available transport. |
| NFC / contactless APDUs | N/A | The receiver has no NFC interface. |
| Physical touch / long-touch reset | N/A | The receiver has no button or touch sensor. |
| Hybrid / BLE / QR transport | N/A | The application uses USB only; the radio path is disabled. |

### PIN and extensions

| Capability | Status | Implementation / limit |
| --- | --- | --- |
| Standard ClientPIN | Done | Set/change PIN, persistent retries, temporary power-cycle blocking and retry exhaustion. |
| PIN/UV auth protocols 1 and 2 | Done | ECDH, protocol-specific KDF, encryption and MAC, with token permission and RP binding. |
| Permission-scoped session tokens | Done | MakeCredential, GetAssertion, credential management, Large Blob writes and authenticator configuration. |
| Persistent read-only credential management / PPUAT | Partial | Persistent `pcmr` tokens for RP/credential enumeration and encrypted identifier/store metadata. Conditional mediation requires platform support. |
| Credential Management | Done | Store metadata, RP/credential enumeration, credential deletion and user-info updates. |
| AlwaysUV | Done | Configurable user-verification requirement, also enforced for U2F requests. |
| Minimum PIN length | Done | Default 4 code points; configurable minimum, force-change state and disclosure to up to 8 configured RPs. |
| Maximum PIN length | Done | 63 UTF-8 bytes with code-point validation; returned by GetInfo. |
| PIN complexity policy / policy URL | Done | Optional standard configuration, Unicode pattern checks, force-change and RP-limited disclosure. Disabled by default; see [PIN policy](docs/pin-policy.md). |
| UV usage count metadata | N/A | `uvCountSinceLastPinEntry` describes built-in UV; the receiver uses a client-entered PIN. |
| Built-in biometric / on-device PIN input | N/A | User verification uses a client-entered PIN; no on-device input hardware. |
| `makeCredUvNotRqd` | Done | Supports non-UV non-resident creation when permitted. Resident creation requires PIN authorization when a PIN is configured. |
| `credProtect` | Done | Levels 1, 2 and 3, including protected discovery and UV-required credentials. |
| `credBlob` | Done | Up to 64 bytes per credential. |
| `hmac-secret` | Done | One or two salts, PIN protocols 1/2 and separate UV/non-UV derivation. |
| `hmac-secret-mc` | Done | Secret derivation during MakeCredential, consistent with UV-authenticated assertions. |
| WebAuthn PRF | Partial | Registration and assertion PRF through `hmac-secret-mc` and `hmac-secret`; credential-specific evaluation and browser integration are handled by the client. |
| `largeBlobKey` | Done | Per-credential key derivation and retrieval. |
| Large Blob array | Done | 4096-byte serialized array with fragmented writes, integrity validation and atomic bank replacement. |
| `encIdentifier` | Done | Per-reset random device identifier, encrypted with HKDF-derived AES-128-CBC and a fresh IV. Persistent PIN tokens authorize decryption. |
| `encCredStoreState` | Done | Stable across reads, GC and reboot; changes on resident creation, deletion, user-info updates and reset. No extra record or sector per mutation. |
| Conditional mediation / passkey autofill | Partial | Persistent read-only tokens and encrypted device/store metadata are implemented. Autofill also requires client support. |
| `thirdPartyPayment` / SPC primitives | Done | Authenticated flag in resident/non-resident handles, assertion output and Credential Management field `0x0c`. Payment UI is provided by the client. |
| `previewSign` | Deferred | U2CDKey has no compatible signing application. |
| ARKG | Deferred | Requires a compatible derivation/signing application and an independent key namespace. |
| `transportsForReset` | Done | GetInfo identifies USB as the reset transport. |
| Authenticator reset | Done | Clears PIN and credentials within the startup reset window; user presence is automatic. |
| Vendor command discovery | Done | GetInfo exposes the native vendor configuration identifier and supported authenticatorConfig subcommands. |

### Firmware and hardware

| Capability | Status | Implementation / limit |
| --- | --- | --- |
| Owner-signed application updates | Done | COSE_Sign1/ES256 authorization, digest/range/version validation before application erase. |
| Software verified boot | Done | The bootloader verifies the owner-signed application manifest and image digest. |
| Bootloader and full-Flash update | Done | Owner-signed full-image packages with an SRAM maintenance agent and per-sector hashes; boot header committed last. |
| Partition/layout replacement | Done | Full-image updates can replace partitioning and trust keys. Preserve-state updates require a compatible schema/layout. |
| State-preserving update | Done | Application updates retain the store. Full updates can preserve it and verify its digest before and after replacement. |
| Delegated application signing | Done | Owner-signed application-key certificates with generation/revocation checks. |
| Rollback policy | Partial | Application version/content floor. Owner-authorized full-image replacement can reset or replace that policy. |
| Update authorization expiration | Done | Version/generation-based authorization with no calendar expiry. |
| Immutable ROM Secure Boot | N/A | No supported immutable signed-boot chain for this target. |
| Secure element / physical extraction resistance | N/A | General-purpose MCU with external Flash; no secure element. |
| Documented permanent debug/OTP lock | N/A | Permanent debug/boot locks are not used; the documented ADC calibration eFuse is not a secure-boot facility. |
| Runtime interface controls | Done | SPI/I2C/UART/SWire, PWM/QDEC, audio/DFIFO and idle DMA/AES/PKE controls. RF TX/RX, DMA and IRQ are off; the shared modem/STimer domain is retained. RBG is enabled only for entropy collection. Gates are checked at lifecycle boundaries and remain volatile. |
| Flash write protection | Partial | 96 KiB block protection covers the bootloader and complete application. Checked writers unlock protected destinations temporarily and restore BP. |
| Credential-handle protection | Done | AES-256-CCM with RP-bound authenticated data and HKDF-derived keys. The external Flash is not physically encrypted. |
| Resident storage / GC | Done | Variable-length records, shared RP metadata, spare-sector garbage collection and atomic publication. |
| TRNG and DRBG | Done | Target entropy source with startup/runtime checks feeding HMAC-DRBG. |
| Hardware operand cleanup | Done | Explicit clear/readback of 16 AES key bytes and 160 documented PKE operand words, plus AES chaining reset. Failure blocks crypto operations. |
| P-256 input validation | Done | Canonical field coordinates, curve membership, signature scalar bounds and nonzero ECDH results. |
| Hardware-assisted crypto | Done | AES-128 encrypts metadata with software cross-check and operand cleanup. P-256 and Edwards point operations use the SDK PKE driver; Ed25519 scalar operations use bounded PKE commands; the maintenance agent uses PKE for signature validation. AES-256 remains software. |
| Shared runtime | Done | Versioned PKE/HMAC/SHA-256 XIP services and shared USB/Flash/PM code; application signatures bind the ABI, vector prefix and shared-build identity before erase. Bootloader/full-image replacement remains owner-authorized. |
| Health diagnostics | Done | Read-only boot/fault and peripheral-control status through `./u2cdkey device health`; no memory, key or entropy export. |
| Watchdog / USB service | Done | Cooperative polling during storage and credential management; watchdog service during normal operation. |
| Power management | Partial | Unused peripheral domains are held in reset or gated. USB suspend uses core wake with a 5 ms timer fallback. Deep sleep/32 KiB retention probes are included; current draw needs external measurement. |
| Automatic power-loss recovery for root rewrite | N/A | Interrupted bootloader programming may require physical recovery. |
| OpenPGP, PIV, OTP/OATH | Deferred | Additional protocol implementations, key objects and certificates exceed the available Flash budget on this 128 KiB target; support is not expected. |
| FIDO / FIPS certification | N/A | Not certified. |

## Specifications and dependencies

Protocol references: [FIDO specifications](https://fidoalliance.org/specifications/), [CTAP 2.2 guide](https://developers.yubico.com/CTAP/CTAP2.2.html), [CTAP 2.3 guide](https://developers.yubico.com/CTAP/CTAP2.3.html) and [authenticator capabilities](https://developers.yubico.com/Passkeys/Passkey_concepts/Security_key_capabilities/).

U2CDKey is licensed under [GPL-3.0-or-later](LICENSE). Third-party components retain their own licenses; versions and changes are listed in [SOURCES.md](SOURCES.md). See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines and [Issues](https://github.com/Halhadus/u2cdkey/issues) for bug reports.
