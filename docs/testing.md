# Testing

## Automated tests

From the U2CDKey directory:

```sh
workspace/env/venv/bin/python tools/ci.py
workspace/env/venv/bin/python tools/ci.py --full
```

| Suite | Coverage | Output directory |
| --- | --- | --- |
| Native | CTAP/U2F, PIN protocols, signatures, credentials, configuration, update authorization, storage and USB request handling | `workspace/build/native/` |
| Sanitizers | ASan/UBSan, 100,000 fuzz inputs and repeated credential replacement | `workspace/build/native/` |
| Full | TC32 builds, startup/link layout, preinstall diagnostics and peripheral/transport models, plus native tests | `workspace/build/ci-target/`, `workspace/build/ci-hardware/` |

Native tests compile the firmware C code with modeled Flash and peripherals. Protocol models use OpenSSL for P-256; a separate suite compiles the actual BearSSL backend and checks RFC 6979, ECDH and independent signatures. The receiver uses the SDK PKE driver; the software-backend suite is a separate reference test. Other test substitutions are recorded in the JSON report. The full suite needs the SDK/compiler and downloads them through the setup code if absent.

Shared-runtime regressions check manifest ABI/build-identity binding, USB callbacks and CBOR helpers. Differential tests compare credential CCM and HKDF with independent host implementations; the full suite also checks shared SRAM boundaries, imported addresses and store reset coverage. Boundary regressions check Large Blob parameter combinations and error codes, extension prerequisites, PIN-token permissions, unknown CBOR keys, HID cancellation, channel arbitration, resynchronization and write deadlines.

For a build using the configured owner key, `./u2cdkey test offline --rebuild` runs the complete suite against `build/firmware/` and rebuilds its preinstall programs.

## Installed receiver

Close browsers and other programs using the key before running device tests.

```sh
./u2cdkey test device --exercise --output workspace/reports/device.json
```

This checks CTAPHID framing, GetInfo, unsigned-update rejection and ES256/Ed25519 registration/assertion signatures. It creates non-discoverable test credentials. If PIN authorization is required, the test prompts for it.

```sh
./u2cdkey test functional --output workspace/reports/functional.json
```

The functional suite requires a configured PIN. It exercises resident metadata, both algorithms and PIN protocols, account discovery, credential management, credProtect, hmac-secret extensions, Large Blobs, AlwaysUV configuration, U2F, token lifetime, storage capacity, encrypted metadata, payment flags, legacy/CTAP2 cross-use and persistence after reboot.

The suite creates synthetic accounts and removes them afterward. It temporarily changes AlwaysUV when needed and restores the original setting. Token-lifetime checks include a 62-second wait; capacity testing and cleanup can take several minutes.

The report ends with `complete: true` and `all_passed: true` on success. If interrupted, resume cleanup before starting another run:

```sh
./u2cdkey test functional --cleanup
```

The cleanup journal is `workspace/state/functional-test.json`. It identifies the test accounts and Blob entries to remove.

## Bootloader authorization

```sh
./u2cdkey update recovery --write
./u2cdkey test root
```

The root test submits unsigned and wrong-owner requests and checks that recovery state is unchanged. The report identifies the owner-signed wrong-scope check as not run unless both `--scope-signature` and `--recovery-signature` are supplied. These fixtures must authorize the built image with consecutive bounded counters; the recovery signature has application scope and the preceding signature differs only in scope. Use `./u2cdkey test root --scope-signature PATH --recovery-signature PATH` to include this check. It leaves the receiver in recovery. Unplug/replug and wait ten seconds to boot the application.

## Before first installation

```sh
./u2cdkey test preinstall --rebuild
```

This runs on the verified Lab bridge. It checks startup/Flash mapping, crypto drivers, entropy, USB diagnostics, protection registers and root policy. It temporarily writes diagnostic programs, then restores the starting Flash image. It is used before replacing an OEM root; an installed U2CDKey is tested with the device/root/functional commands above.

Keep the receiver connected during restoration. Recovery procedures and retained journal paths are documented in [recovery](recovery.md).

## Hardware hardening checks

The preinstall suite checks the same interface-control and operand-cleanup functions linked into the firmware. It writes public markers to the documented AES/PKE registers, clears them and verifies readback. A separate fixed-address probe exercises all supported BP ranges, protected/unprotected cross-page writes and rejected addresses. Only the diagnostic Flash range at `0x14000..0x1dfff` is writable. The suite saves and restores the complete original Flash image and status. Ed25519 uses its standalone HID profile, which exercises production deterministic double-signing. Returned signatures are checked against an independent host implementation; altered signatures and noncanonical scalars are rejected by the host verifier. The smaller Lab CDC RPC profile remains unqualified for Ed25519.

P-256 profiles include canonical small-coordinate controls and out-of-field coordinate aliases. Crypto profiles also check signed/unsigned TC32 division, SHA-512 boundary lengths and the Ed25519 signing path. Native tests inject a mismatch in each signing pass and check rejection and output zeroization. Timed suspend checks reapply the interface policy and cleanup after wake. OTP, eFuse programming, SRP and unknown MDEV controls are not exercised.

The installer accepts a complete report from the supported diagnostic suite, bound to the firmware build. Required checks and complete Flash/status restoration must pass. An outdated, incomplete or mismatched report blocks installation.

## PIN policy/reset suite

Run this only on a test authenticator. It deletes FIDO credentials and the PIN; the owner signing authority and firmware remain unchanged.

```sh
./u2cdkey test policy --allow-reset --output workspace/reports/policy.json
```

The suite tests forced PIN changes, weak-pattern/reuse rejection, policy persistence, RP-limited disclosure and identifier rotation. It leaves the PIN unset, so set a PIN again before the functional suite.

## Extended Lab checks

The extended checks cover the production peripheral policy, returned-stack clearing, AES-128 known-answer/cleanup, factory shadow and read-only Flash capability checks, SDK PKE operations and the shared interface XIP driver table. Public vectors are verified with an independent host implementation.

Bounded deep-sleep and 32 KiB retention probes return to the canonical Lab image. A complete Flash/status restore is checked at the end. These probes do not install the production root. The installed root, signed application/full-image update and final application must also be checked after installation; see [updates](updates.md).

Permanent debug lock, protected hardware secrets, die-level voltage/glitch resistance and current consumption are not established by a USB register read. The report distinguishes the measurements available through firmware from checks requiring external equipment.

Read-only application health is available with:

```sh
./u2cdkey device health
```

The suspend check acknowledges its request before sleeping, reinitializes USB after wake, and reads the retained result through a fresh HID channel. It is an internal timer-suspend test, not a host-controlled USB bus-suspend measurement. Staged signed-root checks run before this profile. If `--allow-power-cycle` is enabled and Lab is unavailable during cleanup, the terminal asks for a receiver power cycle and continues restoration. Such reconnections are recorded rather than counted as an automatic wake.

Shared-service checks run each of P-256 public-key derivation, signing, verification, ECDH, SHA-256 and HMAC in separate requests. Each operation uses six public vectors and returns a status and timing. A transport failure triggers Lab rediscovery before the next independent check; completed results and the last shared-operation marker remain in the report.

The timer-domain probe measures STimer progression under controlled clock/reset settings within a bounded SRAM loop, then restores the original controls. The root and each HID profile also report timer progression and clock/reset readback. The root trace records Flash-protection entry, Flash-protection completion and signature/image-verification completion separately.

For the first production boot, reset/PIN policy and signed application/bootloader update sequence, see [production validation](production-validation.md).
