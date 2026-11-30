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

Native tests compile the firmware C code with modeled Flash and peripherals. P-256 uses OpenSSL in the test process; the receiver uses its PKE driver. Other test substitutions are recorded in the JSON report. The full suite needs the SDK/compiler and downloads them through the setup code if absent.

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

The functional suite requires a configured PIN. It exercises resident metadata, both algorithms and PIN protocols, account discovery, credential management, credProtect, hmac-secret extensions, Large Blobs, AlwaysUV configuration, U2F, token lifetime, storage capacity and persistence after reboot.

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

The root test submits unsigned, wrong-owner and wrong-scope requests and checks that recovery state is unchanged. It leaves the receiver in recovery. Unplug/replug and wait ten seconds to boot the application.

## Before first installation

```sh
./u2cdkey test preinstall --rebuild
```

This runs on the verified Lab bridge. It checks startup/Flash mapping, crypto drivers, entropy, USB diagnostics, protection registers and root policy. It temporarily writes diagnostic programs, then restores the starting Flash image. It is used before replacing an OEM root; an installed U2CDKey is tested with the device/root/functional commands above.

Keep the receiver connected during restoration. Recovery procedures and retained journal paths are documented in [recovery](recovery.md).
