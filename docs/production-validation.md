# Production validation

Run this sequence on a newly installed test receiver before enrolling real accounts. It covers first boot, reset/PIN policy, FIDO behavior, root rejection and owner-signed application/full-image replacement. The reset-policy test clears the FIDO PIN and credentials; it retains the owner authority.

Use the existing workspace and owner key. First installation requires a successful preinstall report bound to the current build. Commands below assume the normal `workspace/` directory; set `U2C_WORKSPACE` to an absolute external workspace path when needed.

## Install

```sh
export U2C_WORKSPACE="${U2C_WORKSPACE:-$PWD/workspace}"
./u2cdkey sign --version 1
./u2cdkey install --signature "$U2C_WORKSPACE/packages/application-v1.cose" --hardware-report "$U2C_WORKSPACE/reports/preinstall.json"
```

Review the plan, then apply it:

```sh
./u2cdkey install --signature "$U2C_WORKSPACE/packages/application-v1.cose" --hardware-report "$U2C_WORKSPACE/reports/preinstall.json" --write --accept-first-install-risk
```

Unplug and reconnect the receiver for its first production boot. The first installation replaces the OEM root and initializes an empty authenticator. Keep power connected while Flash is being written.

## Application and PIN policy

```sh
./u2cdkey test device --exercise --output "$U2C_WORKSPACE/reports/production-initial.json"
./u2cdkey test policy --allow-reset --output "$U2C_WORKSPACE/reports/production-policy.json"
./u2cdkey pin set
./u2cdkey test functional --capacity 64 --output "$U2C_WORKSPACE/reports/production-functional.json"
```

The device test checks health, framing, capabilities, unsigned-update rejection and ES256/Ed25519 signatures. The reset-policy test uses temporary PINs and finishes with the PIN unset. `pin set` then prompts for the PIN used by the functional suite. That suite exercises resident fields, both PIN protocols, credential management/protection, hmac-secret, encrypted metadata, payment authorization, Large Blobs, reboot persistence, U2F, token lifetimes and resident capacity. It removes its synthetic credentials on completion.

If the functional suite is interrupted, retain its journal in `state/functional-test.json`. Use `./u2cdkey test functional --cleanup` after correcting the transport problem.

## Signed application update and root rejection

For this initial validation, the application counter advances from 1 to 2. On an already-used receiver, choose counters above the current floor.

```sh
./u2cdkey sign --version 2
./u2cdkey update app --signature "$U2C_WORKSPACE/packages/application-v2.cose"
./u2cdkey update recovery --write
./u2cdkey test root --output "$U2C_WORKSPACE/reports/production-root.json"
./u2cdkey update app --signature "$U2C_WORKSPACE/packages/application-v2.cose" --wait-recovery --write
sleep 10
./u2cdkey test device --exercise --output "$U2C_WORKSPACE/reports/production-after-app-v2.json"
```

The root test stays in recovery. The following signed application update returns the receiver to the application. The negative root test checks rejection and stable status; successful programming is checked by the signed transfer and the subsequent application test.

## Signed bootloader/full-image replacement

```sh
./u2cdkey package-full --signature "$U2C_WORKSPACE/packages/application-v2.cose" --version 3
./u2cdkey update full --package "$U2C_WORKSPACE/packages/full-v3.zip"
./u2cdkey update recovery --write
./u2cdkey update full --package "$U2C_WORKSPACE/packages/full-v3.zip" --write --accept-root-rewrite-power-loss-risk
sleep 10
./u2cdkey test device --exercise --output "$U2C_WORKSPACE/reports/production-after-full-v3.json"
./u2cdkey test functional --capacity 64 --output "$U2C_WORKSPACE/reports/production-functional-after-full-v3.json"
```

The package includes the current bootloader, application and maintenance agent, preserves the compatible live store, and verifies sector/image hashes. The full-image authorization counter is 3; the application inside it remains signed at counter 2. Application and full-image authorization counters are independent of the public release and CTAP firmwareVersion.

Keep USB connected during root replacement. If transfer fails while the SRAM maintenance agent is running, retain power and retry the same full package with `--agent-already-running`; see [recovery](recovery.md).

Check that each JSON report ends with `all_passed: true` before continuing. If a step fails, retain its report and any operation journal for diagnosis; see [recovery](recovery.md).
