# Firmware updates

Application updates replace the authenticator image. Full-Flash updates can also replace the bootloader, owner key, partition layout and stored data. Both use owner-signed packages; commands show a plan until `--write` is supplied.

## Application update

Build using the receiver's owner public key and sign with the matching private key. Select a version above the installed update floor:

```sh
./u2cdkey build
./u2cdkey sign --version 2
./u2cdkey install --signature workspace/packages/application-v2.cose
./u2cdkey install --signature workspace/packages/application-v2.cose --write
```

For an installed U2CDKey, `install` enters root recovery and transfers the signed application. PIN, credentials and Large Blobs are retained.

The lower-level commands are useful when the receiver is already in recovery:

```sh
./u2cdkey update recovery --write
./u2cdkey update app --signature workspace/packages/application-v2.cose --wait-recovery --write
```

`sign --image /path/to/bundle.bin` and `update app --image /path/to/bundle.bin` select a prebuilt 57344-byte application bundle. Use the same image for signing and transfer.

## Bootloader and full-Flash update

Full-image composition uses the current build, a signed application and the same receiver's [registered backup](workspace.md#receiver-backups):

```sh
./u2cdkey package-full --signature workspace/packages/application-v2.cose --version 3
./u2cdkey update full --package workspace/packages/full-v3.zip
./u2cdkey update recovery --write
./u2cdkey update full --package workspace/packages/full-v3.zip --write --accept-root-rewrite-power-loss-risk
```

The default policy preserves the live PIN/credential/Blob store. It requires a compatible layout and storage schema. The signed target image supplies calibration bytes from the registered backup.

The full-package authorization version must satisfy the running root's update floor. The application version inside the image is a separate signed value. Delegated application keys cannot authorize a full-Flash update.

Root programming requires uninterrupted power. If transfer fails while the SRAM agent is running, keep USB connected and retry the same package with `--agent-already-running`. See [recovery](recovery.md).

## Clean reinstall

To clear the PIN, credentials, Large Blobs and update policy while retaining the owner key, build a full image with an application signed at version 1:

```sh
./u2cdkey sign --version 1 --output workspace/packages/reinstall-application-v1.cose
./u2cdkey package-full --signature workspace/packages/reinstall-application-v1.cose --version 100 --replace-all --output workspace/packages/reinstall-full-v100.zip
./u2cdkey update full --package workspace/packages/reinstall-full-v100.zip
./u2cdkey update recovery --write
./u2cdkey update full --package workspace/packages/reinstall-full-v100.zip --write --accept-root-rewrite-power-loss-risk
```

Here `100` is the transfer authorization: choose a value above the current floor. It is consumed by the old root and is not retained as the new application's floor. The replacement image contains the version-1 application manifest and an empty store. After reboot, the normal application update sequence can continue at version 2.

This operation removes resident and non-resident credentials: the empty store generates new authenticator master material on startup. Calibration and the owner public key are retained. The CTAP PIN must be set again. A standard CTAP factory reset clears authenticator data but does not reset the bootloader's update floor.

## Layout and shared runtime

Layout 6 uses a 28 KiB root and a 56 KiB application. The application calls ABI 2 PKE/HMAC/SHA-256 driver functions in root Flash; curve descriptors, operands, hash contexts, USB and authorization state belong to the caller. Application manifests include the required ABI and copied-SRAM bound. An incompatible application is rejected before erase. Update the root and application together in an owner-signed full image when changing this interface.

Storage schema 7 adds the encrypted metadata state and PIN-policy fields. Preserve-state mode requires the same supported layout and schema; it does not migrate an older store. Use a clean `--replace-all` full image when moving from an incompatible installation.

## Owner/key/layout changes

`tools/full_flash.py compose` and `pack` support custom full images. The current owner signs the replacement image; the image can contain a bootloader using a new trust key. Use `--replace-all` for a new layout, or provide a migration compatible with the existing store before using preserve-state mode.

## Delegated application signing

`tools/sign.py delegate` creates an owner-signed application-key certificate with a generation number. `tools/sign.py sign --certificate ... --root-public ...` uses a delegated signer. The bootloader enforces the delegation generation and application version. Use the owner key for full-Flash replacement.

Application/delegation authorizations have no calendar expiry. Public release versions, the CTAP build identifier and signed update counters are independent.
