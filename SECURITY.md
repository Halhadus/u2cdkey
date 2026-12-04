# Security

Report security vulnerabilities using [private vulnerability reporting](https://github.com/Halhadus/u2cdkey/security/advisories/new). Include the affected version, reproduction steps and expected result. Ordinary bugs belong in [Issues](https://github.com/Halhadus/u2cdkey/issues).

## User presence and PIN

The receiver has no button. Firmware grants user presence automatically, including registration, authentication and reset. An application that has access to the USB interface can therefore initiate operations that would normally require a touch.

A CTAP PIN provides user verification. PIN retries, token permissions, RP binding and AlwaysUV are enforced by the authenticator. A PIN does not add a physical confirmation step.

## Firmware updates

The bootloader verifies an application's owner signature before booting it. Application updates check the signature, image digest, address range, version and shared-runtime compatibility before erasing the application. Delegated keys are limited to application updates.

The owner key can authorize a full-Flash image, including a new bootloader, trust key or partition layout. This also permits an intentional reset of update policy. Root replacement uses an SRAM maintenance program and commits the boot header last; a power failure during replacement can still leave the receiver without USB recovery.

## Credential archives

New resident credentials become exportable only when the owner enables that policy before registration. Their backup-eligibility flag remains fixed and their signature counter is zero. Existing device-bound credentials and non-resident handles are not exported. Imported credentials must be backup eligible; their original IDs, private keys and extension secrets are retained.

Archive transfers require a PIN-authorized configuration token. Files use Argon2id and authenticated AES-256-CCM; the host handles the archive key and any explicitly decrypted JSON contains private keys. Protect the passphrase and backups independently of the device. An application with a permitted PIN token can export eligible credentials without a physical confirmation. Factory reset destroys the on-device archive namespace and challenge-response key.

## Physical access

This receiver uses an MCU and external Flash, with no secure element or supported immutable secure-boot chain. Runtime SWire disabling and Flash block protection limit normal access but do not prevent extraction by an attacker with physical access. Full Flash backups contain authenticator secrets.

P-256 and Edwards point operations use the SDK PKE driver. Firmware validates public inputs, checks generated signatures, clears accelerator operands and restores the interface controls after operations.

AES-256 remains software. AES-128 metadata encryption is cross-checked against software, uses a bounded hardware operation and clears its key registers afterward. This is not transparent Flash encryption. The wrapping master and credential metadata are stored in external Flash; there is no protected hardware key. Encrypted GetInfo fields protect client metadata exchange, not physical Flash readout.

Returned-stack space is cleared after requests and secret ECC operations. Active contexts are cleared by their owners. The shared-service ABI uses caller-owned operands and hash contexts. USB callbacks select the active image's protocol state; PIN and storage state remain application-owned. Application manifests bind the shared-build identity and vector prefix; incompatible images are rejected before erase.

U2CDKey is experimental and is not FIDO- or FIPS-certified. Cryptographic dependencies and local changes are listed in [SOURCES.md](SOURCES.md).
