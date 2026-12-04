# Using U2CDKey

## PIN

Set a CTAP PIN after installation:

```sh
./u2cdkey pin set
```

Use `./u2cdkey pin change` to change it and `./u2cdkey pin retries` to check remaining attempts. Browsers and FIDO clients request this PIN when user verification is required.

## WebAuthn and passkeys

Open an account's security settings and choose the option to add a security key or passkey. Select the USB security key when the browser asks for an authenticator. The receiver appears as **U2CDKey**.

User presence is automatic: a touch prompt completes without a button press. PIN requirements still follow the request and authenticator policy. Services requiring a manufacturer-trusted attestation certificate may reject the key's self-attestation.

Deleting a resident credential on the device and removing a registered key from a website are separate operations. A factory reset removes all credentials and the PIN; the website's registration must then be replaced.

## Credential management

libfido2 provides `fido2-token` for inspecting the device and managing resident credentials:

```sh
fido2-token -L
fido2-token -I /dev/hidrawN
fido2-token -I -c /dev/hidrawN
fido2-token -L -r /dev/hidrawN
fido2-token -L -k example.com /dev/hidrawN
```

Use the device path returned by `-L`. `-L -r` lists relying parties, and `-L -k` lists credentials for an RP. See the [fido2-token manual](https://developers.yubico.com/libfido2/Manuals/fido2-token.html) for deletion, PIN and configuration commands.

## SSH

OpenSSH supports FIDO-backed `ed25519-sk` and `ecdsa-sk` credentials. For a resident credential requiring PIN verification:

```sh
ssh-keygen -t ed25519-sk -O resident -O verify-required -f "$HOME/.ssh/id_u2cdkey_sk"
```

Install the generated `.pub` key on the server. `ecdsa-sk` uses ES256 instead. The local private-key file contains a reference to the authenticator credential; resident credentials can be retrieved with `ssh-keygen -K`. See the [OpenSSH FIDO guide](https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html) for client/server configuration.

## Linux disk unlock

U2CDKey implements `hmac-secret`, which FIDO2 disk-unlock clients use to derive an unlocking secret. LUKS2 enrollment is available through [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html). Boot-time support depends on the distribution's initramfs and systemd configuration. Verify enrollment and boot-time unlock with the intended client and boot environment.

## Encrypted credential archives

`./u2cdkey archive info` reports the archive policy, eligible resident count and storage limits. With a standard CTAP PIN configured, `./u2cdkey archive policy --exportable on` enables backup eligibility for newly created resident credentials. Existing credentials keep their original policy. Use `off` to return to device-bound creation.

```sh
./u2cdkey archive export --output backup.u2ca
./u2cdkey archive import --input backup.u2ca
```

Both commands request the archive passphrase and standard PIN. Keep the archive and its passphrase separately. Exported archives preserve original credential IDs, private keys, user/RP metadata, HMAC seeds and Large Blob keys. Only eligible resident credentials are enumerated; device-bound and non-discoverable credentials are not exported. Existing PINs, session tokens, owner signing authority and calibration are not copied.

Imports publish atomically and reject conflicting credential IDs. An archive containing the global Large Blob array requires an empty destination authenticator. Wrong keys, damaged records and incomplete transfers do not publish imported credentials.

See [archive format](archive-format.md) for the file and record representation.
