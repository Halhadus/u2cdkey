# Using U2CDKey

## PIN

Set a CTAP PIN after installation:

```sh
./u2cdkey pin set
```

Use `./u2cdkey pin change` to change it and `./u2cdkey pin retries` to check remaining attempts. Browsers and FIDO clients request this PIN when user verification is required.

## WebAuthn and passkeys

Open an account's security settings and choose the option to add a security key or passkey. Select the USB security key when the browser asks for an authenticator. The receiver appears as **U2C Key NT 10**.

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

U2CDKey implements `hmac-secret`, which FIDO2 disk-unlock clients use to derive an unlocking secret. LUKS2 enrollment is available through [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html). Boot-time support depends on the distribution's initramfs and systemd configuration. OpenSSH and disk-unlock integration are not yet covered by this project's integration tests.
