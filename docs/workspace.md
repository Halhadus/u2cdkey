# Workspace

The workspace holds the toolchain, keys, build output and device files. It defaults to `workspace/` in the U2CDKey checkout and is ignored by Git.

```sh
python3 tools/setup_workspace.py
./u2cdkey paths
```

To keep it elsewhere, set `U2C_WORKSPACE` before setup and subsequent commands:

```sh
export U2C_WORKSPACE="$HOME/.local/share/u2cdkey"
python3 tools/setup_workspace.py
./u2cdkey build
```

`./u2cdkey --workspace /path/to/workspace build` selects a workspace for one command. The setup script accepts the same option. A workspace inside the checkout must be under `workspace/`; external workspaces can use any directory.

## Contents

| Directory | Contents |
| --- | --- |
| `env/venv/` | Python environment |
| `deps/` | Telink SDK, TC32 compiler and download cache |
| `keys/owner/` | Owner signing key pair |
| `keys/update/` | Additional application signing keys |
| `keys/delegations/` | Owner-signed delegation certificates |
| `backups/original/` | Imported receiver backups |
| `backups/device/` | Backups captured during provisioning and restoration |
| `build/firmware/` | Bootloader, application, maintenance agent and build manifest |
| `build/lab/` | First-install bridge |
| `build/hardware/` | Preinstall diagnostic programs |
| `build/native/`, `build/ci-target/`, `build/ci-hardware/` | Automated test output |
| `packages/` | Signed application and full-Flash update packages |
| `reports/` | Device and test reports |
| `state/` | Configuration and operation journals |

## Owner keys

Create a key pair for a new installation:

```sh
./u2cdkey keys create
```

The default paths are `keys/owner/owner-private.pem` and `keys/owner/owner-public.pem`. The private key is encrypted PKCS#8 using P-256; signing prompts for its passphrase. The passphrase and the authenticator's CTAP PIN serve different purposes.

Custom key paths are supported:

```sh
./u2cdkey keys create --private /path/to/owner-private.pem --public /path/to/owner-public.pem
```

For an existing key pair, copy the files to the default paths or configure `owner_private` and `owner_public` in `state/config.json`. Build/install accept `--owner-public`; sign/package-full accept `--owner-private`, and package-full also accepts `--owner-public`. An installed receiver accepts signatures from its existing owner authority.

Configuration paths are relative to the workspace unless absolute. Paths passed explicitly on the command line are relative to the current directory, or can be absolute or start with `~`.

## Receiver backups

Register a same-device full Flash image:

```sh
./u2cdkey backup import --file /path/to/receiver.bin
```

The command records its path and SHA-256 in the workspace. The image must be 128 KiB. Full updates use its final 8 KiB for the receiver's calibration/unit data.

`./u2cdkey backup capture --file /path/to/receiver.bin` captures a supported OEM or Lab receiver. U2CDKey's signed firmware does not expose a full Flash read command. Backup files and private keys are created with mode `0600`.

`U2C_SDK`, `U2C_TC`, `U2C_BUILD` and `U2C_HARDWARE_BUILD` can override the dependency and build directories. `./u2cdkey paths` shows the effective configuration.
