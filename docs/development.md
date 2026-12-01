# Development

## Build

Install the tools as described in [installation](installation.md), then create or select an [owner key](workspace.md#owner-keys):

```sh
./u2cdkey build
```

The build embeds the owner public key in the bootloader and maintenance agent. Output is written to `workspace/build/firmware/`:

| Output | Contents |
| --- | --- |
| `root/` | Bootloader image, ELF, link map and disassembly |
| `application/` | Authenticator image, ELF, link map and disassembly |
| `maintenance/` | SRAM full-Flash update program and corresponding build files |
| `bundle.bin` | Application padded to 57344 bytes |
| `manifest.json` | Release identifiers, source hashes, public key and image hashes |
| `layout-report.json` | Flash/SRAM placement checks |
| `capacity-report.json` | Code, stack and storage budgets |

`tools/verify_build.py` checks image/ELF consistency, startup data placement, memory limits and SRAM placement of Flash-writing code. The SDK commit and compiler archive hash are pinned in `tools/workspace.py`.

## Versions

`firmware/release.h` defines the semantic release (`VERSION`), CTAPHID INIT firmware tuple (`FIRMWARE_VERSION`) and GetInfo build identifier (`CTAP_FIRMWARE_VERSION`). Increase the CTAP identifier for target firmware changes. CI checks it with `tools/check_version.py`.

Signed update versions are separate positive integer counters. Application updates enforce a version/content floor. Full-Flash updates can install a different policy under owner authorization; see [updates](updates.md).

## Tests

Run the test suites with the workspace Python:

```sh
workspace/env/venv/bin/python tools/ci.py
workspace/env/venv/bin/python tools/ci.py --full
```

The first command builds and runs the native C tests, including ASan/UBSan fuzzing. The second also builds the TC32 images and preinstall programs, checks memory layout and runs the peripheral/transport models. Build output is kept in separate test directories.

GitHub Actions runs both suites on pushes and pull requests. Receiver tests are available through the CLI; [testing](testing.md) lists what each command exercises.

## Source archive

```sh
workspace/env/venv/bin/python tools/package.py
```

The archive contains the committed source from `HEAD` and is written to `workspace/packages/`, using the release version in its filename.

## Test output

Test reports, dumps, temporary images and run journals belong in the workspace. Commit test code and reusable hardware documentation, rather than individual run histories. Add measured behavior and its limits to [hardware capabilities](hardware.md).
