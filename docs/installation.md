# Installation

U2CDKey supports the Ultimate 2C B87 receiver with 128 KiB Flash and 32 KiB SRAM. Installation tools run on Linux x86-64. Disconnect the controller and connect one receiver directly to USB.

## Install the tools

On Arch Linux:

```sh
sudo pacman -S --needed python python-pip git base-devel openssl zlib unzip
```

On Debian or Ubuntu:

```sh
sudo apt-get install python3 python3-venv git build-essential libssl-dev zlib1g unzip
```

Clone and set up U2CDKey:

```sh
git clone https://github.com/Halhadus/u2cdkey.git
cd u2cdkey
python3 tools/setup_workspace.py
./u2cdkey rules
sudo install -m 0644 workspace/state/70-u2cdkey.rules /etc/udev/rules.d/70-u2cdkey.rules
sudo udevadm control --reload-rules
sudo udevadm trigger
```

Reconnect the receiver, then run:

```sh
./u2cdkey device info
```

Setup installs Python dependencies, the pinned SDK and the TC32 compiler under `workspace/`. See [workspace settings](workspace.md) to use another directory. The generated udev rules give the current user access to the receiver's USB interfaces.

## Select an installation path

| Firmware reported | Next step |
| --- | --- |
| OEM | Run `prepare --write`, then the first-install steps below. |
| Lab | Run `prepare` to verify the bridge, then the first-install steps below. |
| U2CDKey application or recovery | Use [signed updates](updates.md) with the existing owner key. |
| Unknown firmware | Installation stops. This firmware is not in the supported image list. |

OEM support covers the known 1.00 and 1.03 application images with the supported root fingerprint. Detection checks two complete Flash reads and the root/application fingerprints. Lab detection checks the bridge image, ABI and chip/Flash/RAM identifiers.

## First installation

The Lab bridge provides the Flash and RAM access used to validate the receiver before replacing its bootloader. `prepare --write` installs this bridge on a supported OEM receiver and saves a full backup. It retains the OEM root and calibration.

```sh
./u2cdkey keys create
./u2cdkey build
./u2cdkey prepare --write
./u2cdkey test preinstall --rebuild --output workspace/reports/preinstall.json
./u2cdkey sign --version 1
./u2cdkey install --signature workspace/packages/application-v1.cose --hardware-report workspace/reports/preinstall.json
```

Review the installation plan, then write it:

```sh
./u2cdkey install --signature workspace/packages/application-v1.cose --hardware-report workspace/reports/preinstall.json --write --accept-first-install-risk
```

First installation replaces the OEM root and clears the previous authenticator store. Interrupting root programming can make USB recovery unavailable. The preinstall test restores its starting Flash image before completing; keep USB connected until restoration finishes.

After installation, unplug/replug the receiver and wait ten seconds. Set the authenticator PIN:

```sh
./u2cdkey device info
./u2cdkey pin set
```

Continue with [using the key](usage.md). [Testing](testing.md) describes the checks available after installation, and [recovery](recovery.md) covers interrupted operations.
