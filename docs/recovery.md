# Recovery

Use `./u2cdkey device info` to identify application, root recovery or OEM/Lab mode. The U2CDKey root and application share a VID/PID; the product name alone does not distinguish them.

## Application update

An interrupted application update leaves the bootloader available. Reconnect the receiver and restart the same signed image from the beginning:

```sh
./u2cdkey update app --signature workspace/packages/application-v2.cose --wait-recovery --write
```

If the application is still running, enter recovery first with `./u2cdkey update recovery --write`. After a root test, unplug/replug and wait ten seconds to leave latched recovery.

## Full-Flash update

While the maintenance agent is running, retry the same package without disconnecting USB:

```sh
./u2cdkey update full --package workspace/packages/full-v3.zip --write --agent-already-running --accept-root-rewrite-power-loss-risk
```

If power was lost before bootloader replacement and root recovery enumerates, restart the full update normally. If the bootloader was interrupted and USB no longer enumerates, recovery can require physical programming access.

## Interrupted tests

| Operation | Resume command / retained state |
| --- | --- |
| Functional test | `./u2cdkey test functional --cleanup`; uses `workspace/state/functional-test.json`. |
| Preinstall restoration | `./u2cdkey test preinstall --restore-workspace /path/to/backup`; uses the backup referenced by `workspace/backups/device/u2c-workspace-pending.json`. |

Preserve the journal and referenced backup until restoration completes. The preinstall runner records the original receiver snapshot before temporary diagnostic writes.

## OEM/Lab recovery

If the bridge does not enumerate but the supported OEM boot interface is reachable, `tools/flash.py restore --backup /path/to/receiver.bin` displays an application-bank restore plan. Add `--write` to apply it. The tool validates the image before writing.

An installed U2CDKey still requires the matching owner key for signed updates. OEM restore commands are not its update interface.

## Restore a Lab baseline

`lab restore` reconstructs the canonical Lab image from the registered OEM/Lab backup of the same receiver. It compares two complete Flash reads and shows the sectors that differ before writing.

```sh
./u2cdkey lab restore
./u2cdkey lab restore --write
```

Use `--backup /absolute/path/to/receiver.bin` to select another full backup, or `--output /path/to/report.json` to choose the report location. The command builds and verifies the canonical Lab bridge and diagnostic programs from source. A firmware build using the configured owner public key must already exist; run `./u2cdkey build` first if needed.

Repair is limited to `0x10000..0x1dfff`. The OEM root, running Lab application and unit/calibration bytes must already match the reference; otherwise it stops. Each changed sector is read back, and the final 128 KiB image and original status are verified. A private backup and a pending-restore journal are retained until verification completes. If a prior diagnostic restoration is pending, that restoration finishes first.

This command is for a supported Lab receiver. Installed U2CDKey firmware uses signed updates.
