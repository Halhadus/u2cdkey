# Receiver diagnostics

The preinstall suite checks the B87 receiver before bootloader installation. It builds diagnostic programs for Flash mapping, initialized data, crypto drivers, entropy, USB operation and protection registers.

Run it through the CLI:

```sh
./u2cdkey test preinstall --rebuild
```

The runner uses the Lab bridge to load diagnostics and restores the starting Flash image at the end. Its journals and backups are stored under the selected workspace. The `*_test.py` files exercise diagnostic workflows with peripheral and transport models.

See [installation](../../docs/installation.md) for bridge setup, [testing](../../docs/testing.md) for suite coverage and [recovery](../../docs/recovery.md) for interrupted restoration.

The suite also compares the initial image with the canonical Lab baseline reconstructed from the registered same-unit backup. Use `./u2cdkey lab restore` to inspect a mismatch before applying a repair. No per-unit Flash or calibration hash is embedded in the runner.

The factory-shadow probe reads INFO0/INFO1 twice and verifies the selector and ADC calibration relation. The Flash probe repeats UID, SFDP and candidate security-register reads, checking JEDEC identity, status and all Flash bytes before and after. Empty candidate responses do not establish OTP support. OTP/eFuse programming and permanent debug lock require a validated programming and recovery interface; this suite does not guess one from another chip family.

Signed-root policy checks run before the standalone HID profiles. Timed suspend is armed by a completed HID response, then entered from the idle loop. The host reconnects after USB reinitialization and reads the saved SDK wake status. `--allow-power-cycle` permits an interactive receiver reconnect if Lab does not return, so restoration can finish; manual reconnections remain visible in the report.
