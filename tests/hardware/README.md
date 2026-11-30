# Receiver diagnostics

The preinstall suite checks the B87 receiver before bootloader installation. It builds diagnostic programs for Flash mapping, initialized data, crypto drivers, entropy, USB operation and protection registers.

Run it through the CLI:

```sh
./u2cdkey test preinstall --rebuild
```

The runner uses the Lab bridge to load diagnostics and restores the starting Flash image at the end. Its journals and backups are stored under the selected workspace. The `*_test.py` files exercise diagnostic workflows with peripheral and transport models.

See [installation](../../docs/installation.md) for bridge setup, [testing](../../docs/testing.md) for suite coverage and [recovery](../../docs/recovery.md) for interrupted restoration.
