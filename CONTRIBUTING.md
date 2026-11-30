# Contributing

For bug reports, include the firmware version, host OS, command and error output. For protocol bugs, a minimal request or client-side reproduction is particularly useful. Please remove account identifiers and credentials from logs.

Pull requests should explain the change and include tests for the behavior they introduce. Run the [automated tests](docs/testing.md#automated-tests) before submitting. Changes to USB, Flash programming, clock or crypto drivers also need results from a receiver.

Use the SDK and compiler versions selected by the setup script. Keep third-party changes separate and update [SOURCES.md](SOURCES.md) when adding or modifying a dependency.

Changes to the target firmware require an increase to `CTAP_FIRMWARE_VERSION` in `firmware/release.h`. Update the README feature table and relevant command examples when changing an interface or limit. Use the FIDO and COSE specifications for protocol changes; tests should cover malformed input, authorization failures and interrupted writes as well as successful requests.
