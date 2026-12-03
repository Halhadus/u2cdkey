# Feature decisions

The implemented feature matrix is in [README](../README.md). This catalog records hardware capabilities and software additions considered for U2CDKey. Software candidates and hardware controls without a qualified interface are listed separately with their constraints.

## Included

| Capability | Implementation |
| --- | --- |
| Volatile unused-peripheral reset/clock controls | Applies scoped masks, preserves unrelated fields and verifies readback after startup, USB initialization and wake. |
| Explicit hardware crypto cleanup | Clears 16 AES key bytes and 160 PKE operand words; reset AES chaining context. Check readback and fail closed. |
| Canonical P-256 inputs | Reject coordinates outside the prime field and invalid signature scalars before elliptic-curve operations; retain curve verification. |
| ECDH output validation | Reject an all-zero result and clear failed output buffers. |
| Direct RBG and DRBG lifecycle | Retain direct entropy reads and HMAC-DRBG; extend repetition detection across reseeds and clear failed generator state. |
| Flash protection policy | Cover the complete application with the supported 96 KiB BP setting. Retain five journal sectors; scoped writers handle the protected first journal sector. |
| Flash bounds and verification | Reject wrapping/unaligned/unauthorized writes, check erase/program results, restore BP after failure and wipe verification buffers. |
| Sector-buffered application transfer | Keeps the signed application update format; buffer one 4 KiB sector to reduce repeated status-register changes. |
| Crypto and interface lifecycle | Cleanup before handoff/suspend and after bus reset; reapply volatile interface controls after wake. |
| GetInfo encoding | Pre-encode constant CBOR fields while preserving runtime PIN/policy/capacity values. |
| Reset transport metadata | Report USB as a reset-capable transport using the standard GetInfo field. |
| Compiler/linker size tuning | Keep only measured improvements that pass layout, protocol and crypto checks. |
| Integrated regression and receiver tests | Add public-vector boundary cases, MMIO cleanup/gating models, interrupted update coverage and a Lab-based test package. |
| SDK integer helper sections | Keep the existing division helper bodies; put independent functions in separate sections so unused multiply helpers can be discarded. |
| SHA-512 round body | Share one round body with the original 80 rounds, constants and 16-word schedule. Streaming/reference and Ed25519 tests cover the adaptation. |
| Maintenance transfer buffering | Use the same sector buffer for application and full-update agent uploads, including a partial final agent sector. |
| SDK PKE driver | P-256 ECDSA/ECDH and Edwards scalar-base operations use the SDK accelerator driver. Each entry enables its domain and clears operands at completion; generated signatures are checked. |
| PIN complexity and policy URL | Standard configuration, Unicode repeated/sequential pattern rejection, force-change, policy metadata and RP-limited extension disclosure; disabled by default. |
| encIdentifier / encCredStoreState | Encrypted identifier/store-state fields, separate persistent tokens and transactional generation tracking are implemented. Autofill depends on the platform client. |
| Cross-image driver ABI | ABI 3 shares USB, Flash, power-management and SDK PKE/HMAC/SHA-256 code. Protocol callbacks, PIN state and storage remain application-owned. Application manifests bind the ABI, vector prefix and shared-build identity before erase. |
| General AES DMA API | Bounded Lab AES-DMA checks remain available. Production metadata uses a bounded AES-128 operation with software cross-check; there is no raw DMA command in the authenticator. |
| Deep-sleep/retention diagnostics | Bounded deep-sleep/32 KiB retention probes are included. Normal USB operation uses suspend/core wake and a 5 ms timer fallback. |
| thirdPartyPayment | Authenticated flags for resident/non-resident credentials, assertion results and Credential Management. |
| Production health and stack cleanup | Read-only status plus explicit unused-stack cleanup; bounded public-marker tests are included. |

## Measured behavior

[Hardware capabilities](hardware.md) records the crypto, Flash, timer, entropy and power results by subsystem. Automated and receiver test commands are described in [testing](testing.md). Reports are written to the selected workspace.

## Hardware controls without a qualified interface

| Capability | Reason |
| --- | --- |
| Customer eFuse/OTP programming, read/write locks, owner-hash/counter provisioning | No qualified customer programming controller, usable bit allocation or recoverable lock procedure was found. |
| SRP/WP# permanent locking | The Flash supports an SRP mechanism, but internal WP# wiring is unknown and locking could prevent owner updates. |
| Flash readout protection, mass-erase-only recovery, password protection | BP protects program/erase operations, not reads. No separate supported RDP mechanism was verified. |
| Flash security registers/OTP and irreversible sector locks | Security reads and extended-register candidates returned zero without establishing usable security storage. |
| Hardware firmware encryption/decryption, transparent bus encryption and anti-cloning | No applicable B87 implementation or protected secret has been established. |
| Hardware unique key, key ladder, secure element/key vault, non-exportable slots | No protected key-storage interface or isolated key domain has been established. |
| Hardware anti-rollback/monotonic/lifecycle counters and measured boot | No trusted counter or immutable measurement authority was found. |
| Independent ROM fallback/recovery slot | Read aliases do not provide an additional physical Flash bank on this 128 KiB receiver. |
| Permanent/debug-authenticated SWS, eFuse debug disable and breakpoint lockdown | Runtime masks and read-only capability probes are implemented. There is no qualified customer permanent-lock writer; external reset-time denial cannot be proved over the same USB interface. |
| Undocumented USB MDEV vendor-disable and factory commands | No positive control established the bit semantics; release firmware will not write speculative controls. |
| MPU/MMU, TEE, secure/non-secure memory, XOM/NX, SRAM RDP and bus/DMA firewall | No isolation domain was established; observed CPU/DMA aliases require software bounds instead. |
| Automatic reset-time hardware zeroization | Warm reset/suspend retain crypto data. Explicit cleanup is used; global silicon erasure is not assumed. |
| Hardware AES-192/256 | The tested accelerator supports AES-128; the existing software AES-256 path is retained. |
| Hardware full CCM/AEAD | Chaining behavior was measured, but complete authenticated-mode behavior was not qualified. |
| Hardware SHA/HMAC/KDF/DRBG claims | No dedicated SHA/HMAC unit or qualified hardware conditioner was demonstrated. Existing software hashes/DRBG remain. |
| Voltage/clock glitch, tamper mesh, DPA/CPA/EM/FI resistance or tamper erase | No calibrated external characterization or dedicated security sensor was established. |
| NFC and physical touch/biometrics/display | The required receiver hardware is absent. |
| Larger physical Flash / external secure element | Requires a hardware modification or different receiver. Repartitioning cannot create more physical storage. |

## Software candidates and deliberate exclusions

| Capability | Reason / next step |
| --- | --- |
| Immutable owner bootloader / ROM trust anchor | Not selected. Owner-authorized replacement of the bootloader, trust key and complete Flash layout is part of the update interface. |
| Mandatory boot-time PIN unlock / PIN-only credential decryption | Not selected. The standard CTAP ClientPIN/UV flow is retained; a separate unlock command would change normal startup and no-UV operations. |
| NFC, touch sensor, built-in UV, display or secure-element additions | Require hardware that this receiver does not contain. Automatic user presence remains the configured behavior. |
| X25519/HPKE or a new encryption protocol | X25519 primitives passed public-vector tests. It needs a defined interoperable application and a separate key namespace before exposure. |
| P-192, P-224 and BrainpoolP160 | Accelerator operations worked, but these legacy curves add code without improving the supported FIDO algorithms. |
| P-384/P-521, RSA and post-quantum algorithms | Not established by the tested 256-bit PKE path; software implementations require separate size, stack and protocol work. |
| UID-derived secrets or device-bound encryption | UID is a public identifier, not a secret or unclonability guarantee. |
| ADC/LPC-based mandatory Flash voltage guard | Voltage/temperature readings exist, but Flash-die supply and comparator thresholds were not calibrated. A guessed cutoff can reduce reliability without providing a security boundary. |
| RF/BLE/hybrid, audio, external GPIO/serial/smartcard fixtures | Peripheral capability does not itself supply an authenticator application. The USB key keeps unrelated interfaces disabled. |
| uvCountSinceLastPinEntry | Describes built-in UV attempts; this receiver has no biometric/on-device UV method. Do not fabricate a PIN-operation counter under that name. |
| Signing preview and ARKG | U2CDKey does not expose a compatible application or derived-key namespace. `thirdPartyPayment` is implemented separately. |
| Full CTAP 2.3 advertisement | Selected extensions alone do not establish complete CTAP 2.3 behavior/conformance. |
| Standard vendor-command discovery | Possible CTAP configuration addition; the signed update transport exists, while standard vendor-command discovery is not exposed. |
| FIDO over CCID | Possible transport work, but requires descriptors, APDU routing and host interoperability; HID remains supported. |
| OATH HOTP/TOTP | Possible software application; requires an OATH APDU interface, independent secret storage/authorization and time handling. |
| OpenPGP, PIV | Separate applications with key isolation, administration, algorithm and transport requirements; not ruled out solely for storage. |
| SSH/disk-unlock/browser PRF and AppID integration coverage | Existing FIDO/hmac-secret primitives remain. Client and boot-environment integration tests are separate from MCU capability. |
| Passkey export/import and backup/synchronization | Requires a defined standard, explicit authorization and a threat model for exported secrets; Flash backups are not a passkey export format. |
| Manufacturer/enterprise attestation and public serial identity | Requires certificate/provisioning policy and privacy review; existing self-attestation remains. |
| Certification and physical extraction resistance | Testing and software hardening do not confer FIDO/FIPS certification or secure-element properties. |
| Packed RAM index | Measured 520-byte SRAM reduction costs 208 additional application Flash bytes. The original index leaves more application Flash available. |

## Hardware checklist

| Capability | Decision | Basis |
| --- | --- | --- |
| Immutable Boot ROM | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| Native Hardware Secure Boot | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| ROM-based Signature Verification | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| Hardware Multi-address Boot | No qualified interface | Documented alternative addresses alias the same 128 KiB storage on READ; no independent recovery bank or verified ROM recovery guarantee was established. |
| Hardware Firmware Encryption | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Hardware Firmware Decryption | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Hardware Anti-Cloning | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Hardware-backed Immutable Bootloader | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| Hardware Anti-Rollback | Not established | No immutable counter/lifecycle authority was found. Owner-authorized software update policy remains replaceable. |
| Hardware Monotonic Counter | Not established | No immutable counter/lifecycle authority was found. Owner-authorized software update policy remains replaceable. |
| OTP Bootloader | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| OTP Root Public Key | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| OTP Public Key Hash | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| Hardware Secure Recovery Mode | No qualified interface | Documented alternative addresses alias the same 128 KiB storage on READ; no independent recovery bank or verified ROM recovery guarantee was established. |
| Secure Boot Key Revocation | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| Hardware Measured Boot | Not established | A boot ROM exists, but no supported immutable B87 signature/hash enforcement or customer trust-anchor provisioning path was established. Software verified boot remains enabled. |
| Silicon eFuse Memory | Retained | Factory INFO0/INFO1 shadow access and ADC calibration are available. Factory data is preserved; this is not customer key storage. |
| 64-bit eFuse Layout | Retained | Factory INFO0/INFO1 shadow access and ADC calibration are available. Factory data is preserved; this is not customer key storage. |
| eFuse Decryption Key | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Factory-programmed eFuse | Retained | Factory INFO0/INFO1 shadow access and ADC calibration are available. Factory data is preserved; this is not customer key storage. |
| User-programmable eFuse | No qualified interface | No qualified customer programming/lock API, allocation or safe provisioning procedure was established. |
| eFuse Read API | Retained | Factory INFO0/INFO1 shadow access and ADC calibration are available. Factory data is preserved; this is not customer key storage. |
| eFuse Programming API | No qualified interface | No qualified customer programming/lock API, allocation or safe provisioning procedure was established. |
| eFuse Read Lock | No qualified interface | No qualified customer programming/lock API, allocation or safe provisioning procedure was established. |
| eFuse Write Lock | No qualified interface | No qualified customer programming/lock API, allocation or safe provisioning procedure was established. |
| eFuse Security Configuration | No qualified interface | No qualified customer programming/lock API, allocation or safe provisioning procedure was established. |
| Separate User OTP Memory | No qualified interface | No qualified customer programming/lock API, allocation or safe provisioning procedure was established. |
| Flash OTP Security Registers | No qualified interface | The tested GD25LD10C/E-compatible die has no qualified independent OTP/sector-lock path. Other B87-supported Flash models do not establish support on this receiver. |
| Flash OTP Permanent Lock | No qualified interface | The tested GD25LD10C/E-compatible die has no qualified independent OTP/sector-lock path. Other B87-supported Flash models do not establish support on this receiver. |
| Factory Flash Unique ID | Not used for secrets | A public device identifier does not provide an HUK, key isolation or anti-cloning protection. |
| Hardware Unique Key | Not established | No supported protected key-storage or isolated key-vault interface was established. |
| Device Lifecycle State | Not established | No immutable counter/lifecycle authority was found. Owner-authorized software update policy remains replaceable. |
| Permanent Production Lock | Not established | No immutable counter/lifecycle authority was found. Owner-authorized software update policy remains replaceable. |
| Flash Block Protection | Included | Reversible BP ranges are verified. Normal operation protects the lower 96 KiB; checked writers restore BP. BP does not restrict reads or create immutable regions. |
| Flash Write Protection | Included | Reversible BP ranges are verified. Normal operation protects the lower 96 KiB; checked writers restore BP. BP does not restrict reads or create immutable regions. |
| Flash Erase Protection | Included | Reversible BP ranges are verified. Normal operation protects the lower 96 KiB; checked writers restore BP. BP does not restrict reads or create immutable regions. |
| Full Chip Write Protection | Diagnostic only | Full-chip BP was verified in the diagnostic suite. Production protects the lower 96 KiB and restores that setting after writes. |
| Chip Erase Inhibit | Partial | Flash BP rejects writes/erases within its protected range; there is no permanent independent chip-erase lock. |
| Non-volatile Protection Bits | Included | Reversible BP ranges are verified. Normal operation protects the lower 96 KiB; checked writers restore BP. BP does not restrict reads or create immutable regions. |
| Status Register Protection | No qualified interface | SRP depends on internal WP# bonding, which is unknown. No speculative SRP write is made; owner updates must remain possible. |
| Hardware WP# Signal | No qualified interface | SRP depends on internal WP# bonding, which is unknown. No speculative SRP write is made; owner updates must remain possible. |
| SoC control of internal WP# | No qualified interface | SRP depends on internal WP# bonding, which is unknown. No speculative SRP write is made; owner updates must remain possible. |
| Immutable Flash Region | No qualified interface | SRP depends on internal WP# bonding, which is unknown. No speculative SRP write is made; owner updates must remain possible. |
| Individual Sector Lock | No qualified interface | The tested GD25LD10C/E-compatible die has no qualified independent OTP/sector-lock path. Other B87-supported Flash models do not establish support on this receiver. |
| Permanent Flash Lock | No qualified interface | The tested GD25LD10C/E-compatible die has no qualified independent OTP/sector-lock path. Other B87-supported Flash models do not establish support on this receiver. |
| Power-cycle Persistent BP Lock | Included | Reversible BP ranges are verified. Normal operation protects the lower 96 KiB; checked writers restore BP. BP does not restrict reads or create immutable regions. |
| Irreversible BP Lock | No qualified interface | The tested GD25LD10C/E-compatible die has no qualified independent OTP/sector-lock path. Other B87-supported Flash models do not establish support on this receiver. |
| Flash Readout Protection | Not established | No supported readout/password boundary was demonstrated; program/erase BP is not read protection. |
| Password-protected Flash | Not established | No supported readout/password boundary was demonstrated; program/erase BP is not read protection. |
| Transparent Flash Encryption | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Flash Bus Encryption | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Flash Authentication | Not established | No applicable transparent B87 authenticated/decryption path with a protected secret was established. UID-based software wrapping does not supply this boundary. |
| Hardware Write Enable Latch | Retained | Flash WEL/busy status and documented die write-inhibit behavior remain in use. Die supply thresholds were not characterized as an authenticator security sensor. |
| Low-voltage Write Inhibit | Retained | Flash WEL/busy status and documented die write-inhibit behavior remain in use. Die supply thresholds were not characterized as an authenticator security sensor. |
| SWS Runtime Disable | Included | Measured volatile reset/clock masks and USB-SWire disable are applied and read back. They are re-established at lifecycle boundaries. |
| USB SWS Runtime Disable | Included | Measured volatile reset/clock masks and USB-SWire disable are applied and read back. They are re-established at lifecycle boundaries. |
| SWS Clock Gating | Included | Measured volatile reset/clock masks and USB-SWire disable are applied and read back. They are re-established at lifecycle boundaries. |
| SWS Module Reset | Included | Measured volatile reset/clock masks and USB-SWire disable are applied and read back. They are re-established at lifecycle boundaries. |
| SWS Pin Remapping | Not selected | USB/SWire separation and measured reset/clock controls are used. Unnecessary pin routing changes could affect the receiver. |
| Permanent SWS Lock | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Boot-time SWS Lock | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| eFuse-based Debug Disable | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Password-protected Debug | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Cryptographic Debug Authentication | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Readout Protection (RDP) | Not established | No supported readout/password boundary was demonstrated; program/erase BP is not read protection. |
| Mass Erase Only Recovery | Not established | No supported readout/password boundary was demonstrated; program/erase BP is not read protection. |
| SPI Debug Disable | Included | Measured volatile reset/clock masks and USB-SWire disable are applied and read back. They are re-established at lifecycle boundaries. |
| I2C Debug Disable | Included | Measured volatile reset/clock masks and USB-SWire disable are applied and read back. They are re-established at lifecycle boundaries. |
| USB Debug Disable | Partial | USB-SWire is disabled. Undocumented MDEV semantics had no positive control and are not programmed. |
| CPU Hardware Breakpoints | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Permanent Breakpoint Disable | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Debug Lifecycle Management | No qualified interface | No qualified customer permanent/authenticated lock control exists in the available interface. Runtime gates are tested; reset-time physical denial needs an external SWire probe. |
| Memory Protection Unit (MPU) | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Memory Management Unit (MMU) | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Privileged/Unprivileged Execution | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Secure/Non-secure Memory Regions | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Execute-only Memory (XOM) | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Non-executable SRAM | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| SRAM Readout Protection | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| SRAM Hardware Zeroization | Partial | Firmware wipes contexts and documented accelerator operands. Warm resets and suspend do not automatically erase all retained state. |
| DMA Access Control | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Bus Access Firewall | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Isolated Cryptographic RAM | Not established | No supported protected key-storage or isolated key-vault interface was established. |
| Non-exportable Private Keys | Not established | No supported protected key-storage or isolated key-vault interface was established. |
| Hardware Secure Key Storage | Not established | No supported protected key-storage or isolated key-vault interface was established. |
| Integrated Secure Element | Not established | No supported protected key-storage or isolated key-vault interface was established. |
| Trusted Execution Environment | Not established | No applicable isolation boundary was established. CPU/DMA aliases are handled with software bounds, not treated as extra memory or protected domains. |
| Brown-out Detection | Retained | SDK power initialization and watchdog operation remain enabled. This does not establish atomic Flash writes or glitch resistance. |
| Power-on Reset | Retained | SDK power initialization and watchdog operation remain enabled. This does not establish atomic Flash writes or glitch resistance. |
| Ultra-low Voltage Lockout | Retained | SDK power initialization and watchdog operation remain enabled. This does not establish atomic Flash writes or glitch resistance. |
| Hardware Watchdog | Retained | SDK power initialization and watchdog operation remain enabled. This does not establish atomic Flash writes or glitch resistance. |
| Temperature Sensor | Diagnostics only | ADC readings are available, but no calibrated die-supply cutoff is enforced for Flash writes. |
| Voltage Monitoring | Diagnostics only | ADC readings are available, but no calibrated die-supply cutoff is enforced for Flash writes. |
| Dedicated Voltage Glitch Detection | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Clock Glitch Detection | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Fault Injection Detection | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Active Tamper Detection | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Tamper-triggered Key Erasure | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Active Shield/Mesh | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Side-channel Resistant AES | Partial | Software AES uses the constant-time BearSSL implementation. No physical side-channel resistance or hardware AES qualification is claimed. |
| DPA/CPA Countermeasures | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
| Electromagnetic Fault Protection | Unqualified | No calibrated sensor, external attack characterization or dedicated tamper/FI protection was established. Normal clock/power diagnostics are not equivalent. |
