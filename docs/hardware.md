# Hardware capabilities

The supported receiver has a B87/TC32 core, 128 KiB external Flash and 32 KiB SRAM. The tested identity is chip `0x5563` and Flash MID `0x1160c8` (wire order `C8 60 11`). This MID is compatible with GD25LD10C/E; it does not identify internal WP# bonding.

## Interfaces and memory

SPI, I2C, UART and SWire can be held in reset with `RST0[7,2:0]` and clock-gated with `CLK0[7,2:0]`. USB-SWire is controlled separately by `0x8000b1[7]`. U2CDKey preserves other fields, verifies readback and reapplies its policy after initialization and wake. The controls are volatile and do not close reset-time physical access.

Flash READ/FAST READ beyond 128 KiB wraps to the same physical device. The firmware rejects out-of-range accesses rather than using aliases as additional storage. SRAM and DMA address aliases also do not provide additional RAM or isolation.

## Accelerator cleanup

AES-128 key registers at `0x800550..0x80055f` are CPU-readable. Peripheral reset clears the observed chaining context but does not erase these key bytes. U2CDKey resets AES and explicitly clears/readbacks the key registers.

The documented PKE operand window contains two banks of 80 words. Each row contains eight 32-bit words followed by a reserved four-byte gap. Cleanup writes the words at offsets `0x2400 + 36*(i/8) + 4*(i%8)` and `0x3000 + 36*(i/8) + 4*(i%8)`, leaving the gaps untouched. Clock/reset controls are restored afterward; idle accelerators remain gated under the application policy. Readback failure latches a crypto fault.

Firmware checks `x < p` and `y < p` before curve verification, enforces ECDSA scalar bounds and rejects a zero ECDH result.

The B87 AES interface has a 16-byte key register bank and the SDK accepts 128-bit keys. AES-256 storage and PIN-protocol operations use software AES. No SHA engine is exposed by the B87 SDK. Ed25519 reduction and multiply-add use the PKE 256-bit multiplier/adder with precomputed Montgomery parameters, fixed-count normalization, bounded completion polling and a fixed 500 μs operation slot; an exceeded slot or cleanup failure latches a crypto fault. This timing policy does not establish physical side-channel resistance.

## Entropy and power

Entropy is read directly from the measured `0x804400` RBG block. The SDK `rand()` implementation is not used for credential keys or nonces. Consecutive-word checks span collection/reseed boundaries; zero/all-one output, collection timeout and broad bit-balance checks fail closed. SHA-256 conditioning feeds HMAC-DRBG. These checks are not an entropy-source certification.

Factory eFuse shadow fields provide calibration. They are preserved. No customer-programmable allocation, lock API, protected HUK or ROM trust-anchor path is enabled. Voltage/temperature ADC readings remain diagnostic information; LPC measurements did not establish a usable Flash-die voltage threshold. Suspend keeps the USB domain powered and uses a timer fallback; deep sleep and 32 KiB retention are available in bounded Lab probes, while the normal USB application uses suspend.

## Flash protection

| BP value | Protected range |
| --- | --- |
| `0x00` | None |
| `0x10` | `0x00000..0x0ffff` |
| `0x0c` | `0x00000..0x17fff` |
| `0x08` | `0x00000..0x1bfff` |
| `0x04` | `0x00000..0x1dfff` |
| `0x1c` | Entire 128 KiB |

Normal operation uses `0x0c`, covering the complete application and first two journal sectors. Writers check busy/WEL status, destination bounds and the current BP range; they temporarily unlock protected destinations, verify erase/program results and restore BP. SDK status writes already skip unchanged values. Sector buffering reduces repeated BP transitions during signed application and maintenance-agent uploads.

BP prevents program/erase operations. It does not stop reads, authenticate firmware or create an immutable bootloader. SRP/WP#, undocumented security registers and customer eFuse writes are not enabled. Alternative features and their decisions are listed in [Feature decisions](feature-decisions.md).

## Production peripheral policy

The unused interface mask in RST0/CLK0 is `0xb7`: SPI, I2C, UART, SWire, PWM and QDEC. RST1/CLK1 mask `0x94` covers idle DMA/AES/PKE. Bits 0 and 1 remain released and clocked: bit 0 supplies the shared modem/STimer domain. RF TX/RX, RF DMA and RF IRQ are disabled separately. RST2/CLK2 mask `0x0f` covers audio/DFIFO and the idle RBG. Entropy collection releases only the RBG domain; a hardware AES operation enables its domain and clears it afterward. USB, MSPI, timer and algorithm dependencies remain available.

The Lab hardening probe restores every changed control register before returning. Subsequent crypto, entropy, Flash and USB checks exercise these dependencies. Readback proves the programmed state; an external programmer is required to establish reset-time SWire denial.

## Security-controller boundaries

The available customer interface exposes factory calibration shadow reads and reversible Flash BP controls. No qualified permanent/debug-authenticated lock, customer OTP writer, protected HUK or Flash readout lock has been established for this chip/die combination. The suite reads status/configuration commands `05`, `35` and `15` and preserves their state. It does not infer a writable OTP area from a zero read or program speculative security bits.

The bootloader is intentionally replaceable through owner-signed full-image authorization. An immutable ROM chain is not required by this design. Voltage/temperature samples, clock readback, watchdog behavior and software signature checks remain distinct from calibrated voltage-glitch or physical extraction protection.

## Measured behavior

Measurements below describe the supported receiver sample. The test programs remain under `tests/hardware/`; reports are generated in the workspace rather than stored in the source tree.

| Subsystem | Observation | Firmware use |
| --- | --- | --- |
| RBG | Four independent 192-byte collections contained 759, 725, 752 and 763 set bits out of 1536; direct reads at `0x804400` completed. | Collect 48 words per seed. Reject repeated consecutive words, zero/all-one words, timeout, or a total outside the accepted bit-balance interval. Condition with SHA-256 and seed HMAC-DRBG. |
| AES-128 | FIPS-197 encrypt/decrypt vectors passed through CPU and DMA paths. Key bytes survived peripheral reset until explicitly cleared. | Metadata encryption uses a bounded AES-128 operation, software result comparison and explicit key cleanup. AES-256 stays in software. |
| P-256 | Scalar multiplication, modular multiply/inverse, ECDSA, ECDH and COSE signatures matched independent host results. Out-of-field coordinates were rejected. | ES256, PIN key agreement and signed firmware verification use the SDK PKE driver. |
| Ed25519 | RFC 8032 and additional public vectors passed. Complete signatures and TC32 scalar/integer helper operations passed through the standalone HID profile. | SDK Edwards point multiplication and bounded 256-bit modular multiplication/addition; fixed-count scalar normalization, software SHA-512 and deterministic re-signing with signature comparison. |
| Shared XIP services | P-256 public/sign/verify/ECDH, SHA-256 and HMAC each matched six host-checked public vectors. | The shared runtime provides driver code while the application owns its operands, contexts and authorization state. |
| Operand cleanup | Public markers were cleared from 16 AES key bytes and both 80-word PKE operand banks; reserved gaps were preserved. | Cleanup is explicit and checked after operations and at lifecycle boundaries. |
| Returned stack | A 128-byte public marker in returned stack space was cleared. | Clear inactive stack space; active contexts are erased by their owners. |
| Timer domains | Gating CLK1 bit 0 stopped STimer. Releasing it restored progress; the retained-domain trial advanced 76,472 ticks. | Preserve CLK1/RST1 bits 0 and 1. Disable RF TX/RX, IRQ and DMA separately; RF state readback was `0x45` (TRX off). |
| Suspend | The bounded timer-suspend probe woke after 80,864 ticks, about 5.05 ms, and accepted HID requests after USB reinitialization. | Normal operation uses suspend/core wake with a timer fallback. Host-controlled bus suspend and current draw require separate measurement. |
| Deep sleep / retention | Timer wake and a 32 KiB SRAM-retention witness passed. | Available to diagnostics; active USB authentication uses suspend instead. |
| Flash | All supported BP ranges and protected/unprotected cross-page writes were exercised; complete Flash/status restoration passed. | Lower 96 KiB BP, bounded checked writes and readback verification. |
| Factory shadow / ADC | Repeated reads agreed; the observed reference was 1172 mV. Supply estimates were 3336 mV and temperature estimates 28–29 °C. | Preserve calibration. These observations are not calibrated Flash-die voltage thresholds. |
| Flash capability reads | JEDEC identity was stable. SFDP and four candidate security-register reads returned zeros; status commands `05/35/15` returned `10/00/00` without modification. | No OTP/lock capability is inferred from empty responses; no speculative programming is performed. |

The entropy observations establish that the interface produced varying data under the tested conditions. They do not estimate min-entropy or replace an entropy-source evaluation. Runtime health checks catch specific stuck/repeated-output failures; they do not prove randomness quality.
