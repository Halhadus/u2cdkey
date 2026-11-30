# Lab bridge API

The preinstall diagnostics use this bridge for CDC transport, Flash access and RAM program loading. It is built against Telink Platform SDK commit `19fbf0cd289e558a4c299734380746e91ebdcd3f`. The interfaces below are defined in `firmware/plugin.h`, `firmware/protocol.h` and `host/client.py`.

## Entry and services

The entry signature is `uint32_t entry(struct lab_call *call)`. The return value is application-defined. The supplied programs use zero for success, negative `LAB_*` values for runtime errors and `0x100 + status` for an SDK crypto error.

| Field | Meaning |
| --- | --- |
| `call->api` | Resident service table; `abi == 2`, `size == 52` on TC32 |
| `call->arg` | 32-bit operation or program argument |
| `call->data` | Input/output bytes owned by this call |
| `call->length` | Input length on entry; program sets output length before returning |
| `call->capacity` | Output capacity, currently 248 bytes |

| Service | Contract |
| --- | --- |
| `tick()` | 16 MHz system counter |
| `delay_us(us)` | SDK delay |
| `analog_read/write` | SDK analog bus access |
| `flash_read(address, size, buffer)` | SDK Flash read |
| `poll()` | Services USB, clock lease and watchdog; does not dispatch another host command |
| `crc32(data, size)` | Protocol CRC-32 |
| `request(op, input, size, output, output_size)` | Synchronous resident command; output needs a 256-byte buffer |
| `irq_attach(handler, mask)` | Installs a temporary callback and enables selected non-USB IRQ sources; null detaches |
| `watchdog(ms)` | 100–5000 ms is suitable for experiments; zero stops the watchdog |

Interface revision 7 exports `pm_set_suspend_power_cfg()` from the resident image so RAM programs and the resident sleep path share the SDK's power configuration state. The `power_config` command (`0x1E`) accepts two little-endian words: a nonzero baseband/USB/audio mask (bits 0/1/2) and 0 for power off or 1 for power on. The runtime ABI remains revision 2.

`request` excludes native load/call/info, application update, memory patterns and arena AES operations because those can replace the executing program. Ordinary MMIO and analog access remain unrestricted. Direct SDK register access has the same privileges as the firmware.

Callbacks receive the pending IRQ mask and must acknowledge their peripheral sources. The IRQ stack is 384 bytes, including the interrupt entry frame. USB remains polled. On return from `entry`, the firmware disables the callback, restores the previous IRQ mask/enable state and restores its normal watchdog interval. Programs must stop their DMA and restore peripheral configuration before returning. External fixture programs may leave pin mux and interface setup active; reconnect after those sessions. A callback cannot remain installed between host calls.

## Memory and loading

The program occupies `0x846000–0x846FFF`, with instruction addresses `0x6000–0x6FFF`. Code, constants, initialized data, BSS and static DMA buffers share these 4096 bytes. The linker rejects larger programs. `.bss` starts cleared on upload and survives repeated calls to the same image. SDK functions execute on the resident main stack; it is not part of the program's 4 KiB allocation. There is no allocator or memory isolation.

The initial image CRC is checked before execution. The remembered CRC identifies that upload during subsequent calls, allowing the program to modify its own data and BSS. Host writes overlapping the image invalidate it. Uploading a different program replaces all previous program state. A reset also invalidates the upload.

Programs importing resident symbols contain absolute addresses. Each manifest records both the program hash and the required application hash. `host/runtime.py` checks both before upload. The same source should be rebuilt after changing the resident firmware. The Flash-control example uses the standalone Python build API without resident imports.

`host.runtime.Program(client, folder).load()` uploads a built program. `program.call(arg, data)` returns `return`, `ticks` and raw `data`. Input is limited to 244 bytes by the command frame. Larger buffers can be declared inside the program and filled or consumed incrementally by successive calls. Host SRAM reads can inspect them. Host writes overlapping the loaded image invalidate it and require a reload before execution.

## CDC protocol

All integers are little-endian. The frame header is 16 bytes:

| Offset | Width | Field |
| --- | --- | --- |
| 0 | 4 | Magic `U2C!` |
| 4 | 1 | Protocol version, 1 |
| 5 | 1 | Flags, 0 |
| 6 | 2 | Operation; replies set bit 15 |
| 8 | 2 | Sequence, echoed in the reply |
| 10 | 2 | Payload length |
| 12 | 4 | CRC-32 of bytes 0–11 followed by the payload |

Requests contain at most 256 payload bytes. Replies begin with a signed 32-bit status, followed by up to 256 data bytes. Status values are `0` success, `-1` unknown operation, `-2` range, `-3` length, `-4` timeout, `-5` busy, `-6` verification failure and `-7` state. A successful native command returns the program's unsigned result and elapsed ticks before its output bytes; the program result is separate from the transport status.

Operation numbers are defined in `firmware/protocol.h` and mirrored by `host/client.py`. The host matches sequence and operation and verifies the response CRC. Mutating requests are not retried. INFO permits two retries; hardware reports count them. The updater uses short replies and checks chip, Flash, arena and application markers.

`clock_result` returns a generation, state (0 empty, 1 running, 2 complete) and eight result words. A clock probe increments its generation before work; recovery requires the next generation and a complete state. This record survives USB session resets and is cleared by an MCU reset. `update-status` reads transport/updater state and validates the current application without an INFO handshake.

Digital reads accept `0x800000–0x80FFFF` and SRAM `0x840000–0x847FFF`. Ordinary writes accept digital MMIO and the program arena. Analog accesses use byte indices 0–255. Native C and SDK drivers have full machine access; these protocol bounds are not a hardware security boundary.

The bridge firmware and host transport retain their upstream licenses; see [SOURCES.md](../../../../../SOURCES.md).
