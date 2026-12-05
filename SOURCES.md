# Source and license inventory

- U2CDKey firmware, host tools and tests: GPL-3.0-or-later; see LICENSE and SPDX headers.
- [Halhadus/ultimate2c-dongle](https://github.com/Halhadus/ultimate2c-dongle), `007a48e4e2c2fde92b8dd9a1c2965201fdfdfd01`: imported stock flash tool/configuration, `third_party/u2c_customfw`, and the starting point for the Apache-2.0 Telink startup adaptation. Imported host components retain their GPL notices and preceding project credits.
- [Telink SDK](https://github.com/telink-semi/tc_platform_sdk), `19fbf0cd289e558a4c299734380746e91ebdcd3f`: external Apache-2.0 drivers, headers and `libdriver.a`. Not vendored. Linked binaries depend on this exact tree. SDK source is compiled with its structure-packing ABI; new project/crypto source uses natural alignment. The TC32 `<stdint.h>` shim reconciles GCC's `long` typedef with the SDK's 32-bit `int` typedef.
- [Mbed TLS](https://github.com/Mbed-TLS/mbedtls), v2.28.10, `2fc8413bfcb51354c8e679141b17b3f1a5942561`: vendored SHA-1, SHA-256, SHA-512, AES, CCM, constant-time helpers and required headers. Selected under Apache-2.0 from the offered dual license. SHA-256, AES and the needed constant-time helpers are linked in this FIDO application; upstream CCM handles archive records and imported secrets. Unused source files remain under their original notices. firmware/credential_ccm.c implements the fixed RFC 3610 credential-handle profile with the BearSSL AES core. firmware/ccm_cipher.c provides the allocation-free AES-256 ECB cipher adapter used by upstream CCM on target and in independent tests.
- [TinyCrypt](https://github.com/intel/tinycrypt), `cf24c907a61c01bc2c4e1ee0ae24457c27a840a2`: BSD-3-Clause SHA-256/HMAC/HMAC-DRBG/utilities. Local adaptations: the SHA state header wraps a Mbed TLS context and firmware/sha256_bridge.c supplies the TinyCrypt SHA API, so HMAC/DRBG do not link a second SHA-256 implementation. Another adaptation initializes a dummy timing-equalization key to zero rather than reading uninitialized bytes. Original notices and license remain.
- Telink TC32 Linux toolchain: compiler/linker dependency downloaded by setup; subject to the vendor distribution terms.
- Python cryptography/cbor2/pyusb: host dependencies declared in requirements.txt; not vendored. OpenSSL provides P-256 operations in native tests.

- [Monocypher](https://github.com/LoupVaillant/Monocypher), 4.0.2 commit `0d85f98c9d9b0227e42cf795cb527dff372b40a4`: core/optional Ed25519 source and headers; BSD-2-Clause option under the offered dual license (third_party/monocypher/LICENSE.md). Target compiles the core scalarbase symbol under an unused alternate name, linking the SDK Edwards PKE adapter on target; linker GC discards unused Monocypher point code. Native tests retain the upstream Monocypher software point backend. Target scalar reduction and mul-add use the bounded PKE adapter in firmware/ed_scalar.c; native reference tests retain the upstream scalar algorithms. SHA-512 uses the adaptation described below. No caller-supplied expanded key is accepted.

## Constant-time AES backend
BearSSL official git https://www.bearssl.org/git/BearSSL revision 7bea48e5e850ab4cafbe68d3765cdaba13a86d6f: unmodified aes_ct/aes_ct_enc/aes_ct_dec/aes_ct_cbcenc/aes_ct_cbcdec and headers (MIT). Mbed TLS ALT adapter firmware/aes_alt.c; upstream crypto remains upstream. TC32 helper fix firmware/compiler_runtime.c, pinned SDK wrong __muldi3 renamed at compilation; SDK source unchanged.

The vendored Lab subset contains bridge firmware, the build helper, host transport and Flash-control examples. Its build helper writes generated files to the selected workspace.

## Size adaptations

`tools/sdk_pm.py` separates functions from the pinned SDK `pm.o` RAM section so the linker can discard unused routines. It preserves function instruction bytes, symbol bindings and relocation records, and checks the original object's SHA-256. The pinned `common/div_mod.S` helpers receive separate sections so unused legacy multiply routines can be discarded without editing their instructions. The source hash is checked before assembly. The separate `pm_32k_rc.o` extraction retains the existing suspend/recovery implementation.

Monocypher's `sha512_compress` uses one shared 80-round body with the original 16-word message schedule. The round functions, constants, additions and state updates are unchanged. SHA-512 streaming vectors and Ed25519 tests cover the adaptation; target diagnostics exercise the TC32 64-bit path.

## Software ECC and shared services

BearSSL at the revision above also supplies i15 modular/prime-curve arithmetic, ECDSA and RFC 6979 support. The local subset supports P-256 only. `inner.h` limits EC temporaries to 256 bits; other curve selectors are removed from the linked implementation. EC/ECDSA calls carry an explicit polling callback invoked at fixed scalar-byte boundaries. The reference verifier rejects zero signature scalars and uses single-point multiplication when the reduced hash is zero, respecting the EC API's nonzero scalar contract. These are project-private API adaptations; scalar formulas and modular arithmetic remain upstream.

The bootloader exports the versioned PKE/HMAC/SHA-256 table and retains shared USB, Flash, power-management and stateless helpers. USB callbacks select application-owned protocol, authorization and storage state. The full-update agent retains an independent SRAM implementation. Shared services are linked into the owner-signed bootloader.
