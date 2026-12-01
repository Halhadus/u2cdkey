/* Fixed Flash VMA for XIP; copied vectors/RAM code keep the CPU's low SRAM alias. */
ENTRY(__start)
SECTIONS {
 . = 0; .vectors : AT(IMAGE_BASE) { KEEP(*(.vectors .vectors.*)) }
 .shared_state (0x840000 + SIZEOF(.vectors)) (NOLOAD) : { *(.data.step) *random.o(.retention_data) }
 .ram_code (SIZEOF(.vectors) + 16) : AT(IMAGE_BASE + ADDR(.ram_code)) { *(.ram_code .ram_code.*) *usb.o(.text .text.*) *usbhw.o(.text .text.*) *div_mod.o(.text .text.*) *(.text.irq_disable .text.irq_enable .text.clock_time) *flash.o(.text .text.*) *flash_mid1160c8.o(.text .text.*) *timer.o(.text .text.*) *watchdog.o(.text .text.*) }
 _ramcode_size_align_256_ = ALIGN(256); _ramcode_size_div_16_ = _ramcode_size_align_256_ / 16; _ramcode_size_div_256_ = _ramcode_size_align_256_ / 256; _ramcode_size_div_16_align_256_ = _ramcode_size_div_16_;
 _ictag_start_ = 0x840000 + _ramcode_size_align_256_; _ictag_end_ = _ictag_start_ + 256;
 .text (IMAGE_BASE + MAX(_ramcode_size_align_256_, MIN_TEXT)) : AT(IMAGE_BASE + MAX(_ramcode_size_align_256_, MIN_TEXT)) { *(.text .text.*) . = ALIGN(4); }
 .rodata : AT(ADDR(.rodata)) { *(.rodata .rodata.*) . = ALIGN(16); }
 _handoff_load = .; .handoff 0x7c00 : AT(_handoff_load) { _handoff_start = .; KEEP(*(.handoff)) . = ALIGN(4); _handoff_end = .; }
 _rstored_ = _handoff_load + SIZEOF(.handoff);
 .data (0x840000 + _ramcode_size_align_256_ + 0x900) : AT(_rstored_) { _retention_data_start_ = .; *(.retention_data .retention_data.*) . = ALIGN(4); _retention_data_end_ = .; _start_data_ = .; *(.data .data.* .sdata .sdata.*) . = ALIGN(16); _end_data_ = .; }
 _dstored_ = _rstored_ + _retention_data_end_ - _retention_data_start_; _bin_size_ = MAX(_rstored_ + SIZEOF(.data) - IMAGE_BASE, SIZEOF(.shared_api) ? ADDR(.shared_api) + SIZEOF(.shared_api) - IMAGE_BASE : 0); _bin_size_div_16 = (_bin_size_ + 15) / 16;
 .bss (NOLOAD) : { _start_bss_ = .; *(.bss .bss.* .sbss .sbss.*) *(COMMON) . = ALIGN(16); _end_bss_ = .; }
 .shared_api 0x2c00 : AT(0x2c00) { KEEP(*(.shared_api)) }
 /DISCARD/ : { *(.comment .note* .eh_frame* .sdk_version) }
}
ASSERT(_end_bss_ <= 0x847000, "Less than 4096 bytes stack space")
ASSERT(SIZEOF(.handoff) <= 512, "Handoff overflow")
ASSERT(_bin_size_ <= IMAGE_LIMIT, "Flash partition overflow")

ASSERT(SIZEOF(.shared_api) == 0 || _ramcode_size_align_256_ <= 0x2c00, "Shared API overlaps copied root code")
ASSERT(IMAGE_BASE != 0x9000 || _ramcode_size_align_256_ <= 0x2800, "Application SRAM prefix overlaps shared XIP")

ASSERT(SIZEOF(.shared_state) <= 16, "Shared SDK scratch overflow")
