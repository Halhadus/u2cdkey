/* Fixed Flash VMA for XIP; copied vectors/RAM code keep the CPU's low SRAM alias. */
ENTRY(__start)
SECTIONS {
 . = 0; .vectors : AT(IMAGE_BASE) { KEEP(*(.vectors .vectors.*)) }
 .ram_code : AT(IMAGE_BASE + ADDR(.ram_code)) { *(.ram_code .ram_code.*) *usb.o(.text .text.*) *usbhw.o(.text .text.*) *div_mod.o(.text .text.*) *(.text.irq_disable .text.irq_enable .text.clock_time) *flash.o(.text .text.*) *flash_mid1160c8.o(.text .text.*) *timer.o(.text .text.*) *watchdog.o(.text .text.*) }
 _ramcode_size_align_256_ = ALIGN(256); _ramcode_size_div_16_ = _ramcode_size_align_256_ / 16; _ramcode_size_div_256_ = _ramcode_size_align_256_ / 256; _ramcode_size_div_16_align_256_ = _ramcode_size_div_16_;
 _ictag_start_ = 0x840000 + _ramcode_size_align_256_; _ictag_end_ = _ictag_start_ + 256;
 .text (IMAGE_BASE + _ramcode_size_align_256_) : AT(IMAGE_BASE + _ramcode_size_align_256_) { *(.text .text.*) . = ALIGN(4); }
 .rodata : AT(ADDR(.rodata)) { *(.rodata .rodata.*) . = ALIGN(16); }
 _handoff_load = .; .handoff 0x7c00 : AT(_handoff_load) { _handoff_start = .; KEEP(*(.handoff)) . = ALIGN(4); _handoff_end = .; }
 _rstored_ = _handoff_load + SIZEOF(.handoff);
 .data (0x840000 + _ramcode_size_align_256_ + 0x900) : AT(_rstored_) { _retention_data_start_ = .; *(.retention_data .retention_data.*) . = ALIGN(4); _retention_data_end_ = .; _start_data_ = .; *(.data .data.* .sdata .sdata.*) . = ALIGN(16); _end_data_ = .; }
 _dstored_ = _rstored_ + _retention_data_end_ - _retention_data_start_; _bin_size_ = _rstored_ + SIZEOF(.data) - IMAGE_BASE; _bin_size_div_16 = (_bin_size_ + 15) / 16;
 .bss (NOLOAD) : { _start_bss_ = .; *(.bss .bss.* .sbss .sbss.*) *(COMMON) . = ALIGN(16); _end_bss_ = .; }
 /DISCARD/ : { *(.comment .note* .eh_frame* .sdk_version) }
}
ASSERT(_end_bss_ <= 0x847000, "Less than 4096 bytes stack space")
ASSERT(SIZEOF(.handoff) <= 512, "Handoff overflow")
ASSERT(_bin_size_ <= IMAGE_LIMIT, "Flash partition overflow")
