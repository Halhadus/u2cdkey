/* All code in resident SRAM; constants join initialized SRAM data, never XIP. */
ENTRY(__start)
SECTIONS {
 . = 0; .vectors : AT(IMAGE_BASE) { KEEP(*(.vectors .vectors.*)) }
 .ram_code : AT(IMAGE_BASE + ADDR(.ram_code)) { *(.ram_code .ram_code.* .text .text.*) . = ALIGN(256); }
 _ramcode_size_align_256_ = .; _ramcode_size_div_16_ = . / 16; _ramcode_size_div_256_ = . / 256; _ramcode_size_div_16_align_256_ = . / 16;
 _ictag_start_ = 0x840000 + .; _ictag_end_ = _ictag_start_ + 256; _rstored_ = IMAGE_BASE + .;
 .data (0x840000 + _ramcode_size_align_256_ + 0x900) : AT(_rstored_) { _retention_data_start_ = .; *(.retention_data .retention_data.*) . = ALIGN(4); _retention_data_end_ = .; _start_data_ = .; *(.rodata .rodata.* .srodata .srodata.* .data .data.* .sdata .sdata.*) . = ALIGN(16); _end_data_ = .; }
 _dstored_ = _rstored_ + _retention_data_end_ - _retention_data_start_; _bin_size_ = _rstored_ + SIZEOF(.data) - IMAGE_BASE; _bin_size_div_16 = (_bin_size_ + 15) / 16;
 .bss (NOLOAD) : { _start_bss_ = .; *(.bss .bss.* .sbss .sbss.*) *(COMMON) . = ALIGN(16); _end_bss_ = .; }
 /DISCARD/ : { *(.comment .note* .eh_frame* .sdk_version) }
}
ASSERT(_end_bss_ <= 0x847000, "Maintenance needs at least 4096-byte stack")
ASSERT(_bin_size_ <= IMAGE_LIMIT, "Maintenance staging overflow")
