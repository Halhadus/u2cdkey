ENTRY(__start)
SECTIONS {
 .vectors 0 : AT(IMAGE_BASE) { KEEP(*(.vectors)) }
 .ram_code _common_ram_end_ : AT(IMAGE_BASE + SIZEOF(.vectors)) { *(.ram_code .ram_code.*) . = ALIGN(4); }
 _private_source_ = LOADADDR(.ram_code); _private_start_ = 0x840000 + ADDR(.ram_code); _private_end_ = _private_start_ + SIZEOF(.ram_code);
 _ramcode_size_align_256_ = ALIGN(ADDR(.ram_code) + SIZEOF(.ram_code),256); _ramcode_size_div_16_ = _ramcode_size_align_256_ / 16; _ramcode_size_div_256_ = _ramcode_size_align_256_ / 256; _ramcode_size_div_16_align_256_ = SIZEOF(.vectors) / 16;
 _ictag_start_ = 0x840000 + _ramcode_size_align_256_; _ictag_end_ = _ictag_start_ + 256;
 .text (LOADADDR(.ram_code) + SIZEOF(.ram_code)) : AT(ADDR(.text)) { *(.text .text.*) . = ALIGN(4); }
 .rodata : AT(ADDR(.rodata)) { *(.rodata .rodata.*) . = ALIGN(16); }
 _rstored_ = .;
 .data _common_state_end_ : AT(_rstored_) { _retention_data_start_ = .; *(.retention_data .retention_data.*) . = ALIGN(4); _retention_data_end_ = .; _start_data_ = .; *(.data .data.* .sdata .sdata.*) . = ALIGN(16); _end_data_ = .; }
 _dstored_ = _rstored_ + _retention_data_end_ - _retention_data_start_; _bin_size_ = _rstored_ + SIZEOF(.data) - IMAGE_BASE;
 .bss (NOLOAD) : { _start_bss_ = .; *(.bss .bss.* .sbss .sbss.*) *(COMMON) . = ALIGN(16); _end_bss_ = .; }
 /DISCARD/ : { *(.comment .note* .eh_frame* .sdk_version) }
}
ASSERT(_ramcode_size_align_256_ <= _root_copy_end_,"Application shadows shared gap")
ASSERT(_private_end_ <= _common_state_end_,"Private code overlaps common state")
ASSERT(_end_bss_ <= 0x846000,"Application needs 8192-byte stack")
ASSERT(_bin_size_ <= IMAGE_LIMIT,"Application partition overflow")
