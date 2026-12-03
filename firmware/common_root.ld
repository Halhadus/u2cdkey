ENTRY(__start)
SECTIONS {
 .vectors 0 : AT(0) { KEEP(*(.vectors)) }
 .shared_state (0x840000 + SIZEOF(.vectors)) (NOLOAD) : { *(.data.step) *random.o(.retention_data) }
 .ram_code (SIZEOF(.vectors) + 16) : AT(ADDR(.ram_code)) { *(.ram_code .ram_code.*) *usb.o(.text .text.*) *usbhw.o(.text .text.*) *target_drivers.o(.text .text.*) *div_mod.o(.text .text.*) *(.text.irq_disable .text.irq_enable .text.clock_time) *flash.o(.text .text.*) *flash_mid1160c8.o(.text .text.*) *timer.o(.text .text.*) *watchdog.o(.text .text.*) *(.text.wipe .text.equal .text.be32 .text.le32 .text.putle32 .text.p256_valid) }
 _common_ram_end_ = ALIGN(256);
 .root_ram _common_ram_end_ : AT(ADDR(.root_ram)) { *(.root_ram) . = ALIGN(256); }
 _ramcode_size_align_256_ = .; _ramcode_size_div_16_ = . / 16; _ramcode_size_div_256_ = . / 256; _ramcode_size_div_16_align_256_ = . / 16;
 _ictag_start_ = 0x840000 + .; _ictag_end_ = _ictag_start_ + 256;
 .root_gap _ramcode_size_align_256_ : AT(ADDR(.root_gap)) { *(.rodata .rodata.*) *(.text.cose_parts .text.full_equal .text.cb_copy .text.root_ticks .text.root_reload .text.root_channel .text.hardware_aes128 .text.operation_commit .text.memcmp .text.p256_point_canonical) . = ALIGN(4); }
 .shared_id : AT(ADDR(.shared_id)) { KEEP(*(.shared_id)) }
 .shared_api SHARED_ADDRESS : AT(SHARED_ADDRESS) { KEEP(*(.shared_api)) KEEP(*(.shared_exports)) }
 .text (SHARED_ADDRESS + SIZEOF(.shared_api)) : AT(ADDR(.text)) { *(.text .text.*) . = ALIGN(4); }
 _handoff_load = ALIGN(.,16); .handoff 0x7c00 : AT(_handoff_load) { _handoff_start = .; KEEP(*(.handoff)) . = ALIGN(4); _handoff_end = .; }
 _rstored_ = _handoff_load + SIZEOF(.handoff);
 .data (0x840000 + _ramcode_size_align_256_ + 0x900) : AT(_rstored_) { _retention_data_start_ = .; *(.retention_data .retention_data.*) . = ALIGN(4); _retention_data_end_ = .; _start_data_ = .; *(.data .data.* .sdata .sdata.*) . = ALIGN(16); _end_data_ = .; }
 _dstored_ = _rstored_ + _retention_data_end_ - _retention_data_start_; _bin_size_ = _rstored_ + SIZEOF(.data);
 .bss (NOLOAD) : { _start_bss_ = .; *usb.o(.bss .bss.*) *power.o(.bss .bss.*) *hardware.o(.bss .bss.*) *target_drivers.o(.bss .bss.*) *pm_sections.o(.bss .bss.*) *(COMMON) . = ALIGN(16); _common_state_end_ = .; *(.bss .bss.* .sbss .sbss.*) . = ALIGN(16); _end_bss_ = .; }
 /DISCARD/ : { *(.comment .note* .eh_frame* .sdk_version) }
}
ASSERT(_ramcode_size_align_256_ <= SHARED_ADDRESS,"Root copy shadows services")
ASSERT(_end_bss_ <= 0x847000,"Root stack overflow")
ASSERT(_bin_size_ <= IMAGE_LIMIT,"Root partition overflow")
ASSERT(SIZEOF(.handoff) <= 512 && SIZEOF(.shared_state) <= 16,"Root island/scratch overflow")

ASSERT(ADDR(.shared_id) + SIZEOF(.shared_id) <= SHARED_ADDRESS,"Root gap overflow")
ASSERT(_common_ram_end_ == 0x2400,"Shared SRAM prefix changed")
