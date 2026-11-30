/* Real Flash VMA, initialized SRAM data through the stable Lab API. No remap/startup dependency. */
ENTRY(resident_entry)
SECTIONS {
 . = 0x14000; .text : { KEEP(*(.text.rpc_entry)) *(.ram_code .ram_code.* .text .text.*) *(.rodata .rodata.* .srodata .srodata.*) . = ALIGN(16); }
 _data_load = .;
 .data 0x846200 : AT(_data_load) { _data_start = .; *(.data .data.* .sdata .sdata.* .retention_data .retention_data.*) . = ALIGN(16); _data_end = .; }
 _retention_data_start_ = _data_start; _end_data_ = _data_end;
 _image_end = _data_load + SIZEOF(.data);
 .bss (NOLOAD) : { _bss_start = .; *(.bss .bss.* .sbss .sbss.*) *(COMMON) . = ALIGN(16); _bss_end = .; }
 _start_bss_ = _bss_start;
 /DISCARD/ : { *(.comment .note* .eh_frame* .sdk_version) }
}
ASSERT(_image_end <= 0x1c000, "RPC Flash staging overflow")
ASSERT(_bss_end <= 0x846a00, "RPC needs at least 1536-byte private stack")
