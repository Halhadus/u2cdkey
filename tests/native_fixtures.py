# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic inert image data for native policy tests; never target code."""
import struct
def image(size):
    data=bytearray((i*17+5)%251 for i in range(size));data[:2]=b'\x0e\x80';data[8:12]=b'KNLT';struct.pack_into('<I',data,12,0x880020);struct.pack_into('<I',data,24,size);return bytes(data)
def prepare(folder):
    if folder.name!='native':raise ValueError('Native fixtures must not overwrite target artifacts')
    (folder/'maintenance').mkdir(parents=True,exist_ok=True);(folder/'bundle.bin').write_bytes(image(0xd000));(folder/'maintenance/image.bin').write_bytes(image(4096));(folder/'NATIVE_TEST_DATA.txt').write_text('Inert native model test data. Not executable TC32 firmware; never sign or install.\n')
