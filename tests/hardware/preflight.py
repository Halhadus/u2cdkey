# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import json,zlib
from baseline import ROOT,checked,u32,words

def trace(c,base=0x1d000):
    raw=c.read_flash(base,256);phases=[]
    for offset in range(0,256,4):
        if 0x20<=offset<0x40 or 0x60<=offset<0x80:continue
        a,v,inv,b=raw[offset:offset+4]
        if a==0x54 and b==0xa5 and v^inv==255 and (v&63)*4==offset:phases.append(v)
    stats=words(raw[0x20:0x40]);identity=words(raw[0x60:0x80]);return {'address':base,'phases':phases,'raw':raw.hex(),'usb_snapshot':dict(zip(('magic','bus_resets','setup_requests','set_configurations','stalls','reset_registers','execution_boundary','swire'),stats)) if stats[0]==0x39534255 else None,'medium':'workspace NOR Flash','analog_retention_required':False,'identity_snapshot':dict(zip(('magic','chip','initialized_data_crc32','bss_nonzero','registers_0x60','registers_0x64','system_timer_delta','mid'),identity)) if identity[0]==0x33444952 else None}

def run(c,w,check):
    def hardening():
        v=words(w.call('hardening'));checked(v==[1,1,1,1,16,160],'Interface/operand cleanup failed');checked(c.info()['abi']==7,'Lab USB did not survive probe');return {'gate_readback':True,'aes_key_bytes_cleared':16,'pke_words_cleared':160,'controls_restored':True,'immutable_protection':False}
    check('production_interface_and_crypto_cleanup',hardening)
    def flash_guards():
        w.dirty=True;w.progress(dirty=True,last_sector=0x17000);v=words(w.call('hardening',1));checked(v==[1,12,1,1],'Production Flash guard/BP probe failed');return {'bp_values':[0,4,8,12,16,28],'protected_and_unprotected_workspace_writes':12,'cross_page_write_verified':True,'address_bounds_checked':True,'original_status_restored':True,'readback_succeeds_under_all_flash_bp':True,'bp_provides_read_protection':False}
    check('production_flash_guards',flash_guards)
    from capability_checks import run as capability_run
    capability_run(c,w,check)
    from extended_checks import run as extended_run
    extended_run(c,w,check)
    w.protect(16);w.sector(0x1d000,b'\xff'*4096)
    check('flash_write_protection',lambda:{'words':words(w.call('flashio',3)),'actual_program_while_locked':True,'write_address':0x1dff0})
    check('durable_trace_write',lambda:{'words':words(w.call('trace_probe')),'flash_trace':trace(c)})
    def retention():
        try:w.program('trace_probe').call(1)
        except (OSError,TimeoutError,RuntimeError):pass
        c.wait_ready(15);analog=c.request('analog_read',u32(0x38,1))[0];ram=c.read_memory(0x847900,8);t=trace(c);checked(0xef in t['phases'],'Watchdog marker missing from durable Flash trace');return {'analog_0x38_observed':analog,'analog_0x38_preserved':analog==0x5e,'sram_marker_observed':ram.hex(),'sram_marker_preserved':ram==bytes.fromhex('4d545239c35e71a6'),'durable_trace':t,'watchdog_returned_to_lab':True}
    check('marker_retention_across_watchdog',retention)
    def entry(kind,expected):
        v=words(w.call('entry_probe',kind));checked(v[:2]==[0x39585045,kind] and v[2]==expected and v[3]==0x7170,'SRAM literal/low entry return mismatch');return {'words':v,'instruction_pointer_tag':1,'original_boundary_restored':True}
    check('relocated_island_literals_and_return',lambda:entry(0,0x51ca7e29));check('low_reset_entry_branch_and_return',lambda:entry(1,90))
    def copy():
        folder=HW_BUILD/'minimal-runtime';blob=(folder/'image.bin').read_bytes();m=json.loads((folder/'manifest.json').read_text());n=m['prefix'];checked(n<=0x4000 and len(blob)<=0x4000,'Dry copy image/backup capacity');saved=c.read_memory(0x840000,n);checked(saved==c.read_memory(0x840000,n),'Two live SRAM prefix reads differ');w.image(blob)
        for off in range(0,n,4096):w.sector(0x18000+off,saved[off:off+4096].ljust(4096,b'\xff'))
        expected=zlib.crc32(blob[:n]);v=words(w.call('entry_probe',2,u32(n,0x18000,expected)));checked(v[2]==expected and c.read_memory(0x840000,n)==saved,'Live prefix was not copied/restored exactly');return {'bytes':n,'crc32':expected,'returned_crc32':v[2],'all_original_live_prefix_bytes_restored':True,'original_boundary_restored':v[3]==0x7170}
    check('destructive_prefix_copy_crc_and_live_restore',copy)
