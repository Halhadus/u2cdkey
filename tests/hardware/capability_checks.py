# SPDX-License-Identifier: GPL-3.0-or-later
"""Interpret repeatable read controls without treating an empty response as capability proof."""
from baseline import checked,sha,words

def fuse_summary(data):
    checked(len(data)==16,'Factory INFO response size');a,b,cal,selector=words(data);checked(selector==0 and cal==((b&255)+0x417 if b&255 else 0),'Factory selector/calibration mismatch')
    return {'info0_zero':a==0,'info0_all_ff':a==0xffffffff,'info1_zero':b==0,'info1_has_upper_bits':bool(b>>8),'calibration_mv':cal,'selector_restored':True,'customer_fuse_programming':'unqualified','scope':'CPU-visible factory shadow only; not a fuse blank check or protected key store'}
def flash_summary(data):
    checked(len(data)==112,'Flash capability response size');mid,status,mid_after,status_after=words(data[:16]);checked(mid==mid_after==0x1160c8 and status==status_after and not status&3,'Flash identity/status read control failed');uid=data[16:32];sfdp=data[32:48];regions=[data[a:a+16] for a in range(48,112,16)]
    return {'jedec':mid,'status_unchanged':True,'uid_sha256':sha(uid),'uid_nonuniform':len(set(uid))>1,'sfdp_header_present':sfdp[:4]==b'SFDP','sfdp_header_hex':sfdp.hex(),'security_register_candidates':[{'address':i*0x1000,'sha256':sha(v),'all_zero':not any(v),'all_ff':v==b'\xff'*16} for i,v in enumerate(regions)],'commands':['05','9f','4b','5a','48'],'program_or_lock_commands':False,'otp_qualification':'inconclusive; candidate read responses do not establish writable/lockable OTP or a protected secret','debug_authentication':'not established by Flash or factory shadow reads'}
def run(c,w,check):
    def repeated(arg,decode):
        before=c.read_flash(0,0x20000);a=w.call('capabilities',arg);b=w.call('capabilities',arg);checked(a==b,'Read-only capability observations differ');result=decode(a);checked(c.read_flash(0,0x20000)==before,'Read-only probe changed Flash');checked(c.info()['abi']==7,'Lab USB did not survive read-only probe');return {**result,'repeated_reads_equal':True,'all_flash_bytes_unchanged':True}
    check('factory_info_shadow_readback',lambda:repeated(0,fuse_summary));check('flash_capability_readback',lambda:repeated(1,flash_summary))
