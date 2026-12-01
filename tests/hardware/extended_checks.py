# SPDX-License-Identifier: GPL-3.0-or-later
"""Reversible security, shared-runtime and power-domain checks for Lab ABI7."""
import hashlib,hmac,json,struct,time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
from paths import HW_BUILD
from baseline import checked,u32,words

def run(c,w,check):
    def timer_domains():
        v=words(w.call('hardening',3));checked(len(v)==9 and v[:6]==[1,1,1,1,16,160],'Timer-domain policy probe failed');return {'passed':v[6]>0,'words':v,'timer_delta_16mhz_ticks':v[6],'radio_state_register':v[7],'legacy_clock_policy_delta':v[8],'controls_restored':True}
    check('production_timer_domains',timer_domains)
    def stack():
        value=words(w.call('stack_probe'));checked(len(value)==2 and value[1]==128,'Returned stack was not cleared');return {'returned_stack_address':value[0],'public_marker_bytes_cleared':value[1]}
    check('production_unused_stack_cleanup',stack)
    check('production_hardware_aes128',lambda:({'known_answer_and_operand_cleanup':True} if words(w.call('hardening',2))==[1] else {'passed':False}))
    def status():
        before=w.status_now();values=words(w.call('flash_status'));checked(len(values)==3 and values[0]==before and w.status_now()==before,'Flash configuration changed during read-only probe');return {'commands':['05','35','15'],'values':values,'program_or_lock_commands':False,'customer_otp_programming':'no qualified interface','reset_time_debug_denial':'requires external SWire probe'}
    check('read_only_security_configuration',status)
    def shared():
        folder=HW_BUILD/'shared-services';blob=(folder/'image.bin').read_bytes();meta=json.loads((folder/'manifest.json').read_text());checked(hashlib.sha256(blob).hexdigest()==meta['sha256'],'Shared service image hash mismatch');w.protect(16)
        for offset in range(0,len(blob),4096):w.sector(0x18000+offset,blob[offset:offset+4096].ljust(4096,b'\xff'))
        from errors import DiagnosticError
        operations={1:'public',2:'sign',3:'verify',4:'ecdh',5:'sha256',6:'hmac'};results={}
        def stage(op):
            samples=[];previous_timeout=c.timeout;c.timeout=8;pattern=None
            try:
                for scalar in (1,2,(1<<128)+1,int.from_bytes(b'\x55'*32,'big'),int.from_bytes(b'\xaa'*32,'big'),0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550):
                    d=scalar.to_bytes(32,'big');pattern=d.hex();digest=hashlib.sha256(d).digest();private=ec.derive_private_key(scalar,ec.SECP256R1());q=private.public_key().public_numbers();public=q.x.to_bytes(32,'big')+q.y.to_bytes(32,'big');payload=d+digest
                    if op==3:
                        a,b=utils.decode_dss_signature(private.sign(digest,ec.ECDSA(utils.Prehashed(hashes.SHA256()))));payload=public+digest+a.to_bytes(32,'big')+b.to_bytes(32,'big')
                    elif op==4:payload=d+public
                    raw=w.call('shared_probe',op,payload);header=words(raw[:16]);checked(len(header)==4 and header[:3]==[0x53525043,op,0],'Shared '+operations[op]+' returned a failure: '+str(header));value=raw[16:]
                    if op==1:checked(value==public,'Shared public key mismatch')
                    elif op==2:
                        checked(len(value)==64,'Shared signature length');private.public_key().verify(utils.encode_dss_signature(int.from_bytes(value[:32],'big'),int.from_bytes(value[32:],'big')),digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
                    elif op==3:checked(value==b'','Shared verification length')
                    elif op==4:checked(value==private.exchange(ec.ECDH(),private.public_key()),'Shared ECDH mismatch')
                    elif op==5:checked(value==hashlib.sha256(d+digest).digest(),'Shared SHA-256 mismatch')
                    else:checked(value==hmac.digest(d,digest,'sha256'),'Shared HMAC mismatch')
                    samples.append({'scalar_pattern':pattern,'ticks':header[3]})
            except Exception as error:raise DiagnosticError('shared_'+operations[op],'Shared service '+operations[op]+' failed',{'scalar_pattern':pattern,'completed_vectors':samples}) from error
            finally:c.timeout=previous_timeout
            return {'independently_verified':True,'vectors':samples,'watchdog_milliseconds_per_operation':3000}
        for op,name in operations.items():results[name]=check('shared_xip_runtime/'+name,lambda op=op:stage(op))['passed']
        return {'passed':all(results.values()),'api_version':2,'operations':results,'mutable_static_bytes':12,'vectors_per_operation':6}
    check('shared_xip_runtime',shared)
    def sensors():
        readings=[]
        for _ in range(3):
            voltage=words(c.request('adc',u32(0)));temperature=words(c.request('adc',u32(1)));checked(len(voltage)==len(temperature)==2,'ADC response length');readings.append({'millivolts_estimate':voltage[0],'vref_millivolts':voltage[1],'temperature_estimate':struct.unpack('<i',u32(temperature[0]))[0]})
        return {'samples':readings,'calibrated_flash_die_voltage':False,'mandatory_voltage_cutoff':False}
    check('supply_temperature_observations',sensors)
    def sleep(kind):
        marker=c.request('analog_read',u32(0x38,1))[0];trace=c.request('analog_read',u32(0x3a,1))[0];previous_timeout=c.timeout;c.timeout=2
        try:
            checked(not trace&0xf0,'Retention trace scratch is busy');program=w.program('power_reset')
            try:program.call(21 if kind=='retention32k' else 20,u32(10000))
            except (OSError,TimeoutError,RuntimeError):pass
            c.wait_ready(20);c.timeout=4;after=c.request('analog_read',u32(0x38,1))[0];result=words(w.call('power_status'));checked(after==0xa5 and len(result)==4 and result[0]&2,'Timed deep sleep wake was not established');out={'timer_wake':True,'wakeup_status':result,'flash_programmed':False,'normal_usb_mode_uses_deep_sleep':False}
            if kind=='retention32k':
                witness=words(c.read_memory(0x8477c0,32));checked(len(witness)==8 and witness[0]==0x31525055 and witness[1]==witness[2] and witness[3]==witness[4] and witness[5]==0 and result[1]==1,'32 KiB retention witness failed');out['retention_witness']=witness
            checked(c.request('ping',b'awake')==b'awake','Lab USB did not resume');return out
        finally:
            c.timeout=previous_timeout;c.request('analog_write',u32(0x38)+bytes([marker]));c.request('analog_write',u32(0x3a)+bytes([trace]))
    check('deep_sleep_timer_wake',lambda:sleep('deep'))
    check('retention32k_timer_wake',lambda:sleep('retention32k'))
