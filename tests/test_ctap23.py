#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CTAP 2.3 capability and request-validation deltas; not a certification suite."""
import ctypes,sys,unittest,hashlib,cbor2
from build_host import build,ROOT
sys.path.insert(0,str(ROOT/'tools'))
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2,ClientPin,CredentialManagement,PinProtocolV2
from test_client import Device
import archive,support
class CapabilityTests(unittest.TestCase):
    def test_failed_get_assertion_cannot_start_continuation(self):
        rp='continuation.invalid';digest=bytes(32)
        for uid in (b'a',b'b'):self.ctap.make_credential(digest,{'id':rp},{'id':uid},[{'alg':-7,'type':'public-key'}],options={'rk':True})
        for extension,status in (({'credBlob':0},2),({'largeBlobKey':False},0x2c),({'hmac-secret':False},2),({'thirdPartyPayment':0},2)):
            with self.assertRaises(CtapError) as error:self.ctap.get_assertion(rp,digest,extensions=extension)
            self.assertEqual(int(error.exception.code),status)
            with self.assertRaises(CtapError) as error:self.ctap.get_next_assertion()
            self.assertEqual(int(error.exception.code),0x30)
        first=self.ctap.get_assertion(rp,digest);self.assertEqual(first.number_of_credentials,2);second=self.ctap.get_next_assertion();self.assertNotEqual(first.credential,second.credential)
        with self.assertRaises(CtapError):self.ctap.get_next_assertion()
    def test_boolean_extension_flags_distinguish_absent_false_true_and_wrong_types(self):
        from fido2.ctap2 import PinProtocolV1
        ClientPin(self.ctap).set_pin('123456');rp='boolean-flags.invalid';digest=bytes(32);flags=('hmac-secret','minPinLength','pinComplexityPolicy','thirdPartyPayment')
        cfg=ClientPin(self.ctap);token=cfg.get_pin_token('123456',ClientPin.PERMISSION.AUTHENTICATOR_CFG);self.ctap.config(3,{2:[rp]},pin_uv_protocol=cfg.protocol.VERSION,pin_uv_param=cfg.protocol.authenticate(token,b'\xff'*32+b'\x0d\x03'+cbor2.dumps({2:[rp]},canonical=True)))
        for protocol in (PinProtocolV1(),PinProtocolV2()):
            pin=ClientPin(self.ctap,protocol)
            for enabled in (None,False,True):
                with self.subTest(protocol=protocol.VERSION,enabled=enabled):
                    token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);extensions=None if enabled is None else {name:enabled for name in flags};created=self.ctap.make_credential(digest,{'id':rp},{'id':bytes([protocol.VERSION,2 if enabled is None else int(enabled)])},[{'alg':-7,'type':'public-key'}],extensions=extensions,pin_uv_protocol=protocol.VERSION,pin_uv_param=protocol.authenticate(token,digest));credential=created.auth_data.credential_data;output=created.auth_data.extensions or {}
                    self.assertEqual(set(output),{'hmac-secret','minPinLength','pinComplexityPolicy'} if enabled else set());self.assertEqual(bool(created.auth_data.flags&0x80),enabled is True);self.assertEqual(bool(credential.credential_id[2]&2),enabled is True)
                    for requested in (None,False,True):
                        token=pin.get_pin_token('123456',ClientPin.PERMISSION.GET_ASSERTION,rp);result=self.ctap.get_assertion(rp,digest,[{'type':'public-key','id':credential.credential_id}],extensions=None if requested is None else {'credBlob':requested,'thirdPartyPayment':requested},pin_uv_protocol=protocol.VERSION,pin_uv_param=protocol.authenticate(token,digest));values=result.auth_data.extensions or {};self.assertEqual(set(values),{'credBlob','thirdPartyPayment'} if requested else set());self.assertEqual(bool(result.auth_data.flags&0x80),requested is True);credential.public_key.verify(result.auth_data+digest,result.signature)
                        if requested:self.assertEqual(values['credBlob'],b'');self.assertEqual(values['thirdPartyPayment'],enabled is True)
            for name in flags:
                for invalid in (0,1,None,'false',b'',{},[]):
                    token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);request={1:digest,2:{'id':rp},3:{'id':b'invalid'},4:[{'alg':-7,'type':'public-key'}],6:{name:invalid},8:protocol.authenticate(token,digest),9:protocol.VERSION}
                    self.assertEqual(self.ctap.device.call(0x10,b'\x01'+cbor2.dumps(request,canonical=True)),b'\x02')
    def test_nonresident_long_rp_uses_full_hash_without_resident_metadata(self):
        for algorithm in (-7,-8):
            for length in (254,515,1500):
                rp='r'*length;digest=bytes(32);created=self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'alg':algorithm,'type':'public-key'}]);credential=created.auth_data.credential_data
                result=self.ctap.get_assertion(rp,digest,[{'type':'public-key','id':credential.credential_id}]);credential.public_key.verify(result.auth_data+digest,result.signature);self.assertEqual(result.auth_data.rp_id_hash,hashlib.sha256(rp.encode()).digest());self.assertEqual(self.lib.credential_count(),0)
                with self.assertRaises(CtapError):self.ctap.get_assertion(rp[:-1],digest,[{'type':'public-key','id':credential.credential_id}])
        with self.assertRaises(CtapError) as error:self.ctap.make_credential(bytes(32),{'id':'r'*254},{'id':b'u'},[{'alg':-7,'type':'public-key'}],options={'rk':True})
        self.assertEqual(int(error.exception.code),0x15);self.assertEqual(self.lib.credential_count(),0)
    def test_config_optional_parameters_and_unsupported_subcommands(self):
        self.ctap.send_cbor(13,{1:3});self.ctap.send_cbor(13,{1:3,2:{}});self.assertEqual(self.ctap.get_info().min_pin_length,4)
        for sub in (0,1,4,128,256,0xffffffff):
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(13,{1:sub})
            self.assertEqual(int(error.exception.code),2)
        from fido2.ctap2 import PinProtocolV1
        ClientPin(self.ctap).set_pin('123456')
        for protocol in (PinProtocolV1(),PinProtocolV2()):
            token=ClientPin(self.ctap,protocol).get_pin_token('123456',ClientPin.PERMISSION.AUTHENTICATOR_CFG);message=b'\xff'*32+b'\x0d\x03';self.ctap.send_cbor(13,{1:3,3:protocol.VERSION,4:protocol.authenticate(token,message)});self.assertEqual(self.ctap.get_info().min_pin_length,4)
    @classmethod
    def setUpClass(cls):cls.lib=ctypes.CDLL(str(build()));support.LIB=cls.lib
    def setUp(self):self.lib.host_init();self.ctap=Ctap2(Device())
    def test_limits_and_optional_hardware_are_reported_truthfully(self):
        i=self.ctap.get_info();self.assertNotIn('uv',i.options);self.assertEqual(i.max_msg_size,2048);self.assertEqual(i.max_cred_id_length,1023);self.assertEqual(i.max_cred_blob_length,64);self.assertEqual(i.pin_uv_protocols,[2,1]);self.assertEqual(set(i.attestation_formats),{'packed'});self.assertNotIn('bioEnroll',i.options);self.assertIn('FIDO_2_3',i.versions);self.assertEqual(i.max_creds_in_list,32)
    def test_vendor_discovery_uses_full_unsigned_identifier(self):
        i=self.ctap.get_info();self.assertEqual(i.vendor_prototype_config_commands,[archive.VENDOR]);self.assertEqual(i.authenticator_config_commands,[2,3,255])
    def test_unsupported_enterprise_attestation_is_rejected(self):
        args={1:bytes(32),2:{'id':'ctap23.invalid'},3:{'id':b'user'},4:[{'alg':-7,'type':'public-key'}],10:1}
        with self.assertRaises(CtapError) as e:self.ctap.send_cbor(1,args)
        self.assertEqual(int(e.exception.code),2)
    def test_wide_integer_cannot_alias_an_existing_subcommand(self):
        with self.assertRaises(CtapError):self.ctap.send_cbor(13,{1:0x1000000ff,2:{1:archive.VENDOR,2:True}})
        self.assertFalse(self.ctap.send_cbor(0x50,{1:0,2:b''})[1])
    def test_empty_user_handle_persists_and_can_be_updated(self):
        ClientPin(self.ctap).set_pin('123456');pin=ClientPin(self.ctap);rp='empty-user.invalid';digest=bytes(32)
        def create():
            token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);return self.ctap.make_credential(digest,{'id':rp},{'id':b''},[{'type':'public-key','alg':-7}],options={'rk':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2)
        first=create();second=create();self.assertNotEqual(first.auth_data.credential_data.credential_id,second.auth_data.credential_data.credential_id);self.assertEqual(self.lib.credential_count(),1);self.lib.host_reboot();token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);manager=CredentialManagement(self.ctap,pin.protocol,token);row=manager.enumerate_creds(hashlib.sha256(rp.encode()).digest())[0];self.assertEqual(row[6]['id'],b'')
        # python-fido2 2.2.1's dataclass conversion maps empty bytes to []; send
        # the specified byte string directly and retain normal PIN authorization.
        params={2:row[7],3:{'id':b'','name':'empty'}};self.ctap.credential_mgmt(7,params,2,pin.protocol.authenticate(token,b'\7'+cbor2.dumps(params,canonical=True)));self.assertEqual(manager.enumerate_creds(hashlib.sha256(rp.encode()).digest())[0][6]['name'],'empty')
    def test_advertised_list_limit_accepts_last_descriptor_and_exclude(self):
        digest=bytes(32);rp='list.invalid';created=self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'type':'public-key','alg':-7}]);cid=created.auth_data.credential_data.credential_id
        for count in (13,32):
            descriptors=[{'type':'public-key','id':b'unknown'+bytes([i])} for i in range(count-1)]+[{'type':'public-key','id':cid}];answer=self.ctap.get_assertion(rp,digest,descriptors);self.assertEqual(answer.credential['id'],cid)
            with self.assertRaises(CtapError) as e:self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'type':'public-key','alg':-7}],exclude_list=descriptors)
            self.assertEqual(int(e.exception.code),0x19)
    def test_empty_descriptor_lists_and_uv_gesture_are_rejected(self):
        args={1:bytes(32),2:{'id':'ctap23.invalid'},3:{'id':b'u'},4:[{'alg':-7,'type':'public-key'}]}
        for command,data in [(1,{**args,5:[]}),(2,{1:'ctap23.invalid',2:bytes(32),3:[]})]:
            with self.assertRaises(CtapError) as e:self.ctap.send_cbor(command,data)
            self.assertEqual(int(e.exception.code),0x15)
        for options in ({'up':False},{'uv':True}):
            with self.assertRaises(CtapError) as e:self.ctap.send_cbor(1,{**args,7:options})
            self.assertEqual(int(e.exception.code),0x2c)
    def test_mandatory_ctap23_capability_dependencies(self):
        info=self.ctap.get_info();self.assertIn('hmac-secret',info.extensions);self.assertIn('credProtect',info.extensions);self.assertIn(2,info.pin_uv_protocols)
        for option in ('rk','credMgmt','pinUvAuthToken','setMinPINLength'):self.assertTrue(info.options[option])
        self.assertIn('clientPin',info.options);self.assertNotIn('ep',info.options)
    def test_global_management_rejects_rp_bound_tokens_for_both_protocols(self):
        from fido2.ctap2 import PinProtocolV1
        ClientPin(self.ctap).set_pin('123456');rp='bound.invalid';digest=bytes(32)
        for protocol in (PinProtocolV1(),PinProtocolV2()):
            pin=ClientPin(self.ctap,protocol);token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'type':'public-key','alg':-7}],options={'rk':True},pin_uv_param=protocol.authenticate(token,digest),pin_uv_protocol=protocol.VERSION)
            for sub in (1,2):
                token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL|ClientPin.PERMISSION.CREDENTIAL_MGMT,rp)
                with self.assertRaises(CtapError) as error:self.ctap.credential_mgmt(sub,pin_uv_protocol=protocol.VERSION,pin_uv_param=protocol.authenticate(token,bytes([sub])))
                self.assertEqual(int(error.exception.code),0x33)
            token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);manager=CredentialManagement(self.ctap,protocol,token);self.assertEqual(manager.get_metadata()[1],1);self.assertEqual(len(manager.enumerate_rps()),1)
    def test_unknown_map_fields_cross_the_short_map_header_boundary(self):
        extra={str(i):i for i in range(30)};rp='wide-map.invalid';digest=bytes(32);answer=self.ctap.make_credential(digest,{'id':rp,**extra},{'id':b'u',**extra},[{'type':'public-key','alg':-7,**extra}],extensions=extra,options={'rk':True,**extra});cid=answer.auth_data.credential_data.credential_id;result=self.ctap.get_assertion(rp,digest,[{'type':'public-key','id':cid,**extra}],options={'up':True,**extra});answer.auth_data.credential_data.public_key.verify(result.auth_data+digest,result.signature)
        ClientPin(self.ctap).set_pin('123456');protocol=PinProtocolV2();peer,shared=protocol.encapsulate(self.ctap.client_pin(2,2)[1]);peer.update({i:0 for i in range(10,40)});encrypted=protocol.encrypt(shared,hashlib.sha256(b'123456').digest()[:16]);self.assertIn(2,self.ctap.client_pin(2,9,peer,pin_hash_enc=encrypted,permissions=int(ClientPin.PERMISSION.CREDENTIAL_MGMT)))
    def test_rp_bound_management_cannot_read_or_mutate_another_rp(self):
        ClientPin(self.ctap).set_pin('123456');pin=ClientPin(self.ctap);rows={};digest=bytes(32)
        for rp in ('first.invalid','second.invalid'):
            token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);row=self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'type':'public-key','alg':-7}],options={'rk':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2);rows[rp]=row.auth_data.credential_data.credential_id
        token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL|ClientPin.PERMISSION.CREDENTIAL_MGMT,'first.invalid');manager=CredentialManagement(self.ctap,pin.protocol,token);self.assertEqual(len(manager.enumerate_creds(hashlib.sha256(b'first.invalid').digest())),1);other={'type':'public-key','id':rows['second.invalid']}
        for action in (lambda:manager.enumerate_creds(hashlib.sha256(b'second.invalid').digest()),lambda:manager.delete_cred(other),lambda:manager.update_user_info(other,{'id':b'u','name':'changed'})):
            with self.assertRaises(CtapError) as error:action()
            self.assertEqual(int(error.exception.code),0x33)
        token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);self.assertEqual(CredentialManagement(self.ctap,pin.protocol,token).get_metadata()[1],2)
    def test_unknown_values_and_three_byte_map_headers(self):
        rp='unknown-values.invalid';digest=bytes(32);created=self.ctap.make_credential(digest,{'id':rp,**{str(i):0 for i in range(256)}},{'id':b'u'},[{'type':'public-key','alg':-7}]);cid=created.auth_data.credential_data.credential_id;args={1:rp,2:digest,3:[{'type':'public-key','id':cid}],4:{'opaque':b'placeholder'}};encoded=cbor2.dumps(args,canonical=True);placeholder=cbor2.dumps(b'placeholder')
        for value in (b'\xf9\x3c\x00',b'\xfa\x3f\x80\x00\x00',b'\xfb\x3f\xf0'+bytes(6),b'\xf7',cbor2.dumps(-2**40)):
            answer=support.raw_call('ctap_request',b'\2'+encoded.replace(placeholder,value));self.assertEqual(answer[0],0);result=cbor2.loads(answer[1:]);created.auth_data.credential_data.public_key.verify(result[2]+digest,result[3])
    def test_management_error_codes_and_failed_request_end_enumeration(self):
        ClientPin(self.ctap).set_pin('123456');pin=ClientPin(self.ctap);digest=bytes(32)
        for rp in ('one.invalid','two.invalid'):
            token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'type':'public-key','alg':-7}],options={'rk':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2)
        token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT)
        for request,status in (({1:1,3:2},0x36),({1:1,4:bytes(32)},0x14),({1:1,3:9,4:bytes(32)},2),({1:1,3:2,4:False},0x11)):
            self.ctap.credential_mgmt(2,pin_uv_protocol=2,pin_uv_param=pin.protocol.authenticate(token,b'\2'))
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(10,request)
            self.assertEqual(int(error.exception.code),status)
            with self.assertRaises(CtapError) as error:self.ctap.credential_mgmt(3)
            self.assertEqual(int(error.exception.code),0x30)
    def test_unknown_commands_return_invalid_command_for_any_payload(self):
        for command in (0,3,5,9,14,0x40,0x51,255):
            for payload in (b'',b'\xff',cbor2.dumps({1:0})):
                self.assertEqual(support.raw_call('ctap_request',bytes([command])+payload),b'\1')
    def test_every_algorithm_entry_is_validated_after_selection(self):
        args={1:bytes(32),2:{'id':'ctap23.invalid'},3:{'id':b'u'},4:[{'alg':-7,'type':'public-key'}]}
        for extra,status in (({'type':'public-key'},0x12),({'alg':'-7','type':'public-key'},0x11),({'alg':-7,'type':7},0x11)):
            with self.assertRaises(CtapError) as e:self.ctap.send_cbor(1,{**args,4:args[4]+[extra]})
            self.assertEqual(int(e.exception.code),status)
    def test_pin_auth_takes_precedence_over_uv_option_and_presence_is_automatic(self):
        ClientPin(self.ctap).set_pin('123456');pin=ClientPin(self.ctap);rp='ctap23.invalid';digest=bytes(32);token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);created=self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'type':'public-key','alg':-7}],options={'uv':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2);self.assertEqual(created.auth_data[32]&5,5);token=pin.get_pin_token('123456',ClientPin.PERMISSION.GET_ASSERTION,rp);answer=self.ctap.get_assertion(rp,digest,[{'type':'public-key','id':created.auth_data.credential_data.credential_id}],options={'uv':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2);self.assertEqual(answer.auth_data[32]&5,5)
    def test_large_unknown_extensions_are_ignored_without_losing_hmac_input(self):
        digest=bytes(32);rp='extensions.invalid';created=self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'alg':-7,'type':'public-key'}],extensions={'hmac-secret':True});cid=created.auth_data.credential_data.credential_id;protocol=PinProtocolV2();peer,shared=protocol.encapsulate(self.ctap.client_pin(2,2)[1]);salt=protocol.encrypt(shared,bytes(range(64)));known={'hmac-secret':{1:peer,2:salt,3:protocol.authenticate(shared,salt),4:2}};values=[]
        for ext in (known,{**known,'unknown-extension':bytes(1000)}):
            answer=self.ctap.get_assertion(rp,digest,[{'id':cid,'type':'public-key'}],extensions=ext);self.assertEqual(set(answer.auth_data.extensions),{'hmac-secret'});values.append(protocol.decrypt(shared,answer.auth_data.extensions['hmac-secret']))
        self.assertEqual(values[0],values[1])
    def test_large_blob_read_validation_and_exact_end(self):
        initial=self.ctap.send_cbor(12,{1:1984,3:0})[1];self.assertEqual(len(initial),17);self.assertEqual(self.ctap.send_cbor(12,{1:1,3:17})[1],b'')
        for request,status in (({1:1},2),({1:1,3:18},2),({1:1985,3:0},3),({1:1,3:0,4:17},2),({1:1,3:0,5:b''},2),({1:1,3:0,6:1},2)):
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(12,request)
            self.assertEqual(int(error.exception.code),status)
        self.assertEqual(self.ctap.send_cbor(12,{1:1984,3:0})[1],initial)
    def test_hmac_requires_up_and_ignores_nested_unknown_fields(self):
        from fido2.ctap2 import PinProtocolV1
        for protocol in (PinProtocolV1(),PinProtocolV2()):
            rp='nested.invalid';digest=bytes(32);created=self.ctap.make_credential(digest,{'id':rp},{'id':b'u'},[{'alg':-7,'type':'public-key'}],extensions={'hmac-secret':True});cid=created.auth_data.credential_data.credential_id;peer,shared=protocol.encapsulate(self.ctap.client_pin(protocol.VERSION,2)[1]);salt=protocol.encrypt(shared,bytes(range(64)));known={1:peer,2:salt,3:protocol.authenticate(shared,salt),4:protocol.VERSION};values=[]
            for request in (known,{**known,50:bytes(400)},{**known,1:{**peer,50:bytes(400)},50:bytes(400)}):
                ext={'hmac-secret':request};answer=self.ctap.get_assertion(rp,digest,[{'type':'public-key','id':cid}],extensions=ext);values.append(protocol.decrypt(shared,answer.auth_data.extensions['hmac-secret']))
                with self.assertRaises(CtapError) as error:self.ctap.get_assertion(rp,digest,[{'type':'public-key','id':cid}],extensions=ext,options={'up':False})
                self.assertEqual(int(error.exception.code),0x2b)
            self.assertEqual(values,[values[0]]*3)
            made=self.ctap.make_credential(digest,{'id':rp},{'id':b'mc'},[{'alg':-7,'type':'public-key'}],extensions={'hmac-secret':True,'hmac-secret-mc':{**known,1:{**peer,50:bytes(400)},50:bytes(400)}});self.assertEqual(len(protocol.decrypt(shared,made.auth_data.extensions['hmac-secret-mc'])),64)
    def test_large_blob_write_sequence_and_failed_auth_preserve_staging(self):
        initial=self.ctap.send_cbor(12,{1:1984,3:0})[1];content=cbor2.dumps([b'review']);blob=content+hashlib.sha256(content).digest()[:16]
        for request,status in (({2:blob,3:0},2),({2:bytes(1985),3:0,4:1985},3),({2:blob,3:1},4)):
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(12,request)
            self.assertEqual(int(error.exception.code),status)
        self.ctap.send_cbor(12,{2:blob[:5],3:0,4:len(blob)})
        for request,status in (({2:blob[5:],3:6},4),({2:blob[5:],3:5,4:len(blob)},2),({2:blob,3:5},2)):
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(12,request)
            self.assertEqual(int(error.exception.code),status)
            self.assertEqual(self.ctap.send_cbor(12,{1:1984,3:0})[1],initial)
        self.ctap.send_cbor(12,{2:blob[5:],3:5});self.assertEqual(self.ctap.send_cbor(12,{1:1984,3:0})[1],blob)
        ClientPin(self.ctap).set_pin('123456');pin=ClientPin(self.ctap);token=pin.get_pin_token('123456',ClientPin.PERMISSION.LARGE_BLOB_WRITE)
        def authorized(part,offset,total=None):
            request={2:part,3:offset,6:2};request[5]=pin.protocol.authenticate(token,b'\xff'*32+b'\x0c\0'+offset.to_bytes(4,'little')+hashlib.sha256(part).digest())
            if total is not None:request[4]=total
            return request
        self.ctap.send_cbor(12,authorized(blob[:5],0,len(blob)))
        for request,status in (({2:blob[:5],3:0,4:len(blob)},0x36),({2:blob[:5],3:0,4:len(blob),5:bytes(32)},0x14),({**authorized(blob[:5],0,len(blob)),5:bytes(32)},0x33)):
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(12,request)
            self.assertEqual(int(error.exception.code),status)
        self.ctap.send_cbor(12,authorized(blob[5:],5));self.assertEqual(self.ctap.send_cbor(12,{1:1984,3:0})[1],blob)
    def test_large_blob_key_requires_resident_option_and_true_value(self):
        args={1:bytes(32),2:{'id':'blob-option.invalid'},3:{'id':b'u'},4:[{'alg':-7,'type':'public-key'}]}
        for request in ({**args,6:{'largeBlobKey':True}},{**args,6:{'largeBlobKey':True},7:{'rk':False}},{**args,6:{'largeBlobKey':False},7:{'rk':True}}):
            with self.assertRaises(CtapError) as error:self.ctap.send_cbor(1,request)
            self.assertEqual(int(error.exception.code),0x2c);self.assertEqual(self.lib.credential_count(),0)
        created=self.ctap.send_cbor(1,{**args,7:{'rk':True},6:{'largeBlobKey':True}});cid=created[2][55:119]
        with self.assertRaises(CtapError) as error:self.ctap.get_assertion('blob-option.invalid',bytes(32),[{'type':'public-key','id':cid}],extensions={'largeBlobKey':False})
        self.assertEqual(int(error.exception.code),0x2c)
    def test_legacy_pin_token_forbidden_fields_and_undefined_permissions(self):
        from test_protocols import agree,encrypt,decrypt
        from fido2.ctap2 import PinProtocolV1
        ClientPin(self.ctap).set_pin('123456')
        for protocol in (1,2):
            for extra in ({9:4},{10:'bound.invalid'},{9:0},{10:False}):
                peer,key=agree(protocol);request={1:protocol,2:5,3:peer,6:encrypt(protocol,key,hashlib.sha256(b'123456').digest()[:16]),**extra}
                with self.assertRaises(CtapError) as error:self.ctap.send_cbor(6,request)
                self.assertEqual(int(error.exception.code),2);self.assertEqual(ClientPin(self.ctap).get_pin_retries()[0],8)
            for unknown in (0x80,0x80000000,1<<32,1<<63):
                peer,key=agree(protocol);request={1:protocol,2:9,3:peer,6:encrypt(protocol,key,hashlib.sha256(b'123456').digest()[:16]),9:unknown|4};token=decrypt(protocol,key,self.ctap.send_cbor(6,request)[2]);p=PinProtocolV1() if protocol==1 else PinProtocolV2();self.assertEqual(self.ctap.credential_mgmt(1,pin_uv_protocol=protocol,pin_uv_param=p.authenticate(token,b'\1'))[1],0)
                peer,key=agree(protocol);request={1:protocol,2:9,3:peer,6:encrypt(protocol,key,hashlib.sha256(b'123456').digest()[:16]),9:unknown};token=decrypt(protocol,key,self.ctap.send_cbor(6,request)[2])
                with self.assertRaises(CtapError) as error:self.ctap.credential_mgmt(1,pin_uv_protocol=protocol,pin_uv_param=p.authenticate(token,b'\1'))
                self.assertEqual(int(error.exception.code),0x33)
    def test_permission_requests_distinguish_missing_type_and_zero(self):
        from test_protocols import agree,encrypt
        ClientPin(self.ctap).set_pin('123456')
        for protocol in (1,2):
            for extra,status in (({},0x14),({9:False},0x11),({9:0},2)):
                peer,key=agree(protocol);request={1:protocol,2:9,3:peer,6:encrypt(protocol,key,hashlib.sha256(b'123456').digest()[:16]),**extra}
                with self.assertRaises(CtapError) as error:self.ctap.send_cbor(6,request)
                self.assertEqual(int(error.exception.code),status);self.assertEqual(ClientPin(self.ctap).get_pin_retries()[0],8)
    def test_compound_unknown_map_keys_do_not_alias_mandatory_keys(self):
        for raw in (bytes.fromhex('a30201820202008300000000'),bytes.fromhex('a302018202020082030300')):
            self.assertEqual(self.lib.cbor_validate(ctypes.c_char_p(raw),len(raw)),1);self.assertEqual(cbor2.loads(support.raw_call('ctap_request',b'\6'+raw)[1:])[3],8)
if __name__=='__main__':unittest.main(verbosity=2)
