/* SPDX-License-Identifier: GPL-3.0-or-later. Included after credential helpers. */
static void text_bytes(Writer *w,const uint8_t *p,unsigned n) { cb_head(w,3,n);if((unsigned)(w->end-w->p)<n) { w->bad=1;return; }memcpy(w->p,p,n);w->p+=n; }
static unsigned result(Writer *w,uint8_t *out) { if(w->bad) return 0x7f;out[0]=0;return (w->p-out)|0x10000u; }
static void user_entity(Writer *w,const Credential *c,int names) { cb_head(w,5,1+(names && c->name_len?1:0)+(names && c->display_len?1:0));cb_text(w,"id");cb_bytes(w,c->user,c->user_len);if(names && c->name_len) { cb_text(w,"name");text_bytes(w,c->user_name,c->name_len); }if(names && c->display_len) { cb_text(w,"displayName");text_bytes(w,c->display_name,c->display_len); } }
static void credential_descriptor(Writer *w,const Credential *c) { cb_head(w,5,2);cb_text(w,"id");cb_bytes(w,c->id,CREDENTIAL_ID_SIZE);cb_text(w,"type");cb_text(w,"public-key"); }
static int management_authorize(const uint8_t *p,unsigned n,unsigned sub,unsigned command,unsigned permission,unsigned *protocol) {
    Cbor params,auth;const uint8_t *m=0;unsigned len=0;uint8_t message[512];unsigned prefix=0;if(!integer(p,n,3,protocol) || !val(p,n,4,2,0xffff,&auth)) return 0x36;
    if(cbor_find(p,n,2,&params) && !map_range(&params,p+n,&m,&len)) return 0x12;
    if(command==13) { memset(message,255,32);message[32]=13;message[33]=sub;prefix=34; }else { message[0]=sub;prefix=1; }
    if(len>sizeof(message)-prefix) return 0x39;if(len) memcpy(message+prefix,m,len);management_persistent=0;if(command==10 && (sub==1 || sub==2 || sub==4) && state.fido_pin_set && !state.force_change && protocol_valid(*protocol)) { uint8_t mac[32];hmac256(state.persistent_tokens[*protocol-1],32,message,prefix+len,mac);int ok=auth.size==(*protocol==1?16:32) && equal(mac,auth.data,auth.size);wipe(mac,32);if(ok) { management_persistent=1;return 0; } }return token_auth(*protocol,auth.data,auth.size,message,prefix+len,permission,0);
}
static int visible(unsigned slot,unsigned protocol) { PinProtocol *t=&protocols[protocol-1];return credential_used(slot) && (management_persistent || !t->bound || equal(t->rp,credential_rp(slot),32)); }
static unsigned manage_credentials(const uint8_t *p,unsigned n,uint8_t *out) {
    unsigned sub,protocol=0;if(!integer(p,n,1,&sub)) return 0x14;if(sub<1 || sub>7) return 0x3e;
    if(sub!=3 && sub!=5) { int status=management_authorize(p,n,sub,10,4,&protocol);if(status) return status;management_type=0;management_protocol=protocol;management_at=ticks(); }
    else { protocol=management_protocol;if(!management_type || (!management_persistent && !token_live(protocol)) || (uint32_t)(ticks()-management_at)>30000 || management_type!=(sub==3?1:2)) return 0x30; }
    Writer w={out+1,out+MAX_MSG,0};Cbor params,v;const uint8_t *m=0;unsigned len=0;if(cbor_find(p,n,2,&params) && !map_range(&params,p+n,&m,&len)) return 0x12;
    if(sub==1) { unsigned used=0;for(unsigned i=0;i<FIDO_SLOTS;i++) used+=visible(i,protocol);cb_head(&w,5,2);cb_int(&w,1);cb_int(&w,used);cb_int(&w,2);cb_int(&w,credential_remaining());return result(&w,out); }
    if(sub==2 || sub==4) {
        management_count=management_next=0;if(sub==4 && (!m || !val(m,len,1,2,32,&v))) return 0x14;
        uint8_t seen[(FIDO_SLOTS+7)/8]={0};for(unsigned i=0;i<FIDO_SLOTS;i++) if(visible(i,protocol)) { if(sub==4) { if(equal(credential_rp(i),v.data,32)) management_slots[management_count++]=i; }
            else { unsigned rp=credential_rp_index(i);if(rp>=FIDO_SLOTS) return 0x7f;if(!(seen[rp>>3]&(1u<<(rp&7)))) { seen[rp>>3]|=1u<<(rp&7);management_slots[management_count++]=i; } }platform_poll(); }
        if(!management_count) return 0x2e;management_type=sub==2?1:2;
    }
    if(sub>=2 && sub<=5) {
        if(management_next>=management_count) return 0x30;unsigned slot=management_slots[management_next++];Credential value;Credential *c=&value;if(!visible(slot,protocol) || !credential_read(slot,c)) return 0x30;
        if(sub==2 || sub==3) { cb_head(&w,5,2+(sub==2?1:0));cb_int(&w,3);cb_head(&w,5,c->rp_name_len?2:1);cb_text(&w,"id");text_bytes(&w,c->rp_id,c->rp_len);if(c->rp_name_len) { cb_text(&w,"name");text_bytes(&w,c->rp_name,c->rp_name_len); }cb_int(&w,4);cb_bytes(&w,c->rp,32);if(sub==2) { cb_int(&w,5);cb_int(&w,management_count); } }
        else { uint8_t q[64];if(!credential_public(c,q)) { wipe(c,sizeof(*c));return 0x7f; }cb_head(&w,5,5+(sub==4?1:0)+(c->has_large?1:0));cb_int(&w,6);user_entity(&w,c,1);cb_int(&w,7);credential_descriptor(&w,c);cb_int(&w,8);cose(&w,q,c->algorithm?-8:-7);if(sub==4) { cb_int(&w,9);cb_int(&w,management_count); }cb_int(&w,10);cb_int(&w,c->protection?c->protection:1);if(c->has_large) { cb_int(&w,11);cb_bytes(&w,c->large_key,32); }cb_int(&w,12);cb_bool(&w,c->has_payment);wipe(q,64); }wipe(c,sizeof(*c));return result(&w,out);
    }
    const uint8_t *id;if(!m || !cbor_find(m,len,2,&v) || !descriptor(&v,m+len,&id)) return 0x14;Credential value;Credential *c=&value;unsigned slot=FIDO_SLOTS;
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(visible(i,protocol) && credential_id_matches(i,id)) { slot=i;break; }if(slot==FIDO_SLOTS) return 0x2e;if(!credential_read(slot,c)) { wipe(c,sizeof(*c));return 0x7f; }
    if(sub==6) { wipe(c,sizeof(*c));return credential_delete(slot)?0:0x7f; }
    const uint8_t *u;unsigned un;Cbor x;if(!cbor_find(m,len,3,&v) || !map_range(&v,m+len,&u,&un) || !cbor_text_find(u,un,"id",&x) || x.type!=2 || x.size!=c->user_len || !equal(x.data,c->user,c->user_len)) { wipe(c,sizeof(*c));return 2; }
    c->name_len=c->display_len=0;if(cbor_text_find(u,un,"name",&x)) { if(x.type!=3) { wipe(c,sizeof(*c));return 0x11; }c->name_len=utf8_copy(c->user_name,64,x.data,x.size);if(c->name_len==255) { wipe(c,sizeof(*c));return 0x12; } }
    if(cbor_text_find(u,un,"displayName",&x)) { if(x.type!=3) { wipe(c,sizeof(*c));return 0x11; }c->display_len=utf8_copy(c->display_name,64,x.data,x.size);if(c->display_len==255) { wipe(c,sizeof(*c));return 0x12; } }
    int ok=credential_save(slot,c);wipe(c,sizeof(*c));return ok?0:storage_full?0x28:0x7f;
}
static unsigned configure(const uint8_t *p,unsigned n) {
    unsigned sub,protocol;if(!integer(p,n,1,&sub)) return 0x14;if(sub!=2 && sub!=3) return 2;
    if(state.fido_pin_set || state.always_uv) { if(!(sub==2 && !state.fido_pin_set && state.always_uv)) { int status=management_authorize(p,n,sub,13,32,&protocol);if(status) return status; } }
    if(sub==2) { state.always_uv^=1;return storage_commit()?0:0x7f; }
    Cbor params,x;const uint8_t *m;unsigned len,value=state.min_pin;if(!cbor_find(p,n,2,&params) || !map_range(&params,p+n,&m,&len)) return 0x14;
    if(cbor_find(m,len,1,&x)) { if(x.type!=0 || x.size<state.min_pin || x.size>63) return 0x37;value=x.size; }
    uint8_t hashes[8][32];unsigned count=state.min_rp_count;memcpy(hashes,state.min_rps,sizeof(hashes));if(cbor_find(m,len,2,&x)) { if(x.type!=4 || x.size>8) return 0x15;count=x.size;Cbor it={x.data,m+len,0,0,0};for(unsigned i=0;i<count;i++) { if(!cbor_read(&it) || it.type!=3 || !it.size || it.size>253) return 2;hash256(it.data,it.size,hashes[i]); } }
    unsigned force=0;if(cbor_find(m,len,3,&x)) { if(x.type!=7 || (x.size!=20 && x.size!=21)) return 2;force=x.size==21; }
    unsigned complexity=state.pin_complexity;if(cbor_find(m,len,4,&x)) { if(x.type!=7 || (x.size!=20 && x.size!=21)) return 2;if(x.size==21) complexity=1; }if(complexity && !state.pin_complexity && state.fido_pin_set) force=1;
    if(force && !state.fido_pin_set) return 0x35;state.pin_complexity=complexity;state.min_pin=value;state.min_rp_count=count;memcpy(state.min_rps,hashes,sizeof(hashes));if(state.fido_pin_set && (force || value>state.pin_len)) { state.force_change=1;if(!random_bytes(state.persistent_tokens,64)) return 0x7f;protocols[0].valid=protocols[1].valid=0; }return storage_commit()?0:0x7f;
}
static unsigned large_blobs(const uint8_t *p,unsigned n,uint8_t *out) {
    Cbor get,set,x;unsigned offset,amount,protocol;if(!integer(p,n,3,&offset)) return 0x14;int has_get=cbor_find(p,n,1,&get),has_set=cbor_find(p,n,2,&set);if(has_get==has_set) return 2;
    if(has_get) { if(get.type!=0 || get.size>MAX_MSG-64) return 2;amount=offset>=state.large_len?0:state.large_len-offset;if(amount>get.size) amount=get.size;Writer w={out+1,out+MAX_MSG,0};cb_head(&w,5,1);cb_int(&w,1);uint8_t part[MAX_MSG-64];if(amount && !storage_blob_read(offset,part,amount)) return 0x7f;cb_bytes(&w,part,amount);wipe(part,sizeof(part));return result(&w,out); }
    if(set.type!=2 || set.size>MAX_MSG-64) return 2;
    if(state.fido_pin_set || state.always_uv) { Cbor auth;if(!integer(p,n,6,&protocol) || !val(p,n,5,2,0xffff,&auth)) return 0x36;uint8_t message[70];memset(message,255,32);message[32]=12;message[33]=0;putle32(message+34,offset);hash256(set.data,set.size,message+38);int status=token_auth(protocol,auth.data,auth.size,message,sizeof(message),16,0);wipe(message,sizeof(message));if(status) return status; }
    if(!offset) { unsigned total;if(!integer(p,n,4,&total)) return 0x14;if(total<17) return 2;if(total>sizeof(blob_pending)) return 0x18;blob_abort();storage_blob_staging=1;blob_expected=total;blob_offset=0; }
    else if(cbor_find(p,n,4,&x)) return 2;
    if(!blob_expected || offset!=blob_offset || set.size>blob_expected-offset) return 2;memcpy(blob_pending+offset,set.data,set.size);blob_offset+=set.size;
    if(blob_offset==blob_expected) { uint8_t h[32];hash256(blob_pending,blob_expected-16,h);int ok=equal(h,blob_pending+blob_expected-16,16);wipe(h,32);if(!ok) { blob_abort();blob_expected=blob_offset=0;return 0x3d; }storage_blob_staging=0;state.large_len=blob_expected;blob_expected=blob_offset=0;return storage_commit()?0:0x7f; }return 0;
}
static void info_copy(Writer *w,const uint8_t *p,unsigned n) { if((unsigned)(w->end-w->p)<n) { w->bad=1;return; }memcpy(w->p,p,n);w->p+=n; }
static int encrypted_metadata(const char *label,const uint8_t plain[16],uint8_t out[32]) { uint8_t key[32];hkdf(state.persistent_tokens[state.metadata_protocol-1],label,key);uint8_t block[16],check[16];int ok=random_bytes(out,16) && aes_cbc_key(1,key,128,out,plain,16,out+16);if(ok) { for(unsigned i=0;i<16;i++) block[i]=plain[i]^out[i];ok=hardware_aes128(key,block,check) && equal(check,out+16,16); }wipe(key,32);wipe(block,16);wipe(check,16);if(!ok) { crypto_fault=1;wipe(out,32); }return ok; }
static unsigned get_info(uint8_t *out) {
    unsigned metadata=storage_ok && !crypto_fault && protocol_valid(state.metadata_protocol);Writer w={out+1,out+MAX_MSG,0};cb_head(&w,5,metadata?25:23);cb_int(&w,1);cb_head(&w,4,state.always_uv?2:3);if(!state.always_uv) cb_text(&w,"U2F_V2");cb_text(&w,"FIDO_2_0");cb_text(&w,"FIDO_2_1");
    uint8_t *flags=w.p;info_copy(&w,info_fields,sizeof(info_fields));if(w.bad) return 0x7f;flags[INFO_ALWAYSUV]=state.always_uv?0xf5:0xf4;flags[INFO_CLIENTPIN]=state.fido_pin_set?0xf5:0xf4;flags[INFO_MAKECREDUVNOTRQD]=state.always_uv?0xf4:0xf5;
    cb_int(&w,12);cb_bool(&w,state.force_change);cb_int(&w,13);cb_int(&w,state.min_pin?state.min_pin:4);cb_int(&w,14);cb_int(&w,CTAP_FIRMWARE_VERSION);info_copy(&w,info_limits,sizeof(info_limits));cb_int(&w,20);cb_int(&w,credential_remaining_worst());info_copy(&w,info_end,sizeof(info_end));uint8_t data[32],store[16];if(metadata) { if(!storage_credential_state(store) || !encrypted_metadata("encIdentifier",state.device_id,data)) { wipe(store,16);return 0x7f; }cb_int(&w,25);cb_bytes(&w,data,32); }cb_int(&w,26);cb_head(&w,4,1);cb_text(&w,"usb");cb_int(&w,27);cb_bool(&w,state.pin_complexity);cb_int(&w,28);static const char policy[]="https://github.com/Halhadus/u2cdkey/blob/main/docs/pin-policy.md";cb_bytes(&w,policy,sizeof(policy)-1);cb_int(&w,29);cb_int(&w,63);if(metadata) { if(!encrypted_metadata("encCredStoreState",store,data)) { wipe(store,16);return 0x7f; }cb_int(&w,30);cb_bytes(&w,data,32); }cb_int(&w,31);cb_head(&w,4,2);cb_int(&w,2);cb_int(&w,3);wipe(data,32);wipe(store,16);return result(&w,out);
}
