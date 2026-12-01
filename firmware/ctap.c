/* SPDX-License-Identifier: GPL-3.0-or-later. CTAP2.1; deliberate no-touch UP policy. */
#include "key.h"
#include "info_data.h"
typedef struct { uint8_t d[32],q[64],token[32],rp[32]; uint32_t at; unsigned agreement,valid,permissions,bound,used; } PinProtocol;
static PinProtocol protocols[2];
static unsigned previous_channel,reset_window_closed;
static uint8_t matches[FIDO_SLOTS],match_count,match_next,assertion_hash[32],assertion_ext[80];
static unsigned assertion_ext_len,boot_attempts,operation_uv,assertion_flags,operation_protocol;
static uint32_t assertion_at;
static Credential assertion_credential;static unsigned assertion_from_handle;
static uint8_t hs_request[256];static unsigned hs_request_len,want_blob,want_large,want_payment;
static uint8_t management_slots[FIDO_SLOTS],management_count,management_next,management_type;static unsigned management_protocol,management_persistent;static uint32_t management_at;
#define blob_pending state.large_blob
static void blob_abort(void) { if(storage_blob_staging) { storage_blob_staging=0;if(!storage_blob_reload()) storage_ok=0; } }
static unsigned blob_expected,blob_offset;
void ctap_channel(unsigned cid) { if(cid!=previous_channel) { blob_abort(); previous_channel=cid;match_count=match_next=management_type=blob_expected=blob_offset=0;wipe(&assertion_credential,sizeof(assertion_credential)); } }
void ctap_reset_session(void) { blob_abort();previous_channel=0; wipe(protocols,sizeof(protocols));match_count=match_next=0;management_count=management_next=management_type=0;blob_expected=blob_offset=0;hs_request_len=0;wipe(&assertion_credential,sizeof(assertion_credential));assertion_from_handle=0; }
#ifdef HOST_TEST
void ctap_test_power_cycle(void) { boot_attempts=reset_window_closed=0;ctap_reset_session(); }
#endif
static int val(const uint8_t *p,unsigned n,int k,unsigned type,unsigned size,Cbor *v) { return cbor_find(p,n,k,v) && v->type==type && (size==0xffff || v->size==size); }
static int integer(const uint8_t *p,unsigned n,int k,unsigned *out) { Cbor c;if(!val(p,n,k,0,0xffff,&c)) return 0;*out=c.size;return 1; }
static void user_entity(Writer *w,const Credential *c,int names);
static void cose(Writer *w,const uint8_t q[64],int algorithm) { if(algorithm==-8) { cb_head(w,5,4);cb_int(w,1);cb_int(w,1);cb_int(w,3);cb_int(w,-8);cb_int(w,-1);cb_int(w,6);cb_int(w,-2);cb_bytes(w,q,32);return; } cb_head(w,5,5);cb_int(w,1);cb_int(w,2);cb_int(w,3);cb_int(w,algorithm);cb_int(w,-1);cb_int(w,1);cb_int(w,-2);cb_bytes(w,q,32);cb_int(w,-3);cb_bytes(w,q+32,32); }
static int peer_key(const uint8_t *p,unsigned n,uint8_t q[64]) { Cbor x,y,kty,curve,alg;if(!val(p,n,1,0,2,&kty) || !val(p,n,-1,0,1,&curve) || !val(p,n,3,1,24,&alg) || !val(p,n,-2,2,32,&x) || !val(p,n,-3,2,32,&y)) return 0;memcpy(q,x.data,32);memcpy(q+32,y.data,32);return 1; }
static int pin_complexity_ok(const uint8_t *p,unsigned n) { unsigned same=1,up=1,down=1,first=0,previous=0,count=0;for(unsigned i=0;i<n;) { unsigned b=p[i++],extra=b<128?0:b<224?1:b<240?2:3,value=b&(extra?((1u<<(6-extra))-1):127);while(extra--) value=(value<<6)|(p[i++]&63);if(count++) { same&=value==first;up&=value==previous+1;down&=value+1==previous; }else first=value;previous=value; }return !(same || up || down); }
static int protocol_valid(unsigned v) { return v==1 || v==2; }
static void hkdf(const uint8_t z[32],const char *info,uint8_t out[32]) { uint8_t zero[32]={0},prk[32],b[32];unsigned n=strlen(info);hmac256(zero,32,z,32,prk);memcpy(b,info,n);b[n]=1;hmac256(prk,32,b,n+1,out);wipe(prk,32);wipe(b,32); }
static int shared_from(const uint8_t *p,unsigned n,int key,unsigned protocol,uint8_t out[64]) {
    Cbor c;if(!protocol_valid(protocol) || !cbor_find(p,n,key,&c) || c.type!=5 || c.size>=24 || !protocols[protocol-1].agreement) return 0;
    const uint8_t *m=c.data-1;Cbor z={m,p+n,0,0,0};if(!cbor_skip(&z,0)) return 0;uint8_t q[64],secret[32];int ok=peer_key(m,z.p-m,q) && p256_ecdh(protocols[protocol-1].d,q,secret);
    if(ok) { if(protocol==1) { hash256(secret,32,out);memcpy(out+32,out,32); }else { hkdf(secret,"CTAP2 HMAC key",out);hkdf(secret,"CTAP2 AES key",out+32); } }wipe(q,64);wipe(secret,32);return ok;
}
static int crypt(unsigned protocol,int enc,const uint8_t shared[64],const uint8_t *in,unsigned n,uint8_t *out) {
    if(protocol==1) return aes_cbc(enc,shared+32,in,n,out);if(enc) { if(!random_bytes(out,16)) return 0;return aes_cbc_iv(1,shared+32,out,in,n,out+16); }
    return n>=16 && aes_cbc_iv(0,shared+32,in,in+16,n-16,out);
}
void ctap_poll(uint32_t now) {
    if(now>10000) reset_window_closed=1;for(unsigned i=0;i<2;i++) { PinProtocol *t=&protocols[i];unsigned elapsed=now-t->at;if(t->valid && (elapsed>600000 || (!t->used && elapsed>30000))) { wipe(t->token,32);t->valid=0; } }
    if(match_count && (uint32_t)(now-assertion_at)>30000) { match_count=match_next=hs_request_len=assertion_ext_len=0;wipe(&assertion_credential,sizeof(assertion_credential)); }
    if(management_type && (uint32_t)(now-management_at)>30000) management_type=0;
}
static int token_live(unsigned protocol) { if(!protocol_valid(protocol)) return 0;ctap_poll(ticks());return protocols[protocol-1].valid; }
static int token_auth(unsigned protocol,const uint8_t *param,unsigned size,const uint8_t *message,unsigned n,unsigned permission,const uint8_t *rp) {
    if(!protocol_valid(protocol)) return 2;PinProtocol *t=&protocols[protocol-1];if(!token_live(protocol)) return 0x33;
    if(!(t->permissions&permission) || (rp && t->bound && !equal(t->rp,rp,32))) return 0x33;uint8_t h[32];hmac256(t->token,32,message,n,h);int ok=size==(protocol==1?16:32) && equal(param,h,size);wipe(h,32);if(ok) { t->used=1;if(rp && !t->bound) { memcpy(t->rp,rp,32);t->bound=1; } }return ok?0:0x33;
}
static void consume_presence_authorization(void) { for(unsigned i=0;i<2;i++) if(protocols[i].valid) protocols[i].permissions&=16; }
static int auth(const uint8_t *p,unsigned n,int ak,int pk,const uint8_t hash[32],const uint8_t rp[32],int require_uv) {
    operation_uv=0;operation_protocol=0;Cbor a;unsigned protocol;
    if(!cbor_find(p,n,ak,&a)) return require_uv?0x36:0;
    if(a.type==2 && !a.size) return state.fido_pin_set?0x31:0x35;if(!state.fido_pin_set) return 0x35;if(!state.fido_retries) return 0x32;if(a.type!=2) return 0x11;
    if(!a.size) return 0x33;if(!integer(p,n,pk,&protocol)) return 0x14;int s=token_auth(protocol,a.data,a.size,hash,32,ak==8?1:2,rp);if(!s) { operation_uv=1;operation_protocol=protocol; }return s;
}
static unsigned client_pin(const uint8_t *p,unsigned n,uint8_t *out) {
    unsigned protocol=1,sub;if(!integer(p,n,2,&sub)) return 0x14;Cbor c;if(cbor_find(p,n,1,&c)) { if(c.type!=0 || !protocol_valid(c.size)) return 2;protocol=c.size; }else if(sub!=1) return 0x14;
    PinProtocol *t=&protocols[protocol-1];Writer w={out+1,out+MAX_MSG,0};if(sub==1) { cb_head(&w,5,2);cb_int(&w,3);cb_int(&w,state.fido_retries);cb_int(&w,4);cb_bool(&w,boot_attempts>=3);goto done; }
    if(sub==2) { if(!t->agreement) { if(!p256_generate(t->d,t->q)) return 0x7f;t->agreement=1; }cb_head(&w,5,1);cb_int(&w,1);cose(&w,t->q,-25);goto done; }
    if(sub!=3 && sub!=4 && sub!=5 && sub!=9) return 0x3e;if(!state.fido_retries) return 0x32;if(boot_attempts>=3) return 0x34;
    uint8_t shared[64],h[32],plain[64],hash[32],encrypted[112];Cbor pa,newpin,old;unsigned status=0,permissions=3;Cbor rp;int bound=0;uint8_t rp_hash[32];unsigned extra=protocol==2?16:0;
    if(!shared_from(p,n,3,protocol,shared)) { status=2;goto cleanup; }
    if(sub==3 && state.fido_pin_set) { status=0x30;goto cleanup; }if(sub!=3 && !state.fido_pin_set) { status=0x35;goto cleanup; }
    if(sub==9) { if(!integer(p,n,9,&permissions) || !permissions) { status=2;goto cleanup; }if((permissions&~0x77u) || ((permissions&64) && permissions!=64)) { status=0x40;goto cleanup; }if(!permissions) { status=2;goto cleanup; }
        bound=cbor_find(p,n,10,&rp);if(bound && (rp.type!=3 || !rp.size || rp.size>253)) { status=2;goto cleanup; }if((permissions&3) && !bound) { status=0x14;goto cleanup; }if(bound) hash256(rp.data,rp.size,rp_hash);
    }
    if(sub==3 || sub==4) {
        if(!val(p,n,4,2,protocol==1?16:32,&pa) || !val(p,n,5,2,64+extra,&newpin)) { status=0x14;goto cleanup; }memcpy(encrypted,newpin.data,newpin.size);unsigned z=newpin.size;
        if(sub==4) { if(!val(p,n,6,2,16+extra,&old)) { status=0x14;goto cleanup; }memcpy(encrypted+z,old.data,old.size);z+=old.size; }
        hmac256(shared,32,encrypted,z,h);if(!equal(h,pa.data,pa.size)) { status=0x33;goto cleanup; }
    }
    if(sub!=3) {
        if(!val(p,n,6,2,16+extra,&old)) { status=0x14;goto cleanup; }state.fido_retries--;if(!storage_commit()) { status=0x7f;goto cleanup; }
        if(!crypt(protocol,0,shared,old.data,old.size,plain) || !equal(plain,state.fido_pin,16)) { boot_attempts++;t->agreement=0;wipe(t->d,32);status=!state.fido_retries?0x32:boot_attempts>=3?0x34:0x31;goto cleanup; }
        state.fido_retries=8;boot_attempts=0;if(!storage_commit()) { status=0x7f;goto cleanup; }
    }
    if(sub==3 || sub==4) {
        if(!crypt(protocol,0,shared,newpin.data,newpin.size,plain)) { status=0x7f;goto cleanup; }unsigned len=0,points=0;while(len<64 && plain[len]) { if((plain[len]&0xc0)!=0x80) points++;len++; }
        if(points<state.min_pin || len>63) { status=0x37;goto cleanup; }for(unsigned i=len;i<64;i++) if(plain[i]) { status=0x37;goto cleanup; }
        for(unsigned i=0;i<len;) { unsigned b=plain[i++],count=b<0x80?0:b>=0xc2 && b<=0xdf?1:b>=0xe0 && b<=0xef?2:b>=0xf0 && b<=0xf4?3:9;
            if(count>len-i) { status=0x37;goto cleanup; }if(count && ((b==0xe0 && plain[i]<0xa0)||(b==0xed && plain[i]>=0xa0)||(b==0xf0 && plain[i]<0x90)||(b==0xf4 && plain[i]>=0x90))) { status=0x37;goto cleanup; }while(count--) if((plain[i++]&0xc0)!=0x80) { status=0x37;goto cleanup; } }
        if(state.pin_complexity && !pin_complexity_ok(plain,len)) { status=0x37;goto cleanup; }
        hash256(plain,len,hash);if(state.force_change && equal(hash,state.fido_pin,16)) { status=0x37;goto cleanup; }memcpy(state.fido_pin,hash,16);state.fido_pin_set=1;state.fido_retries=8;state.pin_len=points;state.force_change=0;if(!random_bytes(state.persistent_tokens,64)) { status=0x7f;goto cleanup; }protocols[0].valid=protocols[1].valid=0;wipe(protocols[0].token,32);wipe(protocols[1].token,32);if(!storage_commit()) status=0x7f;
    }else {
        if(state.force_change) { status=0x37;goto cleanup; }if(permissions==64) { state.metadata_protocol=protocol;if(!storage_commit()) { status=0x7f;goto cleanup; }if(!crypt(protocol,1,shared,state.persistent_tokens[protocol-1],32,encrypted)) { status=0x7f;goto cleanup; }cb_head(&w,5,1);cb_int(&w,2);cb_bytes(&w,encrypted,32+extra);goto cleanup; }protocols[0].valid=protocols[1].valid=0;wipe(protocols[0].token,32);wipe(protocols[1].token,32);
        if(!random_bytes(t->token,32) || !crypt(protocol,1,shared,t->token,32,encrypted)) { status=0x7f;goto cleanup; }t->valid=1;t->used=0;t->at=ticks();t->permissions=permissions;t->bound=bound;if(bound) memcpy(t->rp,rp_hash,32);cb_head(&w,5,1);cb_int(&w,2);cb_bytes(&w,encrypted,32+extra);
    }
cleanup: wipe(shared,64);wipe(h,32);wipe(plain,64);wipe(hash,32);wipe(encrypted,sizeof(encrypted));wipe(rp_hash,32);if(status) return status;
done: if(w.bad) return 0x7f;out[0]=0;return (unsigned)(w.p-out)|0x10000u;
}
static int map_range(const Cbor *v,const uint8_t *end,const uint8_t **p,unsigned *n) { if(v->type!=5 || v->size>=24) return 0;*p=v->data-1;Cbor z={*p,end,0,0,0};if(!cbor_skip(&z,0)) return 0;*n=z.p-*p;return 1; }
static int descriptor(const Cbor *v,const uint8_t *end,const uint8_t **id) {
    const uint8_t *p;unsigned n;Cbor a,b;if(!map_range(v,end,&p,&n) || !cbor_text_find(p,n,"id",&a) || a.type!=2 || a.size!=CREDENTIAL_ID_SIZE || !cbor_text_find(p,n,"type",&b) || b.type!=3 || b.size!=10 || !equal(b.data,"public-key",10)) return 0;*id=a.data;return 1;
}
static int option(const uint8_t *p,unsigned n,int key,const char *name,int fallback) { Cbor c,v;const uint8_t *m;unsigned len;if(!cbor_find(p,n,key,&c)) return fallback;if(!map_range(&c,p+n,&m,&len)) return -1;if(!cbor_text_find(m,len,name,&v)) return fallback;if(v.type!=7 || (v.size!=20 && v.size!=21)) return -1;return v.size==21; }
static int hmac_secret(const uint8_t *p,unsigned n,Credential *cred);
static unsigned make_credential(const uint8_t *p,unsigned n,uint8_t *out) {
    Cbor h,rp,user,alg,exclude,extensions,v;const uint8_t *m;unsigned len;
    if(!val(p,n,1,2,32,&h) || !cbor_find(p,n,2,&rp) || !map_range(&rp,p+n,&m,&len) || !cbor_text_find(m,len,"id",&v) || v.type!=3 || !v.size || v.size>253) return 0x14;
    uint8_t rp_hash[32];hash256(v.data,v.size,rp_hash);int s=auth(p,n,8,9,h.data,rp_hash,state.always_uv);if(s) return s;
    int rk=option(p,n,7,"rk",0),uv=option(p,n,7,"uv",0);Cbor up;if(rk<0 || uv<0) return 0x2c;if(rk && state.fido_pin_set && !operation_uv) return 0x36;if(uv && !operation_uv) return 0x2c;
    if(cbor_find(p,n,7,&up) && map_range(&up,p+n,&m,&len) && cbor_text_find(m,len,"up",&v) && (v.type!=7 || v.size!=21)) return 0x2c;
    if(!cbor_find(p,n,3,&user) || !map_range(&user,p+n,&m,&len) || !cbor_text_find(m,len,"id",&v) || v.type!=2 || !v.size || v.size>64) return 0x14;
    uint8_t uid[64];unsigned uidlen=v.size;memcpy(uid,v.data,uidlen);
    if(!cbor_find(p,n,4,&alg) || alg.type!=4 || alg.size>32) return 0x14;Cbor iter={alg.data,p+n,0,0,0};unsigned count=alg.size;int supported=0,algorithm=0;
    while(count--) { Cbor a=iter,t,k;if(!cbor_read(&a) || !map_range(&a,p+n,&m,&len)) return 0x12;
        if(cbor_text_find(m,len,"alg",&k) && k.type==1 && (k.size==6 || k.size==7) && cbor_text_find(m,len,"type",&t) && t.type==3 && t.size==10 && equal(t.data,"public-key",10) && !supported) { supported=1;algorithm=k.size==7; }
        if(!cbor_skip(&iter,0)) return 0x12; }if(!supported) return 0x26;
    if(cbor_find(p,n,5,&exclude)) { if(exclude.type!=4 || exclude.size>32) return 0x15;Cbor it={exclude.data,p+n,0,0,0};for(unsigned i=0;i<exclude.size;i++) { Cbor item=it;const uint8_t *id;Credential existing;if(!cbor_read(&item)) return 0x12;int found=descriptor(&item,p+n,&id) && credential_open(id,CREDENTIAL_ID_SIZE,rp_hash,&existing);if(found && (operation_uv || existing.protection<3)) { wipe(&existing,sizeof(existing));return 0x19; }wipe(&existing,sizeof(existing));if(!cbor_skip(&it,0)) return 0x12; } }
    int hs=0,protection=1,protect_requested=0,blob_requested=0,blob_len=0,large=0,minpin=0,complex=0,payment=0,hs_mc=0;uint8_t blob[32];if(cbor_find(p,n,6,&extensions)) { if(!map_range(&extensions,p+n,&m,&len)) return 0x12;if(cbor_text_find(m,len,"hmac-secret",&v)) { if(v.type!=7 || v.size!=21) return 0x02;hs=1; }if(cbor_text_find(m,len,"credProtect",&v)) { if(v.type!=0 || v.size<1 || v.size>3) return 2;protection=v.size;protect_requested=1; }if(cbor_text_find(m,len,"credBlob",&v)) { blob_requested=1;if(v.type!=2) return 2;if(v.size<=32) { blob_len=v.size;memcpy(blob,v.data,v.size); }else blob_len=-1; }if(cbor_text_find(m,len,"largeBlobKey",&v)) { if(v.type!=7 || v.size!=21) return 2;large=rk; }if(cbor_text_find(m,len,"minPinLength",&v)) { if(v.type!=7 || v.size!=21) return 2;for(unsigned i=0;i<state.min_rp_count;i++) if(equal(state.min_rps[i],rp_hash,32)) minpin=1; } }
    if(cbor_find(p,n,6,&extensions) && map_range(&extensions,p+n,&m,&len)) { if(cbor_text_find(m,len,"pinComplexityPolicy",&v)) { if(v.type!=7 || v.size!=21) return 2;for(unsigned i=0;i<state.min_rp_count;i++) if(equal(state.min_rps[i],rp_hash,32)) complex=1; }if(cbor_text_find(m,len,"thirdPartyPayment",&v)) { if(v.type!=7 || (v.size!=20 && v.size!=21)) return 2;payment=v.size==21; } }
    if(cbor_find(p,n,6,&extensions) && map_range(&extensions,p+n,&m,&len) && cbor_text_find(m,len,"hmac-secret-mc",&v)) {
        if(!hs) return 0x14;const uint8_t *map;unsigned size;if(!map_range(&v,p+n,&map,&size) || size>sizeof(hs_request)-20) return 2;Writer hw={hs_request,hs_request+sizeof(hs_request),0};cb_head(&hw,5,1);cb_int(&hw,4);cb_head(&hw,5,1);cb_text(&hw,"hmac-secret");memcpy(hw.p,map,size);hw.p+=size;hs_request_len=hw.p-hs_request;hs_mc=1;
    }
    int packed=1;Cbor formats;if(cbor_find(p,n,11,&formats)) { if(formats.type!=4) { return 0x11; }Cbor it={formats.data,p+n,0,0,0};int selected=0;for(unsigned i=0;i<formats.size;i++) { if(!cbor_read(&it) || it.type!=3) { return 0x11; }if(!selected && it.size==4 && equal(it.data,"none",4)) { packed=0;selected=1; }if(!selected && it.size==6 && equal(it.data,"packed",6)) { packed=1;selected=1; } } }
    unsigned slot=FIDO_SLOTS;Credential value;Credential *c=&value;wipe(c,sizeof(*c));
    if(rk) for(unsigned i=0;i<FIDO_SLOTS;i++) { if(!credential_used(i)) { if(slot==FIDO_SLOTS) slot=i;continue; }if(equal(credential_rp(i),rp_hash,32)) { Credential old;if(!credential_read(i,&old)) return 0x7f;int same=old.user_len==uidlen && equal(old.user,uid,uidlen);wipe(&old,sizeof(old));if(same) { slot=i;break; } } }
    if(rk && slot==FIDO_SLOTS) return 0x28;uint8_t q[64];c->algorithm=algorithm;c->resident=rk;c->user_len=uidlen;c->has_hmac=hs;c->protection=protection;c->has_large=large;c->has_payment=payment;memcpy(c->user,uid,uidlen);memcpy(c->rp,rp_hash,32);
    if(blob_len>0 && rk) { c->blob_len=blob_len;memcpy(c->blob,blob,blob_len); }
    if(!cbor_find(p,n,2,&rp) || !map_range(&rp,p+n,&m,&len) || !cbor_text_find(m,len,"id",&v)) return 0x14;c->rp_len=v.size;memcpy(c->rp_id,v.data,c->rp_len);
    if(cbor_text_find(m,len,"name",&v)) { if(v.type!=3) return 0x11;c->rp_name_len=utf8_copy(c->rp_name,64,v.data,v.size);if(c->rp_name_len==255) return 0x12; }
    if(cbor_find(p,n,3,&user) && map_range(&user,p+n,&m,&len)) { if(cbor_text_find(m,len,"name",&v)) { if(v.type!=3) return 0x11;c->name_len=utf8_copy(c->user_name,64,v.data,v.size);if(c->name_len==255) return 0x12; }if(cbor_text_find(m,len,"displayName",&v)) { if(v.type!=3) return 0x11;c->display_len=utf8_copy(c->display_name,64,v.data,v.size);if(c->display_len==255) return 0x12; } }
    if(!credential_create(c,q)) { wipe(c,sizeof(*c));return 0x7f; }if(hs_mc) { int status=hmac_secret(hs_request,hs_request_len,c);if(status) { wipe(c,sizeof(*c));return status; } }uint8_t ad[448];memcpy(ad,rp_hash,32);unsigned extension_count=protect_requested+hs+blob_requested+minpin+complex+hs_mc;ad[32]=0x41|(operation_uv?4:0)|(extension_count?0x80:0);putbe32(ad+33,0);memcpy(ad+37,model_aaguid,16);ad[53]=0;ad[54]=CREDENTIAL_ID_SIZE;memcpy(ad+55,c->id,CREDENTIAL_ID_SIZE);
    Writer aw={ad+55+CREDENTIAL_ID_SIZE,ad+sizeof(ad),0};cose(&aw,q,c->algorithm?-8:-7);if(extension_count) { cb_head(&aw,5,extension_count);if(blob_requested) { cb_text(&aw,"credBlob");cb_bool(&aw,blob_len>=0 && rk); }if(protect_requested) { cb_text(&aw,"credProtect");cb_int(&aw,protection); }if(hs) { cb_text(&aw,"hmac-secret");cb_bool(&aw,1); }if(minpin) { cb_text(&aw,"minPinLength");cb_int(&aw,state.min_pin); }if(hs_mc) { cb_text(&aw,"hmac-secret-mc");cb_bytes(&aw,assertion_ext,assertion_ext_len); }if(complex) { cb_text(&aw,"pinComplexityPolicy");cb_bool(&aw,state.pin_complexity); } }


    uint8_t signature[72],signed_data[480];unsigned siglen=0;if(packed) { memcpy(signed_data,ad,aw.p-ad);memcpy(signed_data+(aw.p-ad),h.data,32);siglen=credential_sign(c,signed_data,(aw.p-ad)+32,signature);if(!siglen) { wipe(c,sizeof(*c));return 0x7f; } }
    Writer w={out+1,out+MAX_MSG,0};cb_head(&w,5,3+(large?1:0));cb_int(&w,1);cb_text(&w,packed?"packed":"none");cb_int(&w,2);cb_bytes(&w,ad,aw.p-ad);cb_int(&w,3);cb_head(&w,5,packed?2:0);if(packed) { cb_text(&w,"alg");cb_int(&w,c->algorithm?-8:-7);cb_text(&w,"sig");cb_bytes(&w,signature,siglen); }wipe(signature,sizeof(signature));wipe(signed_data,sizeof(signed_data));if(large) { cb_int(&w,5);cb_bytes(&w,c->large_key,32); }wipe(q,64);wipe(uid,64);if(w.bad || aw.bad) { wipe(c,sizeof(*c));return 0x7f; }if(rk && !credential_save(slot,c)) { wipe(c,sizeof(*c));return storage_full?0x28:0x7f; }consume_presence_authorization();wipe(c,sizeof(*c));out[0]=0;return (w.p-out)|0x10000u;
}
static int hmac_secret(const uint8_t *p,unsigned n,Credential *cred) {
    Cbor e,v,enc,mac;const uint8_t *m,*z;unsigned len,zn;assertion_ext_len=0;if(!cbor_find(p,n,4,&e)) return 0;if(!map_range(&e,p+n,&m,&len)) return 0x12;if(!cbor_text_find(m,len,"hmac-secret",&v) || !cred->has_hmac) return 0;
    if(!map_range(&v,p+n,&z,&zn)) return 2;unsigned protocol=1;Cbor x;if(cbor_find(z,zn,4,&x)) { if(x.type!=0 || !protocol_valid(x.size)) return 2;protocol=x.size; }unsigned extra=protocol==2?16:0;
    if(!val(z,zn,2,2,0xffff,&enc) || (enc.size!=32+extra && enc.size!=64+extra) || !val(z,zn,3,2,protocol==1?16:32,&mac)) return 2;
    uint8_t shared[64],h[32],salts[64],results[64];int status=0;if(!shared_from(z,zn,1,protocol,shared)) { status=2;goto done; }hmac256(shared,32,enc.data,enc.size,h);if(!equal(h,mac.data,mac.size)) { status=0x33;goto done; }
    if(!crypt(protocol,0,shared,enc.data,enc.size,salts)) { status=0x7f;goto done; }for(unsigned i=0;i<enc.size-extra;i+=32) hmac256(cred->secret+(operation_uv?32:0),32,salts+i,32,results+i);
    if(!crypt(protocol,1,shared,results,enc.size-extra,assertion_ext)) { status=0x7f;goto done; }assertion_ext_len=enc.size;
done: wipe(shared,64);wipe(h,32);wipe(salts,64);wipe(results,64);return status;
}
static unsigned assertion(uint8_t *out,int first) {
    if(match_next>=match_count || (uint32_t)(ticks()-assertion_at)>30000 || ((assertion_flags&4) && !token_live(operation_protocol))) return 0x30;if(!assertion_from_handle && !credential_read(matches[match_next],&assertion_credential)) return 0x7f;match_next++;Credential *c=&assertion_credential;if(hs_request_len) { int status=hmac_secret(hs_request,hs_request_len,c);if(status) return status; }
    uint32_t counter;if(!credential_counter(&counter)) return 0x7f;
    uint8_t ad[256],to_sign[288],sig[72];memcpy(ad,c->rp,32);ad[32]=assertion_flags|((assertion_ext_len || want_blob || want_payment)?0x80:0);putbe32(ad+33,counter);unsigned adlen=37;
    if(assertion_ext_len || want_blob || want_payment) { Writer e={ad+37,ad+sizeof(ad),0};cb_head(&e,5,(assertion_ext_len?1:0)+(want_blob?1:0)+(want_payment?1:0));if(want_blob) { cb_text(&e,"credBlob");cb_bytes(&e,c->blob,c->blob_len); }if(assertion_ext_len) { cb_text(&e,"hmac-secret");cb_bytes(&e,assertion_ext,assertion_ext_len); }if(want_payment) { cb_text(&e,"thirdPartyPayment");cb_bool(&e,c->has_payment); }adlen=e.p-ad; }
    memcpy(to_sign,ad,adlen);memcpy(to_sign+adlen,assertion_hash,32);unsigned sl=credential_sign(c,to_sign,adlen+32,sig);if(!sl) return 0x7f;
    Writer w={out+1,out+MAX_MSG,0};unsigned fields=3+(c->resident?1:0)+(first && match_count>1?1:0)+(want_large && c->has_large?1:0);cb_head(&w,5,fields);cb_int(&w,1);cb_head(&w,5,2);cb_text(&w,"id");cb_bytes(&w,c->id,CREDENTIAL_ID_SIZE);cb_text(&w,"type");cb_text(&w,"public-key");cb_int(&w,2);cb_bytes(&w,ad,adlen);cb_int(&w,3);cb_bytes(&w,sig,sl);
    if(c->resident) { cb_int(&w,4);user_entity(&w,c,(assertion_flags&4) && match_count>1); }if(first && match_count>1) { cb_int(&w,5);cb_int(&w,match_count); }
    if(want_large && c->has_large) { cb_int(&w,7);cb_bytes(&w,c->large_key,32); }wipe(to_sign,sizeof(to_sign));wipe(sig,72);wipe(c,sizeof(*c));if(w.bad) return 0x7f;assertion_at=ticks();out[0]=0;return (w.p-out)|0x10000u;
}
static unsigned get_assertion(const uint8_t *p,unsigned n,uint8_t *out) {
    Cbor rp,h,list;match_count=match_next=want_payment=0;Cbor payment_ext,payment_value;const uint8_t *payment_map;unsigned payment_len;if(cbor_find(p,n,4,&payment_ext) && map_range(&payment_ext,p+n,&payment_map,&payment_len) && cbor_text_find(payment_map,payment_len,"thirdPartyPayment",&payment_value)) { if(payment_value.type!=7 || payment_value.size!=21) return 2;want_payment=1; }if(!val(p,n,1,3,0xffff,&rp) || !rp.size || rp.size>253 || !val(p,n,2,2,32,&h)) return 0x14;
    int up=option(p,n,5,"up",1),uv=option(p,n,5,"uv",0);if(up<0 || uv<0) return 0x2c;if(option(p,n,5,"rk",-2)!=-2) return 0x2b;uint8_t rph[32];hash256(rp.data,rp.size,rph);int s=auth(p,n,6,7,h.data,rph,state.always_uv && up);if(s) return s;if(uv && !operation_uv) return 0x2c;
    /* No-touch operation still uses UP=true by explicit project policy. */
    assertion_flags=(up?1:0)|(operation_uv?4:0);assertion_at=ticks();int has_list=cbor_find(p,n,3,&list);if(has_list && (list.type!=4 || list.size>32)) return 0x15;
    uint8_t hash[32];hash256(rp.data,rp.size,hash);assertion_from_handle=has_list;wipe(&assertion_credential,sizeof(assertion_credential));
    if(has_list) { Cbor it={list.data,p+n,0,0,0};for(unsigned i=0;i<list.size;i++) { Cbor item=it;const uint8_t *id;if(!cbor_read(&item)) return 0x12;
            if(descriptor(&item,p+n,&id) && credential_open(id,CREDENTIAL_ID_SIZE,hash,&assertion_credential) && (operation_uv || assertion_credential.protection<3)) { match_count=1;break; }wipe(&assertion_credential,sizeof(assertion_credential));if(!cbor_skip(&it,0)) return 0x12; }
    }else for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i) && equal(credential_rp(i),hash,32)) { Credential candidate;if(!credential_read(i,&candidate)) return 0x7f;if(operation_uv || candidate.protection<2) matches[match_count++]=i;wipe(&candidate,sizeof(candidate)); }
    if(!has_list) for(unsigned i=1;i<match_count;i++) { uint8_t slot=matches[i];unsigned j=i;while(j && credential_created(matches[j-1])<credential_created(slot)) { matches[j]=matches[j-1];j--; }matches[j]=slot; }
    if(!match_count) return 0x2e;memcpy(assertion_hash,h.data,32);assertion_ext_len=hs_request_len=0;want_blob=want_large=0;Cbor e,v;const uint8_t *m;unsigned len;
    if(cbor_find(p,n,4,&e)) { if(!map_range(&e,p+n,&m,&len) || len>sizeof(hs_request)-4) return 2;
        /* Retain only extensions, never pointers into the shared USB buffer. */
        Writer w={hs_request,hs_request+sizeof(hs_request),0};cb_head(&w,5,1);cb_int(&w,4);memcpy(w.p,m,len);w.p+=len;hs_request_len=w.p-hs_request;
        if(cbor_text_find(m,len,"credBlob",&v)) { if(v.type!=7 || v.size!=21) return 2;want_blob=1; }
        if(cbor_text_find(m,len,"largeBlobKey",&v)) { if(v.type!=7 || v.size!=21) return 2;want_large=1; }
    }if(up) consume_presence_authorization();return assertion(out,1);
}
#include "ctap_management.inc"
unsigned ctap_request(const uint8_t *in,unsigned n,uint8_t *out) {
    ctap_poll(ticks());if(!n || n>MAX_MSG) { out[0]=3;return 1; }unsigned command=in[0];const uint8_t *p=in+1;unsigned z=n-1;
    if(command!=8) match_next=match_count=0;if(command!=10) management_type=0;
    if((command==4 || command==8 || command==11) && z) { out[0]=2;return 1; }
    if(command==4) { unsigned r=get_info(out);if(r&0x10000) return r&65535;out[0]=r;return 1; }
    if(command==7 && !crypto_fault && (!recovery_mode || boot_status==6)) { if(z || reset_window_closed) { out[0]=0x30;return 1; }ctap_reset_session();boot_attempts=0;int ok=storage_reset();if(ok && boot_status==6) { boot_status=0;recovery_mode=0; }out[0]=ok?0:0x7f;return 1; }
    if(!storage_ok || crypto_fault || recovery_mode) { out[0]=0x7f;return 1; }
    if(command==11) { out[0]=z?2:0;return 1; }
    if(command==8) { unsigned r=assertion(out,0);if(r&0x10000) return r&65535;out[0]=r;return 1; }

    if(!z || !cbor_validate(p,z) || (p[0]>>5)!=5) { out[0]=0x12;return 1; }
    unsigned r=command==1?make_credential(p,z,out):command==2?get_assertion(p,z,out):command==6?client_pin(p,z,out):command==10?manage_credentials(p,z,out):command==12?large_blobs(p,z,out):command==13?configure(p,z):1;
    if(r&0x10000) return r&65535;out[0]=r;return 1;
}
