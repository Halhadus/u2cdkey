/* SPDX-License-Identifier: GPL-3.0-or-later. U2F raw-message format, no-touch policy. */
#include "key.h"
#include "attestation_template.h"
static unsigned certificate(const uint8_t key[32],const uint8_t public_key[64],uint8_t *out) {
    uint8_t tbs[sizeof(attestation_tbs)],h[32],raw[64],der[72];memcpy(tbs,attestation_tbs,sizeof(tbs));tbs[ATTESTATION_PUBLIC_OFFSET]=4;memcpy(tbs+ATTESTATION_PUBLIC_OFFSET+1,public_key,64);
    hash256(tbs,sizeof(tbs),h);if(!p256_sign(key,h,raw)) return 0;unsigned sl=signature_der(raw,der);
    const uint8_t algorithm[]={0x30,0x0a,6,8,0x2a,0x86,0x48,0xce,0x3d,4,3,2};unsigned size=sizeof(tbs)+sizeof(algorithm)+sl+3,at=0;
    out[at++]=0x30;if(size<256) { out[at++]=0x81;out[at++]=size; }else { out[at++]=0x82;out[at++]=size>>8;out[at++]=size; }
    memcpy(out+at,tbs,sizeof(tbs));at+=sizeof(tbs);memcpy(out+at,algorithm,sizeof(algorithm));at+=sizeof(algorithm);out[at++]=3;out[at++]=sl+1;out[at++]=0;memcpy(out+at,der,sl);at+=sl;
    wipe(tbs,sizeof(tbs));wipe(h,32);wipe(raw,64);wipe(der,72);return at;
}
unsigned u2f_request(const uint8_t *in,unsigned n,uint8_t *out) {
    unsigned sw=0x9000,len=0,lc=0;const uint8_t *data=0;
    if(n<4 || n>MAX_MSG) { sw=0x6700;goto done; }if(in[0]) { sw=0x6e00;goto done; }if(in[3]) { sw=0x6a86;goto done; }
    if(n==4 || n==5) { lc=0;data=in+4; }else if(n>=7 && !in[4]) { lc=((unsigned)in[5]<<8)|in[6];data=in+7;if(n!=7+lc && n!=9+lc) { sw=0x6700;goto done; } }
    else { lc=in[4];data=in+5;if(n!=5+lc && n!=6+lc) { sw=0x6700;goto done; } }
    if(state.always_uv && (in[1]==1 || in[1]==2)) { sw=0x6986;goto done; }
    if(in[1]==3) { if(lc || in[2]) sw=0x6700;else { memcpy(out,"U2F_V2",6);len=6; }goto done; }
    if(!storage_ok || crypto_fault || recovery_mode) { sw=0x6581;goto done; }
    if(in[1]==1) {
        if(lc!=64 || in[2]) { sw=0x6700;goto done; }Credential value;Credential *c=&value;uint8_t q[64],attest_key[32],attest_q[64],h[32],raw[64],signed_data[194];wipe(c,sizeof(*c));memcpy(c->rp,data+32,32);c->protection=1;
        if(!credential_create(c,q) || !p256_generate(attest_key,attest_q)) { sw=0x6581;goto reg_cleanup; }
        out[0]=5;out[1]=4;memcpy(out+2,q,64);out[66]=CREDENTIAL_ID_SIZE;memcpy(out+67,c->id,CREDENTIAL_ID_SIZE);len=certificate(attest_key,attest_q,out+67+CREDENTIAL_ID_SIZE);if(!len) { sw=0x6581;goto reg_cleanup; }len+=67+CREDENTIAL_ID_SIZE;
        signed_data[0]=0;memcpy(signed_data+1,data+32,32);memcpy(signed_data+33,data,32);memcpy(signed_data+65,c->id,CREDENTIAL_ID_SIZE);signed_data[65+CREDENTIAL_ID_SIZE]=4;memcpy(signed_data+66+CREDENTIAL_ID_SIZE,q,64);hash256(signed_data,130+CREDENTIAL_ID_SIZE,h);
        if(!p256_sign(attest_key,h,raw)) { sw=0x6581;goto reg_cleanup; }len+=signature_der(raw,out+len);
reg_cleanup: wipe(q,64);wipe(attest_key,32);wipe(attest_q,64);wipe(h,32);wipe(raw,64);wipe(signed_data,sizeof(signed_data));wipe(c,sizeof(*c));if(sw!=0x9000) len=0;goto done;
    }
    if(in[1]==2) {
        if(lc!=65+CREDENTIAL_ID_SIZE || data[64]!=CREDENTIAL_ID_SIZE || (in[2]!=3 && in[2]!=7 && in[2]!=8)) { sw=0x6a80;goto done; }Credential value;Credential *c=&value;
        if(!credential_open(data+65,CREDENTIAL_ID_SIZE,data+32,c) || c->protection>1 || c->algorithm) { wipe(c,sizeof(*c));sw=0x6a80;goto done; }if(in[2]==7) { wipe(c,sizeof(*c));sw=0x6985;goto done; }
        uint8_t signed_data[69],h[32],raw[64];out[0]=in[2]==3?1:0;uint32_t counter;if(!credential_counter(&counter)) { sw=0x6581;goto auth_cleanup; }putbe32(out+1,counter);
        memcpy(signed_data,data+32,32);memcpy(signed_data+32,out,5);memcpy(signed_data+37,data,32);hash256(signed_data,69,h);if(!p256_sign(c->private_key,h,raw)) { sw=0x6581;goto auth_cleanup; }len=5+signature_der(raw,out+5);
auth_cleanup: wipe(c,sizeof(*c));wipe(signed_data,sizeof(signed_data));wipe(h,32);wipe(raw,64);goto done;
    }sw=0x6d00;
done: if(sw!=0x9000) len=0;out[len]=sw>>8;out[len+1]=sw;return len+2;
}
