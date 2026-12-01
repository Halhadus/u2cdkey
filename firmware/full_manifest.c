/* SPDX-License-Identifier: GPL-3.0-or-later. Offline-owner COSE/ES256 authorization. */
#include "key.h"
int full_equal(const FullManifest *a,const FullManifest *b) { return a->version==b->version && a->agent_size==b->agent_size && a->preserve==b->preserve && equal(a->image,b->image,32) && equal(a->agent,b->agent,32) && equal(a->sectors,b->sectors,32); }
int full_manifest(const uint8_t *p,unsigned n,FullManifest *out) {
    const uint8_t *body,*sig;unsigned size;Cbor v;FullManifest m;if(!owner_key_enabled() || !cose_parts(p,n,&body,&size,&sig) || !cose_verify(body,size,sig,owner_public_key)) return 0;
    if(!cbor_find(body,size,1,&v) || v.type || (v.size!=2 && v.size!=3)) return 0;m.preserve=v.size==3;
    if(m.preserve && (!cbor_find(body,size,9,&v) || v.type || v.size!=STORE_BASE || !cbor_find(body,size,10,&v) || v.type || v.size!=STORE_END-STORE_BASE || !cbor_find(body,size,11,&v) || v.type || v.size!=7)) return 0;
    if(!cbor_find(body,size,2,&v) || v.type || !v.size) return 0;m.version=v.size;
    if(!cbor_find(body,size,3,&v) || v.type || v.size || !cbor_find(body,size,4,&v) || v.type || v.size!=0x20000 || !cbor_find(body,size,7,&v) || v.type || v.size<32 || v.size>0x7000) return 0;m.agent_size=v.size;
    if(!cbor_find(body,size,5,&v) || v.type!=2 || v.size!=32) return 0;memcpy(m.image,v.data,32);
    if(!cbor_find(body,size,6,&v) || v.type!=2 || v.size!=32) return 0;memcpy(m.agent,v.data,32);
    if(!cbor_find(body,size,8,&v) || v.type!=2 || v.size!=32) return 0;memcpy(m.sectors,v.data,32);memcpy(out,&m,sizeof(m));wipe(&m,sizeof(m));return 1;
}
int full_record(unsigned a,FullManifest *m) { uint8_t h[8],b[512];if((a!=MANIFEST_A && a!=MANIFEST_B) || !flash_read_safe(a,h,8) || !equal(h,"FUL5",4) || le32(h+4)>512 || !flash_read_safe(a+8,b,le32(h+4))) return 0;int ok=full_manifest(b,le32(h+4),m);wipe(b,sizeof(b));return ok; }
int full_latest(FullManifest *m,unsigned *address) { FullManifest candidate;int found=0;for(unsigned a=MANIFEST_A;a<=MANIFEST_B;a+=4096) if(full_record(a,&candidate)) { if(!found || candidate.version>m->version) { *m=candidate;*address=a;found=1; }else if(candidate.version==m->version && !full_equal(m,&candidate)) found=-1; }return found; }
