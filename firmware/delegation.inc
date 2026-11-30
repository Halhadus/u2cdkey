/* Optional owner-signed COSE delegation; generation is a revocation floor, without wall-clock expiry. */
int cose_parts(const uint8_t *p,unsigned n,const uint8_t **body,unsigned *size,const uint8_t **sig) {
    Cbor c={p,p+n,0,0,0};if(n>512 || !cbor_read(&c) || c.type!=4 || c.size!=4 || !cbor_read(&c) || c.type!=2 || c.size!=3 || !equal(c.data,"\xa1\x01\x26",3) || !cbor_read(&c) || c.type!=5 || c.size || !cbor_read(&c) || c.type!=2) return 0;
    *body=c.data;*size=c.size;return cbor_read(&c) && c.type==2 && c.size==64 && c.p==c.end && ((*sig=c.data)!=0);
}
int cose_verify(const uint8_t *body,unsigned n,const uint8_t sig[64],const uint8_t key[64]) {
    uint8_t structure[512],hash[32],protected[3]={0xa1,1,0x26};Writer w={structure,structure+sizeof(structure),0};cb_head(&w,4,4);cb_text(&w,"Signature1");cb_bytes(&w,protected,3);cb_bytes(&w,"",0);cb_bytes(&w,body,n);if(w.bad) return 0;hash256(structure,w.p-structure,hash);int ok=p256_verify(key,hash,sig);wipe(structure,sizeof(structure));wipe(hash,32);return ok;
}
int manifest_generation(const uint8_t *p,unsigned n,unsigned *generation) {
    const uint8_t *body,*sig,*cert;unsigned size,cn;Cbor v;*generation=0;if(!cose_parts(p,n,&body,&size,&sig)) return 0;
    if(!cbor_find(body,size,6,&v)) return 1;if(v.type!=2) return 0;cert=v.data;cn=v.size;if(!cose_parts(cert,cn,&body,&size,&sig) || !cbor_find(body,size,2,&v) || v.type || !v.size) return 0;*generation=v.size;return 1;
}
static int manifest_signer(const uint8_t *body,unsigned n,uint8_t key[64]) {
    Cbor v;memcpy(key,owner_public_key,64);if(!cbor_find(body,n,6,&v)) return 1;if(v.type!=2) return 0;const uint8_t *cert,*sig;unsigned size;
    if(!cose_parts(v.data,v.size,&cert,&size,&sig) || !cose_verify(cert,size,sig,owner_public_key)) return 0;
    if(!cbor_find(cert,size,1,&v) || v.type || v.size!=1 || !cbor_find(cert,size,2,&v) || v.type || !v.size || !cbor_find(cert,size,4,&v) || v.type || v.size!=APP_BASE || !cbor_find(cert,size,5,&v) || v.type || v.size!=APP_SIZE || !cbor_find(cert,size,3,&v) || v.type!=2 || v.size!=64) return 0;memcpy(key,v.data,64);return 1;
}
