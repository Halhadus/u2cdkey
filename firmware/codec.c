/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "key.h"
void wipe(void *p,unsigned n) { volatile uint8_t *v=p; while(n--) *v++=0; }
int equal(const void *a,const void *b,unsigned n) { const uint8_t *x=a,*y=b; unsigned d=0; while(n--) d|=*x++^*y++; return !d; }
uint16_t be16(const uint8_t *p) { return ((unsigned)p[0]<<8)|p[1]; }
uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((unsigned)p[2]<<8)|p[3]; }
uint32_t le32(const uint8_t *p) { return p[0]|((unsigned)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }
void putbe32(uint8_t *p,uint32_t n) { p[0]=n>>24;p[1]=n>>16;p[2]=n>>8;p[3]=n; }
void putle32(uint8_t *p,uint32_t n) { p[0]=n;p[1]=n>>8;p[2]=n>>16;p[3]=n>>24; }
RAM uint32_t crc32_update(uint32_t c,const void *p,unsigned n) { const uint8_t *v=p; while(n--) { c^=*v++;for(unsigned j=0;j<8;j++) c=(c>>1)^(0xedb88320u&(0u-(c&1))); } return c; }
int cbor_read(Cbor *c) {
    if(c->p>=c->end) return 0; unsigned b=*c->p++,a=b&31;c->type=b>>5;
    if(a==27 && c->type<=1) { if(c->end-c->p<8 || !be32(c->p)) return 0;c->type=c->type?10:8;c->size=8;c->data=c->p;c->p+=8;return 1; }
    if(c->type==7 && a>=25 && a<=27) { unsigned n=1u<<(a-24);if((unsigned)(c->end-c->p)<n) return 0;c->type=9;c->size=n;c->data=c->p;c->p+=n;return 1; }
    if(a<24) c->size=a; else { unsigned s=a==24?1:a==25?2:a==26?4:0;if(!s || (unsigned)(c->end-c->p)<s) return 0;
        c->size=0;for(unsigned i=0;i<s;i++) c->size=(c->size<<8)|*c->p++; if(c->size<(s==1?24:s==2?256:65536)) return 0; }
    c->data=c->p; if(c->type==2 || c->type==3) { if(c->size>(unsigned)(c->end-c->p)) return 0;c->p+=c->size; }
    return c->type<=5 || (c->type==7 && (c->size<=23 || c->size>=32));
}
int cbor_skip(Cbor *c,unsigned depth) {
    if(depth>8 || !cbor_read(c)) return 0;unsigned count=c->size;if(c->type!=4 && c->type!=5) return 1;
    if(count>MAX_MSG || (c->type==5 && count>MAX_MSG/2)) return 0;if(c->type==5) count*=2;
    while(count--) if(!cbor_skip(c,depth+1)) return 0;return 1;
}
static int find(const uint8_t *p,unsigned n,int key,const char *text,Cbor *v) {
    Cbor c={p,p+n,0,0,0};if(!cbor_read(&c) || c.type!=5 || c.size>MAX_MSG/2) return 0;unsigned count=c.size;int found=0;
    while(count--) { Cbor next=c;if(!cbor_skip(&next,0) || !cbor_read(&c)) return 0;int match=text?(c.type==3 && c.size==strlen(text) && equal(c.data,text,c.size)):
        ((key>=0 && c.type==0 && c.size==(unsigned)key)||(key<0 && c.type==1 && c.size==(unsigned)(-1-key)));
        c=next;Cbor value=c;if(!cbor_read(&value)) return 0;if(match) { if(found) return 0;*v=value;found=1; }
        if(!cbor_skip(&c,0)) return 0;
    } return found;
}
int cbor_find(const uint8_t *p,unsigned n,int key,Cbor *v) { return find(p,n,key,0,v); }
int cbor_text_find(const uint8_t *p,unsigned n,const char *key,Cbor *v) { return find(p,n,0,key,v); }
static void byte(Writer *w,unsigned b) { if(w->p>=w->end) w->bad=1;else *w->p++=b; }
void cb_head(Writer *w,unsigned t,unsigned n) { if(n<24) byte(w,(t<<5)|n);else if(n<256) { byte(w,(t<<5)|24);byte(w,n); }else if(n<65536) { byte(w,(t<<5)|25);byte(w,n>>8);byte(w,n); }else { byte(w,(t<<5)|26);for(int i=3;i>=0;i--) byte(w,n>>(8*i)); } }
void cb_int(Writer *w,int n) { cb_head(w,n<0?1:0,n<0?-1-n:n); }
void cb_copy(Writer *w,const void *p,unsigned n) { if(n>(unsigned)(w->end-w->p)) { w->bad=1;return; }if(n) memcpy(w->p,p,n);w->p+=n; }
void cb_bytes(Writer *w,const void *p,unsigned n) { cb_head(w,2,n);cb_copy(w,p,n); }
void cb_text(Writer *w,const char *p) { unsigned n=strlen(p);cb_head(w,3,n);cb_copy(w,p,n); }
void cb_bool(Writer *w,int n) { byte(w,n?0xf5:0xf4); }
unsigned tlv_put(uint8_t *p,unsigned tag,const void *v,unsigned n) { unsigned o=0;if(tag>255) p[o++]=tag>>8;p[o++]=tag;if(n<128) p[o++]=n;else { p[o++]=n<256?0x81:0x82;if(n>=256) p[o++]=n>>8;p[o++]=n; }memcpy(p+o,v,n);return o+n; }
int tlv_find(const uint8_t *p,unsigned n,unsigned tag,const uint8_t **v,unsigned *len) {
    unsigned o=0;int found=0;while(o<n) { unsigned t=p[o++];if((t&31)==31) { if(o==n) return 0;t=(t<<8)|p[o++]; }if(o==n) return 0;
        unsigned z=p[o++];if(z&128) { unsigned s=z&127;if(!s || s>2 || s>n-o) return 0;z=0;while(s--) z=(z<<8)|p[o++]; }
        if(z>n-o) return 0;if(t==tag) { if(found) return 0;*v=p+o;*len=z;found=1; }o+=z;
    }return found;
}

/* Valid UTF-8, truncated only at complete code point boundaries. */
unsigned utf8_copy(uint8_t *out,unsigned cap,const uint8_t *in,unsigned n) {
    unsigned written=0;for(unsigned i=0;i<n;) { unsigned start=i,b=in[i++],extra=b<0x80?0:b>=0xc2 && b<=0xdf?1:b>=0xe0 && b<=0xef?2:b>=0xf0 && b<=0xf4?3:~0u;
        if(extra>n-i || (extra && ((b==0xe0 && in[i]<0xa0)||(b==0xed && in[i]>=0xa0)||(b==0xf0 && in[i]<0x90)||(b==0xf4 && in[i]>=0x90)))) return 255;for(unsigned k=0;k<extra;k++) if((in[i++]&0xc0)!=0x80) return 255;
        if(i<=cap) { memcpy(out+written,in+start,i-start);written=i; }
    }return written;
}

static int canonical_item(Cbor *c,unsigned depth) {
    if(depth>8 || !cbor_read(c)) return 0;unsigned type=c->type,count=c->size;if(type==3 && utf8_copy(0,0,c->data,count)==255) return 0;
    if(type!=4 && type!=5) return 1;if(count>MAX_MSG/2) return 0;const uint8_t *previous=0;unsigned previous_len=0;
    for(unsigned i=0;i<count;i++) { if(type==5) { const uint8_t *key=c->p;if(!canonical_item(c,depth+1)) return 0;unsigned len=c->p-key;if(previous && ((*key>>5)<(*previous>>5) || ((*key>>5)==(*previous>>5) && (len<previous_len || (len==previous_len && memcmp(previous,key,len)>=0))))) return 0;previous=key;previous_len=len; }if(!canonical_item(c,depth+1)) return 0; }return 1;
}
int cbor_validate(const uint8_t *p,unsigned n) { Cbor c={p,p+n,0,0,0};return canonical_item(&c,0) && c.p==c.end; }
