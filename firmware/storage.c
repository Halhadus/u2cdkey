/* SPDX-License-Identifier: GPL-3.0-or-later. Bounded Flash journal with sector copy/commit/retire GC. */
#include "key.h"
#include "tinycrypt/hmac_prng.h"
#include "mbedtls/sha256.h"
#define SECTOR_HEADER 20u
#define RECORD_HEADER 16u
#define KEY_CONFIG (2*FIDO_SLOTS)
#define KEY_BLOB (KEY_CONFIG+1)
#define KEY_IMPORT (KEY_BLOB+1)
#define KEY_GENERATION (KEY_IMPORT+1)
#define KEY_COUNT (KEY_GENERATION+1)
#define MAX_RECORD 1536u
#define CORE_SIZE 420u
#define NO_KEY 0xffffffffu
#define RP_KEY(i) (FIDO_SLOTS+(i))
typedef struct { uint32_t address,sequence;uint16_t length;uint8_t kind,pad; } Index;
typedef struct { uint32_t epoch,replaces;uint16_t end;uint8_t valid,pad; } Sector;
static Index index_table[KEY_COUNT];
static Sector sectors[STORE_SECTORS];
static uint8_t rp_cache[2][32],rp_refs[FIDO_SLOTS];static unsigned rp_cache_id[2]={NO_KEY,NO_KEY},rp_cache_next;
unsigned storage_blob_staging;static unsigned blob_bank=NO_KEY;
static unsigned sequence,epoch,active_sector,pending_rp=NO_KEY;
static uint32_t counter_next,counter_limit;
static unsigned import_active,import_first,committed_first,committed_last;
KeyState state;
int storage_ok,storage_full;

static unsigned base(unsigned sector) { return STORE_BASE+4096*sector; }
static unsigned record_size(unsigned n) { return (RECORD_HEADER+n+3)&~3u; }
static int all_ff(const uint8_t *p,unsigned n) { for(unsigned i=0;i<n;i++) if(p[i]!=255) return 0;return 1; }
static int erased(unsigned address,unsigned n) { uint8_t b[64];for(unsigned i=0;i<n;i+=64) { unsigned z=n-i;if(z>64) z=64;if(!flash_read_safe(address+i,b,z) || !all_ff(b,z)) return 0; }return 1; }
static int fail(void) { storage_ok=0;return 0; }
static int read_record(unsigned address,uint8_t h[16]) {
    if(!flash_read_safe(address,h,16) || !equal(h,"REC1",4)) return 0;unsigned n=h[4]|((unsigned)h[5]<<8),key=h[6];if(n>MAX_RECORD || key>=KEY_COUNT || h[7]>4 || !le32(h+8) || record_size(n)>4096-(address&4095)) return 0;
    uint8_t b[64];uint32_t crc=crc32_update(0xffffffff,h+4,8);for(unsigned o=0;o<n;o+=64) { unsigned z=n-o;if(z>64) z=64;if(!flash_read_safe(address+16+o,b,z)) return 0;crc=crc32_update(crc,b,z); }return crc==le32(h+12);
}
/* kind: 0 metadata, 1 credential/RP, 2 tombstone, 3 staged import,
 * 4 normalized import already covered by the durable import generation floor. */
static int write_record(unsigned address,unsigned key,unsigned kind,unsigned seq,const void *payload,unsigned n) {
    uint8_t h[16];memset(h,255,16);h[4]=n;h[5]=n>>8;h[6]=key;h[7]=kind;putle32(h+8,seq);uint32_t crc=crc32_update(0xffffffff,h+4,8);crc=crc32_update(crc,payload,n);putle32(h+12,crc);
    if(!flash_write_safe(address+4,h+4,12) || (n && !flash_write_safe(address+16,payload,n)) || !flash_write_safe(address,"REC1",4)) return 0;return read_record(address,h);
}
static void use_record(unsigned key,unsigned kind,unsigned seq,unsigned address,unsigned n) { index_table[key].address=address;index_table[key].sequence=seq;index_table[key].length=n;index_table[key].kind=kind;if(seq>sequence) sequence=seq; }
static int begin_sector(unsigned s,unsigned replaces) {
    if(epoch==0xffffffffu || !flash_erase_safe(base(s)) || !erased(base(s),4096)) return 0;uint8_t h[20];memset(h,255,sizeof(h));putle32(h+4,++epoch);putle32(h+8,replaces);putle32(h+12,1);putle32(h+16,crc32_update(0xffffffff,h+4,12));
    if(!flash_write_safe(base(s)+4,h+4,16)) return 0;sectors[s].epoch=epoch;sectors[s].replaces=replaces;sectors[s].end=SECTOR_HEADER;sectors[s].valid=0;return 1;
}
static int commit_sector(unsigned s) { if(!flash_write_safe(base(s),"SEC1",4)) return 0;uint8_t h[20];if(!flash_read_safe(base(s),h,20) || !equal(h,"SEC1",4) || le32(h+16)!=crc32_update(0xffffffff,h+4,12)) return 0;sectors[s].valid=1;return 1; }
static int live_key(unsigned key) { return index_table[key].address && (key<FIDO_SLOTS || key>=2*FIDO_SLOTS || rp_refs[key-FIDO_SLOTS] || pending_rp==key-FIDO_SLOTS); }
static unsigned sector_live(unsigned s,unsigned exclude) { unsigned total=0;for(unsigned k=0;k<KEY_COUNT;k++) if(k!=exclude && live_key(k) && (index_table[k].address&~4095u)==base(s)) total+=record_size(index_table[k].length);return total; }
unsigned storage_live_bytes(void) { unsigned n=0;for(unsigned k=0;k<KEY_COUNT;k++) if(live_key(k)) n+=record_size(index_table[k].length);return n; }
unsigned storage_free_bytes(void) { unsigned cap=(STORE_SECTORS-1)*(4096-SECTOR_HEADER),used=storage_live_bytes();return used<cap?cap-used:0; }
/* Copy latest records and replacement into an uncommitted spare; publish the
 * sector only when every record is complete. Its header supersedes source epoch
 * even if power loss interrupts the following source erase. */
static int collect(unsigned spare,unsigned source,unsigned key,unsigned kind,const void *payload,unsigned n) {
    if(!begin_sector(spare,sectors[source].epoch)) return fail();uint8_t buffer[MAX_RECORD];unsigned pos=SECTOR_HEADER;
    for(unsigned k=0;k<KEY_COUNT;k++) if(k!=key && live_key(k) && (index_table[k].address&~4095u)==base(source)) {
        Index old=index_table[k];if(!flash_read_safe(old.address+16,buffer,old.length) || !write_record(base(spare)+pos,k,old.kind,old.sequence,buffer,old.length)) { wipe(buffer,sizeof(buffer));return fail(); }pos+=record_size(old.length);platform_poll();
    }
    unsigned new_seq=sequence+1;if((key!=NO_KEY && !write_record(base(spare)+pos,key,kind,new_seq,payload,n)) || !commit_sector(spare)) { wipe(buffer,sizeof(buffer));return fail(); }
    /* Publish RAM indices only after the sector's atomic commit. */
    unsigned at=SECTOR_HEADER;while(at<pos) { uint8_t h[16];if(!read_record(base(spare)+at,h)) return fail();unsigned z=h[4]|((unsigned)h[5]<<8);use_record(h[6],h[7],le32(h+8),base(spare)+at,z);at+=record_size(z); }
    if(key!=NO_KEY) use_record(key,kind,new_seq,base(spare)+pos,n);
    for(unsigned k=0;k<KEY_COUNT;k++) if(index_table[k].address && (index_table[k].address&~4095u)==base(source)) { memset(&index_table[k],0,sizeof(Index));if(k>=FIDO_SLOTS && k<2*FIDO_SLOTS) rp_cache_id[0]=rp_cache_id[1]=NO_KEY; }
    sectors[spare].end=pos+(key!=NO_KEY?record_size(n):0);active_sector=spare;sectors[source].valid=0;wipe(buffer,sizeof(buffer));if(!flash_erase_safe(base(source)) || !erased(base(source),4096)) return fail();return 1;
}
static int append(unsigned key,unsigned kind,const void *payload,unsigned n) {
    storage_full=0;if(!storage_ok || crypto_fault || sequence==0xffffffffu || key>=KEY_COUNT || n>MAX_RECORD) return 0;if(!operation_commit()) return 0;unsigned need=record_size(n);
    if(sectors[active_sector].valid && need<=4096u-sectors[active_sector].end) { unsigned at=base(active_sector)+sectors[active_sector].end;if(!write_record(at,key,kind,sequence+1,payload,n)) return fail();use_record(key,kind,sequence+1,at,n);sectors[active_sector].end+=need;return 1; }
    unsigned free_count=0,spare=NO_KEY;for(unsigned i=0;i<STORE_SECTORS;i++) if(!sectors[i].valid) { free_count++;spare=i; }
    if(!free_count) return fail();
    if(free_count>1) { if(!begin_sector(spare,NO_KEY) || !write_record(base(spare)+SECTOR_HEADER,key,kind,sequence+1,payload,n) || !commit_sector(spare)) return fail();use_record(key,kind,sequence+1,base(spare)+SECTOR_HEADER,n);sectors[spare].end=SECTOR_HEADER+need;active_sector=spare;return 1; }
    /* Periodically move the oldest sector even when it contains cold records.
     * This bounds concentration of repeated PIN/counter writes in two sectors. */
    if(!(epoch&15u)) { unsigned oldest=NO_KEY;for(unsigned i=0;i<STORE_SECTORS;i++) if(sectors[i].valid && (oldest==NO_KEY || sectors[i].epoch<sectors[oldest].epoch)) oldest=i;
        if(oldest!=NO_KEY) { if(!collect(spare,oldest,NO_KEY,0,0,0)) return 0;spare=oldest;if(need<=4096u-sectors[active_sector].end) { unsigned at=base(active_sector)+sectors[active_sector].end;if(!write_record(at,key,kind,sequence+1,payload,n)) return fail();use_record(key,kind,sequence+1,at,n);sectors[active_sector].end+=need;return 1; } }
    }
    unsigned source=NO_KEY,best=4097;for(unsigned step=1;step<=STORE_SECTORS;step++) { unsigned i=(active_sector+step)%STORE_SECTORS;if(!sectors[i].valid) continue;unsigned bytes=sector_live(i,key);if(bytes+need<=4096-SECTOR_HEADER && bytes<best) { best=bytes;source=i; } }
    if(source==NO_KEY) { storage_full=1;return 0; }return collect(spare,source,key,kind,payload,n);
}
static int core_valid(void) { return state.fido_pin_set<=1 && state.fido_retries<=8 && state.always_uv<=1 && state.min_pin>=4 && state.min_pin<=63 && state.pin_len<=63 && state.force_change<=1 && state.metadata_protocol>=1 && state.metadata_protocol<=2 && state.pin_complexity<=1 && state.exportable<=1 && state.min_rp_count<=8 && state.large_len<=LARGE_BLOB_SIZE; }
typedef char core_layout_check[(offsetof(KeyState,min_rp_count)==286 && offsetof(KeyState,sign_counter)==288 && offsetof(KeyState,master_key)==292 && offsetof(KeyState,persistent_tokens)==324 && offsetof(KeyState,device_id)==388 && offsetof(KeyState,store_state)==404 && offsetof(KeyState,pin_complexity)==420)?1:-1];
static void core_encode(uint8_t b[CORE_SIZE]) { memcpy(b,&state,287);b[287]=state.pin_complexity|((state.metadata_protocol-1)<<1)|(state.exportable<<2);putle32(b+288,state.sign_counter);memcpy(b+292,state.master_key,128); }
static int core_decode(void) {
    uint8_t b[CORE_SIZE];if(index_table[KEY_CONFIG].kind || index_table[KEY_CONFIG].length!=CORE_SIZE || !flash_read_safe(index_table[KEY_CONFIG].address+16,b,CORE_SIZE) || b[287]>7) return 0;
    memcpy(&state,b,287);state.pin_complexity=b[287]&1;state.metadata_protocol=1+((b[287]>>1)&1);state.exportable=(b[287]>>2)&1;state.sign_counter=le32(b+288);memcpy(state.master_key,b+292,128);wipe(b,sizeof(b));return 1;
}
static void empty_blob(void) { state.large_len=17; }
static int defaults(void) { wipe(&state,sizeof(state));state.fido_retries=8;state.min_pin=4;state.metadata_protocol=2;empty_blob();return random_bytes(state.serial,8) && random_bytes(state.master_key,32) && random_bytes(state.persistent_tokens,64) && random_bytes(state.device_id,16) && random_bytes(state.store_state,16); }
static int same_payload(unsigned key,const void *data,unsigned n) { Index *e=&index_table[key];if(!e->address || e->length!=n) return 0;uint8_t b[64];const uint8_t *v=data;for(unsigned i=0;i<n;i+=64) { unsigned z=n-i;if(z>64) z=64;if(!flash_read_safe(e->address+16+i,b,z) || !equal(b,v+i,z)) return 0; }return 1; }
int storage_blob_read(unsigned offset,void *out,unsigned n) { return blob_bank<2 && offset<=state.large_len && n<=state.large_len-offset && flash_read_safe(BLOB_BASE+blob_bank*4096+offset,out,n); }
static unsigned blob_target,blob_total,blob_written;
static uint8_t import_blob[40];
static int blob_hash(unsigned bank,unsigned n,uint8_t out[32]) { mbedtls_sha256_context h;uint8_t part[128];mbedtls_sha256_init(&h);int ok=!mbedtls_sha256_starts_ret(&h,0);for(unsigned at=0;ok && at<n;at+=sizeof(part)) { unsigned z=n-at;if(z>sizeof(part)) z=sizeof(part);ok=flash_read_safe(BLOB_BASE+bank*4096+at,part,z) && !mbedtls_sha256_update_ret(&h,part,z);platform_poll(); }if(ok) ok=!mbedtls_sha256_finish_ret(&h,out);mbedtls_sha256_free(&h);wipe(part,sizeof(part));return ok; }
void storage_blob_abort(void) { storage_blob_staging=blob_total=blob_written=0; }
int storage_blob_begin(unsigned total) { storage_blob_abort();if(!storage_ok || total<17 || total>LARGE_BLOB_SIZE) return 0;blob_target=blob_bank==0?1:0;if(!flash_erase_safe(BLOB_BASE+blob_target*4096)) return 0;blob_total=total;storage_blob_staging=1;return 1; }
int storage_blob_write(unsigned offset,const void *p,unsigned n) { if(!storage_blob_staging || offset!=blob_written || n>blob_total-offset || !flash_write_safe(BLOB_BASE+blob_target*4096+offset,p,n)) return 0;blob_written+=n;return 1; }
int storage_blob_finish(void) { uint8_t h[32],tag[16],m[40];if(!storage_blob_staging || blob_written!=blob_total || !blob_hash(blob_target,blob_total-16,h) || !flash_read_safe(BLOB_BASE+blob_target*4096+blob_total-16,tag,16) || !equal(tag,h,16)) { storage_blob_abort();return 0; }if(!blob_hash(blob_target,blob_total,h)) { storage_blob_abort();return 0; }putle32(m,blob_target);putle32(m+4,blob_total);memcpy(m+8,h,32);int ok;if(import_active) { memcpy(import_blob,m,40);ok=1; }else ok=append(KEY_BLOB,0,m,40);if(ok && !import_active) { blob_bank=blob_target;state.large_len=blob_total; }storage_blob_abort();wipe(h,32);wipe(tag,16);wipe(m,40);return ok; }
int storage_blob_reload(void) { Index *e=&index_table[KEY_BLOB];uint8_t m[40],h[32];int pending=index_table[KEY_IMPORT].address && index_table[KEY_IMPORT].length==48 && index_table[KEY_IMPORT].sequence>e->sequence;if(pending) { if(!flash_read_safe(index_table[KEY_IMPORT].address+24,m,40)) return 0;pending=le32(m+4)!=0; }if(!pending && !e->address) { empty_blob();return 1; }if((!pending && (e->kind || e->length!=40 || !flash_read_safe(e->address+16,m,40))) || le32(m)>1 || le32(m+4)<17 || le32(m+4)>LARGE_BLOB_SIZE) return 0;blob_bank=le32(m);state.large_len=le32(m+4);int ok=blob_hash(blob_bank,state.large_len,h) && equal(h,m+8,32);wipe(h,32);wipe(m,40);return ok; }
int storage_commit(void) { if(!storage_ok || crypto_fault || !core_valid()) return 0;uint8_t b[CORE_SIZE];core_encode(b);if(!same_payload(KEY_CONFIG,b,CORE_SIZE) && !append(KEY_CONFIG,0,b,CORE_SIZE)) { wipe(b,sizeof(b));return fail(); }wipe(b,sizeof(b));if(blob_bank<2 || storage_blob_staging) return 1;uint8_t initial[17]={0x80},h[32];hash256(initial,1,h);memcpy(initial+1,h,16);int ok=storage_blob_begin(17) && storage_blob_write(0,initial,17) && storage_blob_finish();wipe(initial,17);wipe(h,32);return ok; }
static const uint8_t *rp_hash(unsigned id) {
    for(unsigned i=0;i<2;i++) if(rp_cache_id[i]==id) { rp_cache_next=i^1;return rp_cache[i]; }
    if(id>=FIDO_SLOTS) { storage_ok=0;return rp_cache[0]; }unsigned i=rp_cache_next;rp_cache_next^=1;uint8_t p[319];Index *r=&index_table[RP_KEY(id)];wipe(rp_cache[i],32);rp_cache_id[i]=NO_KEY;
    if(id>=FIDO_SLOTS || !r->address || r->kind!=1 || r->length<3 || r->length>319 || !flash_read_safe(r->address+16,p,r->length) || !p[0] || p[0]>253 || p[1]>64 || r->length!=2u+p[0]+p[1]) { storage_ok=0;return rp_cache[i]; }
    hash256(p+2,p[0],rp_cache[i]);rp_cache_id[i]=id;wipe(p,sizeof(p));platform_poll();return rp_cache[i];
}
static int refs(void) { memset(rp_refs,0,sizeof(rp_refs));for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_reserved(i)) { uint8_t rp;if(!flash_read_safe(index_table[i].address+16+64,&rp,1) || rp>=FIDO_SLOTS || !index_table[RP_KEY(rp)].address || index_table[RP_KEY(rp)].kind!=1) return 0;rp_refs[rp]++; }return 1; }
int storage_load(void) {
    import_active=committed_first=committed_last=0;wipe(&state,sizeof(state));memset(index_table,0,sizeof(index_table));memset(sectors,0,sizeof(sectors));rp_cache_id[0]=rp_cache_id[1]=NO_KEY;rp_cache_next=storage_blob_staging=0;blob_bank=NO_KEY;memset(rp_refs,0,sizeof(rp_refs));sequence=epoch=active_sector=0;counter_next=counter_limit=0;pending_rp=NO_KEY;storage_ok=storage_full=0;
    unsigned valid=0;for(unsigned i=0;i<STORE_SECTORS;i++) { uint8_t h[20];if(!flash_read_safe(base(i),h,20)) return 0;if(equal(h,"SEC1",4) && le32(h+12)==1 && le32(h+16)==crc32_update(0xffffffff,h+4,12) && le32(h+4)) { sectors[i].valid=1;sectors[i].epoch=le32(h+4);sectors[i].replaces=le32(h+8);if(sectors[i].epoch>epoch) epoch=sectors[i].epoch;valid++; } }
    for(unsigned i=0;i<STORE_SECTORS;i++) if(sectors[i].valid) for(unsigned j=0;j<STORE_SECTORS;j++) if(i!=j && sectors[j].valid && sectors[j].replaces==sectors[i].epoch) { sectors[i].valid=0;break; }
    unsigned newest=0;for(unsigned i=0;i<STORE_SECTORS;i++) if(sectors[i].valid) {
        unsigned pos=SECTOR_HEADER;while(pos+16<=4096) { uint8_t h[16];if(!flash_read_safe(base(i)+pos,h,16)) return 0;if(all_ff(h,16)) break;if(!equal(h,"REC1",4)) { pos=4096;break; }if(!read_record(base(i)+pos,h)) return 0;
            unsigned n=h[4]|((unsigned)h[5]<<8),key=h[6],seq=le32(h+8);Index *e=&index_table[key];if(!e->address || seq>e->sequence || (seq==e->sequence && sectors[i].epoch>sectors[(e->address-STORE_BASE)/4096].epoch)) use_record(key,h[7],seq,base(i)+pos,n);pos+=record_size(n);platform_poll(); }
        sectors[i].end=pos;if(sectors[i].epoch>newest) { newest=sectors[i].epoch;active_sector=i; }
    }
    if(!index_table[KEY_CONFIG].address) {
        if(sequence || valid || !erased(STORE_BASE,STORE_END-STORE_BASE) || !defaults()) return 0;storage_ok=1;sectors[0].valid=0;if(!storage_commit()) return 0;return 1;
    }
    if(index_table[KEY_IMPORT].address) { uint8_t range[8];if(index_table[KEY_IMPORT].length!=48 || !flash_read_safe(index_table[KEY_IMPORT].address+16,range,8)) return 0;committed_first=le32(range);committed_last=le32(range+4); }
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[i].kind==3 && !credential_used(i)) memset(&index_table[i],0,sizeof(Index));
    if(!core_decode()) return 0;
    if(!storage_blob_reload()) return 0;
    if(!core_valid()) return 0;
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[RP_KEY(i)].address && index_table[RP_KEY(i)].kind==1) { uint8_t p[319];unsigned n=index_table[RP_KEY(i)].length;if(n<3 || n>sizeof(p) || !flash_read_safe(index_table[RP_KEY(i)].address+16,p,n) || !p[0] || p[0]>253 || p[1]>64 || n!=2u+p[0]+p[1]) return 0;(void)rp_hash(i); }
    if(!refs() || (!index_table[KEY_BLOB].address && credential_count())) return 0;storage_ok=1;if(!index_table[KEY_BLOB].address && !storage_commit()) return 0;
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i)) { Credential c;if(!credential_read(i,&c)) { wipe(&c,sizeof(c));return fail(); }wipe(&c,sizeof(c));platform_poll(); }return 1;
}
int storage_reset(void) { if(!operation_commit()) return 0;session_reset();storage_ok=0;for(unsigned a=STORE_BASE;a<STORE_END;a+=4096) if(!flash_erase_safe(a)) return 0;return storage_load(); }
int credential_used(unsigned slot) { return slot<FIDO_SLOTS && index_table[slot].address && (index_table[slot].kind==1 || index_table[slot].kind==4 || (index_table[slot].kind==3 && index_table[slot].sequence>=committed_first && index_table[slot].sequence<=committed_last)); }
int credential_reserved(unsigned slot) { return credential_used(slot) || (slot<FIDO_SLOTS && import_active && index_table[slot].kind==3 && index_table[slot].sequence>=import_first); }
unsigned credential_rp_index(unsigned slot) { uint8_t rp;return credential_used(slot) && flash_read_safe(index_table[slot].address+80,&rp,1) && rp<FIDO_SLOTS?rp:FIDO_SLOTS; }
const uint8_t *credential_rp(unsigned slot) { static uint8_t zero[32];unsigned rp=credential_rp_index(slot);return rp<FIDO_SLOTS?rp_hash(rp):zero; }
int credential_id_matches(unsigned slot,const uint8_t id[64]) { uint8_t b[64];return credential_used(slot) && flash_read_safe(index_table[slot].address+16,b,64) && equal(b,id,64); }
unsigned credential_count(void) { unsigned count=0;for(unsigned i=0;i<FIDO_SLOTS;i++) count+=credential_used(i);return count; }
unsigned credential_remaining(void) { unsigned free=FIDO_SLOTS-credential_count(),bytes=storage_free_bytes(),estimate=bytes/record_size(74);return free<estimate?free:estimate; }
unsigned credential_remaining_worst(void) { unsigned free=FIDO_SLOTS-credential_count(),bytes=storage_free_bytes(),estimate=(bytes>684?bytes-684:0)/684;return free<estimate?free:estimate; }
int credential_decode(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c);
static unsigned credential_core(const uint8_t b[73]) { return 73u+b[65]+b[66]+b[67]+(b[68]&127); }
int credential_id_read(const Credential *c,unsigned at,void *out,unsigned n) { unsigned length=c->id_len?c->id_len:64;if(at>length || n>length-at) return 0;if(!c->external) { memcpy(out,c->id+at,n);return 1; }if(!c->source || c->source>FIDO_SLOTS) return 0;Index *e=&index_table[c->source-1];uint8_t b[73];return flash_read_safe(e->address+16,b,73) && flash_read_safe(e->address+16+credential_core(b)+2+at,out,n); }
int credential_match(unsigned slot,const void *id,unsigned n) { if(!credential_used(slot)) return 0;Index *e=&index_table[slot];uint8_t b[73],part[64];if(!flash_read_safe(e->address+16,b,73)) return 0;if(!(b[2]&64)) return n==64 && equal(b,id,64);unsigned pos=credential_core(b);uint8_t len[2];if(!flash_read_safe(e->address+16+pos,len,2) || n!=(unsigned)(len[0]|len[1]<<8)) return 0;for(unsigned at=0;at<n;at+=sizeof(part)) { unsigned z=n-at;if(z>sizeof(part)) z=sizeof(part);if(!flash_read_safe(e->address+18+pos+at,part,z) || !equal(part,(const uint8_t *)id+at,z)) return 0; }return 1; }
static int extra_crypt(int enc,const Credential *c,const void *id,unsigned n,const void *in,void *out,uint8_t tag[16]) { uint8_t key[32],aad[128];hkdf256(state.master_key,"import secret",c->id,64,key);memcpy(aad,c->id,64);memcpy(aad+64,c->rp,32);hash256(id,n,aad+96);int ok=ccm_bytes(enc,key,c->id+4,12,aad,128,in,96,out,tag);wipe(key,32);wipe(aad,128);return ok; }
int credential_read(unsigned slot,Credential *c) {
    if(!credential_used(slot) && !credential_reserved(slot)) return 0;uint8_t b[MAX_RECORD],rpdata[319];Index *e=&index_table[slot];if(e->length<73 || e->length>sizeof(b) || !flash_read_safe(e->address+16,b,e->length)) return 0;
    unsigned rp=b[64],user=b[65],name=b[66],display=b[67],blob=b[68]&127,pos=credential_core(b);if(rp>=FIDO_SLOTS || user>64 || name>64 || display>64 || blob>64 || pos>e->length) return 0;
    Index *r=&index_table[RP_KEY(rp)];if(!r->address || r->kind!=1 || r->length>sizeof(rpdata) || !flash_read_safe(r->address+16,rpdata,r->length)) return 0;
    wipe(c,sizeof(*c));if(!credential_decode(b,64,rp_hash(rp),c) || !c->resident) return 0;c->rp_len=rpdata[0];c->rp_name_len=rpdata[1];memcpy(c->rp_id,rpdata+2,c->rp_len);memcpy(c->rp_name,rpdata+2+c->rp_len,c->rp_name_len);c->created=le32(b+69);if(!c->created) return 0;
    c->user_len=user;c->name_len=name;c->display_len=display;c->blob_len=blob;c->backed_up=b[68]>>7;c->source=slot+1;unsigned z=73;memcpy(c->user,b+z,user);z+=user;memcpy(c->user_name,b+z,name);z+=name;memcpy(c->display_name,b+z,display);z+=display;memcpy(c->blob,b+z,blob);
    int ok=1;if(c->external) { unsigned length=pos+2<=e->length?(unsigned)(b[pos]|b[pos+1]<<8):0;uint8_t secrets[96];ok=length && length<=1023 && e->length>=pos+2+length+113 && extra_crypt(0,c,b+pos+2,length,b+pos+2+length,secrets,b+pos+2+length+96);if(ok) { c->id_len=length;memcpy(c->secret,secrets,64);memcpy(c->large_key,secrets+64,32);unsigned at=pos+2+length+112;c->rp_name_len=b[at];ok=c->rp_name_len<=64 && e->length==at+1+c->rp_name_len;if(ok) memcpy(c->rp_name,b+at+1,c->rp_name_len); }wipe(secrets,96); }else ok=e->length==pos;wipe(b,sizeof(b));wipe(rpdata,sizeof(rpdata));platform_poll();return ok;
}
static int save_credential(unsigned slot,const Credential *c,const void *external,unsigned external_n,unsigned kind) {
    storage_full=0;if(!storage_ok || slot>=FIDO_SLOTS || !c->used || !c->resident || c->user_len>64 || c->name_len>64 || c->display_len>64 || c->blob_len>64 || !c->rp_len || c->rp_len>253 || c->rp_name_len>64 || (c->external && (!external_n || external_n>1023))) return 0;
    uint8_t b[MAX_RECORD];unsigned core=73+c->user_len+c->name_len+c->display_len+c->blob_len,pos=core;
    if(c->external) { b[pos++]=external_n;b[pos++]=external_n>>8;if(external) memcpy(b+pos,external,external_n);else if(!credential_id_read(c,0,b+pos,external_n)) return 0;uint8_t secrets[96];memcpy(secrets,c->secret,64);memcpy(secrets+64,c->large_key,32);int ok=extra_crypt(1,c,b+pos,external_n,secrets,b+pos+external_n,b+pos+external_n+96);wipe(secrets,96);if(!ok) return 0;pos+=external_n+112;b[pos++]=c->rp_name_len;memcpy(b+pos,c->rp_name,c->rp_name_len);pos+=c->rp_name_len; }
    unsigned rp=NO_KEY;for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[RP_KEY(i)].address && index_table[RP_KEY(i)].kind==1 && equal(rp_hash(i),c->rp,32)) { rp=i;break; }
    unsigned old=index_table[slot].address?record_size(index_table[slot].length):0,required=storage_live_bytes()-old+record_size(pos)+(rp==NO_KEY?record_size(2+c->rp_len+c->rp_name_len):0);if(required>(STORE_SECTORS-1)*(4096-SECTOR_HEADER)) { storage_full=1;wipe(b,sizeof(b));return 0; }
    if(rp==NO_KEY) { for(unsigned i=0;i<FIDO_SLOTS;i++) if(!rp_refs[i]) { rp=i;break; }if(rp==NO_KEY) { storage_full=1;wipe(b,sizeof(b));return 0; }uint8_t rpdata[319];rpdata[0]=c->rp_len;rpdata[1]=c->rp_name_len;memcpy(rpdata+2,c->rp_id,c->rp_len);memcpy(rpdata+2+c->rp_len,c->rp_name,c->rp_name_len);pending_rp=rp;if(!append(RP_KEY(rp),1,rpdata,2+c->rp_len+c->rp_name_len)) { pending_rp=NO_KEY;wipe(b,sizeof(b));return 0; }rp_cache_id[0]=rp_cache_id[1]=NO_KEY; }
    pending_rp=rp;memcpy(b,c->id,64);b[64]=rp;b[65]=c->user_len;b[66]=c->name_len;b[67]=c->display_len;b[68]=c->blob_len|(c->backed_up?128:0);putle32(b+69,c->created?c->created:sequence+1);unsigned at=73;memcpy(b+at,c->user,c->user_len);at+=c->user_len;memcpy(b+at,c->user_name,c->name_len);at+=c->name_len;memcpy(b+at,c->display_name,c->display_len);at+=c->display_len;memcpy(b+at,c->blob,c->blob_len);
    int ok=append(slot,kind,b,pos);pending_rp=NO_KEY;wipe(b,sizeof(b));if(ok && !refs()) return fail();return ok;
}
int credential_save(unsigned slot,const Credential *c) { return save_credential(slot,c,0,c->external?c->id_len:0,import_active?3:1); }
int credential_save_external(unsigned slot,const Credential *c,const void *id,unsigned n) { return save_credential(slot,c,id,n,import_active?3:1); }
void storage_import_abort(void) { if(import_active) { import_active=0;for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[i].kind==3 && !credential_used(i)) memset(&index_table[i],0,sizeof(Index));if(!refs()) storage_ok=0; } }
static int credential_generation(unsigned *out) {
    unsigned latest=committed_last;Index *e=&index_table[KEY_GENERATION];if(e->address) { uint8_t b[4];if(e->kind || e->length!=4 || !flash_read_safe(e->address+16,b,4)) return fail();latest=le32(b)>latest?le32(b):latest; }
    /* Normalized imports are covered by committed_last; their copy sequence is not a mutation. */
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[i].address && index_table[i].kind!=4 && (index_table[i].kind!=3 || credential_used(i)) && index_table[i].sequence>latest) latest=index_table[i].sequence;*out=latest;return 1;
}
int storage_import_begin(void) { if(import_active || storage_blob_staging) return 0;unsigned generation;uint8_t b[4];if(!credential_generation(&generation)) return 0;putle32(b,generation);if(!same_payload(KEY_GENERATION,b,4) && !append(KEY_GENERATION,0,b,4)) return 0;wipe(import_blob,40);import_active=1;import_first=sequence+1;return 1; }
int storage_import_finish(void) {
    if(!import_active) return 0;if(index_table[KEY_IMPORT].address && index_table[KEY_IMPORT].sequence>index_table[KEY_BLOB].sequence) { uint8_t m[40];if(!flash_read_safe(index_table[KEY_IMPORT].address+24,m,40) || (le32(m+4) && !append(KEY_BLOB,0,m,40))) return 0; }
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i) && index_table[i].kind==3) { Index *r=&index_table[i];uint8_t b[MAX_RECORD];unsigned n=r->length;int ok=n<=sizeof(b) && flash_read_safe(r->address+16,b,n) && append(i,4,b,n);wipe(b,sizeof(b));if(!ok) return 0; }
    uint8_t range[48];putle32(range,import_first);putle32(range+4,sequence);memcpy(range+8,import_blob,40);if(!append(KEY_IMPORT,0,range,48)) return 0;committed_first=le32(range);committed_last=le32(range+4);import_active=0;return refs() && storage_blob_reload()?1:fail();
}
int credential_delete(unsigned slot) { if(!credential_used(slot)) return 0;if(!append(slot,2,0,0)) return 0;return refs()?1:fail(); }
int credential_counter(uint32_t *counter) { if(counter_next==counter_limit) { uint32_t previous=state.sign_counter;if(previous>0xffffffffu-64) return 0;state.sign_counter=previous+64;if(!storage_commit()) return 0;counter_next=previous;counter_limit=state.sign_counter; }*counter=++counter_next;return 1; }

unsigned credential_created(unsigned slot) { uint8_t b[4];return credential_used(slot) && flash_read_safe(index_table[slot].address+85,b,4)?le32(b):0; }

/* Reconstruct a stable random state from the committed mutation generation.
 * HMAC-DRBG uses a per-reset 384-bit seed and a domain-separated generation;
 * GC preserves sequence numbers, so it does not invalidate a client cache. */
int storage_credential_state(uint8_t out[16]) {
    unsigned latest;if(!credential_generation(&latest)) { wipe(out,16);return 0; }
    struct tc_hmac_prng_struct generator;uint8_t seed[48],context[24]="CTAP credStoreState";memcpy(seed,state.master_key,32);memcpy(seed+32,state.store_state,16);putle32(context+20,latest);int ok=storage_ok && tc_hmac_prng_init(&generator,context,sizeof(context)) && tc_hmac_prng_reseed(&generator,seed,sizeof(seed),0,0) && tc_hmac_prng_generate(out,16,&generator)==1;wipe(&generator,sizeof(generator));wipe(seed,sizeof(seed));wipe(context,sizeof(context));if(!ok) wipe(out,16);return ok;
}
