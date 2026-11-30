/* SPDX-License-Identifier: GPL-3.0-or-later. Bounded Flash journal with sector copy/commit/retire GC. */
#include "key.h"
#ifndef HOST_TEST
#include "flash/flash_mid1160c8.h"
#endif
#define SECTOR_HEADER 20u
#define RECORD_HEADER 16u
#define KEY_CONFIG (2*FIDO_SLOTS)
#define KEY_BLOB (KEY_CONFIG+1)
#define KEY_COUNT (KEY_BLOB+1)
#define CORE_SIZE 388u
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
KeyState state;
int storage_ok,storage_full;
#ifndef HOST_TEST
#ifdef FULL_FLASH_AGENT
#define FLASH_LOW 0u
#define FLASH_HIGH 0x20000u
#else
#ifdef DIAGNOSTIC_ROOT
#define FLASH_LOW 0x1b000u
#define FLASH_HIGH 0x1e000u
#else
#define FLASH_LOW MANIFEST_A
#define FLASH_HIGH 0x1e000u
#endif
#endif
RAM int flash_read_safe(unsigned a,void *p,unsigned n) { if(a>0x20000 || n>0x20000-a) return 0;flash_read_page(a,n,p);return 1; }
#ifdef DIAGNOSTIC_ROOT
unsigned diagnostic_erases,diagnostic_programs;
#endif
RAM int flash_erase_safe(unsigned a) { if(a<FLASH_LOW || a>=FLASH_HIGH || (a&4095)) return 0;unsigned old=flash_read_status_mid1160c8()&FLASH_WRITE_STATUS_BP_MID1160C8;if(a<0x10000 && flash_unlock_mid1160c8()!=1) return 0;
#ifdef DIAGNOSTIC_ROOT
    diagnostic_erases++;
#endif
    flash_erase_sector(a);int ok=flash_lock_mid1160c8(old)==1;wd_clear();return ok; }
RAM int flash_write_safe(unsigned a,const void *p,unsigned n) {
    if(a<FLASH_LOW || a>=FLASH_HIGH || n>FLASH_HIGH-a) return 0;unsigned old=flash_read_status_mid1160c8()&FLASH_WRITE_STATUS_BP_MID1160C8;if(a<0x10000 && flash_unlock_mid1160c8()!=1) return 0;
#ifdef DIAGNOSTIC_ROOT
    diagnostic_programs++;
#endif
    const uint8_t *v=p;uint8_t check[32];int ok=1;while(n && ok) { unsigned z=256-(a&255);if(z>n) z=n;flash_write_page(a,z,(uint8_t *)v);for(unsigned o=0;o<z;o+=32) { unsigned k=z-o;if(k>32) k=32;flash_read_page(a+o,k,check);for(unsigned j=0;j<k;j++) if(check[j]!=v[o+j]) ok=0; }a+=z;v+=z;n-=z;wd_clear(); }
    if(flash_lock_mid1160c8(old)!=1) ok=0;return ok;
}
#endif
static unsigned base(unsigned sector) { return STORE_BASE+4096*sector; }
static unsigned record_size(unsigned n) { return (RECORD_HEADER+n+3)&~3u; }
static int all_ff(const uint8_t *p,unsigned n) { for(unsigned i=0;i<n;i++) if(p[i]!=255) return 0;return 1; }
static int erased(unsigned address,unsigned n) { uint8_t b[64];for(unsigned i=0;i<n;i+=64) { unsigned z=n-i;if(z>64) z=64;if(!flash_read_safe(address+i,b,z) || !all_ff(b,z)) return 0; }return 1; }
static int fail(void) { storage_ok=0;return 0; }
static int read_record(unsigned address,uint8_t h[16]) {
    if(!flash_read_safe(address,h,16) || !equal(h,"REC6",4)) return 0;unsigned n=h[4]|((unsigned)h[5]<<8),key=h[6];if(n>1028 || key>=KEY_COUNT || h[7]>2 || !le32(h+8) || record_size(n)>4096-(address&4095)) return 0;
    uint8_t b[64];uint32_t crc=crc32_update(0xffffffff,h+4,8);for(unsigned o=0;o<n;o+=64) { unsigned z=n-o;if(z>64) z=64;if(!flash_read_safe(address+16+o,b,z)) return 0;crc=crc32_update(crc,b,z); }return crc==le32(h+12);
}
/* kind: 0 config/blob, 1 resident credential/RP, 2 credential tombstone. */
static int write_record(unsigned address,unsigned key,unsigned kind,unsigned seq,const void *payload,unsigned n) {
    uint8_t h[16];memset(h,255,16);h[4]=n;h[5]=n>>8;h[6]=key;h[7]=kind;putle32(h+8,seq);uint32_t crc=crc32_update(0xffffffff,h+4,8);crc=crc32_update(crc,payload,n);putle32(h+12,crc);
    if(!flash_write_safe(address+4,h+4,12) || (n && !flash_write_safe(address+16,payload,n)) || !flash_write_safe(address,"REC6",4)) return 0;return read_record(address,h);
}
static void use_record(unsigned key,unsigned kind,unsigned seq,unsigned address,unsigned n) { index_table[key].address=address;index_table[key].sequence=seq;index_table[key].length=n;index_table[key].kind=kind;if(seq>sequence) sequence=seq; }
static int begin_sector(unsigned s,unsigned replaces) {
    if(epoch==0xffffffffu || !flash_erase_safe(base(s)) || !erased(base(s),4096)) return 0;uint8_t h[20];memset(h,255,sizeof(h));putle32(h+4,++epoch);putle32(h+8,replaces);putle32(h+12,6);putle32(h+16,crc32_update(0xffffffff,h+4,12));
    if(!flash_write_safe(base(s)+4,h+4,16)) return 0;sectors[s].epoch=epoch;sectors[s].replaces=replaces;sectors[s].end=SECTOR_HEADER;sectors[s].valid=0;return 1;
}
static int commit_sector(unsigned s) { if(!flash_write_safe(base(s),"SEC6",4)) return 0;uint8_t h[20];if(!flash_read_safe(base(s),h,20) || !equal(h,"SEC6",4) || le32(h+16)!=crc32_update(0xffffffff,h+4,12)) return 0;sectors[s].valid=1;return 1; }
static int live_key(unsigned key) { return index_table[key].address && (key<FIDO_SLOTS || key>=2*FIDO_SLOTS || rp_refs[key-FIDO_SLOTS] || pending_rp==key-FIDO_SLOTS); }
static unsigned sector_live(unsigned s,unsigned exclude) { unsigned total=0;for(unsigned k=0;k<KEY_COUNT;k++) if(k!=exclude && live_key(k) && (index_table[k].address&~4095u)==base(s)) total+=record_size(index_table[k].length);return total; }
unsigned storage_live_bytes(void) { unsigned n=0;for(unsigned k=0;k<KEY_COUNT;k++) if(live_key(k)) n+=record_size(index_table[k].length);return n; }
unsigned storage_free_bytes(void) { unsigned cap=(STORE_SECTORS-1)*(4096-SECTOR_HEADER),used=storage_live_bytes();return used<cap?cap-used:0; }
/* Copy latest records and replacement into an uncommitted spare; publish the
 * sector only when every record is complete. Its header supersedes source epoch
 * even if power loss interrupts the following source erase. */
static int collect(unsigned spare,unsigned source,unsigned key,unsigned kind,const void *payload,unsigned n) {
    if(!begin_sector(spare,sectors[source].epoch)) return fail();uint8_t buffer[1028];unsigned pos=SECTOR_HEADER;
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
    storage_full=0;if(!storage_ok || crypto_fault || sequence==0xffffffffu || key>=KEY_COUNT || n>1028) return 0;if(!operation_commit()) return 0;unsigned need=record_size(n);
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
static int core_valid(void) { return state.fido_pin_set<=1 && state.fido_retries<=8 && state.always_uv<=1 && state.min_pin>=4 && state.min_pin<=63 && state.pin_len<=63 && state.force_change<=1 && state.min_rp_count<=8 && state.large_len<=LARGE_BLOB_SIZE; }
static void core_encode(uint8_t b[CORE_SIZE]) {
    memcpy(b,state.serial,8);memcpy(b+8,state.fido_pin,16);b[24]=state.fido_pin_set;b[25]=state.fido_retries;b[26]=state.always_uv;b[27]=state.min_pin;b[28]=state.pin_len;b[29]=state.force_change;memcpy(b+30,state.min_rps,256);b[286]=state.min_rp_count;b[287]=0;putle32(b+288,state.sign_counter);memcpy(b+292,state.master_key,32);memcpy(b+324,state.persistent_tokens,64);
}
static int core_decode(void) {
    uint8_t b[CORE_SIZE];if(index_table[KEY_CONFIG].kind || index_table[KEY_CONFIG].length!=CORE_SIZE || !flash_read_safe(index_table[KEY_CONFIG].address+16,b,CORE_SIZE) || b[287]) return 0;
    memcpy(state.serial,b,8);memcpy(state.fido_pin,b+8,16);state.fido_pin_set=b[24];state.fido_retries=b[25];state.always_uv=b[26];state.min_pin=b[27];state.pin_len=b[28];state.force_change=b[29];memcpy(state.min_rps,b+30,256);state.min_rp_count=b[286];state.sign_counter=le32(b+288);memcpy(state.master_key,b+292,32);memcpy(state.persistent_tokens,b+324,64);wipe(b,sizeof(b));return 1;
}
static void empty_blob(void) { uint8_t h[32];state.large_len=17;state.large_blob[0]=0x80;hash256(state.large_blob,1,h);memcpy(state.large_blob+1,h,16);wipe(h,32); }
static int defaults(void) { wipe(&state,sizeof(state));state.fido_retries=8;state.min_pin=4;empty_blob();return random_bytes(state.serial,8) && random_bytes(state.master_key,32) && random_bytes(state.persistent_tokens,64); }
static int same_payload(unsigned key,const void *data,unsigned n) { Index *e=&index_table[key];if(!e->address || e->length!=n) return 0;uint8_t b[64];const uint8_t *v=data;for(unsigned i=0;i<n;i+=64) { unsigned z=n-i;if(z>64) z=64;if(!flash_read_safe(e->address+16+i,b,z) || !equal(b,v+i,z)) return 0; }return 1; }
int storage_blob_read(unsigned offset,void *out,unsigned n) { return blob_bank<2 && offset<=state.large_len && n<=state.large_len-offset && flash_read_safe(BLOB_BASE+blob_bank*4096+offset,out,n); }
int storage_blob_reload(void) {
    Index *e=&index_table[KEY_BLOB];uint8_t m[40],h[32];if(!e->address) { empty_blob();return 1; }if(e->kind || e->length!=40 || !flash_read_safe(e->address+16,m,40) || le32(m)>1 || le32(m+4)<17 || le32(m+4)>LARGE_BLOB_SIZE) return 0;
    blob_bank=le32(m);state.large_len=le32(m+4);if(!flash_read_safe(BLOB_BASE+4096*blob_bank,state.large_blob,state.large_len)) return 0;hash256(state.large_blob,state.large_len,h);int ok=equal(h,m+8,32);wipe(h,32);return ok;
}
int storage_commit(void) {
    if(!storage_ok || crypto_fault || !core_valid()) return 0;uint8_t b[CORE_SIZE];core_encode(b);if(!same_payload(KEY_CONFIG,b,CORE_SIZE) && !append(KEY_CONFIG,0,b,CORE_SIZE)) { wipe(b,sizeof(b));return fail(); }wipe(b,sizeof(b));if(storage_blob_staging) return 1;
    uint8_t m[40],h[32];unsigned next=blob_bank==0?1:0;hash256(state.large_blob,state.large_len,h);putle32(m,blob_bank);putle32(m+4,state.large_len);memcpy(m+8,h,32);if(blob_bank<2 && same_payload(KEY_BLOB,m,40)) return 1;
    if(!flash_erase_safe(BLOB_BASE+next*4096) || !flash_write_safe(BLOB_BASE+next*4096,state.large_blob,state.large_len)) return fail();uint8_t check[64];for(unsigned i=0;i<state.large_len;i+=64) { unsigned n=state.large_len-i;if(n>64) n=64;if(!flash_read_safe(BLOB_BASE+next*4096+i,check,n) || !equal(check,state.large_blob+i,n)) return fail(); }
    putle32(m,next);if(!append(KEY_BLOB,0,m,40)) return fail();blob_bank=next;wipe(m,40);wipe(h,32);return 1;
}
static const uint8_t *rp_hash(unsigned id) {
    for(unsigned i=0;i<2;i++) if(rp_cache_id[i]==id) { rp_cache_next=i^1;return rp_cache[i]; }
    if(id>=FIDO_SLOTS) { storage_ok=0;return rp_cache[0]; }unsigned i=rp_cache_next;rp_cache_next^=1;uint8_t p[319];Index *r=&index_table[RP_KEY(id)];wipe(rp_cache[i],32);rp_cache_id[i]=NO_KEY;
    if(id>=FIDO_SLOTS || !r->address || r->kind!=1 || r->length<3 || r->length>319 || !flash_read_safe(r->address+16,p,r->length) || !p[0] || p[0]>253 || p[1]>64 || r->length!=2u+p[0]+p[1]) { storage_ok=0;return rp_cache[i]; }
    hash256(p+2,p[0],rp_cache[i]);rp_cache_id[i]=id;wipe(p,sizeof(p));platform_poll();return rp_cache[i];
}
static int refs(void) { memset(rp_refs,0,sizeof(rp_refs));for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i)) { uint8_t rp;if(!flash_read_safe(index_table[i].address+16+64,&rp,1) || rp>=FIDO_SLOTS || !index_table[RP_KEY(rp)].address || index_table[RP_KEY(rp)].kind!=1) return 0;rp_refs[rp]++; }return 1; }
int storage_load(void) {
    wipe(&state,sizeof(state));memset(index_table,0,sizeof(index_table));memset(sectors,0,sizeof(sectors));rp_cache_id[0]=rp_cache_id[1]=NO_KEY;rp_cache_next=storage_blob_staging=0;blob_bank=NO_KEY;memset(rp_refs,0,sizeof(rp_refs));sequence=epoch=active_sector=0;counter_next=counter_limit=0;pending_rp=NO_KEY;storage_ok=storage_full=0;
    unsigned valid=0;for(unsigned i=0;i<STORE_SECTORS;i++) { uint8_t h[20];if(!flash_read_safe(base(i),h,20)) return 0;if(equal(h,"SEC6",4) && le32(h+12)==6 && le32(h+16)==crc32_update(0xffffffff,h+4,12) && le32(h+4)) { sectors[i].valid=1;sectors[i].epoch=le32(h+4);sectors[i].replaces=le32(h+8);if(sectors[i].epoch>epoch) epoch=sectors[i].epoch;valid++; } }
    for(unsigned i=0;i<STORE_SECTORS;i++) if(sectors[i].valid) for(unsigned j=0;j<STORE_SECTORS;j++) if(i!=j && sectors[j].valid && sectors[j].replaces==sectors[i].epoch) { sectors[i].valid=0;break; }
    unsigned newest=0;for(unsigned i=0;i<STORE_SECTORS;i++) if(sectors[i].valid) {
        unsigned pos=SECTOR_HEADER;while(pos+16<=4096) { uint8_t h[16];if(!flash_read_safe(base(i)+pos,h,16)) return 0;if(all_ff(h,16)) break;if(!equal(h,"REC6",4)) { pos=4096;break; }if(!read_record(base(i)+pos,h)) return 0;
            unsigned n=h[4]|((unsigned)h[5]<<8),key=h[6],seq=le32(h+8);Index *e=&index_table[key];if(!e->address || seq>e->sequence || (seq==e->sequence && sectors[i].epoch>sectors[(e->address-STORE_BASE)/4096].epoch)) use_record(key,h[7],seq,base(i)+pos,n);pos+=record_size(n);platform_poll(); }
        sectors[i].end=pos;if(sectors[i].epoch>newest) { newest=sectors[i].epoch;active_sector=i; }
    }
    if(!index_table[KEY_CONFIG].address) {
        if(sequence || valid || !erased(STORE_BASE,STORE_END-STORE_BASE) || !defaults()) return 0;storage_ok=1;sectors[0].valid=0;if(!storage_commit()) return 0;return 1;
    }
    if(!core_decode()) return 0;
    if(!storage_blob_reload()) return 0;
    if(!core_valid()) return 0;
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[RP_KEY(i)].address && index_table[RP_KEY(i)].kind==1) { uint8_t p[319];unsigned n=index_table[RP_KEY(i)].length;if(n<3 || n>sizeof(p) || !flash_read_safe(index_table[RP_KEY(i)].address+16,p,n) || !p[0] || p[0]>253 || p[1]>64 || n!=2u+p[0]+p[1]) return 0;(void)rp_hash(i); }
    if(!refs() || (!index_table[KEY_BLOB].address && credential_count())) return 0;storage_ok=1;if(!index_table[KEY_BLOB].address && !storage_commit()) return 0;
    for(unsigned i=0;i<FIDO_SLOTS;i++) if(credential_used(i)) { Credential c;if(!credential_read(i,&c)) { wipe(&c,sizeof(c));return fail(); }wipe(&c,sizeof(c));platform_poll(); }return 1;
}
int storage_reset(void) { if(!operation_commit()) return 0;session_reset();storage_ok=0;for(unsigned a=STORE_BASE;a<STORE_END;a+=4096) if(!flash_erase_safe(a)) return 0;return storage_load(); }
int credential_used(unsigned slot) { return slot<FIDO_SLOTS && index_table[slot].address && index_table[slot].kind==1; }
unsigned credential_rp_index(unsigned slot) { uint8_t rp;return credential_used(slot) && flash_read_safe(index_table[slot].address+80,&rp,1) && rp<FIDO_SLOTS?rp:FIDO_SLOTS; }
const uint8_t *credential_rp(unsigned slot) { static uint8_t zero[32];unsigned rp=credential_rp_index(slot);return rp<FIDO_SLOTS?rp_hash(rp):zero; }
int credential_id_matches(unsigned slot,const uint8_t id[64]) { uint8_t b[64];return credential_used(slot) && flash_read_safe(index_table[slot].address+16,b,64) && equal(b,id,64); }
unsigned credential_count(void) { unsigned count=0;for(unsigned i=0;i<FIDO_SLOTS;i++) count+=credential_used(i);return count; }
unsigned credential_remaining(void) { unsigned free=FIDO_SLOTS-credential_count(),bytes=storage_free_bytes(),estimate=bytes/record_size(74);return free<estimate?free:estimate; }
unsigned credential_remaining_worst(void) { unsigned free=FIDO_SLOTS-credential_count(),bytes=storage_free_bytes(),estimate=(bytes>652?bytes-652:0)/652;return free<estimate?free:estimate; }
int credential_decode(const uint8_t *id,unsigned n,const uint8_t rp[32],Credential *c);
int credential_read(unsigned slot,Credential *c) {
    if(!credential_used(slot)) return 0;uint8_t b[297],rpdata[319];Index *e=&index_table[slot];if(e->length<74 || e->length>sizeof(b) || !flash_read_safe(e->address+16,b,e->length)) return 0;
    unsigned rp=b[64],user=b[65],name=b[66],display=b[67],blob=b[68];if(rp>=FIDO_SLOTS || !user || user>64 || name>64 || display>64 || blob>32 || e->length!=73+user+name+display+blob) return 0;
    Index *r=&index_table[RP_KEY(rp)];if(!r->address || r->kind!=1 || r->length>sizeof(rpdata) || !flash_read_safe(r->address+16,rpdata,r->length)) return 0;
    wipe(c,sizeof(*c));if(!credential_decode(b,64,rp_hash(rp),c) || !c->resident) return 0;c->rp_len=rpdata[0];c->rp_name_len=rpdata[1];memcpy(c->rp_id,rpdata+2,c->rp_len);memcpy(c->rp_name,rpdata+2+c->rp_len,c->rp_name_len);c->created=le32(b+69);if(!c->created) return 0;unsigned pos=73;
    c->user_len=user;c->name_len=name;c->display_len=display;c->blob_len=blob;memcpy(c->user,b+pos,user);pos+=user;memcpy(c->user_name,b+pos,name);pos+=name;memcpy(c->display_name,b+pos,display);pos+=display;memcpy(c->blob,b+pos,blob);wipe(b,sizeof(b));platform_poll();return 1;
}
int credential_save(unsigned slot,const Credential *c) {
    storage_full=0;if(!storage_ok || slot>=FIDO_SLOTS || !c->used || !c->resident || !c->user_len || c->user_len>64 || c->name_len>64 || c->display_len>64 || c->blob_len>32 || !c->rp_len || c->rp_len>253 || c->rp_name_len>64) return 0;
    unsigned rp=NO_KEY;for(unsigned i=0;i<FIDO_SLOTS;i++) if(index_table[RP_KEY(i)].address && index_table[RP_KEY(i)].kind==1 && equal(rp_hash(i),c->rp,32)) { rp=i;break; }
    unsigned new_size=record_size(73+c->user_len+c->name_len+c->display_len+c->blob_len),old_size=index_table[slot].address?record_size(index_table[slot].length):0;
    unsigned rp_size=rp==NO_KEY?record_size(2+c->rp_len+c->rp_name_len):0,blob_size=index_table[KEY_BLOB].address?record_size(index_table[KEY_BLOB].length):0;
    unsigned required=storage_live_bytes()-old_size+new_size+rp_size+(record_size(40)-blob_size);
    if(required>(STORE_SECTORS-1)*(4096-SECTOR_HEADER)) { storage_full=1;return 0; }
    if(rp==NO_KEY) { for(unsigned i=0;i<FIDO_SLOTS;i++) if(!rp_refs[i]) { rp=i;break; }if(rp==NO_KEY) { storage_full=1;return 0; }uint8_t b[319];b[0]=c->rp_len;b[1]=c->rp_name_len;memcpy(b+2,c->rp_id,c->rp_len);memcpy(b+2+c->rp_len,c->rp_name,c->rp_name_len);pending_rp=rp;if(!append(RP_KEY(rp),1,b,2+c->rp_len+c->rp_name_len)) { pending_rp=NO_KEY;return 0; }rp_cache_id[0]=rp_cache_id[1]=NO_KEY; }
    pending_rp=rp;uint8_t b[297];memcpy(b,c->id,64);b[64]=rp;b[65]=c->user_len;b[66]=c->name_len;b[67]=c->display_len;b[68]=c->blob_len;putle32(b+69,c->created?c->created:sequence+1);unsigned pos=73;memcpy(b+pos,c->user,c->user_len);pos+=c->user_len;memcpy(b+pos,c->user_name,c->name_len);pos+=c->name_len;memcpy(b+pos,c->display_name,c->display_len);pos+=c->display_len;memcpy(b+pos,c->blob,c->blob_len);pos+=c->blob_len;
    int ok=append(slot,1,b,pos);pending_rp=NO_KEY;wipe(b,sizeof(b));if(ok && !refs()) return fail();return ok;
}
int credential_delete(unsigned slot) { if(!credential_used(slot)) return 0;if(!append(slot,2,0,0)) return 0;return refs()?1:fail(); }
int credential_counter(uint32_t *counter) { if(counter_next==counter_limit) { uint32_t previous=state.sign_counter;if(previous>0xffffffffu-64) return 0;state.sign_counter=previous+64;if(!storage_commit()) return 0;counter_next=previous;counter_limit=state.sign_counter; }*counter=++counter_next;return 1; }

unsigned credential_created(unsigned slot) { uint8_t b[4];return credential_used(slot) && flash_read_safe(index_table[slot].address+85,b,4)?le32(b):0; }
