/* SOURCE ONLY / UNCOMPILED / UNRUN / UNREGISTERED. R28 range-only port.
 * Diagnostic range seal, no parser/certificate. ANY seal ROI_IO quarantines.
 * Preserve the inherited startup witness/ACK and external process containment.
 * Link ROI, cache observer and swap check as SEPARATE non-LTO objects; required
 * wrappers and exact source pins are in R28-roi-range-port-popper-20261028-r1.
 * Every positive cache observation delegates to the real helper/kernel. A
 * missing/denied cachestat fails the positive; no synthetic COMPLETE or skip.
 * COMPLETE is a momentary cache count, not continuous residency or admission
 * proof. Owned, fully written tiny memfd, no concurrent writer and no swap
 * remain prerequisites. No sanitizer or hardware coverage is claimed.
 * Linux x86_64 LP64, _FILE_OFFSET_BITS=64, GNU90. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <poll.h>
#include <time.h>
#include <openssl/evp.h>
#include <zlib.h>
#include "ram_owned_input.h"
#include "ram_cache_observer.h"
#include "ram_swap_check.h"
#define MAX_FIXTURE ((size_t)131072)
#define DEFAULT_CAP ((size_t)2097152)
#define EXTRA_CRYPTO ((size_t)131072)
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"range harness line %d: %s\n",__LINE__,#x); exit(2); } } while (0)
#define ROI_STARTUP_REQUIRE REQUIRE
#include "ram_owned_startup.h"
#undef ROI_STARTUP_REQUIRE
enum fault_kind { F_NONE, F_CTX1, F_CTX2, F_CTX3, F_MD5,
    F_CACHE, F_SHORT, F_EINTR, F_EIO, F_EOF, F_WITNESS,
    F_FINAL, F_BUSY, F_UNLOCK, F_SHA1 };
struct fixture {
    struct roi_input *input;
    struct roi_pin *pin;
    unsigned char original[MAX_FIXTURE];
    size_t bytes, page;
    int fd_number, status_flags, descriptor_flags;
    struct stat admitted_stat;
    unsigned char root_sha[32];
};
static struct {
    int active, watched_fd, owned_closes, fault_hits;
    enum fault_kind fault;
    size_t page_size, root_pages, cache_calls, real_cache_calls, reads;
    size_t ctxs, finals, updates, crc_updates, trylocks;
    uint64_t root_bytes;
    int cache_complete;
    unsigned unlock_calls;
    pthread_barrier_t ready, release;
} observer;
static unsigned completed;
static void reset_observer(int fd)
{
    memset(&observer,0,sizeof(observer));observer.watched_fd=fd;
}
/* Scope is one range call, not admission (which queries a reopened verifier).
 * Outside that scope delegate unchanged. Inside, even the negative refusal
 * first obtains a real COMPLETE result, then changes ONLY its failure status.
 * That injected refusal never authorizes a payload read/hash. */
enum cli_ram_cache_status __real_cli_ram_cache_observe(int fd,uint64_t bytes,
                                                       struct cli_ram_cache_result *out);
enum cli_ram_cache_status __wrap_cli_ram_cache_observe(int fd,uint64_t bytes,
                                                       struct cli_ram_cache_result *out)
{
    enum cli_ram_cache_status ret;
    if (!observer.active) return __real_cli_ram_cache_observe(fd,bytes,out);
    REQUIRE(fd==observer.watched_fd && bytes==observer.root_bytes && out);
    REQUIRE(++observer.cache_calls==1);
    ++observer.real_cache_calls;
    ret=__real_cli_ram_cache_observe(fd,bytes,out);
    if (ret==CLI_RAM_CACHE_COMPLETE) {
        REQUIRE(out->status==ret && out->query_called==1 && out->os_errno==0 &&
            out->expected_bytes==observer.root_bytes && out->page_size==observer.page_size &&
            out->expected_pages==observer.root_pages && out->nr_cache==observer.root_pages &&
            out->nr_evicted==0 && out->nr_recently_evicted==0 && out->nr_writeback==0 &&
            out->nr_dirty<=out->nr_cache);
    }
    if (observer.fault==F_CACHE) {
        REQUIRE(ret==CLI_RAM_CACHE_COMPLETE && observer.fault_hits==0);
        ++observer.fault_hits;out->status=CLI_RAM_CACHE_QUERY_FAILED;out->os_errno=EIO;
        return out->status; /* Negative API result, not an actual syscall error. */
    }
    observer.cache_complete=(ret==CLI_RAM_CACHE_COMPLETE);
    return ret;
}
static void require_cache_before_payload(void)
{
    REQUIRE(observer.cache_complete && observer.cache_calls==1 && observer.real_cache_calls==1);
}
typedef ssize_t (*read_fn)(int,void *,size_t,off_t);
ssize_t __real_pread(int fd,void *buf,size_t count,off_t at);
ssize_t __real_pread64(int fd,void *buf,size_t count,off_t at);
static ssize_t delegated_read(read_fn real_read,int fd,void *buf,size_t count,off_t at)
{
    ssize_t ret;
    if (!observer.active) return real_read(fd,buf,count,at);
    REQUIRE(fd==observer.watched_fd);require_cache_before_payload();
    ++observer.reads;
    if (observer.fault==F_EINTR && !observer.fault_hits) {
        ++observer.fault_hits;errno=EINTR;return -1;
    }
    if (observer.fault==F_SHORT && count>7) { count=7;++observer.fault_hits; }
    ret=real_read(fd,buf,count,at);
    if (!observer.fault_hits && observer.fault==F_EIO) {
        ++observer.fault_hits;errno=EIO;return -1;
    }
    if (!observer.fault_hits && observer.fault==F_EOF) { ++observer.fault_hits;return 0; }
    if (!observer.fault_hits && observer.fault==F_WITNESS && ret>0) {
        ((unsigned char *)buf)[0]^=1; ++observer.fault_hits;
    }
    return ret;
}
ssize_t __wrap_pread(int fd,void *buf,size_t count,off_t at)
{ return delegated_read(__real_pread,fd,buf,count,at); }
ssize_t __wrap_pread64(int fd,void *buf,size_t count,off_t at)
{ return delegated_read(__real_pread64,fd,buf,count,at); }
int __real_EVP_DigestUpdate(EVP_MD_CTX *ctx,const void *data,size_t length);
int __wrap_EVP_DigestUpdate(EVP_MD_CTX *ctx,const void *data,size_t length)
{
    if (observer.active && length) {
        require_cache_before_payload();++observer.updates;
    }
    return __real_EVP_DigestUpdate(ctx,data,length);
}
uLong __real_crc32(uLong crc,const Bytef *data,uInt length);
uLong __wrap_crc32(uLong crc,const Bytef *data,uInt length)
{
    if (observer.active && data && length) {
        require_cache_before_payload();++observer.crc_updates;
    }
    return __real_crc32(crc,data,length);
}
EVP_MD_CTX *__real_EVP_MD_CTX_new(void);
EVP_MD_CTX *__wrap_EVP_MD_CTX_new(void)
{
    if (observer.active) {
        ++observer.ctxs;
        if ((observer.fault==F_CTX1 && observer.ctxs==1) ||
            (observer.fault==F_CTX2 && observer.ctxs==2) ||
            (observer.fault==F_CTX3 && observer.ctxs==3)) {
            ++observer.fault_hits;return NULL;
        }
    }
    return __real_EVP_MD_CTX_new();
}
const EVP_MD *__real_EVP_md5(void);
const EVP_MD *__wrap_EVP_md5(void)
{
    if (observer.active && observer.fault==F_MD5) { ++observer.fault_hits;return NULL; }
    return __real_EVP_md5();
}
int __real_EVP_DigestFinal_ex(EVP_MD_CTX *ctx,unsigned char *md,unsigned int *len);
int __wrap_EVP_DigestFinal_ex(EVP_MD_CTX *ctx,unsigned char *md,unsigned int *len)
{
    if (observer.active) {
        ++observer.finals;
        /* All selected cases use the WHOLE fixture for this fault. One
         * witness Final per root page precedes the optional MD5 Final. */
        if (observer.fault==F_FINAL && observer.finals==observer.root_pages+1) {
            ++observer.fault_hits;return 0;
        }
    }
    return __real_EVP_DigestFinal_ex(ctx,md,len);
}
const EVP_MD *__real_EVP_sha1(void);
const EVP_MD *__wrap_EVP_sha1(void)
{
    if (observer.active && observer.fault==F_SHA1) { ++observer.fault_hits;return NULL; }
    return __real_EVP_sha1();
}
int __real_pthread_mutex_unlock(pthread_mutex_t *mutex);
int __wrap_pthread_mutex_unlock(pthread_mutex_t *mutex)
{
    int ret=__real_pthread_mutex_unlock(mutex);
    if (observer.active && observer.fault==F_UNLOCK) {
        ++observer.unlock_calls;
        REQUIRE(ret==0 && observer.unlock_calls==1);
        ++observer.fault_hits;return EPERM; /* negative injected result AFTER real unlock */
    }
    return ret;
}
static void *holder(void *argument)
{
    pthread_mutex_t *mutex=(pthread_mutex_t *)argument;
    int ret;
    REQUIRE(pthread_mutex_lock(mutex)==0);
    ret=pthread_barrier_wait(&observer.ready);REQUIRE(ret==0 || ret==PTHREAD_BARRIER_SERIAL_THREAD);
    ret=pthread_barrier_wait(&observer.release);REQUIRE(ret==0 || ret==PTHREAD_BARRIER_SERIAL_THREAD);
    REQUIRE(pthread_mutex_unlock(mutex)==0);return NULL;
}
int __real_pthread_mutex_trylock(pthread_mutex_t *mutex);
int __wrap_pthread_mutex_trylock(pthread_mutex_t *mutex)
{
    pthread_t thread;
    int ret,barrier;
    if (!observer.active || observer.fault!=F_BUSY) return __real_pthread_mutex_trylock(mutex);
    ++observer.trylocks;
    REQUIRE(pthread_barrier_init(&observer.ready,NULL,2)==0);
    REQUIRE(pthread_barrier_init(&observer.release,NULL,2)==0);
    REQUIRE(pthread_create(&thread,NULL,holder,mutex)==0);
    barrier=pthread_barrier_wait(&observer.ready);REQUIRE(barrier==0 || barrier==PTHREAD_BARRIER_SERIAL_THREAD);
    ret=__real_pthread_mutex_trylock(mutex);REQUIRE(ret==EBUSY);++observer.fault_hits;
    barrier=pthread_barrier_wait(&observer.release);REQUIRE(barrier==0 || barrier==PTHREAD_BARRIER_SERIAL_THREAD);
    REQUIRE(pthread_join(thread,NULL)==0);
    REQUIRE(pthread_barrier_destroy(&observer.ready)==0 && pthread_barrier_destroy(&observer.release)==0);
    return ret;
}
int __real_close(int fd);
int __wrap_close(int fd)
{
    if (fd==observer.watched_fd) ++observer.owned_closes;
    return __real_close(fd);
}
static struct roi_stats stats(struct fixture *f)
{
    struct roi_stats result;
    memset(&result,0,sizeof(result));REQUIRE(roi_get_stats(f->input,&result)==ROI_OK);return result;
}
static void unchanged(struct roi_stats before,struct roi_stats after,int poison)
{
    REQUIRE(before.bytes==after.bytes && before.retired_bytes==after.retired_bytes &&
        before.released_backing_bytes==after.released_backing_bytes && before.epoch==after.epoch &&
        before.metadata_bytes==after.metadata_bytes && before.pin_count==after.pin_count &&
        before.page_size==after.page_size && after.poisoned==poison);
}
static void digest(const unsigned char *bytes,size_t length,const EVP_MD *method,
                   unsigned char *out,unsigned int expected)
{
    unsigned int actual=0;
    REQUIRE(method && EVP_Digest(bytes,length,out,&actual,method,NULL)==1 && actual==expected);
}
/* Independent tableless ZIP CRC oracle over ORIGINAL BYTE ARRAY, not zlib
 * or an ROI result. Bounded to128KiB fixture; no large model computation. */
static uint32_t independent_crc(const unsigned char *bytes,size_t length)
{
    uint32_t value=UINT32_C(0xffffffff);
    size_t i;
    unsigned bit;
    for (i=0;i<length;++i) {
        value^=bytes[i];
        for (bit=0;bit<8;++bit) value=(value>>1)^((value&1) ? UINT32_C(0xedb88320) : 0);
    }
    return value^UINT32_C(0xffffffff);
}
static void fixture_open(struct fixture *f,size_t cap)
{
    int fd;
    long page=sysconf(_SC_PAGESIZE);
    size_t at=0,i;
    ssize_t got;
    REQUIRE(page>=512 && page%512==0 && (uint64_t)page<=(MAX_FIXTURE-37)/4);
    memset(f,0,sizeof(*f));f->page=(size_t)page;f->bytes=4*f->page+37;
    for (i=0;i<f->bytes;++i) f->original[i]=(unsigned char)((i*37U+i/251U+19U)&255U);
    digest(f->original,f->bytes,EVP_sha256(),f->root_sha,32);
    fd=memfd_create("roi-range-diagnostic",MFD_CLOEXEC);REQUIRE(fd>=0 && fchmod(fd,0600)==0);
    f->fd_number=fd;reset_observer(fd);
    while (at<f->bytes) {
        got=write(fd,f->original+at,f->bytes-at);
        if (got<0 && errno==EINTR) continue;
        REQUIRE(got>0);at+=(size_t)got;
    }
    REQUIRE(fstat(fd,&f->admitted_stat)==0 && f->admitted_stat.st_nlink==0);
    REQUIRE(lseek(fd,17,SEEK_SET)==17);
    REQUIRE(roi_take_fd(&fd,f->bytes,f->root_sha,cap,&f->input)==ROI_OK && fd==-1);
    REQUIRE(lseek(f->fd_number,0,SEEK_CUR)==17 && observer.owned_closes==0);
    f->status_flags=fcntl(f->fd_number,F_GETFL);f->descriptor_flags=fcntl(f->fd_number,F_GETFD);
    REQUIRE(f->status_flags>=0 && f->descriptor_flags>=0);
    REQUIRE(roi_pin_acquire(f->input,&f->pin)==ROI_OK && f->pin);
}
static void fixture_close(struct fixture *f,int poisoned)
{
    struct roi_stats before=stats(f);
    REQUIRE(before.poisoned==poisoned);
    if (f->pin) REQUIRE(roi_pin_release(&f->pin)==ROI_OK && !f->pin);
    if (!poisoned) REQUIRE(roi_verify_remaining(f->input)==ROI_OK);
    REQUIRE(roi_close(&f->input)==ROI_OK && !f->input && observer.owned_closes==1);
    errno=0;REQUIRE(fcntl(f->fd_number,F_GETFD)==-1 && errno==EBADF);
}
static enum roi_status seal(struct fixture *f,uint64_t epoch,uint64_t offset,uint64_t bytes,
                            enum fault_kind fault,struct roi_verified_range_digest *out)
{
    enum roi_status ret;
    observer.active=1;observer.fault=fault;observer.fault_hits=0;
    observer.cache_calls=observer.real_cache_calls=observer.reads=0;
    observer.ctxs=observer.finals=observer.updates=observer.crc_updates=observer.trylocks=0;
    observer.cache_complete=0;observer.unlock_calls=0;observer.root_bytes=f->bytes;
    /* Whole backing extent, even for a one-byte or cross-page subrange. */
    observer.page_size=f->page;observer.root_pages=(f->bytes+f->page-1)/f->page;
    ret=roi_seal_verified_range(f->input,epoch,offset,bytes,out);
    observer.active=0;
    if (ret==ROI_IO) return ret; /* FATAL: no fd/owner access after range-seal IO. */
    REQUIRE(lseek(f->fd_number,0,SEEK_CUR)==17 && observer.owned_closes==0 &&
        fcntl(f->fd_number,F_GETFL)==f->status_flags && fcntl(f->fd_number,F_GETFD)==f->descriptor_flags);
    return ret;
}
static void oracle(struct fixture *f,uint64_t offset,uint64_t bytes,struct roi_verified_range_digest *out)
{
    memset(out,0,sizeof(*out));out->root_bytes=f->bytes;out->offset=offset;out->bytes=bytes;
    out->root_device=(uint64_t)f->admitted_stat.st_dev;out->root_inode=(uint64_t)f->admitted_stat.st_ino;
    memcpy(out->root_admission_sha256,f->root_sha,32);
    digest(f->original+(size_t)offset,(size_t)bytes,EVP_md5(),out->md5,16);
    digest(f->original+(size_t)offset,(size_t)bytes,EVP_sha1(),out->sha1,20);
    digest(f->original+(size_t)offset,(size_t)bytes,EVP_sha256(),out->sha256,32);
    out->crc32=independent_crc(f->original+(size_t)offset,(size_t)bytes);out->format=ROI_VERIFIED_RANGE_FORMAT;
}
static int same_receipt(const struct roi_verified_range_digest *a,const struct roi_verified_range_digest *b)
{
    return a->root_bytes==b->root_bytes && a->offset==b->offset && a->bytes==b->bytes &&
        a->root_device==b->root_device && a->root_inode==b->root_inode && a->root_epoch==b->root_epoch &&
        a->crc32==b->crc32 && a->format==b->format &&
        memcmp(a->root_admission_sha256,b->root_admission_sha256,32)==0 &&
        memcmp(a->md5,b->md5,16)==0 && memcmp(a->sha1,b->sha1,20)==0 && memcmp(a->sha256,b->sha256,32)==0;
}
static void record(const char *name,enum roi_status ret)
{
    REQUIRE(printf("{\"case\":\"%s\",\"ordinal\":%u,\"ROI_status\":%d,\"cache_calls\":%lu,\"real_cache_calls\":%lu,\"pread_calls\":%lu,\"digest_updates\":%lu,\"crc_updates\":%lu,\"fault_hits\":%d,\"scope\":\"diagnostic-only\",\"qualification\":false}\n",
        name,completed+1,(int)ret,(unsigned long)observer.cache_calls,(unsigned long)observer.real_cache_calls,
        (unsigned long)observer.reads,(unsigned long)observer.updates,(unsigned long)observer.crc_updates,observer.fault_hits)>0);
    ++completed;
}
static void positive(const char *name,int shape,enum fault_kind fault)
{
    struct fixture f;
    struct roi_verified_range_digest actual,wanted;
    struct roi_stats before;
    uint64_t start,bytes;
    enum roi_status ret;
    size_t page;
    fixture_open(&f,DEFAULT_CAP);
    start=shape==0 ? 0 : shape==1 ? f.page-3 : shape==2 ? f.bytes-9 : 7;
    bytes=shape==0 ? f.bytes : shape==1 ? 11 : shape==2 ? 9 : 1;
    oracle(&f,start,bytes,&wanted);before=stats(&f);memset(&actual,0xa5,sizeof(actual));
    ret=seal(&f,0,start,bytes,fault,&actual);REQUIRE(ret==ROI_OK && same_receipt(&wanted,&actual));
    unchanged(before,stats(&f),0);require_cache_before_payload();
    REQUIRE(observer.reads>0 && observer.updates>0 && observer.crc_updates>0 && observer.ctxs==3 && observer.finals>0);
    if (fault==F_SHORT) REQUIRE(observer.fault_hits>0);
    if (fault==F_EINTR) REQUIRE(observer.fault_hits==1);
    record(name,ret);
    /* Actual refusal verifies seal did not create complete-copy authority. No
     * page is punched. Full-root positive covers every complete fixture page. */
    REQUIRE(roi_pin_release(&f.pin)==ROI_OK && !f.pin);
    for (page=0;page<f.bytes/f.page;++page)
        REQUIRE(roi_retire_after_final_use(f.input,page*f.page,f.page,0)==ROI_INVALID);
    fixture_close(&f,0);
}
static void failure(const char *name,enum fault_kind fault,enum roi_status expected,int poison)
{
    struct fixture f;
    struct roi_verified_range_digest actual,sentinel;
    struct roi_stats before;
    enum roi_status ret;
    fixture_open(&f,DEFAULT_CAP);memset(&sentinel,0xa5,sizeof(sentinel));memcpy(&actual,&sentinel,sizeof(actual));before=stats(&f);
    ret=seal(&f,0,0,f.bytes,fault,&actual);
    REQUIRE(ret==expected && memcmp(&actual,&sentinel,sizeof(actual))==0);
    unchanged(before,stats(&f),poison);REQUIRE(observer.fault_hits==1);
    if (fault==F_BUSY) REQUIRE(observer.cache_calls==0 && observer.trylocks==1);
    else REQUIRE(observer.cache_calls==1 && observer.real_cache_calls==1);
    if (fault==F_CACHE) REQUIRE(!observer.cache_complete);
    if (fault==F_BUSY || fault==F_CACHE || fault==F_CTX1 || fault==F_CTX2 || fault==F_CTX3 || fault==F_MD5 || fault==F_SHA1)
        REQUIRE(observer.reads==0 && observer.updates==0 && observer.crc_updates==0);
    record(name,ret);fixture_close(&f,poison);
}
static void invalid_cases(void)
{
    struct fixture f;
    struct roi_verified_range_digest out,sentinel;
    struct roi_stats before;
    struct roi_pin *second=NULL;
    uint64_t offsets[4],lengths[4];
    unsigned i;
    fixture_open(&f,DEFAULT_CAP);memset(&sentinel,0x5a,sizeof(sentinel));before=stats(&f);
    offsets[0]=0;lengths[0]=0;offsets[1]=f.bytes+1;lengths[1]=1;
    offsets[2]=UINT64_MAX;lengths[2]=2;offsets[3]=1;lengths[3]=UINT64_MAX;
    for (i=0;i<4;++i) {
        memcpy(&out,&sentinel,sizeof(out));REQUIRE(seal(&f,0,offsets[i],lengths[i],F_NONE,&out)==ROI_INVALID);
        REQUIRE(memcmp(&out,&sentinel,sizeof(out))==0);unchanged(before,stats(&f),0);record("invalid-range",ROI_INVALID);
    }
    memcpy(&out,&sentinel,sizeof(out));REQUIRE(seal(&f,1,0,1,F_NONE,&out)==ROI_INVALID && memcmp(&out,&sentinel,sizeof(out))==0);
    REQUIRE(roi_seal_verified_range(NULL,0,0,1,&out)==ROI_INVALID && memcmp(&out,&sentinel,sizeof(out))==0);
    REQUIRE(roi_seal_verified_range(f.input,0,0,1,NULL)==ROI_INVALID);unchanged(before,stats(&f),0);record("invalid-null-epoch",ROI_INVALID);
    REQUIRE(roi_pin_release(&f.pin)==ROI_OK);before=stats(&f);memcpy(&out,&sentinel,sizeof(out));
    REQUIRE(seal(&f,0,0,1,F_NONE,&out)==ROI_BUSY && memcmp(&out,&sentinel,sizeof(out))==0);unchanged(before,stats(&f),0);record("zero-pins",ROI_BUSY);
    REQUIRE(roi_pin_acquire(f.input,&f.pin)==ROI_OK && roi_pin_acquire(f.input,&second)==ROI_OK);
    before=stats(&f);memcpy(&out,&sentinel,sizeof(out));REQUIRE(seal(&f,0,0,1,F_NONE,&out)==ROI_BUSY && memcmp(&out,&sentinel,sizeof(out))==0);
    unchanged(before,stats(&f),0);record("two-pins",ROI_BUSY);REQUIRE(roi_pin_release(&second)==ROI_OK);fixture_close(&f,0);
}
static void cap_cases(void)
{
    struct fixture f;
    struct roi_stats before;
    struct roi_verified_range_digest out,sentinel,wanted;
    size_t cap;
    fixture_open(&f,DEFAULT_CAP);before=stats(&f);
    cap=(size_t)before.metadata_bytes+EXTRA_CRYPTO;fixture_close(&f,0);
    fixture_open(&f,cap-1);before=stats(&f);memset(&sentinel,0xcc,sizeof(sentinel));memcpy(&out,&sentinel,sizeof(out));
    REQUIRE(seal(&f,0,0,f.bytes,F_NONE,&out)==ROI_RESOURCE && memcmp(&out,&sentinel,sizeof(out))==0);
    REQUIRE(observer.cache_calls==0 && observer.reads==0 && observer.updates==0 && observer.crc_updates==0);
    unchanged(before,stats(&f),0);record("cap-minus-one",ROI_RESOURCE);fixture_close(&f,0);
    fixture_open(&f,cap);oracle(&f,0,f.bytes,&wanted);before=stats(&f);
    REQUIRE(seal(&f,0,0,f.bytes,F_NONE,&out)==ROI_OK && same_receipt(&out,&wanted));
    unchanged(before,stats(&f),0);require_cache_before_payload();
    REQUIRE(observer.reads>0 && observer.updates>0 && observer.crc_updates>0);
    record("exact-cap",ROI_OK);fixture_close(&f,0);
}
static void mutation_case(void)
{
    struct fixture f;
    struct roi_verified_range_digest out,sentinel;
    struct roi_stats before;
    unsigned char changed;
    fixture_open(&f,DEFAULT_CAP);before=stats(&f);changed=(unsigned char)(f.original[0]^1);
    /* Deliberate negative violation of exclusive-writer contract; saved integer
     * names same owned descriptor, not a dup/new fd. Never used in positives. */
    REQUIRE(pwrite(f.fd_number,&changed,1,0)==1);memset(&sentinel,0xaa,sizeof(sentinel));memcpy(&out,&sentinel,sizeof(out));
    REQUIRE(seal(&f,0,0,f.bytes,F_NONE,&out)==ROI_INTEGRITY && memcmp(&out,&sentinel,sizeof(out))==0);
    unchanged(before,stats(&f),1);REQUIRE(observer.cache_calls<=1);record("actual-negative-source-mutation",ROI_INTEGRITY);fixture_close(&f,1);
}
static void retired_case(void)
{
    struct fixture f;
    struct roi_verified_range_digest out,sentinel;
    struct roi_stats before;
    unsigned char copied[MAX_FIXTURE];
    fixture_open(&f,DEFAULT_CAP);REQUIRE(roi_read_copy(f.input,0,copied,f.page)==ROI_OK);
    REQUIRE(roi_pin_release(&f.pin)==ROI_OK && roi_retire_after_final_use(f.input,0,f.page,0)==ROI_OK);
    before=stats(&f);memset(&sentinel,0xf1,sizeof(sentinel));memcpy(&out,&sentinel,sizeof(out));
    REQUIRE(seal(&f,0,f.page,1,F_NONE,&out)==ROI_RETIRED && memcmp(&out,&sentinel,sizeof(out))==0);
    unchanged(before,stats(&f),0);
    REQUIRE(observer.cache_calls==0 && observer.reads==0 && observer.updates==0 && observer.crc_updates==0);
    record("retired-unrelated-page-refusal",ROI_RETIRED);fixture_close(&f,0);
}
static int no_swap(void)
{
    struct cli_ram_swap_result observed;
    return cli_ram_swap_check(&observed);
}
static int quarantine_case(enum fault_kind fault,const char *name)
{
    struct fixture f;
    struct roi_verified_range_digest out,sentinel;
    enum roi_status ret;
    fixture_open(&f,DEFAULT_CAP);memset(&sentinel,0x4b,sizeof(sentinel));memcpy(&out,&sentinel,sizeof(out));
    ret=seal(&f,0,0,f.bytes,fault,&out);
    /* Inspect ONLY caller-owned output and test wrapper counters. Absolutely
     * no stats/poison/health/unpin/close/read/retry access to ROI or backing fd. */
    REQUIRE(ret==ROI_IO && memcmp(&out,&sentinel,sizeof(out))==0 && observer.fault_hits==1);
    REQUIRE(observer.owned_closes==0);
    require_cache_before_payload();REQUIRE(observer.reads>0);
    if (fault==F_UNLOCK) REQUIRE(observer.unlock_calls==1);
    REQUIRE(printf("{\"case\":\"%s\",\"status\":\"EXPECTED_INCOMPLETE_NOT_QUALIFIED\",\"ROI_status\":%d,\"owner_quarantined\":true,\"poison_not_inspected\":true,\"subsequent_ROI_calls\":0,\"leak_cleanup_claimed\":false}\n",name,(int)ret)>0);
    REQUIRE(fflush(stdout)==0);
    /* Intentionally retained owner/pin until isolated process exit. No cleanup
     * success or sanitizer coverage is claimed. Return86 is not a pass. */
    return 86;
}

int main(int argc,char **argv)
{
    roi_test_startup_barrier();
    /* Caller owns cancellation discipline for ROI and shared stdio resources.
     * This single-use diagnostic process leaves cancellation disabled to exit. */
    REQUIRE(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL)==0);
    REQUIRE(sizeof(off_t)==8 && sizeof(void *)==8);
    if (!no_swap()) { puts("{\"status\":\"BLOCKED_noSwap_environment\",\"qualification\":false}");return 77; }
    REQUIRE(argc==1 || argc==2);
    if (argc==2) {
        if (!strcmp(argv[1],"--quarantine-unlock")) return quarantine_case(F_UNLOCK,"quarantine-unlock");
        if (!strcmp(argv[1],"--quarantine-read-error")) return quarantine_case(F_EIO,"quarantine-read-error");
        if (!strcmp(argv[1],"--quarantine-EOF")) return quarantine_case(F_EOF,"quarantine-EOF");
        REQUIRE(0);
    }
    positive("whole-root",0,F_NONE);positive("unaligned-crosspage",1,F_NONE);
    positive("partial-root-EOF",2,F_NONE);positive("single-byte",3,F_NONE);
    positive("delegated-short-reads",1,F_SHORT);positive("one-EINTR-retry",1,F_EINTR);
    invalid_cases();cap_cases();
    failure("real-mutex-contention",F_BUSY,ROI_BUSY,0);
    failure("context1-refusal",F_CTX1,ROI_RESOURCE,0);failure("context2-refusal",F_CTX2,ROI_RESOURCE,0);
    failure("context3-refusal",F_CTX3,ROI_RESOURCE,0);failure("optional-MD5-refusal",F_MD5,ROI_RESOURCE,0);
    failure("optional-SHA1-refusal",F_SHA1,ROI_RESOURCE,0);
    failure("negative-cache-query-refusal",F_CACHE,ROI_RESOURCE,0);
    failure("negative-witness-read-corruption",F_WITNESS,ROI_INTEGRITY,1);
    failure("optional-digest-final-refusal",F_FINAL,ROI_RESOURCE,0);
    mutation_case();retired_case();
    REQUIRE(completed==26);
    REQUIRE(printf("{\"status\":\"FINITE_DIAGNOSTIC_CASES_COMPLETED\",\"rows\":%u,\"qualification\":false,\"parser_or_Stored_qualification\":false}\n",completed)>0);
    REQUIRE(fflush(stdout)==0 && !ferror(stdout));return 0;
}
