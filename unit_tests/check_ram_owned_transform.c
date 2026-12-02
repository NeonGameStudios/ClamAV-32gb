/* R28 SOURCE ONLY / UNRUN / standalone. Generic private ROI transform.
 * Fully written anonymous memfd, actual admission/range seal/pin/FD custody.
 * Positive cache observations ALWAYS delegate; unavailable/denied queries fail.
 * Normal cleanup assertions are not LSan evidence. Six quarantine modes retain
 * actual custody and exit 86: failed cleanup, NOT a pass or recovery. An external
 * watchdog is required for any future execution. No execution authorized here.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_owned_input.h"
#include "ram_cache_observer.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"R28 transform line %d: %s\n",__LINE__,#x);exit(2); } } while (0)
#define ROI_STARTUP_REQUIRE CHECK
#include "ram_owned_startup.h"
#undef ROI_STARTUP_REQUIRE
#define OWNER_CAP ((size_t)4194304)
#define TOKEN_CAP ((size_t)524288)
enum operation { OP_NONE, OP_ADMISSION, OP_BEGIN, OP_COMPACT, OP_NEW, OP_CLOSE, OP_OWNER_CLOSE };
enum fault { F_NONE, F_SHORT, F_WRITE, F_TRUNCATE, F_CACHE_COMPACT, F_CORRUPT,
             F_OUTSIDE, F_UNLOCK, F_CLOSE,
             F_OWNER_UNLOCK, F_OWNER_DESTROY, F_OWNER_CLOSE,
             F_ADMISSION_DESTROY, F_INIT_FAIL,
             F_CACHE_ADMISSION, F_CACHE_BEGIN, F_CACHE_NEW };
static enum operation operation;
static enum fault fault;
static int owned_fd=-1,close_hits,fault_hits,short_read_once,short_write_once;
static size_t page_size,expected_pages,expected_query_bytes;
static size_t root_bytes,member_bytes,source_offset,copy_reads,copy_writes,query_read_bytes;
static unsigned cache_calls,real_cache_calls,cache_complete_calls,injected_cache_calls;
static unsigned payload_read_attempts,hash_updates,truncate_successes;
static struct stat root_identity;
static unsigned destroy_hits,owner_unlock_hits;
/* Actual sole parent slots, lifetime exceeds every called API. No duplicate
 * retained pointer, global root or LSan suppression: this IS the fixture owner.
 * After quarantine, manager reads only its own state, never owner metadata. */
struct fixture_custody {
    struct roi_input *input,*member;
    struct roi_pin *pin;
    struct roi_transform *token;
    int caller_fd,quarantined;
    enum roi_status terminal_status;
};
static struct roi_input **begin_input_slot;
static struct roi_pin **begin_pin_slot;
ssize_t __real_pread(int,void *,size_t,off_t);
ssize_t __wrap_pread(int,void *,size_t,off_t);
ssize_t __real_pread64(int,void *,size_t,off64_t);
ssize_t __wrap_pread64(int,void *,size_t,off64_t);
ssize_t __real_pwrite(int,const void *,size_t,off_t);
ssize_t __wrap_pwrite(int,const void *,size_t,off_t);
ssize_t __real_pwrite64(int,const void *,size_t,off64_t);
ssize_t __wrap_pwrite64(int,const void *,size_t,off64_t);
int __real_ftruncate(int,off_t);
int __wrap_ftruncate(int,off_t);
int __real_ftruncate64(int,off64_t);
int __wrap_ftruncate64(int,off64_t);
enum cli_ram_cache_status __real_cli_ram_cache_observe(int,uint64_t,struct cli_ram_cache_result *);
enum cli_ram_cache_status __wrap_cli_ram_cache_observe(int,uint64_t,struct cli_ram_cache_result *);
int __real_pthread_mutex_unlock(pthread_mutex_t *);
int __wrap_pthread_mutex_unlock(pthread_mutex_t *);
int __real_pthread_mutex_init(pthread_mutex_t *,const pthread_mutexattr_t *);
int __wrap_pthread_mutex_init(pthread_mutex_t *,const pthread_mutexattr_t *);
int __real_pthread_mutex_destroy(pthread_mutex_t *);
int __wrap_pthread_mutex_destroy(pthread_mutex_t *);
int __real_close(int);
int __wrap_close(int);
int __real_EVP_DigestUpdate(EVP_MD_CTX *,const void *,size_t);
int __wrap_EVP_DigestUpdate(EVP_MD_CTX *,const void *,size_t);
static void cache_ready(void)
{
    CHECK(cache_calls==1 && real_cache_calls==1 && cache_complete_calls==1 && !injected_cache_calls);
}
static int short_read(int fd,off_t at,size_t *count)
{
    unsigned char bad=0xff;
    if (operation==OP_ADMISSION || operation==OP_BEGIN || operation==OP_NEW || operation==OP_COMPACT) {
        CHECK(fd==owned_fd);++payload_read_attempts;
        if (operation!=OP_COMPACT || truncate_successes) cache_ready();
        else {
            CHECK(!cache_calls && at>=0 && (uint64_t)at==source_offset+copy_reads);
            CHECK(copy_reads<=member_bytes && *count<=member_bytes-copy_reads);
        }
    }
    if (fd==owned_fd && operation==OP_BEGIN && fault==F_OUTSIDE && at==0 && !fault_hits) {
        CHECK(__real_pwrite(fd,&bad,1,0)==1);++fault_hits; /* real outside-range mutation */
    }
    if (operation==OP_COMPACT && fault==F_SHORT) {
        if (!short_read_once) { short_read_once=1;errno=EINTR;return 1; }
        if (*count>29) *count=29;
    }
    return 0;
}
static void read_completed(ssize_t result)
{
    if (result>0) {
        if (operation==OP_COMPACT && !truncate_successes) copy_reads+=(size_t)result;
        else if (operation==OP_ADMISSION || operation==OP_BEGIN || operation==OP_COMPACT || operation==OP_NEW)
            query_read_bytes+=(size_t)result;
    }
}
ssize_t __wrap_pread(int fd,void *out,size_t count,off_t at)
{
    ssize_t result;
    if (short_read(fd,at,&count)) return -1;
    result=__real_pread(fd,out,count,at);read_completed(result);return result;
}
ssize_t __wrap_pread64(int fd,void *out,size_t count,off64_t at)
{
    ssize_t result;
    if (short_read(fd,(off_t)at,&count)) return -1;
    result=__real_pread64(fd,out,count,at);read_completed(result);return result;
}
static int write_fault(int fd,off_t at,size_t *count)
{
    if (operation==OP_COMPACT) {
        CHECK(fd==owned_fd && !cache_calls && !truncate_successes && at>=0 && (uint64_t)at==copy_writes);
        CHECK(copy_writes<=copy_reads && *count<=copy_reads-copy_writes);
    }
    if (operation==OP_COMPACT && fault==F_WRITE && !fault_hits) { ++fault_hits;errno=EIO;return 1; }
    if (operation==OP_COMPACT && fault==F_SHORT) {
        if (!short_write_once) { short_write_once=1;errno=EINTR;return 1; }
        if (*count>37) *count=37;
    }
    return 0;
}
ssize_t __wrap_pwrite(int fd,const void *bytes,size_t count,off_t at)
{
    ssize_t result;
    unsigned char bad;
    if (write_fault(fd,at,&count)) return -1;
    result=__real_pwrite(fd,bytes,count,at);
    if (result>0 && operation==OP_COMPACT) copy_writes+=(size_t)result;
    if (result>0 && fault==F_CORRUPT && !fault_hits && operation==OP_COMPACT) {
        bad=((const unsigned char *)bytes)[0]^1U;
        CHECK(__real_pwrite(fd,&bad,1,at)==1);++fault_hits;
    }
    return result;
}
ssize_t __wrap_pwrite64(int fd,const void *bytes,size_t count,off64_t at)
{
    ssize_t result;
    unsigned char bad;
    if (write_fault(fd,(off_t)at,&count)) return -1;
    result=__real_pwrite64(fd,bytes,count,at);
    if (result>0 && operation==OP_COMPACT) copy_writes+=(size_t)result;
    if (result>0 && fault==F_CORRUPT && !fault_hits && operation==OP_COMPACT) {
        bad=((const unsigned char *)bytes)[0]^1U;
        CHECK(__real_pwrite64(fd,&bad,1,at)==1);++fault_hits;
    }
    return result;
}
static int truncate_fault(int fd,off_t size)
{
    CHECK(operation==OP_COMPACT && fd==owned_fd && size>=0 && (uint64_t)size==member_bytes);
    CHECK(copy_reads==member_bytes && copy_writes==member_bytes && !truncate_successes && !cache_calls);
    if (fault==F_TRUNCATE) { ++fault_hits;errno=EIO;return 1; }
    return 0;
}
int __wrap_ftruncate(int fd,off_t size)
{
    int result;
    if (truncate_fault(fd,size)) return -1;
    result=__real_ftruncate(fd,size);if (!result) ++truncate_successes;return result;
}
int __wrap_ftruncate64(int fd,off64_t size)
{
    int result;
    if (truncate_fault(fd,(off_t)size)) return -1;
    result=__real_ftruncate64(fd,size);if (!result) ++truncate_successes;return result;
}
enum cli_ram_cache_status __wrap_cli_ram_cache_observe(int fd,uint64_t bytes,struct cli_ram_cache_result *out)
{
    int saved=errno,flags,inject;
    struct stat s;
    enum cli_ram_cache_status result;
    CHECK(out && (operation==OP_ADMISSION || operation==OP_BEGIN || operation==OP_COMPACT || operation==OP_NEW));
    CHECK(++cache_calls==1 && bytes==expected_query_bytes && !query_read_bytes && !hash_updates);
    CHECK(operation==OP_COMPACT || !payload_read_attempts);
    CHECK(bytes==((operation==OP_ADMISSION || operation==OP_BEGIN) ? root_bytes : member_bytes));
    CHECK(fstat(fd,&s)==0 && S_ISREG(s.st_mode) && s.st_dev==root_identity.st_dev &&
          s.st_ino==root_identity.st_ino && s.st_size>0 && (uint64_t)s.st_size==bytes);
    if (operation==OP_ADMISSION) {
        CHECK(fd!=owned_fd);flags=fcntl(fd,F_GETFL);CHECK(flags>=0 && (flags&O_ACCMODE)==O_RDONLY);
    } else CHECK(fd==owned_fd);
    if (operation==OP_COMPACT || operation==OP_NEW)
        CHECK(copy_reads==member_bytes && copy_writes==member_bytes && truncate_successes==1);
    inject=(operation==OP_ADMISSION && fault==F_CACHE_ADMISSION) ||
           (operation==OP_BEGIN && fault==F_CACHE_BEGIN) ||
           (operation==OP_COMPACT && fault==F_CACHE_COMPACT) ||
           (operation==OP_NEW && fault==F_CACHE_NEW);
    if (inject) {
        CHECK(!fault_hits);++fault_hits;++injected_cache_calls;
        memset(out,0,sizeof(*out));out->status=CLI_RAM_CACHE_UNSUPPORTED;
        out->expected_bytes=bytes;out->os_errno=ENOSYS;
        errno=saved;return out->status; /* refusal only, never fabricated COMPLETE */
    }
    ++real_cache_calls;errno=saved;
    result=__real_cli_ram_cache_observe(fd,bytes,out);
    CHECK(errno==saved && result==CLI_RAM_CACHE_COMPLETE && out->status==result);
    CHECK(out->expected_bytes==bytes && out->page_size==page_size && out->expected_pages==expected_pages &&
          out->nr_cache==expected_pages && out->query_called && !out->os_errno &&
          !out->nr_evicted && !out->nr_recently_evicted && !out->nr_writeback && out->nr_dirty<=out->nr_cache);
    ++cache_complete_calls;errno=saved;return result;
}
int __wrap_pthread_mutex_unlock(pthread_mutex_t *mutex)
{
    if (operation==OP_OWNER_CLOSE) {
        ++owner_unlock_hits;
        if (fault==F_OWNER_UNLOCK && !fault_hits) {
            ++fault_hits;return EPERM; /* no delegated success, real mutex retained locked */
        }
    }
    if (operation==OP_BEGIN && fault==F_UNLOCK && begin_input_slot && begin_pin_slot &&
        !*begin_input_slot && !*begin_pin_slot && !fault_hits) {
        ++fault_hits;return EPERM; /* uncertain locked original; do not fake unlock success */
    }
    return __real_pthread_mutex_unlock(mutex);
}
int __wrap_pthread_mutex_init(pthread_mutex_t *mutex,const pthread_mutexattr_t *attr)
{
    if (operation==OP_ADMISSION && fault==F_INIT_FAIL && !fault_hits) {
        ++fault_hits;return EAGAIN; /* never initialized; must not reach destroy */
    }
    return __real_pthread_mutex_init(mutex,attr);
}
int __wrap_pthread_mutex_destroy(pthread_mutex_t *mutex)
{
    if (operation==OP_ADMISSION || operation==OP_OWNER_CLOSE) ++destroy_hits;
    if ((operation==OP_OWNER_CLOSE && fault==F_OWNER_DESTROY && !fault_hits) ||
        (operation==OP_ADMISSION && fault==F_ADMISSION_DESTROY && fault_hits==1)) {
        ++fault_hits;return EBUSY; /* retain real initialized mutex and ALL metadata */
    }
    return __real_pthread_mutex_destroy(mutex);
}
int __wrap_close(int fd)
{
    if (fd==owned_fd) {
        ++close_hits;CHECK(lseek(fd,0,SEEK_CUR)==7); /* metadata-only within actual close seam */
        if (((operation==OP_CLOSE && fault==F_CLOSE) ||
             (operation==OP_OWNER_CLOSE && fault==F_OWNER_CLOSE)) && !fault_hits) {
            ++fault_hits;errno=EINTR;return -1; /* never retry this numeric fd */
        }
    }
    return __real_close(fd);
}
int __wrap_EVP_DigestUpdate(EVP_MD_CTX *ctx,const void *bytes,size_t count)
{
    if (operation==OP_ADMISSION || operation==OP_BEGIN || operation==OP_COMPACT || operation==OP_NEW) {
        cache_ready();++hash_updates;
    }
    if (operation==OP_ADMISSION && fault==F_ADMISSION_DESTROY && !fault_hits) {
        ++fault_hits;return 0; /* genuine admission failure leads to checked disposal */
    }
    return __real_EVP_DigestUpdate(ctx,bytes,count);
}
static uint32_t crc_oracle(const unsigned char *data,size_t bytes)
{
    uint32_t crc=~(uint32_t)0;
    size_t i;
    unsigned j;
    for (i=0;i<bytes;++i) {
        crc^=data[i];for (j=0;j<8;++j) crc=(crc>>1)^((crc&1) ? UINT32_C(0xedb88320) : 0);
    }
    return ~crc;
}
static void operation_begin(enum operation next,size_t bytes)
{
    operation=next;expected_query_bytes=bytes;
    cache_calls=real_cache_calls=cache_complete_calls=injected_cache_calls=0;
    payload_read_attempts=hash_updates=0;query_read_bytes=0;
    if (next==OP_COMPACT) { copy_reads=copy_writes=0;truncate_successes=0; }
    expected_pages=bytes/page_size+(bytes%page_size!=0);
}
static int run(struct fixture_custody *custody,size_t offset,size_t length,enum fault which,int append,int admit_cap_failure)
{
    struct roi_pin *extra=NULL,*new_pin=NULL;
    struct roi_transform *borrowed;
    struct roi_verified_range_digest range,bad;
    struct roi_transform_stats facts,sentinel;
    struct roi_stats a,b;
    struct roi_admission_observation admission;
    unsigned char *original,*actual,digest[32],range_digest[32];
    unsigned int digest_length;
    size_t total=offset+length+193,i,done=0;
    ssize_t written;
    enum roi_status status;
    int flags;
    CHECK(total<524288 && length>0);
    CHECK(!custody->input && !custody->member && !custody->pin && !custody->token && !custody->quarantined);
    fault=(which==F_ADMISSION_DESTROY || which==F_INIT_FAIL || which==F_CACHE_ADMISSION) ? which : F_NONE;
    destroy_hits=owner_unlock_hits=0;fault_hits=0;close_hits=0;short_read_once=short_write_once=0;operation=OP_NONE;
    original=malloc(total);actual=malloc(length);CHECK(original && actual);
    for (i=0;i<total;++i) original[i]=(unsigned char)((i*37U+11U)%251U);
    custody->caller_fd=memfd_create("R28-transform-standalone",MFD_CLOEXEC);CHECK(custody->caller_fd>=0 && fchmod(custody->caller_fd,0600)==0);
    while (done<total) { written=write(custody->caller_fd,original+done,total-done);CHECK(written>0);done+=(size_t)written; }
    CHECK(lseek(custody->caller_fd,7,SEEK_SET)==7);owned_fd=custody->caller_fd;
    CHECK(fstat(owned_fd,&root_identity)==0 && (uint64_t)root_identity.st_size==total);
    root_bytes=total;member_bytes=length;source_offset=offset;
    copy_reads=copy_writes=0;truncate_successes=0;
    if (append) { flags=fcntl(custody->caller_fd,F_GETFL);CHECK(flags>=0 && fcntl(custody->caller_fd,F_SETFL,flags|O_APPEND)==0); }
    CHECK(EVP_Digest(original,total,digest,&digest_length,EVP_sha256(),NULL)==1 && digest_length==32);
    operation_begin(OP_ADMISSION,total);
    status=roi_take_fd(&custody->caller_fd,total,digest,OWNER_CAP,&custody->input);
    operation=OP_NONE;
    if (which==F_CACHE_ADMISSION) {
        CHECK(status==ROI_RESOURCE && !custody->input && custody->caller_fd==owned_fd && !close_hits);
        CHECK(cache_calls==1 && injected_cache_calls==1 && !real_cache_calls && fault_hits==1 &&
              !payload_read_attempts && !hash_updates);
        CHECK(close(custody->caller_fd)==0 && close_hits==1);custody->caller_fd=-1;
        free(original);free(actual);return 0;
    }
    cache_ready();
    if (which==F_ADMISSION_DESTROY) {
        custody->terminal_status=status;custody->quarantined=1;
        CHECK(status==ROI_IO && custody->input && custody->caller_fd==owned_fd &&
              fault_hits==2 && destroy_hits==1 && close_hits==0);
        free(original);free(actual);
        puts("EXPECTED_INCOMPLETE_ADMISSION_DESTROY_PARENT_CUSTODY_NO_OWNER_API");return 86;
    }
    if (which==F_INIT_FAIL) {
        CHECK(status==ROI_RESOURCE && !custody->input && custody->caller_fd==owned_fd &&
              fault_hits==1 && destroy_hits==0);
        CHECK(close(custody->caller_fd)==0 && close_hits==1);custody->caller_fd=-1;
        free(original);free(actual);return 0;
    }
    CHECK(status==ROI_OK && custody->caller_fd==-1 && custody->input);
    CHECK(query_read_bytes==total && hash_updates>0);
    CHECK(roi_pin_acquire(custody->input,&custody->pin)==ROI_OK && roi_seal_original_hashes(custody->input)==ROI_OK);
    operation_begin(OP_BEGIN,total);
    CHECK(roi_seal_verified_range(custody->input,0,offset,length,&range)==ROI_OK);
    cache_ready();operation=OP_NONE;
    CHECK(range.crc32==crc_oracle(original+offset,length));
    CHECK(EVP_Digest(original+offset,length,range_digest,&digest_length,EVP_md5(),NULL)==1 && digest_length==16);
    CHECK(memcmp(range.md5,range_digest,16)==0);
    CHECK(EVP_Digest(original+offset,length,range_digest,&digest_length,EVP_sha1(),NULL)==1 && digest_length==20);
    CHECK(memcmp(range.sha1,range_digest,20)==0);
    CHECK(EVP_Digest(original+offset,length,range_digest,&digest_length,EVP_sha256(),NULL)==1 && digest_length==32);
    CHECK(memcmp(range.sha256,range_digest,32)==0);
    CHECK(roi_transform_prepare(&custody->token,&custody->input,&custody->pin,&custody->member,1)==ROI_RESOURCE && !custody->token && custody->input && custody->pin && !custody->member);
    CHECK(roi_transform_prepare(&custody->token,&custody->input,&custody->pin,&custody->member,TOKEN_CAP)==ROI_OK && custody->token);
    borrowed=custody->token;memset(&facts,0xa8,sizeof(facts));memcpy(&sentinel,&facts,sizeof(facts));
    CHECK(roi_transform_inspect(&borrowed,&facts)==ROI_INVALID && memcmp(&facts,&sentinel,sizeof(facts))==0);
    CHECK(roi_transform_close(&borrowed)==ROI_INVALID && borrowed==custody->token);
    CHECK(roi_get_stats(custody->input,&a)==ROI_OK);
    bad=range;bad.sha256[0]^=1;
    operation_begin(OP_BEGIN,total);
    CHECK(roi_transform_begin(&custody->token,&bad)==ROI_INTEGRITY);
    cache_ready();operation=OP_NONE;
    CHECK(roi_get_stats(custody->input,&b)==ROI_OK && a.metadata_bytes==b.metadata_bytes && a.pin_count==b.pin_count &&
          a.epoch==b.epoch && !b.poisoned && b.retired_bytes==0);
    CHECK(roi_pin_acquire(custody->input,&extra)==ROI_OK);
    operation_begin(OP_BEGIN,total);
    CHECK(roi_transform_begin(&custody->token,&range)==ROI_BUSY && custody->input && custody->pin && extra && !custody->member);
    CHECK(!cache_calls && !payload_read_attempts && !hash_updates);operation=OP_NONE;
    CHECK(roi_pin_release(&extra)==ROI_OK && !extra);
    fault=which;begin_input_slot=&custody->input;begin_pin_slot=&custody->pin;
    operation_begin(OP_BEGIN,total);status=roi_transform_begin(&custody->token,&range);operation=OP_NONE;
    CHECK(roi_transform_inspect(&custody->token,&facts)==ROI_OK);
    if (which==F_CACHE_BEGIN) {
        CHECK(status==ROI_RESOURCE && facts.phase==ROI_TRANSFORM_PREPARED && !facts.input_consumed &&
              custody->input && custody->pin && !custody->member && !close_hits);
        CHECK(cache_calls==1 && injected_cache_calls==1 && !real_cache_calls && fault_hits==1 &&
              !payload_read_attempts && !hash_updates);
        CHECK(roi_get_stats(custody->input,&b)==ROI_OK && a.metadata_bytes==b.metadata_bytes &&
              b.pin_count==1 && b.epoch==0 && !b.poisoned && !b.retired_bytes);
        CHECK(roi_transform_close(&custody->token)==ROI_OK && !custody->token);
        CHECK(roi_pin_release(&custody->pin)==ROI_OK && roi_close(&custody->input)==ROI_OK && !custody->input && close_hits==1);
        free(original);free(actual);return 0;
    }
    cache_ready();
    if (which==F_UNLOCK) {
        CHECK(status==ROI_IO && facts.phase==ROI_TRANSFORM_FATAL && fault_hits==1 && custody->token);
        CHECK(!custody->input && !custody->pin && facts.input_consumed);
        CHECK(roi_transform_close(&custody->token)==ROI_IO && custody->token);free(original);free(actual);
        puts("EXPECTED_INCOMPLETE_QUARANTINE_NO_OWNER_RECOVERY");custody->terminal_status=status;custody->quarantined=1;return 86;
    }
    if (append || which==F_OUTSIDE) {
        CHECK(status==(append ? ROI_INVALID : ROI_INTEGRITY) && custody->input && custody->pin && !custody->member && !facts.input_consumed);
        CHECK(roi_get_stats(custody->input,&b)==ROI_OK && b.pin_count==1 && b.epoch==0 && b.retired_bytes==0);
        CHECK(append ? !b.poisoned : b.poisoned);
        CHECK(roi_transform_close(&custody->token)==ROI_OK && !custody->token);
        CHECK(roi_pin_release(&custody->pin)==ROI_OK && roi_close(&custody->input)==ROI_OK && !custody->input && close_hits==1);
        free(original);free(actual);return 0;
    }
    CHECK(status==ROI_OK && !custody->input && !custody->pin && facts.phase==ROI_TRANSFORM_DETACHED &&
          facts.input_consumed && facts.pin_consumed && facts.original_verified_pages==(total+page_size-1)/page_size);
    CHECK(facts.original_bytes==total && facts.member_bytes==length && facts.source_offset==offset &&
          memcmp(facts.original_sha256,digest,32)==0);
    operation_begin(OP_COMPACT,length);status=roi_transform_compact(&custody->token);operation=OP_NONE;
    CHECK(roi_transform_inspect(&custody->token,&facts)==ROI_OK);
    if (which==F_WRITE || which==F_TRUNCATE || which==F_CACHE_COMPACT || which==F_CORRUPT) {
        CHECK(status==(which==F_CACHE_COMPACT ? ROI_RESOURCE : which==F_CORRUPT ? ROI_INTEGRITY : ROI_IO) &&
              facts.phase==ROI_TRANSFORM_FAILED && fault_hits==1 && !custody->member);
        if (which==F_CACHE_COMPACT) {
            CHECK(cache_calls==1 && injected_cache_calls==1 && !real_cache_calls &&
                  !query_read_bytes && !hash_updates && truncate_successes==1);
        } else if (which==F_CORRUPT) cache_ready();
        else CHECK(!cache_calls && !hash_updates);
        CHECK(roi_transform_admit(&custody->token,OWNER_CAP)==ROI_INVALID && !custody->member);
        operation=OP_CLOSE;CHECK(roi_transform_close(&custody->token)==ROI_OK && !custody->token && close_hits==1);operation=OP_NONE;
        free(original);free(actual);return 0;
    }
    cache_ready();CHECK(query_read_bytes==length && hash_updates>0);
    if (which==F_SHORT) CHECK(short_read_once && short_write_once);
    CHECK(status==ROI_OK && facts.copied_bytes==length && facts.post_hash_verified && facts.phase==ROI_TRANSFORM_COMPACTED);
    if (which==F_CLOSE) {
        operation=OP_CLOSE;CHECK(roi_transform_close(&custody->token)==ROI_IO && custody->token);operation=OP_NONE;
        CHECK(roi_transform_inspect(&custody->token,&facts)==ROI_OK && facts.close_attempted && !facts.close_completed &&
              facts.close_uncertain && facts.descriptor_state==ROI_TRANSFORM_FD_CLOSE_UNCERTAIN);
        CHECK(roi_transform_close(&custody->token)==ROI_IO && custody->token && close_hits==1);
        free(original);free(actual);puts("EXPECTED_INCOMPLETE_QUARANTINE_NO_FD_RETRY");custody->terminal_status=ROI_IO;custody->quarantined=1;return 86;
    }
    operation_begin(OP_NEW,length);status=roi_transform_admit(&custody->token,admit_cap_failure ? 1 : OWNER_CAP);operation=OP_NONE;
    if (admit_cap_failure) {
        CHECK(status==ROI_RESOURCE && !custody->member && !cache_calls && !payload_read_attempts && !hash_updates &&
              roi_transform_compact(&custody->token)==ROI_INVALID);
        operation=OP_CLOSE;CHECK(roi_transform_close(&custody->token)==ROI_OK && !custody->token && close_hits==1);operation=OP_NONE;
        free(original);free(actual);return 0;
    }
    if (which==F_CACHE_NEW) {
        CHECK(status==ROI_RESOURCE && !custody->member && !close_hits &&
              roi_transform_inspect(&custody->token,&facts)==ROI_OK && facts.phase==ROI_TRANSFORM_FAILED);
        CHECK(cache_calls==1 && injected_cache_calls==1 && !real_cache_calls && fault_hits==1 &&
              !payload_read_attempts && !hash_updates);
        CHECK(roi_transform_admit(&custody->token,OWNER_CAP)==ROI_INVALID &&
              roi_transform_compact(&custody->token)==ROI_INVALID);
        operation=OP_CLOSE;CHECK(roi_transform_close(&custody->token)==ROI_OK && !custody->token && close_hits==1);operation=OP_NONE;
        free(original);free(actual);return 0;
    }
    cache_ready();CHECK(query_read_bytes==length && hash_updates>0);
    CHECK(status==ROI_OK && custody->member && roi_transform_inspect(&custody->token,&facts)==ROI_OK &&
          facts.phase==ROI_TRANSFORM_ADMITTED && facts.descriptor_state==ROI_TRANSFORM_FD_NEW_OWNER);
    CHECK(roi_transform_close(&custody->token)==ROI_OK && !custody->token && !close_hits);
    CHECK(roi_get_stats(custody->member,&b)==ROI_OK && b.bytes==length && b.epoch==0 && b.pin_count==0 && !b.poisoned);
    CHECK(roi_pin_acquire(custody->member,&new_pin)==ROI_OK);
    CHECK(roi_observe_admission(custody->member,0,&admission)==ROI_OK && admission.bytes==length &&
          admission.device==range.root_device && admission.inode==range.root_inode &&
          memcmp(admission.admitted_sha256,range.sha256,32)==0);
    CHECK(roi_read_copy(custody->member,0,actual,length)==ROI_OK && memcmp(actual,original+offset,length)==0);
    CHECK(roi_verify_remaining(custody->member)==ROI_OK && roi_pin_release(&new_pin)==ROI_OK && !new_pin);
    if (which==F_OWNER_UNLOCK || which==F_OWNER_DESTROY || which==F_OWNER_CLOSE) {
        destroy_hits=owner_unlock_hits=0;
        operation=OP_OWNER_CLOSE;status=roi_close(&custody->member);operation=OP_NONE;
        custody->terminal_status=status;custody->quarantined=1;
        CHECK(status==ROI_IO && custody->member && fault_hits==1 && close_hits==1 && owner_unlock_hits==1);
        CHECK(destroy_hits==(which==F_OWNER_DESTROY ? 1U : 0U));
        /* No second close/query/health/release, even to inspect fd or poison. */
        free(original);free(actual);
        puts("EXPECTED_INCOMPLETE_ADMITTED_OWNER_TERMINAL_CUSTODY_NO_RETRY");return 86;
    }
    CHECK(roi_close(&custody->member)==ROI_OK && !custody->member && close_hits==1);
    free(original);free(actual);return 0;
}
int main(int argc,char **argv)
{
    enum fault quarantine;
    struct fixture_custody custody;
    int result;
    roi_test_startup_barrier();
    quarantine=F_NONE;
    /* This isolated process owns every fixture lifetime through exit. No
     * cancellation recovery or scanner-wide cancellation guarantee is tested. */
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL)==0);
    memset(&custody,0,sizeof(custody));custody.caller_fd=-1;
    page_size=(size_t)sysconf(_SC_PAGESIZE);CHECK(page_size>=512 && page_size<=131072 && page_size%512==0);
    if (argc==2) {
        if (strcmp(argv[1],"--quarantine-unlock")==0) quarantine=F_UNLOCK;
        else if (strcmp(argv[1],"--quarantine-close")==0) quarantine=F_CLOSE;
        else if (strcmp(argv[1],"--quarantine-owner-unlock")==0) quarantine=F_OWNER_UNLOCK;
        else if (strcmp(argv[1],"--quarantine-owner-destroy")==0) quarantine=F_OWNER_DESTROY;
        else if (strcmp(argv[1],"--quarantine-owner-close")==0) quarantine=F_OWNER_CLOSE;
        else if (strcmp(argv[1],"--quarantine-admission-destroy")==0) quarantine=F_ADMISSION_DESTROY;
        else CHECK(0);
        result=run(&custody,55,262161,quarantine,0,0);
        CHECK(result==86 && custody.quarantined && custody.terminal_status==ROI_IO &&
              (custody.input || custody.member || custody.token));
        CHECK(printf("{\"R28_parent_custody_retained\":true,\"cleanup_qualified\":false,\"ROI_status\":%d}\n",(int)custody.terminal_status)>0);
        CHECK(fflush(stdout)==0 && !ferror(stdout));
        return result;
    }
    CHECK(argc==1);
    CHECK(run(&custody,55,262161,F_NONE,0,0)==0);CHECK(run(&custody,1,131089,F_SHORT,0,0)==0);
    CHECK(run(&custody,4093,6001,F_NONE,0,0)==0);CHECK(run(&custody,0,8193,F_NONE,0,0)==0);
    CHECK(run(&custody,55,6001,F_NONE,1,0)==0);CHECK(run(&custody,8192,6001,F_OUTSIDE,0,0)==0);
    CHECK(run(&custody,55,262161,F_WRITE,0,0)==0);CHECK(run(&custody,55,262161,F_TRUNCATE,0,0)==0);
    CHECK(run(&custody,55,262161,F_CACHE_COMPACT,0,0)==0);CHECK(run(&custody,55,262161,F_CORRUPT,0,0)==0);
    CHECK(run(&custody,55,262161,F_NONE,0,1)==0);
    CHECK(run(&custody,55,6001,F_INIT_FAIL,0,0)==0);
    CHECK(run(&custody,55,6001,F_CACHE_ADMISSION,0,0)==0);
    CHECK(run(&custody,55,6001,F_CACHE_BEGIN,0,0)==0);
    CHECK(run(&custody,55,6001,F_CACHE_NEW,0,0)==0);
    CHECK(printf("{\"R28_generic_ROI_normal_cases\":15,\"quarantine_cases_included\":false,\"scanner_or_reader_qualified\":false}\n")>0);
    return fflush(stdout)==0 && !ferror(stdout) ? 0 : 2;
}
