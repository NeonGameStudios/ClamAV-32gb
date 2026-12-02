/* R28 SOURCE ONLY / UNCOMPILED / UNRUN.
 * Versioned port of the R26 real ownership/health/original-seal harness.
 * Requires a dedicated real tmpfs TMPDIR and sustained no-swap. Positive cache
 * observations delegate to the current helper; unavailable support is failure.
 * Four separate objects: this harness, ram_owned_input, ram_cache_observer,
 * ram_swap_check; libcrypto, pthread and zlib. Exact wrappers are listed in the
 * source-port receipt. No scanner/full-size/sanitizer qualification is implied.
 * Prior R26 source and evidence are preserved unchanged.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include "ram_owned_input.h"
#include "ram_cache_observer.h"
#include "ram_swap_check.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"CHECK failed %s:%d: %s errno=%d\n",__FILE__,__LINE__,#x,errno); exit(1); } } while (0)
#define ROI_STARTUP_REQUIRE CHECK
#include "ram_owned_startup.h"
#undef ROI_STARTUP_REQUIRE
#define OK(x) CHECK((x)==ROI_OK)
static size_t page_size;
static unsigned int reports_passed;
static uint64_t observed_content_reads;
static int tracked_fd=-1, close_calls=0, punch_calls=0;
static int punch_fault=0, corrupt_read=0, close_reuse=0, replacement_fd=-1;
static uint64_t actual_released=0;
static uint64_t initial_verified_bytes=0,initial_verified_pages=0;
static int in_admission=0,admission_resident_proved=0;
static int admission_fd=-1,admission_query_fd=-1,admission_query_calls=0;
static int admission_verifier_closes=0,cache_fault=0,cache_fault_hits=0;
static int verifier_close_fault=0,verifier_replacement_fd=-1;
static uint64_t admission_bytes;
extern int __real_close(int);
extern int __real_fallocate(int,int,off_t,off_t);
extern int __real_fallocate64(int,int,off64_t,off64_t);
extern ssize_t __real_pread(int,void *,size_t,off_t);
extern ssize_t __real_pread64(int,void *,size_t,off64_t);
extern enum cli_ram_cache_status __real_cli_ram_cache_observe(int,uint64_t,struct cli_ram_cache_result *);
enum cli_ram_cache_status __wrap_cli_ram_cache_observe(int fd,uint64_t bytes,struct cli_ram_cache_result *result)
{
    enum cli_ram_cache_status status;
    struct stat original,queried;
    int descriptor_flags;
    if (in_admission) {
        CHECK(admission_query_calls==0 && fd!=admission_fd && bytes==admission_bytes);
        CHECK(fstat(admission_fd,&original)==0 && fstat(fd,&queried)==0);
        CHECK(original.st_dev==queried.st_dev && original.st_ino==queried.st_ino &&
              original.st_size==queried.st_size && (uint64_t)queried.st_size==bytes);
        descriptor_flags=fcntl(fd,F_GETFD);
        CHECK(descriptor_flags>=0 && (descriptor_flags&FD_CLOEXEC));
        admission_query_fd=fd;++admission_query_calls;
    }
    status=__real_cli_ram_cache_observe(fd,bytes,result);
    if (in_admission && status==CLI_RAM_CACHE_COMPLETE) {
        CHECK(result->query_called==1 && result->status==status &&
              result->expected_bytes==bytes && result->page_size==page_size &&
              result->nr_cache==bytes/page_size+(bytes%page_size!=0));
        if (cache_fault) {
            ++cache_fault_hits;
            /* Rejection-only fault after a genuine positive observation. */
            if (cache_fault==1) {
                result->status=CLI_RAM_CACHE_QUERY_FAILED;result->os_errno=EIO;
            } else {
                CHECK(result->nr_cache>0);--result->nr_cache;
                result->status=CLI_RAM_CACHE_INCOMPLETE;
            }
            return result->status;
        }
        admission_resident_proved=1;
    }
    return status;
}

int __wrap_close(int fd)
{
    if (in_admission && fd==admission_query_fd) {
        ++admission_verifier_closes;CHECK(admission_verifier_closes==1);
        if (verifier_close_fault) {
            CHECK(__real_close(fd)==0);
            verifier_replacement_fd=open("/dev/null",O_RDWR|O_CLOEXEC);
            CHECK(verifier_replacement_fd==fd);
            errno=EIO;return -1; /* Reused numeric descriptor must not be retried. */
        }
    }
    if (fd==tracked_fd) {
        close_calls++;
        if (close_reuse) {
            CHECK(__real_close(fd)==0);
            replacement_fd=open("/dev/null",O_RDWR|O_CLOEXEC);
            CHECK(replacement_fd==fd);
            errno=EINTR; return -1;
        }
    }
    return __real_close(fd);
}

static int punch(int fd,int flags,int64_t offset,int64_t length,int wide)
{
    struct stat before,after;
    struct statfs fs;
    int result;
    if (fd==tracked_fd) {
        CHECK(fstat(fd,&before)==0 && fstatfs(fd,&fs)==0);
        CHECK(fs.f_type==0x01021994 && S_ISREG(before.st_mode));
        CHECK(before.st_nlink==0 && (before.st_mode&0777)==0600);
        CHECK(flags==(FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE));
        punch_calls++;
        if (punch_fault==1) { errno=EIO; return -1; }
    }
    result=wide ? __real_fallocate64(fd,flags,(off64_t)offset,(off64_t)length)
                : __real_fallocate(fd,flags,(off_t)offset,(off_t)length);
    if (fd==tracked_fd && result==0) {
        CHECK(fstat(fd,&after)==0 && after.st_size==before.st_size);
        CHECK(after.st_blocks<=before.st_blocks);
        actual_released+=(uint64_t)(before.st_blocks-after.st_blocks)*512;
        if (punch_fault==2) { errno=EIO; return -1; }
        if (punch_fault==3) {
            unsigned char changed;
            CHECK(__real_pread(fd,&changed,1,(off_t)(2*page_size))==1);
            changed^=0x80;
            CHECK(pwrite(fd,&changed,1,(off_t)(2*page_size))==1);
        }
    }
    return result;
}
int __wrap_fallocate(int fd,int flags,off_t offset,off_t length)
{ return punch(fd,flags,(int64_t)offset,(int64_t)length,0); }
int __wrap_fallocate64(int fd,int flags,off64_t offset,off64_t length)
{ return punch(fd,flags,(int64_t)offset,(int64_t)length,1); }
ssize_t __wrap_pread(int fd,void *data,size_t count,off_t offset)
{
    ssize_t n;
    if (in_admission) CHECK(fd==admission_fd && admission_resident_proved &&
                            admission_query_calls==1 && admission_verifier_closes==1 && !verifier_close_fault);
    if (fd==tracked_fd) ++observed_content_reads;
    n=__real_pread(fd,data,count,offset);
    if (fd==tracked_fd && corrupt_read && n>0) ((unsigned char *)data)[0]^=1;
    return n;
}
ssize_t __wrap_pread64(int fd,void *data,size_t count,off64_t offset)
{
    ssize_t n;
    if (in_admission) CHECK(fd==admission_fd && admission_resident_proved &&
                            admission_query_calls==1 && admission_verifier_closes==1 && !verifier_close_fault);
    if (fd==tracked_fd) ++observed_content_reads;
    n=__real_pread64(fd,data,count,offset);
    if (fd==tracked_fd && corrupt_read && n>0) ((unsigned char *)data)[0]^=1;
    return n;
}

static void reset_observer(void)
{
    observed_content_reads=0;
    tracked_fd=-1;close_calls=0;punch_calls=0;punch_fault=0;
    corrupt_read=0;close_reuse=0;replacement_fd=-1;actual_released=0;
    in_admission=0;admission_fd=-1;admission_query_fd=-1;admission_query_calls=0;
    admission_verifier_closes=0;cache_fault=0;cache_fault_hits=0;
    verifier_close_fault=0;verifier_replacement_fd=-1;admission_bytes=0;
}
static void fill(unsigned char *data,size_t n)
{
    size_t i;
    for (i=0;i<n;i++) data[i]=(unsigned char)((i*17+3)%251);
}
static int fresh_named(size_t n,unsigned char hash[32],char *kept,size_t kept_size)
{
    unsigned char *data;
    char path[PATH_MAX];
    size_t offset,pages;
    struct cli_ram_cache_result observation;
    struct cli_ram_swap_result swap;
    ssize_t wrote;
    unsigned int hash_length=0;
    struct stat st;
    struct statfs fs;
    int fd,count;
    const char *directory=getenv("TMPDIR");
    CHECK(directory!=NULL && n>0 && n<=1048576);
    CHECK(cli_ram_swap_check(&swap)==1);
    count=snprintf(path,sizeof(path),"%s/roi-owned-XXXXXX",directory);
    CHECK(count>0 && (size_t)count<sizeof(path));
    data=malloc(n);CHECK(data!=NULL);fill(data,n);
    CHECK(EVP_Digest(data,n,hash,&hash_length,EVP_sha256(),NULL)==1 && hash_length==32);
    fd=mkstemp(path);CHECK(fd>=0);CHECK(fchmod(fd,0600)==0);
    if (kept) { CHECK(strlen(path)+1<=kept_size);strcpy(kept,path); }
    else CHECK(unlink(path)==0);
    for (offset=0;offset<n;offset+=(size_t)wrote) {
        wrote=write(fd,data+offset,n-offset);CHECK(wrote>0);
    }
    free(data);
    CHECK(fstat(fd,&st)==0 && fstatfs(fd,&fs)==0 && fs.f_type==0x01021994);
    CHECK(st.st_nlink==(kept?1:0) && (uint64_t)st.st_blocks*512>=n);
    CHECK(lseek(fd,0,SEEK_HOLE)==(off_t)n);
    CHECK(lseek(fd,17,SEEK_SET)==17);
    pages=n/page_size+(n%page_size!=0);
    CHECK(cli_ram_cache_observe(fd,n,&observation)==CLI_RAM_CACHE_COMPLETE);
    CHECK(observation.query_called==1 && observation.page_size==page_size &&
          observation.nr_cache==pages && observation.expected_bytes==n);
    initial_verified_bytes=n;initial_verified_pages=pages;
    return fd;
}
static int fresh(size_t n,unsigned char hash[32])
{ return fresh_named(n,hash,NULL,0); }
static enum roi_status admit(int *fd,uint64_t bytes,const unsigned char hash[32],size_t cap,struct roi_input **out)
{
    enum roi_status status;
    in_admission=1;admission_resident_proved=0;
    admission_fd=*fd;admission_bytes=bytes;admission_query_fd=-1;
    admission_query_calls=0;admission_verifier_closes=0;cache_fault_hits=0;
    status=roi_take_fd(fd,bytes,hash,cap,out);
    if (status==ROI_OK) CHECK(admission_resident_proved && admission_query_calls==1 &&
                              admission_verifier_closes==1 && !verifier_close_fault);
    in_admission=0;return status;
}
static struct roi_input *owner(size_t n)
{
    unsigned char hash[32];
    struct roi_input *input=NULL;
    struct roi_stats stats;
    int fd,original,descriptor_flags;
    reset_observer();fd=fresh(n,hash);original=fd;
    OK(admit(&fd,n,hash,1<<20,&input));
    CHECK(fd==-1 && input!=NULL);tracked_fd=original;
    descriptor_flags=fcntl(original,F_GETFD);
    CHECK(descriptor_flags>=0 && (descriptor_flags&FD_CLOEXEC));
    OK(roi_get_stats(input,&stats));CHECK(stats.bytes==n && stats.page_size==page_size);
    CHECK(stats.retired_bytes==0 && stats.epoch==0 && !stats.poisoned);
    CHECK(stats.metadata_bytes>0 && stats.metadata_bytes<=1<<20);
    return input;
}
static void closed(struct roi_input **input)
{
    int fd=tracked_fd;
    OK(roi_close(input));CHECK(*input==NULL && close_calls==1);
    errno=0;CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
    tracked_fd=-1;
}
static void report(const char *name);
static void readonly_mapping_alias_lifetime(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_pin *pin=NULL;
    const void *first=NULL,*again=NULL;
    unsigned char *expected=malloc(4*page_size);
    CHECK(expected!=NULL);
    fill(expected,4*page_size);
    OK(roi_pin_acquire(input,&pin));
    OK(roi_get_readonly_mapping(input,0,&first));
    CHECK(first!=NULL && memcmp(first,expected,4*page_size)==0);
    OK(roi_get_readonly_mapping(input,0,&again));
    CHECK(first==again && memcmp(again,expected,4*page_size)==0);
    CHECK(roi_pin_release(&pin)==ROI_OK && pin==NULL);
    closed(&input);
    free(expected);
    report("sealed_readonly_private_mapping_reused_and_closed_with_owner");
}
static void report(const char *name)
{
    ++reports_passed;
    printf("{\"test\":\"%s\",\"passed\":true,\"initial_page_size\":%zu,\"initial_resident_bytes\":%" PRIu64 ",\"initial_resident_pages\":%" PRIu64 ",\"physical_released_bytes\":%" PRIu64 ",\"punch_calls\":%d}\n",name,page_size,initial_verified_bytes,initial_verified_pages,actual_released,punch_calls);
    fflush(stdout);
}

static void rejected_admission(void)
{
    unsigned char hash[32],wrong[32];
    struct roi_input *input=NULL;
    int fd,original,flags;
    reset_observer();fd=fresh(4*page_size,hash);original=fd;tracked_fd=fd;
    flags=fcntl(fd,F_GETFD);CHECK(flags>=0);
    memcpy(wrong,hash,32);wrong[0]^=1;
    CHECK(admit(&fd,4*page_size,wrong,1<<20,&input)==ROI_INTEGRITY);
    CHECK(input==NULL && fd==original && close_calls==0 && lseek(fd,0,SEEK_CUR)==17);
    CHECK(fcntl(fd,F_GETFD)==flags);
    CHECK(admit(&fd,4*page_size,hash,1,&input)==ROI_RESOURCE);
    CHECK(input==NULL && fd==original && close_calls==0);
    CHECK(admit(&fd,UINT64_MAX,hash,1<<20,&input)!=ROI_OK);
    CHECK(input==NULL && fd==original && close_calls==0);
    CHECK(fchmod(fd,0644)==0);
    CHECK(admit(&fd,4*page_size,hash,1<<20,&input)!=ROI_OK);
    CHECK(input==NULL && fd==original && close_calls==0);
    CHECK(__real_close(fd)==0);tracked_fd=-1;report("rejected_admission_retains_fd_and_offset");
}
static void cache_and_verifier_refusal(void)
{
    const char *names[4]={"cache_query_refusal_before_hash", "cache_count_refusal_before_hash",
        "failed_query_close_overrides_resource_no_retry", "positive_query_close_failure_no_retry"};
    unsigned char hash[32];
    struct roi_input *input;
    int mode,fd,original,flags;
    for (mode=0;mode<4;++mode) {
        reset_observer();input=NULL;fd=fresh(4*page_size,hash);
        original=fd;tracked_fd=fd;flags=fcntl(fd,F_GETFD);CHECK(flags>=0);
        cache_fault=mode==1?2:(mode==3?0:1);
        verifier_close_fault=mode>=2;
        CHECK(admit(&fd,4*page_size,hash,1<<20,&input)==(mode>=2?ROI_IO:ROI_RESOURCE));
        CHECK(fd==original && input==NULL && close_calls==0 && observed_content_reads==0);
        CHECK(admission_query_calls==1 && admission_verifier_closes==1);
        CHECK(cache_fault_hits==(mode==3?0:1));
        CHECK(admission_resident_proved==(mode==3));
        CHECK(fcntl(original,F_GETFD)==flags && lseek(original,0,SEEK_CUR)==17);
        if (mode>=2) {
            CHECK(verifier_replacement_fd==admission_query_fd &&
                  fcntl(verifier_replacement_fd,F_GETFD)>=0);
            CHECK(__real_close(verifier_replacement_fd)==0);
        }
        CHECK(__real_close(original)==0);tracked_fd=-1;
        report(names[mode]);
    }
}
static void pin_lifetime(void)
{
    struct roi_input *input=owner(4*page_size),*same=input;
    struct roi_pin *pin=NULL,*occupied;
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_read_copy(input,0,copy,page_size));OK(roi_pin_acquire(input,&pin));
    occupied=pin;CHECK(roi_pin_acquire(input,&occupied)==ROI_INVALID && occupied==pin);
    CHECK(roi_retire_after_final_use(input,0,page_size,0)==ROI_BUSY);
    CHECK(roi_close(&input)==ROI_BUSY && input==same && close_calls==0 && punch_calls==0);
    OK(roi_get_stats(input,&stats));CHECK(stats.pin_count==1);
    OK(roi_pin_release(&pin));CHECK(pin==NULL);
    OK(roi_get_stats(input,&stats));CHECK(stats.pin_count==0);
    free(copy);closed(&input);report("pins_block_retire_and_close");
}
static void named_and_readonly_rejected(void)
{
    unsigned char hash[32];
    char path[PATH_MAX],procpath[64];
    struct roi_input *input=NULL;
    int fd,readonly;
    reset_observer();fd=fresh_named(4*page_size,hash,path,sizeof(path));tracked_fd=fd;
    CHECK(admit(&fd,4*page_size,hash,1<<20,&input)!=ROI_OK);
    CHECK(input==NULL && close_calls==0 && fcntl(fd,F_GETFD)>=0);
    CHECK(__real_close(fd)==0 && unlink(path)==0);
    tracked_fd=-1;fd=fresh(4*page_size,hash);
    CHECK(snprintf(procpath,sizeof(procpath),"/proc/self/fd/%d",fd)>0);
    readonly=open(procpath,O_RDONLY|O_CLOEXEC);CHECK(readonly>=0);
    CHECK(__real_close(fd)==0);fd=readonly;tracked_fd=fd;
    CHECK(admit(&fd,4*page_size,hash,1<<20,&input)!=ROI_OK);
    CHECK(fd==readonly && input==NULL && fcntl(fd,F_GETFD)>=0 && close_calls==0);
    CHECK(__real_close(fd)==0);tracked_fd=-1;report("named_and_readonly_inputs_not_consumed");
}
static void extra_backing_rejected(void)
{
    unsigned char hash[32];
    struct roi_input *input=NULL;
    struct stat st;
    int fd,original;
    reset_observer();fd=fresh(4*page_size,hash);original=fd;tracked_fd=fd;
    CHECK(__real_fallocate(fd,FALLOC_FL_KEEP_SIZE,(off_t)(4*page_size),(off_t)page_size)==0);
    CHECK(fstat(fd,&st)==0 && st.st_size==(off_t)(4*page_size) && (uint64_t)st.st_blocks*512>4*page_size);
    CHECK(admit(&fd,4*page_size,hash,1<<20,&input)!=ROI_OK);
    CHECK(input==NULL && fd==original && close_calls==0);
    CHECK(__real_close(fd)==0);tracked_fd=-1;report("uncharged_backing_beyond_EOF_rejected");
}
static void retirement_and_guard(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char *copy=malloc(2*page_size),*expected=malloc(4*page_size);
    CHECK(copy && expected);fill(expected,4*page_size);
    OK(roi_read_copy(input,0,copy,2*page_size));CHECK(memcmp(copy,expected,2*page_size)==0);
    OK(roi_retire_after_final_use(input,0,page_size,0));
    CHECK(punch_calls==1 && actual_released==page_size);
    OK(roi_get_stats(input,&stats));CHECK(stats.retired_bytes==page_size && stats.released_backing_bytes==page_size && stats.epoch==1 && !stats.poisoned);
    OK(roi_read_copy(input,page_size,copy,page_size));CHECK(memcmp(copy,expected+page_size,page_size)==0);
    CHECK(roi_read_copy(input,0,copy,page_size)==ROI_RETIRED);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned);
    CHECK(roi_retire_after_final_use(input,page_size,page_size,1)!=ROI_OK && punch_calls==1);
    free(expected);free(copy);closed(&input);report("real_release_and_retired_read_poison");
}
static void refusal_boundaries(void)
{
    struct roi_input *input=owner(4*page_size+7);
    unsigned char *copy=malloc(2*page_size);CHECK(copy!=NULL);
    CHECK(roi_retire_after_final_use(input,0,page_size,0)!=ROI_OK);
    OK(roi_read_copy(input,0,copy,page_size/2));
    OK(roi_read_copy(input,page_size/2,copy,page_size/2));
    CHECK(roi_retire_after_final_use(input,0,page_size,0)!=ROI_OK);
    OK(roi_read_copy(input,0,copy,page_size));
    CHECK(roi_retire_after_final_use(input,0,page_size,1)!=ROI_OK);
    CHECK(roi_retire_after_final_use(input,1,page_size,0)!=ROI_OK);
    CHECK(roi_retire_after_final_use(input,0,page_size-1,0)!=ROI_OK);
    CHECK(roi_retire_after_final_use(input,UINT64_MAX,page_size,0)!=ROI_OK);
    OK(roi_read_copy(input,4*page_size,copy,7));
    CHECK(roi_retire_after_final_use(input,4*page_size,7,0)!=ROI_OK);
    CHECK(punch_calls==0);free(copy);closed(&input);report("uncopied_partial_alignment_epoch_and_overflow_refused");
}
static void late_whole_pin(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_pin *pin=NULL;
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_retire_after_final_use(input,0,page_size,0));
    CHECK(roi_pin_acquire(input,&pin)==ROI_RETIRED && pin==NULL);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && stats.pin_count==0);
    free(copy);closed(&input);report("late_unknown_reader_pin_poison");
}
static void unknown_metadata_change(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    /* Deliberate out-of-contract fault, on this new private test object only. */
    CHECK(fchmod(tracked_fd,0644)==0);
    CHECK(roi_read_copy(input,0,copy,page_size)==ROI_INTEGRITY);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && punch_calls==0);
    free(copy);closed(&input);report("unknown_metadata_change_poison");
}
static void uncertain_retirement(int fault)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_read_copy(input,0,copy,page_size));punch_fault=fault;
    CHECK(roi_retire_after_final_use(input,0,page_size,0)==ROI_IO);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && stats.epoch==0 && stats.retired_bytes==0 && stats.released_backing_bytes==0);
    CHECK(punch_calls==1 && actual_released==(fault==2?page_size:0));
    CHECK(roi_read_copy(input,page_size,copy,page_size)!=ROI_OK);
    CHECK(roi_retire_after_final_use(input,page_size,page_size,0)!=ROI_OK && punch_calls==1);
    punch_fault=0;free(copy);closed(&input);report(fault==2?"uncertain_after_real_punch_poison":"failed_punch_poison");
}
static void corrupted_read(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);memset(copy,0xcc,page_size);
    corrupt_read=1;CHECK(roi_read_copy(input,0,copy,page_size)==ROI_INTEGRITY);
    corrupt_read=0;OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && copy[0]==0xcc && punch_calls==0);
    free(copy);closed(&input);report("page_witness_rejects_corrupted_copy");
}
static int close_error_no_retry(struct roi_input **quarantined)
{
    CHECK(quarantined && !*quarantined);
    *quarantined=owner(4*page_size);
    close_reuse=1;CHECK(roi_close(quarantined)==ROI_IO && *quarantined!=NULL);
    /* Only wrapper counters and the new test-owned replacement FD are read.
     * No owner/query/close retry follows uncertain owner cleanup. Both the sole
     * parent slot and this replacement FD remain live until isolated exit. */
    CHECK(close_calls==1 && replacement_fd==tracked_fd && fcntl(replacement_fd,F_GETFD)>=0);
    CHECK(printf("{\"case\":\"close_EINTR_does_not_close_reused_descriptor\",\"status\":\"EXPECTED_INCOMPLETE_NOT_QUALIFIED\",\"ROI_status\":%d,\"owner_retained\":true,\"replacement_fd_retained\":true,\"owner_retried\":false,\"cleanup_qualified\":false}\n",(int)ROI_IO)>0);
    CHECK(fflush(stdout)==0 && !ferror(stdout));
    return 86;
}

static void final_remaining_verification(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_verify_remaining(input));
    CHECK(roi_retire_after_final_use(input,0,page_size,0)!=ROI_OK && punch_calls==0);
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_retire_after_final_use(input,0,page_size,0));
    OK(roi_verify_remaining(input));OK(roi_get_stats(input,&stats));
    CHECK(!stats.poisoned && stats.retired_bytes==page_size);
    free(copy);closed(&input);report("remaining_verifier_does_not_grant_copy_or_final_use");
}
static void remaining_write_during_own_epoch(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_read_copy(input,0,copy,page_size));punch_fault=3;
    OK(roi_retire_after_final_use(input,0,page_size,0));punch_fault=0;
    CHECK(roi_verify_remaining(input)==ROI_INTEGRITY);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned);
    free(copy);closed(&input);report("remaining_hash_rejects_write_hidden_in_own_epoch");
}
static void occupied_output_slot(void)
{
    struct roi_input *input=owner(4*page_size),*slot=input;
    unsigned char hash[32];
    int fd=fresh(4*page_size,hash),original=fd;
    CHECK(admit(&fd,4*page_size,hash,1<<20,&slot)==ROI_INVALID);
    CHECK(fd==original && slot==input);
    CHECK(__real_close(fd)==0);OK(roi_verify_remaining(input));closed(&input);
    report("occupied_output_slot_does_not_lose_owner");
}
struct worker {
    struct roi_input *input;
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    int ready,finish;
};
static void *read_worker(void *arg)
{
    struct worker *w=arg;
    struct roi_pin *pin=NULL;
    unsigned char *copy=malloc(page_size);size_t i;
    CHECK(copy!=NULL);OK(roi_pin_acquire(w->input,&pin));
    CHECK(pthread_mutex_lock(&w->mutex)==0);w->ready=1;
    CHECK(pthread_cond_signal(&w->condition)==0);
    while (!w->finish) CHECK(pthread_cond_wait(&w->condition,&w->mutex)==0);
    CHECK(pthread_mutex_unlock(&w->mutex)==0);
    for (i=0;i<100;i++) OK(roi_read_copy(w->input,0,copy,page_size));
    OK(roi_pin_release(&pin));free(copy);return NULL;
}
static void concurrent_pin(void)
{
    struct roi_input *input=owner(4*page_size);
    struct worker w;
    pthread_t thread;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    memset(&w,0,sizeof(w));w.input=input;
    CHECK(pthread_mutex_init(&w.mutex,NULL)==0 && pthread_cond_init(&w.condition,NULL)==0);
    OK(roi_read_copy(input,0,copy,page_size));CHECK(pthread_create(&thread,NULL,read_worker,&w)==0);
    CHECK(pthread_mutex_lock(&w.mutex)==0);
    while (!w.ready) CHECK(pthread_cond_wait(&w.condition,&w.mutex)==0);
    CHECK(roi_retire_after_final_use(input,0,page_size,0)==ROI_BUSY && punch_calls==0);
    w.finish=1;CHECK(pthread_cond_signal(&w.condition)==0 && pthread_mutex_unlock(&w.mutex)==0);
    CHECK(pthread_join(thread,NULL)==0);
    OK(roi_retire_after_final_use(input,0,page_size,0));CHECK(actual_released==page_size);
    CHECK(pthread_cond_destroy(&w.condition)==0 && pthread_mutex_destroy(&w.mutex)==0);
    free(copy);closed(&input);report("concurrent_reader_pin_excludes_retirement");
}

/* All oracles come from independent EVP_Digest over the deterministic ORIGINAL
 * fixture, not from ROI cache or the now-punched fd. Include a partial tail. */
static const enum roi_hash_kind hash_kinds[3]={ROI_HASH_MD5,ROI_HASH_SHA1,ROI_HASH_SHA256};
static const size_t hash_sizes[3]={16,20,32};
static void original_oracle(size_t n,unsigned char hashes[3][32],int punched)
{
    const EVP_MD *algorithms[3]={EVP_md5(),EVP_sha1(),EVP_sha256()};
    unsigned char *data=malloc(n);
    unsigned int length;
    size_t i;
    CHECK(data!=NULL);fill(data,n);
    if (punched) memset(data,0,page_size);
    for (i=0;i<3;++i) {
        length=0;
        CHECK(EVP_Digest(data,n,hashes[i],&length,algorithms[i],NULL)==1);
        CHECK(length==hash_sizes[i]);
    }
    free(data);
}
static void unchanged_stats(const struct roi_stats *a,const struct roi_stats *b)
{
    /* Compare fields, never padding. Page-state nonmutation is tested by
     * retirement refusing an uncopied page and accepting a previously copied one. */
    CHECK(a->bytes==b->bytes && a->retired_bytes==b->retired_bytes);
    CHECK(a->released_backing_bytes==b->released_backing_bytes && a->epoch==b->epoch);
    CHECK(a->metadata_bytes==b->metadata_bytes && a->pin_count==b->pin_count);
    CHECK(a->page_size==b->page_size && a->poisoned==b->poisoned);
}
static void expect_hashes(struct roi_input *input,uint64_t epoch,
                          unsigned char expected[3][32])
{
    unsigned char out[48],sentinel[48];
    uint64_t reads=observed_content_reads;
    size_t i;
    memset(sentinel,0xa7,sizeof(sentinel));
    for (i=0;i<3;++i) {
        memcpy(out,sentinel,sizeof(out));
        OK(roi_get_original_hash(input,epoch,hash_kinds[i],out,hash_sizes[i]));
        CHECK(memcmp(out,expected[i],hash_sizes[i])==0);
        CHECK(memcmp(out+hash_sizes[i],sentinel+hash_sizes[i],sizeof(out)-hash_sizes[i])==0);
    }
    CHECK(observed_content_reads==reads); /* A sealed get must never reread. */
}
static void expect_missing(struct roi_input *input,uint64_t epoch)
{
    unsigned char out[48],sentinel[48];
    uint64_t reads=observed_content_reads;
    size_t i;
    memset(sentinel,0x93,sizeof(sentinel));
    for (i=0;i<3;++i) {
        memcpy(out,sentinel,sizeof(out));
        CHECK(roi_get_original_hash(input,epoch,hash_kinds[i],out,hash_sizes[i])==ROI_INVALID);
        CHECK(memcmp(out,sentinel,sizeof(out))==0);
    }
    CHECK(observed_content_reads==reads);
}
static void seal_oracle_and_idempotence(void)
{
    size_t n=4*page_size+7;
    struct roi_input *input=owner(n);
    struct roi_stats before,after;
    unsigned char expected[3][32];
    uint64_t reads;
    original_oracle(n,expected,0);
    OK(roi_get_stats(input,&before));
    expect_missing(input,0);
    reads=observed_content_reads;OK(roi_check_health(input,0));
    CHECK(observed_content_reads==reads);
    OK(roi_seal_original_hashes(input));
    CHECK(observed_content_reads>=reads+5); /* Four complete pages + partial tail. */
    expect_hashes(input,0,expected);
    OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
    reads=observed_content_reads;
    OK(roi_seal_original_hashes(input));
    CHECK(observed_content_reads==reads);
    expect_hashes(input,0,expected);
    OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
    CHECK(roi_retire_after_final_use(input,0,page_size,0)==ROI_INVALID);
    CHECK(punch_calls==0); /* Seal/health/get do not manufacture COPIED. */
    OK(roi_verify_remaining(input));closed(&input);
    report("seal_original_three_digest_oracles_idempotent_no_copy_receipt");
}
static void seal_preserves_pin_and_copied_state(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_pin *pin=NULL;
    struct roi_stats before,after;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_pin_acquire(input,&pin));OK(roi_get_stats(input,&before));
    OK(roi_seal_original_hashes(input));OK(roi_check_health(input,0));
    OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
    CHECK(pin!=NULL && after.pin_count==1);
    CHECK(roi_retire_after_final_use(input,0,page_size,0)==ROI_BUSY && punch_calls==0);
    OK(roi_pin_release(&pin));
    /* A different LIVE page must remain uncopied after sealing. */
    CHECK(roi_retire_after_final_use(input,page_size,page_size,0)==ROI_INVALID);
    OK(roi_retire_after_final_use(input,0,page_size,0));
    CHECK(actual_released==page_size && punch_calls==1);
    OK(roi_verify_remaining(input));free(copy);closed(&input);
    report("seal_preserves_whole_pin_and_existing_LIVE_COPIED_states");
}
static void seal_cap_failure_cleanup(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats baseline,before,after;
    unsigned char hash[32],*copy;
    int fd,original,attempt;
    size_t cap;
    OK(roi_get_stats(input,&baseline));closed(&input);
    /* Exact admitted owner charge, without the removed proof-vector charge.
     * Optional original-seal crypto reservation must still be refused. */
    cap=(size_t)baseline.metadata_bytes;
    reset_observer();fd=fresh(4*page_size,hash);original=fd;
    OK(admit(&fd,4*page_size,hash,cap,&input));
    CHECK(fd==-1);tracked_fd=original;
    OK(roi_get_stats(input,&before));
    for (attempt=0;attempt<3;++attempt) {
        uint64_t reads=observed_content_reads;
        CHECK(roi_seal_original_hashes(input)==ROI_RESOURCE);
        CHECK(observed_content_reads==reads);
        OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
        CHECK(!after.poisoned && after.pin_count==0);
        expect_missing(input,0);OK(roi_check_health(input,0));
    }
    /* Resource failure cannot leave partial hashes, a leaked pin/charge, or
     * disable ordinary SHA256 witness-verified reads and legitimate retirement. */
    copy=malloc(page_size);CHECK(copy!=NULL);
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_retire_after_final_use(input,0,page_size,0));
    OK(roi_check_health(input,1));expect_missing(input,1);
    CHECK(roi_seal_original_hashes(input)==ROI_RETIRED);
    OK(roi_verify_remaining(input));free(copy);closed(&input);
    report("seal_metadata_cap_failure_retry_cleanup_original_primitives_live");
}
static void seal_reverifies_page_witness(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char out[32],sentinel[32];
    uint64_t reads=observed_content_reads;
    /* Return corrupted bytes without changing stat: proves witness validation
     * is necessary, rather than merely detecting an ordinary metadata change. */
    corrupt_read=1;CHECK(roi_seal_original_hashes(input)==ROI_INTEGRITY);
    corrupt_read=0;CHECK(observed_content_reads>reads);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && !stats.pin_count);
    CHECK(!stats.epoch && !stats.retired_bytes && !stats.released_backing_bytes);
    memset(sentinel,0x64,sizeof(sentinel));memcpy(out,sentinel,sizeof(out));
    CHECK(roi_get_original_hash(input,0,ROI_HASH_SHA256,out,sizeof(out))==ROI_INTEGRITY);
    CHECK(memcmp(out,sentinel,sizeof(out))==0 && punch_calls==0);
    CHECK(roi_check_health(input,0)==ROI_INTEGRITY);
    closed(&input);report("seal_rehash_detects_corrupted_verified_page_no_partial_publish");
}
static void sealed_cache_rejects_source_mutation(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char out[32],sentinel[32],changed=0xe1;
    uint64_t reads;
    OK(roi_seal_original_hashes(input));
    /* Deliberate out-of-contract write on our private test descriptor only. */
    CHECK(pwrite(tracked_fd,&changed,1,0)==1);
    /* Force an unmistakable snapshot difference independent of timestamp
     * granularity while retaining the real content-write fault above. */
    CHECK(fchmod(tracked_fd,0400)==0);
    memset(sentinel,0xbb,sizeof(sentinel));memcpy(out,sentinel,sizeof(out));
    reads=observed_content_reads;
    CHECK(roi_get_original_hash(input,0,ROI_HASH_SHA256,out,sizeof(out))==ROI_INTEGRITY);
    CHECK(memcmp(out,sentinel,sizeof(out))==0 && observed_content_reads==reads);
    CHECK(roi_check_health(input,0)==ROI_INTEGRITY);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && punch_calls==0);
    closed(&input);report("sealed_digest_get_checks_current_source_snapshot");
}
static void sealed_original_survives_retirement(void)
{
    size_t n=4*page_size+7;
    struct roi_input *input=owner(n);
    struct roi_stats before,after;
    unsigned char expected[3][32],zeroed[3][32],*copy=malloc(page_size);
    uint64_t reads;
    size_t i;
    CHECK(copy!=NULL);original_oracle(n,expected,0);original_oracle(n,zeroed,1);
    for (i=0;i<3;++i) CHECK(memcmp(expected[i],zeroed[i],hash_sizes[i])!=0);
    OK(roi_seal_original_hashes(input));
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_retire_after_final_use(input,0,page_size,0));
    CHECK(actual_released==page_size && punch_calls==1);
    OK(roi_get_stats(input,&before));
    CHECK(before.epoch==1 && before.retired_bytes==page_size && !before.poisoned);
    reads=observed_content_reads;
    OK(roi_check_health(input,1));expect_hashes(input,1,expected);
    CHECK(roi_seal_original_hashes(input)==ROI_RETIRED);
    CHECK(observed_content_reads==reads);
    OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
    OK(roi_check_live_range(input,page_size,n-page_size));
    OK(roi_verify_remaining(input)); /* Includes the original partial tail. */
    expect_hashes(input,1,expected);
    /* All three original hashes persist through additional legitimate epochs. */
    for (i=1;i<4;++i) {
        OK(roi_read_copy(input,i*page_size,copy,page_size));
        OK(roi_retire_after_final_use(input,i*page_size,page_size,(uint64_t)i));
        OK(roi_check_health(input,(uint64_t)i+1));
        expect_hashes(input,(uint64_t)i+1,expected);
    }
    OK(roi_verify_remaining(input));
    CHECK(actual_released==4*page_size && punch_calls==4);
    free(copy);closed(&input);
    report("health_GONE_exact_epochs_sealed_original_not_punched_zero_digests");
}
static void unsealed_retirement_cannot_seal(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats before,after;
    unsigned char *copy=malloc(page_size);CHECK(copy!=NULL);
    uint64_t reads;
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_retire_after_final_use(input,0,page_size,0));
    OK(roi_get_stats(input,&before));reads=observed_content_reads;
    CHECK(roi_seal_original_hashes(input)==ROI_RETIRED);
    expect_missing(input,1);OK(roi_check_health(input,1));
    CHECK(observed_content_reads==reads);
    OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
    OK(roi_verify_remaining(input));free(copy);closed(&input);
    report("unsealed_retirement_no_late_seal_or_hash_fallback");
}
static void unexpected_epoch_poison(int through_get)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats stats;
    unsigned char out[32],sentinel[32],*copy=malloc(page_size);
    uint64_t reads;
    CHECK(copy!=NULL);OK(roi_seal_original_hashes(input));
    OK(roi_read_copy(input,0,copy,page_size));
    OK(roi_retire_after_final_use(input,0,page_size,0));
    reads=observed_content_reads;
    memset(sentinel,0xd2,sizeof(sentinel));memcpy(out,sentinel,sizeof(out));
    if (through_get)
        CHECK(roi_get_original_hash(input,0,ROI_HASH_SHA256,out,sizeof(out))==ROI_INTEGRITY);
    else
        CHECK(roi_check_health(input,2)==ROI_INTEGRITY);
    CHECK(memcmp(out,sentinel,sizeof(out))==0 && observed_content_reads==reads);
    OK(roi_get_stats(input,&stats));CHECK(stats.poisoned && stats.epoch==1);
    CHECK(stats.pin_count==0 && stats.retired_bytes==page_size);
    CHECK(roi_check_health(input,1)==ROI_INTEGRITY); /* Correct retry cannot clear poison. */
    CHECK(roi_get_original_hash(input,1,ROI_HASH_SHA256,out,sizeof(out))==ROI_INTEGRITY);
    CHECK(memcmp(out,sentinel,sizeof(out))==0);
    CHECK(roi_verify_remaining(input)==ROI_INTEGRITY);
    free(copy);closed(&input);
    report(through_get?"sealed_get_stale_epoch_poison_unchanged_destination":"health_future_epoch_poison_sticky");
}
static void invalid_hash_requests_unchanged(void)
{
    struct roi_input *input=owner(4*page_size);
    struct roi_stats before,after;
    unsigned char out[64],sentinel[64],expected[3][32];
    const size_t bad_sizes[4]={0,1,33,SIZE_MAX};
    size_t i,j;
    uint64_t reads;
    original_oracle(4*page_size,expected,0);OK(roi_seal_original_hashes(input));
    OK(roi_get_stats(input,&before));reads=observed_content_reads;
    memset(sentinel,0x37,sizeof(sentinel));
    for (i=0;i<3;++i) {
        for (j=0;j<4;++j) {
            memcpy(out,sentinel,sizeof(out));
            CHECK(roi_get_original_hash(input,0,hash_kinds[i],out,bad_sizes[j])==ROI_INVALID);
            CHECK(memcmp(out,sentinel,sizeof(out))==0);
        }
        memcpy(out,sentinel,sizeof(out));
        CHECK(roi_get_original_hash(input,0,hash_kinds[i],out,hash_sizes[i]-1)==ROI_INVALID);
        CHECK(memcmp(out,sentinel,sizeof(out))==0);
        CHECK(roi_get_original_hash(input,0,hash_kinds[i],out,hash_sizes[i]+1)==ROI_INVALID);
        CHECK(memcmp(out,sentinel,sizeof(out))==0);
    }
    memcpy(out,sentinel,sizeof(out));
    CHECK(roi_get_original_hash(input,0,(enum roi_hash_kind)-1,out,32)==ROI_INVALID);
    CHECK(memcmp(out,sentinel,sizeof(out))==0);
    CHECK(roi_get_original_hash(input,0,(enum roi_hash_kind)999,out,32)==ROI_INVALID);
    CHECK(memcmp(out,sentinel,sizeof(out))==0);
    CHECK(roi_get_original_hash(input,0,ROI_HASH_SHA256,NULL,32)==ROI_INVALID);
    CHECK(roi_get_original_hash(NULL,0,ROI_HASH_SHA256,out,32)==ROI_INVALID);
    CHECK(memcmp(out,sentinel,sizeof(out))==0 && observed_content_reads==reads);
    OK(roi_get_stats(input,&after));unchanged_stats(&before,&after);
    expect_hashes(input,0,expected);OK(roi_verify_remaining(input));closed(&input);
    report("invalid_digest_kind_exact_size_nulls_unchanged_destination");
}

int main(int argc,char **argv)
{
    struct roi_input *quarantined;
    long page;
    roi_test_startup_barrier();
    quarantined=NULL;
    /* This isolated diagnostic has no cancellation-recovery contract. */
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL)==0);
    page=sysconf(_SC_PAGESIZE);CHECK(page>0 && page<=65536);page_size=(size_t)page;
    alarm(30);
    CHECK(argc==1 || argc==2);
    if (argc==2) {
        CHECK(strcmp(argv[1],"--quarantine-owner-close")==0);
        return close_error_no_retry(&quarantined);
    }
    rejected_admission();cache_and_verifier_refusal();named_and_readonly_rejected();extra_backing_rejected();pin_lifetime();retirement_and_guard();refusal_boundaries();
    late_whole_pin();unknown_metadata_change();
    uncertain_retirement(1);uncertain_retirement(2);corrupted_read();concurrent_pin();
    final_remaining_verification();remaining_write_during_own_epoch();occupied_output_slot();
    seal_oracle_and_idempotence();seal_preserves_pin_and_copied_state();
    seal_cap_failure_cleanup();seal_reverifies_page_witness();sealed_cache_rejects_source_mutation();
    sealed_original_survives_retirement();unsealed_retirement_cannot_seal();
    unexpected_epoch_poison(0);unexpected_epoch_poison(1);invalid_hash_requests_unchanged();
    readonly_mapping_alias_lifetime();
    CHECK(reports_passed==30);
    printf("{\"tests_passed\":%u,\"scanner_integrated\":false,\"full_size_qualified\":false}\n",reports_passed);
    return 0;
}
