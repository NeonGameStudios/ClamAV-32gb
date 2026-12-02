/* R28 SOURCE ONLY / UNCOMPILED / UNRUN.
 * Shared diagnostic startup barrier, extracted from the range harness.
 * This gates first fixture/ROI work, not ELF constructors or library loading.
 * The supervising parent must authenticate the native process and independently
 * pinned executable/library set before sending ACK; a nonce alone is not proof.
 * The parent supplies distinct anonymous pipes, writes one exact ACK and closes
 * its sole ACK writer. EOF is required before RELEASED; no trailing ACK bytes.
 * Invoke once as the first main operation. No fixture, owner or worker exists.
 * Failures terminate this isolated diagnostic without returning to test work;
 * parent containment/reaping and raw evidence remain required. No recovery or
 * full cancellation/cleanup guarantee is claimed. No generic scanner API.
 * Define ROI_STARTUP_REQUIRE to a terminating assertion before including.
 */
#ifndef CLAMAV_TEST_RAM_OWNED_STARTUP_H
#define CLAMAV_TEST_RAM_OWNED_STARTUP_H
#ifndef ROI_STARTUP_REQUIRE
#error "ROI_STARTUP_REQUIRE must terminate on a false condition"
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Test-only native startup witness/ACK. First main action, before no_swap,
 * any fixture/test/ROI call. Inherited anonymous pipes are the sole transport.
 * Missing/invalid channels fail; there is no legacy/unbarriered fallback. */
static double roi_test_startup_now(void)
{
    struct timespec ts;
    ROI_STARTUP_REQUIRE(clock_gettime(CLOCK_MONOTONIC,&ts)==0);
    return (double)ts.tv_sec+(double)ts.tv_nsec/1000000000.0;
}
static int roi_test_startup_fd(const char *name,int direction)
{
    const char *text=getenv(name);
    char *end;
    long value;
    struct stat st;
    int flags;
    ROI_STARTUP_REQUIRE(text && *text);errno=0;value=strtol(text,&end,10);
    ROI_STARTUP_REQUIRE(errno==0 && *end=='\0' && value>=3 && value<=1048575);
    flags=fcntl((int)value,F_GETFL);
    ROI_STARTUP_REQUIRE(flags>=0 && (flags&O_ACCMODE)==direction);
    ROI_STARTUP_REQUIRE(fstat((int)value,&st)==0 && S_ISFIFO(st.st_mode));
    ROI_STARTUP_REQUIRE(fcntl((int)value,F_SETFL,flags|O_NONBLOCK)==0);
    return (int)value;
}
static void roi_test_startup_poll(int fd,short events,double deadline)
{
    struct pollfd p;
    double left;
    int result,ms;
    for (;;) {
        left=deadline-roi_test_startup_now();ROI_STARTUP_REQUIRE(left>0.0);
        ms=(int)(left*1000.0);if (ms<1) ms=1;if (ms>20) ms=20;
        memset(&p,0,sizeof(p));p.fd=fd;p.events=events;
        result=poll(&p,1,ms);
        if (result<0 && errno==EINTR) continue;
        ROI_STARTUP_REQUIRE(result>=0);
        if (!result) continue;
        ROI_STARTUP_REQUIRE(!(p.revents&(POLLERR|POLLNVAL)) &&
            ((p.revents&events) || (events==POLLIN && (p.revents&POLLHUP))));return;
    }
}
static void roi_test_startup_packet(int fd,const char *data,size_t length,double deadline)
{
    ssize_t result;
    ROI_STARTUP_REQUIRE(length>0 && length<=512);
    for (;;) {
        ROI_STARTUP_REQUIRE(roi_test_startup_now()<deadline);
        result=write(fd,data,length);
        if (result<0 && errno==EINTR) continue;
        if (result<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
            roi_test_startup_poll(fd,POLLOUT,deadline);continue;
        }
        ROI_STARTUP_REQUIRE(result==(ssize_t)length);return; /* one PIPE_BUF-bounded packet */
    }
}
static void roi_test_startup_barrier(void)
{
    double deadline=roi_test_startup_now()+2.0;
    const char *nonce=getenv("ROI_RUNTIME_NONCE");
    int witness=roi_test_startup_fd("ROI_RUNTIME_WITNESS_FD",O_WRONLY);
    int ack=roi_test_startup_fd("ROI_RUNTIME_ACK_FD",O_RDONLY);
    struct stat witness_stat,ack_stat;
    FILE *stream;
    char line[4096],packet[512],expected[192],received[192],*p,*end;
    unsigned long long ticks;
    unsigned field,i;
    size_t used=0;
    ssize_t got;
    int bytes,expected_bytes;
    ROI_STARTUP_REQUIRE(witness!=ack && nonce && strlen(nonce)==64);
    ROI_STARTUP_REQUIRE(fstat(witness,&witness_stat)==0 && fstat(ack,&ack_stat)==0);
    ROI_STARTUP_REQUIRE(witness_stat.st_dev!=ack_stat.st_dev || witness_stat.st_ino!=ack_stat.st_ino);
    for (i=0;i<64;++i) ROI_STARTUP_REQUIRE((nonce[i]>='0' && nonce[i]<='9') || (nonce[i]>='a' && nonce[i]<='f'));
    stream=fopen("/proc/self/stat","r");ROI_STARTUP_REQUIRE(stream);
    ROI_STARTUP_REQUIRE(fgets(line,sizeof(line),stream) && strchr(line,'\n') && !ferror(stream));
    ROI_STARTUP_REQUIRE(fclose(stream)==0);p=strrchr(line,')');ROI_STARTUP_REQUIRE(p);++p;
    for (field=3;field<22;++field) {
        while (*p==' ') ++p;
        ROI_STARTUP_REQUIRE(*p && *p!='\n');while (*p && *p!=' ') ++p;
    }
    while (*p==' ') ++p;
    ROI_STARTUP_REQUIRE(*p>='0' && *p<='9');errno=0;ticks=strtoull(p,&end,10);
    ROI_STARTUP_REQUIRE(errno==0 && ticks>0 && end!=p && *end==' ');
    bytes=snprintf(packet,sizeof(packet),"{\"protocol\":\"ROI-STARTUP-v1\",\"nonce\":\"%s\",\"pid\":%ld,\"start_ticks\":%llu}\n",nonce,(long)getpid(),ticks);
    ROI_STARTUP_REQUIRE(bytes>0 && (size_t)bytes<sizeof(packet));roi_test_startup_packet(witness,packet,(size_t)bytes,deadline);
    expected_bytes=snprintf(expected,sizeof(expected),"ACK %s %ld %llu\n",nonce,(long)getpid(),ticks);
    ROI_STARTUP_REQUIRE(expected_bytes>0 && (size_t)expected_bytes<sizeof(expected));
    for (;;) {
        ROI_STARTUP_REQUIRE(roi_test_startup_now()<deadline && used<sizeof(received));
        got=read(ack,received+used,sizeof(received)-used);
        if (got<0 && errno==EINTR) continue;
        if (got<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) { roi_test_startup_poll(ack,POLLIN,deadline);continue; }
        ROI_STARTUP_REQUIRE(got>0);used+=(size_t)got;
        if (memchr(received,'\n',used)) break;
    }
    ROI_STARTUP_REQUIRE(used==(size_t)expected_bytes && memcmp(received,expected,used)==0 && roi_test_startup_now()<deadline);
    /* The supervising parent must close its sole ACK writer. Waiting for EOF
     * rejects split/trailing frames as well as bytes coalesced with the ACK.
     * All reads/polls remain inside the original two-second deadline. */
    for (;;) {
        ROI_STARTUP_REQUIRE(roi_test_startup_now()<deadline);
        got=read(ack,received,1);
        if (got<0 && errno==EINTR) continue;
        if (got<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
            roi_test_startup_poll(ack,POLLIN,deadline);continue;
        }
        ROI_STARTUP_REQUIRE(got==0);break;
    }
    ROI_STARTUP_REQUIRE(close(ack)==0);
    bytes=snprintf(packet,sizeof(packet),"{\"protocol\":\"ROI-STARTUP-RELEASED-v1\",\"nonce\":\"%s\",\"pid\":%ld,\"start_ticks\":%llu}\n",nonce,(long)getpid(),ticks);
    ROI_STARTUP_REQUIRE(bytes>0 && (size_t)bytes<sizeof(packet));roi_test_startup_packet(witness,packet,(size_t)bytes,deadline);
    ROI_STARTUP_REQUIRE(close(witness)==0 && roi_test_startup_now()<deadline);
    /* Only now can execution proceed to any pre-existing fixture/ROI code. */
}

#endif
