/* Private fixed-record domain verifier, compiled only into ram_owned_input.c.
 * No payload input reads, mappings, new allocations or host control writes.
 * Trust: the external host preserves protected controls; this is not proof
 * against host administrator changes. Record and all metadata reads are bounded.
 */
#include <sys/statvfs.h>
#define ROI_DOMAIN_BYTES ROI_DOMAIN_RECORD_BYTES
#define ROI_SERVICE_DOMAIN_BYTES ROI_SERVICE_DOMAIN_RECORD_BYTES
#define ROI_DOMAIN_MAGIC "CLARMD01"
#define ROI_SERVICE_DOMAIN_MAGIC "CLASVC02"
#define ROI_DOMAIN_DOCKER 1U
#define ROI_DOMAIN_SERVICE 2U
static int roi_domain_nonzero(const unsigned char *p, size_t length)
{
    unsigned char value = 0; size_t i;
    for (i = 0; i < length; ++i) value |= p[i];
    return value != 0;
}
static uint64_t roi_domain_u64(const unsigned char *r, size_t index)
{
    size_t i; uint64_t value = 0;
    for (i = 0; i < 8; ++i) value |= (uint64_t)r[8 + index * 8 + i] << (8 * i);
    return value;
}
static void roi_domain_hex(const unsigned char *in, size_t count, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < count; ++i) { out[i*2] = digits[in[i]>>4]; out[i*2+1] = digits[in[i]&15]; }
    out[count*2] = 0;
}
static int roi_domain_read(const char *path, char *out, size_t cap)
{
    int fd, result = 0; size_t used = 0; ssize_t got;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    while (used + 1 < cap) {
        got = read(fd, out + used, cap - used - 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { result = -1; break; }
        if (!got) { out[used] = 0; result = 1; break; }
        used += (size_t)got;
    }
    if (close(fd) != 0) result = -1;
    return result;
}
static int roi_domain_decimal(const char *s, uint64_t *out)
{
    uint64_t value = 0; size_t i;
    if (!s || !*s) return 0;
    for (i = 0; s[i] && s[i] != '\n'; ++i) {
        unsigned digit;
        if (s[i] < '0' || s[i] > '9') return 0;
        digit = (unsigned)(s[i] - '0');
        if (value > (UINT64_MAX - digit) / 10) return 0;
        value = value * 10 + digit;
    }
    if (s[i] && s[i+1]) return 0;
    *out = value; return 1;
}
static int roi_domain_namespace(const char *name, uint64_t dev, uint64_t ino)
{
    struct stat value; char path[80];
    if (snprintf(path, sizeof(path), "/proc/self/ns/%s", name) < 0) return 0;
    return stat(path, &value) == 0 && (uint64_t)value.st_dev == dev && (uint64_t)value.st_ino == ino;
}
static int roi_domain_start_ticks(uint64_t *out)
{
    char buffer[4096], *p, *end, *token, *save = NULL;
    size_t field = 0;
    if (roi_domain_read("/proc/1/stat", buffer, sizeof(buffer)) != 1) return 0;
    p = strrchr(buffer, ')');
    if (!p || p[1] != ' ') return 0;
    for (token = strtok_r(p+2, " ", &save); token; token = strtok_r(NULL, " ", &save)) {
        if (field++ == 19) {
            errno = 0; *out = strtoull(token, &end, 10);
            return !errno && *token && !*end && *out > 0;
        }
    }
    return 0;
}
static int roi_domain_status(void)
{
    char buffer[4096], *line, *save = NULL;
    unsigned seen = 0, i;
    static const char *names[] = {"CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"};
    if (roi_domain_read("/proc/self/status", buffer, sizeof(buffer)) != 1) return 0;
    for (line = strtok_r(buffer, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        for (i = 0; i < 5; ++i) {
            if (strncmp(line, names[i], strlen(names[i])) == 0) {
                char *end, *p = line + strlen(names[i]); unsigned long long value;
                if (seen & (1U << i)) return 0;
                while (*p == ' ' || *p == '\t') ++p;
                errno = 0; value = strtoull(p, &end, 16);
                if (errno || end == p || *end || value) return 0;
                seen |= 1U << i;
            }
        }
        if (strncmp(line, "NoNewPrivs:", 11) == 0) {
            char *p = line + 11;
            while (*p == ' ' || *p == '\t') ++p;
            if (strcmp(p, "1") != 0 || (seen & 32)) return 0;
            seen |= 32;
        }
    }
    return seen == 63;
}
static int roi_domain_boot(const unsigned char *expected)
{
    char buffer[80], hex[33]; size_t i, at = 0;
    roi_domain_hex(expected, 16, hex);
    if (roi_domain_read("/proc/sys/kernel/random/boot_id", buffer, sizeof(buffer)) != 1 ||
        strlen(buffer) != 37 || buffer[36] != '\n') return 0;
    for (i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (buffer[i] != '-') return 0; }
        else if (buffer[i] != hex[at++]) return 0;
    }
    return at == 32;
}
static int roi_domain_controls(const unsigned char *record, size_t boot_offset)
{
    struct stat s; struct statfs fs; struct statvfs vfs;
    char value[128], path[128]; uint64_t number, ticks;
    size_t i;
    static const char *names[] = {"memory.max", "memory.swap.max", "memory.swap.current"};
    if (getuid() == 0 || getuid() != geteuid() ||
        (uint64_t)geteuid() != roi_domain_u64(record, 2) ||
        (uint64_t)getegid() != roi_domain_u64(record, 3) ||
        getppid() != 1 || !roi_domain_start_ticks(&ticks) || ticks != roi_domain_u64(record, 1) ||
        !roi_domain_status()) return 0;
    if (roi_domain_read("/proc/self/cgroup", value, sizeof(value)) != 1 || strcmp(value, "0::/\n")) return 0;
    if (stat("/sys/fs/cgroup", &s) != 0 || s.st_uid != 0 || (s.st_mode & 0022) ||
        (uint64_t)s.st_dev != roi_domain_u64(record, 4) ||
        (uint64_t)s.st_ino != roi_domain_u64(record, 5) ||
        statfs("/sys/fs/cgroup", &fs) != 0 || fs.f_type != CGROUP2_SUPER_MAGIC ||
        statvfs("/sys/fs/cgroup", &vfs) != 0 || !(vfs.f_flag & ST_RDONLY)) return 0;
    if (!roi_domain_namespace("user", roi_domain_u64(record,6), roi_domain_u64(record,7)) ||
        !roi_domain_namespace("cgroup", roi_domain_u64(record,8), roi_domain_u64(record,9)) ||
        !roi_domain_namespace("pid", roi_domain_u64(record,10), roi_domain_u64(record,11)) ||
        !roi_domain_boot(record + boot_offset)) return 0;
    if (roi_domain_read("/sys/fs/cgroup/cgroup.type", value, sizeof(value)) != 1 ||
        strcmp(value, "domain\n")) return 0;
    for (i = 0; i < 3; ++i) {
        if (snprintf(path, sizeof(path), "/sys/fs/cgroup/%s", names[i]) < 0 ||
            lstat(path, &s) != 0 || !S_ISREG(s.st_mode) || s.st_uid != 0 || (s.st_mode & 0022) ||
            roi_domain_read(path, value, sizeof(value)) != 1 || !roi_domain_decimal(value, &number) ||
            number != (i == 0 ? roi_domain_u64(record,12) : 0)) return 0;
    }
    return 1;
}
static enum roi_status roi_domain_prepare(int fd, uint64_t bytes, const unsigned char source_hash[32],
    const unsigned char expected_record_hash[32], const unsigned char nonce[32],
    struct roi_domain_binding *out)
{
    struct stat first, last; struct statvfs fs;
    unsigned char raw[ROI_SERVICE_DOMAIN_BYTES+1], hash[32];
    unsigned int hash_length = 0, kind; ssize_t got; size_t used = 0, i, length;
    size_t nonce_offset, source_offset, boot_offset;
    int flags;
    if (fd < 0 || !bytes || !source_hash || !expected_record_hash || !nonce || !out) return ROI_INVALID;
    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fstat(fd, &first) != 0 || fstatvfs(fd, &fs) != 0) return ROI_IO;
    if ((flags & O_ACCMODE) != O_RDONLY || !S_ISREG(first.st_mode) || first.st_uid != 0 ||
        (first.st_mode & 07777) != 0444 || first.st_nlink != 1 ||
        (first.st_size != ROI_DOMAIN_BYTES && first.st_size != ROI_SERVICE_DOMAIN_BYTES) ||
        !(fs.f_flag & ST_RDONLY)) return ROI_INVALID;
    length = (size_t)first.st_size;
    while (used < length + 1) {
        got = pread(fd, raw+used, length + 1-used, (off_t)used);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) return ROI_IO;
        if (!got) break;
        used += (size_t)got;
    }
    if (used != length) return ROI_INVALID;
    if (length == ROI_DOMAIN_BYTES && !memcmp(raw, ROI_DOMAIN_MAGIC, 8)) {
        kind = ROI_DOMAIN_DOCKER; nonce_offset = 152; source_offset = 184; boot_offset = 280;
        for (i = 296; i < length; ++i) if (raw[i]) return ROI_INVALID;
    } else if (length == ROI_SERVICE_DOMAIN_BYTES && !memcmp(raw, ROI_SERVICE_DOMAIN_MAGIC, 8)) {
        static const unsigned required[] = {1,2,3,4,5,6,7,8,9,10,11,12,15,16,17,18,19};
        kind = ROI_DOMAIN_SERVICE; nonce_offset = 168; source_offset = 200; boot_offset = 296;
        for (i = 328; i < length; ++i) if (raw[i]) return ROI_INVALID;
        for (i = 0; i < sizeof(required)/sizeof(required[0]); ++i)
            if (!roi_domain_u64(raw, required[i])) return ROI_INTEGRITY;
        if (roi_domain_u64(raw,16) == roi_domain_u64(raw,18) ||
            !roi_domain_nonzero(raw + 264, 32) || !roi_domain_nonzero(raw + 312, 16)) return ROI_INTEGRITY;
    } else return ROI_INVALID;
    if (EVP_Digest(raw, length, hash, &hash_length, EVP_sha256(), NULL) != 1 || hash_length != 32)
        return ROI_RESOURCE;
    if (memcmp(hash, expected_record_hash, 32) || memcmp(raw+nonce_offset, nonce, 32) ||
        memcmp(raw+source_offset, source_hash, 32) || roi_domain_u64(raw,15) != bytes ||
        roi_domain_u64(raw,0) != 1 || !roi_domain_u64(raw,1) || !roi_domain_u64(raw,16) ||
        !roi_domain_u64(raw,17) || roi_domain_u64(raw,13) || roi_domain_u64(raw,14) ||
        !roi_domain_u64(raw,12) || roi_domain_u64(raw,12) > (UINT64_C(55)<<30))
        return ROI_INTEGRITY;
    if (!roi_domain_controls(raw, boot_offset)) return ROI_RESOURCE;
    if (fstat(fd, &last) != 0) return ROI_IO;
    if (!roi_same_snapshot(&first, &last)) return ROI_INTEGRITY;
    out->snapshot = first; memset(out->record, 0, sizeof(out->record));
    memcpy(out->record, raw, length); out->kind = kind;
    memcpy(out->record_sha256, hash, 32);
    return ROI_OK;
}
static enum roi_status roi_domain_health(int fd, const struct roi_domain_binding *old)
{
    struct roi_domain_binding current;
    enum roi_status status;
    size_t source_offset, nonce_offset;
    if (old->kind == ROI_DOMAIN_DOCKER) { source_offset = 184; nonce_offset = 152; }
    else if (old->kind == ROI_DOMAIN_SERVICE) { source_offset = 200; nonce_offset = 168; }
    else return ROI_INVALID;
    status = roi_domain_prepare(fd, roi_domain_u64(old->record,15), old->record+source_offset,
        old->record_sha256, old->record+nonce_offset, &current);
    if (status == ROI_OK && (old->kind != current.kind || !roi_same_snapshot(&old->snapshot, &current.snapshot))) status = ROI_INTEGRITY;
    return status;
}
static void roi_domain_receipt(const struct roi_domain_binding *binding, struct roi_residency_receipt *out)
{
    const unsigned char *r = binding->record;
    out->domain_cgroup_device = roi_domain_u64(r,4);
    out->domain_cgroup_inode = roi_domain_u64(r,5);
    out->domain_memory_cap = roi_domain_u64(r,12);
    out->domain_producer_start_ticks = roi_domain_u64(r,1);
    out->domain_admission_time_ns = roi_domain_u64(r,17);
    out->domain_record_device = (uint64_t)binding->snapshot.st_dev;
    out->domain_record_inode = (uint64_t)binding->snapshot.st_ino;
    out->domain_kind = binding->kind;
    roi_domain_hex(binding->record_sha256,32,out->domain_record_sha256);
    if (binding->kind == ROI_DOMAIN_SERVICE) {
        roi_domain_hex(r+168,32,out->domain_nonce);
        roi_domain_hex(r+232,32,out->domain_ack_sha256);
        roi_domain_hex(r+264,32,out->domain_service_identity_sha256);
        out->domain_container_id[0] = 0;
    } else {
        roi_domain_hex(r+152,32,out->domain_nonce);
        roi_domain_hex(r+216,32,out->domain_ack_sha256);
        roi_domain_hex(r+248,32,out->domain_container_id);
        out->domain_service_identity_sha256[0] = 0;
    }
}
enum roi_status roi_check_domain_fd(int fd, uint64_t bytes, const unsigned char source_hash[32],
    const unsigned char record_hash[32], const unsigned char nonce[32])
{
    struct roi_domain_binding binding;
    return roi_domain_prepare(fd, bytes, source_hash, record_hash, nonce, &binding);
}
