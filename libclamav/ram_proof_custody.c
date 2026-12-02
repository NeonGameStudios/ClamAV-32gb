#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ram_proof_custody.h"
#include <errno.h>

#if defined(__linux__) && defined(__x86_64__) && !defined(__ILP32__) && \
    defined(__GNUC__) && defined(__GLIBC__) && __GCC_ATOMIC_INT_LOCK_FREE == 2 && \
    __GCC_ATOMIC_LLONG_LOCK_FREE == 2 && __GCC_ATOMIC_POINTER_LOCK_FREE == 2
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/random.h>
#include <unistd.h>

/* Epoch never wraps; FREE retains its old epoch until allocation claims reuse.
 * Mutable fields are accessed only by the current phase owner. HELD/HELD_ACTIVE are
 * immutable. No record lock is taken by stale-token queries. */
#define RPC_STATE_BITS 4U
#define RPC_PHASE_MASK UINT64_C(15)
#define RPC_EPOCH_MAX (UINT64_MAX >> RPC_STATE_BITS)
enum rpc_phase { RPC_FREE = 0, RPC_RESERVED, RPC_ACTIVE, RPC_BORROWED,
                 RPC_RETURNED, RPC_UNMAPPING, RPC_HELD,
                 RPC_RETAINING, RPC_HELD_ACTIVE };
struct rpc_record {
    uint64_t word;
    uint64_t device, inode, bytes, allocated, charge;
    void *address;
    enum rpc_ownership_phase original_phase;
    enum rpc_retention_reason retained_reason;
    unsigned int unmap_attempted;
    int unmap_errno;
};
static struct rpc_record records[RPC_SLOT_COUNT];
static unsigned int gate; /* allocation/initialization ONLY */
static unsigned int ready; /* 0 cold, 1 initializing, 2 initialized, 3 failed */
/* Cold initializer owns these; ready release-publishes initialization_failure.
 * A nonnull loader reference is deliberately never passed to dlclose, including
 * a reference whose identity check failed. At most one is acquired per image.
 * This also avoids running an unrelated destructor on the initialization path. */
static enum rpc_status initialization_failure = RPC_UNSUPPORTED;
static void *module_reference;
static unsigned int identity_ready;
static unsigned int child_refused;
static unsigned int uncertain;
static uint64_t obligation;
static uint64_t active_slots; /* includes acquisition and final cleanup actions */
/* Immutable after identity_ready release; only idle child can replace its copy. */
static uint64_t process_pid, process_generation, process_nonce[4];
/* Allocation-gate-only state; existing-token paths must never access it. */
static unsigned int nonce_refresh_needed;
static unsigned int nonce_failed;
/* No lazy TLS allocation inside handlers. Four bytes per thread are additional
 * metadata, not part of the fixed record array or backing obligation cap. */
static __thread unsigned int fork_owned __attribute__((tls_model("initial-exec")));

static uint64_t rpc_word(uint64_t epoch, enum rpc_phase phase)
{
    return (epoch << RPC_STATE_BITS) | (uint64_t)phase;
}
static int rpc_try_gate(void)
{
    unsigned int expected;
    expected = 0;
    return __atomic_compare_exchange_n(&gate, &expected, 1, 0,
                                       __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static void rpc_drop_gate(void)
{
    __atomic_store_n(&gate, 0, __ATOMIC_RELEASE);
}
static void rpc_fork_prepare(void)
{
    fork_owned = 0;
    if (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) == 2)
        fork_owned = (unsigned int)rpc_try_gate();
}
static void rpc_fork_parent(void)
{
    if (fork_owned) rpc_drop_gate();
    fork_owned = 0;
}
static void rpc_fork_child(void)
{
    int idle;
    idle = fork_owned && !__atomic_load_n(&child_refused, __ATOMIC_RELAXED) &&
           !__atomic_load_n(&uncertain, __ATOMIC_SEQ_CST);
    if (idle) {
        if (__atomic_load_n(&active_slots, __ATOMIC_ACQUIRE) != 0 ||
            __atomic_load_n(&obligation, __ATOMIC_ACQUIRE) != 0 ||
            process_generation == UINT64_MAX) idle = 0;
    }
    if (idle) {
        /* No live token operations can exist here; child copy only. */
        __atomic_store_n(&identity_ready, 0, __ATOMIC_RELEASE);
        process_pid = (uint64_t)getpid();
        ++process_generation;
        nonce_refresh_needed = 1;
        rpc_drop_gate();
    } else {
        /* Preserve inherited records, counts and possible unpublished address. */
        __atomic_store_n(&child_refused, 1, __ATOMIC_RELEASE);
    }
    fork_owned = 0;
}
/* Loader calls are confined to cold ordinary-thread initialization, with
 * cancellation disabled. The embedding caller must keep this invocation's
 * module alive until it returns, and must not enter from a loader constructor,
 * destructor, audit hook, signal handler or an atfork callback. This is not a
 * repair for concurrent dlclose of executing code or hostile loader interposition.
 * GNU ELF x86-64 supports these local function-address conversions. */
struct rpc_module_anchor { const void *address; size_t bytes; };
struct rpc_module_search {
    const struct rpc_module_anchor *anchors;
    size_t count;
    int found_main;
};
static int rpc_module_contains(const struct dl_phdr_info *info,
                               const struct rpc_module_anchor *anchor)
{
    uintptr_t address, base, start;
    size_t i;
    address = (uintptr_t)anchor->address;
    base = (uintptr_t)info->dlpi_addr;
    if (!anchor->bytes) return 0;
    for (i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || ph->p_vaddr > UINTPTR_MAX - base)
            continue;
        start = base + (uintptr_t)ph->p_vaddr;
        if (ph->p_memsz > UINTPTR_MAX - start || address < start)
            continue;
        if (address - start <= ph->p_memsz &&
            anchor->bytes <= ph->p_memsz - (address - start)) return 1;
    }
    return 0;
}
static int rpc_module_find(struct dl_phdr_info *info, size_t bytes, void *opaque)
{
    struct rpc_module_search *search = opaque;
    size_t i;
    if (bytes < offsetof(struct dl_phdr_info, dlpi_phnum) + sizeof(info->dlpi_phnum) ||
        !info->dlpi_name || !info->dlpi_phdr || !info->dlpi_phnum) return 0;
    for (i = 0; i < search->count; ++i) {
        if (!rpc_module_contains(info, &search->anchors[i])) return 0;
    }
    /* The main executable has an empty loader name. A static archive linked
     * into a plugin instead has that plugin's nonempty image name. No pathname,
     * /proc/self/exe, load-bias uniqueness or ELF-header-location inference. */
    search->found_main = info->dlpi_name[0] == '\0';
    return 1;
}
static enum rpc_status rpc_pin_module(void)
{
    const struct rpc_module_anchor anchors[] = {
        {records, sizeof(records)}, {&ready, sizeof(ready)},
        {(const void *)rpc_fork_prepare, 1},
        {(const void *)rpc_fork_parent, 1},
        {(const void *)rpc_fork_child, 1},
        {(const void *)rpc_pin_module, 1}
    };
    struct rpc_module_search search = {anchors, sizeof(anchors) / sizeof(anchors[0]), 0};
    struct link_map *actual = NULL, *pinned = NULL;
    Dl_info info;
    Lmid_t namespace_id;
    size_t i;
    /* Includes PIE and truly static main images without requiring a dynamic
     * symbol table. All anchors must lie in this one loaded image's PT_LOADs. */
    if (dl_iterate_phdr(rpc_module_find, &search) != 1)
        return RPC_MODULE_UNAVAILABLE;
    if (search.found_main) return RPC_OK;
    /* Only a verified non-main loaded image reaches dynamic-symbol introspection.
     * Local anchors cannot be preempted to another library by public symbol binding. */
    for (i = 0; i < search.count; ++i) {
        void *extra = NULL;
        if (!dladdr1(anchors[i].address, &info, &extra, RTLD_DL_LINKMAP) || !extra)
            return RPC_MODULE_UNAVAILABLE;
        if (!i) actual = (struct link_map *)extra;
        else if (actual != (struct link_map *)extra) return RPC_MODULE_UNAVAILABLE;
    }
    if (!actual || !actual->l_name || !actual->l_name[0] ||
        dlinfo(actual, RTLD_DI_LMID, &namespace_id) != 0 || namespace_id < 0)
        return RPC_MODULE_UNAVAILABLE;
    /* Never create a namespace or load a pathname replacement. Retain exactly
     * one existing-image reference in its own namespace; identity must match.
     * Failure leaves ready failed, with no mappings or registered callbacks.
     * A nonnull mismatched/unverifiable reference is conservatively retained. */
    module_reference = dlmopen(namespace_id, actual->l_name, RTLD_NOLOAD | RTLD_NOW);
    if (!module_reference ||
        dlinfo(module_reference, RTLD_DI_LINKMAP, &pinned) != 0 || pinned != actual)
        return RPC_MODULE_UNAVAILABLE;
    return RPC_OK;
}
/* Allocation gate held. One bounded nonblocking request; exact bytes required.
 * No cold initialization or entropy call is reachable from owner operations. */
static enum rpc_status rpc_refresh_nonce(void)
{
#if defined(SYS_getrandom) && defined(GRND_NONBLOCK)
    uint64_t fresh[4];
    long count;
    unsigned int i;
#endif
    if (nonce_failed) return RPC_IDENTITY_UNAVAILABLE;
    if (!nonce_refresh_needed) return RPC_OK;
#if defined(SYS_getrandom) && defined(GRND_NONBLOCK)
    count = syscall(SYS_getrandom, fresh, sizeof(fresh), GRND_NONBLOCK);
    if (count == (long)sizeof(fresh)) {
        for (i = 0; i < 4; ++i) process_nonce[i] = fresh[i];
        nonce_refresh_needed = 0;
        __atomic_store_n(&identity_ready, 1, __ATOMIC_RELEASE);
        return RPC_OK;
    }
#endif
    nonce_failed = 1;
    return RPC_IDENTITY_UNAVAILABLE;
}
static enum rpc_status rpc_allocation_enter(void)
{
    unsigned int state, expected;
    enum rpc_status status;
    int err, previous_cancel_state;
    if (__atomic_load_n(&child_refused, __ATOMIC_ACQUIRE)) return RPC_FORK_REFUSED;
    if (sizeof(void *) != 8 || sizeof(uint64_t) != 8 ||
        !__atomic_always_lock_free(sizeof(gate), &gate) ||
        !__atomic_always_lock_free(sizeof(records[0].word), &records[0].word) ||
        !__atomic_always_lock_free(sizeof(obligation), &obligation) ||
        !__atomic_always_lock_free(sizeof(active_slots), &active_slots))
        return RPC_UNSUPPORTED;
    state = __atomic_load_n(&ready, __ATOMIC_ACQUIRE);
    if (state == 0) {
        /* No caller resource has been acquired at this point. Restore only
         * after a terminal ready state and gate release; pending deferred
         * cancellation then cannot strand initialization or a file mapping. */
        err = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous_cancel_state);
        if (err) return RPC_UNSUPPORTED;
        expected = 0;
        if (!__atomic_compare_exchange_n(&ready, &expected, 1, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            (void)pthread_setcancelstate(previous_cancel_state, NULL);
            return RPC_BUSY;
        }
        __atomic_store_n(&gate, 1, __ATOMIC_RELAXED);
        status = rpc_pin_module();
        if (status == RPC_OK &&
            pthread_atfork(rpc_fork_prepare, rpc_fork_parent, rpc_fork_child) != 0)
            status = RPC_UNSUPPORTED;
        if (status == RPC_OK) {
            process_pid = (uint64_t)getpid();
            process_generation = 1;
            nonce_refresh_needed = 1;
        } else initialization_failure = status;
        __atomic_store_n(&ready, status == RPC_OK ? 2 : 3, __ATOMIC_RELEASE);
        rpc_drop_gate();
        err = pthread_setcancelstate(previous_cancel_state, NULL);
        if (err) {
            /* Valid saved state should restore; if libc refuses, do not undo
             * a published initialization that another thread may already use. */
            __atomic_store_n(&uncertain, 1, __ATOMIC_SEQ_CST);
            return RPC_UNSUPPORTED;
        }
        if (status != RPC_OK) return status;
    } else if (state != 2) {
        return state == 1 ? RPC_BUSY : initialization_failure;
    }
    if (!rpc_try_gate()) return RPC_BUSY;
    if (__atomic_load_n(&child_refused, __ATOMIC_ACQUIRE) ||
        process_pid != (uint64_t)getpid()) {
        rpc_drop_gate();
        return RPC_FORK_REFUSED;
    }
    status = rpc_refresh_nonce();
    if (status != RPC_OK) {
        rpc_drop_gate();
        return status;
    }
    return RPC_OK;
}
/* Existing-token paths read only release-published immutable process identity.
 * They neither initialize, refresh, acquire gate nor read reusable metadata. */
static enum rpc_status rpc_owner_process(void)
{
    if (__atomic_load_n(&child_refused, __ATOMIC_ACQUIRE)) return RPC_FORK_REFUSED;
    if (__atomic_load_n(&identity_ready, __ATOMIC_ACQUIRE) != 1)
        return RPC_IDENTITY_UNAVAILABLE;
    if (process_pid != (uint64_t)getpid()) return RPC_FORK_REFUSED;
    return RPC_OK;
}
static struct rpc_token rpc_ticket(unsigned int slot, uint64_t epoch)
{
    struct rpc_token token;
    unsigned int word;
    token.pid = process_pid;
    token.process_generation = process_generation;
    token.generation = epoch;
    token.slot = slot;
    for (word = 0; word < 4; ++word) token.process_nonce[word] = process_nonce[word];
    return token;
}
static enum rpc_status rpc_token_record(const struct rpc_token *token,
                                        struct rpc_record **out)
{
    enum rpc_status status;
    unsigned int word;
    status = rpc_owner_process();
    if (status != RPC_OK) return status;
    if (!token || token->slot >= RPC_SLOT_COUNT || !token->generation ||
        token->generation > RPC_EPOCH_MAX || token->pid != process_pid ||
        token->process_generation != process_generation) return RPC_INVALID;
    for (word = 0; word < 4; ++word) {
        if (token->process_nonce[word] != process_nonce[word]) return RPC_INVALID;
    }
    *out = &records[token->slot];
    return RPC_OK;
}
/* Read only after owning exact phase CAS, or after terminal acquire publish. */
static enum rpc_ownership_phase rpc_original_phase(enum rpc_phase phase)
{
    if (phase == RPC_ACTIVE) return RPC_OWNERSHIP_ACTIVE;
    if (phase == RPC_BORROWED) return RPC_OWNERSHIP_BORROWED;
    if (phase == RPC_RETURNED) return RPC_OWNERSHIP_RETURNED;
    return RPC_OWNERSHIP_NONE;
}
/* Caller establishes matching epoch for token-based calls. Both terminal phases
 * are immutable forever. No payload access for any nonterminal word. */
static enum rpc_status rpc_copy_terminal(struct rpc_record *record,
                                         unsigned int slot, uint64_t word,
                                         struct rpc_retained *out)
{
    struct rpc_retained snapshot;
    uint64_t phase;
    phase = word & RPC_PHASE_MASK;
    if (phase != RPC_HELD && phase != RPC_HELD_ACTIVE) return RPC_INVALID;
    snapshot.token = rpc_ticket(slot, word >> RPC_STATE_BITS);
    snapshot.device = record->device;
    snapshot.inode = record->inode;
    snapshot.backing_bytes = record->bytes;
    snapshot.allocated_bytes = record->allocated;
    snapshot.obligation = record->charge;
    snapshot.uncertain_address = (uintptr_t)record->address;
    snapshot.kind = phase == RPC_HELD ? RPC_UNCERTAIN_UNMAP_OUTCOME
                                      : RPC_KNOWN_ACTIVE_MAPPING;
    snapshot.disposition = phase == RPC_HELD ? RPC_RETAINED_UNCERTAIN
                                             : RPC_RETAINED_KNOWN_ACTIVE;
    snapshot.original_phase = record->original_phase;
    snapshot.reason = record->retained_reason;
    snapshot.unmap_attempted = record->unmap_attempted;
    snapshot.unmap_errno = record->unmap_errno;
    *out = snapshot;
    return phase == RPC_HELD ? RPC_UNCERTAIN : RPC_RETAINED;
}
/* Classify atomic phase only; never inspect potentially reused record fields. */
static enum rpc_status rpc_phase_refusal(uint64_t actual, uint64_t epoch)
{
    if ((actual >> RPC_STATE_BITS) != epoch) return RPC_INVALID;
    if ((actual & RPC_PHASE_MASK) == RPC_HELD) return RPC_UNCERTAIN;
    if ((actual & RPC_PHASE_MASK) == RPC_HELD_ACTIVE) return RPC_RETAINED;
    if ((actual & RPC_PHASE_MASK) == RPC_FREE) return RPC_INVALID;
    return RPC_BUSY;
}
/* No access to record or caller outputs follows the active-count decrement.
 * Counts remain conservative through FREE publication; allocation may refuse
 * briefly at64 while another owner's final decrement is still outstanding. */
static void rpc_release_record(struct rpc_record *record, uint64_t epoch,
                                uint64_t charge)
{
    __atomic_fetch_sub(&obligation, charge, __ATOMIC_ACQ_REL);
    __atomic_store_n(&record->word, rpc_word(epoch, RPC_FREE), __ATOMIC_RELEASE);
    __atomic_fetch_sub(&active_slots, UINT64_C(1), __ATOMIC_ACQ_REL);
}
/* Snapshot only: gate serializes admissions, but no capacity is reserved and
 * completed cleanup may race these conservative loads. No output is promised. */
static enum rpc_status rpc_preflight_impl(uint64_t bytes)
{
    enum rpc_status status;
    long page;
    uint64_t remainder, padding, rounded, prior;
    unsigned int i;
    if (!bytes || bytes > RPC_OBLIGATION_CAP || bytes > (uint64_t)SIZE_MAX)
        return RPC_INVALID;
    status = rpc_allocation_enter();
    if (status != RPC_OK) return status;
    if (__atomic_load_n(&uncertain, __ATOMIC_SEQ_CST)) {
        rpc_drop_gate();
        return RPC_UNCERTAIN;
    }
    page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || (uint64_t)page > RPC_OBLIGATION_CAP) {
        rpc_drop_gate();
        return RPC_CAP;
    }
    remainder = bytes % (uint64_t)page;
    padding = remainder ? (uint64_t)page - remainder : 0;
    if (padding > RPC_OBLIGATION_CAP - bytes) {
        rpc_drop_gate();
        return RPC_CAP;
    }
    rounded = bytes + padding;
    prior = __atomic_load_n(&obligation, __ATOMIC_ACQUIRE);
    if (prior > RPC_OBLIGATION_CAP || rounded > RPC_OBLIGATION_CAP - prior) {
        rpc_drop_gate();
        return RPC_CAP;
    }
    if (__atomic_load_n(&active_slots, __ATOMIC_ACQUIRE) >= RPC_SLOT_COUNT) {
        rpc_drop_gate();
        return RPC_BUSY;
    }
    for (i = 0; i < RPC_SLOT_COUNT; ++i) {
        prior = __atomic_load_n(&records[i].word, __ATOMIC_ACQUIRE);
        if ((prior & RPC_PHASE_MASK) == RPC_FREE &&
            (prior >> RPC_STATE_BITS) != RPC_EPOCH_MAX) break;
    }
    if (i == RPC_SLOT_COUNT) status = RPC_EXHAUSTED;
    else if (__atomic_load_n(&uncertain, __ATOMIC_SEQ_CST)) status = RPC_UNCERTAIN;
    else status = RPC_OK;
    rpc_drop_gate();
    return status;
}
enum rpc_status rpc_check_admission(uint64_t expected_logical_bound)
{
    enum rpc_status status;
    int saved;
    saved = errno;
    status = rpc_preflight_impl(expected_logical_bound);
    errno = saved;
    return status;
}
enum rpc_status rpc_block_admissions(void)
{
    /* No initialization, record access or inference about any syscall outcome. */
    __atomic_store_n(&uncertain, 1, __ATOMIC_SEQ_CST);
    return RPC_OK;
}
static enum rpc_status rpc_map_impl(int fd, uint64_t bytes,
                                    struct rpc_token *out, int *os_error)
{
    struct stat st;
    struct rpc_record *record;
    enum rpc_status status;
    unsigned int i;
    long page;
    uint64_t rounded, allocated, charge, remainder, padding, prior, epoch;
    void *address;
    if (!out || !os_error || fd < 0 || !bytes || bytes > RPC_OBLIGATION_CAP ||
        bytes > (uint64_t)SIZE_MAX) return RPC_INVALID;
    status = rpc_allocation_enter();
    if (status != RPC_OK) return status;
    if (__atomic_load_n(&uncertain, __ATOMIC_SEQ_CST)) {
        rpc_drop_gate();
        return RPC_UNCERTAIN;
    }
    if (fstat(fd, &st) != 0) {
        *os_error = errno;
        rpc_drop_gate();
        return RPC_SYSTEM;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size != bytes) {
        rpc_drop_gate();
        return RPC_INVALID;
    }
    page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || (uint64_t)page > RPC_OBLIGATION_CAP || st.st_blocks < 0 ||
        (uint64_t)st.st_blocks > RPC_OBLIGATION_CAP / UINT64_C(512)) {
        rpc_drop_gate();
        return RPC_CAP;
    }
    remainder = bytes % (uint64_t)page;
    padding = remainder ? (uint64_t)page - remainder : 0;
    if (padding > RPC_OBLIGATION_CAP - bytes) {
        rpc_drop_gate();
        return RPC_CAP;
    }
    rounded = bytes + padding;
    allocated = (uint64_t)st.st_blocks * UINT64_C(512);
    charge = rounded > allocated ? rounded : allocated;
    prior = __atomic_load_n(&obligation, __ATOMIC_ACQUIRE);
    if (charge > RPC_OBLIGATION_CAP - prior) {
        rpc_drop_gate();
        return RPC_CAP;
    }
    if (__atomic_load_n(&active_slots, __ATOMIC_ACQUIRE) >= RPC_SLOT_COUNT) {
        rpc_drop_gate();
        return RPC_BUSY;
    }
    for (i = 0; i < RPC_SLOT_COUNT; ++i) {
        prior = __atomic_load_n(&records[i].word, __ATOMIC_ACQUIRE);
        if ((prior & RPC_PHASE_MASK) == RPC_FREE &&
            (prior >> RPC_STATE_BITS) != RPC_EPOCH_MAX) break;
    }
    if (i == RPC_SLOT_COUNT) {
        rpc_drop_gate();
        return RPC_EXHAUSTED;
    }
    epoch = (prior >> RPC_STATE_BITS) + 1;
    record = &records[i];
    /* Other allocators are excluded; stale owner CAS cannot alter FREE. */
    if (!__atomic_compare_exchange_n(&record->word, &prior,
                                     rpc_word(epoch, RPC_RESERVED), 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        rpc_drop_gate();
        return RPC_BUSY;
    }
    /* Only decrements race these additions, so earlier checks are conservative.
     * RMW additions/subtractions cannot overwrite each other's updates. */
    __atomic_fetch_add(&active_slots, UINT64_C(1), __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&obligation, charge, __ATOMIC_ACQ_REL);
    record->device = (uint64_t)st.st_dev;
    record->inode = (uint64_t)st.st_ino;
    record->bytes = bytes;
    record->allocated = allocated;
    record->charge = charge;
    record->address = NULL;
    record->original_phase = RPC_OWNERSHIP_NONE;
    record->retained_reason = RPC_REASON_NONE;
    record->unmap_attempted = 0;
    record->unmap_errno = 0;
    /* Admission linearization point. A previously committed overlapping map
     * may complete after a subsequent sticky quarantine; later admissions fail. */
    if (__atomic_load_n(&uncertain, __ATOMIC_SEQ_CST)) {
        rpc_release_record(record, epoch, charge);
        rpc_drop_gate();
        return RPC_UNCERTAIN;
    }
    address = mmap(NULL, (size_t)bytes, PROT_READ, MAP_SHARED, fd, (off_t)0);
    if (address == MAP_FAILED) {
        *os_error = errno;
        rpc_release_record(record, epoch, charge);
        rpc_drop_gate();
        return RPC_SYSTEM;
    }
    record->address = address;
    __atomic_store_n(&record->word, rpc_word(epoch, RPC_ACTIVE), __ATOMIC_RELEASE);
    *out = rpc_ticket(i, epoch);
    *os_error = 0;
    rpc_drop_gate();
    return RPC_OK;
}
enum rpc_status rpc_map_readonly(int fd, uint64_t bytes,
                                 struct rpc_token *out, int *os_error)
{
    int saved;
    enum rpc_status status;
    saved = errno;
    status = rpc_map_impl(fd, bytes, out, os_error);
    errno = saved;
    return status;
}
enum rpc_status rpc_borrow_view(const struct rpc_token *token, struct rpc_view *out)
{
    enum rpc_status status;
    struct rpc_record *record;
    struct rpc_view view;
    uint64_t expected;
    int saved;
    saved = errno;
    if (!out) return RPC_INVALID;
    status = rpc_token_record(token, &record);
    if (status == RPC_OK) {
        expected = rpc_word(token->generation, RPC_ACTIVE);
        if (!__atomic_compare_exchange_n(&record->word, &expected,
                                         rpc_word(token->generation, RPC_BORROWED),
                                         0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            status = rpc_phase_refusal(expected, token->generation);
        else {
            /* Caller must sequence return strictly after this view publication. */
            view.token = *token;
            view.address = record->address;
            view.bytes = (size_t)record->bytes;
            *out = view;
        }
    }
    errno = saved;
    return status;
}
enum rpc_status rpc_return_view(const struct rpc_view *view)
{
    enum rpc_status status;
    struct rpc_record *record;
    uint64_t expected;
    int saved;
    saved = errno;
    if (!view) return RPC_INVALID;
    status = rpc_token_record(&view->token, &record);
    if (status == RPC_OK) {
        expected = rpc_word(view->token.generation, RPC_BORROWED);
        if (!__atomic_compare_exchange_n(&record->word, &expected,
                                         rpc_word(view->token.generation, RPC_RETURNED),
                                         0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            status = rpc_phase_refusal(expected, view->token.generation);
        /* Address/length are informational, not a second authority to validate
         * against fields that may become reusable immediately after this CAS. */
    }
    errno = saved;
    return status;
}
enum rpc_status rpc_finish(const struct rpc_token *token, struct rpc_finish_result *out)
{
    enum rpc_status status;
    struct rpc_record *record;
    struct rpc_finish_result result;
    uint64_t expected, phase, epoch, charge;
    int saved, err;
    saved = errno;
    if (!out) return RPC_INVALID;
    status = rpc_token_record(token, &record);
    if (status == RPC_OK) {
        epoch = token->generation;
        expected = __atomic_load_n(&record->word, __ATOMIC_ACQUIRE);
        phase = expected & RPC_PHASE_MASK;
        if ((expected >> RPC_STATE_BITS) != epoch ||
            (phase != RPC_ACTIVE && phase != RPC_RETURNED))
            status = rpc_phase_refusal(expected, epoch);
        else if (!__atomic_compare_exchange_n(&record->word, &expected,
                                              rpc_word(epoch, RPC_UNMAPPING),
                                              0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            status = rpc_phase_refusal(expected, epoch);
        else {
            charge = record->charge;
            record->original_phase = rpc_original_phase((enum rpc_phase)phase);
            record->unmap_attempted = 1;
            err = munmap(record->address, (size_t)record->bytes);
            if (err == 0) {
                result.disposition = RPC_RELEASED;
                result.retained_obligation = 0;
                result.unmap_errno = 0;
                *out = result;
                record->address = NULL;
                rpc_release_record(record, epoch, charge);
            } else {
                record->unmap_errno = errno;
                record->retained_reason = RPC_REASON_UNMAP_FAILED;
                result.disposition = RPC_RETAINED_UNCERTAIN;
                result.retained_obligation = charge;
                result.unmap_errno = record->unmap_errno;
                __atomic_store_n(&uncertain, 1, __ATOMIC_SEQ_CST);
                __atomic_store_n(&record->word, rpc_word(epoch, RPC_HELD),
                                  __ATOMIC_RELEASE);
                *out = result;
                status = RPC_UNCERTAIN;
            }
        }
    }
    errno = saved;
    return status;
}
enum rpc_status rpc_terminal_retain(const struct rpc_token *token,
                                    enum rpc_retention_reason reason,
                                    struct rpc_retained *out)
{
    enum rpc_status status;
    struct rpc_record *record;
    uint64_t expected, phase, epoch;
    int saved;
    saved = errno;
    if (!out || (reason != RPC_REASON_OWNER_API_REFUSAL &&
                 reason != RPC_REASON_PROOF_TERMINAL_FAILURE)) return RPC_INVALID;
    status = rpc_token_record(token, &record);
    if (status == RPC_OK) {
        epoch = token->generation;
        expected = __atomic_load_n(&record->word, __ATOMIC_ACQUIRE);
        phase = expected & RPC_PHASE_MASK;
        if ((expected >> RPC_STATE_BITS) != epoch)
            status = RPC_INVALID;
        else if (phase == RPC_HELD || phase == RPC_HELD_ACTIVE)
            status = rpc_copy_terminal(record, token->slot, expected, out);
        else if (phase != RPC_ACTIVE && phase != RPC_BORROWED && phase != RPC_RETURNED)
            status = rpc_phase_refusal(expected, epoch);
        else if (!__atomic_compare_exchange_n(&record->word, &expected,
                                              rpc_word(epoch, RPC_RETAINING),
                                              0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            /* A racing terminal publisher is immutable after failure acquire;
             * no metadata read for stale, reused or in-flight phases. */
            if ((expected >> RPC_STATE_BITS) == epoch &&
                ((expected & RPC_PHASE_MASK) == RPC_HELD ||
                 (expected & RPC_PHASE_MASK) == RPC_HELD_ACTIVE))
                status = rpc_copy_terminal(record, token->slot, expected, out);
            else status = rpc_phase_refusal(expected, epoch);
        } else {
            record->original_phase = rpc_original_phase((enum rpc_phase)phase);
            record->retained_reason = reason;
            record->unmap_attempted = 0;
            record->unmap_errno = 0;
            __atomic_store_n(&uncertain, 1, __ATOMIC_SEQ_CST);
            __atomic_store_n(&record->word, rpc_word(epoch, RPC_HELD_ACTIVE),
                              __ATOMIC_RELEASE);
            status = rpc_copy_terminal(record, token->slot,
                                        rpc_word(epoch, RPC_HELD_ACTIVE), out);
        }
    }
    errno = saved;
    return status;
}
enum rpc_status rpc_retained_snapshot(unsigned int slot, struct rpc_retained *out)
{
    enum rpc_status status;
    struct rpc_record *record;
    uint64_t word;
    int saved;
    saved = errno;
    if (!out || slot >= RPC_SLOT_COUNT) return RPC_INVALID;
    status = rpc_owner_process();
    if (status == RPC_OK) {
        record = &records[slot];
        word = __atomic_load_n(&record->word, __ATOMIC_ACQUIRE);
        status = rpc_copy_terminal(record, slot, word, out);
        if (status == RPC_UNCERTAIN || status == RPC_RETAINED) status = RPC_OK;
    }
    errno = saved;
    return status;
}
#else
/* Unsupported shape: no acquisition, callbacks or output storage changes. */
enum rpc_status rpc_check_admission(uint64_t bound)
{ (void)bound; return RPC_UNSUPPORTED; }
enum rpc_status rpc_block_admissions(void)
{ return RPC_UNSUPPORTED; }
enum rpc_status rpc_terminal_retain(const struct rpc_token *token,
                                    enum rpc_retention_reason reason,
                                    struct rpc_retained *out)
{ (void)token; (void)reason; (void)out; return RPC_UNSUPPORTED; }
enum rpc_status rpc_map_readonly(int fd, uint64_t bytes, struct rpc_token *out, int *err)
{ (void)fd; (void)bytes; (void)out; (void)err; return RPC_UNSUPPORTED; }
enum rpc_status rpc_borrow_view(const struct rpc_token *token, struct rpc_view *out)
{ (void)token; (void)out; return RPC_UNSUPPORTED; }
enum rpc_status rpc_return_view(const struct rpc_view *view)
{ (void)view; return RPC_UNSUPPORTED; }
enum rpc_status rpc_finish(const struct rpc_token *token, struct rpc_finish_result *out)
{ (void)token; (void)out; return RPC_UNSUPPORTED; }
enum rpc_status rpc_retained_snapshot(unsigned int slot, struct rpc_retained *out)
{ (void)slot; (void)out; return RPC_UNSUPPORTED; }
#endif
