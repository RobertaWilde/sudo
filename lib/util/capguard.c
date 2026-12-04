/*
 * capguard.c -- one-way capability-set downgrade with an irrecoverable
 * marker, audit trail and a fast capability check path.
 *
 * See include/sudo_capguard.h for the contract and the maintained
 * "process -> remaining mask -> irreversible flag" record structure.
 *
 * The bookkeeping table is protected by a read/write lock; per-record
 * masks and the marker are atomic so the 100k-check hot path only pays for
 * a shared lookup plus atomic loads.  Audit events are copied into an
 * in-memory ring, optionally appended as JSON lines and delivered to a
 * callback without holding the table lock.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
# define _GNU_SOURCE 1
#endif

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

#include <sudo_capguard.h>

#define CAPG_BUCKETS_INIT	1024u
#define CAPG_AUDIT_REASON_MAX	160

/*
 * The per-process record.  This is the structural triple required by the
 * task: pid keys the record, remaining is the shrinking capability mask
 * and locked is the irreversible marker that is never cleared.
 */
struct capg_proc {
	pid_t pid;
	_Atomic uint64_t remaining;
	_Atomic uint64_t initial;
	_Atomic unsigned int locked;
	_Atomic unsigned int kernel_applied;
	_Atomic int kernel_errno;
	_Atomic uint64_t mutation_count;
	struct capg_proc *hash_next;
};

static pthread_rwlock_t capg_table_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct capg_proc **capg_buckets;
static size_t capg_nbuckets = CAPG_BUCKETS_INIT;
static pthread_once_t capg_once_control = PTHREAD_ONCE_INIT;

static pthread_mutex_t capg_audit_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sudo_capguard_audit_event *capg_ring;
static size_t capg_ring_count;
static size_t capg_ring_cap;
static _Atomic uint64_t capg_audit_seq;
static FILE *capg_audit_file;
static sudo_capguard_audit_cb_t capg_audit_callback;
static void *capg_audit_cookie;

#if defined(__linux__)
/*
 * Minimal UAPI ABI for capget(2)/capset(2).  We avoid depending on
 * <linux/capability.h> so the module builds with any Linux libc headers.
 */
struct capg_cap_header {
	uint32_t version;
	int pid;
};

struct capg_cap_data {
	uint32_t effective;
	uint32_t permitted;
	uint32_t inheritable;
};

#define CAPG_CAP_VERSION_3	0x20080522u

#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP		24
#endif
#endif /* __linux__ */

static uint64_t
capg_now_ns(clockid_t clock_id)
{
	struct timespec ts;

	if (clock_gettime(clock_id, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const char *
capg_event_name(int event_type)
{
	switch (event_type) {
	case SUDO_CAPGUARD_EV_ATTACH:
		return "attach";
	case SUDO_CAPGUARD_EV_DOWNGRADE:
		return "downgrade";
	case SUDO_CAPGUARD_EV_RAISE_DENIED:
		return "raise_denied";
	case SUDO_CAPGUARD_EV_SETUID_DENIED:
		return "setuid_denied";
	case SUDO_CAPGUARD_EV_FORK_INHERIT:
		return "fork_inherit";
	default:
		return "unknown";
	}
}

static size_t
capg_json_escape(const char *src, char *dst, size_t dst_size)
{
	size_t out = 0;
	int truncated = 0;

	if (dst_size == 0)
		return 0;
	dst[0] = '\0';
	for (const unsigned char *p = (const unsigned char *)src; *p != '\0'; p++) {
		const char *esc = NULL;
		char hex[8];
		size_t esc_len = 0;

		switch (*p) {
		case '"':	esc = "\\\"";	esc_len = 2; break;
		case '\\':	esc = "\\\\";	esc_len = 2; break;
		case '\b':	esc = "\\b";	esc_len = 2; break;
		case '\f':	esc = "\\f";	esc_len = 2; break;
		case '\n':	esc = "\\n";	esc_len = 2; break;
		case '\r':	esc = "\\r";	esc_len = 2; break;
		case '\t':	esc = "\\t";	esc_len = 2; break;
		default:
			if (*p < 0x20) {
				(void)snprintf(hex, sizeof(hex), "\\u%04x", *p);
				esc = hex;
				esc_len = strlen(hex);
			}
			break;
		}

		if (esc != NULL) {
			if (out + esc_len + 1 > dst_size) {
				truncated = 1;
				break;
			}
			memcpy(dst + out, esc, esc_len);
			out += esc_len;
			dst[out] = '\0';
		} else {
			if (out + 2 > dst_size) {
				truncated = 1;
				break;
			}
			dst[out++] = (char)*p;
			dst[out] = '\0';
		}
	}
	if (truncated && out + 1 < dst_size)
		dst[out] = '\0';
	return out;
}

static void
capg_audit_write_json(FILE *fp, const struct sudo_capguard_audit_event *ev)
{
	char reason[CAPG_AUDIT_REASON_MAX * 2 + 1];

	(void)capg_json_escape(ev->reason, reason, sizeof(reason));
	(void)fprintf(fp,
	    "{\"seq\":%llu,\"time_realtime_ns\":%llu,\"time_monotonic_ns\":%llu,"
	    "\"pid\":%d,\"ppid\":%d,\"event\":\"%s\",\"event_type\":%d,\"status\":%d,"
	    "\"old_mask\":\"%016llx\",\"new_mask\":\"%016llx\","
	    "\"requested_mask\":\"%016llx\",\"locked\":%u,\"kernel_applied\":%u,"
	    "\"kernel_errno\":%d,\"target_uid\":%u,\"reason\":\"%s\"}\n",
	    (unsigned long long)ev->seq,
	    (unsigned long long)ev->time_realtime_ns,
	    (unsigned long long)ev->time_monotonic_ns,
	    (int)ev->pid, (int)ev->ppid,
	    capg_event_name(ev->event_type), ev->event_type, ev->status,
	    (unsigned long long)ev->old_mask,
	    (unsigned long long)ev->new_mask,
	    (unsigned long long)ev->requested_mask,
	    ev->locked, ev->kernel_applied, ev->kernel_errno,
	    (unsigned)ev->target_uid, reason);
	(void)fflush(fp);
}

/*
 * Append an audit event to the ring and file sink.  The callback is run
 * after releasing the audit lock with a pointer to a stack copy that is
 * valid for the duration of the call.
 */
static void
capg_audit_emit(int event_type, pid_t pid, int status,
    sudo_capmask_t old_mask, sudo_capmask_t new_mask,
    sudo_capmask_t requested_mask, unsigned int locked,
    unsigned int kernel_applied, int kernel_errno,
    uid_t target_uid, const char *reason)
{
	struct sudo_capguard_audit_event event;
	sudo_capguard_audit_cb_t callback;
	void *cookie;

	memset(&event, 0, sizeof(event));
	event.seq = (uint64_t)atomic_fetch_add_explicit(&capg_audit_seq, 1,
	    memory_order_relaxed) + 1;
	event.time_realtime_ns = capg_now_ns(CLOCK_REALTIME);
	event.time_monotonic_ns = capg_now_ns(CLOCK_MONOTONIC);
	event.pid = pid;
	event.ppid = getppid();
	event.event_type = event_type;
	event.status = status;
	event.old_mask = old_mask;
	event.new_mask = new_mask;
	event.requested_mask = requested_mask;
	event.locked = locked;
	event.kernel_applied = kernel_applied;
	event.kernel_errno = kernel_errno;
	event.target_uid = target_uid;
	if (reason != NULL) {
		strncpy(event.reason, reason, sizeof(event.reason) - 1);
		event.reason[sizeof(event.reason) - 1] = '\0';
	}

	pthread_mutex_lock(&capg_audit_lock);
	if (capg_ring_count == capg_ring_cap) {
		size_t new_cap = capg_ring_cap ? capg_ring_cap * 2 : 64;
		struct sudo_capguard_audit_event *new_ring =
		    realloc(capg_ring, new_cap * sizeof(*new_ring));
		if (new_ring != NULL) {
			capg_ring = new_ring;
			capg_ring_cap = new_cap;
		}
	}
	if (capg_ring_count < capg_ring_cap)
		capg_ring[capg_ring_count++] = event;
	if (capg_audit_file != NULL)
		capg_audit_write_json(capg_audit_file, &event);
	callback = capg_audit_callback;
	cookie = capg_audit_cookie;
	pthread_mutex_unlock(&capg_audit_lock);

	if (callback != NULL)
		callback(&event, cookie);
}

static void
capg_table_init(void)
{
	capg_nbuckets = CAPG_BUCKETS_INIT;
	capg_buckets = calloc(capg_nbuckets, sizeof(*capg_buckets));
}

int
sudo_capguard_init(void)
{
	pthread_once(&capg_once_control, capg_table_init);
	if (capg_buckets == NULL) {
		pthread_rwlock_wrlock(&capg_table_lock);
		if (capg_buckets == NULL) {
			capg_nbuckets = CAPG_BUCKETS_INIT;
			capg_buckets = calloc(capg_nbuckets, sizeof(*capg_buckets));
		}
		pthread_rwlock_unlock(&capg_table_lock);
	}
	return capg_buckets != NULL ? SUDO_CAPGUARD_OK : SUDO_CAPGUARD_ENOMEM;
}

void
sudo_capguard_shutdown(void)
{
	if (capg_buckets != NULL) {
		pthread_rwlock_wrlock(&capg_table_lock);
		for (size_t i = 0; i < capg_nbuckets; i++) {
			struct capg_proc *proc = capg_buckets[i];
			while (proc != NULL) {
				struct capg_proc *next = proc->hash_next;
				free(proc);
				proc = next;
			}
		}
		free(capg_buckets);
		capg_buckets = NULL;
		capg_nbuckets = CAPG_BUCKETS_INIT;
		pthread_rwlock_unlock(&capg_table_lock);
	}

	pthread_mutex_lock(&capg_audit_lock);
	free(capg_ring);
	capg_ring = NULL;
	capg_ring_count = 0;
	capg_ring_cap = 0;
	if (capg_audit_file != NULL) {
		fclose(capg_audit_file);
		capg_audit_file = NULL;
	}
	capg_audit_callback = NULL;
	capg_audit_cookie = NULL;
	pthread_mutex_unlock(&capg_audit_lock);
}

static size_t
capg_bucket_index(pid_t pid)
{
	uint32_t x = (uint32_t)pid;

	x ^= x >> 16;
	x *= 0x7feb352dU;
	x ^= x >> 15;
	x *= 0x846ca68bU;
	x ^= x >> 16;
	return (size_t)(x & (uint32_t)(capg_nbuckets - 1u));
}

/* Caller holds capg_table_lock (read or write). */
static struct capg_proc *
capg_lookup_locked(pid_t pid)
{
	struct capg_proc *proc;

	if (capg_buckets == NULL)
		return NULL;
	for (proc = capg_buckets[capg_bucket_index(pid)];
	     proc != NULL; proc = proc->hash_next) {
		if (proc->pid == pid)
			return proc;
	}
	return NULL;
}

#if defined(__linux__)
static int
capg_kernel_read_mask(pid_t pid, sudo_capmask_t *mask)
{
	struct capg_cap_header header;
	struct capg_cap_data data[2];

	memset(&header, 0, sizeof(header));
	header.version = CAPG_CAP_VERSION_3;
	header.pid = (int)pid;
	memset(data, 0, sizeof(data));
	if (syscall(SYS_capget, &header, data) != 0)
		return -errno;
	*mask = (sudo_capmask_t)data[0].effective |
	    ((sudo_capmask_t)data[1].effective << 32);
	return 0;
}

/*
 * Apply the reduced mask to the calling thread's permitted/effective
 * sets (inheritable bits are preserved) and drop every removed bit from
 * the capability bounding set.  Bounding-set drops are themselves
 * irreversible at the kernel level and survive setuid/exec transitions.
 * Returns 0 on success or the first errno; *applied is true only when
 * capset(2) succeeded.
 */
static int
capg_kernel_apply_downgrade(pid_t pid, sudo_capmask_t old_mask,
    sudo_capmask_t keep_mask, unsigned int *applied)
{
	struct capg_cap_header header;
	struct capg_cap_data current[2];
	struct capg_cap_data data[2];
	int capget_error = 0;
	int result;
	int bset_error = 0;
	sudo_capmask_t removed;

	*applied = 0;
	if (pid != (pid_t)getpid())
		return ENOSYS;	/* capset(2) only changes the calling thread */

	memset(&header, 0, sizeof(header));
	header.version = CAPG_CAP_VERSION_3;
	header.pid = 0;
	memset(current, 0, sizeof(current));
	if (syscall(SYS_capget, &header, current) != 0)
		capget_error = errno;

	memset(data, 0, sizeof(data));
	data[0].effective = data[0].permitted =
	    (uint32_t)(keep_mask & 0xffffffffU);
	data[1].effective = data[1].permitted =
	    (uint32_t)(keep_mask >> 32);
	if (capget_error == 0) {
		data[0].inheritable = current[0].inheritable;
		data[1].inheritable = current[1].inheritable;
	}

	result = 0;
	if (syscall(SYS_capset, &header, data) != 0) {
		result = errno;
	} else {
		*applied = 1;
	}

	removed = old_mask & ~keep_mask;
	for (unsigned int bit = 0; bit < SUDO_CAPGUARD_CAP_BITS; bit++) {
		if ((removed & (1ULL << bit)) == 0)
			continue;
		if (prctl(PR_CAPBSET_DROP, (unsigned long)bit,
		    0UL, 0UL, 0UL) != 0 && bset_error == 0)
			bset_error = errno;
	}

	return result != 0 ? result : bset_error;
}
#else
static int
capg_kernel_read_mask(pid_t pid, sudo_capmask_t *mask)
{
	(void)pid;
	(void)mask;
	return ENOSYS;
}

static int
capg_kernel_apply_downgrade(pid_t pid, sudo_capmask_t old_mask,
    sudo_capmask_t keep_mask, unsigned int *applied)
{
	(void)pid;
	(void)old_mask;
	(void)keep_mask;
	*applied = 0;
	return ENOSYS;
}
#endif /* __linux__ */

int
sudo_capguard_attach(pid_t pid, sudo_capmask_t initial_mask)
{
	struct capg_proc *proc;
	sudo_capmask_t mask = initial_mask;
	int kernel_error = 0;

	if (pid <= 0)
		return SUDO_CAPGUARD_EINVAL;
	if (sudo_capguard_init() != SUDO_CAPGUARD_OK)
		return SUDO_CAPGUARD_ENOMEM;

	if (initial_mask == SUDO_CAPGUARD_AUTO_MASK) {
		int rc = capg_kernel_read_mask(pid, &mask);
		if (rc != 0)
			return SUDO_CAPGUARD_KERNEL;
		kernel_error = 0;
	}

	proc = calloc(1, sizeof(*proc));
	if (proc == NULL)
		return SUDO_CAPGUARD_ENOMEM;
	proc->pid = pid;
	atomic_init(&proc->remaining, mask);
	atomic_init(&proc->initial, mask);
	atomic_init(&proc->locked, 0u);
	atomic_init(&proc->kernel_applied, 0u);
	atomic_init(&proc->kernel_errno, kernel_error);
	atomic_init(&proc->mutation_count, 0ULL);

	pthread_rwlock_wrlock(&capg_table_lock);
	if (capg_lookup_locked(pid) != NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		free(proc);
		return SUDO_CAPGUARD_EEXIST;
	}
	proc->hash_next = capg_buckets[capg_bucket_index(pid)];
	capg_buckets[capg_bucket_index(pid)] = proc;
	pthread_rwlock_unlock(&capg_table_lock);

	capg_audit_emit(SUDO_CAPGUARD_EV_ATTACH, pid, SUDO_CAPGUARD_OK,
	    mask, mask, mask, 0u, 0u, 0, (uid_t)-1, "attach process record");
	return SUDO_CAPGUARD_OK;
}

int
sudo_capguard_downgrade(pid_t pid, sudo_capmask_t keep_mask,
    const char *reason)
{
	struct capg_proc *proc;
	sudo_capmask_t old_mask;
	sudo_capmask_t new_mask;
	unsigned int kernel_applied = 0;
	int kernel_error;

	if (pid <= 0)
		return SUDO_CAPGUARD_EINVAL;
	if (capg_buckets == NULL)
		return SUDO_CAPGUARD_ENOENT;

	pthread_rwlock_wrlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_ENOENT;
	}

	/* Monotonic intersection: a wider keep-mask can never restore a
	 * bit that a previous downgrade removed. */
	old_mask = atomic_load_explicit(&proc->remaining, memory_order_acquire);
	new_mask = old_mask & keep_mask;
	atomic_store_explicit(&proc->remaining, new_mask, memory_order_release);
	/* The marker transitions 0 -> 1 exactly here and nowhere else. */
	atomic_store_explicit(&proc->locked, 1u, memory_order_release);
	(void)atomic_fetch_add_explicit(&proc->mutation_count, 1,
	    memory_order_acq_rel);

	kernel_error = capg_kernel_apply_downgrade(pid, old_mask, new_mask,
	    &kernel_applied);
	atomic_store(&proc->kernel_applied, kernel_applied);
	atomic_store(&proc->kernel_errno, kernel_error);
	pthread_rwlock_unlock(&capg_table_lock);

	capg_audit_emit(SUDO_CAPGUARD_EV_DOWNGRADE, pid, SUDO_CAPGUARD_OK,
	    old_mask, new_mask, keep_mask, 1u, kernel_applied, kernel_error,
	    (uid_t)-1, reason);
	return SUDO_CAPGUARD_OK;
}

bool
sudo_capguard_has(pid_t pid, unsigned int cap)
{
	struct capg_proc *proc;
	bool present = false;

	if (cap >= SUDO_CAPGUARD_CAP_BITS || capg_buckets == NULL)
		return false;

	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc != NULL) {
		sudo_capmask_t mask = atomic_load_explicit(&proc->remaining,
		    memory_order_acquire);
		present = (mask & (1ULL << cap)) != 0;
	}
	pthread_rwlock_unlock(&capg_table_lock);
	return present;
}

int
sudo_capguard_check(pid_t pid, unsigned int cap)
{
	struct capg_proc *proc;
	sudo_capmask_t mask;

	if (cap >= SUDO_CAPGUARD_CAP_BITS)
		return SUDO_CAPGUARD_EINVAL;
	if (capg_buckets == NULL)
		return SUDO_CAPGUARD_ENOENT;

	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_ENOENT;
	}
	mask = atomic_load_explicit(&proc->remaining, memory_order_acquire);
	pthread_rwlock_unlock(&capg_table_lock);

	return (mask & (1ULL << cap)) ? SUDO_CAPGUARD_OK :
	    SUDO_CAPGUARD_DENIED;
}

bool
sudo_capguard_is_locked(pid_t pid)
{
	struct capg_proc *proc;
	bool locked = false;

	if (capg_buckets == NULL)
		return false;
	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc != NULL)
		locked = atomic_load_explicit(&proc->locked,
		    memory_order_acquire) != 0;
	pthread_rwlock_unlock(&capg_table_lock);
	return locked;
}

sudo_capmask_t
sudo_capguard_remaining(pid_t pid)
{
	struct capg_proc *proc;
	sudo_capmask_t mask = 0;

	if (capg_buckets == NULL)
		return 0;
	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc != NULL)
		mask = atomic_load_explicit(&proc->remaining,
		    memory_order_acquire);
	pthread_rwlock_unlock(&capg_table_lock);
	return mask;
}

int
sudo_capguard_snapshot(pid_t pid, struct sudo_capguard_snapshot *snap)
{
	struct capg_proc *proc;

	if (snap == NULL)
		return SUDO_CAPGUARD_EINVAL;
	if (capg_buckets == NULL)
		return SUDO_CAPGUARD_ENOENT;

	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_ENOENT;
	}
	memset(snap, 0, sizeof(*snap));
	snap->pid = proc->pid;
	snap->initial_mask = atomic_load(&proc->initial);
	snap->remaining_mask = atomic_load(&proc->remaining);
	snap->locked = atomic_load(&proc->locked);
	snap->kernel_applied = atomic_load(&proc->kernel_applied);
	snap->kernel_errno = atomic_load(&proc->kernel_errno);
	snap->mutation_count = atomic_load(&proc->mutation_count);
	pthread_rwlock_unlock(&capg_table_lock);
	return SUDO_CAPGUARD_OK;
}

int
sudo_capguard_authorize_raise(pid_t pid, sudo_capmask_t add_mask)
{
	struct capg_proc *proc;
	sudo_capmask_t remaining;
	unsigned int locked;

	if (pid <= 0)
		return SUDO_CAPGUARD_EINVAL;
	/* Unarmed table: the feature is not in use, keep legacy behavior. */
	if (capg_buckets == NULL)
		return SUDO_CAPGUARD_OK;

	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_OK;
	}
	locked = atomic_load_explicit(&proc->locked, memory_order_acquire);
	remaining = atomic_load_explicit(&proc->remaining,
	    memory_order_acquire);
	pthread_rwlock_unlock(&capg_table_lock);

	/* A request for bits outside the remaining set is an escalation. */
	if (locked && (add_mask & ~remaining) != 0) {
		capg_audit_emit(SUDO_CAPGUARD_EV_RAISE_DENIED, pid,
		    SUDO_CAPGUARD_DENIED, remaining, remaining, add_mask,
		    1u, 0u, 0, (uid_t)-1,
		    "capability re-grant after irreversible downgrade rejected");
		return SUDO_CAPGUARD_DENIED;
	}
	return SUDO_CAPGUARD_OK;
}

int
sudo_capguard_authorize_setuid(pid_t pid, uid_t target_uid)
{
	struct capg_proc *proc;
	sudo_capmask_t remaining;
	unsigned int locked;
	uid_t current_euid;
	bool privilege_raising;

	if (pid <= 0)
		return SUDO_CAPGUARD_EINVAL;
	if (capg_buckets == NULL)
		return SUDO_CAPGUARD_OK;

	pthread_rwlock_rdlock(&capg_table_lock);
	proc = capg_lookup_locked(pid);
	if (proc == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_OK;
	}
	locked = atomic_load_explicit(&proc->locked, memory_order_acquire);
	remaining = atomic_load_explicit(&proc->remaining,
	    memory_order_acquire);
	pthread_rwlock_unlock(&capg_table_lock);

	if (!locked)
		return SUDO_CAPGUARD_OK;

	/* Only uid 0 carries Linux capabilities; switching to root while
	 * running as a non-root effective uid is the regain path.  For a
	 * foreign pid we cannot read its euid here, so fail closed. */
	current_euid = (pid == (pid_t)getpid()) ? geteuid() : (uid_t)-1;
	privilege_raising = (target_uid == 0 && current_euid != 0);
	if (privilege_raising) {
		capg_audit_emit(SUDO_CAPGUARD_EV_SETUID_DENIED, pid,
		    SUDO_CAPGUARD_DENIED, remaining, remaining, 0, 1u, 0u,
		    0, target_uid,
		    "privilege-raising setuid after irreversible downgrade rejected");
		return SUDO_CAPGUARD_DENIED;
	}
	return SUDO_CAPGUARD_OK;
}

int
sudo_capguard_authorize_uid_switch(uid_t target_uid)
{
	return sudo_capguard_authorize_setuid((pid_t)getpid(), target_uid);
}

int
sudo_capguard_fork_inherit(pid_t parent_pid)
{
	struct capg_proc *parent;
	struct capg_proc *child;
	pid_t child_pid = (pid_t)getpid();
	sudo_capmask_t remaining;
	sudo_capmask_t initial;
	unsigned int locked;
	unsigned int kernel_applied;
	int kernel_errno;
	uint64_t mutation_count;

	if (parent_pid <= 0)
		return SUDO_CAPGUARD_EINVAL;
	if (sudo_capguard_init() != SUDO_CAPGUARD_OK)
		return SUDO_CAPGUARD_ENOMEM;

	pthread_rwlock_wrlock(&capg_table_lock);
	parent = capg_lookup_locked(parent_pid);
	if (parent == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_ENOENT;
	}
	if (capg_lookup_locked(child_pid) != NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_EEXIST;
	}

	remaining = atomic_load(&parent->remaining);
	initial = atomic_load(&parent->initial);
	locked = atomic_load(&parent->locked);
	kernel_applied = atomic_load(&parent->kernel_applied);
	kernel_errno = atomic_load(&parent->kernel_errno);
	mutation_count = atomic_load(&parent->mutation_count);

	child = calloc(1, sizeof(*child));
	if (child == NULL) {
		pthread_rwlock_unlock(&capg_table_lock);
		return SUDO_CAPGUARD_ENOMEM;
	}
	child->pid = child_pid;
	atomic_init(&child->remaining, remaining);
	atomic_init(&child->initial, initial);
	atomic_init(&child->locked, locked);
	atomic_init(&child->kernel_applied, kernel_applied);
	atomic_init(&child->kernel_errno, kernel_errno);
	atomic_init(&child->mutation_count, mutation_count);
	child->hash_next = capg_buckets[capg_bucket_index(child_pid)];
	capg_buckets[capg_bucket_index(child_pid)] = child;
	pthread_rwlock_unlock(&capg_table_lock);

	capg_audit_emit(SUDO_CAPGUARD_EV_FORK_INHERIT, child_pid,
	    SUDO_CAPGUARD_OK, remaining, remaining, remaining, locked,
	    kernel_applied, kernel_errno, (uid_t)-1,
	    "child inherited downgraded capability record from parent");
	return SUDO_CAPGUARD_OK;
}

int
sudo_capguard_set_audit_callback(sudo_capguard_audit_cb_t callback,
    void *cookie)
{
	pthread_mutex_lock(&capg_audit_lock);
	capg_audit_callback = callback;
	capg_audit_cookie = cookie;
	pthread_mutex_unlock(&capg_audit_lock);
	return SUDO_CAPGUARD_OK;
}

int
sudo_capguard_set_audit_file(const char *path)
{
	pthread_mutex_lock(&capg_audit_lock);
	if (capg_audit_file != NULL) {
		(void)fclose(capg_audit_file);
		capg_audit_file = NULL;
	}
	if (path != NULL) {
		int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
		    0600);
		if (fd < 0) {
			int error = errno;
			pthread_mutex_unlock(&capg_audit_lock);
			return -error;
		}
		capg_audit_file = fdopen(fd, "a");
		if (capg_audit_file == NULL) {
			int error = errno;
			(void)close(fd);
			pthread_mutex_unlock(&capg_audit_lock);
			return -error;
		}
	}
	pthread_mutex_unlock(&capg_audit_lock);
	return SUDO_CAPGUARD_OK;
}

size_t
sudo_capguard_audit_count(void)
{
	size_t count;

	pthread_mutex_lock(&capg_audit_lock);
	count = capg_ring_count;
	pthread_mutex_unlock(&capg_audit_lock);
	return count;
}

int
sudo_capguard_audit_get(size_t index,
    struct sudo_capguard_audit_event *out)
{
	if (out == NULL)
		return SUDO_CAPGUARD_EINVAL;
	pthread_mutex_lock(&capg_audit_lock);
	if (index >= capg_ring_count) {
		pthread_mutex_unlock(&capg_audit_lock);
		return SUDO_CAPGUARD_ENOENT;
	}
	*out = capg_ring[index];
	pthread_mutex_unlock(&capg_audit_lock);
	return SUDO_CAPGUARD_OK;
}

#ifdef SUDO_CAPGUARD_UNIT_TEST
void
sudo_capguard_test_reset(void)
{
	pthread_rwlock_wrlock(&capg_table_lock);
	if (capg_buckets != NULL) {
		for (size_t i = 0; i < capg_nbuckets; i++) {
			struct capg_proc *proc = capg_buckets[i];
			while (proc != NULL) {
				struct capg_proc *next = proc->hash_next;
				free(proc);
				proc = next;
			}
		}
		free(capg_buckets);
	}
	capg_nbuckets = CAPG_BUCKETS_INIT;
	capg_buckets = calloc(capg_nbuckets, sizeof(*capg_buckets));
	pthread_rwlock_unlock(&capg_table_lock);

	pthread_mutex_lock(&capg_audit_lock);
	free(capg_ring);
	capg_ring = NULL;
	capg_ring_count = 0;
	capg_ring_cap = 0;
	pthread_mutex_unlock(&capg_audit_lock);

	atomic_store_explicit(&capg_audit_seq, 0, memory_order_relaxed);
}
#endif /* SUDO_CAPGUARD_UNIT_TEST */
