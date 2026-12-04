/*
 * One-way capability-set downgrade guard for sudo.
 *
 * The security problem this module addresses: a privileged process that
 * drops its Linux capabilities (or switches to an unprivileged uid) can
 * often get them back again -- by calling setuid(0) through a retained
 * saved set-user-ID, by re-loading a privilege set, or by asking a helper
 * to re-grant the bits.  A downgrade that can be reversed is no downgrade.
 *
 * The module maintains one record per managed process, the mandated
 * triple:
 *
 *     struct capg_proc { pid_t pid; uint64_t remaining; unsigned locked; }
 *
 *   pid       - the process the record belongs to (key)
 *   remaining - the capability mask still available to that process; it can
 *               only shrink, and every transition is an intersection with the
 *               requested keep-mask, so a wider request can never restore
 *               a dropped bit
 *   locked    - the irreversible marker; the first committed downgrade sets
 *               it to 1 and no exported operation (or internal transition)
 *               ever clears it
 *
 * Once locked, every attempt to add capabilities back
 * (sudo_capguard_authorize_raise()) or to switch uid in a privilege-raising
 * way (sudo_capguard_authorize_setuid()) is rejected with
 * SUDO_CAPGUARD_DENIED and recorded in the audit log.  A fork inherits a
 * cloned record via sudo_capguard_fork_inherit(), so children carry the
 * same reduced mask and the same irreversible marker.
 *
 * Kernel capability sets and the capability bounding set are updated as
 * defense in depth when the caller has the required privilege (e.g. sudo
 * running as root).  The in-process state machine is the authoritative
 * enforcement point and is fully functional for unprivileged callers; the
 * kernel operation result is exposed through sudo_capguard_snapshot().
 *
 * The API is additive: processes that never attach a record observe the
 * historical behavior, and the enforcement gates return SUDO_CAPGUARD_OK
 * when capguard is not armed for the target process.
 */

#ifndef SUDO_CAPGUARD_H
#define SUDO_CAPGUARD_H

#include <sys/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * sudo builds libsudo_util with -fvisibility=hidden and controls the
 * exported ABI through lib/util/util.exp.  Annotate the entry points
 * explicitly so they are exported from the shared library as well as
 * being usable from a standalone build of the regression harness.
 */
#ifndef SUDO_CAPGUARD_PUBLIC
# if defined(__GNUC__) && (__GNUC__ >= 4)
#  define SUDO_CAPGUARD_PUBLIC __attribute__((__visibility__("default")))
# else
#  define SUDO_CAPGUARD_PUBLIC
# endif
#endif

/* Bit N of a mask is Linux capability N (CAP_CHOWN == 0 ... CAP_LAST_CAP
 * is 40 on current kernels).  uint64_t leaves room for future caps. */
typedef uint64_t sudo_capmask_t;

#define SUDO_CAPGUARD_CAP_BITS		64
#define SUDO_CAPGUARD_MASK_ALL		((sudo_capmask_t)~0ULL)

/* Pass as initial_mask to attach() to read the process's current kernel
 * effective capability set instead of supplying a mask explicitly. */
#define SUDO_CAPGUARD_AUTO_MASK		SUDO_CAPGUARD_MASK_ALL

typedef enum {
	SUDO_CAPGUARD_OK = 0,		/* operation completed / request allowed */
	SUDO_CAPGUARD_EINVAL = -1,	/* invalid argument */
	SUDO_CAPGUARD_ENOENT = -2,	/* no record for pid */
	SUDO_CAPGUARD_LOCKED = -3,	/* irreversible marker set; mutation refused */
	SUDO_CAPGUARD_DENIED = -4,	/* escalation / re-raise / setuid rejected */
	SUDO_CAPGUARD_ENOMEM = -5,	/* allocation failure */
	SUDO_CAPGUARD_EEXIST = -6,	/* record already attached for pid */
	SUDO_CAPGUARD_KERNEL = -7	/* kernel capability query failed */
} sudo_capguard_status_t;

/* Audit event kinds.  The numeric values are part of the on-disk JSON
 * format used by the regression verifier. */
typedef enum {
	SUDO_CAPGUARD_EV_ATTACH = 0,
	SUDO_CAPGUARD_EV_DOWNGRADE = 1,
	SUDO_CAPGUARD_EV_RAISE_DENIED = 2,
	SUDO_CAPGUARD_EV_SETUID_DENIED = 3,
	SUDO_CAPGUARD_EV_FORK_INHERIT = 4
} sudo_capguard_event_type_t;

struct sudo_capguard_audit_event {
	uint64_t seq;			/* global monotonic event sequence */
	uint64_t time_realtime_ns;	/* CLOCK_REALTIME, nanoseconds since epoch */
	uint64_t time_monotonic_ns;	/* CLOCK_MONOTONIC, nanoseconds */
	pid_t pid;			/* process the event concerns */
	pid_t ppid;			/* parent of the calling process */
	int event_type;			/* sudo_capguard_event_type_t */
	int status;			/* resulting sudo_capguard_status_t */
	sudo_capmask_t old_mask;	/* remaining mask before the transition */
	sudo_capmask_t new_mask;	/* remaining mask after the transition */
	sudo_capmask_t requested_mask;	/* keep/add mask requested by caller */
	unsigned int locked;		/* irreversible marker after the event */
	unsigned int kernel_applied;	/* kernel sets were updated (bool) */
	int kernel_errno;		/* first kernel error, 0 on success */
	uid_t target_uid;		/* setuid target, (uid_t)-1 when n/a */
	char reason[160];		/* caller-supplied reason, NUL-terminated */
};

typedef void (*sudo_capguard_audit_cb_t)(
	const struct sudo_capguard_audit_event *event, void *cookie);

/* Read-only view of the mandated process record.  The locked field is the
 * irreversible marker; there is deliberately no API to modify it. */
struct sudo_capguard_snapshot {
	pid_t pid;
	sudo_capmask_t initial_mask;	/* mask captured at attach */
	sudo_capmask_t remaining_mask;	/* current remaining capabilities */
	unsigned int locked;		/* 1 once downgraded; never returns to 0 */
	unsigned int kernel_applied;	/* kernel capability sets updated */
	int kernel_errno;		/* kernel operation error (errno) */
	uint64_t mutation_count;	/* number of committed downgrades */
};

/* Initialize the global table and audit state.  Idempotent; all other
 * entry points also lazily initialize, so calling this is optional. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_init(void);

/* Release the table and audit resources.  Intended for process shutdown;
 * it does not provide a way to clear the locked marker of a live record. */
SUDO_CAPGUARD_PUBLIC void sudo_capguard_shutdown(void);

/* Register a process with its baseline capability mask.  Use
 * SUDO_CAPGUARD_AUTO_MASK to adopt the current kernel effective set.
 * Attaching the same pid twice returns SUDO_CAPGUARD_EEXIST. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_attach(pid_t pid,
    sudo_capmask_t initial_mask);

/* Commit a one-way downgrade: the new remaining mask is
 * (current remaining & keep_mask), so bits not in keep_mask are removed
 * and bits that were already dropped can never come back.  The first
 * successful downgrade sets the irreversible marker permanently.  The
 * kernel sets (and, when permitted, the bounding set) are updated best
 * effort; the result is available in the snapshot and audit record.
 * Always returns SUDO_CAPGUARD_OK for a committed logical transition;
 * SUDO_CAPGUARD_ENOENT if pid is not attached. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_downgrade(pid_t pid,
    sudo_capmask_t keep_mask,
    const char *reason);

/* Fast capability check for the hot path (100k checks must stay well
 * under 200 ms).  Returns true only when cap is a valid bit still present
 * in the process's remaining mask.  Unknown pid / invalid cap => false. */
SUDO_CAPGUARD_PUBLIC bool sudo_capguard_has(pid_t pid, unsigned int cap);

/* Status-returning variant: SUDO_CAPGUARD_OK when the cap remains,
 * SUDO_CAPGUARD_DENIED when the record exists but the bit is gone,
 * SUDO_CAPGUARD_ENOENT / SUDO_CAPGUARD_EINVAL otherwise. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_check(pid_t pid, unsigned int cap);

/* Gate for an attempt to add/regain capabilities.  After the irreversible
 * marker is set, any request containing bits outside the remaining mask
 * is rejected with SUDO_CAPGUARD_DENIED and audited.  Requests for bits
 * still held, and all requests for unattached processes, are allowed. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_authorize_raise(pid_t pid,
    sudo_capmask_t add_mask);

/* Gate for a uid-switch (setuid/setreuid/setresuid) about to happen.
 * After the marker is set, a transition that would regain privilege
 * (target uid 0 while the current effective uid is non-zero) is rejected
 * and audited.  Unprivileged-to-unprivileged transitions (e.g. setuid to
 * the process's own uid) remain allowed to preserve existing behavior. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_authorize_setuid(pid_t pid,
    uid_t target_uid);

/* Convenience wrapper for the sudo exec path: evaluates
 * sudo_capguard_authorize_setuid(getpid(), target_uid). */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_authorize_uid_switch(uid_t target_uid);

/* In the child right after fork(2): clone the parent's record (remaining
 * mask and irreversible marker) into a record keyed by the child's pid.
 * The parent record must already exist.  Returns SUDO_CAPGUARD_OK or
 * SUDO_CAPGUARD_ENOENT. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_fork_inherit(pid_t parent_pid);

/* Read-only observation of the process record. */
SUDO_CAPGUARD_PUBLIC bool sudo_capguard_is_locked(pid_t pid);
SUDO_CAPGUARD_PUBLIC sudo_capmask_t sudo_capguard_remaining(pid_t pid);
SUDO_CAPGUARD_PUBLIC int sudo_capguard_snapshot(pid_t pid,
    struct sudo_capguard_snapshot *snap);

/* Install a synchronous audit callback (invoked after the event is
 * recorded in the ring and file sink).  Pass NULL to remove it. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_set_audit_callback(
    sudo_capguard_audit_cb_t cb,
    void *cookie);

/* Append audit events as one JSON object per line to path (opened
 * O_APPEND|O_CLOEXEC, mode 0600).  Pass NULL to close the file sink.
 * Returns SUDO_CAPGUARD_OK or a negative errno. */
SUDO_CAPGUARD_PUBLIC int sudo_capguard_set_audit_file(const char *path);

/* In-memory audit ring access (all events since init/reset). */
SUDO_CAPGUARD_PUBLIC size_t sudo_capguard_audit_count(void);
SUDO_CAPGUARD_PUBLIC int sudo_capguard_audit_get(size_t index,
    struct sudo_capguard_audit_event *out);

/* Test-only table reset.  Compiled only when SUDO_CAPGUARD_UNIT_TEST is
 * defined; the production library never exposes this symbol. */
#ifdef SUDO_CAPGUARD_UNIT_TEST
SUDO_CAPGUARD_PUBLIC void sudo_capguard_test_reset(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* SUDO_CAPGUARD_H */
