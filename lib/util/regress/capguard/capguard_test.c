/*
 * Acceptance harness for the sudo capability-set one-way downgrade guard.
 *
 * Covers the contract from the task statement, one boundary per section:
 *   1. downgrade followed by another setuid/uid transition
 *   2. retaining only a partial capability set (and further narrowing)
 *   3. child-process inheritance (fork, with real wait status)
 *   4. concurrent downgrade vs concurrent checks and escalation attempts
 * plus the 100k-checks <= 200 ms performance gate, the audit trail and
 * API-compatibility behavior for unmanaged processes.
 *
 * Built by verify.sh together with lib/util/capguard.c and the
 * SUDO_CAPGUARD_UNIT_TEST macro (which exposes the table reset used to
 * isolate scenarios).  Not installed.
 */

#define _GNU_SOURCE

#include <sys/types.h>
#include <sys/wait.h>

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sudo_capguard.h>

#define CAP_BIT(bit)		(1ULL << (bit))
#define CAP_CHOWN		0
#define CAP_DAC_OVERRIDE	1
#define CAP_FOWNER		3
#define CAP_NET_ADMIN		12
#define CAP_NET_RAW		13
#define CAP_SYS_ADMIN		21

#define INIT_MASK \
	(CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_DAC_OVERRIDE) | \
	 CAP_BIT(CAP_FOWNER) | CAP_BIT(CAP_NET_ADMIN) | \
	 CAP_BIT(CAP_NET_RAW) | CAP_BIT(CAP_SYS_ADMIN))
#define PARTIAL_KEEP		(CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_NET_RAW))
#define STRICT_KEEP		CAP_BIT(CAP_CHOWN)
#define DROPPED_MASK		(INIT_MASK & ~PARTIAL_KEEP)

#define CONC_INIT \
	(CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_DAC_OVERRIDE) | \
	 CAP_BIT(CAP_FOWNER) | CAP_BIT(CAP_NET_RAW) | CAP_BIT(CAP_SYS_ADMIN))
#define CONC_DROPPED		(CONC_INIT & ~CAP_BIT(CAP_CHOWN))

static int g_failures;

static void
check(bool condition, const char *name)
{
	if (condition) {
		printf("ok - %s\n", name);
	} else {
		printf("FAIL - %s (line %d)\n", name, __LINE__);
		g_failures++;
	}
}

static double
elapsed_ms(const struct timespec *start, const struct timespec *end)
{
	return (double)(end->tv_sec - start->tv_sec) * 1000.0 +
	    (double)(end->tv_nsec - start->tv_nsec) / 1000000.0;
}

static uint64_t
read_status_hex(const char *key)
{
	char path[64];
	FILE *fp;
	char line[256];
	uint64_t value = 0;

	(void)snprintf(path, sizeof(path), "/proc/self/status");
	fp = fopen(path, "r");
	if (fp == NULL)
		return 0;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (strncmp(line, key, strlen(key)) == 0) {
			if (sscanf(line + strlen(key), "%llx",
			    (unsigned long long *)&value) == 1)
				break;
		}
	}
	fclose(fp);
	return value;
}

/* ------------------------------------------------------------------ */
/* Boundary 2: retaining only a partial capability set                  */
/* ------------------------------------------------------------------ */

static int
test_partial_capabilities(void)
{
	struct sudo_capguard_snapshot snap;
	int rc;

	printf("\n== boundary: partial capability set ==\n");
	sudo_capguard_test_reset();

	rc = sudo_capguard_attach(getpid(), INIT_MASK);
	check(rc == SUDO_CAPGUARD_OK, "attach with six-capability baseline");

	rc = sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
	    "keep only CHOWN and NET_RAW");
	check(rc == SUDO_CAPGUARD_OK, "first downgrade commits");

	check(sudo_capguard_is_locked(getpid()),
	    "irreversible marker is set after first downgrade");
	check(sudo_capguard_remaining(getpid()) == PARTIAL_KEEP,
	    "remaining mask equals the requested partial set");

	check(sudo_capguard_has(getpid(), CAP_CHOWN), "kept CAP_CHOWN present");
	check(sudo_capguard_has(getpid(), CAP_NET_RAW), "kept CAP_NET_RAW present");
	check(!sudo_capguard_has(getpid(), CAP_DAC_OVERRIDE),
	    "dropped CAP_DAC_OVERRIDE absent");
	check(!sudo_capguard_has(getpid(), CAP_SYS_ADMIN),
	    "dropped CAP_SYS_ADMIN absent");
	check(sudo_capguard_check(getpid(), CAP_NET_RAW) ==
	    SUDO_CAPGUARD_OK, "check() allows a remaining cap");
	check(sudo_capguard_check(getpid(), CAP_SYS_ADMIN) ==
	    SUDO_CAPGUARD_DENIED, "check() denies a dropped cap");
	check(sudo_capguard_check(getpid(), 100) ==
	    SUDO_CAPGUARD_EINVAL, "check() rejects cap >= 64");

	rc = sudo_capguard_snapshot(getpid(), &snap);
	check(rc == SUDO_CAPGUARD_OK && snap.locked == 1 &&
	    snap.remaining_mask == PARTIAL_KEEP &&
	    snap.initial_mask == INIT_MASK && snap.mutation_count == 1,
	    "snapshot exposes pid/remaining/locked triple plus baseline");

	/* A second, narrower downgrade is allowed and stays one-way. */
	rc = sudo_capguard_downgrade(getpid(), STRICT_KEEP, "narrow to CHOWN");
	check(rc == SUDO_CAPGUARD_OK, "second narrower downgrade commits");
	check(sudo_capguard_remaining(getpid()) == STRICT_KEEP,
	    "remaining mask shrinks to the strict subset");
	check(!sudo_capguard_has(getpid(), CAP_NET_RAW),
	    "previously kept CAP_NET_RAW now removed");
	check(sudo_capguard_is_locked(getpid()), "marker stays set");

	/* Trying to widen via another downgrade must not restore bits. */
	rc = sudo_capguard_downgrade(getpid(),
	    PARTIAL_KEEP | CAP_BIT(CAP_SYS_ADMIN), "attempt to restore");
	check(rc == SUDO_CAPGUARD_OK, "widening downgrade call is accepted");
	check(sudo_capguard_remaining(getpid()) == STRICT_KEEP,
	    "intersection keeps the mask monotonic (no restoration)");
	check(sudo_capguard_is_locked(getpid()),
	    "marker cannot be cleared by further downgrades");

	rc = sudo_capguard_snapshot(getpid(), &snap);
	check(rc == SUDO_CAPGUARD_OK && snap.mutation_count == 3,
	    "every committed downgrade is counted");

	return 0;
}

/* ------------------------------------------------------------------ */
/* Irrecoverability: post-downgrade escalation attempts are rejected     */
/* ------------------------------------------------------------------ */

static int
test_raise_rejected(void)
{
	unsigned int bit;
	int rc;

	printf("\n== guarantee: post-downgrade raise is rejected ==\n");
	sudo_capguard_test_reset();
	(void)sudo_capguard_attach(getpid(), INIT_MASK);
	(void)sudo_capguard_downgrade(getpid(), STRICT_KEEP, "lock before raise");

	for (bit = 0; bit < SUDO_CAPGUARD_CAP_BITS; bit++) {
		if ((DROPPED_MASK & CAP_BIT(bit)) == 0)
			continue;
		rc = sudo_capguard_authorize_raise(getpid(), CAP_BIT(bit));
		check(rc == SUDO_CAPGUARD_DENIED,
		    "raise of each dropped capability is denied");
	}

	rc = sudo_capguard_authorize_raise(getpid(), DROPPED_MASK);
	check(rc == SUDO_CAPGUARD_DENIED,
	    "bulk re-grant of all dropped bits is denied");

	/* Re-requesting a capability that is still held is not escalation. */
	rc = sudo_capguard_authorize_raise(getpid(), STRICT_KEEP);
	check(rc == SUDO_CAPGUARD_OK,
	    "re-request of still-held cap is allowed (no new privilege)");

	check(sudo_capguard_remaining(getpid()) == STRICT_KEEP,
	    "denied raise attempts do not mutate the remaining mask");
	check(sudo_capguard_is_locked(getpid()),
	    "irreversible marker remains set after attack attempts");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Boundary 1: setuid again after downgrade                             */
/* ------------------------------------------------------------------ */

static int
test_setuid_boundary(void)
{
	int rc;

	printf("\n== boundary: setuid after downgrade ==\n");
	sudo_capguard_test_reset();
	(void)sudo_capguard_attach(getpid(), INIT_MASK);
	(void)sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
	    "drop before any later uid transition");

	/* This is the exact gate src/exec.c calls before setresuid(). */
	rc = sudo_capguard_authorize_uid_switch(0);
	check(rc == SUDO_CAPGUARD_DENIED,
	    "guard rejects setuid(0) regain after irreversible downgrade");
	rc = sudo_capguard_authorize_setuid(getpid(), 0);
	check(rc == SUDO_CAPGUARD_DENIED,
	    "authorize_setuid(pid, 0) returns DENIED");

	/* Non-privileged uid transitions must keep working (compat). */
	rc = sudo_capguard_authorize_uid_switch((uid_t)getuid());
	check(rc == SUDO_CAPGUARD_OK,
	    "setuid to current unprivileged uid remains allowed");
	if (setuid(getuid()) == 0) {
		check(true, "real setuid(getuid()) syscall succeeds");
	} else {
		check(false, "real setuid(getuid()) syscall succeeds");
		printf("       setuid(getuid()) errno=%d (%s)\n", errno,
		    strerror(errno));
	}

	/* Document the raw kernel behavior in this environment.  As an
	 * unprivileged user setuid(0) fails with EPERM; as root it would
	 * succeed at syscall level, which is exactly why the capguard gate
	 * above must refuse the transition before the syscall. */
	errno = 0;
	if (setuid(0) == 0) {
		printf("       raw setuid(0) succeeded (running as root; "
		    "guard-level denial is the enforced contract)\n");
	} else {
		printf("       raw setuid(0) as unprivileged caller: "
		    "errno=%d (%s)\n", errno, strerror(errno));
		check(errno == EPERM,
		    "raw setuid(0) is kernel-denied for unprivileged caller");
	}

	/* The denial must be audited. */
	{
		size_t count = sudo_capguard_audit_count();
		size_t i;
		bool found = false;
		for (i = 0; i < count; i++) {
			struct sudo_capguard_audit_event ev;
			if (sudo_capguard_audit_get(i, &ev) == SUDO_CAPGUARD_OK &&
			    ev.event_type == SUDO_CAPGUARD_EV_SETUID_DENIED &&
			    ev.status == SUDO_CAPGUARD_DENIED &&
			    ev.target_uid == 0) {
				found = true;
			}
		}
		check(found, "setuid rejection recorded in audit ring");
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Boundary 3: child-process inheritance                               */
/* ------------------------------------------------------------------ */

static void
child_inherit_main(pid_t parent_pid)
{
	int failures = 0;
	pid_t me = getpid();
	int rc;

	rc = sudo_capguard_fork_inherit(parent_pid);
	if (rc != SUDO_CAPGUARD_OK) {
		dprintf(1, "CHILD FAIL - fork_inherit returned %d\n", rc);
		_exit(1);
	}

	if (sudo_capguard_remaining(me) != PARTIAL_KEEP) {
		dprintf(1, "CHILD FAIL - remaining %016llx != %016llx\n",
		    (unsigned long long)sudo_capguard_remaining(me),
		    (unsigned long long)PARTIAL_KEEP);
		failures++;
	} else {
		dprintf(1, "CHILD ok - inherited remaining mask %016llx\n",
		    (unsigned long long)PARTIAL_KEEP);
	}
	if (!sudo_capguard_is_locked(me)) {
		dprintf(1, "CHILD FAIL - irreversible marker not inherited\n");
		failures++;
	} else {
		dprintf(1, "CHILD ok - irreversible marker inherited\n");
	}
	if (sudo_capguard_authorize_raise(me, CAP_BIT(CAP_SYS_ADMIN)) !=
	    SUDO_CAPGUARD_DENIED) {
		dprintf(1, "CHILD FAIL - child could raise CAP_SYS_ADMIN\n");
		failures++;
	} else {
		dprintf(1, "CHILD ok - child raise attempt denied\n");
	}
	if (sudo_capguard_authorize_setuid(me, 0) !=
	    SUDO_CAPGUARD_DENIED) {
		dprintf(1, "CHILD FAIL - child setuid(0) allowed\n");
		failures++;
	} else {
		dprintf(1, "CHILD ok - child setuid(0) denied\n");
	}

	/* Kernel-level inheritance check where the environment permits
	 * real capability changes (running as root).  For an unprivileged
	 * caller the kernel sets are already empty and the bookkeeping
	 * inheritance above is the enforced contract. */
	if (geteuid() == 0) {
		uint64_t eff = read_status_hex("CapEff:");
		uint64_t bnd = read_status_hex("CapBnd:");
		dprintf(1, "CHILD kernel - CapEff=%016llx CapBnd=%016llx\n",
		    (unsigned long long)eff, (unsigned long long)bnd);
		if ((eff & PARTIAL_KEEP) != PARTIAL_KEEP ||
		    (eff & ~PARTIAL_KEEP) != 0) {
			dprintf(1, "CHILD FAIL - kernel effective set not "
			    "the partial keep mask\n");
			failures++;
		}
		if ((bnd & (INIT_MASK & ~PARTIAL_KEEP)) != 0) {
			dprintf(1, "CHILD FAIL - dropped caps still in "
			    "bounding set across fork\n");
			failures++;
		}
	} else {
		dprintf(1, "CHILD note - unprivileged caller; kernel cap "
		    "inheritance asserted at state-machine level\n");
	}

	_exit(failures == 0 ? 0 : 1);
}

static int
test_fork_inheritance(void)
{
	pid_t child;
	int status;

	printf("\n== boundary: child process inheritance ==\n");
	sudo_capguard_test_reset();
	(void)sudo_capguard_attach(getpid(), INIT_MASK);
	(void)sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
	    "parent downgrades before fork");
	check(sudo_capguard_is_locked(getpid()), "parent locked before fork");

	/* Flush parent stdio so the child's dprintf() lines stay ordered
	 * in captured (non-tty) output. */
	fflush(stdout);
	child = fork();
	if (child < 0) {
		printf("FAIL - fork: %s\n", strerror(errno));
		g_failures++;
		return 0;
	}
	if (child == 0)
		child_inherit_main(getppid());

	if (waitpid(child, &status, 0) != child) {
		printf("FAIL - waitpid: %s\n", strerror(errno));
		g_failures++;
		return 0;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		check(true, "forked child inherited mask, marker and denials");
	else {
		check(false, "forked child inherited mask, marker and denials");
		printf("       child status=0x%x\n", status);
		g_failures++;
	}

	/* Parent record is untouched by the child's record creation. */
	check(sudo_capguard_remaining(getpid()) == PARTIAL_KEEP,
	    "parent record unchanged after child inheritance");
	check(sudo_capguard_is_locked(getpid()), "parent marker still set");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Boundary 4: concurrent downgrade                                     */
/* ------------------------------------------------------------------ */

struct conc_args {
	pthread_barrier_t *barrier;
	int role;		/* 0 = downgrader, 1 = checker */
	int id;
	_Atomic int failures;
};

static void *
conc_worker(void *arg)
{
	struct conc_args *args = arg;
	static const sudo_capmask_t keeps[] = {
		CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_DAC_OVERRIDE) | CAP_BIT(CAP_NET_RAW),
		CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_FOWNER),
		CAP_BIT(CAP_CHOWN) | CAP_BIT(CAP_NET_RAW) | CAP_BIT(CAP_SYS_ADMIN),
		CAP_BIT(CAP_CHOWN),
	};
	static const unsigned caps[] = {
		CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_NET_RAW,
		CAP_SYS_ADMIN
	};
	int i;

	if (pthread_barrier_wait(args->barrier) == PTHREAD_BARRIER_SERIAL_THREAD) {
		/* no special action */
	}

	if (args->role == 0) {
		sudo_capmask_t keep = keeps[args->id % 4];
		for (i = 0; i < 100; i++) {
			if (sudo_capguard_downgrade(getpid(), keep,
			    "concurrent downgrade") != SUDO_CAPGUARD_OK)
				atomic_fetch_add(&args->failures, 1);
			(void)sudo_capguard_has(getpid(), CAP_CHOWN);
		}
	} else {
		for (i = 0; i < 4000; i++) {
			unsigned cap = caps[i % 5];
			(void)sudo_capguard_has(getpid(), cap);
			int rc = sudo_capguard_authorize_raise(getpid(),
			    CONC_DROPPED);
			if (rc != SUDO_CAPGUARD_OK &&
			    rc != SUDO_CAPGUARD_DENIED)
				atomic_fetch_add(&args->failures, 1);
		}
	}
	return NULL;
}

static void *
conc_post_lock_checker(void *arg)
{
	struct conc_args *args = arg;
	static const unsigned caps[] = {
		CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_NET_RAW,
		CAP_SYS_ADMIN
	};
	int i;

	for (i = 0; i < 2000; i++) {
		if (sudo_capguard_authorize_raise(getpid(), CONC_DROPPED) !=
		    SUDO_CAPGUARD_DENIED)
			atomic_fetch_add(&args->failures, 1);
		if (sudo_capguard_authorize_uid_switch(0) !=
		    SUDO_CAPGUARD_DENIED)
			atomic_fetch_add(&args->failures, 1);
		(void)sudo_capguard_has(getpid(), caps[i % 5]);
	}
	return NULL;
}

static int
test_concurrent_downgrade(void)
{
	pthread_barrier_t barrier;
	pthread_t threads[8] = { 0 };
	struct conc_args args[8];
	pthread_t post_threads[4] = { 0 };
	struct conc_args post_args[4];
	int i;
	int total_failures = 0;

	printf("\n== boundary: concurrent downgrade ==\n");
	sudo_capguard_test_reset();
	(void)sudo_capguard_attach(getpid(), CONC_INIT);

	if (pthread_barrier_init(&barrier, NULL, 8) != 0) {
		printf("FAIL - barrier init\n");
		g_failures++;
		return 0;
	}
	for (i = 0; i < 8; i++) {
		args[i].barrier = &barrier;
		args[i].role = i < 4 ? 0 : 1;
		args[i].id = i;
		atomic_init(&args[i].failures, 0);
		if (pthread_create(&threads[i], NULL, conc_worker, &args[i]) != 0) {
			printf("FAIL - pthread_create %d: %s\n", i,
			    strerror(errno));
			g_failures++;
		}
	}
	for (i = 0; i < 8; i++)
		(void)pthread_join(threads[i], NULL);
	pthread_barrier_destroy(&barrier);

	for (i = 0; i < 8; i++)
		total_failures += atomic_load(&args[i].failures);
	check(total_failures == 0,
	    "concurrent downgrade/check workers reported no errors");

	check(sudo_capguard_is_locked(getpid()),
	    "marker set under concurrent downgrade");
	check(sudo_capguard_remaining(getpid()) == CAP_BIT(CAP_CHOWN),
	    "concurrent intersection converges to the strictest keep set "
	    "(CHOWN only)");

	/* After the dust settles, every escalation attempt from every
	 * thread must be rejected. */
	for (i = 0; i < 4; i++) {
		post_args[i].barrier = NULL;
		post_args[i].role = 2;
		post_args[i].id = i;
		atomic_init(&post_args[i].failures, 0);
		if (pthread_create(&post_threads[i], NULL,
		    conc_post_lock_checker, &post_args[i]) != 0) {
			printf("FAIL - post pthread_create %d\n", i);
			g_failures++;
		}
	}
	for (i = 0; i < 4; i++)
		(void)pthread_join(post_threads[i], NULL);
	total_failures = 0;
	for (i = 0; i < 4; i++)
		total_failures += atomic_load(&post_args[i].failures);
	check(total_failures == 0,
	    "all post-downgrade raise/setuid attempts from 4 threads denied");

	check(sudo_capguard_remaining(getpid()) == CAP_BIT(CAP_CHOWN),
	    "mask unchanged by concurrent rejection storm");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Audit trail                                                         */
/* ------------------------------------------------------------------ */

static _Atomic int audit_callback_hits;
static _Atomic int audit_callback_last_type;

static void
audit_callback(const struct sudo_capguard_audit_event *event, void *cookie)
{
	(void)cookie;
	atomic_fetch_add(&audit_callback_hits, 1);
	atomic_store(&audit_callback_last_type, event->event_type);
}

static int
test_audit(const char *log_path)
{
	size_t count;
	size_t i;
	bool saw_downgrade = false;
	bool saw_raise_denied = false;
	bool saw_setuid_denied = false;
	int cb_hits;

	printf("\n== audit: downgrade process and rejections ==\n");
	sudo_capguard_test_reset();
	atomic_store(&audit_callback_hits, 0);
	atomic_store(&audit_callback_last_type, -1);

	check(sudo_capguard_set_audit_file(log_path) == SUDO_CAPGUARD_OK,
	    "audit JSONL file sink opened");
	check(sudo_capguard_set_audit_callback(audit_callback, NULL) ==
	    SUDO_CAPGUARD_OK, "audit callback registered");

	(void)sudo_capguard_attach(getpid(), INIT_MASK);
	(void)sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
	    "audit-reason-marker-xyz");
	(void)sudo_capguard_authorize_raise(getpid(), DROPPED_MASK);
	(void)sudo_capguard_authorize_uid_switch(0);

	cb_hits = atomic_load(&audit_callback_hits);
	check(cb_hits >= 2, "audit callback invoked for rejection events");
	check(atomic_load(&audit_callback_last_type) ==
	    SUDO_CAPGUARD_EV_SETUID_DENIED,
	    "callback delivered the most recent event type");

	count = sudo_capguard_audit_count();
	check(count >= 4, "audit ring contains attach/downgrade/2 denials");

	for (i = 0; i < count; i++) {
		struct sudo_capguard_audit_event ev;
		if (sudo_capguard_audit_get(i, &ev) != SUDO_CAPGUARD_OK)
			continue;
		if (ev.event_type == SUDO_CAPGUARD_EV_DOWNGRADE &&
		    strstr(ev.reason, "audit-reason-marker-xyz") != NULL &&
		    ev.new_mask == PARTIAL_KEEP && ev.locked == 1 &&
		    ev.pid == getpid() && ev.seq != 0)
			saw_downgrade = true;
		if (ev.event_type == SUDO_CAPGUARD_EV_RAISE_DENIED &&
		    ev.status == SUDO_CAPGUARD_DENIED &&
		    ev.requested_mask == DROPPED_MASK)
			saw_raise_denied = true;
		if (ev.event_type == SUDO_CAPGUARD_EV_SETUID_DENIED &&
		    ev.status == SUDO_CAPGUARD_DENIED && ev.target_uid == 0)
			saw_setuid_denied = true;
	}
	check(saw_downgrade, "downgrade audit record has masks, marker, "
	    "pid, sequence and reason");
	check(saw_raise_denied, "raise rejection audit record present");
	check(saw_setuid_denied, "setuid rejection audit record present");

	check(sudo_capguard_audit_get(count, NULL) == SUDO_CAPGUARD_EINVAL,
	    "audit_get rejects NULL output");
	{
		struct sudo_capguard_audit_event dummy;
		check(sudo_capguard_audit_get(count, &dummy) ==
		    SUDO_CAPGUARD_ENOENT, "audit_get out-of-range is ENOENT");
	}

	(void)sudo_capguard_set_audit_callback(NULL, NULL);
	check(sudo_capguard_set_audit_file(NULL) == SUDO_CAPGUARD_OK,
	    "audit file sink closed and flushed");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Kernel best-effort layer                                            */
/* ------------------------------------------------------------------ */

static int
test_kernel_layer(void)
{
	struct sudo_capguard_snapshot snap;
	uint64_t eff;

	printf("\n== kernel capability application (best effort) ==\n");
	sudo_capguard_test_reset();

	/* AUTO adopts the real kernel effective set (empty in an
	 * unprivileged container).  Dropping to mask 0 is always allowed
	 * by capset(2), so the kernel layer must report success. */
	check(sudo_capguard_attach(getpid(), SUDO_CAPGUARD_AUTO_MASK) ==
	    SUDO_CAPGUARD_OK, "attach adopts kernel capability set");
	(void)sudo_capguard_downgrade(getpid(), 0, "drop all via kernel");
	check(sudo_capguard_snapshot(getpid(), &snap) == SUDO_CAPGUARD_OK,
	    "snapshot after zero downgrade");
	check(snap.kernel_applied == 1 && snap.kernel_errno == 0,
	    "capset(zero) applied to kernel sets");
	eff = read_status_hex("CapEff:");
	check((eff & 0x3ffffffffffULL) == 0,
	    "kernel CapEff is empty after downgrade");

	if (geteuid() == 0) {
		/* Root deployment path: a real partial mask must land in
		 * the kernel and removed bits must leave the bounding set. */
		sudo_capguard_test_reset();
		(void)sudo_capguard_attach(getpid(), INIT_MASK);
		(void)sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
		    "root kernel partial downgrade");
		(void)sudo_capguard_snapshot(getpid(), &snap);
		eff = read_status_hex("CapEff:");
		check(snap.kernel_applied == 1,
		    "root: partial capset applied");
		check(eff == PARTIAL_KEEP,
		    "root: kernel CapEff equals the partial keep mask");
	} else {
		printf("       unprivileged caller: nonzero capset returns "
		    "EPERM and is recorded honestly rather than faked\n");
		sudo_capguard_test_reset();
		(void)sudo_capguard_attach(getpid(), INIT_MASK);
		(void)sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
		    "unprivileged partial downgrade");
		(void)sudo_capguard_snapshot(getpid(), &snap);
		printf("       kernel_applied=%u kernel_errno=%d (%s)\n",
		    snap.kernel_applied, snap.kernel_errno,
		    snap.kernel_errno == 0 ? "ok" : strerror(snap.kernel_errno));
		check(snap.locked == 1 &&
		    snap.remaining_mask == PARTIAL_KEEP,
		    "logical guarantee holds even when kernel apply is "
		    "denied");
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* API compatibility for processes that never use capguard             */
/* ------------------------------------------------------------------ */

static int
test_api_compatibility(void)
{
	struct sudo_capguard_snapshot snap;
	pid_t missing = (pid_t)0x7fffffff;

	printf("\n== api compatibility ==\n");
	sudo_capguard_test_reset();

	check(sudo_capguard_init() == SUDO_CAPGUARD_OK, "init is idempotent");
	check(sudo_capguard_init() == SUDO_CAPGUARD_OK, "second init no-op");

	/* No record armed: enforcement gates must allow everything so
	 * existing sudo behavior is unchanged. */
	check(sudo_capguard_authorize_raise(getpid(), INIT_MASK) ==
	    SUDO_CAPGUARD_OK, "raise gate with no record allows (legacy)");
	check(sudo_capguard_authorize_uid_switch(0) == SUDO_CAPGUARD_OK,
	    "setuid gate with no record allows (legacy)");
	check(!sudo_capguard_has(getpid(), CAP_NET_RAW),
	    "has() on unknown pid is false");
	check(sudo_capguard_check(getpid(), CAP_NET_RAW) ==
	    SUDO_CAPGUARD_ENOENT, "check() on unknown pid is ENOENT");
	check(sudo_capguard_snapshot(getpid(), &snap) ==
	    SUDO_CAPGUARD_ENOENT, "snapshot on unknown pid is ENOENT");

	check(sudo_capguard_attach(0, INIT_MASK) == SUDO_CAPGUARD_EINVAL,
	    "attach rejects pid 0");
	check(sudo_capguard_downgrade(missing, INIT_MASK, "x") ==
	    SUDO_CAPGUARD_ENOENT, "downgrade of unattached pid is ENOENT");
	check(sudo_capguard_fork_inherit(missing) ==
	    SUDO_CAPGUARD_ENOENT, "fork inherit without parent record ENOENT");
	check(sudo_capguard_snapshot(getpid(), NULL) ==
	    SUDO_CAPGUARD_EINVAL, "snapshot rejects NULL out");

	(void)sudo_capguard_attach(getpid(), INIT_MASK);
	check(sudo_capguard_attach(getpid(), INIT_MASK) ==
	    SUDO_CAPGUARD_EEXIST, "double attach is EEXIST");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Performance gate: 100k capability checks <= 200 ms                   */
/* ------------------------------------------------------------------ */

static int
test_performance(void)
{
	enum { CHECKS = 100000 };
	static const unsigned caps[] = {
		CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_NET_RAW,
		CAP_SYS_ADMIN
	};
	struct timespec start, end;
	uint64_t sink = 0;
	double ms;
	double limit_ms = 200.0;
	const char *limit_env = getenv("CAPGUARD_PERF_LIMIT_MS");
	int i;

	if (limit_env != NULL && *limit_env != '\0')
		limit_ms = atof(limit_env);

	printf("\n== performance: %d capability checks ==\n", CHECKS);
	sudo_capguard_test_reset();
	(void)sudo_capguard_attach(getpid(), INIT_MASK);
	(void)sudo_capguard_downgrade(getpid(), PARTIAL_KEEP,
	    "performance fixture downgrade");

	for (i = 0; i < 2000; i++)
		sink += (uint64_t)sudo_capguard_has(getpid(), caps[i % 5]);

	if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
		printf("FAIL - clock_gettime: %s\n", strerror(errno));
		g_failures++;
		return 0;
	}
	for (i = 0; i < CHECKS; i++)
		sink += (uint64_t)sudo_capguard_has(getpid(), caps[i % 5]);
	if (clock_gettime(CLOCK_MONOTONIC, &end) != 0) {
		printf("FAIL - clock_gettime end: %s\n", strerror(errno));
		g_failures++;
		return 0;
	}
	ms = elapsed_ms(&start, &end);
	printf("PERF_RESULT checks=%d elapsed_ms=%.3f ns_per_check=%.1f "
	    "limit_ms=%.0f sink=%llu\n", CHECKS, ms,
	    ms * 1000000.0 / CHECKS, limit_ms,
	    (unsigned long long)sink);

	if (ms <= limit_ms)
		check(true, "100k capability checks within 200 ms");
	else {
		check(false, "100k capability checks within 200 ms");
		printf("       measured %.3f ms exceeds %.1f ms limit\n",
		    ms, limit_ms);
	}
	return 0;
}

int
main(int argc, char **argv)
{
	const char *audit_log = argc > 1 ? argv[1] :
	    "/tmp/capguard-audit-default.jsonl";
	int before;

	printf("capguard acceptance harness (pid=%ld, uid=%d)\n",
	    (long)getpid(), (int)geteuid());
	if (sudo_capguard_init() != SUDO_CAPGUARD_OK) {
		printf("FATAL - capguard init failed\n");
		return 2;
	}

	before = g_failures;
	test_api_compatibility();
	test_partial_capabilities();
	test_raise_rejected();
	test_setuid_boundary();
	test_fork_inheritance();
	test_concurrent_downgrade();
	test_kernel_layer();
	test_audit(audit_log);
	test_performance();

	printf("\n==============================================================\n");
	if (g_failures == before) {
		printf("CAPGUARD_RESULT: PASS (all scenarios passed)\n");
		return 0;
	}
	printf("CAPGUARD_RESULT: FAIL (%d failed checks)\n", g_failures - before);
	return 1;
}
