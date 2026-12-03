/*
 * SPDX-License-Identifier: ISC
 *
 * Copyright (c) 2020-2023, 2025-2026 Todd C. Miller <Todd.Miller@sudo.ws>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <config.h>

#include <sys/stat.h>
#include <sys/wait.h>

#include <stdio.h>
#include <stdlib.h>
#ifdef HAVE_STDBOOL_H
# include <stdbool.h>
#else
# include <compat/stdbool.h>
#endif /* HAVE_STDBOOL_H */
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <time.h>

#include <pathnames.h>
#include <sudo_compat.h>
#include <sudo_conf.h>
#include <sudo_debug.h>
#include <sudo_digest.h>
#include <sudo_dso.h>
#include <sudo_fatal.h>
#include <sudo_gettext.h>
#include <sudo_json.h>
#include <sudo_plugin.h>
#include <sudo_util.h>

/*
 * Hash-chain audit log.
 *
 * Each audit record is a single self-contained JSON object (one per line,
 * "NDJSON") carrying the full command-level session context plus a
 * tamper-evident SHA-256 hash chain:
 *
 *   chain.seq        monotonically increasing record number, starting at 1
 *   chain.prev_hash  hex SHA-256 of the exact bytes of the previous record,
 *                    or 64 ASCII '0' chars for the first record in a file
 *   chain.record_hash hex SHA-256 of the canonical record payload, i.e. the
 *                    serialized record with everything from the chain object
 *                    onward removed (so it covers prev_hash but never itself)
 *
 * Because every record commits the hash of its predecessor, modifying,
 * deleting or reordering any record breaks the chain and is detected by a
 * verifier that recomputes the hashes independently.
 */

#define AUDIT_HASH_TYPE		SUDO_DIGEST_SHA256
#define AUDIT_HASH_HEXLEN	64	/* 32 bytes * 2 hex chars */
#define AUDIT_GENESIS_HASH	\
    "0000000000000000000000000000000000000000000000000000000000000000"

static int audit_debug_instance = SUDO_DEBUG_INSTANCE_INITIALIZER;
static sudo_conv_t audit_conv;
static sudo_printf_t audit_printf;

static struct audit_state {
    int submit_optind;
    char uuid_str[37];
    bool accepted;
    bool file_open;
    unsigned long long seq;
    char prev_hash[AUDIT_HASH_HEXLEN + 1];
    struct timespec start_time;
    FILE *log_fp;
    char *logfile;
    char * const * settings;
    char * const * user_info;
    char * const * submit_argv;
    char * const * submit_envp;
} state = { .submit_optind = -1, .seq = 0 };

/* Filter out entries in settings[] that are not really options. */
const char * const settings_filter[] = {
    "debug_flags",
    "max_groups",
    "network_addrs",
    "plugin_dir",
    "plugin_path",
    "progname",
    NULL
};

static int
audit_json_open(unsigned int version, sudo_conv_t conversation,
    sudo_printf_t plugin_printf, char * const settings[],
    char * const user_info[], int submit_optind, char * const submit_argv[],
    char * const submit_envp[], char * const plugin_options[],
    const char **errstr)
{
    struct sudo_conf_debug_file_list debug_files =
	TAILQ_HEAD_INITIALIZER(debug_files);
    struct sudo_debug_file *debug_file;
    const char *cp, *plugin_path = NULL;
    unsigned char uuid[16];
    char * const *cur;
    int ret = -1;
    debug_decl_vars(audit_json_open, SUDO_DEBUG_PLUGIN);

    audit_conv = conversation;
    audit_printf = plugin_printf;

    /* Reset per-invocation state; the plugin may be re-opened in a process. */
    state.accepted = false;
    state.file_open = false;
    state.log_fp = NULL;
    state.logfile = NULL;

    /*
     * Stash initial values.
     */
    state.submit_optind = submit_optind;
    state.settings = settings;
    state.user_info = user_info;
    state.submit_argv = submit_argv;
    state.submit_envp = submit_envp;

    /* Mark the start of the privilege session for duration accounting. */
    if (sudo_gettime_real(&state.start_time) == -1) {
	sudo_warn("%s", U_("unable to read the clock"));
	goto bad;
    }

    /*
     * Default to a genesis chain.  When the first event lazily opens an
     * existing log file, audit_resume_chain() overwrites these with the
     * tail of the on-disk global chain so records link across sessions.
     */
    state.seq = 0;
    memcpy(state.prev_hash, AUDIT_GENESIS_HASH, sizeof(state.prev_hash));

    /* Initialize the debug subsystem.  */
    for (cur = settings; (cp = *cur) != NULL; cur++) {
        if (strncmp(cp, "debug_flags=", sizeof("debug_flags=") - 1) == 0) {
            cp += sizeof("debug_flags=") - 1;
            if (sudo_debug_parse_flags(&debug_files, cp) == -1)
                goto oom;
            continue;
        }
        if (strncmp(cp, "plugin_path=", sizeof("plugin_path=") - 1) == 0) {
            plugin_path = cp + sizeof("plugin_path=") - 1;
            continue;
        }
    }
    if (plugin_path != NULL && !TAILQ_EMPTY(&debug_files)) {
	audit_debug_instance =
	    sudo_debug_register(plugin_path, NULL, NULL, &debug_files, -1);
	if (audit_debug_instance == SUDO_DEBUG_INSTANCE_ERROR) {
	    *errstr = U_("unable to initialize debugging");
	    goto bad;
	}
	sudo_debug_enter(__func__, __FILE__, __LINE__, sudo_debug_subsys);
    }

    /* Create a UUID for this command for use with audit records. */
    sudo_uuid_create(uuid);
    if (sudo_uuid_to_string(uuid, state.uuid_str, sizeof(state.uuid_str)) == NULL) {
	*errstr = U_("unable to generate UUID");
	goto bad;
    }

    /* Parse plugin_options to check for logfile option. */
    if (plugin_options != NULL) {
	for (cur = plugin_options; (cp = *cur) != NULL; cur++) {
	    if (strncmp(cp, "logfile=", sizeof("logfile=") - 1) == 0) {
		free(state.logfile);
		state.logfile = strdup(cp + sizeof("logfile=") - 1);
		if (state.logfile == NULL)
		    goto oom;
	    }
	}
    }
    if (state.logfile == NULL) {
	if (asprintf(&state.logfile, "%s/sudo_audit.json", _PATH_SUDO_LOGDIR) == -1)
	    goto oom;
    }

    /*
     * The log file is opened lazily on the first audit event.  Sudo
     * invocations that never produce a privilege event (e.g. "sudo -V",
     * "sudo -l", or a check that never reaches an audit callback) create
     * no file and therefore leave no audit noise behind.
     */

    ret = 1;
    goto done;

oom:
    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    *errstr = U_("unable to allocate memory");

bad:
done:
    while ((debug_file = TAILQ_FIRST(&debug_files))) {
	TAILQ_REMOVE(&debug_files, debug_file, entries);
	free(debug_file->debug_file);
	free(debug_file->debug_flags);
	free(debug_file);
    }

    debug_return_int(ret);
}

/* Convert a binary digest to a lower-case hex string. */
static bool
digest_to_hex(const unsigned char *md, size_t mdlen, char *hex, size_t hexlen)
{
    static const char hexdigits[] = "0123456789abcdef";
    size_t i;
    debug_decl(digest_to_hex, SUDO_DEBUG_PLUGIN);

    if (hexlen < mdlen * 2 + 1)
	debug_return_bool(false);
    for (i = 0; i < mdlen; i++) {
	hex[i * 2] = hexdigits[md[i] >> 4];
	hex[i * 2 + 1] = hexdigits[md[i] & 0x0f];
    }
    hex[mdlen * 2] = '\0';
    debug_return_bool(true);
}

/* Compute the SHA-256 of a buffer as a lower-case hex string. */
static bool
sha256_hex(const char *data, size_t len, char *hex, size_t hexlen)
{
    struct sudo_digest *dig;
    unsigned char md[64];
    size_t mdlen;
    bool ret = false;
    debug_decl(sha256_hex, SUDO_DEBUG_PLUGIN);

    if ((dig = sudo_digest_alloc(AUDIT_HASH_TYPE)) == NULL) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_LINENO,
	    "unable to allocate digest");
	debug_return_bool(false);
    }
    mdlen = sudo_digest_getlen(AUDIT_HASH_TYPE);
    if (mdlen > sizeof(md))
	goto done;
    sudo_digest_update(dig, data, len);
    sudo_digest_final(dig, md);
    ret = digest_to_hex(md, mdlen, hex, hexlen);
done:
    sudo_digest_free(dig);
    debug_return_bool(ret);
}

/*
 * Lazily open the audit log on the first event.
 * The file is root-owned mode 0600, opened append-only with O_NOFOLLOW so a
 * symlink planted in the log directory cannot redirect or clobber it.
 */

/*
 * Resume a global hash chain from an existing log file: find the final
 * newline-terminated record and recover its chain.seq and chain.record_hash
 * so the next record links to it.  The chain is deliberately global across
 * privilege sessions, so deleting an entire session still breaks a link.
 * Returns true on success (including an empty/new file).
 */
static bool
audit_resume_chain(int fd)
{
    char buf[65536];
    char *line = NULL, *cp;
    off_t off, start;
    ssize_t nread;
    size_t len = 0;
    debug_decl(audit_resume_chain, SUDO_DEBUG_PLUGIN);

    off = lseek(fd, 0, SEEK_END);
    if (off <= 0)
	debug_return_bool(true);		/* empty file: genesis chain */

    /* Read the tail of the file into a bounded buffer. */
    start = off - (off_t)sizeof(buf);
    if (start < 0)
	start = 0;
    if (lseek(fd, start, SEEK_SET) == -1)
	debug_return_bool(false);
    nread = read(fd, buf, sizeof(buf) - 1);
    if (nread <= 0)
	debug_return_bool(false);
    buf[nread] = '\0';

    /*
     * Locate the last complete record.  The file always ends in '\n', so
     * drop that terminator and then find the newline that starts the final
     * record.  Never mutate the buffer while searching.
     */
    while (nread > 0 && buf[nread - 1] == '\n')
	nread--;
    if (nread == 0)
	debug_return_bool(true);		/* file held only newlines */
    buf[nread] = '\0';
    cp = strrchr(buf, '\n');
    if (cp == NULL) {
	if (start != 0)
	    debug_return_bool(false);	/* record larger than buffer */
	line = buf;				/* only one record in file */
    } else {
	line = cp + 1;
    }

    len = strlen(line);
    if (len < AUDIT_HASH_HEXLEN)
	debug_return_bool(false);

    /* Extract "seq":N from the chain object. */
    cp = strstr(line, "\"seq\":");
    if (cp == NULL)
	debug_return_bool(false);
    {
	const char *np = cp + sizeof("\"seq\":") - 1;
	char *endp;
	long long seq = (long long)strtoull(np, &endp, 10);
	if (endp == np || seq < 0)
	    debug_return_bool(false);
	state.seq = (unsigned long long)seq;
    }

    /* Extract the last 64-hex-char record_hash from the chain object. */
    cp = strstr(line, "\"record_hash\":\"");
    if (cp == NULL)
	debug_return_bool(false);
    cp += sizeof("\"record_hash\":\"") - 1;
    if (strlen(cp) < AUDIT_HASH_HEXLEN)
	debug_return_bool(false);
    memcpy(state.prev_hash, cp, AUDIT_HASH_HEXLEN);
    state.prev_hash[AUDIT_HASH_HEXLEN] = '\0';

    debug_return_bool(true);
}

static bool
audit_ensure_open(const char **errstr)
{
    mode_t oldmask;
    int fd;
    debug_decl(audit_ensure_open, SUDO_DEBUG_PLUGIN);

    if (state.file_open)
	debug_return_bool(true);

    oldmask = umask(S_IRWXG|S_IRWXO);
    fd = open(state.logfile, O_RDWR|O_CREAT|O_APPEND|O_NOFOLLOW,
	S_IRUSR|S_IWUSR);
    (void)umask(oldmask);
    if (fd == -1 || fcntl(fd, F_SETFD, FD_CLOEXEC) == -1 ||
	    (state.log_fp = fdopen(fd, "a")) == NULL) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO|SUDO_DEBUG_LINENO,
	    "unable to open audit log %s", state.logfile);
	if (errstr != NULL)
	    *errstr = U_("unable to open audit system");
	if (fd != -1)
	    close(fd);
	debug_return_bool(false);
    }

    /*
     * The chain is resumed lazily under the write lock in audit_write_json();
     * doing it here would race with another sudo process appending between
     * our resume and our first write.
     */
    state.file_open = true;
    debug_return_bool(true);
}

static bool
add_key_value(struct json_container *jsonc, const char *str)
{
    struct json_value json_value;
    const char *cp, *errstr;
    char name[256];
    size_t len;
    debug_decl(add_key_value, SUDO_DEBUG_PLUGIN);

    if ((cp = strchr(str, '=')) == NULL) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_LINENO,
	    "ignoring bad command info string \"%s\"", str);
	debug_return_bool(false);
    }
    len = (size_t)(cp - str);
    cp++;

    /* Variable name currently limited to 256 chars */
    if (len >= sizeof(name)) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_LINENO,
	    "ignoring long command info name \"%.*s\"", (int)len, str);
	debug_return_bool(false);
    }
    memcpy(name, str, len);
    name[len] = '\0';

    /* Check for bool or number. */
    json_value.type = JSON_NULL;
    switch (cp[0]) {
    case '0':
	if (cp[1] == '\0') {
	    /* Only treat a plain "0" as number 0. */
	    json_value.u.number = 0;
	    json_value.type = JSON_NUMBER;
	}
	break;
    case '+': case '-':
	if (cp[1] == '0') {
	    /* Encode octal numbers as strings. */
	    break;
	}
	FALLTHROUGH;
    case '1': case '2': case '3': case '4': case '5':
    case '6': case '7': case '8': case '9':
	json_value.u.number = sudo_strtonum(cp, INT_MIN, INT_MAX, &errstr);
	if (errstr == NULL)
	    json_value.type = JSON_NUMBER;
	break;
    case 't':
	if (strcmp(cp, "true") == 0) {
	    json_value.type = JSON_BOOL;
	    json_value.u.boolean = true;
	}
	break;
    case 'f':
	if (strcmp(cp, "false") == 0) {
	    json_value.type = JSON_BOOL;
	    json_value.u.boolean = false;
	}
	break;
    }

    /* Default to string type. */
    if (json_value.type == JSON_NULL) {
	json_value.type = JSON_STRING;
	json_value.u.string = cp;
    }

    debug_return_bool(sudo_json_add_value(jsonc, name, &json_value));
}

static bool
add_array(struct json_container *jsonc, const char *name, char * const * array)
{
    const char *cp;
    struct json_value json_value;
    debug_decl(add_array, SUDO_DEBUG_PLUGIN);

    if (!sudo_json_open_array(jsonc, name))
	debug_return_bool(false);
    while ((cp = *array) != NULL) {
	json_value.type = JSON_STRING;
	json_value.u.string = cp;
	if (!sudo_json_add_value(jsonc, NULL, &json_value))
	    debug_return_bool(false);
	array++;
    }
    if (!sudo_json_close_array(jsonc))
	debug_return_bool(false);

    debug_return_bool(true);
}

static bool
filter_key_value(const char *kv, const char * const * filter)
{
    const char * const *cur;
    const char *cp;
    size_t namelen;

    if (filter != NULL) {
	namelen = strcspn(kv, "=");
	for (cur = filter; (cp = *cur) != NULL; cur++) {
	    if (strncmp(kv, cp, namelen) == 0 && cp[namelen] == '\0')
		return true;
	}
    }
    return false;
}

static bool
add_key_value_object(struct json_container *jsonc, const char *name,
	char * const * array, const char * const * filter)
{
    char * const *cur;
    const char *cp;
    bool empty = false;
    debug_decl(add_key_value_object, SUDO_DEBUG_PLUGIN);

    if (filter != NULL) {
	/* Avoid printing an empty object if everything is filtered. */
	empty = true;
	for (cur = array; (cp = *cur) != NULL; cur++) {
	    if (!filter_key_value(cp, filter)) {
		empty = false;
		break;
	    }
	}
    }
    if (!empty) {
	if (!sudo_json_open_object(jsonc, name))
	    goto bad;
	for (cur = array; (cp = *cur) != NULL; cur++) {
	    if (filter_key_value(cp, filter))
		continue;
	    if (!add_key_value(jsonc, cp))
		goto bad;
	}
	if (!sudo_json_close_object(jsonc))
	    goto bad;
    }

    debug_return_bool(true);
bad:
    debug_return_bool(false);
}

static bool
add_timestamp(struct json_container *jsonc, struct timespec *ts)
{
    struct json_value json_value;
    time_t secs = ts->tv_sec;
    char timebuf[1024];
    struct tm gmt;
    size_t len;
    debug_decl(add_timestamp, SUDO_DEBUG_PLUGIN);

    if (gmtime_r(&secs, &gmt) == NULL)
	debug_return_bool(false);

    if (!sudo_json_open_object(jsonc, "timestamp"))
	debug_return_bool(false);

    json_value.type = JSON_NUMBER;
    json_value.u.number = ts->tv_sec;
    if (!sudo_json_add_value(jsonc, "seconds", &json_value))
	debug_return_bool(false);

    json_value.type = JSON_NUMBER;
    json_value.u.number = ts->tv_nsec;
    if (!sudo_json_add_value(jsonc, "nanoseconds", &json_value))
	debug_return_bool(false);

    timebuf[sizeof(timebuf) - 1] = '\0';
    len = strftime(timebuf, sizeof(timebuf), "%Y%m%d%H%M%SZ", &gmt);
    if (len != 0 && timebuf[sizeof(timebuf) - 1] == '\0'){
	json_value.type = JSON_STRING;
	json_value.u.string = timebuf;
	if (!sudo_json_add_value(jsonc, "iso8601", &json_value))
	    debug_return_bool(false);
    }

    timebuf[sizeof(timebuf) - 1] = '\0';
    len = strftime(timebuf, sizeof(timebuf), "%a %b %e %H:%M:%S %Z %Y", &gmt);
    if (len != 0 && timebuf[sizeof(timebuf) - 1] == '\0'){
	json_value.type = JSON_STRING;
	json_value.u.string = timebuf;
	if (!sudo_json_add_value(jsonc, "localtime", &json_value))
	    debug_return_bool(false);
    }

    if (!sudo_json_close_object(jsonc))
	debug_return_bool(false);

    debug_return_bool(true);
}

/*
 * Emit a "session" object tying every record of one sudo invocation together
 * and recording the wall-clock duration, in milliseconds, from the start of
 * the privilege session (plugin open) up to the event timestamp.
 */
static bool
add_session_timing(struct json_container *jsonc, struct timespec *event_time)
{
    struct json_value json_value;
    struct timespec elapsed;
    long long duration_ms;
    debug_decl(add_session_timing, SUDO_DEBUG_PLUGIN);

    sudo_timespecsub(event_time, &state.start_time, &elapsed);
    duration_ms = (long long)elapsed.tv_sec * 1000LL +
	(long long)(elapsed.tv_nsec / 1000000);

    if (!sudo_json_open_object(jsonc, "session"))
	debug_return_bool(false);

    json_value.type = JSON_STRING;
    json_value.u.string = state.uuid_str;
    if (!sudo_json_add_value(jsonc, "uuid", &json_value))
	debug_return_bool(false);

    if (!add_timestamp(jsonc, &state.start_time))
	debug_return_bool(false);

    json_value.type = JSON_NUMBER;
    json_value.u.number = duration_ms;
    if (!sudo_json_add_value(jsonc, "duration_ms", &json_value))
	debug_return_bool(false);

    if (!sudo_json_close_object(jsonc))
	debug_return_bool(false);

    debug_return_bool(true);
}

static int
audit_write_json(struct json_container *jsonc)
{
    char record_hash[AUDIT_HASH_HEXLEN + 1];
    struct json_value json_value;
    size_t payload_len;
    char *payload;
    int ret = -1;
    debug_decl(audit_write_json, SUDO_DEBUG_PLUGIN);

    if (!audit_ensure_open(NULL))
	goto done;

    /*
     * Hold the file lock across chain resume and the append so concurrent
     * sudo processes cannot both resume from the same tail and fork the
     * chain.  Re-resume on every record (the file position is re-read) to
     * stay correct even within a long-lived process.
     */
    if (!sudo_lock_file(fileno(state.log_fp), SUDO_LOCK)) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_ERRNO|SUDO_DEBUG_LINENO,
	    "unable to lock %s", state.logfile);
	goto done;
    }
    if (!audit_resume_chain(fileno(state.log_fp))) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_LINENO,
	    "unable to resume hash chain from %s", state.logfile);
	(void)sudo_lock_file(fileno(state.log_fp), SUDO_UNLOCK);
	goto done;
    }

    /*
     * The container currently holds the record payload wrapped in an open
     * top-level object, e.g. (minimal form):
     *     {"event":{...},"uuid":"...",...
     * Snapshot it now: the record hash binds the exact payload bytes, and
     * must never cover the chain object that follows.
     */
    payload = sudo_json_get_buf(jsonc);
    if (payload == NULL)
	goto done;
    payload_len = strlen(payload);

    /*
     * Snapshot the payload bytes now.  The same container buffer is about to
     * grow when the chain object is appended, which would invalidate a
     * pointer held across that call.
     */
    payload = strndup(payload, payload_len);
    if (payload == NULL)
	goto oom;

    if (!sha256_hex(payload, payload_len, record_hash, sizeof(record_hash)))
	goto free_payload;

    /* Append the chain object into the same top-level object. */
    if (!sudo_json_open_object(jsonc, "chain"))
	goto oom;
    json_value.type = JSON_NUMBER;
    json_value.u.number = (long long)(state.seq + 1);
    if (!sudo_json_add_value(jsonc, "seq", &json_value))
	goto oom;
    json_value.type = JSON_STRING;
    json_value.u.string = state.prev_hash;
    if (!sudo_json_add_value(jsonc, "prev_hash", &json_value))
	goto oom;
    json_value.type = JSON_STRING;
    json_value.u.string = record_hash;
    if (!sudo_json_add_value(jsonc, "record_hash", &json_value))
	goto oom;
    if (!sudo_json_close_object(jsonc))
	goto oom;

    /* One self-contained record per line (NDJSON), append-only. */
    fputs(sudo_json_get_buf(jsonc), state.log_fp);
    putc('}', state.log_fp);
    putc('\n', state.log_fp);
    fflush(state.log_fp);
    (void)sudo_lock_file(fileno(state.log_fp), SUDO_UNLOCK);

    if (ferror(state.log_fp)) {
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_LINENO,
	    "write error on %s", state.logfile);
	goto done;
    }

    /* Advance the in-memory chain only after a durable write. */
    state.seq++;
    memcpy(state.prev_hash, record_hash, sizeof(state.prev_hash));
    ret = true;

free_payload:
    free(payload);
done:
    debug_return_int(ret);
oom:
    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    debug_return_int(-1);
}

static int
audit_write_exit_record(int exit_status, int error)
{
    struct json_container jsonc;
    struct json_value json_value;
    struct timespec now;
    int ret = -1;
    debug_decl(audit_write_exit_record, SUDO_DEBUG_PLUGIN);

    if (sudo_gettime_real(&now) == -1) {
	sudo_warn("%s", U_("unable to read the clock"));
	goto done;
    }

    if (!sudo_json_init(&jsonc, 0, true, false, false))
	goto oom;
    if (!sudo_json_open_object(&jsonc, NULL))
	goto oom;
    json_value.type = JSON_STRING;
    json_value.u.string = "exit";
    if (!sudo_json_add_value(&jsonc, "event", &json_value))
	goto oom;

    /* Session id, start timestamp and elapsed duration. */
    if (!add_session_timing(&jsonc, &now))
	goto oom;

    if (error != 0) {
	/* Error executing command */
	json_value.type = JSON_STRING;
	json_value.u.string = strerror(error);
	if (!sudo_json_add_value(&jsonc, "error", &json_value))
	    goto oom;
    } else {
        if (WIFEXITED(exit_status)) {
	    /* Command exited normally. */
	    json_value.type = JSON_NUMBER;
	    json_value.u.number = WEXITSTATUS(exit_status);
	    if (!sudo_json_add_value(&jsonc, "exit_value", &json_value))
		goto oom;
        } else if (WIFSIGNALED(exit_status)) {
	    /* Command killed by signal. */
	    char signame[SIG2STR_MAX];
            int signo = WTERMSIG(exit_status);
            if (signo <= 0 || sig2str(signo, signame) == -1) {
		json_value.type = JSON_NUMBER;
		json_value.u.number = signo;
		if (!sudo_json_add_value(&jsonc, "signal", &json_value))
		    goto oom;
            } else {
		json_value.type = JSON_STRING;
		json_value.u.string = signame; // -V507
		if (!sudo_json_add_value(&jsonc, "signal", &json_value))
		    goto oom;
	    }
	    /* Core dump? */
	    json_value.type = JSON_BOOL;
	    json_value.u.boolean = WCOREDUMP(exit_status);
	    if (!sudo_json_add_value(&jsonc, "dumped_core", &json_value))
		goto oom;
	    /* Exit value */
	    json_value.type = JSON_NUMBER;
	    json_value.u.number = WTERMSIG(exit_status) | 128;
	    if (!sudo_json_add_value(&jsonc, "exit_value", &json_value))
		goto oom;
        }
    }

    ret = audit_write_json(&jsonc);
    sudo_json_free(&jsonc);
done:
    debug_return_int(ret);
oom:
    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    sudo_json_free(&jsonc);
    debug_return_int(-1);
}

static int
audit_write_record(const char *audit_str, const char *plugin_name,
    unsigned int plugin_type, const char *reason, char * const command_info[],
    char * const run_argv[], char * const run_envp[])
{
    struct json_container jsonc;
    struct json_value json_value;
    struct timespec now;
    int ret = -1;
    debug_decl(audit_write_record, SUDO_DEBUG_PLUGIN);

    if (sudo_gettime_real(&now) == -1) {
	sudo_warn("%s", U_("unable to read the clock"));
	goto done;
    }

    if (!sudo_json_init(&jsonc, 0, true, false, false))
	goto oom;

    /* Open the top-level record object (closed by the chain writer). */
    if (!sudo_json_open_object(&jsonc, NULL))
	goto oom;

    /* Top-level discriminator: accept | reject | error. */
    json_value.type = JSON_STRING;
    json_value.u.string = audit_str;
    if (!sudo_json_add_value(&jsonc, "event", &json_value))
	goto oom;

    /* Session id, start timestamp and elapsed duration. */
    if (!add_session_timing(&jsonc, &now))
	goto oom;

    json_value.type = JSON_STRING;
    json_value.u.string = plugin_name;
    if (!sudo_json_add_value(&jsonc, "plugin_name", &json_value))
	goto oom;

    switch (plugin_type) {
    case SUDO_FRONT_END:
	json_value.u.string = "front-end";
	break;
    case SUDO_POLICY_PLUGIN:
	json_value.u.string = "policy";
	break;
    case SUDO_IO_PLUGIN:
	json_value.u.string = "io";
	break;
    case SUDO_APPROVAL_PLUGIN:
	json_value.u.string = "approval";
	break;
    case SUDO_AUDIT_PLUGIN:
	json_value.u.string = "audit";
	break;
    default:
	json_value.u.string = "unknown";
	break;
    }
    json_value.type = JSON_STRING;
    if (!sudo_json_add_value(&jsonc, "plugin_type", &json_value))
	goto oom;

    /* error and reject audit events usually contain a reason. */
    if (reason != NULL) {
	json_value.type = JSON_STRING;
	json_value.u.string = reason;
	if (!sudo_json_add_value(&jsonc, "reason", &json_value))
	    goto oom;
    }

    /* Write key=value objects. */
    if (state.settings != NULL) {
	if (!add_key_value_object(&jsonc, "options", state.settings, settings_filter))
	    goto oom;
    } else {
	sudo_debug_printf(SUDO_DEBUG_WARN|SUDO_DEBUG_LINENO,
	    "missing settings list");
    }
    if (state.user_info != NULL) {
	if (!add_key_value_object(&jsonc, "user_info", state.user_info, NULL))
	    goto oom;
    } else {
	sudo_debug_printf(SUDO_DEBUG_WARN|SUDO_DEBUG_LINENO,
	    "missing user_info list");
    }
    if (command_info != NULL) {
	if (!add_key_value_object(&jsonc, "command_info", command_info, NULL))
	    goto oom;
    }

    /* Write submit_optind before submit_argv */
    json_value.type = JSON_NUMBER;
    json_value.u.number = state.submit_optind;
    if (!sudo_json_add_value(&jsonc, "submit_optind", &json_value))
	goto oom;

    if (state.submit_argv != NULL) {
	if (!add_array(&jsonc, "submit_argv", state.submit_argv))
	    goto oom;
    } else {
	sudo_debug_printf(SUDO_DEBUG_WARN|SUDO_DEBUG_LINENO,
	    "missing submit_argv array");
    }
    if (state.submit_envp != NULL) {
	if (!add_array(&jsonc, "submit_envp", state.submit_envp))
	    goto oom;
    } else {
	sudo_debug_printf(SUDO_DEBUG_WARN|SUDO_DEBUG_LINENO,
	    "missing submit_envp array");
    }
    if (run_argv != NULL) {
	if (!add_array(&jsonc, "run_argv", run_argv))
	    goto oom;
    }
    if (run_envp != NULL) {
	if (!add_array(&jsonc, "run_envp", run_envp))
	    goto oom;
    }

    ret = audit_write_json(&jsonc);
    sudo_json_free(&jsonc);

done:
    debug_return_int(ret);
oom:
    sudo_warnx(U_("%s: %s"), __func__, U_("unable to allocate memory"));
    sudo_json_free(&jsonc);
    debug_return_int(-1);
}

static int
audit_json_accept(const char *plugin_name, unsigned int plugin_type,
    char * const command_info[], char * const run_argv[],
    char * const run_envp[], const char **errstr)
{
    int ret;
    debug_decl(audit_json_accept, SUDO_DEBUG_PLUGIN);

    /* Ignore the extra accept event from the sudo front-end. */
    if (plugin_type == SUDO_FRONT_END)
	debug_return_int(true);

    state.accepted = true;

    ret = audit_write_record("accept", plugin_name, plugin_type, NULL,
	command_info, run_argv, run_envp);

    debug_return_int(ret);
}

static int
audit_json_reject(const char *plugin_name, unsigned int plugin_type,
    const char *reason, char * const command_info[], const char **errstr)
{
    int ret;
    debug_decl(audit_json_reject, SUDO_DEBUG_PLUGIN);

    ret = audit_write_record("reject", plugin_name, plugin_type,
	reason, command_info, NULL, NULL);

    debug_return_int(ret);
}

static int
audit_json_error(const char *plugin_name, unsigned int plugin_type,
    const char *reason, char * const command_info[], const char **errstr)
{
    int ret;
    debug_decl(audit_json_error, SUDO_DEBUG_PLUGIN);

    ret = audit_write_record("error", plugin_name, plugin_type,
	reason, command_info, NULL, NULL);

    debug_return_int(ret);
}

static void
audit_json_close(int status_type, int status)
{
    debug_decl(audit_json_close, SUDO_DEBUG_PLUGIN);

    /*
     * If no audit event was ever emitted the log file was never created:
     * there is nothing to close and no audit noise is left behind.
     */
    if (!state.file_open) {
	free(state.logfile);
	state.logfile = NULL;
	debug_return;
    }

    switch (status_type) {
    case SUDO_PLUGIN_NO_STATUS:
	break;
    case SUDO_PLUGIN_WAIT_STATUS:
	audit_write_exit_record(status, 0);
	break;
    case SUDO_PLUGIN_EXEC_ERROR:
	audit_write_exit_record(0, status);
	break;
    case SUDO_PLUGIN_SUDO_ERROR:
	audit_write_record("error", "sudo", 0, strerror(status),
	    NULL, NULL, NULL);
	break;
    default:
	sudo_debug_printf(SUDO_DEBUG_ERROR|SUDO_DEBUG_LINENO,
	    "unexpected status type %d, value %d", status_type, status);
	break;
    }

    free(state.logfile);
    if (state.log_fp != NULL)
	fclose(state.log_fp);

    debug_return;
}

static int
audit_json_show_version(int verbose)
{
    debug_decl(audit_json_show_version, SUDO_DEBUG_PLUGIN);

    audit_printf(SUDO_CONV_INFO_MSG, "JSON audit plugin version %s\n",
        PACKAGE_VERSION);

    debug_return_int(true);
}

sudo_dso_public struct audit_plugin audit_json = {
    SUDO_AUDIT_PLUGIN,
    SUDO_API_VERSION,
    audit_json_open,
    audit_json_close,
    audit_json_accept,
    audit_json_reject,
    audit_json_error,
    audit_json_show_version,
    NULL, /* register_hooks */
    NULL /* deregister_hooks */
};
