/*
 * Test harness: dlopen the audit_json plugin and drive it through the same
 * callback workflow the sudo front-end uses.  Not installed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/wait.h>
#include <errno.h>
#include <time.h>

#include "sudo_plugin.h"

static int
conv(int msg_type, const struct sudo_conv_message msgs[],
    struct sudo_conv_reply replies[], struct sudo_conv_callback *cb)
{
    (void)msg_type; (void)msgs; (void)replies; (void)cb;
    return 0;
}

static int
plugin_printf(int msg_type, const char *fmt, ...)
{
    (void)msg_type; (void)fmt;
    return 0;
}

static struct audit_plugin *
load_plugin(void)
{
    void *handle = dlopen(".libs/audit_json.so", RTLD_NOW);
    if (handle == NULL) {
	fprintf(stderr, "dlopen: %s\n", dlerror());
	return NULL;
    }
    return (struct audit_plugin *)dlsym(handle, "audit_json");
}

static char *
kv(const char *k, const char *v)
{
    char *out;
    if (asprintf(&out, "%s=%s", k, v) == -1)
	exit(2);
    return out;
}

int
main(int argc, char **argv)
{
    struct audit_plugin *ap;
    const char *errstr = NULL;
    const char *logfile = (argc > 1) ? argv[1] : "/tmp/audit_test.json";
    int rc;

    ap = load_plugin();
    if (ap == NULL)
	return 2;

    /* settings[] and user_info[] as handed over by the sudo front-end. */
    char *settings[] = {
	kv("progname", "sudo"),
	kv("debug_flags", "0"),
	NULL
    };
    char *user_info[] = {
	kv("user", "alice"),
	kv("uid", "1000"),
	kv("gid", "1000"),
	kv("cwd", "/home/alice"),
	kv("tty", "/dev/pts/0"),
	NULL
    };
    char *submit_argv[] = { "sudo", "-u", "root", "id", NULL };
    char *submit_envp[] = { "TERM=xterm", "PATH=/usr/bin", NULL };
    char *plugin_options[2];
    if (asprintf(&plugin_options[0], "logfile=%s", logfile) == -1)
	return 2;
    plugin_options[1] = NULL;

    rc = ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	1, submit_argv, submit_envp, plugin_options, &errstr);
    if (rc != 1) {
	fprintf(stderr, "open failed: %s\n", errstr ? errstr : "?");
	return 3;
    }

    /* ---- Privilege class 1: an accepted, executed command ---- */
    char *cmd_info[] = {
	kv("command", "/usr/bin/id"),
	kv("runas_user", "root"),
	kv("runas_uid", "0"),
	kv("ppid", "4242"),
	NULL
    };
    char *run_argv[] = { "/usr/bin/id", NULL };
    char *run_envp[] = { "TERM=xterm", NULL };
    if (ap->accept("sudoers", SUDO_POLICY_PLUGIN, cmd_info, run_argv,
	    run_envp, &errstr) != 1) {
	fprintf(stderr, "accept failed\n");
	return 4;
    }
    /* Command exits 0. */
    ap->close(SUDO_PLUGIN_WAIT_STATUS, 0);

    /* ---- New invocation: command exits non-zero (class 1 variant) ---- */
    if (ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	    1, submit_argv, submit_envp, plugin_options, &errstr) != 1)
	return 3;
    if (ap->accept("sudoers", SUDO_POLICY_PLUGIN, cmd_info, run_argv,
	    run_envp, &errstr) != 1)
	return 4;
    ap->close(SUDO_PLUGIN_WAIT_STATUS, 7 << 8);

    /* ---- Duration accounting: a measurable 30 ms command ---- */
    struct timespec nap = { 0, 30 * 1000000L };
    if (ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	    1, submit_argv, submit_envp, plugin_options, &errstr) != 1)
	return 3;
    if (ap->accept("sudoers", SUDO_POLICY_PLUGIN, cmd_info, run_argv,
	    run_envp, &errstr) != 1)
	return 4;
    nanosleep(&nap, NULL);
    ap->close(SUDO_PLUGIN_WAIT_STATUS, 0);

    /* ---- Signal termination (class 1 variant, SIGTERM) ---- */
    if (ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	    1, submit_argv, submit_envp, plugin_options, &errstr) != 1)
	return 3;
    if (ap->accept("sudoers", SUDO_POLICY_PLUGIN, cmd_info, run_argv,
	    run_envp, &errstr) != 1)
	return 4;
    ap->close(SUDO_PLUGIN_WAIT_STATUS, 15);

    /* ---- Privilege class 2: rejected command (no execution) ---- */
    if (ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	    1, submit_argv, submit_envp, plugin_options, &errstr) != 1)
	return 3;
    if (ap->reject("sudoers", SUDO_POLICY_PLUGIN, "user not in sudoers",
	    cmd_info, &errstr) != 1)
	return 5;
    ap->close(SUDO_PLUGIN_NO_STATUS, 0);

    /* ---- Privilege class 3: execution error ---- */
    if (ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	    1, submit_argv, submit_envp, plugin_options, &errstr) != 1)
	return 3;
    if (ap->accept("sudoers", SUDO_POLICY_PLUGIN, cmd_info, run_argv,
	    run_envp, &errstr) != 1)
	return 4;
    ap->close(SUDO_PLUGIN_EXEC_ERROR, ENOENT);

    /* ---- No-noise: a non-privileged invocation with zero events ---- */
    const char *quiet_log = "/tmp/audit_quiet.json";
    remove(quiet_log);
    char *quiet_opts[2];
    if (asprintf(&quiet_opts[0], "logfile=%s", quiet_log) == -1)
	return 2;
    quiet_opts[1] = NULL;
    if (ap->open(SUDO_API_VERSION, conv, plugin_printf, settings, user_info,
	    1, submit_argv, submit_envp, quiet_opts, &errstr) != 1)
	return 3;
    ap->close(SUDO_PLUGIN_NO_STATUS, 0);

    /* Free the harness's own allocations (the plugin does not own them). */
    for (char **p = settings; *p != NULL; p++)
	free(*p);
    for (char **p = user_info; *p != NULL; p++)
	free(*p);
    for (char **p = cmd_info; *p != NULL; p++)
	free(*p);
    free(plugin_options[0]);
    free(quiet_opts[0]);

    printf("HARNESS_OK %s\n", logfile);
    return 0;
}
