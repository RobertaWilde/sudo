/* Concurrency harness: N processes each append one accept record to the
 * same audit log.  The verifier then confirms a single unbroken chain. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <dlfcn.h>
#include "sudo_plugin.h"

static int conv(int t, const struct sudo_conv_message m[],
    struct sudo_conv_reply r[], struct sudo_conv_callback *c)
{ (void)t;(void)m;(void)r;(void)c; return 0; }
static int pp(int t, const char *f, ...) { (void)t;(void)f; return 0; }

static char *kv(const char *k, const char *v) {
    char *o; if (asprintf(&o, "%s=%s", k, v) < 0) exit(2); return o;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s logfile nproc\n", argv[0]); return 2; }
    const char *logfile = argv[1];
    int nproc = atoi(argv[2]);

    for (int i = 0; i < nproc; i++) {
	pid_t pid = fork();
	if (pid != 0) continue;
	/* child: open plugin, emit one accept, close, exit */
	void *h = dlopen(".libs/audit_json.so", RTLD_NOW);
	if (!h) { fprintf(stderr, "%s\n", dlerror()); _exit(20); }
	struct audit_plugin *ap = dlsym(h, "audit_json");
	if (!ap) _exit(21);
	char *settings[] = { kv("progname","sudo"), NULL };
	char *user_info[] = { kv("user","bob"), kv("uid","1001"), NULL };
	char *argv_in[] = { "sudo", "true", NULL };
	char *envp[] = { "PATH=/usr/bin", NULL };
	char *opts[2];
	if (asprintf(&opts[0], "logfile=%s", logfile) < 0) _exit(22);
	opts[1] = NULL;
	const char *err = NULL;
	if (ap->open(SUDO_API_VERSION, conv, pp, settings, user_info, 1,
		argv_in, envp, opts, &err) != 1) _exit(23);
	char *cmd_info[] = { kv("command","/usr/bin/true"),
	    kv("runas_uid","0"), NULL };
	char *run_argv[] = { "/usr/bin/true", NULL };
	char *run_envp[] = { "PATH=/usr/bin", NULL };
	if (ap->accept("sudoers", SUDO_POLICY_PLUGIN, cmd_info, run_argv,
		run_envp, &err) != 1) _exit(24);
	ap->close(SUDO_PLUGIN_WAIT_STATUS, 0);
	_exit(0);
    }
    int failures = 0;
    for (int i = 0; i < nproc; i++) {
	int st; wait(&st);
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) failures++;
    }
    if (failures) { fprintf(stderr, "%d child failures\n", failures); return 5; }
    printf("CONCURRENT_OK %d processes -> %s\n", nproc, logfile);
    return 0;
}
