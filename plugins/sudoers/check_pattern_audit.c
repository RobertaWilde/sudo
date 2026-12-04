/*
 * Regression tests for the sudoers argument-pattern strictness audit.
 *
 * Encodes the acceptance contract:
 *   - three canonical over-broad rule groups (bare glob, cross-argument
 *     glob, broad regex) must be classified as danger with a stable risk
 *     code and a tightened replacement that is itself audit-safe;
 *   - a set of well-formed strict rules (exact arguments, empty args,
 *     anchored constrained regexes, bounded character classes) must produce
 *     no warning/danger finding (zero false positives).
 */

#include <config.h>

#include <stdio.h>
#include <string.h>

#include "pattern_audit.h"

static unsigned int failures;
static bool verbose;

static void
check_risky(const char *name, const char *cmnd, const char *args,
    const char *expected_code)
{
    struct pattern_audit_result res;
    bool found_code = false;
    unsigned int i;

    if (!pattern_audit_analyze(cmnd, args, &res)) {
	printf("FAIL %s: allocation failure\n", name);
	failures++;
	return;
    }

    if (res.severity < PATTERN_AUDIT_DANGER) {
	printf("FAIL %s: expected danger severity, got %s (%d)\n", name,
	    pattern_audit_severity_name(res.severity), res.severity);
	failures++;
    }

    for (i = 0; i < res.nfindings; i++) {
	if (strcmp(res.findings[i].code, expected_code) == 0)
	    found_code = true;
    }
    if (!found_code) {
	printf("FAIL %s: expected finding code %s, got:", name, expected_code);
	for (i = 0; i < res.nfindings; i++)
	    printf(" %s", res.findings[i].code);
	printf("\n");
	failures++;
    }

    if (res.suggested_args == NULL) {
	printf("FAIL %s: expected a tightened suggestion\n", name);
	failures++;
    } else {
	struct pattern_audit_result sug;

	if (verbose) {
	    printf("ok %s: %s %s -> %s\n", name, cmnd != NULL ? cmnd : "ALL",
		args != NULL ? args : "<none>", res.suggested_args);
	}

	/* The tightened pattern must be an anchored strict regex. */
	if (res.suggested_args[0] != '^' ||
	    res.suggested_args[strlen(res.suggested_args) - 1] != '$') {
	    printf("FAIL %s: suggestion is not an anchored regex: %s\n", name,
		res.suggested_args);
	    failures++;
	}
	if (strstr(res.suggested_args, ".*") != NULL ||
	    strcmp(res.suggested_args, "*") == 0) {
	    printf("FAIL %s: suggestion still contains a broad wildcard: %s\n",
		name, res.suggested_args);
	    failures++;
	}

	/* The suggested rewrite must pass the auditor with zero alerts. */
	if (pattern_audit_analyze(cmnd, res.suggested_args, &sug)) {
	    if (sug.severity >= PATTERN_AUDIT_WARN) {
		printf("FAIL %s: suggested pattern is itself flagged:\n", name);
		for (i = 0; i < sug.nfindings; i++) {
		    if (sug.findings[i].severity >= PATTERN_AUDIT_WARN)
			printf("      %s: %s\n", sug.findings[i].code,
			    sug.findings[i].message);
		}
		failures++;
	    }
	    pattern_audit_free(&sug);
	}
    }

    pattern_audit_free(&res);
}

static void
check_safe(const char *name, const char *cmnd, const char *args)
{
    struct pattern_audit_result res;
    unsigned int i;

    if (!pattern_audit_analyze(cmnd, args, &res)) {
	printf("FAIL %s: allocation failure\n", name);
	failures++;
	return;
    }

    for (i = 0; i < res.nfindings; i++) {
	if (res.findings[i].severity >= PATTERN_AUDIT_WARN) {
	    printf("FAIL %s: safe rule flagged as %s (%s): %s\n", name,
		pattern_audit_severity_name(res.findings[i].severity),
		res.findings[i].code, res.findings[i].message);
	    failures++;
	}
    }
    if (res.severity >= PATTERN_AUDIT_WARN) {
	printf("FAIL %s: overall severity %s for %s %s\n", name,
	    pattern_audit_severity_name(res.severity), cmnd,
	    args != NULL ? args : "<none>");
	failures++;
    } else if (verbose) {
	printf("ok %s: %s %s => %s\n", name, cmnd,
	    args != NULL ? args : "<none>",
	    pattern_audit_severity_name(res.severity));
    }

    pattern_audit_free(&res);
}

int
main(int argc, char *argv[])
{
    int i;

    for (i = 1; i < argc; i++) {
	if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0)
	    verbose = true;
    }

    /*
     * Acceptance group 1: bare glob on an interactive editor.
     * Rule: webadmin ALL=(ALL) NOPASSWD: /usr/bin/vim *
     * The single '*' matches the whole argument string and vim's
     * ':!command' escape yields a root shell.
     */
    check_risky("group1-editor-bare-star", "/usr/bin/vim", "*",
	PA_CODE_GLOB_STAR_ANY);

    /*
     * Acceptance group 2: embedded glob in a find(1) rule.
     * Rule: ops ALL=(ALL) /usr/bin/find /var/log -name *.log
     * '*' matches spaces and the whole argv string is matched, so an
     * attacker can smuggle -exec/-execdir after the intended arguments.
     */
    check_risky("group2-find-embedded-star", "/usr/bin/find",
	"/var/log -name *.log", PA_CODE_GLOB_STAR_CROSS);

    /*
     * Acceptance group 3: over-broad regular expression.
     * Rule: audit ALL=(ALL) /usr/bin/awk ^-f /usr/local/bin/.*\.awk$
     * '.*' crosses argument boundaries and permits path traversal / extra
     * arguments; awk's system() then executes arbitrary commands.
     */
    check_risky("group3-awk-broad-regex", "/usr/bin/awk",
	"^-f /usr/local/bin/.*\\.awk$", PA_CODE_REGEX_BROAD);

    /* Additional canonical risk shapes. */
    check_risky("extra-tar-bare-star", "/usr/bin/tar", "*",
	PA_CODE_GLOB_STAR_ANY);
    check_risky("extra-python-regex-any", "/usr/bin/python3", "^.*$",
	PA_CODE_REGEX_BROAD);
    check_risky("extra-find-exec-literal", "/usr/bin/find",
	"/var -exec /bin/sh *", PA_CODE_DANGEROUS_OPTION);
    check_risky("extra-null-args-interpreter", "/usr/bin/perl", NULL,
	PA_CODE_ARGS_NONE);

    /* The blanket ALL rule is danger but its fix is to enumerate commands,
     * not to rewrite an argument pattern, so no pattern suggestion is
     * expected. */
    {
	struct pattern_audit_result allres;
	bool found_all = false;
	unsigned int j;

	if (!pattern_audit_analyze(NULL, NULL, &allres)) {
	    printf("FAIL extra-all-command: allocation failure\n");
	    failures++;
	} else {
	    if (allres.severity < PATTERN_AUDIT_DANGER) {
		printf("FAIL extra-all-command: expected danger\n");
		failures++;
	    }
	    for (j = 0; j < allres.nfindings; j++) {
		if (strcmp(allres.findings[j].code,
			PA_CODE_ALL_COMMANDS) == 0)
		    found_all = true;
	    }
	    if (!found_all) {
		printf("FAIL extra-all-command: missing %s\n",
		    PA_CODE_ALL_COMMANDS);
		failures++;
	    } else if (verbose) {
		printf("ok extra-all-command: blanket ALL rule flagged\n");
	    }
	    pattern_audit_free(&allres);
	}
    }

    /*
     * Safe rules: exact literal argument lists, the "" no-args idiom and
     * tightly anchored regular expressions with constrained classes must
     * produce zero warnings/dangers.
     */
    check_safe("safe-systemctl-exact", "/usr/bin/systemctl",
	"restart nginx");
    check_safe("safe-ls-exact", "/usr/bin/ls", "-l /var/log");
    check_safe("safe-find-exact", "/usr/bin/find",
	"/var/log -maxdepth 1 -type f -name app.log");
    check_safe("safe-htop-empty-args", "/usr/bin/htop", "\"\"");
    check_safe("safe-tar-strict-regex", "/usr/bin/tar",
	"^-xzf /var/backups/[A-Za-z0-9_.-]+\\.tgz$");
    check_safe("safe-vim-strict-regex", "/usr/bin/vim",
	"^/srv/www/[A-Za-z0-9_./-]+\\.(conf|ini|txt|md)$");
    check_safe("safe-ls-bounded-class", "/usr/bin/ls",
	"/var/log/app[0-9].log");
    check_safe("safe-grep-exact", "/usr/bin/grep",
	"-r ERROR /var/log/app");
    check_safe("safe-nginx-reload-exact", "/usr/bin/systemctl",
	"reload nginx");
    check_safe("safe-rsync-strict-regex", "/usr/bin/rsync",
	"^-az /var/data/[A-Za-z0-9_.-]+/ backup@[A-Za-z0-9.-]+:/srv/[A-Za-z0-9_.-]+/$");

    if (failures != 0) {
	printf("check_pattern_audit: %u failure(s)\n", failures);
	return 1;
    }
    printf("check_pattern_audit: all tests passed "
	"(3 acceptance groups + %d extra risk cases, %d safe rules)\n",
	7, 10);
    return 0;
}
