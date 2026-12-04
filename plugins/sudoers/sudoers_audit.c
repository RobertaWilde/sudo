/*
 * sudoers-audit - strictness analysis for sudoers command argument patterns.
 *
 * Parses one or more sudoers files (or analyzes a single --command/--args
 * pair) and reports wildcard/regex patterns that are broad enough to
 * permit privilege escalation, along with a tightened replacement.
 *
 * Exit status:
 *   0  no finding at or above --fail-level (default: warn)
 *   1  one or more rules meet the failure threshold
 *   2  a sudoers file could not be opened or parsed
 */

#include <config.h>

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sudo_compat.h>
#include <sudo_fatal.h>
#include <sudo_gettext.h>
#include <sudo_util.h>

#include "sudoers.h"
#include "gram.h"
#include "pattern_audit.h"

static const char *progname;

struct audit_options {
    bool json;
    bool verbose;
    int fail_level;
    const char *command;
    const char *args;
    bool args_given;
    bool empty_args;
};

static void
print_help(FILE *fp)
{
    (void)fprintf(fp,
	"usage: %s [options] [sudoers_file ...]\n"
	"\n"
	"Analyze sudoers command argument patterns for wildcard/regex\n"
	"over-breadth that can enable privilege escalation.\n"
	"\n"
	"Options:\n"
	"  -h, --help              display this help and exit\n"
	"  -V, --version           display version information and exit\n"
	"  -v, --verbose           include informational findings\n"
	"      --json              emit machine-readable JSON\n"
	"      --fail-level=LEVEL  exit nonzero when severity >= LEVEL\n"
	"                          (safe, info, warn, danger; default warn)\n"
	"      --command=CMND      analyze a single command (path or name)\n"
	"      --args=PATTERN      argument pattern for --command\n"
	"      --empty-args         the rule allows no arguments (sudoers \"\")\n"
	"\n"
	"With no file arguments, sudoers is read from standard input.\n",
	progname);
}

sudo_noreturn static void
usage(void)
{
    print_help(stderr);
    exit(EXIT_FAILURE);
}

sudo_noreturn static void
help(void)
{
    print_help(stdout);
    exit(EXIT_SUCCESS);
}

static void
version(void)
{
    (void)printf("%s version %s\n", progname, PACKAGE_VERSION);
}

static int
severity_from_name(const char *name)
{
    if (strcmp(name, "safe") == 0)
	return PATTERN_AUDIT_SAFE;
    if (strcmp(name, "info") == 0)
	return PATTERN_AUDIT_INFO;
    if (strcmp(name, "warn") == 0)
	return PATTERN_AUDIT_WARN;
    if (strcmp(name, "danger") == 0)
	return PATTERN_AUDIT_DANGER;
    return -1;
}

static void
json_write_string(FILE *fp, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    (void)fputc('"', fp);
    if (p != NULL) {
	for (; *p != '\0'; p++) {
	    switch (*p) {
	    case '"':
		(void)fputs("\\\"", fp);
		break;
	    case '\\':
		(void)fputs("\\\\", fp);
		break;
	    case '\b':
		(void)fputs("\\b", fp);
		break;
	    case '\f':
		(void)fputs("\\f", fp);
		break;
	    case '\n':
		(void)fputs("\\n", fp);
		break;
	    case '\r':
		(void)fputs("\\r", fp);
		break;
	    case '\t':
		(void)fputs("\\t", fp);
		break;
	    default:
		if (*p < 0x20)
		    (void)fprintf(fp, "\\u%04x", *p);
		else
		    (void)fputc(*p, fp);
		break;
	    }
	}
    }
    (void)fputc('"', fp);
}

static void
json_print_report(const struct pattern_audit_report *report)
{
    size_t i, j;

    (void)printf("{\n  \"tool\": \"sudoers-audit\",\n");
    (void)printf("  \"version\": ");
    json_write_string(stdout, PACKAGE_VERSION);
    (void)printf(",\n  \"rules\": [");
    for (i = 0; i < report->nrules; i++) {
	const struct pattern_audit_rule *r = &report->rules[i];

	(void)printf("%s\n    {\n", i == 0 ? "" : ",");
	(void)printf("      \"file\": ");
	json_write_string(stdout, r->file != NULL ? r->file : "stdin");
	(void)printf(",\n      \"line\": %d,\n", r->line);
	(void)printf("      \"user\": ");
	json_write_string(stdout, r->user != NULL ? r->user : "");
	(void)printf(",\n      \"host\": ");
	json_write_string(stdout, r->host != NULL ? r->host : "");
	(void)printf(",\n      \"cmnd\": ");
	json_write_string(stdout, r->cmnd != NULL ? r->cmnd : "ALL");
	(void)printf(",\n      \"args\": ");
	if (r->args == NULL)
	    (void)printf("null");
	else
	    json_write_string(stdout, r->args);
	(void)printf(",\n      \"severity\": \"%s\",\n",
	    pattern_audit_severity_name(r->audit.severity));
	(void)printf("      \"kind\": \"%s\",\n",
	    r->audit.kind == PATTERN_KIND_NONE ? "none" :
	    r->audit.kind == PATTERN_KIND_EMPTY ? "empty" :
	    r->audit.kind == PATTERN_KIND_EXACT ? "exact" :
	    r->audit.kind == PATTERN_KIND_GLOB ? "glob" : "regex");
	(void)printf("      \"findings\": [");
	for (j = 0; j < r->audit.nfindings; j++) {
	    const struct pattern_audit_finding *f = &r->audit.findings[j];
	    (void)printf("%s\n        {\"severity\": \"%s\", \"code\": ",
		j == 0 ? "" : ",",
		pattern_audit_severity_name(f->severity));
	    json_write_string(stdout, f->code);
	    (void)printf(", \"message\": ");
	    json_write_string(stdout, f->message);
	    (void)printf("}");
	}
	(void)printf("],\n");
	(void)printf("      \"suggested_args\": ");
	if (r->audit.suggested_args == NULL)
	    (void)printf("null");
	else
	    json_write_string(stdout, r->audit.suggested_args);
	(void)printf(",\n      \"suggested_spec\": ");
	if (r->audit.suggested_spec == NULL)
	    (void)printf("null");
	else
	    json_write_string(stdout, r->audit.suggested_spec);
	(void)printf("\n    }");
    }
    (void)printf("%s\n  ],\n", report->nrules == 0 ? "" : "\n");
    (void)printf("  \"summary\": {\"rules\": %zu, \"safe\": %u, \"info\": %u, "
	"\"warn\": %u, \"danger\": %u, \"max_severity\": %d}\n}\n",
	report->nrules, report->severity_counts[PATTERN_AUDIT_SAFE],
	report->severity_counts[PATTERN_AUDIT_INFO],
	report->severity_counts[PATTERN_AUDIT_WARN],
	report->severity_counts[PATTERN_AUDIT_DANGER], report->max_severity);
}

static void
text_print_report(const struct pattern_audit_report *report, bool verbose)
{
    size_t i;

    for (i = 0; i < report->nrules; i++) {
	const struct pattern_audit_rule *r = &report->rules[i];
	char location[PATH_MAX + 128];

	if (r->file != NULL) {
	    if (r->line > 0 && r->user != NULL) {
		snprintf(location, sizeof(location), "%s:%d (%s@%s)",
		    r->file, r->line, r->user,
		    r->host != NULL ? r->host : "?");
	    } else if (r->line > 0) {
		snprintf(location, sizeof(location), "%s:%d",
		    r->file, r->line);
	    } else {
		snprintf(location, sizeof(location), "%s", r->file);
	    }
	} else {
	    snprintf(location, sizeof(location), "(%s@%s)",
		r->user != NULL ? r->user : "?",
		r->host != NULL ? r->host : "?");
	}
	pattern_audit_fprint(stdout, location, r->cmnd, r->args, &r->audit,
	    verbose);
    }
    (void)printf("pattern audit summary: %zu rule(s), %u safe, %u info, %u warn, "
	"%u danger\n",
	report->nrules, report->severity_counts[PATTERN_AUDIT_SAFE],
	report->severity_counts[PATTERN_AUDIT_INFO],
	report->severity_counts[PATTERN_AUDIT_WARN],
	report->severity_counts[PATTERN_AUDIT_DANGER]);
}

/*
 * Hook used by the sudoers lexer when processing @include/@includedir.
 * The audit tool only needs read-only access, like cvtsudoers(1).
 */
FILE *
open_sudoers(const char *file, char **outfile, bool doedit, bool *keepopen)
{
    return fopen(file, "r");
}

/* Merge a per-file report into the accumulated report (takes ownership). */
static bool
report_merge(struct pattern_audit_report *dst,
    struct pattern_audit_report *src)
{
    size_t i;

    if (src->nrules == 0)
	return true;
    dst->rules = realloc(dst->rules,
	(dst->nrules + src->nrules) * sizeof(*dst->rules));
    if (dst->rules == NULL)
	return false;
    for (i = 0; i < src->nrules; i++) {
	dst->rules[dst->nrules++] = src->rules[i];
	if (src->rules[i].audit.severity > dst->max_severity)
	    dst->max_severity = src->rules[i].audit.severity;
    }
    for (int s = 0; s <= 3; s++)
	dst->severity_counts[s] += src->severity_counts[s];
    free(src->rules);
    memset(src, 0, sizeof(*src));
    return true;
}

/* Parse one sudoers file and collect audit records into report. */
static bool
audit_file(struct sudoers_context *ctx, const char *path,
    struct pattern_audit_report *report)
{
    debug_decl(audit_file, SUDOERS_DEBUG_MAIN);
    struct pattern_audit_report one;
    const char *label;
    int oldlocale;
    bool ok = true;

    if (strcmp(path, "-") == 0) {
	sudoersin = stdin;
	label = "stdin";
    } else {
	sudoersin = fopen(path, "r");
	if (sudoersin == NULL) {
	    sudo_warn(U_("unable to open %s"), path);
	    return false;
	}
	label = path;
    }

    init_parser(ctx, label);
    sudoers_setlocale(SUDOERS_LOCALE_SUDOERS, &oldlocale);
    if (sudoersparse() != 0)
	parse_error = true;
    sudoers_setlocale(oldlocale, NULL);
    if (parse_error)
	ok = false;

    memset(&one, 0, sizeof(one));
    if (!pattern_audit_report_collect(&parsed_policy, label, &one)) {
	pattern_audit_report_free(&one);
	if (strcmp(path, "-") != 0)
	    fclose(sudoersin);
	return false;
    }
    if (!report_merge(report, &one)) {
	pattern_audit_report_free(&one);
	ok = false;
    }

    if (strcmp(path, "-") != 0)
	(void)fclose(sudoersin);
    return ok;
}

int
main(int argc, char *argv[])
{
    static struct option long_opts[] = {
	{ "help",		no_argument,		NULL, 'h' },
	{ "version",		no_argument,		NULL, 'V' },
	{ "verbose",		no_argument,		NULL, 'v' },
	{ "json",		no_argument,		NULL, 256 },
	{ "fail-level",	required_argument,	NULL, 257 },
	{ "command",		required_argument,	NULL, 258 },
	{ "args",		required_argument,	NULL, 259 },
	{ "empty-args",		no_argument,		NULL, 260 },
	{ NULL,		0,			NULL, 0 }
    };
    struct audit_options opts;
    struct sudoers_context ctx = SUDOERS_CONTEXT_INITIALIZER;
    struct pattern_audit_report report;
    int ch, exitcode = EXIT_SUCCESS;
    bool parse_failed = false;

    debug_decl(main, SUDOERS_DEBUG_MAIN);

    progname = getprogname();
    if (progname == NULL)
	progname = "sudoers-audit";
    initprogname((char *)progname);

    if (!sudoers_initlocale(setlocale(LC_ALL, ""), def_sudoers_locale))
	sudo_fatalx("%s", U_("unable to initialize locale"));
    sudo_warn_set_locale_func(sudoers_warn_setlocale);
    bindtextdomain("sudoers", LOCALEDIR);
    textdomain("sudoers");

    memset(&opts, 0, sizeof(opts));
    opts.fail_level = PATTERN_AUDIT_WARN;

    while ((ch = getopt_long(argc, argv, "hVv", long_opts, NULL)) != -1) {
	switch (ch) {
	case 'h':
	    help();
	case 'V':
	    version();
	    return EXIT_SUCCESS;
	case 'v':
	    opts.verbose = true;
	    break;
	case 256:
	    opts.json = true;
	    break;
	case 257:
	    opts.fail_level = severity_from_name(optarg);
	    if (opts.fail_level < 0) {
		(void)fprintf(stderr,
		    "%s: invalid --fail-level '%s' (expected safe, info, warn or danger)\n",
		    progname, optarg);
		return EXIT_FAILURE;
	    }
	    break;
	case 258:
	    opts.command = optarg;
	    break;
	case 259:
	    opts.args = optarg;
	    opts.args_given = true;
	    break;
	case 260:
	    opts.empty_args = true;
	    break;
	default:
	    usage();
	}
    }
    argc -= optind;
    argv += optind;

    if (!init_defaults())
	sudo_fatalx("%s", U_("unable to initialize sudoers default values"));
    if (!sudoers_sethost(&ctx, NULL, NULL))
	return EXIT_FAILURE;

    memset(&report, 0, sizeof(report));

    if (opts.command != NULL) {
	struct pattern_audit_rule rule;
	const char *args = NULL;

	if (opts.empty_args)
	    args = "\"\"";
	else if (opts.args_given)
	    args = *opts.args != '\0' ? opts.args : "\"\"";

	memset(&rule, 0, sizeof(rule));
	rule.file = strdup("command-line");
	rule.cmnd = strdup(opts.command);
	rule.args = args != NULL ? strdup(args) : NULL;
	if (!pattern_audit_analyze(opts.command, args, &rule.audit)) {
	    (void)fprintf(stderr, "%s: out of memory\n", progname);
	    return EXIT_FAILURE;
	}
	report.rules = &rule;
	report.nrules = 1;
	report.severity_counts[rule.audit.severity]++;
	report.max_severity = rule.audit.severity;

	if (opts.json)
	    json_print_report(&report);
	else
	    text_print_report(&report, opts.verbose);

	pattern_audit_free(&rule.audit);
	free(rule.file);
	free(rule.user);
	free(rule.host);
	free(rule.cmnd);
	free(rule.args);

	if (report.max_severity >= opts.fail_level)
	    exitcode = 1;
	return exitcode;
    }

    if (argc == 0) {
	if (!audit_file(&ctx, "-", &report))
	    parse_failed = true;
    } else {
	for (int i = 0; i < argc; i++) {
	    if (!audit_file(&ctx, argv[i], &report))
		parse_failed = true;
	}
    }

    if (opts.json)
	json_print_report(&report);
    else
	text_print_report(&report, opts.verbose);

    int max_severity = report.max_severity;
    pattern_audit_report_free(&report);
    sudoers_ctx_free(&ctx);

    if (parse_failed)
	return 2;
    if (max_severity >= opts.fail_level)
	return 1;
    return EXIT_SUCCESS;
}
