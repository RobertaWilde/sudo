/*
 * Pattern strictness audit for sudoers command argument specifications.
 *
 * The sudoers matcher joins the command vector with spaces and matches the
 * resulting string against the argument pattern using fnmatch(3) (glob) or
 * a POSIX extended regular expression when the pattern is of the form
 * "^...$".  A broad pattern such as a bare "*" or ".*" can therefore let an
 * attacker smuggle extra options (e.g. find(1) -exec, tar(1)
 * --checkpoint-action=exec=, an editor's "!command" escape) and turn a
 * narrowly intended rule into arbitrary command execution as the target
 * user (usually root).
 *
 * This header exposes a small, parser-independent analysis engine that
 * classifies an argument pattern, reports the concrete risk factors and
 * produces a tightened replacement pattern.  It is used by the
 * sudoers-audit(8) tool and by visudo --audit.
 */

#ifndef SUDOERS_PATTERN_AUDIT_H
#define SUDOERS_PATTERN_AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/* Severity of a single finding or of a whole rule. */
enum pattern_audit_severity {
    PATTERN_AUDIT_SAFE = 0,	/* exact or tightly constrained pattern */
    PATTERN_AUDIT_INFO = 1,	/* notable construct, no exploitable breadth */
    PATTERN_AUDIT_WARN = 2,	/* over-broad pattern, hardening recommended */
    PATTERN_AUDIT_DANGER = 3	/* pattern can admit arbitrary command execution */
};

/* Machine-readable finding codes (stable, suitable for tests/CI). */
#define PA_CODE_ARGS_NONE		"ARGS_NONE"
#define PA_CODE_ALL_COMMANDS		"ALL_COMMANDS_UNCONSTRAINED"
#define PA_CODE_GLOB_STAR_ANY		"GLOB_STAR_ANY"
#define PA_CODE_GLOB_STAR_TOKEN		"GLOB_STAR_AS_ARGUMENT"
#define PA_CODE_GLOB_STAR_CROSS		"GLOB_STAR_CROSS_ARGUMENTS"
#define PA_CODE_GLOB_NARROW_META	"GLOB_NARROW_META"
#define PA_CODE_REGEX_BROAD		"REGEX_BROAD_ANY"
#define PA_CODE_REGEX_STRUCTURE		"REGEX_OVERBROAD_STRUCTURE"
#define PA_CODE_DANGEROUS_OPTION	"DANGEROUS_OPTION_REACHABLE"
#define PA_CODE_COMMAND_CAPABILITY	"DANGEROUS_COMMAND_CAPABILITY"
#define PA_CODE_REGEX_INVALID		"REGEX_INVALID"

/* Pattern syntax family as understood by the sudoers matcher. */
enum pattern_audit_kind {
    PATTERN_KIND_NONE = 0,	/* args == NULL: no argument restriction */
    PATTERN_KIND_EMPTY,		/* literal "\"\"": zero arguments allowed */
    PATTERN_KIND_EXACT,		/* glob pattern without any meta characters */
    PATTERN_KIND_GLOB,		/* fnmatch(3) pattern with meta characters */
    PATTERN_KIND_REGEX		/* "^...$" POSIX extended regular expression */
};

struct pattern_audit_finding {
    int severity;		/* enum pattern_audit_severity */
    const char *code;		/* PA_CODE_* static string */
    const char *message;	/* human-readable English explanation */
};

struct pattern_audit_result {
    int severity;		/* highest finding severity */
    int kind;			/* enum pattern_audit_kind */
    unsigned int nfindings;
    struct pattern_audit_finding *findings;
    char *suggested_args;	/* malloc'd tightened args pattern, or NULL */
    char *suggested_spec;	/* malloc'd "cmnd suggested_args", or NULL */
};

/*
 * Analyze one sudoers command specification.
 *
 * cmnd is the command string stored in struct sudo_command (a path, a
 * command name, "sudoedit" or "ALL").  args is the raw argument pattern
 * stored in struct sudo_command.args: NULL means the rule imposes no
 * argument restriction and the two-character string "\"\"" means that no
 * arguments are permitted.
 *
 * On success the result is initialized and must be released with
 * pattern_audit_free().  Returns false only on allocation failure.
 */
bool pattern_audit_analyze(const char *cmnd, const char *args,
    struct pattern_audit_result *result);

void pattern_audit_free(struct pattern_audit_result *result);

/* True if the result contains a warning or danger finding. */
bool pattern_audit_is_risky(const struct pattern_audit_result *result);

/* Map a severity to its stable lower-case name ("safe", "info", ...). */
const char *pattern_audit_severity_name(int severity);

/*
 * Print a human-readable audit report for one rule to fp.  When verbose is
 * false INFO-level findings are omitted.  location is an optional prefix
 * such as "sudoers:12" printed before the rule header.
 */
void pattern_audit_fprint(FILE *fp, const char *location, const char *cmnd,
    const char *args, const struct pattern_audit_result *result, bool verbose);

/*
 * Walk a parsed sudoers parse tree and collect an audit result for every
 * command member (including commands nested in Cmnd_Alias entries).
 * The returned report must be freed with pattern_audit_report_free().
 * Returns false on allocation failure.
 */
struct sudoers_parse_tree;
struct pattern_audit_rule {
    char *file;
    int line;
    char *user;
    char *host;
    char *cmnd;
    char *args;
    struct pattern_audit_result audit;
};

struct pattern_audit_report {
    struct pattern_audit_rule *rules;
    size_t nrules;
    unsigned int severity_counts[4];
    int max_severity;
};

bool pattern_audit_report_collect(const struct sudoers_parse_tree *tree,
    const char *file_label, struct pattern_audit_report *report);
void pattern_audit_report_free(struct pattern_audit_report *report);

/* Print a text report for a whole parse tree (used by visudo --audit). */
int pattern_audit_tree_fprint(FILE *fp, const struct sudoers_parse_tree *tree,
    bool verbose);

#endif /* SUDOERS_PATTERN_AUDIT_H */
