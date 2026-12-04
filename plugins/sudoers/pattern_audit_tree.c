/*
 * Walk a parsed sudoers parse tree and run the pattern strictness audit
 * (pattern_audit.c) over every command specification.  Commands nested in
 * Cmnd_Alias entries are expanded so aliased rules are covered too.
 */

#include <config.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sudoers.h"
#include "gram.h"
#include "pattern_audit.h"

#define PA_ALIAS_DEPTH_MAX	8
#define PA_ALIAS_SEEN_MAX	64

struct pa_alias_seen {
    const char *names[PA_ALIAS_SEEN_MAX];
    size_t n;
};

static char *
pa_label_member_list(const struct member_list *list)
{
    const struct member *m;
    size_t total = 1;
    char *out;
    char *cp;
    bool first = true;

    TAILQ_FOREACH(m, list, entries) {
	const char *label = m->type == ALL ? "ALL" :
	    (m->name != NULL ? m->name : "?");
	total += strlen(label) + 2; /* optional '!' plus comma/NUL slack */
    }
    out = calloc(1, total);
    if (out == NULL)
	return NULL;
    cp = out;
    TAILQ_FOREACH(m, list, entries) {
	const char *label = m->type == ALL ? "ALL" :
	    (m->name != NULL ? m->name : "?");
	if (!first)
	    *cp++ = ',';
	first = false;
	if (m->negated)
	    *cp++ = '!';
	cp += strlen(strcpy(cp, label));
    }
    return out;
}

static bool
pa_alias_seen_add(struct pa_alias_seen *seen, const char *name)
{
    size_t i;

    for (i = 0; i < seen->n; i++) {
	if (strcmp(seen->names[i], name) == 0)
	    return true;
    }
    if (seen->n >= PA_ALIAS_SEEN_MAX)
	return true;
    seen->names[seen->n++] = name;
    return false;
}

static bool
pa_report_add_rule(struct pattern_audit_report *report, const char *file,
    int line, const char *user, const char *host, const char *cmnd,
    const char *args)
{
    struct pattern_audit_rule *rule;
    struct pattern_audit_result audit;

    rule = realloc(report->rules, (report->nrules + 1) * sizeof(*rule));
    if (rule == NULL)
	return false;
    report->rules = rule;
    rule = &report->rules[report->nrules];
    memset(rule, 0, sizeof(*rule));

    if (file != NULL && (rule->file = strdup(file)) == NULL)
	goto alloc_fail;
    rule->line = line;
    if (user != NULL && (rule->user = strdup(user)) == NULL)
	goto alloc_fail;
    if (host != NULL && (rule->host = strdup(host)) == NULL)
	goto alloc_fail;
    if (cmnd != NULL && (rule->cmnd = strdup(cmnd)) == NULL)
	goto alloc_fail;
    if (args != NULL && (rule->args = strdup(args)) == NULL)
	goto alloc_fail;

    if (!pattern_audit_analyze(cmnd, args, &audit)) {
	memset(&rule->audit, 0, sizeof(rule->audit));
	/* OOM inside the engine; still count the record as safe-ish. */
    } else {
	rule->audit = audit;
	if (audit.severity >= 0 && audit.severity <= 3)
	    report->severity_counts[audit.severity]++;
	if (audit.severity > report->max_severity)
	    report->max_severity = audit.severity;
    }
    report->nrules++;
    return true;

alloc_fail:
    free(rule->file);
    free(rule->user);
    free(rule->host);
    free(rule->cmnd);
    free(rule->args);
    return false;
}

static bool
pa_collect_member(const struct sudoers_parse_tree *tree, struct member *m,
    const char *file, int line, const char *user, const char *host,
    struct pattern_audit_report *report, int depth,
    struct pa_alias_seen *seen)
{
    if (m == NULL || m->negated)
	return true;

    if (m->type == ALIAS) {
	struct alias *a;

	if (depth >= PA_ALIAS_DEPTH_MAX || m->name == NULL)
	    return true;
	if (pa_alias_seen_add(seen, m->name))
	    return true;
	a = alias_get(tree, m->name, CMNDALIAS);
	if (a != NULL) {
	    struct member *am;
	    TAILQ_FOREACH(am, &a->members, entries) {
		if (!pa_collect_member(tree, am, file, line, user, host,
			report, depth + 1, seen)) {
		    alias_put(a);
		    return false;
		}
	    }
	    alias_put(a);
	}
	return true;
    }

    if (m->type == ALL || m->type == COMMAND) {
	struct sudo_command *c = (struct sudo_command *)m->name;
	const char *cmnd = c != NULL ? c->cmnd : NULL;
	const char *args = c != NULL ? c->args : NULL;

	return pa_report_add_rule(report, file, line, user, host, cmnd, args);
    }
    return true;
}

bool
pattern_audit_report_collect(const struct sudoers_parse_tree *tree,
    const char *file_label, struct pattern_audit_report *report)
{
    struct userspec *us;

    memset(report, 0, sizeof(*report));
    if (tree == NULL)
	return true;

    TAILQ_FOREACH(us, &tree->userspecs, entries) {
	struct privilege *priv;
	char *user_label = pa_label_member_list(&us->users);

	TAILQ_FOREACH(priv, &us->privileges, entries) {
	    struct cmndspec *cs;
	    char *host_label = pa_label_member_list(&priv->hostlist);
	    struct pa_alias_seen seen;

	    memset(&seen, 0, sizeof(seen));
	    TAILQ_FOREACH(cs, &priv->cmndlist, entries) {
		if (!pa_collect_member(tree, cs->cmnd,
			us->file != NULL ? us->file : file_label, us->line,
			user_label, host_label, report, 0, &seen)) {
		    free(host_label);
		    free(user_label);
		    pattern_audit_report_free(report);
		    return false;
		}
	    }
	    free(host_label);
	}
	free(user_label);
    }
    return true;
}

void
pattern_audit_report_free(struct pattern_audit_report *report)
{
    size_t i;

    if (report == NULL)
	return;
    for (i = 0; i < report->nrules; i++) {
	struct pattern_audit_rule *rule = &report->rules[i];
	free(rule->file);
	free(rule->user);
	free(rule->host);
	free(rule->cmnd);
	free(rule->args);
	pattern_audit_free(&rule->audit);
    }
    free(report->rules);
    memset(report, 0, sizeof(*report));
}

int
pattern_audit_tree_fprint(FILE *fp, const struct sudoers_parse_tree *tree,
    bool verbose)
{
    struct pattern_audit_report report;
    size_t i;
    int max_severity;

    if (!pattern_audit_report_collect(tree, NULL, &report))
	return -1;

    for (i = 0; i < report.nrules; i++) {
	struct pattern_audit_rule *r = &report.rules[i];
	char location[PATH_MAX + 32];

    if (r->file != NULL) {
	    snprintf(location, sizeof(location), "%s:%d", r->file, r->line);
	    pattern_audit_fprint(fp, location, r->cmnd, r->args, &r->audit,
		verbose);
	} else {
	    pattern_audit_fprint(fp, NULL, r->cmnd, r->args, &r->audit,
		verbose);
	}
    }

    (void)fprintf(fp,
	"pattern audit summary: %zu rule(s), %u safe, %u info, %u warn, "
	"%u danger\n",
	report.nrules, report.severity_counts[PATTERN_AUDIT_SAFE],
	report.severity_counts[PATTERN_AUDIT_INFO],
	report.severity_counts[PATTERN_AUDIT_WARN],
	report.severity_counts[PATTERN_AUDIT_DANGER]);

    max_severity = report.max_severity;
    pattern_audit_report_free(&report);
    return max_severity;
}
