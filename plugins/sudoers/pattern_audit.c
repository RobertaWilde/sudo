/*
 * Pattern strictness analysis for sudoers command argument patterns.
 *
 * This file is deliberately independent of the sudoers parser so the
 * analysis rules can be unit-tested directly and reused by both the
 * sudoers-audit(8) tool and visudo(8).  See pattern_audit.h for the
 * threat model and the matching semantics it models.
 */

#include "pattern_audit.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

struct pa_finding_list {
    struct pattern_audit_finding *items;
    size_t n;
    size_t cap;
};

struct pa_command_info {
    const char *name;		/* basename or name prefix */
    bool prefix;			/* match versioned names such as python3.12 */
    unsigned int caps;		/* PA_CAP_* bit mask */
    const char *risk;		/* why broad arguments escalate privileges */
    const char *advice;		/* hardening advice */
    const char *tight_args;	/* audit-safe replacement argument pattern */
};

#define PA_CAP_SHELL		(1u << 0) /* shell/interpreter evaluates code */
#define PA_CAP_EXEC_OPT		(1u << 1) /* option launches external program */
#define PA_CAP_FILE_WRITE	(1u << 2) /* can overwrite arbitrary files */
#define PA_CAP_POLICY		(1u << 3) /* accounts, services or policy */

/*
 * Commands whose argument handling is known to support privilege
 * escalation when the argument pattern is too broad.  The list is
 * intentionally conservative: a fully literal argument pattern is never
 * flagged regardless of the command's capabilities.
 */
static const struct pa_command_info pa_commands[] = {
    /* Shells and scripting runtimes: arbitrary code directly from args. */
    { "sh", false, PA_CAP_SHELL,
      "the shell executes arbitrary commands passed as arguments",
      "do not grant a shell via sudoers; restrict to specific scripts", NULL },
    { "bash", false, PA_CAP_SHELL, "bash executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "dash", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "zsh", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "ksh", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "mksh", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "fish", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "csh", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "tcsh", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "ash", false, PA_CAP_SHELL, "the shell executes arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "busybox", false, PA_CAP_SHELL | PA_CAP_EXEC_OPT,
      "busybox multiplexes applets, including sh, so any applet can be selected",
      "grant only the specific busybox applet path (e.g. /usr/bin/busybox sh is still broad)",
      "^sh /opt/[A-Za-z0-9_./-]+\\.sh$" },
    { "python", true, PA_CAP_SHELL,
      "Python evaluates arbitrary code (e.g. -c or a controllable script)",
      "restrict to a fixed, root-owned script path and add NOEXEC where possible",
      "^/opt/[A-Za-z0-9_./-]+\\.py$" },
    { "python3", false, PA_CAP_SHELL,
      "Python evaluates arbitrary code (e.g. -c or a controllable script)",
      "restrict to a fixed, root-owned script path and add NOEXEC where possible",
      "^/opt/[A-Za-z0-9_./-]+\\.py$" },
    { "perl", true, PA_CAP_SHELL,
      "Perl evaluates arbitrary code (e.g. -e or a controllable script)",
      "restrict to a fixed, root-owned script path",
      "^/opt/[A-Za-z0-9_./-]+\\.pl$" },
    { "php", true, PA_CAP_SHELL,
      "PHP evaluates arbitrary code from a script or -r",
      "restrict to a fixed, root-owned script path",
      "^/srv/[A-Za-z0-9_./-]+\\.php$" },
    { "ruby", true, PA_CAP_SHELL,
      "Ruby evaluates arbitrary code (e.g. -e or a controllable script)",
      "restrict to a fixed, root-owned script path",
      "^/opt/[A-Za-z0-9_./-]+\\.rb$" },
    { "node", false, PA_CAP_SHELL,
      "Node.js evaluates arbitrary JavaScript from a script or -e",
      "restrict to a fixed, root-owned script path",
      "^/opt/[A-Za-z0-9_./-]+\\.js$" },
    { "nodejs", false, PA_CAP_SHELL,
      "Node.js evaluates arbitrary JavaScript",
      "restrict to a fixed, root-owned script path",
      "^/opt/[A-Za-z0-9_./-]+\\.js$" },
    { "deno", false, PA_CAP_SHELL, "Deno evaluates arbitrary JavaScript",
      "restrict to a fixed script path", NULL },
    { "bun", false, PA_CAP_SHELL, "Bun evaluates arbitrary JavaScript",
      "restrict to a fixed script path", NULL },
    { "lua", false, PA_CAP_SHELL, "Lua evaluates arbitrary code",
      "restrict to a fixed script path", "^/opt/[A-Za-z0-9_./-]+\\.lua$" },
    { "luajit", false, PA_CAP_SHELL, "LuaJIT evaluates arbitrary code",
      "restrict to a fixed script path", "^/opt/[A-Za-z0-9_./-]+\\.lua$" },
    { "tclsh", false, PA_CAP_SHELL, "Tcl evaluates arbitrary commands",
      "restrict to a fixed script path", NULL },
    { "wish", false, PA_CAP_SHELL, "Tk wish evaluates arbitrary Tcl",
      "restrict to a fixed script path", NULL },
    { "guile", false, PA_CAP_SHELL, "Guile evaluates arbitrary Scheme",
      "restrict to a fixed script path", NULL },
    { "R", false, PA_CAP_SHELL, "R can run system()/arbitrary expressions",
      "restrict to a fixed script with Rscript", NULL },
    { "Rscript", false, PA_CAP_SHELL, "Rscript evaluates arbitrary R code",
      "restrict to a fixed, root-owned script", NULL },
    { "java", false, PA_CAP_SHELL,
      "Java can launch a source-file program or jar containing arbitrary code",
      "restrict to a fixed, root-owned jar", NULL },
    { "go", false, PA_CAP_SHELL,
      "'go run' compiles and executes arbitrary Go code",
      "restrict to the built binary instead of the go tool", NULL },
    { "awk", false, PA_CAP_SHELL,
      "awk supports system() and BEGIN blocks that run arbitrary commands",
      "restrict the -f script to a root-owned path and constrain data files",
      "^-f /usr/local/lib/[A-Za-z0-9_.-]+\\.awk /var/log/[A-Za-z0-9_./-]+\\.log$" },
    { "gawk", false, PA_CAP_SHELL,
      "gawk supports system() and extensions that run arbitrary commands",
      "restrict the -f script to a root-owned path",
      "^-f /usr/local/lib/[A-Za-z0-9_.-]+\\.awk /var/log/[A-Za-z0-9_./-]+\\.log$" },
    { "mawk", false, PA_CAP_SHELL, "mawk supports system()",
      "restrict the program text/script", NULL },
    { "sed", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "GNU sed's 'e' command and s///e execute external commands; -i rewrites files",
      "avoid broad patterns; enumerate the exact expression and file",
      "^-i /etc/[A-Za-z0-9_./-]+\\.conf$" },
    { "ed", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "ed includes a shell escape (!command) and edits files",
      "prefer sudoedit with an exact file", NULL },
    /* Editors and pagers: interactive shell escapes. */
    { "vi", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "vi/vim can escape to a shell with ':!command' and edit any file",
      "prefer sudoedit(8) for file edits or add the NOEXEC tag; restrict paths",
      "^/srv/www/[A-Za-z0-9_./-]+\\.(conf|ini|cfg|txt|md|log|yaml|yml)$" },
    { "vim", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "vim can escape to a shell with ':!command' (or !command in normal mode)",
      "prefer sudoedit(8), use 'vim -Z' restricted mode, or add NOEXEC; restrict paths",
      "^/srv/www/[A-Za-z0-9_./-]+\\.(conf|ini|cfg|txt|md|log|yaml|yml)$" },
    { "nvim", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "Neovim can run terminal/shell commands and edit any file",
      "prefer sudoedit(8) or add NOEXEC; restrict paths",
      "^/srv/www/[A-Za-z0-9_./-]+\\.(conf|ini|cfg|txt|md|log|yaml|yml)$" },
    { "view", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "view is vim in read-only mode but still supports shell escapes",
      "restrict to exact files or use sudoedit",
      "^/srv/www/[A-Za-z0-9_./-]+\\.(conf|ini|cfg|txt|md|log)$" },
    { "rvim", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "rvim is vim restricted mode but the argument pattern still bounds the file",
      "restrict to exact files",
      "^/srv/www/[A-Za-z0-9_./-]+\\.(conf|ini|cfg|txt|md|log)$" },
    { "vimdiff", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "vimdiff inherits vim shell escapes",
      "restrict to exact file pairs", NULL },
    { "nano", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "nano can execute commands via its execute prompt and write any file",
      "prefer sudoedit(8) with an exact file", NULL },
    { "pico", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "pico/nano can write arbitrary files",
      "prefer sudoedit(8) with an exact file", NULL },
    { "emacs", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "Emacs can spawn shells (M-! / eshell) and edit any file",
      "prefer sudoedit(8) or restrict to exact files", NULL },
    { "emacsclient", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "emacsclient connects to an Emacs that can run shell commands",
      "restrict to exact files", NULL },
    { "less", false, PA_CAP_SHELL,
      "less can spawn a shell with '!' and honors LESSOPEN input filters",
      "restrict to exact log files or add NOEXEC",
      "^/var/log/[A-Za-z0-9_./-]+\\.log$" },
    { "more", false, PA_CAP_SHELL,
      "more invokes a pager/shell escape",
      "restrict to exact files", "^/var/log/[A-Za-z0-9_./-]+\\.log$" },
    { "most", false, PA_CAP_SHELL, "most supports shell escapes",
      "restrict to exact files", NULL },
    { "man", false, PA_CAP_EXEC_OPT,
      "man's -P/--pager option selects an arbitrary pager program",
      "restrict arguments to the manual page name", "^[A-Za-z0-9_.-]+(\\([0-9]+\\))?$" },
    /* Process/command wrappers. */
    { "env", false, PA_CAP_SHELL | PA_CAP_EXEC_OPT,
      "env runs the named command with a controlled environment",
      "name the exact command and arguments instead of a wildcard", NULL },
    { "nice", false, PA_CAP_SHELL, "nice executes the given command",
      "restrict to an exact command path", NULL },
    { "nohup", false, PA_CAP_SHELL, "nohup executes the given command",
      "restrict to an exact command path", NULL },
    { "timeout", false, PA_CAP_SHELL, "timeout executes the given command",
      "restrict to an exact command path", NULL },
    { "setsid", false, PA_CAP_SHELL, "setsid executes the given command",
      "restrict to an exact command path", NULL },
    { "xargs", false, PA_CAP_EXEC_OPT,
      "xargs builds and executes command lines from its input; a broad pattern also permits --replace",
      "pin the utility and allowed flags", NULL },
    { "parallel", false, PA_CAP_EXEC_OPT,
      "GNU parallel executes arbitrary commands",
      "pin the command template", NULL },
    { "script", false, PA_CAP_SHELL,
      "script's -c option runs an arbitrary command",
      "restrict to the exact session command", NULL },
    { "screen", false, PA_CAP_SHELL,
      "screen can start an arbitrary shell/command in a new window",
      "restrict subcommands and targets", NULL },
    { "tmux", false, PA_CAP_SHELL,
      "tmux can start an arbitrary command in a new session/window",
      "restrict subcommands", NULL },
    { "su", false, PA_CAP_SHELL | PA_CAP_POLICY,
      "su starts a shell as another user",
      "prefer focused sudo rules instead of su", NULL },
    { "runuser", false, PA_CAP_SHELL | PA_CAP_POLICY,
      "runuser starts a shell/command as another user",
      "prefer focused sudo rules", NULL },
    { "sudo", false, PA_CAP_SHELL | PA_CAP_POLICY,
      "nested sudo can invoke any permitted command",
      "do not grant sudo recursively", NULL },
    { "doas", false, PA_CAP_SHELL | PA_CAP_POLICY,
      "doas runs commands as another user",
      "prefer focused sudo rules", NULL },
    { "gdb", false, PA_CAP_SHELL,
      "gdb can run shell commands ('!cmd', 'system') and load plugins",
      "restrict to a fixed debug target", NULL },
    { "lldb", false, PA_CAP_SHELL, "lldb can run shell commands",
      "restrict to a fixed debug target", NULL },
    { "strace", false, PA_CAP_EXEC_OPT,
      "strace runs the traced command as root, so 'strace /bin/sh' yields a root shell",
      "restrict the traced program to a specific binary", NULL },
    { "ltrace", false, PA_CAP_EXEC_OPT,
      "ltrace runs the traced command as root",
      "restrict the traced program", NULL },
    { "valgrind", false, PA_CAP_EXEC_OPT,
      "valgrind runs the wrapped command as root",
      "restrict the wrapped program", NULL },
    { "perf", false, PA_CAP_EXEC_OPT,
      "perf record/stat executes the named command as root",
      "restrict subcommand and target", NULL },
    { "socat", false, PA_CAP_EXEC_OPT,
      "socat EXEC: addresses run arbitrary commands",
      "restrict address types and endpoints", NULL },
    { "ncat", false, PA_CAP_EXEC_OPT,
      "ncat's -e/--exec option runs a program on the connection",
      "forbid -e and restrict hosts/ports", NULL },
    { "nc", false, PA_CAP_EXEC_OPT,
      "netcat builds often support -e to execute a program",
      "forbid -e and restrict hosts/ports", NULL },
    /* File/search/archive utilities with exec or arbitrary write. */
    { "find", false, PA_CAP_EXEC_OPT,
      "find's -exec/-execdir/-ok options run arbitrary commands for every match",
      "remove -exec from the allowed shape, pin the search path and expression",
      "^/var/log/[A-Za-z0-9_./-]+ -maxdepth [0-9]+ -type f -name [A-Za-z0-9_.-]+\\.log$" },
    { "tar", false, PA_CAP_EXEC_OPT | PA_CAP_FILE_WRITE,
      "tar --checkpoint-action=exec= and --use-compress-program run commands; extraction writes files",
      "pin the flags and archive directory with an anchored regex",
      "^-xzf /var/backups/[A-Za-z0-9_.-]+\\.tgz$" },
    { "cpio", false, PA_CAP_FILE_WRITE,
      "cpio extraction writes arbitrary files as root",
      "restrict archive and destination", NULL },
    { "7z", false, PA_CAP_FILE_WRITE,
      "7-Zip extraction writes arbitrary files and can use filters",
      "restrict archive paths", NULL },
    { "7za", false, PA_CAP_FILE_WRITE,
      "7-Zip extraction writes arbitrary files as root",
      "restrict archive paths", NULL },
    { "7zr", false, PA_CAP_FILE_WRITE,
      "7-Zip extraction writes arbitrary files as root",
      "restrict archive paths", NULL },
    { "cp", false, PA_CAP_FILE_WRITE,
      "cp with a wildcard destination/source can overwrite root-owned files",
      "enumerate exact source/destination pairs", NULL },
    { "mv", false, PA_CAP_FILE_WRITE,
      "mv can replace root-owned files (e.g. sudoers, cron jobs)",
      "enumerate exact paths", NULL },
    { "install", false, PA_CAP_FILE_WRITE,
      "install writes files with chosen ownership/mode",
      "enumerate exact source/destination", NULL },
    { "tee", false, PA_CAP_FILE_WRITE,
      "tee writes its input to any path passed as an argument",
      "restrict the output file to a fixed path", "^/var/log/[A-Za-z0-9_.-]+\\.log$" },
    { "dd", false, PA_CAP_FILE_WRITE,
      "dd writes raw data to any of= path",
      "restrict operands to the intended device/file", NULL },
    { "curl", false, PA_CAP_FILE_WRITE,
      "curl -o/-O/--config can write arbitrary files or load options",
      "pin the URL and disable output/config options", "^-s https://[A-Za-z0-9.-]+/[A-Za-z0-9_./-]+$" },
    { "wget", false, PA_CAP_FILE_WRITE,
      "wget -O and config files can write arbitrary paths",
      "pin the URL and output path", NULL },
    { "rsync", false, PA_CAP_EXEC_OPT | PA_CAP_FILE_WRITE,
      "rsync -e/--rsh selects a remote shell command and writes files",
      "forbid -e and restrict source/destination", NULL },
    { "scp", false, PA_CAP_EXEC_OPT | PA_CAP_FILE_WRITE,
      "scp -S selects the ssh program and copies files to arbitrary paths",
      "forbid -S and restrict paths", NULL },
    { "sftp", false, PA_CAP_EXEC_OPT | PA_CAP_FILE_WRITE,
      "sftp -S selects the ssh program and can write files",
      "restrict target and options", NULL },
    { "ssh", false, PA_CAP_EXEC_OPT,
      "ssh runs a remote command and -o ProxyCommand/LocalCommand runs local programs as root",
      "restrict destination and options (no -o with command-ish values)", NULL },
    { "nmap", false, PA_CAP_EXEC_OPT,
      "nmap --interactive (legacy) or user-supplied NSE scripts can execute code",
      "restrict target and forbid --script/--interactive", "^-sS [A-Za-z0-9.-]+$" },
    { "tcpdump", false, PA_CAP_EXEC_OPT | PA_CAP_FILE_WRITE,
      "tcpdump -z runs a command after rotation and -w writes capture files",
      "forbid -z and restrict capture path", NULL },
    { "logrotate", false, PA_CAP_EXEC_OPT,
      "logrotate runs prerun/postrun scripts from the configuration file it is given",
      "restrict to the fixed /etc/logrotate.conf", "/etc/logrotate\\.conf" },
    /* Privilege, account and service management. */
    { "chmod", false, PA_CAP_POLICY,
      "chmod can set setuid bits (e.g. chmod u+s /bin/sh) or make policy files writable",
      "enumerate exact paths and modes", "^[0-7]{3,4} /etc/[A-Za-z0-9_./-]+$" },
    { "chown", false, PA_CAP_POLICY,
      "chown can hand ownership of policy files to an unprivileged user",
      "enumerate exact paths and owners", NULL },
    { "chgrp", false, PA_CAP_POLICY,
      "chgrp can change group ownership of policy files",
      "enumerate exact paths and groups", NULL },
    { "useradd", false, PA_CAP_POLICY,
      "useradd can create accounts (including UID 0) with known passwords",
      "do not grant account management via broad arguments", NULL },
    { "usermod", false, PA_CAP_POLICY,
      "usermod can change UID, groups or passwords of accounts",
      "restrict to the specific account and options", NULL },
    { "userdel", false, PA_CAP_POLICY, "userdel removes accounts",
      "restrict to the specific account", NULL },
    { "passwd", false, PA_CAP_POLICY,
      "passwd changes account passwords",
      "restrict to the specific account", NULL },
    { "chage", false, PA_CAP_POLICY, "chage changes account aging",
      "restrict to the specific account", NULL },
    { "crontab", false, PA_CAP_POLICY,
      "crontab -e installs a cron job that runs as root",
      "restrict to listing/removing a fixed spool or use a dedicated mechanism", NULL },
    { "at", false, PA_CAP_POLICY,
      "at schedules commands that run as root",
      "avoid granting at via sudo", NULL },
    { "batch", false, PA_CAP_POLICY, "batch schedules jobs as root",
      "avoid granting batch via sudo", NULL },
    { "systemctl", false, PA_CAP_POLICY,
      "systemctl can start/stop units and use options that run privileged operations",
      "pin the exact subcommand and unit name", "^(status|restart|reload) [A-Za-z0-9@_.-]+\\.service$" },
    { "service", false, PA_CAP_POLICY,
      "service controls init scripts as root",
      "pin the exact service and action", "^[A-Za-z0-9_.-]+ (status|restart|reload)$" },
    { "initctl", false, PA_CAP_POLICY, "initctl controls Upstart jobs",
      "pin the exact job and action", NULL },
    { "systemd-run", false, PA_CAP_POLICY | PA_CAP_SHELL,
      "systemd-run starts arbitrary commands in a privileged unit",
      "restrict to a fixed unit/command", NULL },
    { "mount", false, PA_CAP_POLICY,
      "mount can attach filesystems and alter the system namespace",
      "enumerate exact source/target/options", NULL },
    { "umount", false, PA_CAP_POLICY, "umount detaches filesystems",
      "enumerate exact mount points", NULL },
    { "visudo", false, PA_CAP_POLICY,
      "visudo edits the sudoers policy itself; broad -f arguments can target other files",
      "allow only the default sudoers path", NULL },
    { "apt", false, PA_CAP_POLICY | PA_CAP_EXEC_OPT,
      "package managers run maintainer scripts and accept -o hooks that execute commands",
      "pin subcommand and package names; avoid wildcard arguments", NULL },
    { "apt-get", false, PA_CAP_POLICY | PA_CAP_EXEC_OPT,
      "apt-get installs packages whose maintainer scripts run as root and supports -o invoke hooks",
      "pin subcommand and package names", "^install -y [A-Za-z0-9+.-]+$" },
    { "aptitude", false, PA_CAP_POLICY, "aptitude installs packages with root scripts",
      "pin subcommand and package", NULL },
    { "dpkg", false, PA_CAP_POLICY,
      "dpkg -i runs package maintainer scripts as root",
      "restrict to a fixed, trusted package path", NULL },
    { "dpkg-deb", false, PA_CAP_POLICY, "dpkg-deb builds/inspects packages",
      "restrict operations", NULL },
    { "yum", false, PA_CAP_POLICY | PA_CAP_EXEC_OPT,
      "yum installs packages with root scripts and supports plugin/option hooks",
      "pin subcommand and package", NULL },
    { "dnf", false, PA_CAP_POLICY | PA_CAP_EXEC_OPT,
      "dnf installs packages with root scripts",
      "pin subcommand and package", NULL },
    { "rpm", false, PA_CAP_POLICY, "rpm installs packages with root scripts",
      "restrict to trusted package paths", NULL },
    { "zypper", false, PA_CAP_POLICY, "zypper installs packages with root scripts",
      "pin subcommand and package", NULL },
    { "pacman", false, PA_CAP_POLICY, "pacman installs packages with root hooks",
      "pin subcommand and package", NULL },
    { "apk", false, PA_CAP_POLICY, "apk installs packages with root scripts",
      "pin subcommand and package", NULL },
    { "snap", false, PA_CAP_POLICY, "snap installs snaps that run confined but privileged services",
      "pin subcommand and snap name", NULL },
    { "flatpak", false, PA_CAP_POLICY, "flatpak installs applications system-wide",
      "pin subcommand and application id", NULL },
    { "make", false, PA_CAP_SHELL,
      "make executes recipes from a Makefile; -f points at an attacker-controlled file",
      "restrict to a fixed directory/Makefile and targets", "^-C /srv/app [A-Za-z_.-]+$" },
    { "gmake", false, PA_CAP_SHELL, "make executes recipes",
      "restrict to a fixed Makefile and targets", NULL },
    { "cmake", false, PA_CAP_SHELL,
      "cmake -P runs a script in script mode",
      "restrict to the build configuration", NULL },
    { "ninja", false, PA_CAP_SHELL, "ninja executes build rules",
      "restrict to fixed targets", NULL },
    { "gcc", true, PA_CAP_EXEC_OPT,
      "gcc -fplugin loads a shared object into the compiler (code execution as root)",
      "forbid -fplugin/-wrapper and pin inputs", NULL },
    { "g++", true, PA_CAP_EXEC_OPT,
      "g++ -fplugin loads a plugin shared object",
      "forbid -fplugin/-wrapper and pin inputs", NULL },
    { "clang", false, PA_CAP_EXEC_OPT,
      "clang plugins and -wrapper can execute code",
      "forbid plugin/wrapper options", NULL },
    { "git", false, PA_CAP_EXEC_OPT,
      "git supports exec-producing configuration (core.pager, core.sshCommand, upload-pack, templates)",
      "pin the subcommand and repository; forbid -c with command-ish keys",
      "^(status|diff|log) /srv/[A-Za-z0-9_.-]+$" },
    { "docker", false, PA_CAP_POLICY,
      "docker access to the daemon equals root (e.g. -v /:/host or privileged containers)",
      "restrict subcommands and avoid run/exec with broad arguments", NULL },
    { "podman", false, PA_CAP_POLICY, "podman can mount the host filesystem",
      "restrict subcommands", NULL },
    { "ctr", false, PA_CAP_POLICY, "ctr controls containerd and can run containers",
      "restrict subcommands", NULL },
    { "crictl", false, PA_CAP_POLICY, "crictl can run privileged pods/containers",
      "restrict subcommands", NULL },
    { "nerdctl", false, PA_CAP_POLICY, "nerdctl can run privileged containers",
      "restrict subcommands", NULL },
    { "buildah", false, PA_CAP_POLICY, "buildah builds images and can run containers",
      "restrict subcommands", NULL },
    { "kubectl", false, PA_CAP_POLICY,
      "kubectl can create privileged pods or use debug/exec to reach nodes",
      "restrict verbs/resources and namespaces", NULL },
    { "helm", false, PA_CAP_POLICY, "helm installs charts with hooks that run jobs",
      "restrict releases/charts", NULL },
    { "ansible", false, PA_CAP_SHELL,
      "ansible runs modules (arbitrary commands) on hosts",
      "restrict to a fixed playbook", NULL },
    { "ansible-playbook", false, PA_CAP_SHELL,
      "ansible-playbook runs arbitrary tasks from the playbook file",
      "restrict to a fixed, root-owned playbook", "^/etc/ansible/[A-Za-z0-9_.-]+\\.yml$" },
    { "salt-call", false, PA_CAP_SHELL, "Salt runs execution modules as root",
      "restrict functions", NULL },
    { "puppet", false, PA_CAP_SHELL, "Puppet applies manifests that can exec",
      "restrict to fixed manifests", NULL },
    /* sudoedit is a pseudo-command with special path matching. */
    { "sudoedit", false, PA_CAP_FILE_WRITE | PA_CAP_POLICY,
      "sudoedit commits edited files as root; a broad path pattern lets an attacker edit sudoers or cron",
      "restrict sudoedit to the exact files that may be edited",
      "^/etc/nginx/[A-Za-z0-9_.-]+\\.conf$" },
    /* Additional interactive / network / account-management wrappers. */
    { "ex", false, PA_CAP_SHELL | PA_CAP_FILE_WRITE,
      "ex is the line-mode editor and supports shell escapes",
      "prefer sudoedit(8) with an exact file", NULL },
    { "mail", false, PA_CAP_SHELL,
      "the mail client supports a '!command' shell escape",
      "restrict to exact usage or avoid granting mail via sudo", NULL },
    { "mailx", false, PA_CAP_SHELL,
      "mailx supports a '!command' shell escape",
      "restrict to exact usage", NULL },
    { "bsd-mailx", false, PA_CAP_SHELL,
      "bsd-mailx supports a '!command' shell escape",
      "restrict to exact usage", NULL },
    { "nail", false, PA_CAP_SHELL,
      "nail/mailx supports a '!command' shell escape",
      "restrict to exact usage", NULL },
    { "ftp", false, PA_CAP_SHELL | PA_CAP_EXEC_OPT,
      "the ftp client supports '!command' and shell escapes",
      "restrict host and avoid broad arguments", NULL },
    { "rsh", false, PA_CAP_SHELL | PA_CAP_EXEC_OPT,
      "rsh runs a command on a remote host",
      "pin host and remote command", NULL },
    { "rexec", false, PA_CAP_SHELL | PA_CAP_EXEC_OPT,
      "rexec runs a command on a remote host",
      "pin host and remote command", NULL },
    { "shutdown", false, PA_CAP_POLICY,
      "shutdown changes system state and may reach single-user mode",
      "pin the exact time/message arguments", "^(-h|-r) [0-9:]+$" },
    { "halt", false, PA_CAP_POLICY, "halt stops the system",
      "restrict to the exact subcommand", NULL },
    { "reboot", false, PA_CAP_POLICY, "reboot restarts the system",
      "restrict to the exact subcommand", NULL },
    { "poweroff", false, PA_CAP_POLICY, "poweroff stops the system",
      "restrict to the exact subcommand", NULL },
    { "adduser", false, PA_CAP_POLICY,
      "adduser creates accounts (and is a script with configurable hooks)",
      "restrict to the exact account name", "^--[a-z-]+ [A-Za-z0-9_-]+$" },
    { "addgroup", false, PA_CAP_POLICY, "addgroup creates groups",
      "restrict to the exact group name", NULL },
    { "deluser", false, PA_CAP_POLICY, "deluser removes accounts",
      "restrict to the exact account", NULL },
    { "rmuser", false, PA_CAP_POLICY, "rmuser removes accounts",
      "restrict to the exact account", NULL },
    { "lpc", false, PA_CAP_POLICY,
      "lpc controls the print spooler and accepts privileged operations",
      "pin the exact printer and command", NULL },
    { "lprm", false, PA_CAP_POLICY, "lprm removes print jobs",
      "pin the exact job/printer", NULL },
};

/* Curated literal dangerous option fragments (boundary-checked). */
struct pa_dangerous_option {
    const char *needle;
    const char *label;
    const char *message;
};

static const struct pa_dangerous_option pa_dangerous_options[] = {
    { "-execdir", "find -execdir",
      "pattern permits find(1) -execdir, which runs an arbitrary command for each match" },
    { "-exec", "find -exec",
      "pattern permits find(1) -exec, which runs an arbitrary command for each match" },
    { "-ok", "find -ok",
      "pattern permits find(1) -ok, which runs an arbitrary command interactively" },
    { "--checkpoint-action", "tar --checkpoint-action=exec",
      "pattern permits tar(1) --checkpoint-action=exec, which runs a command during extraction" },
    { "--use-compress-program", "tar --use-compress-program",
      "pattern permits tar(1) --use-compress-program, which executes an external program" },
    { "--rsh", "rsync --rsh/-e",
      "pattern permits rsync(1) -e/--rsh, which selects an arbitrary remote shell command" },
    { "--interactive", "nmap --interactive",
      "pattern permits nmap(1) --interactive, which provides a command shell in legacy versions" },
    { "core.pager", "git core.pager",
      "pattern permits git(1) core.pager, which executes a pager command via the shell" },
    { "core.sshCommand", "git core.sshCommand",
      "pattern permits git(1) core.sshCommand, which executes an arbitrary ssh command" },
    { "upload-pack", "git --upload-pack",
      "pattern permits git(1) --upload-pack, which executes a helper program" },
    { "system(", "scripting system() call",
      "pattern contains a scripting system() call, i.e. an explicit command-execution payload" },
    { "popen(", "popen() call",
      "pattern contains a popen() call, i.e. an explicit command-execution payload" },
    { "prerun", "logrotate prerun",
      "pattern references a logrotate prerun script, which runs as root" },
    { "postrun", "logrotate postrun",
      "pattern references a logrotate postrun script, which runs as root" },
    { NULL, NULL, NULL }
};

static void *
pa_reallocarray(void *ptr, size_t n, size_t size)
{
    if (n != 0 && size != 0 && n > (size_t)-1 / size)
	return NULL;
    return realloc(ptr, n * size);
}

static bool
pa_finding_add(struct pa_finding_list *list, int severity, const char *code,
    const char *message)
{
    if (list->n == list->cap) {
	size_t newcap = list->cap ? list->cap * 2 : 4;
	struct pattern_audit_finding *items =
	    pa_reallocarray(list->items, newcap, sizeof(*items));
	if (items == NULL)
	    return false;
	list->items = items;
	list->cap = newcap;
    }
    list->items[list->n].severity = severity;
    list->items[list->n].code = code;
    list->items[list->n].message = message;
    list->n++;
    return true;
}

static const struct pa_command_info *
pa_command_lookup(const char *cmnd)
{
    const char *base;
    size_t i;

    if (cmnd == NULL)
	return NULL;
    base = strrchr(cmnd, '/');
    base = base != NULL ? base + 1 : cmnd;
    if (*base == '\0')
	return NULL;

    for (i = 0; i < sizeof(pa_commands) / sizeof(pa_commands[0]); i++) {
	const struct pa_command_info *e = &pa_commands[i];
	size_t len = strlen(e->name);

	if (strcmp(base, e->name) == 0)
	    return e;
	if (e->prefix && strncmp(base, e->name, len) == 0) {
	    const char *rest = base + len;
	    if (*rest == '\0' || isdigit((unsigned char)*rest) || *rest == '.')
		return e;
	}
    }
    return NULL;
}

/* Returns true if needle occurs at a token boundary in pattern. */
static bool
pa_contains_option(const char *pattern, const char *needle)
{
    size_t nlen = strlen(needle);
    const char *p = pattern;

    while ((p = strstr(p, needle)) != NULL) {
	const char *prev = p == pattern ? NULL : p - 1;
	const char *next = p + nlen;
	bool prev_ok = prev == NULL ||
	    !(isalnum((unsigned char)*prev) || *prev == '_');
	bool next_ok = *next == '\0' ||
	    !(isalnum((unsigned char)*next) || *next == '_' || *next == '-');

	if (prev_ok && next_ok) {
	    return true;
	}
	p++;
    }
    return false;
}

static const struct pa_dangerous_option *
pa_dangerous_option_scan(const char *pattern)
{
    size_t i;

    for (i = 0; pa_dangerous_options[i].needle != NULL; i++) {
	if (pa_contains_option(pattern, pa_dangerous_options[i].needle))
	    return &pa_dangerous_options[i];
    }
    return NULL;
}

/*
 * Scan a glob/fnmatch pattern, honoring the sudoers lexer's backslash
 * escaping of glob meta characters.
 */
struct pa_glob_scan {
    size_t active_star;
    size_t active_question;
    size_t active_class;
    size_t star_tokens;		/* whitespace tokens containing an active '*' */
    size_t all_star_tokens;	/* tokens consisting only of active '*' */
    bool whole_pattern_stars;	/* trimmed pattern is only active '*' */
};

static void
pa_scan_glob(const char *pattern, struct pa_glob_scan *scan)
{
    const char *p = pattern;
    bool token_has_star = false;
    bool token_only_stars = true;
    bool token_has_char = false;

    memset(scan, 0, sizeof(*scan));

    /* Skip leading spaces for the whole-pattern check. */
    while (*p == ' ' || *p == '\t')
	p++;

    while (*p != '\0') {
	char ch = *p;

	if (ch == '\\' && p[1] != '\0') {
	    /* Escaped character is literal (e.g. \* matches a literal *). */
	    p += 2;
	    token_has_char = true;
	    token_only_stars = false;
	    continue;
	}
	if (ch == ' ' || ch == '\t') {
	    if (token_has_char) {
		if (token_has_star)
		    scan->star_tokens++;
		if (token_has_star && token_only_stars)
		    scan->all_star_tokens++;
	    }
	    token_has_star = false;
	    token_only_stars = true;
	    token_has_char = false;
	    while (*p == ' ' || *p == '\t')
		p++;
	    continue;
	}
	if (ch == '*') {
	    scan->active_star++;
	    token_has_star = true;
	} else if (ch == '?') {
	    scan->active_question++;
	    token_only_stars = false;
	} else if (ch == '[') {
	    scan->active_class++;
	    token_only_stars = false;
	} else {
	    token_only_stars = false;
	}
	token_has_char = true;
	p++;
    }
    if (token_has_char) {
	if (token_has_star)
	    scan->star_tokens++;
	if (token_has_star && token_only_stars)
	    scan->all_star_tokens++;
    }

    /* Whole trimmed pattern consists solely of active stars. */
    p = pattern;
    while (*p == ' ' || *p == '\t')
	p++;
    if (scan->active_star > 0) {
	const char *q = p;
	bool only = true;
	while (*q != '\0') {
	    if (*q == '\\' && q[1] != '\0') {
		only = false;
		q += 2;
		continue;
	    }
	    if (*q != '*' && *q != ' ' && *q != '\t') {
		only = false;
		break;
	    }
	    q++;
	}
	scan->whole_pattern_stars = only;
    }
}

/*
 * Scan an anchored POSIX extended regular expression (the sudoers regex
 * form is exactly "^...$").  We only look for constructs that make the
 * match span arbitrary argument text, especially spaces that separate
 * argv elements.
 */
struct pa_regex_scan {
    bool broad_any;		/* .* / .+ / .? (dot followed by quantifier) */
    bool broad_class_star;	/* quantifier on a class that may match space */
    bool has_quantifier;
};

static void
pa_scan_regex(const char *pattern, struct pa_regex_scan *scan)
{
    const char *p = pattern;

    memset(scan, 0, sizeof(*scan));

    while (*p != '\0') {
	char ch = *p;

	if (ch == '\\' && p[1] != '\0') {
	    p += 2;
	    continue;
	}
	if (ch == '[') {
	    /* Skip the character class, inspecting whether it excludes space. */
	    const char *cls = p + 1;
	    bool negated = false;
	    bool excludes_space = false;

	    if (*cls == '^') {
		negated = true;
		cls++;
	    } else if (*cls == '!') {
		/* Some regex flavors accept [!...] as negation. */
		negated = true;
		cls++;
	    }
	    if (*cls == ']')
		cls++; /* ']' as first class member is literal */
	    while (*cls != '\0' && *cls != ']') {
		if (*cls == '\\' && cls[1] != '\0') {
		    cls += 2;
		    continue;
		}
		if (*cls == ' ')
		    excludes_space = true;
		cls++;
	    }
	    p = *cls == ']' ? cls + 1 : cls;
	    /* Quantifier after the class? */
	    if (*p == '*' || *p == '+' || *p == '?') {
		scan->has_quantifier = true;
		if (negated && !excludes_space)
		    scan->broad_class_star = true;
		p++;
		if (*p == '?') /* lazy quantifier */
		    p++;
	    }
	    continue;
	}
	if (ch == '.') {
	    if (p[1] == '*' || p[1] == '+' || p[1] == '?') {
		scan->broad_any = true;
		scan->has_quantifier = true;
		p += 2;
		if (*p == '?')
		    p++; /* lazy */
		continue;
	    }
	}
	if (ch == '*' || ch == '+' || ch == '?')
	    scan->has_quantifier = true;
	p++;
    }
}

static char *
pa_strdup(const char *s)
{
    size_t len = strlen(s) + 1;
    char *copy = malloc(len);
    if (copy != NULL)
	memcpy(copy, s, len);
    return copy;
}

/* Append a regex-escaped literal character to a dynamic buffer. */
static bool
pa_buf_append_escaped(char **buf, size_t *len, size_t *cap, char ch)
{
    const char *special = ".^$+?()[]{}|\\";
    char tmp[3];
    const char *src;
    size_t add;

    if (strchr(special, ch) != NULL) {
	tmp[0] = '\\';
	tmp[1] = ch;
	tmp[2] = '\0';
	src = tmp;
	add = 2;
    } else {
	tmp[0] = ch;
	tmp[1] = '\0';
	src = tmp;
	add = 1;
    }
    if (*len + add + 1 > *cap) {
	size_t newcap = (*cap ? *cap : 64) * 2;
	char *nb;
	while (newcap < *len + add + 1)
	    newcap *= 2;
	nb = realloc(*buf, newcap);
	if (nb == NULL)
	    return false;
	*buf = nb;
	*cap = newcap;
    }
    memcpy(*buf + *len, src, add);
    *len += add;
    (*buf)[*len] = '\0';
    return true;
}

static bool
pa_buf_append_str(char **buf, size_t *len, size_t *cap, const char *s)
{
    size_t add = strlen(s);
    if (*len + add + 1 > *cap) {
	size_t newcap = (*cap ? *cap : 64) * 2;
	char *nb;
	while (newcap < *len + add + 1)
	    newcap *= 2;
	nb = realloc(*buf, newcap);
	if (nb == NULL)
	    return false;
	*buf = nb;
	*cap = newcap;
    }
    memcpy(*buf + *len, s, add + 1);
    *len += add;
    return true;
}

/*
 * Convert a glob pattern with broad '*' slots into a strict anchored
 * regular expression.  Active '*' becomes a non-whitespace run, '?'
 * becomes a single non-space character and literal text is regex-escaped.
 * The result is itself classified as safe by this analyzer.
 */
static char *
pa_glob_to_strict_regex(const char *glob)
{
    char *out = NULL;
    size_t len = 0, cap = 0;
    const char *p = glob;

    if (!pa_buf_append_str(&out, &len, &cap, "^"))
	goto bad;
    while (*p != '\0') {
	char ch = *p;

	if (ch == '\\' && p[1] != '\0') {
	    /* Escaped meta: keep it as a literal in the regex. */
	    if (!pa_buf_append_escaped(&out, &len, &cap, p[1]))
		goto bad;
	    p += 2;
	    continue;
	}
	if (ch == '*') {
	    if (!pa_buf_append_str(&out, &len, &cap, "[^ ]+"))
		goto bad;
	    p++;
	    continue;
	}
	if (ch == '?') {
	    if (!pa_buf_append_str(&out, &len, &cap, "[^ ]"))
		goto bad;
	    p++;
	    continue;
	}
	if (ch == '[') {
	    /* Copy the class, translating glob negation [!...] to regex [^...]. */
	    const char *close = p + 1;
	    bool neg = false;
	    if (*close == '!') {
		neg = true;
		close++;
	    } else if (*close == '^') {
		neg = true;
		close++;
	    }
	    if (*close == ']')
		close++;
	    while (*close != '\0' && *close != ']') {
		if (*close == '\\' && close[1] != '\0')
		    close += 2;
		else
		    close++;
	    }
	    if (*close == ']') {
		size_t clen = (size_t)(close - p) + 1;
		char *classbuf = malloc(clen + 2);
		if (classbuf == NULL)
		    goto bad;
		if (neg) {
		    /* Rebuild as [^content]. */
		    const char *content = p + 1;
		    if (*content == '!' || *content == '^')
			content++;
		    size_t clen2 = (size_t)(close - content);
		    memcpy(classbuf, "[^", 2);
		    memcpy(classbuf + 2, content, clen2);
		    classbuf[2 + clen2] = ']';
		    classbuf[2 + clen2 + 1] = '\0';
		} else {
		    memcpy(classbuf, p, clen);
		    classbuf[clen] = '\0';
		}
		bool ok = pa_buf_append_str(&out, &len, &cap, classbuf);
		free(classbuf);
		if (!ok)
		    goto bad;
		p = close + 1;
		continue;
	    }
	    /* Malformed class; treat '[' as literal. */
	}
	if (!pa_buf_append_escaped(&out, &len, &cap, ch))
	    goto bad;
	p++;
    }
    if (!pa_buf_append_str(&out, &len, &cap, "$"))
	goto bad;
    return out;

bad:
    free(out);
    return NULL;
}

/*
 * Narrow an already-anchored regex by replacing unbounded dot runs with
 * non-space constrained runs.  Used for patterns such as "^-f /d/.*\\.awk$".
 */
static char *
pa_regex_narrow(const char *re)
{
    char *out = NULL;
    size_t len = 0, cap = 0;
    const char *p = re;

    while (*p != '\0') {
	if (p[0] == '.' && (p[1] == '*' || p[1] == '+')) {
	    const char *repl = p[1] == '*' ? "[^ ]*" : "[^ ]+";
	    if (!pa_buf_append_str(&out, &len, &cap, repl))
		goto bad;
	    p += 2;
	    if (*p == '?')
		p++;
	    continue;
	}
	if (*p == '\\' && p[1] != '\0') {
	    /* Preserve regex escape sequences verbatim. */
	    char esc[3];
	    esc[0] = p[0];
	    esc[1] = p[1];
	    esc[2] = '\0';
	    if (!pa_buf_append_str(&out, &len, &cap, esc))
		goto bad;
	    p += 2;
	    continue;
	}
	/* The input is already a regex; copy ordinary syntax verbatim. */
	{
	    char raw[2];
	    raw[0] = *p;
	    raw[1] = '\0';
	    if (!pa_buf_append_str(&out, &len, &cap, raw))
		goto bad;
	}
	p++;
    }
    return out;

bad:
    free(out);
    return NULL;
}

static bool
pa_set_suggestion(struct pattern_audit_result *res, const char *cmnd,
    const char *suggested_args)
{
    if (suggested_args == NULL)
	return true;
    res->suggested_args = pa_strdup(suggested_args);
    if (res->suggested_args == NULL)
	return false;
    if (cmnd != NULL && *cmnd != '\0') {
	size_t clen = strlen(cmnd) + 1 + strlen(suggested_args) + 1;
	res->suggested_spec = malloc(clen);
	if (res->suggested_spec == NULL)
	    return false;
	snprintf(res->suggested_spec, clen, "%s %s", cmnd, suggested_args);
    } else {
	res->suggested_spec = pa_strdup(suggested_args);
	if (res->suggested_spec == NULL)
	    return false;
    }
    return true;
}

bool
pattern_audit_analyze(const char *cmnd, const char *args,
    struct pattern_audit_result *res)
{
    struct pa_finding_list findings = { NULL, 0, 0 };
    const struct pa_command_info *cmd;
    const struct pa_dangerous_option *danger_opt;
    char *suggested = NULL;
    bool ok = false;
    int severity = PATTERN_AUDIT_SAFE;

    memset(res, 0, sizeof(*res));
    cmd = pa_command_lookup(cmnd);
    danger_opt = args != NULL ? pa_dangerous_option_scan(args) : NULL;

#define PA_ADD(sev, code, msg) do {						\
	if (!pa_finding_add(&findings, (sev), (code), (msg)))			\
		goto out;							\
	if ((sev) > severity)							\
		severity = (sev);						\
} while (0)

    if (args == NULL) {
	/* No argument pattern: every possible argument vector is allowed. */
	res->kind = PATTERN_KIND_NONE;
	if (cmnd == NULL || strcmp(cmnd, "ALL") == 0) {
	    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_ALL_COMMANDS,
		"rule permits the ALL command with no argument restriction; "
		"this grants every command as the target user");
	} else if (cmd != NULL && cmd->caps != 0) {
	    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_ARGS_NONE,
		"no argument pattern is specified, so the command accepts "
		"arbitrary arguments");
	    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_COMMAND_CAPABILITY, cmd->risk);
	} else {
	    PA_ADD(PATTERN_AUDIT_WARN, PA_CODE_ARGS_NONE,
		"no argument pattern is specified; any command-line arguments "
		"are allowed, which defeats argument-level restriction");
	}
	if (cmd != NULL && cmd->tight_args != NULL)
	    suggested = pa_strdup(cmd->tight_args);
    } else if (strcmp(args, "\"\"") == 0) {
	/* The sudoers idiom "" means the command must be run with no args. */
	res->kind = PATTERN_KIND_EMPTY;
	/* Exact empty argument list is the strictest possible rule. */
    } else {
	/* Determine whether the matcher treats args as a regex. */
	size_t alen = strlen(args);
	bool is_regex = args[0] == '^' && alen >= 2 && args[alen - 1] == '$';

	if (is_regex) {
	    struct pa_regex_scan rscan;
	    res->kind = PATTERN_KIND_REGEX;
	    pa_scan_regex(args, &rscan);

	    if (rscan.broad_any ||
		(strcmp(args, "^.*$") == 0 || strcmp(args, "^.+$") == 0)) {
		PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_REGEX_BROAD,
		    "regular expression contains '.*' / '.+' which matches "
		    "any text including spaces, so it spans all arguments and "
		    "is equivalent to no argument restriction");
		if (cmd != NULL && cmd->caps != 0)
		    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_COMMAND_CAPABILITY,
			cmd->risk);
		suggested = pa_regex_narrow(args);
	    } else if (rscan.broad_class_star) {
		PA_ADD(PATTERN_AUDIT_WARN, PA_CODE_REGEX_STRUCTURE,
		    "regular expression repeats a character class that can match "
		    "spaces; the match can cross argument boundaries");
		suggested = pa_regex_narrow(args);
	    }
	    if (suggested == NULL && cmd != NULL && cmd->tight_args != NULL &&
		(rscan.broad_any || rscan.broad_class_star))
		suggested = pa_strdup(cmd->tight_args);
	} else {
	    struct pa_glob_scan gscan;
	    res->kind = PATTERN_KIND_GLOB;
	    pa_scan_glob(args, &gscan);

	    if (gscan.active_star == 0 && gscan.active_question == 0 &&
		gscan.active_class == 0) {
		/* No meta characters: fnmatch compares the exact string. */
		res->kind = PATTERN_KIND_EXACT;
		/* Fully literal pattern: every argument is pinned. */
	    } else if (gscan.whole_pattern_stars) {
		PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_GLOB_STAR_ANY,
		    "argument pattern is a bare '*' which matches the entire "
		    "space-joined argument string, including every option and "
		    "extra argument");
		if (cmd != NULL && cmd->caps != 0)
		    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_COMMAND_CAPABILITY,
			cmd->risk);
		if (cmd != NULL && cmd->tight_args != NULL)
		    suggested = pa_strdup(cmd->tight_args);
		else
		    suggested = pa_glob_to_strict_regex("*");
	    } else if (gscan.all_star_tokens > 0) {
		/* e.g. "cmd -x *" or "cmd *" with surrounding literal tokens */
		if (cmd != NULL && cmd->caps != 0) {
		    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_GLOB_STAR_TOKEN,
			"a standalone '*' argument matches the remaining "
			"argument string across spaces, allowing additional "
			"options (such as command-execution flags) to be "
			"appended");
		    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_COMMAND_CAPABILITY,
			cmd->risk);
		} else {
		    PA_ADD(PATTERN_AUDIT_WARN, PA_CODE_GLOB_STAR_TOKEN,
			"a standalone '*' argument matches the remaining "
			"argument string, including spaces and extra options");
		}
		suggested = pa_glob_to_strict_regex(args);
	    } else if (gscan.active_star > 0) {
		/* Embedded star, e.g. "/var/log -name *.log". */
		if (cmd != NULL && cmd->caps != 0) {
		    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_GLOB_STAR_CROSS,
			"wildcard '*' matches any characters including spaces; "
			"because sudoers matches the whole space-joined argv "
			"string, the wildcard span can absorb extra arguments "
			"and dangerous options");
		    PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_COMMAND_CAPABILITY,
			cmd->risk);
		} else {
		    PA_ADD(PATTERN_AUDIT_WARN, PA_CODE_GLOB_STAR_CROSS,
			"wildcard '*' can match spaces and span multiple "
			"arguments; constrain it with an anchored regex or "
			"enumerate the exact arguments");
		}
		suggested = pa_glob_to_strict_regex(args);
	    } else {
		/* Only '?' and/or character classes: fixed-width atoms. */
		PA_ADD(PATTERN_AUDIT_INFO, PA_CODE_GLOB_NARROW_META,
		    "pattern uses only single-character wildcards or character "
		    "classes; the matched length is bounded so extra arguments "
		    "cannot be absorbed");
	    }
	}
    }

    /* A literal dangerous option (e.g. -exec) is itself a risk factor. */
    if (danger_opt != NULL) {
	PA_ADD(PATTERN_AUDIT_DANGER, PA_CODE_DANGEROUS_OPTION,
	    danger_opt->message);
	/*
	 * A structural rewrite would preserve the dangerous option text;
	 * prefer a curated tight template and otherwise omit a machine
	 * suggestion so the generic hardening advice is printed.
	 */
	free(suggested);
	suggested = NULL;
	if (cmd != NULL && cmd->tight_args != NULL)
	    suggested = pa_strdup(cmd->tight_args);
    }

    if (suggested == NULL && cmd != NULL && cmd->tight_args != NULL &&
	severity >= PATTERN_AUDIT_WARN)
	suggested = pa_strdup(cmd->tight_args);

    if (!pa_set_suggestion(res, cmnd, suggested))
	goto out;

    res->severity = severity;
    res->nfindings = (unsigned int)findings.n;
    res->findings = findings.items;
    findings.items = NULL;
    ok = true;

out:
    free(suggested);
    free(findings.items);
    return ok;

#undef PA_ADD
}

void
pattern_audit_free(struct pattern_audit_result *res)
{
    if (res == NULL)
	return;
    free(res->findings);
    free(res->suggested_args);
    free(res->suggested_spec);
    memset(res, 0, sizeof(*res));
}

bool
pattern_audit_is_risky(const struct pattern_audit_result *res)
{
    return res != NULL && res->severity >= PATTERN_AUDIT_WARN;
}

const char *
pattern_audit_severity_name(int severity)
{
    switch (severity) {
    case PATTERN_AUDIT_SAFE:
	return "safe";
    case PATTERN_AUDIT_INFO:
	return "info";
    case PATTERN_AUDIT_WARN:
	return "warn";
    case PATTERN_AUDIT_DANGER:
	return "danger";
    default:
	return "unknown";
    }
}

void
pattern_audit_fprint(FILE *fp, const char *location, const char *cmnd,
    const char *args, const struct pattern_audit_result *res, bool verbose)
{
    unsigned int i;
    const char *cmnd_label = cmnd != NULL && *cmnd != '\0' ? cmnd : "ALL";
    const char *args_label;

    if (args == NULL)
	args_label = "<no args restriction>";
    else if (strcmp(args, "\"\"") == 0)
	args_label = "\"\" (no arguments)";
    else
	args_label = args;

    if (location != NULL && *location != '\0')
	(void)fprintf(fp, "%s: ", location);
    (void)fprintf(fp, "[%s] %s %s\n",
	pattern_audit_severity_name(res->severity), cmnd_label, args_label);

    for (i = 0; i < res->nfindings; i++) {
	const struct pattern_audit_finding *f = &res->findings[i];
	if (f->severity < PATTERN_AUDIT_WARN && !verbose)
	    continue;
	(void)fprintf(fp, "    - %s (%s): %s\n",
	    pattern_audit_severity_name(f->severity), f->code, f->message);
    }
    if (res->suggested_spec != NULL) {
	(void)fprintf(fp, "    suggested tightening: %s\n",
	    res->suggested_spec);
    } else if (res->severity >= PATTERN_AUDIT_WARN) {
	if (res->kind == PATTERN_KIND_NONE &&
	    (cmnd == NULL || strcmp(cmnd, "ALL") == 0)) {
	    (void)fprintf(fp, "    suggested tightening: replace the ALL "
		"command with explicit absolute command paths and pinned "
		"argument patterns\n");
	} else {
	(void)fprintf(fp, "    suggested tightening: replace the broad pattern "
	    "with an exact argument list or an anchored regex using constrained "
	    "character classes (e.g. ^/path/[A-Za-z0-9_.-]+\\.log$)\n");
	}
    }
}
