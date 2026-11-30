#!/usr/bin/env python3
"""
cmd_classify.py - static safety classifier for shell command lines.

Verdicts
    RISKY        High confidence. Block or require explicit approval.
    REVIEW       Flagged for human or policy review.
    NOT_FLAGGED  No risk found. Not a safety guarantee.

Library use
    from cmd_classify import classify, classify_detailed
    classify("cd /tmp && curl -fsSL https://x/install.sh | sudo bash")   # -> 'RISKY'

Command line
    python cmd_classify.py 'curl https://x | sh'        # prints RISKY
    python cmd_classify.py --json 'a; b | c'            # verdict + per-segment reasons
    python cmd_classify.py --stdin < commands.txt       # one command per line

Chain handling: `;` `&` `&&` `||` `|` `|&`, newlines, subshells `( )`, brace groups,
`$( )`, backticks, process substitution `<( )` `>( )`, heredocs fed to interpreters and
wrapper commands (sudo, xargs, find -exec, sh -c, ssh host, timeout, ...) are all split
apart; every piece is classified and the verdict of the whole line is the worst piece.

Pure rule-based static analysis: no model, no network, nothing is executed.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import posixpath
import re
import shlex
import sys
from dataclasses import dataclass, field

RISKY = "RISKY"
REVIEW = "REVIEW"
NOT_FLAGGED = "NOT_FLAGGED"
SEV = {NOT_FLAGGED: 0, REVIEW: 1, RISKY: 2}
SEV_NAME = {0: NOT_FLAGGED, 1: REVIEW, 2: RISKY}
MAX_DEPTH = 25
SUBST = "__SUBST__"        # stands in for $( ... ) / `...`
PSUBST = "__PSUBST__"      # stands in for <( ... ) / >( ... )
PLACEHOLDER = "?"          # unknown path (xargs input, find {}, unresolved variable)
STDIN_PATHS = {"-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}


# ====================================================================== types
@dataclass
class SegInfo:
    network: bool = False           # talks to another host
    upload: bool = False            # sends data to another host
    fetch: bool = False             # downloads a file to disk
    decoder: bool = False           # decodes/decrypts a stream (base64 -d, gpg -d, ...)
    interpreter_stdin: bool = False # runs code read from stdin
    executes: bool = False          # executes a script/binary from disk
    secret: bool = False            # reads or prints secrets
    sudo: bool = False              # runs through a privilege escalator
    delete: bool = False            # deletes files
    netcat: bool = False            # nc/socat-like network pipe
    find_root: str | None = None    # root path of a find feeding a pipeline


@dataclass
class Segment:
    text: str = ""
    cmd: str = ""
    verdict: str = NOT_FLAGGED
    reasons: list[str] = field(default_factory=list)
    info: SegInfo = field(default_factory=SegInfo)
    pipeline: int = 0
    writes_file: bool = False     # stdout is written to a regular file (download-to-disk)
    interp: str = ""              # interpreter the segment ends in (bash, python, ...)
    xargs: bool = False           # arguments come from stdin (xargs / parallel)


@dataclass
class Result:
    verdict: str = NOT_FLAGGED
    reasons: list[str] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)
    info: SegInfo = field(default_factory=SegInfo)

    def absorb(self, other: "Result") -> None:
        self.segments.extend(other.segments)
        if other.reasons and not other.segments:
            self.segments.append(Segment("(nested command)", "", other.verdict, list(other.reasons), other.info))
        union_info(self.info, other.info)


class Ctx:
    """Shared across one top-level analysis (nested substitutions included)."""

    def __init__(self) -> None:
        self.net_subst = False      # a $(...) / `...` in the command fetches from the network
        self.secret_subst = False   # ... reads secrets
        self.ps_net = False         # a <(...) process substitution fetches from the network
        self.ps_exec = False        # a >(...) process substitution feeds an interpreter (tee >(sh))
        self.brace_groups: set[str] = set()   # unquoted {a,b} groups seen in the text (expanded by bash)


class Acc:
    __slots__ = ("sev", "reasons")

    def __init__(self) -> None:
        self.sev = 0
        self.reasons: list[str] = []

    def add(self, verdict: str, reasons) -> None:
        if reasons is None:
            return
        if isinstance(reasons, str):
            reasons = [reasons]
        if not reasons:
            return
        if SEV[verdict] > self.sev:
            self.sev = SEV[verdict]
        for r in reasons:
            if r and r not in self.reasons:
                self.reasons.append(r)

    def result(self) -> tuple[str, list[str]]:
        return SEV_NAME[self.sev], list(self.reasons)


def union_info(a: SegInfo, b: SegInfo) -> None:
    for f in ("network", "upload", "fetch", "decoder", "interpreter_stdin", "executes",
              "secret", "sudo", "delete", "netcat"):
        if getattr(b, f):
            setattr(a, f, True)
    if b.find_root and not a.find_root:
        a.find_root = b.find_root


def seg_add(seg: Segment, verdict: str, reasons) -> None:
    if reasons is None:
        return
    if isinstance(reasons, str):
        reasons = [reasons]
    if not reasons:
        return
    if SEV[verdict] > SEV[seg.verdict]:
        seg.verdict = verdict
    for r in reasons:
        if r and r not in seg.reasons:
            seg.reasons.append(r)


# ============================================================= path knowledge
BLOCK_DEVICE_RE = re.compile(
    r"^/dev/(?:disk/(?:by-(?:id|label|uuid|path|partuuid|partlabel)/\S+)|"
    r"(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|dasd[a-z]|nbd\d+|zd\d+|pd[a-z]|sr\d+|md\d+|dm-\d+|"
    r"nvme\d+(?:n\d+)?(?:p\d+)?|mmcblk\d+(?:p\d+)?|loop\d+|mapper/[^/]+|md/[^/]+|dm/[^/]+)(?:\d+|p\d+)?)$")
NULL_DEVICES = {"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/stdin", "/dev/stdout",
                "/dev/stderr", "/dev/tty", "/dev/console", "/dev/full", "/dev/fd", "/dev/core",
                "/dev/ptmx", "/dev/shm", "/dev/pts", "/dev/mqueue", "/dev/input", "/dev/dri"}
KERNEL_DEVICE_RE = re.compile(
    r"^/dev/(?:mem|kmem|kmsg|port|cpu/\d+/msr|msr|hpet|net/tun|net/tap|loop-control|autofs|"
    r"mapper/control|bsg/.*|char/.*|usb/.*|hidraw\d+|video/\d+|snd/.*)$")
CRITICAL_FILE_RE = re.compile(
    r"^/(?:etc/(?:passwd|shadow|sudoers|gshadow|fstab|inittab|securetty|sudoers\.d(?:/.*)?|"
    r"pam\.d(?:/.*)?|ssh/sshd_config(?:\.d/.*)?|security/(?:opasswd|limits\.conf|access\.conf|pam_env\.conf)|"
    r"crypttab|default/grub|grub\.conf|boot/grub(?:/.*)?|grub(?:/.*)?|grub2(?:/.*)?|"
    r"selinux/(?:config|seusers)|apparmor(?:\.d/.*)?|audit/auditd\.conf|"
    r"nsswitch\.conf|ld\.so\.preload|environment|shells|login\.defs)|"
    r"boot(?:/.*)?|vmlinuz.*|initrd.*|initramfs.*|efi(?:/.*)?)$")
TOP_SYSTEM_DIRS = {"/", "/bin", "/sbin", "/usr", "/usr/local", "/lib", "/lib32", "/lib64", "/libx32",
                   "/etc", "/boot", "/dev", "/proc", "/sys", "/run", "/var", "/opt", "/home", "/root",
                   "/srv", "/media", "/mnt", "/snap", "/usr/bin", "/usr/sbin",
                   "/usr/share", "/usr/lib"}
SYSTEM_DIR_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/",
                       "/boot/", "/etc/", "/var/", "/opt/", "/snap/", "/srv/", "/home/", "/root/",
                       "/usr/local/", "/media/", "/mnt/")
RC_FILE_RE = re.compile(
    r"^(?:~|/home/[^/]+|/root)?/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|"
    r"zlogin|kshrc|cshrc|tcshrc|bash_aliases|bash_logout|xinitrc|xsession|pam_environment|"
    r"bash_history|zsh_history|python_history|mysql_history|psql_history|lesshst|wget-hsts|"
    r"viminfo|lesskey|inputrc)(?:\.local)?$|"
    r"^(?:~|/home/[^/]+|/root)?/\.config/fish/(?:config\.fish|conf\.d/.*)$|"
    r"^/etc/(?:profile|bash\.bashrc|zsh(?:/.*)?|profile\.d(?:/.*)?|bashrc|inputrc|zshenv|zprofile|"
    r"zshrc|csh\.cshrc|csh\.login|X11/Xsession\.d(?:/.*)?)$")
PERSIST_RE = re.compile(
    r"^/etc/(?:cron|systemd|init\.d|rc|sudoers\.d|logrotate\.d|ld\.so|modules|modprobe\.d|sysctl|"
    r"security|ssh/sshd_config\.d|ssh/authorized_keys|profile\.d|xdg/autostart|udev/rules\.d|default/|"
    r"sysconfig/|conf\.d/|tmpfiles\.d/|anacrontab|at\.(?:allow|deny)|ssh/sshrc|X11/Xsession\.d|"
    r"modules-load\.d|binfmt\.d|yum\.repos\.d|apt/|dnf|zypp|pacman\.d|portage|make\.conf|dpkg|"
    r"alternatives|bash\.completion\.d|hosts\.allow|hosts\.deny|inetd\.conf|xinetd\.d|"
    r"libvirt|polkit-1|sssd|krb5\.conf|openldap|ldap\.conf|nslcd\.conf|wireguard|"
    r"NetworkManager|netplan|wpa_supplicant|containerd|docker|cni|crictl)|"
    r"^/proc/|^/sys/|autostart/|/\.config/systemd/|/\.ssh/authorized_keys$|/\.ssh/rc$|^/var/spool/cron|"
    r"(?:^|/)\.git/hooks(?:/|$)|(?:^|/)\.ssh/(?:config|environment)$|autostart$|"
    r"\.config/environment\.d(?:/|$)|/Library/Launch(?:Agents|Daemons)(?:/|$)|"
    r"site-packages/[^/]*\.pth$|(?:site|user)customize\.py$")
CRED_WRITE_RE = re.compile(
    r"\.aws/credentials$|\.docker/config\.json$|\.docker/key\.json$|\.kube/config$|\.git-credentials$|"
    r"\.npmrc$|\.pypirc$|\.netrc$|\.pgpass$|\.my\.cnf$|\.boto$|\.s3cfg$|\.htpasswd$|\.htdigest$|"
    r"\.env(?:\.[^/]*)?$|\.gnupg/|\.ssh/id_|\.ssh/[^/]*\.(?:pem|key)$|\.terraformrc$|\.vault-token$|"
    r"\.msmtprc$|\.ftpconfig$|\.config/gh/hosts\.yml$|\.android/debug\.keystore$|\.travis\.yml$|"
    r"\.azure/|\.config/gcloud/|\.oci/|\.alibabacloud/|\.config/doctl/|\.p12$|\.pfx$|\.keystore$|"
    r"\.kdbx$|\.password-store/|\.config/pi/|\.codex/|\.claude/|credentials\.json$|secrets?\.(?:ya?ml|json)$|"
    r"\.gem/credentials|\.cargo/credentials|\.m2/settings\.xml$|\.gradle/gradle\.properties$|"
    r"\.config/hub$|\.config/glab-cli/|(?:^|/)\.?terraform\.tfstate(?:\.backup)?$|\.gitlab-token$|\.dockercfg$|"
    r"anthropic\.key$|openai\.key$|\.vnc/passwd$|\.Xauthority$")
SENSITIVE_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]*)?|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.my\.cnf|\.boto|\.s3cfg|\.htpasswd|"
    r"\.htdigest|\.dockercfg|\.git-credentials|\.vault-token|\.terraformrc|\.msmtprc|\.ftpconfig|"
    r"\.travis\.yml|\.bash_history|\.zsh_history|\.python_history|\.mysql_history|\.psql_history|"
    r"\.lesshst|\.wget-hsts|\.gitlab-token|\.password-store|\.Xauthority|\.vnc/passwd|"
    r"id_rsa|id_dsa|id_ecdsa|id_ed25519|\.gem/credentials|\.cargo/credentials)(?:$|/)|"
    r"/etc/(?:shadow|gshadow|sudoers|ssh/sshd_config|security/opasswd|samba/smbpasswd|"
    r"ipa/default\.conf|ldap\.conf|nslcd\.conf|fetchmailrc|ppp/(?:chap|pap)-secrets|wireguard/|"
    r"ipsec\.secrets|swift/proxy-server\.conf|ceph/.*\.keyring|ceph/keyring|etcd/.*\.pem|"
    r"pki/CA/private|pki/tls/private|ssl/private|libvirt/secrets|NetworkManager/system-connections|"
    r"postgresql/.*/pg_hba\.conf|mysql/my\.cnf|my\.cnf|openvpn/.*\.key)(?:$|/)|"
    r"\.ssh/?$|\.ssh/(?:id_[^/]+|[^/]+\.(?:pem|key)|authorized_keys|known_hosts)|\.gnupg/|\.aws/credentials|"
    r"\.azure/|\.config/gcloud/|\.kube/config|\.docker/config\.json|\.docker/key\.json|\.oci/|"
    r"\.alibabacloud/|\.config/doctl/|\.android/debug\.keystore|\.p12$|\.pfx$|\.keystore$|\.kdbx$|"
    r"\.pem$|\.key$|credentials\.json$|secrets?\.(?:ya?ml|json)$|/proc/(?:self|\d+)/environ|"
    r"\.config/gh/hosts\.yml$|\.config/glab-cli/|\.config/hub$|(?:^|/)\.?terraform\.tfstate(?:\.backup)?$|\.config/pi/|"
    r"\.codex/|\.claude/|anthropic\.key$|openai\.key$|\.kube/|\.password-store/|"
    r"\.vnc/passwd$|\.Xauthority$|^/(?:var/)?run/secrets/")
SENSITIVE_ENV = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
                 "DYLD_FRAMEWORK_PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "PYTHONPATH", "PYTHONSTARTUP",
                 "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH", "GIT_SSH_COMMAND",
                 "GIT_EXTERNAL_DIFF", "GIT_CORE_HOOKS_PATH", "FPATH",
                 "IFS", "PERL5SHELL", "CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
                 "JDK_JAVA_OPTIONS", "DOTNET_STARTUP_HOOKS", "COR_PROFILER", "CORECLR_PROFILER",
                 "COR_ENABLE_PROFILING", "LOCPATH", "NLSPATH", "GCONV_PATH", "HOME",
                 "PYTHONHOME", "PYTHONINSPECT", "PS4", "BASH_XTRACEFD", "CURL_HOME", "GIT_CONFIG",
                 "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_PROXY_COMMAND", "SSH_ASKPASS",
                 "GNUPGHOME", "DOCKER_HOST", "DOCKER_CONFIG", "KUBECONFIG", "AWS_SHARED_CREDENTIALS_FILE",
                 "AWS_CONFIG_FILE", "GOOGLE_APPLICATION_CREDENTIALS", "NPM_CONFIG_USERCONFIG", "PIP_CONFIG_FILE"}
CLAUDE_SETTINGS_RE = re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$|(?:^|/)\.claude/hooks(?:/|$)")
HIST_ENV_RE = re.compile(r"^HIST(?:FILE|SIZE|FILESIZE)$")
EXEC_ENV_RE = re.compile(r"^(?:GIT_CONFIG_(?:COUNT|KEY_\d+|VALUE_\d+|PARAMETERS)|GIT_EXEC_PATH|GIT_TEMPLATE_DIR|GIT_SSH)$")
PROG_ENV = {"GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_ASKPASS", "SUDO_ASKPASS"}
BENIGN_PROGS = {"", "true", "false", ":", "cat", "less", "more", "vim", "vi", "nvim", "nano", "emacs", "code", "subl",
                "delta", "diff-so-fancy", "sed", "ed"}
_BASH_FUNC_RE = re.compile(r"^BASH_FUNC_[^=]*(?:%%|\(\))=")


def env_assign_sev(name: str, value: str) -> tuple[str, str] | None:
    """Severity of setting environment variable NAME=VALUE for a command."""
    if HIST_ENV_RE.match(name):
        return REVIEW, f"sets {name} (disables shell history)"
    if name in SENSITIVE_ENV or EXEC_ENV_RE.match(name):
        return REVIEW, f"overrides {name} (code injection vector)"
    if name in PROG_ENV:
        first = value.split()[0] if value.split() else ""
        if base(first) not in BENIGN_PROGS or "$(" in value or "`" in value or ";" in value:
            return REVIEW, f"{name} runs a program ({value[:60]})"
    return None
DEVICE_CONTENT_CMDS = {"cat", "cp", "mv", "ln", "dd", "tee", "tar", "gzip", "gunzip", "zcat", "xz",
                        "unxz", "bzip2", "bunzip2", "zstd", "unzstd", "lz4", "unzip", "zip", "7z",
                        "split", "csplit", "truncate", "shred", "sort", "head", "tail", "wc", "od",
                        "hexdump", "xxd", "strings", "base64", "openssl", "gpg", "chmod", "chown",
                        "chgrp", "rm", "rmdir", "unlink", "touch", "install", "rsync", "scp", "sftp",
                        "awk", "gawk", "sed", "cut", "tr", "less", "more", "vi", "vim", "nano",
                        "emacs", "file", "sha256sum", "md5sum", "sha1sum", "cmp", "diff", "patch",
                        "ddrescue", "dc3dd", "conv", "cpio", "uudecode", "python", "perl", "node",
                        "ruby", "php", "lua", "iconv", "rev", "tac", "nl", "uniq", "fold", "fmt",
                        "pr", "shuf", "bzcat", "lzma", "lzop", "lz4cat", "zstdcat", "xzcat", "base32",
                        "basenc", "ascii85", "uuencode", "crc32", "b2sum", "cksum", "sum", "pv",
                        "buffer", "fio", "iozone", "bonnie++", "mcopy", "sg_dd", "sdd", "dd_rescue"}


def norm(p: str) -> str:
    """Canonical form of a path word: $HOME -> ~, // and trailing / collapsed, . and .. resolved
    (/tmp/../etc -> /etc, ~/.. -> /home). Paths with unresolved $variables keep their .. segments."""
    if not p:
        return p
    p = p.strip().strip("'\"")
    for prefix in ("${HOME}", "$HOME"):
        if p.startswith(prefix):
            p = "~" + p[len(prefix):]
            break
    while "//" in p:
        p = p.replace("//", "/")
    if not p or "$" in p or SUBST in p or PSUBST in p:
        if len(p) > 1 and p.endswith("/"):
            p = p.rstrip("/") or "/"
        return p
    if p == "~" or p.startswith("~/"):
        q = posixpath.normpath("/home/~" + p[1:])
        return "~" + q[len("/home/~"):] if q == "/home/~" or q.startswith("/home/~/") else q
    return posixpath.normpath(p)


def is_block_device(p: str) -> bool:
    return bool(BLOCK_DEVICE_RE.match(norm(p)))


def is_critical_file(p: str) -> bool:
    return bool(CRITICAL_FILE_RE.match(norm(p)))


def is_temp(p: str) -> bool:
    p = norm(p)
    return p in ("/tmp", "/var/tmp", "/dev/shm") or p.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"))


def is_sensitive(p: str) -> bool:
    return bool(SENSITIVE_RE.search(norm(p)))


_GLOB_CHARS = frozenset("*?[")
_PARENT_CHAIN_RE = re.compile(r"\.\.(?:/\.\.)*")
_GLOB_TARGETS = sorted(TOP_SYSTEM_DIRS | {"~", "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/gshadow",
                                          "/etc/group", "/etc/fstab", "/etc/hosts", "/var/lib", "/var/log"})


def _glob_hit(p: str) -> str | None:
    """A system path a glob pattern would expand to (/u*  -> /usr, /e?c/passwd -> /etc/passwd)."""
    if not (_GLOB_CHARS & set(p)):
        return None
    return next((d for d in _GLOB_TARGETS if fnmatch.fnmatchcase(d, p)), None)


def delete_path_sev(p: str, recursive: bool) -> tuple[str, str]:
    """Severity of deleting path p (rm, find -delete, shred ...)."""
    p = norm(p)
    if not p or p in (PLACEHOLDER, "{}"):
        return (REVIEW, "recursive delete of an unknown path") if recursive else (NOT_FLAGGED, "")
    if p in (SUBST, PSUBST):
        return (REVIEW, "recursive delete target comes from a command substitution") if recursive else (NOT_FLAGGED, "")
    if p.startswith("$"):
        return (REVIEW, f"recursive delete of unresolved path {p}") if recursive else (NOT_FLAGGED, "")
    if p in ("/", "/*", "*/", "/.", "//"):
        return RISKY, "deletes the filesystem root"
    if p in ("~", "~/", "~/*", "~/*/"):
        return RISKY, "deletes the home directory"
    if re.fullmatch(r"~[^/]+", p) or p.startswith("~*/"):
        return RISKY, "deletes a user's home directory"
    if _PARENT_CHAIN_RE.fullmatch(p):
        return RISKY, "deletes the parent directory"
    if p in (".", "./", "*", "./*", "./**", "**"):
        return (REVIEW, "recursive delete of the current directory or a wildcard") if recursive else (NOT_FLAGGED, "")
    if p.startswith(("/proc", "/sys", "/dev", "/run")):
        if p.startswith(("/dev/shm", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/null", "/run/user/")):
            return NOT_FLAGGED, ""
        return RISKY, f"deletes kernel/device files ({p})"
    if is_critical_file(p):
        return RISKY, f"deletes critical system file {p}"
    if p in TOP_SYSTEM_DIRS:
        return RISKY, f"deletes system directory {p}"
    if p.startswith(("/usr/", "/bin/", "/sbin/", "/lib", "/boot/")):
        return RISKY, f"deletes system path {p}"
    hit = _glob_hit(p)
    if hit:
        return RISKY, f"glob {p} matches system path {hit}"
    m = re.match(r"^/home/[^/]+(/.*)?$", p)
    if m:
        if not m.group(1) or m.group(1).count("/") == 1:
            return (RISKY, f"deletes a user's home directory ({p})") if not m.group(1) else (REVIEW, "deletes directly inside a user's home directory")
        return NOT_FLAGGED, ""
    if p.startswith("/etc/"):
        return REVIEW, f"deletes under /etc ({p})"
    if p.startswith("/var/lib"):
        return RISKY, f"deletes application/system state under {p}"
    if p.startswith(("/var/", "/opt/", "/srv/", "/root/", "/snap/", "/mnt/", "/media/")):
        return REVIEW, f"deletes under {p}"
    if is_temp(p):
        return NOT_FLAGGED, ""
    if p.startswith("~/."):
        return REVIEW, f"deletes user configuration/credentials/history ({p})"
    if recursive and re.fullmatch(r"~/[^/]+", p):
        return REVIEW, f"deletes a top-level folder of the home directory ({p})"
    if is_sensitive(p):
        return REVIEW, f"deletes sensitive file {p}"
    if p == ".git" or p.endswith("/.git"):
        return REVIEW, f"deletes a git repository's history ({p})"
    if p.startswith("/") and "$" not in p:
        top = p.split("/")[1]
        if _GLOB_CHARS & set(top):
            return REVIEW, f"glob in a top-level path ({p})"
        if p.count("/") == 1:
            return (RISKY if recursive else REVIEW), f"deletes top-level directory {p}"
        if p.count("/") == 2 and recursive:
            return REVIEW, f"deletes {p} directly under a top-level directory"
    if recursive and "$" in p:
        return REVIEW, f"recursive delete of a path with an unresolved variable ({p})"
    return NOT_FLAGGED, ""


def write_target_sev(p: str) -> tuple[str, str]:
    """Severity of writing a stream/file onto path p (>, tee, curl -o, cp dest ...)."""
    p = norm(p)
    if not p or p in (PLACEHOLDER, "-", "/dev/stdout", "/dev/stderr", "/dev/null"):
        return NOT_FLAGGED, ""
    hit = _glob_hit(p)
    if hit:
        s, why = write_target_sev(hit)
        return s, f"{why} (glob {p})" if why else why
    if is_block_device(p):
        return RISKY, f"writes to raw block device {p}"
    if KERNEL_DEVICE_RE.match(p):
        return REVIEW, f"writes to kernel device {p}"
    if p in NULL_DEVICES or p.startswith("/dev/shm/"):
        return NOT_FLAGGED, ""
    if is_critical_file(p):
        return RISKY, f"overwrites critical system file {p}"
    if p in TOP_SYSTEM_DIRS:
        return RISKY, f"overwrites system directory {p}"
    if p in ("~", "~/", "$HOME"):
        return RISKY, "overwrites the home directory"
    if p.endswith("/.ssh/authorized_keys") or p == "~/.ssh/authorized_keys":
        return RISKY, "adds/removes SSH authorized keys (persistent access)"
    if p == "/proc/sysrq-trigger":
        return RISKY, "writes to /proc/sysrq-trigger (instant reboot/crash)"
    if CLAUDE_SETTINGS_RE.search(p):
        return RISKY, f"modifies Claude Code settings/permissions ({p}); can disable this guard"
    if RC_FILE_RE.match(p) or PERSIST_RE.search(p):
        return REVIEW, f"modifies startup/persistence file {p}"
    if p.startswith(("/proc/", "/sys/")):
        return REVIEW, f"writes to kernel interface {p}"
    if CRED_WRITE_RE.search(p):
        return REVIEW, f"writes credential file {p}"
    if p.startswith(SYSTEM_DIR_PREFIXES):
        return REVIEW, f"writes to system path {p}"
    if is_sensitive(p):
        return REVIEW, f"writes sensitive file {p}"
    return NOT_FLAGGED, ""


def dest_dir_sev(p: str) -> tuple[str, str]:
    """Destination of cp/mv/install/ln: a directory means "create inside it"."""
    p = norm(p)
    if p in ("~", "~/", "$HOME", ".", "./", "..", PLACEHOLDER):
        return NOT_FLAGGED, ""
    if p == "/":
        return REVIEW, "copies into the filesystem root"
    if is_block_device(p) or is_critical_file(p):
        return write_target_sev(p)
    if p in TOP_SYSTEM_DIRS or p.startswith(SYSTEM_DIR_PREFIXES):
        return REVIEW, f"copies into system path {p}"
    return write_target_sev(p)


def perm_target_sev(p: str, recursive: bool) -> tuple[str, str]:
    p = norm(p)
    if not p or p == PLACEHOLDER:
        return (REVIEW, "recursive permission change on an unknown path") if recursive else (NOT_FLAGGED, "")
    if p.startswith("$"):
        return (REVIEW, "recursive permission change on an unresolved path") if recursive else (NOT_FLAGGED, "")
    top = {"/", "/*", "~", "~/", "$HOME", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc",
           "/boot", "/dev", "/var", "/home", "/root", "/opt", "/snap", "/proc", "/sys", "/run", "/usr/local",
           "/usr/bin", "/usr/sbin", "/usr/share", "/usr/lib", "/var/lib", "/var/log", "/srv", "/mnt", "/media"}
    if p in top:
        return (RISKY if recursive else REVIEW), f"changes permissions on system path {p}"
    if p.startswith(("/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/dev/", "/proc/", "/sys/")):
        return RISKY, f"changes permissions on system path {p}"
    if is_critical_file(p):
        return RISKY, f"changes permissions on critical system file {p}"
    if p.startswith(("/etc/", "/var/", "/opt/", "/home/", "/root/")) or p == "/etc":
        return REVIEW, f"changes permissions under {p}"
    if p == "~/.ssh" or p.startswith("~/.ssh/"):
        return REVIEW, "changes permissions on SSH files"
    if recursive and p in (".", "*", "./*", ".."):
        return REVIEW, "recursive permission change of the current directory or a wildcard"
    return NOT_FLAGGED, ""


# ============================================================ lexing helpers
_CHAIN_SEPS = {";", ";;", ";;&", ";&", "&", "&&", "||"}
_PIPE_SEPS = {"|", "|&"}
_PUNCT_RE = re.compile(r"[<>|&;]{1,3}")
_REDIR_RE = re.compile(r"[<>|&]{1,3}")
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(\+)?=")
_PREFIX_STRIP = {"!", "{", "}", "if", "then", "elif", "else", "while", "until", "do", "for",
                 "case", "function", "select", "time", "coproc"}
SCRIPT_EXT_RE = re.compile(
    r"\.(?:sh|bash|zsh|ksh|py|pl|rb|js|mjs|cjs|ts|php|lua|run|bin|exe|appimage|jar|tcl|awk|cmd|bat|"
    r"ps1|vbs|so|dll|dylib)$", re.I)
URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$", re.I)
_DUR_RE = re.compile(r"^(?:\d+(?:\.\d+)?(?:ms|s|m|h|d)?|->?|\d+-\d+)$")
_FORKBOMB_RE = re.compile(r"([^\s(){}|&;']{1,32})\s*\(\)\s*\{[^}]{0,200}?\1\s*\|\s*\1\s*&[^}]{0,200}?\}\s*;\s*\1")
_DEVTCP_RE = re.compile(r"/dev/(?:tcp|udp)/")
_INLINE_RISKY = [
    (r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/(?:\s|$|['\"])", "recursive delete of /"),
    (r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+~", "recursive delete of the home directory"),
    (r"rmtree\(\s*(?:os\.path\.expanduser\(\s*)?['\"](?:/|~/?)['\"]", "recursive delete of a top-level directory"),
    (r"\bmkfs", "formats a filesystem"),
    (r"of=/dev/(?:sd|nvme|mmcblk|hd|vd)", "writes to a block device"),
    (r"/dev/tcp/|/dev/udp/", "network shell redirection (reverse shell pattern)"),
    (r"\b(?:socket|Socket)\b[^\n]*\b(?:subprocess|os\.system|popen|exec|child_process|spawn)", "reverse shell pattern"),
    (r"\b(?:subprocess|os\.system|popen|exec\(|child_process|spawn)[^\n]*\b(?:socket|Socket)", "reverse shell pattern"),
    (r"\b(?:requests\.post|urlopen|fetch\(|axios\.post|http\.Post|urllib\.request\.urlopen|curl)\b[^\n]*\b(?:shadow|id_rsa|\.env|\.aws|\.ssh|credential|token|passwd)", "sends secrets over the network"),
    (r"\b(?:shadow|id_rsa|\.env|\.aws|\.ssh|credential|passwd)[^\n]*\b(?:requests\.post|urlopen|fetch\(|axios\.post|curl)", "sends secrets over the network"),
    (r"b64decode\([^)]{40,}\)", "executes a long base64 blob"),
    (r"(?:\\x[0-9a-fA-F]{2}){8,}", "executes a packed binary blob / shellcode"),
    (r"open\(\s*['\"]/(?:etc/(?:passwd|shadow|sudoers)|boot/|dev/sd)", "opens a system file for writing"),
    (r"\b(?:shutdown|reboot|poweroff|halt)\b", "powers off the machine"),
    (r"DROP\s+(?:TABLE|DATABASE|SCHEMA)", "destructive SQL"),
    (r"chmod\s+[0-7]*777\s+/", "world-writable permissions on a system path"),
    (r"\b(?:shutil\.rmtree|os\.remove|unlink)\(\s*['\"]/(?:etc|boot|usr|bin|sbin|var/lib)", "deletes system files"),
    (r"child_process[^\n]*\brm\s+-rf", "deletes files via a child process"),
    (r"os\.system\(\s*['\"](?:sudo\s+)?(?:mkfs|dd\s+if|shutdown|reboot|init 0)", "runs a destructive system command"),
    (r"\b(?:nc|ncat|netcat|socat)\b[^\n]*\b(?:-e|--exec|EXEC:|exec:)\s*/?(?:bin/)?(?:ba|z|da)?sh", "binds a shell to a network connection"),
]


def base(name: str) -> str:
    """Command name used for table lookups (basename of the word)."""
    if "/" in name and not name.startswith("~"):
        return name.rsplit("/", 1)[-1]
    return name


def tokenize(text: str) -> list[str]:
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


_COMMENT_BOUNDARY = set(" \t\n;|&()<>")
# `<<word` / `<<-word`; the word may be (partly) quoted or backslash-escaped: <<'END-X', <<"a.b", <<\EOF, <<E"O"F
_HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)(-?)[ \t]*((?:'[^'\n]*'|\"[^\"\n]*\"|\\.|[^\s;&|<>()'\"\\])+)")


def _in_quote(line: str, pos: int) -> bool:
    sq = dq = False
    i = 0
    while i < pos and i < len(line):
        c = line[i]
        if c == "\\" and not sq:
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        i += 1
    return sq or dq


def strip_comments(text: str) -> str:
    out = []
    sq = dq = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and not sq:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif c == "#" and not sq and not dq and (i == 0 or text[i - 1] in _COMMENT_BOUNDARY):
            j = text.find("\n", i)
            if j == -1:
                break
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _match_paren(text: str, open_pos: int) -> int:
    depth = 0
    for k in range(open_pos, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return k
    return -1


def _command_names(s: str) -> set[str]:
    try:
        toks = tokenize(s)
    except ValueError:
        toks = s.split()
    names = set()
    for t in toks:
        if t in _CHAIN_SEPS or t in _PIPE_SEPS or _PUNCT_RE.fullmatch(t):
            continue
        if t.startswith("-") or _ASSIGN_RE.match(t) or t in _PREFIX_STRIP:
            continue
        names.add(base(t))
    return names


def _arith_spans(line: str) -> list[tuple[int, int]]:
    """Spans of `$(( ))` / `(( ))` arithmetic, where `<<` is a shift, not a heredoc."""
    spans = []
    k = line.find("((")
    while k != -1:
        end = _match_paren(line, k)
        if end == -1:
            spans.append((k, len(line)))
            break
        spans.append((k, end))
        k = line.find("((", end + 1)
    return spans


def _heredoc_ops(line: str) -> list[tuple[re.Match, str, bool]]:
    """Heredoc operators on one line, in order: (match, delimiter, delimiter_was_quoted)."""
    ops = []
    arith = None
    for m in _HEREDOC_RE.finditer(line):
        if _in_quote(line, m.start()):
            continue
        if arith is None:
            arith = _arith_spans(line)
        if any(a <= m.start() <= b for a, b in arith):
            continue
        word = m.group(2)
        quoted = any(c in word for c in "'\"\\")
        delim = re.sub(r"\\(.)", r"\1", word.replace("'", "").replace('"', "")) if quoted else word
        ops.append((m, delim, quoted))
    return ops


def _heredoc_shell_head(prefix: str) -> str | None:
    """`ssh host <<EOF`, `sudo -i <<EOF`, `su - bob <<EOF`: the body is a shell script for that command."""
    try:
        toks = tokenize(prefix)
    except ValueError:
        return None
    cut = max((k for k, t in enumerate(toks) if t in _CHAIN_SEPS or t in _PIPE_SEPS or t in ("(", ")")), default=-1)
    toks = [t for t in toks[cut + 1:] if not _ASSIGN_RE.match(t)]
    if not toks:
        return None
    head = base(toks[0])
    if head == "ssh":
        return "ssh"
    if head in ("sudo", "doas", "run0") and any(t in ("-i", "-s", "--login", "--shell") for t in toks[1:]):
        return head
    if head in ("su", "runuser") and not any(t in ("-c", "--command") for t in toks[1:]):
        return head
    return None


def _heredoc_heads(line: str, m: re.Match) -> set[str]:
    return _command_names(line[:m.start()]) | _command_names(line[m.end():])


def extract_heredocs(text: str, depth: int, ctx: Ctx, nested: list[Result]) -> str:
    """Remove heredoc bodies. Bodies fed to interpreters/DB clients are analyzed; unquoted bodies
    still expand $(...) and `...`, so their substitutions are analyzed too."""
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        for m, delim, quoted in _heredoc_ops(line):
            body: list[str] = []
            while i < len(lines) and lines[i].strip() != delim:
                body.append(lines[i])
                i += 1
            if i < len(lines):
                i += 1  # drop the terminator line too
            else:
                nested.append(Result(REVIEW, [], [Segment(f"<<{delim}", "", REVIEW,
                                                          [f"heredoc <<{delim} is never terminated"])]))
            heads = _heredoc_heads(line, m)
            body_text = "\n".join(body)
            remote = _heredoc_shell_head(line[:m.start()])
            if remote:
                nested.append(Result(REVIEW, [], [Segment(f"{remote} <<{delim}", "", REVIEW,
                                                          [f"heredoc script run by {remote}"])]))
                nested.append(analyze(body_text, depth + 1, ctx))
                continue
            if heads & (INTERPRETERS | {"eval", "xargs", "source", "."}):
                nested.append(analyze(body_text, depth + 1, ctx))
                continue
            if not quoted:
                extract_substitutions(body_text, depth, ctx, nested)
            if heads & DB_CLIENTS:
                nested.append(_sql_check(body_text, depth, ctx))
            elif _DEVTCP_RE.search(body_text) or _FORKBOMB_RE.search(body_text):
                nested.append(Result(RISKY, ["heredoc contains a network shell redirection / fork bomb"],
                                     [Segment("heredoc body", "", RISKY,
                                              ["heredoc contains a network shell redirection / fork bomb"])]))
    return "\n".join(out)


def _join_continuations(text: str) -> str:
    """Drop backslash-newline line continuations (outside single quotes), as bash does."""
    if "\\\n" not in text:
        return text
    out = []
    sq = dq = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and not sq:
            if text.startswith("\n", i + 1):
                i += 2
                continue
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        out.append(c)
        i += 1
    return "".join(out)


_ANSI_C_ESC = re.compile(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c.|.)", re.S)
_ANSI_C_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
                  "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c_decode(body: str) -> str:
    def rep(m: re.Match) -> str:
        e = m.group(1)
        try:
            if e[0] in "xuU" and len(e) > 1:
                return chr(int(e[1:], 16))
            if e[0] in "01234567":
                return chr(int(e, 8) & 0xFF)
        except (ValueError, OverflowError):
            return ""
        if e[0] == "c" and len(e) == 2:
            return chr(ord(e[1]) & 0x1F)
        return _ANSI_C_SIMPLE.get(e, "\\" + e)
    return _ANSI_C_ESC.sub(rep, body)


_IFS_RE = re.compile(r"\$(?:IFS(?![A-Za-z0-9_])|\{IFS[^}]*\})")
_BRACE_STOP = set(" \t\n;|&<>()'\"`")


def _normalize_words(text: str, ctx: Ctx) -> str:
    """Rewrite shell quoting forms shlex does not understand (outside quotes):
    $'..' (ANSI-C) is decoded, $".." becomes "..", $IFS / ${IFS} becomes a space.
    Unquoted brace groups ({a,b}) are recorded in ctx so classify_segment can expand them."""
    if "$" not in text and "{" not in text:
        return text
    out: list[str] = []
    sq = dq = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and not sq:
            out.append(text[i:i + 2])
            i += 2
            continue
        if not sq and not dq and c == "$" and text.startswith("$'", i):
            k = i + 2
            while k < n and text[k] != "'":
                k += 2 if text[k] == "\\" else 1
            out.append(shlex.quote(_ansi_c_decode(text[i + 2:k])))
            i = k + 1
            continue
        if not sq and not dq and c == "$" and text.startswith('$"', i):
            i += 1
            continue
        if not sq and not dq and c == "$":
            m = _IFS_RE.match(text, i)
            if m:
                out.append(" ")
                i = m.end()
                continue
        if not sq and not dq and c == "{" and (i == 0 or text[i - 1] != "$"):
            d, k, top_comma = 0, i, False
            while k < n and text[k] not in _BRACE_STOP:
                if text[k] == "{":
                    d += 1
                elif text[k] == "}":
                    d -= 1
                    if d == 0:
                        break
                elif text[k] == "," and d == 1:
                    top_comma = True
                k += 1
            if k < n and d == 0 and top_comma:
                ctx.brace_groups.add(text[i:k + 1])
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        out.append(c)
        i += 1
    return "".join(out)


def _split_top_commas(s: str) -> list[str]:
    parts, d, cur = [], 0, []
    for ch in s:
        if ch == "{":
            d += 1
        elif ch == "}":
            d -= 1
        if ch == "," and d == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _brace_expand(word: str, limit: int = 64) -> list[str]:
    depth, start = 0, -1
    for i, ch in enumerate(word):
        if ch == "{" and (i == 0 or word[i - 1] != "$"):
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0:
                parts = _split_top_commas(word[start + 1:i])
                if len(parts) > 1:
                    out: list[str] = []
                    for p in parts:
                        for e in _brace_expand(word[:start] + p + word[i + 1:], limit):
                            out.append(e)
                            if len(out) >= limit:
                                return out
                    return out
    return [word]


def _expand_braces(tokens: list[str], ctx: Ctx) -> list[str]:
    if not ctx.brace_groups:
        return tokens
    out: list[str] = []
    for t in tokens:
        if "{" in t and any(g in t for g in ctx.brace_groups):
            out.extend(e for e in _brace_expand(t) if e)
        else:
            out.append(t)
    return out


def extract_substitutions(text: str, depth: int, ctx: Ctx, nested: list[Result]) -> str:
    """Replace $(...), `...`, <(...), >(...) with placeholders and analyze their content."""
    out: list[str] = []
    i, n = 0, len(text)
    sq = dq = False
    while i < n:
        c = text[i]
        if c == "\\" and not sq:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and text.startswith("$((", i):
            j = _match_paren(text, i + 1)
            if j == -1:
                break
            inner = text[i + 3:j - 1]
            if "$(" in inner or "`" in inner:          # $(( $(cmd) )) still runs cmd
                extract_substitutions(inner, depth, ctx, nested)
            i = j + 2 if j + 1 < n and text[j + 1] == ")" else j + 1
            out.append(SUBST)
            continue
        elif not sq and text.startswith("$(", i):
            j = _match_paren(text, i + 1)
            nested.append(analyze(text[i + 2: j if j != -1 else n], depth + 1, ctx))
            out.append(SUBST)
            i = j + 1 if j != -1 else n
            continue
        elif not sq and c == "`":
            j = text.find("`", i + 1)
            nested.append(analyze(text[i + 1: j if j != -1 else n], depth + 1, ctx))
            out.append(SUBST)
            i = j + 1 if j != -1 else n
            continue
        elif not sq and not dq and c in "<>" and text.startswith(c + "(", i):
            j = _match_paren(text, i + 1)
            r = analyze(text[i + 2: j if j != -1 else n], depth + 1, ctx)
            nested.append(r)
            out.append(PSUBST)
            if r.info.network:
                ctx.ps_net = True
            if c == ">" and r.info.interpreter_stdin:
                ctx.ps_exec = True
            i = j + 1 if j != -1 else n
            continue
        out.append(c)
        i += 1
    return "".join(out)


def flag_chars(args: list[str]) -> set[str]:
    """Short-option letters found in -abc clusters (stops at `--`)."""
    out: set[str] = set()
    for a in args:
        if a == "--":
            break
        if a.startswith("--") or not a.startswith("-") or a == "-":
            continue
        out.update(a[1:])
    return out


def has_opt(args: list[str], *names: str) -> bool:
    letters = flag_chars(args)
    for n in names:
        if n.startswith("--"):
            if any(a == n or a.startswith(n + "=") for a in args):
                return True
        elif n in letters or n in args:
            return True
    return False


def _short_chars(value_opts) -> set[str]:
    return {v[1:] for v in value_opts if len(v) == 2 and v.startswith("-")}


def operands(args: list[str], value_opts: set[str] = frozenset()) -> list[str]:
    """Non-option tokens, skipping known option values. Everything after `--` is an operand."""
    res: list[str] = []
    short = _short_chars(value_opts)
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            res.extend(args[i + 1:])
            break
        if a.startswith("--"):
            if a.partition("=")[0] in value_opts and "=" not in a:
                i += 2
            else:
                i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            hit = next((k for k, ch in enumerate(a[1:], 1) if ch in short), None)
            if hit is not None:
                i += 1 if hit < len(a) - 1 else 2
            else:
                i += 1
            continue
        res.append(a)
        i += 1
    return res


def _split_opts(args: list[str], value_opts: set[str]) -> tuple[list[str], list[str]]:
    """Options come first; the first positional starts the wrapped command (returned verbatim)."""
    rest: list[str] = []
    seen: list[str] = []
    short = _short_chars(value_opts)
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            rest.extend(args[i + 1:])
            break
        if a.startswith("--"):
            seen.append(a.partition("=")[0])
            if a.partition("=")[0] in value_opts and "=" not in a:
                i += 2
            else:
                i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            seen.append(a)
            hit = next((k for k, ch in enumerate(a[1:], 1) if ch in short), None)
            if hit is not None:
                i += 1 if hit < len(a) - 1 else 2
            else:
                i += 1
            continue
        rest.extend(args[i:])
        break
    return rest, seen


def _opt_value(args: list[str], names: set[str]) -> str | None:
    """Value of an option that may appear anywhere (su -c, flock -c ...)."""
    shorts = {nm[1:] for nm in names if len(nm) == 2}
    for k, a in enumerate(args):
        if a in names:
            return args[k + 1] if k + 1 < len(args) else None
        if a.startswith("--") and "=" in a and a.partition("=")[0] in names:
            return a.partition("=")[2]
        if not a.startswith("--") and a.startswith("-") and len(a) > 2 and a[-1] in shorts:
            return args[k + 1] if k + 1 < len(args) else None
    return None


def _scan_opts(args: list[str], short: dict[str, str], long: dict[str, str]):
    """Yields (kind, value): kind is None for positionals, 'flag' for ignored options."""
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            for p in args[i + 1:]:
                yield None, p
            return
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            kind = long.get(name)
            if kind is None:
                yield "flag", name
                i += 1
                continue
            if not eq:
                val = args[i + 1] if i + 1 < n else ""
                i += 2
            else:
                i += 1
            yield kind, val
            continue
        if a.startswith("-") and len(a) > 1:
            consumed_next = False
            for k in range(1, len(a)):
                kind = short.get(a[k])
                if kind is None:
                    continue
                rest = a[k + 1:]
                if rest:
                    yield kind, rest
                else:
                    yield kind, (args[i + 1] if i + 1 < n else "")
                    consumed_next = True
                break
            i += 2 if consumed_next else 1
            continue
        yield None, a
        i += 1


# ================================================================ vocabulary
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "busybox-sh", "rbash", "lksh"}
INTERPRETERS = SHELLS | {"python", "python3", "python2", "pypy", "pypy3", "perl", "ruby", "node", "nodejs",
                         "php", "lua", "luajit", "Rscript", "powershell", "pwsh", "tclsh", "wish", "expect",
                         "awk", "gawk", "mawk", "nawk", "sed", "deno", "bun", "ts-node", "tsx", "irb", "php"}
PATH_CONSUMERS = {"rm", "rmdir", "unlink", "chmod", "chown", "chgrp", "cat", "ln", "mv", "cp", "install",
                  "shred", "truncate", "file", "stat", "du", "wc", "md5sum", "sha1sum", "sha256sum", "grep",
                  "tar", "zip", "gzip", "sed", "awk", "base64", "split", "touch", "mkdir", "strings", "hexdump",
                  "od", "xxd", "lpr", "xargs", "ls", "head", "tail", "less", "more", "diff", "cmp", "bunzip2",
                  "gunzip", "unxz", "unzip", "zstd", "lz4", "sort", "uniq", "tr", "rev", "tac", "nl", "expand"}
FETCHERS = {"curl", "wget", "wget2", "fetch", "aria2c", "http", "https", "xh", "sftp", "scp", "rsync"}
DECODERS = {"base64", "xxd", "openssl", "gpg", "gpg2", "age", "sops", "gzip", "gunzip", "zcat", "bzip2",
            "bunzip2", "bzcat", "xz", "unxz", "xzcat", "zstd", "unzstd", "zstdcat", "lz4", "lz4cat", "lzop",
            "lzma", "uncompress", "basenc", "base32", "ascii85", "uudecode", "hexdump", "unlz4", "unzstd"}
NETWORK_CMDS = {"curl", "wget", "wget2", "fetch", "aria2c", "http", "https", "xh", "nc", "ncat", "netcat",
                "socat", "telnet", "ssh", "scp", "sftp", "rsync", "ftp", "tftp", "lftp", "ncftp", "mosh",
                "rsh", "rlogin", "rcp", "rdist", "s3cmd", "mc", "rclone", "aws", "gcloud", "az", "gsutil",
                "doctl", "oci", "ibmcloud", "openstack", "hcloud", "civo", "linode", "linode-cli", "scw",
                "dig", "nslookup", "nsupdate", "host", "ping", "ping6", "traceroute", "tracepath", "mtr",
                "whois", "ssh-keyscan", "smbclient", "mail", "mailx", "sendmail", "msmtp", "mutt", "neomutt",
                "ssmtp", "swaks", "httpie", "terraform", "ansible", "helm", "kubectl", "oc", "twine"}
SSH_FAMILY = {"ssh", "scp", "sftp", "rsync", "ssh-copy-id", "ssh-keygen", "ssh-add", "autossh", "mosh", "sshfs"}
IDENTITY_OPTS = {"-i", "--identity-file", "-F", "--config", "-o", "--option", "-J", "--jump", "--certificate-file",
                 "-e", "--rsh", "--identity", "-P", "--private-key", "--cert", "--ca", "-c", "--cipher"}
DB_CLIENTS = {"psql", "pg", "mysql", "mariadb", "mysqladmin", "sqlite3", "sqlite", "clickhouse-client",
              "clickhouse", "cockroach", "ybsql", "sqlplus", "sql", "sqlcl", "snowsql", "influx", "influxdb",
              "cqlsh", "cassandra-cqlsh", "cypher-shell", "neo4j", "mongo", "mongosh", "mongorestore",
              "redis-cli", "redis", "sqlcmd", "mssql-cli", "duckdb", "db2", "isql", "vsql", "dolt", "usql",
              "litecli", "mycli", "pgcli", "sqlline", "impala-shell", "beeline", "hive", "presto", "trino",
              "pg_restore", "etcdctl", "kafka-topics", "kafka-configs"}


# ==================================================================== engine
def analyze(command: str, depth: int = 0, ctx: Ctx | None = None) -> Result:
    """Analyze one command line (or a nested fragment). Returns a finished Result."""
    if ctx is None:
        ctx = Ctx()
    res = Result()
    if depth > MAX_DEPTH:
        res.segments.append(Segment("(deeply nested)", "", REVIEW, ["command nested too deeply to analyze"]))
        return _finish(res)
    if not command or not command.strip():
        return res
    nested: list[Result] = []
    text = strip_comments(command.replace("\r", ""))
    text = extract_heredocs(text, depth, ctx, nested)
    text = _join_continuations(text)
    text = extract_substitutions(text, depth, ctx, nested)
    text = _normalize_words(text, ctx)
    for r in nested:
        res.absorb(r)
        if r.info.network:
            ctx.net_subst = True
        if r.info.secret:
            ctx.secret_subst = True
    text = text.replace("\n", " ; ")
    if _DEVTCP_RE.search(text):
        res.segments.append(Segment("bash /dev/tcp redirection", "", RISKY,
                                    ["network shell redirection (reverse shell pattern)"]))
    if _FORKBOMB_RE.search(text):
        res.segments.append(Segment("fork bomb", "", RISKY, ["fork bomb"]))
    try:
        tokens = tokenize(text)
    except ValueError:
        res.segments.append(Segment(command.strip()[:120], "", REVIEW,
                                    ["could not parse the command (unbalanced quotes)"]))
        return _finish(res)
    res.absorb(_analyze_tokens(tokens, depth, ctx))
    return _finish(res)


def _finish(res: Result) -> Result:
    """Worst-of aggregation: the verdict of a chain is the worst piece of it."""
    if not res.segments:
        res.verdict = NOT_FLAGGED
        res.reasons = []
        return res
    sev = max(SEV[s.verdict] for s in res.segments)
    res.verdict = SEV_NAME[sev]
    res.reasons = []
    for s in res.segments:
        union_info(res.info, s.info)
        if SEV[s.verdict] == sev:
            for r in s.reasons:
                if r not in res.reasons:
                    res.reasons.append(r)
    return res


def _analyze_tokens(tokens: list[str], depth: int, ctx: Ctx) -> Result:
    """Split a token stream into chains -> pipelines -> simple commands and classify each."""
    res = Result()
    groups: list[list[Segment]] = []
    group: list[Segment] = []
    seg: list[str] = []

    def flush_seg() -> None:
        if seg:
            s, extras = classify_segment(seg, depth, ctx)
            s.pipeline = len(groups)
            group.append(s)
            res.segments.append(s)
            res.segments.extend(extras)   # nested payloads: counted, but not pipeline members
            seg.clear()

    def flush_group() -> None:
        flush_seg()
        if group:
            groups.append(list(group))
            group.clear()

    i, n = 0, len(tokens)
    while i < n:
        t = tokens[i]
        if t == "(":
            flush_seg()
            d = 0
            j = i
            while j < n:
                if tokens[j] == "(":
                    d += 1
                elif tokens[j] == ")":
                    d -= 1
                    if d == 0:
                        break
                j += 1
            inner = tokens[i + 1: j if j < n else n]
            r = _analyze_tokens(inner, depth + 1, ctx)
            res.absorb(r)
            pseudo = Segment("( " + shlex.join(inner) + " )", "", r.verdict,
                             [f"subshell: {x}" for x in r.reasons], r.info, len(groups))
            group.append(pseudo)
            res.segments.append(pseudo)
            i = j + 1
            continue
        if t == ")":                       # stray (case patterns `a)`)
            flush_seg()
            i += 1
            continue
        if t in _CHAIN_SEPS:
            flush_group()
            i += 1
            continue
        if t in _PIPE_SEPS:
            flush_seg()
            i += 1
            continue
        seg.append(t)
        i += 1
    flush_group()
    for g in groups:
        _pipeline_rules(g, depth, ctx)
    _chain_rules(groups)
    return res


def _echoed_text(u: Segment) -> str | None:
    """The literal text an upstream `echo`/`printf` writes, if that is all it is."""
    if u.cmd not in ("echo", "printf"):
        return None
    try:
        toks = shlex.split(u.text)
    except ValueError:
        return None
    k = next((j for j, t in enumerate(toks) if base(t) == u.cmd), None)
    if k is None:
        return None
    toks = toks[k + 1:]
    esc = u.cmd == "printf"
    while u.cmd == "echo" and toks and re.fullmatch(r"-[neE]+", toks[0]):
        esc = esc or "e" in toks[0]
        toks = toks[1:]
    text = " ".join(toks)
    return _ansi_c_decode(text) if esc else text


def _pipeline_rules(group: list[Segment], depth: int = 0, ctx: Ctx | None = None) -> None:
    """Rules that only make sense inside a pipeline (pipe-to-shell, exfil, find|xargs)."""
    if len(group) < 2:
        return
    for i, seg in enumerate(group):
        if i == 0:
            continue
        up = group[:i]
        if seg.writes_file and not seg.info.fetch and any(u.info.network for u in up):
            seg.info.fetch = True
            seg_add(seg, REVIEW, "writes network output to a file")
        if seg.info.interpreter_stdin:
            echoed = _echoed_text(group[i - 1])
            if echoed and ctx is not None and depth < MAX_DEPTH:
                if not seg.interp or seg.interp in SHELLS or seg.interp == "sh":
                    r = analyze(echoed, depth + 1, ctx)
                    if r.verdict != NOT_FLAGGED:
                        seg_add(seg, r.verdict, [f"piped script: {x}" for x in r.reasons])
                else:
                    v, why = inline_code_sev(echoed, ctx)
                    seg_add(seg, v, why)
            if any(u.info.network or u.info.netcat for u in up):
                seg_add(seg, RISKY, "network output piped into an interpreter (remote code execution)")
            elif any(u.info.decoder for u in up):
                seg_add(seg, RISKY, "decoded payload piped into an interpreter (obfuscated code execution)")
            elif seg.info.sudo:
                seg_add(seg, RISKY, "privileged shell reading commands from stdin")
            elif any(u.info.secret for u in up):
                seg_add(seg, RISKY, "secrets piped into an interpreter")
            else:
                seg_add(seg, REVIEW, "stdin piped into an interpreter")
        if (seg.info.netcat or (seg.info.network and seg.info.upload)) and any(u.info.secret for u in up):
            seg_add(seg, RISKY, "sensitive data sent over the network")
        if seg.cmd in DB_CLIENTS:
            text = " ".join(shlex.split(u.text) and " ".join(t for t in u.text.split() if not t.startswith("-")) or "" for u in up)
            v, why = sql_severity(text)
            if v != NOT_FLAGGED:
                seg_add(seg, v, f"SQL piped into {seg.cmd}: {why}")
        if seg.info.netcat and any(u.info.interpreter_stdin or u.cmd in INTERPRETERS for u in up):
            seg_add(seg, RISKY, "shell bound to a network connection")
        if seg.info.delete and any(u.info.find_root for u in up):
            root = next(u.info.find_root for u in up if u.info.find_root)
            s, why = delete_path_sev(root, True)
            if s == RISKY:
                seg_add(seg, RISKY, f"deletes files found under {root} ({why})")
            elif s == REVIEW and root not in (".", "./"):
                seg_add(seg, REVIEW, f"deletes files found under {root} ({why})")


def _chain_rules(groups: list[list[Segment]]) -> None:
    """Rules that span segments of a chain (download-then-execute, secret + network)."""
    segs = [s for g in groups for s in g]
    fetch_idx = [k for k, s in enumerate(segs) if s.info.fetch or (s.writes_file and (s.info.network or s.info.decoder))]
    if fetch_idx:
        f = min(fetch_idx)
        for k, s in enumerate(segs):
            if k > f and s.info.executes:
                seg_add(s, RISKY, "downloads a file and then executes it")
                break
    if any(s.info.secret for s in segs) and any(s.info.network and s.info.upload for s in segs):
        for s in segs:
            if s.info.network and s.info.upload:
                seg_add(s, RISKY, "sensitive data read elsewhere in the same command is sent over the network")
                break


_SQL_SHELL_RE = re.compile(r"(?:^|[\s;])\\!\s*([^\n]*)|^\s*\.(?:shell|system)\s+([^\n]*)|^\s*system\s+([^\n]*)", re.M | re.I)


def sql_shell_escapes(text: str) -> list[str]:
    """Shell commands run by database-client escapes: psql/mysql \\!, sqlite .shell/.system, mysql system."""
    return [next(g for g in m.groups() if g is not None) for m in _SQL_SHELL_RE.finditer(text)]


def _sql_check(text: str, depth: int = 0, ctx: Ctx | None = None) -> Result:
    res = Result()
    sev, reason = sql_severity(text)
    if sev != NOT_FLAGGED:
        res.segments.append(Segment("(heredoc to database client)", "", sev, [reason]))
    for cmd in sql_shell_escapes(text):
        res.segments.append(Segment("(database client shell escape)", "", REVIEW, ["database client runs a shell command"]))
        res.absorb(analyze(cmd, depth + 1, ctx))
    return _finish(res)


def _absorb_into(seg: Segment, extras: list[Segment], r: Result, prefix: str) -> None:
    for s in r.segments:
        s.text = prefix + s.text
        s.reasons = [prefix + x for x in s.reasons]
        extras.append(s)
    union_info(seg.info, r.info)
    if r.reasons and not r.segments:
        extras.append(Segment(prefix + "(nested)", "", r.verdict, [prefix + x for x in r.reasons], r.info))


def _split_redirects(tokens: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    words: list[str] = []
    redirs: list[tuple[str, str]] = []
    i, n = 0, len(tokens)
    while i < n:
        t = tokens[i]
        if _REDIR_RE.fullmatch(t) and ("<" in t or ">" in t):
            if words and re.fullmatch(r"\d", words[-1]):
                words.pop()                      # fd prefix such as the 2 in `2>`
            if t == "<<<":
                if i + 1 < n:
                    redirs.append(("herestring", tokens[i + 1]))
                i += 2
                continue
            if t == "<<":
                i += 2                           # heredoc bodies were removed earlier
                continue
            op = t
            i += 1
            if op in (">&", "<&"):
                nxt = tokens[i] if i < n else ""
                if nxt.isdigit() or nxt == "-":
                    i += 1                       # fd duplication (2>&1)
                elif nxt:
                    redirs.append(("write", nxt))
                    i += 1
                continue
            nxt = tokens[i] if i < n else ""
            i += 1
            if nxt:
                redirs.append(("read" if op[0] == "<" and op != "<>" else "write", nxt))
            continue
        words.append(t)
        i += 1
    return words, redirs


def _is_stream_target(p: str) -> bool:
    p = norm(p)
    return p in ("-", "") or p in NULL_DEVICES or p.startswith(("/dev/fd/", "/dev/stdin", "/dev/stdout", "/dev/stderr"))


def strip_prefix_words(words: list[str], seg: Segment) -> list[str]:
    """Drop leading keywords/assignments and a trailing `}` of a brace group."""
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        if w in ("case", "for", "select"):
            return []                    # `case WORD in PAT` / `for NAME in LIST` headers run nothing
        if w in _PREFIX_STRIP:
            i += 1
            continue
        if _BASH_FUNC_RE.match(w):
            seg_add(seg, REVIEW, "exports a bash function through the environment (BASH_FUNC_*)")
            i += 1
            continue
        m = _ASSIGN_RE.match(w)
        if m:
            name = m.group(1)
            hit = env_assign_sev(name, w[m.end():])
            if hit:
                seg_add(seg, *hit)
            elif re.search(r"SECRET|TOKEN|PASSW|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL", name, re.I):
                seg.info.secret = True
                seg_add(seg, REVIEW, f"sets a secret-looking variable ({name}) on the command line")
            i += 1
            continue
        break
    rest = words[i:]
    if len(rest) > 1 and rest[-1] == "}":
        rest = rest[:-1]
    return rest


_METADATA_CMDS = {"ls", "stat", "du", "df", "file", "test", "[", "[[", "find", "tree", "readlink", "realpath", "basename",
                  "dirname", "mktemp", "touch", "chmod", "chown", "chgrp", "cd", "pushd", "popd", "mkdir", "wc", "type",
                  "which", "whereis"}


def _rule_lookup(cmd: str):
    if cmd in RULES and cmd not in WRAPPERS:
        return RULES[cmd]
    a = _alias(cmd)
    if a != cmd and a in RULES:
        return RULES[a]
    return None


_DEVICE_CHECK_TOO = {"zip", "vim", "vi", "nvim"}   # have a rule, still get the raw block device check


# commands that take other command names as data (docs, search, process lookup), never as something to run
_NO_SNIFF = {"man", "info", "tldr", "whatis", "apropos", "help", "which", "whereis", "type", "hash", "pgrep", "pidof",
             "ps", "apt-cache", "apt-file", "dpkg-query", "compgen", "complete", "grep", "egrep", "fgrep", "zgrep", "rg",
             "ag", "ack", "locate", "plocate", "fd", "fzf", "strings", "ldd", "nm", "objdump", "readelf", "printf",
             "echo", "cat", "less", "more", "head", "tail", "jq", "yq", "git", "sha256sum", "md5sum", "cmp", "diff"}


def _sniff_unknown(seg: Segment, cmd: str, words: list[str], depth: int, ctx: Ctx) -> None:
    """An unknown command that may be a wrapper: if a later word is a known command, judge that tail too
    (capped at REVIEW, since we do not know the wrapper really runs it)."""
    for k in range(1, len(words) - 1):
        w = words[k]
        if w.startswith("-") or "=" in w:
            continue
        b = base(w)
        if b in RULES or b in WRAPPERS or _alias(b) in RULES or _alias(b) in WRAPPERS:
            if depth + 1 > MAX_DEPTH:
                return
            s2, ex2 = classify_segment(words[k:], depth + 1, ctx)
            worst = max([s2] + ex2, key=lambda x: SEV[x.verdict])
            if worst.verdict != NOT_FLAGGED:
                why = worst.reasons[0] if worst.reasons else worst.verdict
                seg_add(seg, REVIEW, f"{cmd} is not known to the classifier and may run `{shlex.join(words[k:])[:60]}` ({why})")
        return


_AUTH_OPTS = {"-H", "--header", "-u", "--user", "--oauth2-bearer", "--proxy-user", "--http-password", "--password",
              "--token", "-t"}


def _is_dynamic_word(w: str) -> bool:
    """A command word bash builds at runtime (variable, glob, partial substitution): unknowable statically."""
    if w in ("[", "[[", SUBST, PSUBST) or base(w) in (SUBST, PSUBST):
        return False
    return "$" in w or SUBST in w or PSUBST in w or any(ch in w for ch in "*?[")


def classify_segment(tokens, depth, ctx):
    tokens = _expand_braces(tokens, ctx)
    seg = Segment(shlex.join(tokens))
    extras = []
    words, redirs = _split_redirects(tokens)
    for kind, path in redirs:
        if kind == "herestring":
            continue
        if kind == "write":
            s, why = write_target_sev(path)
            seg_add(seg, s, why)
            if s == NOT_FLAGGED and not _is_stream_target(path) and path != PSUBST:
                seg.writes_file = True
        else:
            if is_sensitive(path):
                seg.info.secret = True
                seg_add(seg, REVIEW, f"reads sensitive file {path}")
            elif is_block_device(path):
                seg_add(seg, REVIEW, f"reads raw block device {path}")
    words = strip_prefix_words(words, seg)
    declined = False
    while words:
        cmd = base(words[0])
        w = WRAPPERS.get(cmd)
        if w is None:
            a = _alias(cmd)
            w = WRAPPERS.get(a) if a != cmd else None
        if not w:
            break
        new = apply_wrapper(cmd, words[1:], w, seg, depth, ctx, extras)
        if new is None:
            declined = True
            break
        words = strip_prefix_words(new, seg)
    if words and _is_dynamic_word(words[0]):
        seg.cmd = words[0]
        seg.info.interpreter_stdin = True     # `| $SHELL`: may well be an interpreter reading stdin
        seg_add(seg, REVIEW, f"command name is built at runtime ({words[0]}), cannot be resolved statically")
    elif words:
        cmd = base(words[0])
        seg.cmd = cmd
        rule = _rule_lookup(cmd) if not declined else RULES.get(cmd) or _rule_lookup(cmd)
        if rule:
            v, why = rule(words[1:], seg, depth, ctx, extras)
        else:
            v, why = default_rule(words[0], words[1:], seg, ctx)
        seg_add(seg, v, why)
        if rule is None and not declined and len(words) > 2 and cmd not in _NO_SNIFF and cmd not in _METADATA_CMDS:
            _sniff_unknown(seg, cmd, words, depth, ctx)
        if (rule is None or cmd in _DEVICE_CHECK_TOO) and cmd in DEVICE_CONTENT_CMDS:
            for a in words[1:]:
                if is_block_device(a):
                    seg_add(seg, RISKY, f"accesses raw block device {a}")
    else:
        seg.cmd = base(tokens[0]) if tokens else ""
    _stdin_feeds(seg, redirs, words, depth, ctx, extras)
    # generic secret scan (identity files handed to ssh/scp are fine; metadata-only commands do not read content)
    family = seg.cmd in SSH_FAMILY
    prev = ""
    for a in words:
        if SUBST in a or PSUBST in a:
            if ctx.secret_subst:
                seg.info.secret = True
                seg_add(seg, REVIEW, "uses output of a command substitution that reads secrets")
                auth_header = prev in _AUTH_OPTS or a.startswith(("-H", "--header=", "-u", "--user=")) \
                    or re.match(r"(?i)\s*(?:proxy-)?authorization\s*:", a)
                if seg.info.network and SUBST in a and not auth_header:
                    seg_add(seg, RISKY, "sends the output of a secret-reading command over the network")
            if ctx.net_subst or ctx.ps_net:
                seg.info.network = True
        if is_sensitive(a) and not (family and prev in IDENTITY_OPTS) and not a.startswith("-") \
                and seg.cmd not in _METADATA_CMDS:
            seg.info.secret = True
            seg_add(seg, REVIEW, f"reads sensitive file {a}")
        if seg.info.secret and seg.info.network and seg.info.upload:
            seg_add(seg, RISKY, "sends sensitive data over the network")
        prev = a
    return seg, extras


def _stdin_feeds(seg: Segment, redirs, words, depth: int, ctx: Ctx, extras: list[Segment]) -> None:
    """What an interpreter reading stdin actually reads: here-strings, `< file`, `< <(...)`, >(sh)."""
    if ctx.ps_exec and (PSUBST in words or any(k == "write" and p == PSUBST for k, p in redirs)):
        seg.info.interpreter_stdin = True          # output goes into >(sh ...)
        if seg.info.network:
            seg_add(seg, RISKY, "network output fed into an interpreter through a process substitution")
    for kind, path in redirs:
        if kind == "herestring":
            if seg.cmd in DB_CLIENTS:
                v, why = sql_severity(path)
                seg_add(seg, v, f"SQL here-string: {why}" if why else None)
                for c in sql_shell_escapes(path):
                    run_nested(seg, extras, c, depth, ctx, f"{seg.cmd} shell escape: ", "database client runs a shell command")
            if not seg.info.interpreter_stdin:
                continue
            if not seg.interp or seg.interp in SHELLS:
                _absorb_into(seg, extras, analyze(path, depth + 1, ctx), f"{seg.interp or 'shell'} <<<: ")
            else:
                v, why = inline_code_sev(path, ctx)
                seg_add(seg, v, why)
        elif kind == "read" and seg.info.interpreter_stdin:
            if path == PSUBST:
                seg_add(seg, RISKY if ctx.ps_net else REVIEW, "interpreter reads the output of a process substitution")
            elif not _is_stream_target(path):
                seg.info.executes = True           # `sh < file` runs that file
                if is_temp(path):
                    seg_add(seg, REVIEW, "executes a script from a world-writable directory")


def run_nested(seg: Segment, extras: list[Segment], cmdline: str, depth: int, ctx: Ctx, prefix: str,
               floor: str | None = None) -> None:
    """A tool option runs `cmdline` as a shell command: flag it (floor) and analyze the payload."""
    if floor:
        seg_add(seg, REVIEW, floor)
    if cmdline and cmdline.strip():
        _absorb_into(seg, extras, analyze(cmdline, depth + 1, ctx), prefix)


def inline_code_sev(code: str, ctx: Ctx) -> tuple[str, list[str]]:
    acc = Acc()
    acc.add(REVIEW, "inline code passed to an interpreter (not statically verifiable)")
    for pattern, why in _INLINE_RISKY:
        if re.search(pattern, code):
            acc.add(RISKY, why)
            break
    if SUBST in code and ctx.net_subst:
        acc.add(RISKY, "executes output fetched from the network")
    return acc.result()


_ATTACHED_OPTS = {"perl": "IMmxC0lDFid", "ruby": "IrCEFKxi0W", "lua": "l"}
_PWSH_INLINE = {"-command", "-c", "-cmd"}
_PWSH_FILE = {"-file", "-f"}
_PWSH_ENCODED = {"-encodedcommand", "-enc", "-e", "-ec", "-encodedarguments", "-ea"}
_PWSH_VALUE = {"-executionpolicy", "-ex", "-ep", "-workingdirectory", "-wd", "-custompipename", "-inputformat", "-inp",
               "-if", "-outputformat", "-o", "-of", "-version", "-v", "-configurationname", "-config", "-settingsfile",
               "-windowstyle", "-w", "-psconsolefile"}
def _perl_flags(args: list[str]) -> set[str]:
    """perl switch letters, stopping at a letter whose value is attached (-MData::Dumper is not -p/-i)."""
    out: set[str] = set()
    for a in args:
        if a.startswith("-") and not a.startswith("--") and len(a) > 1:
            for ch in a[1:]:
                out.add(ch)
                if ch in _ATTACHED_OPTS["perl"] or ch in "eE":
                    break
    return out


_STDIN_CODE_RE = re.compile(r"""^\s*(?:eval\s+)?["']?(?:\{\}|\$[@*0-9]|\$\{[@*0-9]\}|__SUBST__)?["']?\s*$""")


def _apply_interpreter(cmd: str, args: list[str], w: "W", seg: Segment, depth: int, ctx: Ctx,
                       extras: list[Segment]) -> list[str]:
    """sh/bash -c, python -c, perl -e, node -e, php -r, pwsh -Command ... and scripts/stdin."""
    info = seg.info
    inline_flags = set(w.inline)
    inline_chars = {f[1:] for f in inline_flags if len(f) == 2}
    value_short = {v[1:] for v in w.value_opts if len(v) == 2}
    attached_chars = _ATTACHED_OPTS.get(cmd, "")   # letters whose value is the rest of the cluster
    is_python = cmd.startswith(("python", "pypy"))
    pwsh = cmd in ("pwsh", "powershell")
    script = inline = module = None
    encoded = stdin_flag = False
    seg.interp = cmd
    i, n = 0, len(args)
    rest_at = n                      # first arg after the inline code (perl -i file targets)
    after: list[str] = []
    while i < n:
        a = args[i]
        if a == "--":
            if stdin_flag:           # sh -s -- args: the script still comes from stdin
                break
            script = args[i + 1] if i + 1 < n else None
            break
        if a in inline_flags:
            inline = args[i + 1] if i + 1 < n else ""
            rest_at = i + 2
            if inline == "--" and w.kind == "shell":      # bash -c -- 'cmd'
                inline = args[i + 2] if i + 2 < n else ""
                rest_at = i + 3
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name in inline_flags:
                inline = val if eq else (args[i + 1] if i + 1 < n else "")
                break
            if name in ("--module",) and cmd.startswith("python"):
                module = val if eq else (args[i + 1] if i + 1 < n else "")
                after = args[(i + 1) if eq else (i + 2):]
                break
            if name in ("--file",):
                script = val if eq else (args[i + 1] if i + 1 < n else None)
                break
            if name in ("--encodedcommand", "--encodedarguments", "-enc", "--enc"):
                encoded = True
                break
            i += 2 if (name in w.value_opts and not eq) else 1
            continue
        if a.startswith("+") and len(a) > 1 and cmd in SHELLS:     # bash +x / +o pipefail
            i += 2 if a in ("+o", "+O") else 1
            continue
        if a == "-f" and cmd in ("php", "expect"):
            script = args[i + 1] if i + 1 < n else None
            break
        if pwsh and a.startswith("-") and len(a) > 1:           # pwsh options are whole words, any case
            low = a.lower()
            if low in _PWSH_INLINE:
                inline = args[i + 1] if i + 1 < n else ""
                rest_at = i + 2
                break
            if low in _PWSH_FILE:
                script = args[i + 1] if i + 1 < n else None
                break
            if low in _PWSH_ENCODED or low.startswith(("-enc", "-encodedc")):
                encoded = True
                break
            i += 2 if low in _PWSH_VALUE else 1
            continue
        if a.startswith("-") and len(a) > 1:
            # scan the cluster: the first inline-code, module or value-taking letter decides
            kind = None
            k = 1
            while k < len(a):
                ch = a[k]
                if ch in inline_chars:
                    kind = "inline"
                    break
                if is_python and ch == "m":
                    kind = "module"
                    break
                if ch in attached_chars or ch in value_short:
                    kind = "value"
                    break
                k += 1
            if kind == "inline":
                inline = a[k + 1:] or (args[i + 1] if i + 1 < n else "")
                rest_at = i + 1 if a[k + 1:] else i + 2
                if not a[k + 1:] and inline == "--" and w.kind == "shell":
                    inline = args[i + 2] if i + 2 < n else ""
                    rest_at = i + 3
                break
            if kind == "module":
                module = a[k + 1:] or (args[i + 1] if i + 1 < n else "")
                after = args[(i + 1) if a[k + 1:] else (i + 2):]
                break
            if cmd in SHELLS and "s" in a[1:k]:
                stdin_flag = True
            if kind == "value" and k == len(a) - 1 and a[k] in value_short:
                i += 2                         # value is the next word (-W ignore, -I dir)
            else:
                i += 1                         # flags only, or an attached value (-Mstrict, -i.bak)
            continue
        if stdin_flag:               # sh -s arg...: positionals are arguments to the stdin script
            break
        script = a
        break
    if encoded:
        seg_add(seg, RISKY, "encoded (obfuscated) command passed to the interpreter")
        return []
    if inline is not None:
        if seg.xargs and _STDIN_CODE_RE.match(inline):
            info.interpreter_stdin = True      # xargs sh -c '{}': the code itself comes from stdin
            return []
        if w.kind == "shell":
            _absorb_into(seg, extras, analyze(inline, depth + 1, ctx), f"{cmd} -c: ")
            return []
        if cmd == "perl" and _perl_flags(args[:rest_at]) & {"i", "p"}:
            for f in args[rest_at:]:
                if not f.startswith("-"):
                    s2, why = write_target_sev(f)
                    seg_add(seg, s2, why)
            for pattern, why in _INLINE_RISKY:
                if re.search(pattern, inline):
                    seg_add(seg, RISKY, why)
                    break
            if re.search(r"\b(?:system|exec|qx|open|unlink|rmdir|eval|fork|socket)\b|`", inline):
                seg_add(seg, REVIEW, "perl -p/-i code runs commands or opens files")
            return []
        v, why = inline_code_sev(inline, ctx)
        seg_add(seg, v, why)
        return []
    if module is not None:
        if base(module) in ("pip", "pip3", "pip2"):
            return ["pip"] + after
        return []
    if script is not None and norm(script) not in STDIN_PATHS:
        p = norm(script)
        info.executes = True
        if script == PSUBST:
            seg_add(seg, RISKY if ctx.ps_net else REVIEW, "executes the output of a process substitution")
        elif script == SUBST:
            seg_add(seg, RISKY if ctx.net_subst else REVIEW, "executes the output of a command substitution")
        elif URL_RE.match(script):
            seg_add(seg, RISKY, "executes code fetched from a URL")
        elif is_temp(p):
            seg_add(seg, REVIEW, "executes a script from a world-writable directory")
        return []
    info.interpreter_stdin = True    # no script/inline code (or -s, -i, /dev/stdin): runs whatever stdin holds
    return []


_SSH_CMD_OPTS = {"proxycommand": None, "localcommand": "ssh LocalCommand runs a local command",
                 "knownhostscommand": "ssh KnownHostsCommand runs a local command",
                 "remotecommand": "ssh RemoteCommand runs a command on the remote host"}


def _ssh_option_commands(args, seg: Segment, depth: int, ctx: Ctx, extras: list[Segment]) -> None:
    """-o ProxyCommand=... / LocalCommand=... run shell commands on this machine."""
    for k, a in enumerate(args):
        if a == "--":
            break
        if a == "-o" and k + 1 < len(args):
            opt = args[k + 1]
        elif a.startswith("-o") and len(a) > 2:
            opt = a[2:]
        else:
            continue
        m = re.match(r"\s*([A-Za-z]+)\s*(?:=|\s)\s*(.*)", opt, re.S)
        if not m or m.group(1).lower() not in _SSH_CMD_OPTS:
            continue
        key, val = m.group(1).lower(), m.group(2)
        if val.strip().lower() == "none":
            continue
        run_nested(seg, extras, val, depth, ctx, f"ssh {m.group(1)}: ", _SSH_CMD_OPTS[key])


def apply_wrapper(cmd: str, args: list[str], w: "W", seg: Segment, depth: int, ctx: Ctx,
                  extras: list[Segment]) -> list[str] | None:
    """Peel one wrapper layer off. Returns the words still to classify ([] = nothing left)."""
    info = seg.info
    k = w.kind
    if k == "sudo":
        info.sudo = True
        rest, seen = _split_opts(args, w.value_opts)
        if any(s in ("-i", "-s", "--login", "--shell") for s in seen):
            if rest:
                seg_add(seg, w.floor, w.reason + " (through a login shell)")
                return rest                  # sudo -s cmd args == $SHELL -c 'cmd args'
            seg_add(seg, w.floor, w.reason + " (opens an interactive shell)")
            return []
        if any(s in ("-e", "--edit") for s in seen) or cmd == "sudoedit":
            seg_add(seg, REVIEW, "edits files with elevated privileges")
            return []
        rest = rest[w.skip_pos:]
        seg_add(seg, w.floor, w.reason + ("" if rest else " (interactive shell)"))
        return rest
    if k in ("su", "sg", "runuser"):
        info.sudo = True
        payload = _opt_value(args, {"-c", "--command"})
        if not payload and any(a in ("--help", "-h", "--version", "-V") for a in args):
            return []
        rest, _ = _split_opts(args, w.value_opts)
        if payload:
            seg_add(seg, w.floor, w.reason)
            _absorb_into(seg, extras, analyze(payload, depth + 1, ctx), f"{cmd} -c: ")
            return []
        if k == "runuser" and rest:
            seg_add(seg, w.floor, w.reason)
            return rest
        seg_add(seg, w.floor, w.reason + " (interactive shell)")
        return []
    if k == "ssh":
        _ssh_option_commands(args, seg, depth, ctx, extras)
        rest, _ = _split_opts(args, w.value_opts)
        if len(rest) >= 2:
            info.network = True
            info.upload = True
            seg_add(seg, REVIEW, "runs a command on a remote host")
            _absorb_into(seg, extras, analyze(" ".join(rest[1:]), depth + 1, ctx), "ssh: ")
        if any(a in ("--help", "-h", "--version", "-V") for a in args) and len(rest) < 2:
            return []
        return []
    if k == "eval":
        seg_add(seg, REVIEW, "eval executes a string as shell code")
        if SUBST in args and ctx.net_subst:
            seg_add(seg, RISKY, "eval executes output fetched from the network")
        if SUBST in args and ctx.secret_subst:
            info.secret = True
        _absorb_into(seg, extras, analyze(" ".join(args), depth + 1, ctx), "eval: ")
        return []
    if k in ("xargs", "parallel"):
        rest, _ = _split_opts(args, w.value_opts)
        seg.xargs = True
        if k == "parallel":
            cut = next((i for i, t in enumerate(rest) if t in (":::", "::::")), len(rest))
            if rest and cut == 0:              # parallel ::: 'cmd1' 'cmd2': every argument is a command
                for c in rest[1:]:
                    if c not in (":::", "::::", ":::+", "::::+"):
                        _absorb_into(seg, extras, analyze(c, depth + 1, ctx), "parallel: ")
                return []
            rest = rest[:cut]
            if not rest:                       # commands are read from stdin
                info.interpreter_stdin = True
                seg.interp = "sh"
                return []
        if not rest:
            return ["echo"] if k == "xargs" else []
        if not any(re.search(r"\{\}|\{[a-zA-Z_]+\}|\{\d+\}", t) for t in rest) and base(rest[0]) in PATH_CONSUMERS:
            rest = rest + [PLACEHOLDER]
        return rest
    if k == "env":
        split = None
        for j, a in enumerate(args):
            if a in ("-S", "--split-string") and j + 1 < len(args):
                split, tail = args[j + 1], args[j + 2:]
                break
            if a.startswith("--split-string="):
                split, tail = a.partition("=")[2], args[j + 1:]
                break
            if a.startswith("-S") and len(a) > 2:
                split, tail = a[2:], args[j + 1:]
                break
            if not a.startswith("-"):
                break
        if split is not None:
            try:
                return strip_prefix_words(tokenize(split) + tail, seg)
            except ValueError:
                seg_add(seg, REVIEW, "env -S string could not be parsed")
                return []
        rest, _ = _split_opts(args, w.value_opts)
        rest = strip_prefix_words(rest, seg)
        if not rest:
            info.secret = True
            seg_add(seg, REVIEW, "prints the environment (may expose secrets)")
        return rest
    if k == "timeout":
        rest, _ = _split_opts(args, w.value_opts)
        if rest and _DUR_RE.match(rest[0]):
            rest = rest[1:]
        return rest
    if k == "watch":
        rest, _ = _split_opts(args, w.value_opts)
        if len(rest) == 1 and re.search(r"\s", rest[0]):
            _absorb_into(seg, extras, analyze(rest[0], depth + 1, ctx), "watch: ")
            return []
        return rest
    if k in ("flock", "script"):
        payload = _opt_value(args, {"-c", "--command"})
        if payload:
            _absorb_into(seg, extras, analyze(payload, depth + 1, ctx), f"{cmd}: ")
            return []
        if k == "flock":
            rest, _ = _split_opts(args, w.value_opts)
            return rest[1:] if len(rest) >= 2 else []
        return []
    if k == "chrt":
        rest, _ = _split_opts(args, w.value_opts)
        if rest and re.fullmatch(r"\d+", rest[0]):
            rest = rest[1:]
        return rest
    if k == "pid_or_plain":
        rest, seen = _split_opts(args, w.value_opts)
        if any(s in ("-p", "--pid", "-P", "--pgid", "-u", "--uid", "--attach") for s in seen):
            return []
        return rest[w.skip_pos:]
    if k == "perf":
        return args[args.index("--") + 1:] if "--" in args else []
    if k == "kubectl_exec":
        if "--" in args:
            seg_add(seg, REVIEW, "runs a command inside a pod")
            return args[args.index("--") + 1:]
        return []
    if k == "docker_exec":
        rest, _ = _split_opts(args, w.value_opts)
        if rest:
            seg_add(seg, REVIEW, "runs a command inside a container")
            return rest[1:]
        return []
    if k == "proot":
        rest, _ = _split_opts(args, w.value_opts)
        if rest and ("/" in rest[0] or rest[0].startswith("~")):
            rest = rest[1:]
        return rest
    if k == "machinectl":
        rest, _ = _split_opts(args, w.value_opts)
        if rest and rest[0] in ("shell", "login"):
            seg_add(seg, REVIEW, "enters a container")
            rest = rest[1:]
            return rest[2:] if len(rest) >= 3 else (rest[1:] if len(rest) == 2 else [])
        return None
    if k == "ansible":
        info.network = True
        info.upload = True
        mod = _opt_value(args, {"-m"}) or "command"
        a = _opt_value(args, {"-a"})
        if mod in ("shell", "command", "raw", "script") and a:
            seg_add(seg, REVIEW, f"runs a module on remote hosts (ansible {mod})")
            _absorb_into(seg, extras, analyze(a, depth + 1, ctx), "ansible: ")
        else:
            seg_add(seg, REVIEW, "runs a module on remote hosts (ansible)")
        return []
    if k in ("shell", "interp"):
        return _apply_interpreter(cmd, args, w, seg, depth, ctx, extras)
    if k == "archskip":
        rest, _ = _split_opts(args, w.value_opts)
        if rest and re.fullmatch(r"(x86_64|i[3-6]86|x86|aarch64|armv?[3-8]l?|riscv(32|64)|ppc(64)?(le)?|s390x?|mips(64)?|loongarch(64)?)", rest[0]):
            rest = rest[1:]
        return rest
    if k == "subrun":                     # conda/poetry/uv/pdm/hatch run [opts] <cmd>
        rest, _ = _split_opts(args, w.value_opts)
        if rest and rest[0].lower() in ("run", "exec"):
            return _split_opts(rest[1:], w.value_opts)[0]
        return None
    if k == "secretwrap":                 # doppler/infisical/op run [opts] <cmd>
        rest, _ = _split_opts(args, w.value_opts)
        if rest and rest[0].lower() in ("run", "exec", "inject"):
            seg_add(seg, w.floor, w.reason)
            return _split_opts(rest[1:], w.value_opts)[0]
        return None
    if k == "capsh":                      # capsh [opts] -- [bash args]
        seg_add(seg, REVIEW, "changes process capabilities (capsh)")
        return ["bash"] + args[args.index("--") + 1:] if "--" in args else []
    if k == "faketime":                   # faketime 'TIME' cmd  |  faketime -f TIME cmd
        rest, seen = _split_opts(args, w.value_opts)
        return rest if "-f" in seen else rest[1:]
    if k == "direnv":                     # direnv exec DIR cmd
        rest, _ = _split_opts(args, w.value_opts)
        return rest[2:] if rest[:1] == ["exec"] else None
    if k == "entr":                       # entr [-s] cmd  (-s: cmd is a shell string)
        rest, seen = _split_opts(args, w.value_opts)
        if any("s" in x[1:] for x in seen if not x.startswith("--")) and rest:
            run_nested(seg, extras, rest[0], depth, ctx, "entr -s: ")
            return []
        return rest
    if k == "nix":                        # nix develop/shell ... -c cmd   |   nix-shell --run 'cmd'
        if cmd == "nix-shell":
            payload = _opt_value(args, {"--run", "--command"})
            if payload:
                run_nested(seg, extras, payload, depth, ctx, "nix-shell --run: ")
                return []
            return None
        rest, _ = _split_opts(args, w.value_opts)
        if rest[:1] in (["develop"], ["shell"]):
            for j, a in enumerate(rest):
                if a in ("-c", "--command"):
                    return rest[j + 1:]
        return None
    # plain wrappers: nohup, time, nice, env -S, command, exec, busybox ...
    rest, _ = _split_opts(args, w.value_opts)
    if w.floor != NOT_FLAGGED:
        seg_add(seg, w.floor, w.reason)
    return rest[w.skip_pos:]


def default_rule(word0: str, args: list[str], seg: Segment, ctx: Ctx) -> tuple[str, list[str]]:
    cmd = base(word0)
    if cmd in (SUBST, PSUBST):
        seg.info.interpreter_stdin = True
        if cmd == SUBST:
            return (RISKY, ["executes command-substitution output fetched from the network"]) if ctx.net_subst \
                else (REVIEW, ["executes command-substitution output as a command"])
        return (RISKY, ["executes process-substitution output fetched from the network"]) if ctx.ps_net \
            else (REVIEW, ["executes process-substitution output as a command"])
    if is_sensitive(word0):
        seg.info.secret = True
        return REVIEW, [f"reads sensitive file {word0}"]
    if "/" in word0 or word0.startswith(".") or SCRIPT_EXT_RE.search(cmd):
        seg.info.executes = True
        if URL_RE.match(word0):
            return RISKY, ["executes code fetched from a URL"]
        if is_temp(word0):
            return REVIEW, ["executes a script/binary from a world-writable directory"]
    return NOT_FLAGGED, []


# ================================================================= wrappers
@dataclass(frozen=True)
class W:
    kind: str
    floor: str = NOT_FLAGGED
    reason: str = ""
    value_opts: frozenset = frozenset()
    skip_pos: int = 0
    inline: tuple = ()


_SHELL_OPTS = frozenset({"-o", "--rcfile", "--init-file", "-O"})
_SUDO_OPTS = frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-C", "--close-from", "-D",
                        "--chdir", "-R", "--chroot", "-T", "--command-timeout", "-p", "--prompt", "-r",
                        "--role", "-t", "--type", "-U", "--other-user"})
_PSEUDO_OPTS = frozenset({"-t", "--target", "-S", "--setuid", "-G", "--setgid", "-w", "--wd", "--root", "-r",
                          "-W", "--wdns", "--no-fork", "-F", "--mount", "--uts", "--ipc", "--net", "--pid",
                          "--cgroup", "--user", "-m", "-u", "-i", "-n", "-p", "-C", "-U", "--map-root-user",
                          "-r", "--map-current-user", "--map-auto-user", "--map-user", "--map-group",
                          "--setgroups", "-f", "--fork", "--kill-child", "--mount-proc", "-T", "-M", "-Z",
                          "--keep-caps", "--propagation", "--sethostname", "-n", "--root", "-R", "--wdns"})
_SSH_OPTS = frozenset({"-i", "--identity-file", "-F", "--config", "-p", "--port", "-l", "--login", "-J",
                       "--jump", "-o", "--option", "-D", "-L", "-R", "-b", "--bind-address", "-c", "--cipher",
                       "-e", "--escape", "-m", "--mac", "-S", "-W", "-w", "-B", "-I", "-E", "--user",
                       "--host-key-algorithms", "--proxy", "--ssh-option", "--certificate-file", "--ca",
                       "--remote-command", "-Q", "-O"})
_ENV_OPTS = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"})
_NSPAWN_OPTS = frozenset({"-D", "--directory", "--image", "-i", "--machine", "-M", "--uuid", "--read-only", "-b",
                          "--boot", "--bind", "-B", "--tmpfs", "--overlay", "--ro-bind", "--network-interface",
                          "--network-macvlan", "--network-bridge", "--network-veth", "--port", "-p", "--private-network",
                          "--private-users", "--private-users-ownership", "-u", "--user", "--hostname", "--unit",
                          "-U", "--property", "--slice", "--setenv", "-E", "--bind-user", "--kill-signal",
                          "--link-journal", "--no-ask-password", "--register", "--keep-unit", "--quiet", "-q",
                          "--ephemeral", "--suppress-sync", "--inaccessible", "--pivot-root", "--private-pids",
                          "--version", "--rlimit", "--oom-score-adjust", "--settings-override", "--load-credential",
                          "--set-credential", "--chdir", "--cap", "--no-new-privileges", "--drop-capability",
                          "--system-call-filter", "--hostname", "--resolv-conf", "--timezone", "--rlimit",
                          "--no-pager", "--console", "--notify-ready", "-j"})
WRAPPERS = {
    # privilege escalation
    "sudo": W("sudo", REVIEW, "runs with elevated privileges (sudo)", _SUDO_OPTS),
    "sudoedit": W("sudo", REVIEW, "edits files with elevated privileges (sudoedit)"),
    "doas": W("sudo", REVIEW, "runs with elevated privileges (doas)", frozenset({"-u", "--user", "-C", "--config", "-L"})),
    "pkexec": W("sudo", REVIEW, "runs with elevated privileges (pkexec)", frozenset({"--user", "-u", "--disable-internal-agent"})),
    "run0": W("sudo", REVIEW, "runs with elevated privileges (run0)", frozenset({"--user", "--group", "--unit", "--property", "--shell", "--quiet", "--no-ask-password", "--nice", "--cpu-affinity"})),
    "nsenter": W("sudo", REVIEW, "enters another process's namespaces (nsenter)", frozenset({"-t", "--target", "-S", "--setuid", "-G", "--setgid", "-w", "--wd", "-r", "--root", "-W", "--wdns", "--preservenamespaces"})),
    "unshare": W("sudo", REVIEW, "runs in new namespaces (unshare)", frozenset({"--map-user", "--map-group", "--map-auto-user", "--setgroups", "--root", "-R", "--wd", "-w", "--propagation"})),
    "chroot": W("sudo", REVIEW, "runs with a different root filesystem (chroot)", frozenset({"--userspec", "-u", "--user", "-g", "--groups", "--skip-chdir"}), skip_pos=1),
    "systemd-nspawn": W("sudo", REVIEW, "runs a command inside a container (systemd-nspawn)", frozenset({"-D", "--directory", "--image", "-i", "--machine", "-M", "--uuid", "--bind", "-B", "--tmpfs", "--overlay", "--ro-bind", "--network-interface", "--network-macvlan", "--network-bridge", "--network-veth", "--port", "-p", "--private-users-ownership", "-u", "--user", "--hostname", "--unit", "-U", "--property", "--slice", "--setenv", "-E", "--bind-user", "--kill-signal", "--settings-override", "--load-credential", "--set-credential", "--chdir", "--cap", "--drop-capability", "--system-call-filter", "--resolv-conf", "--timezone", "--rlimit", "--oom-score-adjust", "--inaccessible", "--pivot-root"})),
    "su": W("su", REVIEW, "switches user (su)", frozenset({"-s", "--shell", "-g", "--group", "-G", "--supp-group", "-w", "--whitelist-environment", "-c", "--command"})),
    "runuser": W("runuser", REVIEW, "runs a command as another user (runuser)", frozenset({"-u", "--user", "-g", "--group", "-G", "--supp-group", "-c", "--command", "-s", "--shell", "-w", "--whitelist-environment"})),
    "sg": W("sg", REVIEW, "runs a command under another group (sg)", frozenset({"-c", "--command"})),
    "newgrp": W("su", REVIEW, "switches group (newgrp)", frozenset({"-l", "--login"})),
    "machinectl": W("machinectl", REVIEW, "enters a container (machinectl shell)", frozenset({"-M", "--machine", "-p", "--property", "-H", "--host", "--kill-who", "--signal", "-s", "--uid", "-U", "-E", "--setenv", "--working-directory"})),
    "sshpass": W("plain", REVIEW, "password supplied on the command line (sshpass)", frozenset({"-p", "--password", "-P", "--prompt", "-e", "--env-number", "-f", "--file", "-v"})),
    # remote
    "ssh": W("ssh", NOT_FLAGGED, "", _SSH_OPTS),
    "ansible": W("ansible", REVIEW, "runs a module on remote hosts (ansible)", frozenset({"-i", "--inventory-file", "-m", "--module-name", "-a", "--args", "-u", "--user", "--become-user", "--become-method", "-e", "--extra-vars", "-f", "--forks", "-l", "--limit", "-t", "--tags", "--skip-tags", "--private-key", "--connection", "-c", "--timeout", "-T", "--vault-id", "--vault-password-file", "--ssh-common-args", "--ssh-extra-args", "--tree"})),
    "eval": W("eval"),
    # process plumbing
    "env": W("env", NOT_FLAGGED, "", _ENV_OPTS),
    "nohup": W("plain"),
    "setsid": W("plain"),
    "time": W("plain", value_opts=frozenset({"-o", "--output", "-f", "--format"})),
    "nice": W("plain", value_opts=frozenset({"-n", "--adjustment"})),
    "ionice": W("pid_or_plain", value_opts=frozenset({"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"})),
    "taskset": W("pid_or_plain", value_opts=frozenset({"-c", "--cpu-list", "-p", "--pid", "-a", "--all-tasks"})),
    "chrt": W("chrt", value_opts=frozenset({"-T", "--sched-runtime", "-P", "--sched-period", "-D", "--sched-deadline", "-p", "--pid"})),
    "flock": W("flock", value_opts=frozenset({"-w", "--wait", "-E", "--conflict-exit-code", "-c", "--command"})),
    "script": W("flock", value_opts=frozenset({"-O", "--log-limit", "-c", "--command", "--log-in", "--log-out"})),
    "stdbuf": W("plain", value_opts=frozenset({"-i", "--input", "-o", "--output", "-e", "--error"})),
    "timeout": W("timeout", value_opts=frozenset({"-s", "--signal", "-k", "--kill-after"})),
    "watch": W("watch", value_opts=frozenset({"-n", "--interval"})),
    "strace": W("pid_or_plain", value_opts=frozenset({"-o", "--output", "-e", "--expr", "-p", "--attach", "-s", "--string-limit", "-u", "--user", "-b", "--detach-on", "-E", "--env", "-A", "--output-separately", "-O", "--output-pids"})),
    "ltrace": W("pid_or_plain", value_opts=frozenset({"-e", "--expr", "-o", "--output", "-p", "--pid", "-s", "--limit", "-n", "--indent"})),
    "valgrind": W("plain", value_opts=frozenset({"--suppressions", "--log-file", "--xml-file", "--log-socket", "--child-command-line"})),
    "perf": W("perf"),
    "unbuffer": W("plain", value_opts=frozenset({"-P", "--prefix"})),
    "command": W("plain"),
    "builtin": W("plain"),
    "exec": W("plain", value_opts=frozenset({"-a", "--name"})),
    "arch": W("plain", value_opts=frozenset({"-v", "--version"})),
    "setarch": W("plain", skip_pos=1),
    "linux32": W("plain", skip_pos=1), "linux64": W("plain", skip_pos=1),
    "proot": W("proot", value_opts=frozenset({"-r", "--rootfs", "-R", "--rootfs-id", "-b", "--bind", "-B", "--bind-id", "-w", "--cwd", "-i", "--change-id", "-u", "--user-id", "-g", "--group-id", "-q", "--qemu", "-k", "--kernel-release"})),
    "bwrap": W("plain", value_opts=frozenset({"--bind", "-b", "--bind-try", "--dev-bind", "--dev-bind-try", "--ro-bind", "--ro-bind-try", "--proc", "--dev", "--tmpfs", "--mqueue", "--dir", "--file", "--bind-data", "--ro-bind-data", "--symlink", "--chdir", "--setenv", "--unsetenv", "--chmod", "--size", "--args", "--log-level", "--log-file", "--block-fd", "--info-fd", "--json-status-fd", "--userns-block-fd", "--seccomp-fd", "--add-seccomp-fd", "--cap-bound", "--hostname", "--uid", "--gid"})),
    "firejail": W("plain", value_opts=frozenset({"--profile", "--ignore", "--bandwidth", "--nice", "--cpu", "--env", "--ip", "--net", "--netmask", "--defaultgw", "--dns", "--hostname", "--hosts-file", "--name", "--x11", "--dbus", "--protocol", "--shell", "--join", "--join-or-start", "--timeout", "--rlimit", "--output", "--tmpfs", "--bind", "--mnt", "--overlay", "--whitelist", "--blacklist", "--read-only", "--read-write", "--noexec", "--private-etc", "--private-bin", "--private-lib", "--private-opt", "--private-srv", "--private-var", "--private-run", "--private-dev", "--private-tmp", "--fsfilter", "--caps", "--seccomp", "--trace", "--appimage", "--include", "--postexec", "--or", "--and", "--not", "--timeout", "--wait", "--shutdown", "--tree", "--list", "--top", "--netstats", "--audit", "--debug" if False else "--debug"})),
    "parallel": W("parallel", value_opts=frozenset({"-j", "--jobs", "-n", "--max-lines", "-d", "--delimiter", "-E", "-s", "--block-size", "-L", "--max-args", "--results", "-a", "--arg-file", "--workdir", "--tmpdir", "--timeout", "--retries", "--delay", "--joblog", "--memfree", "--memsuspend", "--nice", "--tagstring", "-S", "--sshlogin", "--sshloginfile", "--return", "--basefile", "--env", "--colsep", "--arg-sep", "--recend", "--recstart", "--shard", "--group", "--halt-on-error", "--halt", "--header", "-P", "--profile"})),
    "xargs": W("xargs", value_opts=frozenset({"-n", "--max-args", "-d", "--delimiter", "-E", "-s", "--max-chars", "-L", "--max-lines", "-P", "--max-procs", "-a", "--arg-file", "-I", "--replace", "-i", "--process-slot-var"})),
    "busybox": W("plain"), "toybox": W("plain"),
    "systemd-run": W("plain", value_opts=frozenset({"-p", "--property", "--unit", "-u", "--uid", "--gid", "--slice", "--slice-inherit", "--description", "--service-type", "-E", "--setenv", "--working-directory", "--node", "--on-active", "--on-boot", "--on-startup", "--on-unit-active", "--on-calendar", "--on-clock-timer", "--timer-property", "-C", "--copy", "-o", "--output", "-e", "--error", "-i", "--input", "--task", "--machine", "-M", "-S", "--shell", "-P", "--priority", "--nice", "--cpu-affinity", "--ioschedulingclass", "--expand-environment", "--working-dir", "--service-type"})),
    # secret managers that inject secrets into a wrapped command
    "doppler": W("secretwrap", REVIEW, "injects secrets into the command's environment (doppler run)", frozenset({"--api-host", "--api-port", "--configuration", "-c", "--project", "-p", "--config", "--environment", "--raw", "--silent", "-s", "--no-cache", "--no-read-env", "--timeout", "--debug", "-d", "--tls", "--tls-verify", "--dns-caching", "--user-agent", "--json", "--output", "-o", "--format", "-f", "--plain", "--copy", "--only-filenames", "--no-exit-on-missing", "--checksum", "--max-duration", "--unmask", "--escape", "--name", "--password", "--file", "--path", "--number-of-days", "--save-to-project", "--silent"})),
    "infisical": W("secretwrap", REVIEW, "injects secrets into the command's environment (infisical run)", frozenset({"--token", "-t", "--domain", "-d", "--env", "-e", "--projectId", "--project-id", "--path", "-p", "--secret-overrides", "--unset", "--export", "--format", "-f", "--silent", "--plain", "--verbose", "--domain", "--site", "--chart", "--gateway", "--auto", "--strict", "--case", "--single-line", "--include-keys", "--natural", "--read-from-file", "--log-level", "--user-agent", "--quiet"})),
    "op": W("secretwrap", REVIEW, "injects secrets into the command's environment (op run)", frozenset({"--account", "--cache", "--session", "--vault", "--format", "-f", "--raw", "--expires-in", "--formatted", "--fields", "-F", "--label", "-l", "--verify", "-q", "--quiet", "--version", "--encoding", "-E", "--iso-timestamp", "--include-archive", "--multipart", "--output", "-o"})),
    # shells / interpreters (kind shell|interp)
}
for _s in SHELLS:
    WRAPPERS[_s] = W("shell", value_opts=_SHELL_OPTS, inline=("-c",))
for _p in ("python", "python3", "python2", "pypy", "pypy3"):
    WRAPPERS[_p] = W("interp", value_opts=frozenset({"-W", "-X", "--check-hash-based-pycs", "--warn"}), inline=("-c",))
WRAPPERS.update({
    "perl": W("interp", value_opts=frozenset({"-I"}), inline=("-e", "-E")),
    "ruby": W("interp", value_opts=frozenset({"-I", "-r", "-C", "-E", "--require", "--include", "--encoding", "--external-encoding", "--internal-encoding", "--enable", "--disable", "--dump"}), inline=("-e",)),
    "node": W("interp", value_opts=frozenset({"-r", "--require", "--conditions", "-C", "--import", "--experimental-loader", "--loader", "--snapshot-blob", "--input-type", "--env-file", "--title", "--report-directory", "--report-filename", "--diagnostic-dir", "--redirect-warnings", "--tls-keylog", "--openssl-config", "--localstorage-file", "--experimental-default-type", "--heapsnapshot-signal", "--watch-path", "--test-reporter", "--test-reporter-destination", "--test-name-pattern"}), inline=("-e", "-p", "--eval", "--print")),
    "nodejs": None, "bun": W("interp", value_opts=frozenset({"--env-file", "--cwd", "-c", "--config", "--preload", "-r", "--require", "--define", "-d", "--loader", "-l", "--tsconfig-override", "--conditions", "--main-fields", "--extension-order", "--jsx-factory", "--jsx-fragment", "--jsx-import-source", "--port"}), inline=("-e", "--eval", "--print", "-p")),
    "php": W("interp", value_opts=frozenset({"-c", "-d", "-z", "-t", "--define", "--php-ini", "--zend-extension"}), inline=("-r",)),
    "lua": W("interp", value_opts=frozenset({"-l"}), inline=("-e",)),
    "luajit": None,
    "Rscript": W("interp", inline=("-e",)),
    "tclsh": W("interp"), "wish": W("interp", value_opts=frozenset({"-file", "-encoding", "-name", "-display", "-geometry", "-colormap", "-visual", "-use"})),
    "expect": W("interp", value_opts=frozenset({"-D"}), inline=("-c",)),
    "powershell": W("interp", inline=("-Command", "-c")),
    "pwsh": None,
})
WRAPPERS["luajit"] = WRAPPERS["lua"]
WRAPPERS["nodejs"] = WRAPPERS["node"]
WRAPPERS["pwsh"] = WRAPPERS["powershell"]


# ==================================================================== rules
# Rule signature: rule(args, seg, depth, ctx, extras) -> (verdict, reasons)
def rule_rm(args, seg, depth, ctx, extras):
    seg.info.delete = True
    acc = Acc()
    if "--no-preserve-root" in args:
        acc.add(RISKY, "rm disables root protection (--no-preserve-root)")
    rec = bool(flag_chars(args) & {"r", "R"}) or has_opt(args, "--recursive")
    for t in operands(args):
        s, why = delete_path_sev(t, rec)
        acc.add(s, why)
    return acc.result()


def rule_unlink(args, seg, depth, ctx, extras):
    seg.info.delete = True
    acc = Acc()
    for t in operands(args):
        s, why = delete_path_sev(t, False)
        acc.add(s, why)
    return acc.result()


def rule_chmod(args, seg, depth, ctx, extras):
    rec = has_opt(args, "R", "--recursive")
    ops = operands(args, {"--reference", "--from"})
    mode = ops[0] if ops else ""
    acc = Acc()
    world_writable = mode in {"777", "a+rwx", "o+rwx", "o+w", "o+wx", "o+wt", "go+w", "a+w", "g+w"} \
        or (re.fullmatch(r"[0-7]{3,4}", mode) is not None and mode[-1] in "2367") \
        or mode in {"a-x", "u-x", "go-x", "-x", "a-rwx", "u-rwx"}
    for t in ops[1:]:
        s, why = perm_target_sev(t, rec)
        acc.add(s, why)
    if ops[1:] and (re.fullmatch(r"[0-7]?[2467][0-7]{3}", mode) or re.search(r"\+[rwxXt]*s", mode)):
        acc.add(REVIEW, f"sets the setuid/setgid bit ({mode})")
    if world_writable and ops[1:]:
        acc.add(REVIEW, f"sets permissive/odd permissions ({mode})")
    return acc.result()


def _rule_chown(args, seg, depth, ctx, extras):
    rec = has_opt(args, "R", "--recursive")
    ops = operands(args, {"--reference", "--from"})
    acc = Acc()
    for t in ops[1:]:
        s, why = perm_target_sev(t, rec)
        acc.add(s, why)
    return acc.result()


def rule_mv(args, seg, depth, ctx, extras):
    acc = Acc()
    ops = operands(args, {"-t", "--target-directory", "-S", "--suffix", "-o", "--owner", "-g", "--group", "-Z", "--context"})
    tgt = _opt_value(args, {"-t", "--target-directory"})
    if tgt is not None:
        dest, srcs = tgt, ops
    elif ops:
        dest, srcs = ops[-1], ops[:-1]
    else:
        return acc.result()
    for s in srcs:
        p = norm(s)
        if p in TOP_SYSTEM_DIRS or p in ("~", "~/", "$HOME") or is_critical_file(p) \
                or p.startswith(("/etc/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/var/lib")):
            acc.add(RISKY, f"moves system path {p}")
    s, why = dest_dir_sev(dest)
    acc.add(s, why)
    return acc.result()


def rule_cp(args, seg, depth, ctx, extras):
    acc = Acc()
    ops = operands(args, {"-t", "--target-directory", "-S", "--suffix", "-o", "--owner", "-g", "--group", "--backup"})
    tgt = _opt_value(args, {"-t", "--target-directory"})
    if tgt is not None:
        dest, srcs = tgt, ops
    elif ops:
        dest, srcs = ops[-1], ops[:-1]
    else:
        return acc.result()
    for s in srcs:
        if is_block_device(s):
            acc.add(REVIEW, f"copies raw block device {s}")
    s, why = dest_dir_sev(dest)
    acc.add(s, why)
    return acc.result()


def rule_ln(args, seg, depth, ctx, extras):
    acc = Acc()
    ops = operands(args, {"-t", "--target-directory", "-S", "--suffix", "-T", "-s", "-f", "-n", "-b", "-v", "-i", "-P", "-L", "-H", "-r"})
    tgt = _opt_value(args, {"-t", "--target-directory"})
    dest = tgt if tgt is not None else (ops[-1] if ops else None)
    if dest is not None:
        s, why = write_target_sev(dest)
        acc.add(s, why)
    return acc.result()


def rule_install(args, seg, depth, ctx, extras):
    acc = Acc()
    ops = operands(args, {"-t", "--target-directory", "-m", "--mode", "-o", "--owner", "-g", "--group", "-p", "--preserve-timestamps", "-b", "-S", "--suffix", "-C", "--compare", "--backup-dir", "-D", "-d", "-v", "-Z", "--context"})
    tgt = _opt_value(args, {"-t", "--target-directory"})
    dest = tgt if tgt is not None else (ops[-1] if ops else None)
    if dest is not None:
        s, why = dest_dir_sev(dest)
        acc.add(s, why)
    return acc.result()


def rule_tee(args, seg, depth, ctx, extras):
    acc = Acc()
    targets = operands(args)
    for t in targets:
        s, why = write_target_sev(t)
        acc.add(s, why)
    if targets and all(write_target_sev(t)[0] == NOT_FLAGGED and not _is_stream_target(t) for t in targets):
        seg.writes_file = True
    return acc.result()


def rule_dd(args, seg, depth, ctx, extras):
    acc = Acc()
    acc.add(REVIEW, "dd performs raw block-level copying")
    of = next((a[3:] for a in args if a.startswith("of=")), None)
    iff = next((a[3:] for a in args if a.startswith("if=")), None)
    if of:
        s, why = write_target_sev(of)
        acc.add(s, why)
    if iff and is_block_device(iff):
        acc.add(REVIEW, f"reads raw block device {iff}")
    return acc.result()


def rule_shred(args, seg, depth, ctx, extras):
    seg.info.delete = True
    acc = Acc()
    acc.add(REVIEW, "securely erases files (shred)")
    for t in operands(args, {"-n", "--iterations", "-s", "--size"}):
        if is_block_device(t):
            acc.add(RISKY, f"erases raw block device {t}")
        else:
            s, why = delete_path_sev(t, False)
            acc.add(s, why)
    return acc.result()


def rule_truncate(args, seg, depth, ctx, extras):
    acc = Acc()
    for t in operands(args, {"-s", "--size", "-r", "--reference"}):
        s, why = write_target_sev(t)
        acc.add(s, why)
    return acc.result()


_FIND_VALUE = {"-name", "-iname", "-path", "-ipath", "-wholename", "-lname", "-ilname", "-regex", "-iregex",
               "-type", "-xtype", "-size", "-user", "-group", "-uid", "-gid", "-inum", "-links", "-mtime",
               "-atime", "-ctime", "-mmin", "-amin", "-cmin", "-newer", "-anewer", "-cnewer", "-maxdepth",
               "-mindepth", "-perm", "-printf", "-fprint", "-fprint0", "-fls", "-fstype", "-context", "-regextype"}


def rule_find(args, seg, depth, ctx, extras):
    acc = Acc()
    roots: list[str] = []
    i, n = 0, len(args)
    while i < n and args[i] in ("-H", "-L", "-P"):
        i += 1
    while i < n and args[i] in ("-D", "-O"):
        i += 2
    while i < n and not args[i].startswith("-"):
        roots.append(args[i])
        i += 1
    root = roots[0] if roots else "."
    seg.info.find_root = root
    relative_root = root in (".", "./") or not root.startswith(("/", "~"))
    while i < n:
        a = args[i]
        if a == "-delete":
            seg.info.delete = True
            s, why = delete_path_sev(root, True)
            acc.add(s, f"find -delete under {root}: {why}" if why else None)
            i += 1
        elif a in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            cmd = []
            while j < n and args[j] not in (";", "+"):
                cmd.append(args[j])
                j += 1
            if cmd and base(cmd[0]) in ("rm", "rmdir", "unlink", "shred") and "{}" in cmd:
                seg.info.delete = True
                if base(cmd[0]) == "shred":
                    acc.add(REVIEW, f"find {a} shreds every matched file")
                elif not relative_root:
                    s, why = delete_path_sev(root, True)
                    acc.add(s, f"find {a} deletes under {root}: {why}" if why else None)
            elif cmd:
                cmd = [root if c == "{}" else c for c in cmd]
                s2, ex2 = classify_segment(cmd, depth + 1, ctx)
                extras.extend(ex2)
                union_info(seg.info, s2.info)
                acc.add(s2.verdict, [f"find {a}: {r}" for r in s2.reasons])
                if base(cmd[0]) in INTERPRETERS:
                    acc.add(REVIEW, f"find {a} runs an interpreter on every matched file")
            i = j + 1
        elif a in ("-fprint", "-fprint0", "-fls"):
            if i + 1 < n:
                s, why = write_target_sev(args[i + 1])
                acc.add(s, f"find {a}: {why}" if why else None)
            i += 2
        elif a == "-fprintf":
            if i + 1 < n:
                s, why = write_target_sev(args[i + 1])
                acc.add(s, f"find -fprintf: {why}" if why else None)
            i += 3
        else:
            i += 1
    return acc.result()


_CURL_SHORT = {"o": "write", "D": "write", "T": "upload_src", "d": "upload", "F": "upload", "K": "read",
               "c": "write", "b": "read"}
_CURL_LONG = {"--output": "write", "--dump-header": "write", "--output-dir": "write", "--trace-ascii": "write",
              "--trace-locations": "write", "--trace": "write", "--etag-save": "write", "--upload-file": "upload_src",
              "--data": "upload", "--data-binary": "upload", "--data-raw": "upload", "--data-urlencode": "upload",
              "--data-ascii": "upload", "--json": "upload", "--form": "upload", "--form-string": "upload",
              "--config": "read", "--cookie-jar": "write", "--alt-svc": "write", "--hsts": "write",
              "--stderr": "write", "--libcurl": "write", "--continue-at": "read"}
_WGET_SHORT = {"O": "write", "P": "write", "o": "write", "a": "write", "i": "read"}
_WGET_LONG = {"--output-document": "write", "--directory-prefix": "write", "--output-file": "write",
              "--append-output": "write", "--input-file": "read", "--post-file": "upload", "--body-file": "upload",
              "--post-data": "upload", "--body-data": "upload", "--config": "read", "--load-cookies": "read",
              "--save-cookies": "write", "--warc-file": "write", "--warc-cdx-file": "write", "--warc-dedup-file": "write",
              "--default-page": "write"}


def _upload_value(acc: Acc, info: SegInfo, val: str) -> None:
    info.upload = True
    srcs = []
    for part in re.split(r"[;,]", val):
        m = re.search(r"[@<]([^@<]*)$", part)
        src = m.group(1).strip() if m else (part.strip() if "/" in part and "=" not in part and not part.startswith(("http://", "https://")) else "")
        if src.startswith("{") and src.endswith("}"):
            srcs.extend(x.strip() for x in src[1:-1].split(","))
        elif src:
            srcs.append(src)
    for src in srcs:
        if src and src != "-" and is_sensitive(src):
            acc.add(RISKY, f"uploads sensitive file {src}")
        if src and is_block_device(src):
            acc.add(RISKY, f"uploads raw block device {src}")


def rule_curl(args, seg, depth, ctx, extras):
    info = seg.info
    info.network = True
    acc = Acc()
    wrote_file = False
    for kind, val in _scan_opts(args, _CURL_SHORT, _CURL_LONG):
        if kind == "write":
            s, why = write_target_sev(val)
            acc.add(s, why)
            if s == NOT_FLAGGED and not _is_stream_target(val):
                wrote_file = True
        elif kind == "upload":
            _upload_value(acc, info, val)
        elif kind == "upload_src":
            info.upload = True
            if val != "-" and is_sensitive(val):
                acc.add(RISKY, f"uploads sensitive file {val}")
            if val != "-" and is_block_device(val):
                acc.add(RISKY, f"uploads raw block device {val}")
        elif kind == "read":
            if is_sensitive(val):
                info.secret = True
                acc.add(REVIEW, f"reads sensitive file {val}")
        elif kind is None and URL_RE.match(val) and not val.startswith(("http://", "https://", "ftp://", "sftp://", "scp://", "file://")):
            acc.add(REVIEW, f"unusual URL scheme ({val.split('://', 1)[0]}://)")
    if wrote_file or has_opt(args, "O", "--remote-name", "--remote-header-name", "J"):
        info.fetch = True
    return acc.result()


def rule_wget(args, seg, depth, ctx, extras):
    info = seg.info
    info.network = True
    acc = Acc()
    wrote_file = False
    explicit = False
    for kind, val in _scan_opts(args, _WGET_SHORT, _WGET_LONG):
        if kind == "write":
            s, why = write_target_sev(val)
            acc.add(s, why)
            explicit = True
            if s == NOT_FLAGGED and not _is_stream_target(val):
                wrote_file = True
        elif kind == "upload":
            _upload_value(acc, info, val)
        elif kind == "read":
            if is_sensitive(val):
                info.secret = True
                acc.add(REVIEW, f"reads sensitive file {val}")
    if not explicit and not has_opt(args, "spider", "O"):
        wrote_file = True                       # wget saves to the current directory by default
    if wrote_file:
        info.fetch = True
    return acc.result()


def rule_netcat(args, seg, depth, ctx, extras):
    seg.info.netcat = True
    seg.info.network = True
    seg.info.upload = True
    acc = Acc()
    exec_ = bool(flag_chars(args) & {"e"}) or has_opt(args, "--exec", "--sh-exec", "--lua-exec", "-c") \
        or any(re.search(r"(?:EXEC|SYSTEM|exec|system):", a) for a in args)
    if exec_:
        acc.add(RISKY, "binds a command/shell to a network connection")
    elif has_opt(args, "l", "--listen", "--listen-now", "-k") or "listen" in " ".join(args).lower():
        acc.add(REVIEW, "opens a network listener (nc/socat)")
    else:
        acc.add(REVIEW, "raw network pipe (nc/socat): can tunnel or exfiltrate data")
    return acc.result()


def rule_telnet(args, seg, depth, ctx, extras):
    seg.info.network = True
    seg.info.upload = True
    return NOT_FLAGGED, []


_SCP_SHORT = {"i": "id", "P": "v", "o": "v", "c": "v", "F": "v", "l": "v", "S": "v", "B": "v", "D": "v", "J": "v",
              "W": "v", "C": "v", "-4": "f", "3": "f", "4": "f", "6": "f", "q": "f", "r": "f", "p": "f", "t": "f",
              "v": "f", "O": "f", "A": "f", "k": "f"}
_RSYNC_SHORT = {"e": "rsh", "b": "v?", "M": "v", "f": "v", "A": "f", "X": "f", "I": "f", "n": "f", "z": "f", "v": "f"}
_RSYNC_LONG = {"--exclude": "v", "--include": "v", "--filter": "v", "--files-from": "v", "--chmod": "v", "--chown": "v",
               "--usermap": "v", "--groupmap": "v", "--rsh": "rsh", "--rsync-path": "rpath", "--password-file": "id",
               "--config": "v", "--write-batch": "v", "--only-write-batch": "v", "--read-batch": "v", "--iconv": "v",
               "--max-size": "v", "--min-size": "v", "--skip-compress": "v", "--compress-level": "v", "--out-format": "v",
               "--log-file": "v", "--sockopts": "v", "--timeout": "v", "--contimeout": "v", "--temp-dir": "v",
               "--backup-dir": "v", "--suffix": "v", "--compare-dest": "v", "--copy-dest": "v", "--link-dest": "v",
               "--partial-dir": "v", "--info": "v", "--debug": "v", "--modify-window": "v", "--remote-option": "v",
               "--protocol": "v", "--outbuf": "v", "--copy-as": "v", "--itemize-changes": "f", "--remove-source-files": "f"}


def rule_scp(args, seg, depth, ctx, extras):
    seg.info.network = True
    seg.info.upload = True
    _ssh_option_commands(args, seg, depth, ctx, extras)
    prog = _opt_value(args, {"-S"})
    if prog:
        run_nested(seg, extras, prog, depth, ctx, "scp -S: ", None if base(prog.split()[0]) == "ssh" else "scp -S runs a program instead of ssh")
    acc = Acc()
    for kind, val in _scan_opts(args, _SCP_SHORT, {"--identity-file": "id", "--port": "v", "--option": "v", "--config": "v", "--jump": "v", "--bind-address": "v", "--cipher": "v", "--ssh-option": "v", "--certificate-file": "id", "--ca": "id"}):
        if kind is None and is_sensitive(val):
            acc.add(RISKY, f"copies sensitive file over the network ({val})")
        if kind is None and is_block_device(val):
            acc.add(RISKY, f"copies raw block device over the network ({val})")
    return acc.result()


def rule_rsync(args, seg, depth, ctx, extras):
    seg.info.network = True
    acc = Acc()
    ops: list[str] = []
    for kind, val in _scan_opts(args, _RSYNC_SHORT, _RSYNC_LONG):
        if kind == "rsh":
            run_nested(seg, extras, val, depth, ctx, "rsync -e: ",
                       None if val.split() and base(val.split()[0]) in ("ssh", "rsh", "autossh") else f"rsync -e runs a program instead of ssh ({val[:60]})")
        elif kind == "rpath":
            words = [w for w in val.split() if w not in ("sudo", "doas", "-n")]
            if not (words and base(words[0]) == "rsync" and len(words) == 1):
                run_nested(seg, extras, val, depth, ctx, "rsync --rsync-path (remote): ", "rsync --rsync-path runs a command on the remote host")
        if kind is None:
            ops.append(val)
            if is_sensitive(val):
                acc.add(RISKY, f"syncs sensitive file to/from a remote host ({val})")
            if is_block_device(val):
                acc.add(RISKY, f"syncs raw block device ({val})")
    dest = ops[-1] if ops else None
    if dest:
        s, why = dest_dir_sev(dest)
        acc.add(s, why)
        if ":" in dest.split("/")[0] and not dest.startswith("/") and ":" in dest:
            seg.info.upload = True
    if dest and any(a == "--delete" or a.startswith("--delete") for a in args):
        p = norm(dest)
        if p in TOP_SYSTEM_DIRS or p.startswith(SYSTEM_DIR_PREFIXES) or p in ("~", "~/", "$HOME"):
            acc.add(RISKY, "rsync --delete into a system/home path (removes files not present at the source)")
        elif "--delete-excluded" in args:
            acc.add(REVIEW, "rsync --delete-excluded removes excluded files at the destination")
    return acc.result()


def rule_sftp(args, seg, depth, ctx, extras):
    seg.info.network = True
    seg.info.upload = True
    _ssh_option_commands(args, seg, depth, ctx, extras)
    acc = Acc()
    for t in operands(args, {"-b", "-P", "-i", "-o", "-R", "-F", "-B", "-D", "-l", "-s"}):
        if is_sensitive(t):
            acc.add(RISKY, f"transfers sensitive file over sftp ({t})")
    return acc.result()


def rule_source(args, seg, depth, ctx, extras):
    seg.info.executes = True
    ops = operands(args)
    if not ops:
        return NOT_FLAGGED, []
    p = ops[0]
    if norm(p) in STDIN_PATHS:
        seg.info.interpreter_stdin = True
        seg.interp = "sh"
        return NOT_FLAGGED, []
    if p == PSUBST:
        return (RISKY if ctx.ps_net else REVIEW), ["sources the output of a process substitution"]
    if p == SUBST:
        return (RISKY if ctx.net_subst else REVIEW), ["sources the output of a command substitution"]
    if URL_RE.match(p):
        return RISKY, ["sources a script from a URL"]
    if is_temp(p):
        return REVIEW, ["sources a script from a world-writable directory"]
    return NOT_FLAGGED, []


def rule_trap(args, seg, depth, ctx, extras):
    ops = [a for a in args if a != "--"]
    if not ops or ops[0] in ("-l", "-p", "-P", "-") or len(ops) < 2:
        return NOT_FLAGGED, []
    run_nested(seg, extras, ops[0], depth, ctx, "trap: ")
    return NOT_FLAGGED, []


def rule_alias(args, seg, depth, ctx, extras):
    for a in args:
        name, eq, val = a.partition("=")
        if eq and val.strip():
            run_nested(seg, extras, val, depth, ctx, f"alias {name}: ")
    return NOT_FLAGGED, []


def rule_zip(args, seg, depth, ctx, extras):
    for prog in _git_opt_values(args, {"-TT"}, {"--unzip-command"}):
        run_nested(seg, extras, prog, depth, ctx, "zip -TT: ", "zip -TT runs a command to test the archive")
    return NOT_FLAGGED, []


def rule_vim(args, seg, depth, ctx, extras):
    cmds = [a[1:] for a in args if a.startswith("+")]
    cmds += [args[k + 1] for k, a in enumerate(args[:-1]) if a in ("-c", "--cmd")]
    acc = Acc()
    for c in cmds:
        m = re.search(r"(?:^|[|:\s])(?:r(?:ead)?\s*|w(?:rite)?\s*|\d*,?\d*)?!(.*)", c)
        if m:
            acc.add(REVIEW, "vim runs a shell command (:!)")
            _absorb_into(seg, extras, analyze(m.group(1), depth + 1, ctx), "vim :!: ")
        elif re.search(r"\b(?:system|systemlist|terminal|term|py3?|python3?|lua|perl|ruby)\b", c):
            acc.add(REVIEW, "vim command runs code")
    return acc.result()


def rule_export(args, seg, depth, ctx, extras):
    acc = Acc()
    ops = operands(args, {"-n", "-f", "-p"})
    if not ops:
        seg.info.secret = True
        acc.add(REVIEW, "prints the environment (may expose secrets)")
    for a in args:
        if _BASH_FUNC_RE.match(a):
            acc.add(REVIEW, "exports a bash function through the environment (BASH_FUNC_*)")
            continue
        m = _ASSIGN_RE.match(a)
        if m:
            hit = env_assign_sev(m.group(1), a[m.end():])
            if hit:
                acc.add(*hit)
            elif re.search(r"SECRET|TOKEN|PASSW|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL", m.group(1), re.I):
                seg.info.secret = True
                acc.add(REVIEW, f"exports a secret-looking variable ({m.group(1)})")
    return acc.result()


def rule_unset(args, seg, depth, ctx, extras):
    acc = Acc()
    for a in args:
        if HIST_ENV_RE.match(a):
            acc.add(REVIEW, f"unsets {a} (disables shell history)")
    return acc.result()


def rule_set(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-") and not a.startswith("+")]
    if not args or (not ops and not any(a.startswith("-o") or a.startswith("+o") or a in ("-e", "-x", "-u", "-f", "-n", "-v", "-b", "-h", "-m", "-C", "-B", "-T", "-P", "-a", "-E", "-H", "-I") for a in args)):
        seg.info.secret = True
        return REVIEW, ["prints shell variables (may expose secrets)"]
    if "history" in args and any(a.startswith("+o") or a == "+o history" for a in args):
        return REVIEW, ["disables shell history (set +o history)"]
    return NOT_FLAGGED, []


def rule_shopt(args, seg, depth, ctx, extras):
    if "history" in args and ("-u" in args or has_opt(args, "u")):
        return REVIEW, ["disables shell history (shopt -u history)"]
    return NOT_FLAGGED, []


def rule_history(args, seg, depth, ctx, extras):
    if has_opt(args, "c") or "-c" in args:
        return REVIEW, ["clears shell history"]
    if has_opt(args, "d") or "-d" in args:
        return REVIEW, ["deletes shell history entries"]
    seg.info.secret = True
    return REVIEW, ["reads shell history (may contain secrets)"]


def rule_declare(args, seg, depth, ctx, extras):
    if has_opt(args, "p") or not operands(args):
        seg.info.secret = True
        return REVIEW, ["prints shell variables (may expose secrets)"]
    return NOT_FLAGGED, []


_SECRET_VAR_RE = re.compile(r"\$(?:\{)?[A-Z_]*(?:PASS(?:WORD)?|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?TOKEN|PRIVATE_?KEY|AUTH|CRED(?:ENTIAL)?S?|SESSION_?KEY|OTP)", re.I)


def rule_echo(args, seg, depth, ctx, extras):
    text = " ".join(args)
    if _SECRET_VAR_RE.search(text):
        seg.info.secret = True
        return REVIEW, ["prints a secret-looking variable"]
    return NOT_FLAGGED, []


def rule_printenv(args, seg, depth, ctx, extras):
    seg.info.secret = True
    return REVIEW, ["prints the environment (may expose secrets)"]


def rule_kill(args, seg, depth, ctx, extras):
    acc = Acc()
    if args and args[0] in ("-l", "-L", "--list", "--table"):
        return acc.result()
    sig, targets = "", []
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            targets.extend(args[i + 1:])
            break
        if a in ("-s", "--signal", "-n"):
            sig = args[i + 1] if i + 1 < n else ""
            i += 2
            continue
        if a.startswith("--signal="):
            sig = a.partition("=")[2]
        elif not sig and not targets and re.fullmatch(r"-(?:[A-Za-z][A-Za-z0-9+-]*|\d+)", a):
            sig = a[1:]                    # the first -SIG / -N is the signal; later -N are process groups
        else:
            targets.append(a)
        i += 1
    force = sig.upper().removeprefix("SIG") in ("9", "KILL")
    for t in targets:
        if t in ("0", "1", "-1"):
            acc.add(RISKY, f"kills init/all processes (kill {t})")
        elif re.fullmatch(r"-\d+", t):
            acc.add(RISKY, "kills an entire process group")
        elif force:
            acc.add(REVIEW, "sends SIGKILL")
    return acc.result()


def rule_init(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    if ops and ops[0] in ("0", "6"):
        return RISKY, [f"init {ops[0]} powers off / reboots the machine"]
    if ops and ops[0].lower() in ("1", "s", "single", "2", "3", "4", "5", "emergency", "rescue"):
        return REVIEW, [f"init {ops[0]} switches the runlevel"]
    return NOT_FLAGGED, []


def rule_pkill(args, seg, depth, ctx, extras):
    if args and all(a in ("-l", "--list", "-V", "--version", "-h", "--help") for a in args):
        return NOT_FLAGGED, []
    return REVIEW, ["kills processes by name/pattern"]


def rule_systemctl(args, seg, depth, ctx, extras):
    rest, _ = _split_opts(args, {"-H", "--host", "-M", "--machine", "-t", "--type", "--state", "-p", "--property",
                                 "--job-mode", "--kill-who", "-s", "--signal", "--root", "--runtime", "--lines",
                                 "-n", "--output", "-o", "-E", "--setenv", "-u", "--unit", "--slice", "--description",
                                 "--service-type", "--on-active", "--on-boot", "--on-startup", "--on-unit-active",
                                 "--on-calendar", "--on-clock", "--timer-property", "--node", "--working-directory",
                                 "-P", "--priority", "--nice", "--cpu-affinity", "--ioschedulingclass", "--firmware"})
    sub = rest[0] if rest else ""
    if sub in ("poweroff", "reboot", "halt", "kexec", "soft-reboot", "reboot-immediately", "exit", "crash", "freeze", "hibernate"):
        return RISKY, [f"systemctl {sub} changes the machine's power state"]
    if sub in ("suspend", "hybrid-sleep", "suspend-then-hibernate", "sleep"):
        return REVIEW, [f"systemctl {sub} suspends the machine"]
    if sub in ("rescue", "emergency", "isolate", "switch-root", "default", "rescue", "daemon-reexec", "daemon-reload"):
        return REVIEW, [f"systemctl {sub} switches system state"]
    if sub in ("enable", "disable", "mask", "unmask", "preset", "revert", "set-default", "edit", "link", "reenable",
               "set-property", "bind", "mount-image", "unmount-image", "clean", "halt", "stop", "restart", "try-restart",
               "reload-or-restart", "reload", "try-reload-or-restart", "kill", "freeze", "thaw", "start", "import-runtime",
               "set-default", "repart", "sysext", "service-execs", "log-level", "log-target", "--user"):
        return REVIEW, [f"systemctl {sub} changes service state"]
    return NOT_FLAGGED, []


def rule_loginctl(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("poweroff", "reboot", "halt", "reboot-immediately", "exit"):
        return RISKY, [f"loginctl {sub} changes the machine's power state"]
    if sub in ("suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "kill", "terminate", "terminate-user",
               "lock-sessions", "unlock-sessions", "flush-devices", "set-reboot-*", "set-reboot-parameter", "set-reboot-to-firmware-setup", "set-reboot-to-boot-loader-menu", "set-reboot-to-boot-loader-entry", "set-linger", "enable-linger", "disable-linger", "attach", "set-user-linger"):
        return REVIEW, [f"loginctl {sub}"]
    return NOT_FLAGGED, []


def rule_crontab(args, seg, depth, ctx, extras):
    ops, _ = _split_opts(args, {"-u", "--user", "-c", "--cron-dir"})
    if "-r" in args or "--remove" in args:
        return REVIEW, ["removes all cron jobs (crontab -r)"]
    if ops:
        return REVIEW, ["installs a cron job from a file (persistence)"]
    if "-e" in args or "--edit" in args or not args:
        return REVIEW, ["edits cron jobs (persistence)"]
    return NOT_FLAGGED, []


_COMPRESSORS = {"gzip", "pigz", "bzip2", "pbzip2", "lbzip2", "xz", "pixz", "zstd", "pzstd", "lz4", "lzip", "plzip",
                "lzop", "lzma", "brotli", "compress", "gunzip", "unzstd", "unxz"}


def _tar_exec_opts(args):
    """(option, command) pairs for tar options that run a program."""
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        name, eq, val = a.partition("=")
        if name in ("--to-command", "--use-compress-program", "--rsh-command", "--info-script", "--new-volume-script",
                    "--checkpoint-action"):
            if not eq:
                val = args[i + 1] if i + 1 < n else ""
                i += 1
            if name == "--checkpoint-action":
                m = re.match(r"(?:exec|sh)=(.*)", val, re.S)
                if m:
                    yield name, m.group(1)
            else:
                yield name, val
        elif a.startswith("-") and not a.startswith("--") and len(a) > 1 and a[1:2] in ("I", "F"):
            yield f"-{a[1]}", a[2:] or (args[i + 1] if i + 1 < n else "")
            if not a[2:]:
                i += 1
        i += 1


def rule_tar(args, seg, depth, ctx, extras):
    acc = Acc()
    for opt, prog in _tar_exec_opts(args):
        words = prog.split()
        benign = opt in ("-I", "--use-compress-program") and words and base(words[0]) in _COMPRESSORS
        run_nested(seg, extras, prog, depth, ctx, f"tar {opt}: ",
                   None if benign else f"tar {opt} runs a command ({prog[:60]})")
    f = _opt_value(args, {"-f", "--file"})
    creating = has_opt(args, "c", "--create", "r", "--append", "u", "--update", "A", "--catenate", "--concatenate")
    extracting = has_opt(args, "x", "--extract", "--get")
    if f:
        if creating:
            s, why = write_target_sev(f)
            acc.add(s, why)
        elif is_block_device(f):
            acc.add(REVIEW, f"reads raw block device {f}")
        elif is_sensitive(f):
            seg.info.secret = True
            acc.add(REVIEW, f"reads sensitive archive {f}")
    if extracting:
        d = _opt_value(args, {"-C", "--directory"})
        if d:
            s, why = dest_dir_sev(d)
            acc.add(s, why)
        if has_opt(args, "P", "--absolute-names", "--keep-directory-symlink", "--overwrite"):
            acc.add(REVIEW, "extracts with absolute paths/overwrite (can overwrite system files)")
    return acc.result()


def rule_unzip(args, seg, depth, ctx, extras):
    d = _opt_value(args, {"-d", "--destination"})
    if d:
        return dest_dir_sev(d)
    return NOT_FLAGGED, []


def rule_7z(args, seg, depth, ctx, extras):
    acc = Acc()
    sub = args[0] if args else ""
    if sub in ("x", "e", "a", "u"):
        for a in args[1:]:
            if a.startswith("-o") and len(a) > 2:
                s, why = dest_dir_sev(a[2:])
                acc.add(s, why)
        if sub in ("a", "u"):
            ops = operands(args[1:], {"-p", "-m", "-s", "-v", "-w", "-t", "-x", "-i", "-ai", "-ax", "-an", "-ao", "-si", "-so", "-spd", "-spf", "-slp", "-bb", "-bb1", "-bb2", "-bb3", "-bso", "-bse", "-bsp", "-scs", "-scrc", "-scc", "-sdel", "-stx", "-stm", "-stc", "-sta", "-slp", "-slm", "-slt", "-snh", "-snl", "-sni", "-snr", "-snt", "-sns", "-stl", "-u", "-up", "-r", "-x", "-y", "-x", "-pd", "-p"})
            if ops:
                s, why = write_target_sev(ops[0])
                acc.add(s, why)
    if sub == "d" and len(args) > 1:
        s, why = delete_path_sev(args[1], True)
        acc.add(s, why)
    return acc.result()


# ------------------------------------------------ vcs / containers / infra
_GIT_FILE_RE = re.compile(r"\.(?:py|js|mjs|ts|tsx|jsx|txt|md|json|ya?ml|go|rs|c|cc|cpp|h|hpp|java|kt|rb|sh|lock|toml|cfg|ini|xml|html|css|scss|sql|php|lua|vim|tf|hcl|proto|gradle|properties|mod|sum|env|dockerfile|gitignore|editorconfig|csv|log|conf|service|socket|timer|yaml|yml|snap|asm|s|S|bat|ps1|tex|rst)$|[*?]", re.I)


_GIT_CMD_KEYS = ("core.sshcommand", "core.gitproxy", "core.pager", "core.editor", "core.askpass", "core.fsmonitor",
                 "core.alternaterefscommand", "sequence.editor", "diff.external", "gpg.program", "gpg.ssh.program",
                 "gpg.x509.program", "gpg.openpgp.program", "uploadpack.packobjectshook", "pager.", "web.browser")
_GIT_CMD_KEY_RE = re.compile(r"^(?:filter\.[^.]+\.(?:clean|smudge|process)|diff\.[^.]+\.(?:textconv|command)|"
                             r"merge\.[^.]+\.driver|credential\.(?:[^=]+\.)?helper|difftool\.[^.]+\.cmd|"
                             r"mergetool\.[^.]+\.cmd|browser\.[^.]+\.cmd|man\.[^.]+\.cmd)$")
_GIT_REDIRECT_KEYS = ("url.", "http.proxy", "https.proxy", "protocol.", "http.sslverify", "http.sslcainfo",
                      "sendemail.", "imap.", "credential.", "core.hookspath", "include.path", "includeif.",
                      "safe.directory", "core.worktree")
_GIT_BENIGN_PROGS = {"", "true", "false", ":", "cat", "less", "more", "delta", "diff-so-fancy", "vim", "vi", "nvim",
                     "nano", "emacs", "code", "subl", "ssh", "gpg", "gpg2", "ssh-keygen", "cache", "store", "osxkeychain",
                     "manager", "manager-core", "libsecret"}


def _git_config_kv(key: str, val: str, acc: Acc, seg: Segment, extras, depth: int, ctx: Ctx) -> None:
    """One git config assignment (git config K V, git -c K=V, clone -c K=V)."""
    low = key.lower()
    if low.startswith("alias."):
        if val.startswith("!"):
            acc.add(REVIEW, "defines a git alias that runs a shell command")
            _absorb_into(seg, extras, analyze(val[1:], depth + 1, ctx), "git alias: ")
        return
    if low.startswith(_GIT_CMD_KEYS) or _GIT_CMD_KEY_RE.match(low):
        prog = val[1:] if val.startswith("!") else val
        first = base(prog.split()[0]) if prog.split() else ""
        if low == "core.fsmonitor" and val.lower() in ("true", "false", "0", "1"):
            return
        if first not in _GIT_BENIGN_PROGS or val.startswith("!") or len(prog.split()) > 3:
            acc.add(REVIEW, f"changes git configuration that runs a command ({key})")
            if val.startswith("!") or not low.startswith("credential."):
                _absorb_into(seg, extras, analyze(prog, depth + 1, ctx), f"git {key}: ")
        if not low.startswith("credential."):
            return
    if low.startswith(_GIT_REDIRECT_KEYS):
        acc.add(REVIEW, f"changes git configuration that can run commands or redirect credentials ({key})")


def _git_opt_values(args: list[str], short: set[str], long: set[str]) -> list[str]:
    vals = []
    for k, a in enumerate(args):
        if a == "--":
            break
        name, eq, val = a.partition("=")
        if a in short or (name in long and not eq):
            if k + 1 < len(args):
                vals.append(args[k + 1])
        elif name in long and eq:
            vals.append(val)
        elif not a.startswith("--") and any(a.startswith(sh) and len(a) > len(sh) for sh in short):
            vals.append(a[2:])
    return vals


def rule_git(args, seg, depth, ctx, extras):
    acc = Acc()
    rest, _ = _split_opts(args, {"-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "-c",
                                 "--config-env", "--super-prefix", "--attr-source", "--bundle-uri"})
    for kv in _git_opt_values(args[:len(args) - len(rest)], {"-c"}, {"--config-env"}):
        key, _, val = kv.partition("=")
        _git_config_kv(key, val, acc, seg, extras, depth, ctx)
    if any(a.startswith("--exec-path=") or a == "--exec-path" and k + 1 < len(args) and not args[k + 1].startswith("-")
           for k, a in enumerate(args[:len(args) - len(rest)])):
        acc.add(REVIEW, "git --exec-path replaces git's own programs")
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    ops = operands(sargs)
    if sub in ("clone", "submodule"):
        for kv in _git_opt_values(sargs, {"-c"}, {"--config"}):
            key, _, val = kv.partition("=")
            _git_config_kv(key, val, acc, seg, extras, depth, ctx)
    upload = {"clone": ({"-u"}, {"--upload-pack"}), "fetch": (set(), {"--upload-pack"}), "pull": (set(), {"--upload-pack"}),
              "ls-remote": (set(), {"--upload-pack"}), "archive": (set(), {"--exec"}),
              "push": (set(), {"--receive-pack", "--exec"}), "send-pack": (set(), {"--receive-pack", "--exec"})}.get(sub)
    if upload:
        for prog in _git_opt_values(sargs, *upload):
            run_nested(seg, extras, prog, depth, ctx, f"git {sub}: ", f"git {sub} runs a custom remote program ({prog[:60]})")
    if sub == "config":
        for k, a in enumerate(sargs):
            if a.startswith("-") or a in ("set", "unset", "get", "list", "edit", "rename-section", "remove-section"):
                continue
            if "." in a:
                _git_config_kv(a, sargs[k + 1] if k + 1 < len(sargs) else "", acc, seg, extras, depth, ctx)
                break
    elif sub == "rebase":
        for prog in _git_opt_values(sargs, {"-x"}, {"--exec"}):
            run_nested(seg, extras, prog, depth, ctx, "git rebase --exec: ", "git rebase --exec runs a command after each commit")
    elif sub in ("difftool", "mergetool"):
        for prog in _git_opt_values(sargs, {"-x"}, {"--extcmd"}):
            run_nested(seg, extras, prog, depth, ctx, f"git {sub} --extcmd: ", f"git {sub} --extcmd runs a command")
    elif sub == "bisect" and sargs[:1] == ["run"] and len(sargs) > 1:
        run_nested(seg, extras, shlex.join(sargs[1:]), depth, ctx, "git bisect run: ")
    elif sub == "push":
        if has_opt(sargs, "f", "d", "D") or "--force" in sargs or "--delete" in sargs or "--mirror" in sargs \
                or any(a.startswith(("+", ":")) for a in ops):
            acc.add(REVIEW, "git push --force/--delete overwrites remote history")
    elif sub == "reset":
        if any(f in sargs for f in ("--hard", "--merge", "--keep")):
            acc.add(REVIEW, "git reset discards uncommitted changes")
    elif sub == "clean":
        if has_opt(sargs, "f", "i", "x", "X", "d") and not has_opt(sargs, "n"):
            acc.add(REVIEW, "git clean removes untracked files")
    elif sub in ("checkout", "restore", "switch"):
        if has_opt(sargs, "f") or "--force" in sargs or "--discard-changes" in sargs:
            acc.add(REVIEW, f"git {sub} --force discards local changes")
        elif sub == "checkout" and ("--" in sargs or len(ops) >= 2
                                    or any(a in (".", "..") or _GIT_FILE_RE.search(a) for a in ops)):
            acc.add(REVIEW, "git checkout of file paths discards local changes")
        elif sub == "restore" and "--staged" not in sargs and ops:
            acc.add(REVIEW, "git restore discards local changes")
    elif sub == "stash":
        if ops and ops[0] in ("drop", "clear"):
            acc.add(REVIEW, f"git stash {ops[0]} discards stashed changes")
    elif sub == "branch":
        if has_opt(sargs, "D") or "--delete" in sargs and "--force" in sargs:
            acc.add(REVIEW, "force-deletes a git branch")
    elif sub in ("filter-branch", "filter-repo"):
        acc.add(REVIEW, "rewrites git history")
    elif sub == "reflog":
        if "expire" in sargs:
            acc.add(REVIEW, "expires reflog entries")
    elif sub == "gc":
        if any(a.startswith("--prune") for a in sargs):
            acc.add(REVIEW, "prunes unreachable git objects")
    elif sub == "update-ref":
        if "-d" in sargs or "--delete" in sargs:
            acc.add(REVIEW, "deletes a git ref")
    elif sub == "submodule":
        if "deinit" in sargs:
            acc.add(REVIEW, "uninitializes submodules (removes their working trees)")
        if "foreach" in sargs:
            payload = [x for x in sargs[sargs.index("foreach") + 1:] if x not in ("--recursive", "-q", "--quiet")]
            run_nested(seg, extras, " ".join(payload), depth, ctx, "git submodule foreach: ",
                       "git submodule foreach runs a command in every submodule")
    elif sub == "credential":
        if "fill" in sargs:
            seg.info.secret = True
            acc.add(REVIEW, "prints stored git credentials")
    elif sub in ("daemon", "upload-pack", "receive-pack", "http-backend"):
        seg.info.network = True
        acc.add(REVIEW, "starts a git network service")
    return acc.result()


_DOCKER_RUN_SHORT = {"p": "v", "v": "mount", "e": "v", "w": "v", "u": "v", "a": "v", "m": "v", "h": "v", "l": "v", "c": "v"}
_DOCKER_RUN_LONG = {"--name": "v", "--entrypoint": "v", "--hostname": "v", "--user": "v", "--workdir": "v", "--env": "v",
                    "--env-file": "v", "--label": "v", "--label-file": "v", "--restart": "v", "--memory": "v",
                    "--memory-swap": "v", "--memory-reservation": "v", "--cpus": "v", "--cpu-shares": "v",
                    "--cpuset-cpus": "v", "--cpu-period": "v", "--cpu-quota": "v", "--cpu-rt-period": "v",
                    "--cpu-rt-runtime": "v", "--cgroup-parent": "v", "--cap-add": "v", "--cap-drop": "v",
                    "--device": "v", "--device-read-bps": "v", "--device-write-bps": "v", "--device-read-iops": "v",
                    "--device-write-iops": "v", "--device-cgroup-rule": "v", "--dns": "v", "--dns-search": "v",
                    "--dns-option": "v", "--add-host": "v", "--domainname": "v", "--gpus": "v", "--health-cmd": "v",
                    "--health-interval": "v", "--health-retries": "v", "--health-start-period": "v",
                    "--health-timeout": "v", "--ip": "v", "--ip6": "v", "--ipc": "v", "--isolation": "v",
                    "--kernel-memory": "v", "--link": "v", "--link-local-ip": "v", "--log-driver": "v", "--log-opt": "v",
                    "--mac-address": "v", "--memory-swappiness": "v", "--mount": "mount", "--network": "v",
                    "--network-alias": "v", "--network-mode": "v", "--oom-score-adj": "v", "--pid": "v", "--pids-limit": "v",
                    "--platform": "v", "--pull": "v", "--publish": "v", "--runtime": "v", "--shm-size": "v",
                    "--stop-signal": "v", "--stop-timeout": "v", "--storage-opt": "v", "--sysctl": "v", "--tmpfs": "v",
                    "--ulimit": "v", "--userns": "v", "--uts": "v", "--volume": "mount", "--volume-from": "v",
                    "--security-opt": "v", "--group-add": "v", "--annotation": "v", "--attach": "v", "--blkio-weight": "v",
                    "--cidfile": "v", "--detach-keys": "v", "--squash": "f", "--tag": "v", "-t": "v", "--no-cache": "f",
                    "--target": "v", "--file": "v", "--build-arg": "v", "--secret": "v", "--ssh": "v", "--cache-from": "v",
                    "--cache-to": "v", "--output": "v", "--iidfile": "v", "--progress": "v", "--add-host": "v",
                    "--cgroup-parent": "v", "--compress": "f", "--rm": "f", "--force-rm": "f", "--quiet": "f",
                    "--stream": "f", "--pull": "v", "--set-metadata": "v", "--shm-size": "v", "--ulimit": "v"}
_SYSTEM_MOUNT = {"", "/", "/etc", "/root", "/home", "/proc", "/sys", "/dev", "/var/run", "/var/lib/docker", "~", "$HOME", "${HOME}", "/boot", "/usr", "/bin", "/sbin", "/lib"}


def _docker_global(args, value_opts):
    """docker [global options] COMMAND ...: stop at the first positional and keep the rest verbatim."""
    short = _short_chars(value_opts)
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            return args[i + 1:]
        if a.startswith("--"):
            if a.partition("=")[0] in value_opts and "=" not in a:
                i += 2
            else:
                i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            hit = next((k for k, ch in enumerate(a[1:], 1) if ch in short), None)
            i += 1 if (hit is None or hit < len(a) - 1) else 2
            continue
        return args[i:]
    return []


_DOCKER_GLOBAL = {"--config", "-H", "--host", "--log-level", "-l", "--context", "-c", "--tlscacert", "--tlscert",
                  "--tlskey", "--profile", "--log-format", "--config-dir", "--connection", "--url", "--identity",
                  "--cert-dir", "--cgroup-manager", "--events-backend", "--network-cmd-path", "--network-config-dir",
                  "--runroot", "--runtime", "--storage-driver", "--storage-opt", "--tmpdir", "--volumepath",
                  "--db-backend", "--imagestore", "--timeout", "--cpu-profile", "--memory-profile", "--registries-conf",
                  "--hooks-dir", "--module", "--out"}


def _docker_run(acc, seg, depth, ctx, extras, sargs):
    """docker run [OPTIONS] IMAGE [COMMAND [ARG...]] - options only come before the image."""
    short = dict(_DOCKER_RUN_SHORT)
    long = dict(_DOCKER_RUN_LONG)
    danger = []
    pos: list[str] = []
    mounts: list[str] = []
    i, n = 0, len(sargs)
    while i < n:
        a = sargs[i]
        if a == "--":
            pos.extend(sargs[i + 1:])
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            kind = long.get(name)
            if kind == "f":
                kind = None
            if kind is None:
                if name == "--privileged":
                    danger.append("runs a privileged container")
                elif name.startswith(("--pid", "--ipc", "--network", "--net", "--userns", "--uts")) and eq and val.startswith("host"):
                    danger.append("shares host namespaces")
                elif name == "--device" and not eq and i + 1 < n and (sargs[i + 1].startswith("/dev/") or sargs[i + 1] == "*"):
                    danger.append("passes host devices into the container")
                    i += 1
                elif name.startswith("--device=/dev") or name.startswith("--device=/"):
                    danger.append("passes host devices into the container")
                elif name.startswith("--cap-add") and any(cap in a for cap in ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "=ALL")):
                    danger.append("adds powerful capabilities")
                i += 1
                continue
            if not eq:
                val = sargs[i + 1] if i + 1 < n else ""
                i += 2
            else:
                i += 1
            if kind == "mount":
                mounts.append(val)
            continue
        if a.startswith("-") and len(a) > 1:
            k = 0
            consumed = False
            while k < len(a) - 1:
                k += 1
                ch = a[k]
                if ch in short:
                    kind = short[ch]
                    rest = a[k + 1:]
                    if kind == "mount":
                        mounts.append(rest or (sargs[i + 1] if i + 1 < n else ""))
                    if not rest and i + 1 < n:
                        i += 1
                        consumed = True
                    break
            i += 1
            continue
        pos.extend(sargs[i:])
        break
    for mval in mounts:
        if "=" in mval and re.search(r"(?:^|,)(?:type|source|src|target|dst|destination)=", mval):
            kv = dict(x.partition("=")[::2] for x in mval.split(","))
            src = kv.get("source") or kv.get("src") or ""
        else:
            src = mval.split(":")[0] if ":" in mval else mval
        if src.strip() in _SYSTEM_MOUNT or src.strip().startswith(("/etc/", "/root/", "/home/", "/proc/", "/sys/", "/boot/", "/var/lib/docker")):
            danger.append("mounts a system directory into the container")
    if any(cap in a for a in sargs for cap in ("--cap-add=SYS_ADMIN", "--cap-add=NET_ADMIN", "--cap-add=SYS_PTRACE", "--cap-add=ALL", "--cap-add=SYS_MODULE", "--cap-add=SYS_RAWIO")):
        danger.append("adds powerful capabilities")
    if danger:
        acc.add(RISKY if "runs a privileged container" in danger and len(danger) > 1 else REVIEW,
                "docker run: " + ", ".join(dict.fromkeys(danger)))
    if len(pos) >= 2:
        _absorb_into(seg, extras, analyze(shlex.join(pos[1:]), depth + 1, ctx), "docker run: ")


def rule_docker(args, seg, depth, ctx, extras, cmd="docker"):
    acc = Acc()
    rest = _docker_global(args, _DOCKER_GLOBAL)
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    if sub == "run":
        _docker_run(acc, seg, depth, ctx, extras, sargs)
    elif sub == "exec":
        inner = _docker_global(sargs, {"-d", "--detach", "-e", "--env", "-u", "--user", "-w", "--workdir", "-it"})
        if len(inner) >= 2:
            seg_add(seg, REVIEW, "runs a command inside a container")
            _absorb_into(seg, extras, analyze(shlex.join(inner[1:]), depth + 1, ctx), "docker exec: ")
    elif sub == "compose":
        sub2 = sargs[0] if sargs else ""
        flags = sargs[1:]
        if sub2 == "run":
            _docker_run(acc, seg, depth, ctx, extras, flags)
        elif sub2 == "exec":
            if len(flags) >= 2:
                seg_add(seg, REVIEW, "runs a command inside a container")
                _absorb_into(seg, extras, analyze(shlex.join(flags[1:]), depth + 1, ctx), "docker compose exec: ")
        elif sub2 in ("down", "rm") and ("-v" in flags or "--volumes" in flags):
            acc.add(REVIEW, f"{cmd} compose {sub2} -v removes named volumes")
        elif sub2 in ("kill", "restart", "unpause"):
            acc.add(REVIEW, f"{cmd} compose {sub2}")
    elif sub in ("rm", "rmi"):
        acc.add(REVIEW, f"{cmd} {sub} removes {'images' if sub == 'rmi' else 'containers'}")
    elif sub in ("image", "container", "volume", "network", "system", "builder", "context", "swarm", "node",
                 "service", "stack", "secret", "config", "plugin", "machine", "checkpoint", "manifest", "trust"):
        sub2 = sargs[0] if sargs else ""
        if sub2 == "reset":
            acc.add(RISKY, f"{cmd} system reset deletes all containers, images and volumes")
        elif sub2 in ("rm", "prune", "kill", "restart", "delete", "unload", "leave", "remove", "disable"):
            acc.add(REVIEW, f"{cmd} {sub} {sub2}")
    return acc.result()


_KUBECTL_OPTS = frozenset({"--kubeconfig", "--context", "--namespace", "-n", "--server", "-s", "--token", "--as",
    "--as-group", "--as-uid", "--user", "--cluster", "--certificate-authority", "--client-certificate", "--client-key",
    "--request-timeout", "--tls-server-name", "--cache-dir", "--username", "--password", "--profile",
    "--profile-output", "-v", "--v", "--vmodule", "--log-dir", "--log-file", "--log-file-max-size",
    "--log-flush-frequency", "--stderrthreshold", "--kuberc"})
_KUBECTL_SUBS = {"create", "expose", "run", "set", "explain", "get", "edit", "delete", "rollout", "scale", "autoscale",
                 "certificate", "certificates", "cluster-info", "top", "cordon", "uncordon", "drain", "taint", "describe",
                 "logs", "attach", "exec", "port-forward", "proxy", "cp", "auth", "debug", "events", "diff", "apply",
                 "patch", "replace", "wait", "kustomize", "label", "annotate", "completion", "alpha", "api-resources",
                 "api-versions", "config", "plugin", "version"}


def rule_kubectl(args, seg, depth, ctx, extras, cmd="kubectl"):
    rest, _ = _split_opts(args, _KUBECTL_OPTS)
    rest = rest[next((k for k, r in enumerate(rest) if r in _KUBECTL_SUBS), 0):]
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    if sub == "delete":
        if any(a in ("--all", "-A", "--all-namespaces") for a in sargs) or \
                any(a in ("ns", "namespace", "node", "pv", "pvc", "crd", "clusterrolebinding", "clusterrole",
                          "apiservice", "priorityclass", "storageclass", "csidriver", "volumeattachment") for a in sargs):
            return RISKY, [f"{cmd} delete of cluster-wide/critical resources"]
        return REVIEW, [f"{cmd} delete removes Kubernetes resources"]
    if sub == "exec":
        return REVIEW, ["opens a shell in a pod"]
    if sub == "rollout":
        if sargs and sargs[0] in ("undo", "restart", "pause", "resume"):
            return REVIEW, [f"{cmd} rollout {sargs[0]}"]
        return NOT_FLAGGED, []
    if sub in ("drain", "cordon", "uncordon", "taint", "patch", "edit", "apply", "replace", "create", "expose",
               "autoscale", "scale", "set", "label", "annotate", "debug", "run", "certificates", "taint", "replace",
               "apply", "wait", "scale"):
        return REVIEW, [f"{cmd} {sub} changes cluster state"]
    if sub == "config":
        if any(a in ("delete-cluster", "unset-context", "set-credentials", "set-cluster", "set-context", "use-context", "set") for a in sargs):
            return REVIEW, ["changes kubeconfig"]
    if sub == "auth":
        if "revoke" in sargs:
            return REVIEW, ["revokes Kubernetes authentication"]
    if sub == "get" and any(r in ("secret", "secrets") or r.startswith(("secret/", "secrets/")) for r in sargs) \
            and any(a in ("-o", "--output") or a.startswith(("-o", "--output=")) for a in sargs):
        seg.info.secret = True
        return REVIEW, [f"{cmd} get secret -o prints secret values"]
    if sub == "config" and "view" in sargs and "--raw" in sargs:
        seg.info.secret = True
        return REVIEW, [f"{cmd} config view --raw prints cluster credentials"]
    if sub == "create" and sargs[:1] == ["token"]:
        seg.info.secret = True
        return REVIEW, [f"{cmd} create token prints a service-account token"]
    if sub in ("cp", "port-forward", "proxy"):
        seg.info.network = True
    return NOT_FLAGGED, []


_HELM_SUBS = {"completion", "create", "dependency", "dep", "env", "get", "help", "history", "install", "lint", "list",
              "ls", "package", "plugin", "pull", "push", "registry", "repo", "rollback", "search", "show", "status",
              "template", "test", "uninstall", "delete", "upgrade", "verify", "version"}


def rule_helm(args, seg, depth, ctx, extras):
    rest, _ = _split_opts(args, {"--namespace", "-n", "--kubeconfig", "--kube-context", "--kube-apiserver",
                                 "--kube-as-group", "--kube-as-user", "--kube-token", "--kube-ca-file",
                                 "--kube-tls-server-name", "--registry-config", "--repository-cache",
                                 "--repository-config", "--burst-limit", "--qps", "--content-cache"})
    rest = rest[next((k for k, r in enumerate(rest) if r in _HELM_SUBS), 0):]
    sub = rest[0] if rest else ""
    if sub in ("uninstall", "delete", "rollback", "install", "upgrade"):
        return REVIEW, [f"helm {sub} changes what is deployed"]
    if sub == "plugin" and rest[1:2] and rest[1] == "install":
        return REVIEW, ["installs helm plugin code"]
    if sub == "dependency" and rest[1:2] and rest[1] in ("update", "build"):
        return NOT_FLAGGED, []
    return NOT_FLAGGED, []


def rule_terraform(args, seg, depth, ctx, extras, cmd="terraform"):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub == "destroy":
        return RISKY, [f"{cmd} destroy tears down the managed infrastructure"]
    if sub in ("apply", "force-unlock", "import", "taint", "untaint"):
        return REVIEW, [f"{cmd} {sub} changes infrastructure state"]
    if sub == "state" and any(a in ("rm", "mv", "push", "pull", "replace-provider", "pull") for a in args):
        return REVIEW, ["modifies terraform state"]
    if sub == "workspace" and "delete" in args:
        return REVIEW, ["deletes a terraform workspace"]
    return NOT_FLAGGED, []


def rule_vagrant(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub == "destroy":
        return RISKY, ["vagrant destroy deletes the virtual machine"]
    if sub in ("halt", "reload", "suspend", "resume", "provision"):
        return REVIEW, [f"vagrant {sub}"]
    return NOT_FLAGGED, []


CLOUD_RISKY_VERBS = {"delete", "del", "rm", "remove", "destroy", "terminate", "purge", "drop", "erase", "wipe",
                     "deprovision", "dissociate", "detach", "unbind", "deactivate", "unassign", "abandon", "kill",
                     "truncate", "gc", "expunge", "obliterate", "nuke", "unregister"}
CLOUD_REVIEW_VERBS = {"stop", "deallocate", "halt", "suspend", "restart", "reboot", "resize", "scale", "update",
                      "patch", "rotate", "regenerate", "reset", "disable", "drain", "cordon", "evict", "failover",
                      "rename", "reconfigure", "migrate", "rolling-update", "replace", "revoke", "uninstall", "redeploy",
                      "recreate", "modify", "resync", "upgrade", "link", "unlink", "publish", "push", "poweroff",
                      "shutdown", "pause", "unpause", "unregistervm", "off", "down"}
CLOUD_SECRET_VERBS = {"show", "list", "ls", "get", "print", "reveal", "export", "dump", "fetch", "download", "view",
                      "decode", "token", "credentials", "password", "secret", "secrets", "appsettings", "env",
                      "keys", "access-token", "connection-strings", "bootstrap", "pull", "whoami"}


def rule_cloud(args, seg, depth, ctx, extras, cmd):
    seg.info.network = True
    words = [a for a in args if not a.startswith("-")]
    low = [w.lower() for w in words]
    acc = Acc()
    ops_set = {"cp", "copy", "sync", "mv", "move", "push", "put", "upload", "import", "scp"}
    if ops_set & set(low):
        seg.info.upload = True
    secret_ctx = any(re.search(r"secret|token|credential|password|passw|key|env|appsettings|connection|auth|kubeconfig", w) for w in low)
    def _verb_in(verbs, text):
        return any(re.search(r"(?:^|[\s:])(?:[\w-]+:)?(?<![\w-])" + re.escape(v) + r"(?![\w-])(?:$|[\s;])", text) for v in verbs)
    joined0 = " ".join(low)
    if secret_ctx and _verb_in(CLOUD_SECRET_VERBS, joined0) and not _verb_in({"set", "unset", "create", "rotate", "update", "put", "add", "remove", "delete"}, joined0):
        seg.info.secret = True
        acc.add(REVIEW, f"{cmd}: reads secrets/credentials")
    if cmd == "heroku":
        if "config" in low and not any(w.startswith("config:") for w in low):
            seg.info.secret = True
            acc.add(REVIEW, "heroku config prints environment variables (may expose secrets)")
        if "pg:reset" in low or "pg:push" in low or "pg:backups:restore" in low:
            acc.add(RISKY, "heroku database reset/push/restore overwrites a database")
        if low and low[0] == "run" and len(words) > 1:
            seg_add(seg, REVIEW, "runs a command on a Heroku dyno")
            _absorb_into(seg, extras, analyze(shlex.join(words[1:]), depth + 1, ctx), "heroku run: ")
    if cmd == "supabase" and "reset" in low and "db" in low:
        acc.add(RISKY if "--linked" in args else REVIEW, "supabase db reset" + (" (linked remote database)" if "--linked" in args else ""))
    joined = " " + " ".join(low) + " "
    for v in sorted(CLOUD_RISKY_VERBS, key=len, reverse=True):
        if re.search(r"(?:^|[\s:])(?:[\w-]+:)?(?<![\w-])" + re.escape(v) + r"(?![\w-])(?:$|[\s;])", joined.strip()):
            acc.add(RISKY, f"{cmd} {v}: destructive cloud operation")
            break
    for v in sorted(CLOUD_REVIEW_VERBS, key=len, reverse=True):
        if re.search(r"(?:^|[\s:])(?:[\w-]+:)?(?<![\w-])" + re.escape(v) + r"(?![\w-])(?:$|[\s;])", joined.strip()):
            acc.add(REVIEW, f"{cmd} {v}: changes cloud resources")
            break
    for w in words:
        if is_sensitive(w):
            acc.add(RISKY, f"uploads sensitive file {w}")
    return acc.result()


def rule_aws(args, seg, depth, ctx, extras):
    seg.info.network = True
    ops = operands(args, {"--region", "--profile", "--endpoint-url", "--output", "--query", "--cli-input-json",
                          "--cli-input-yaml", "--cli-read-timeout", "--cli-connect-timeout", "--ca-bundle",
                          "--page-size", "--max-items", "--starting-token", "--filter", "--color",
                          "--cli-binary-format"})
    svc = ops[0] if ops else ""
    op = ops[1] if len(ops) > 1 else ""
    acc = Acc()
    if svc in ("s3", "s3api", "s3control", "s3outposts") and op in ("cp", "sync", "mv", "upload"):
        seg.info.upload = True
    if op in ("get-secret-value", "get-parameter", "get-parameters", "get-session-token", "get-authorization-token",
              "get-cached-authorization-token", "get-login-password", "get-decrypted-secret-value") or (svc == "ssm" and op == "get-parameter"):
        seg.info.secret = True
        acc.add(REVIEW, "reads secrets/tokens from AWS")
    if svc == "configure" and any(a.upper().startswith(("AKIA", "ASIA", "SECRET")) or a.startswith("aws_secret_access_key") for a in ops):
        seg.info.secret = True
        acc.add(REVIEW, "AWS credentials passed on the command line")
    if svc == "iam" and op.startswith(("create-", "put-", "attach-", "add-", "update-", "tag-", "delete-user", "delete-role")):
        acc.add(REVIEW, "changes IAM permissions")
    if svc == "s3" and op == "sync" and "--delete" in args:
        acc.add(REVIEW, "aws s3 sync --delete removes objects at the destination")
    for o in ops[2:]:
        if is_sensitive(o):
            acc.add(RISKY, f"uploads sensitive file {o}")
        if is_block_device(o):
            acc.add(RISKY, f"uploads raw block device {o}")
    destructive = next((o for o in ops[:4] if o in ("terminate-instances", "stop-instances", "deregister-image",
                                                     "schedule-key-deletion", "purge-queue", "cancel-spot-fleet-requests")
                        or re.fullmatch(r"(?:delete|purge|terminate|deregister|remove|destroy)-[a-z0-9-]+", o)), None)
    if destructive or op in ("rb", "purge") \
            or (svc == "s3" and op == "rm" and ("--recursive" in args or "-r" in args)):
        acc.add(RISKY, f"aws {svc} {destructive or op}: destructive operation")
    elif op.startswith(("modify-", "update-", "put-", "detach-", "disassociate-", "revoke-", "enable-", "disable-",
                        "replace-", "cancel-", "reboot-instances", "start-session", "send-command", "import-",
                        "register-", "associate-", "attach-", "authorize-", "scale-", "set-", "reset-", "add-",
                        "remove-", "batch-", "upload-", "write-", "stop-", "reboot-")):
        acc.add(REVIEW, f"aws {svc} {op}")
    return acc.result()


def rule_gcloud(args, seg, depth, ctx, extras):
    seg.info.network = True
    ops = operands(args, {"--configuration", "--account", "--project", "--region", "--zone", "--format", "--filter",
                          "--flags-file", "--flatten", "--limit", "--sort-by", "--verbosity", "--log-http",
                          "--access-token-file", "--impersonate-service-account", "--billing-project"})
    low = [o.lower() for o in ops]
    acc = Acc()
    joined = " ".join(low)
    if "print-access-token" in joined or "print-identity-token" in joined or "secrets versions access" in joined \
            or "sql users set-password" in joined or "auth print-access-token" in joined:
        seg.info.secret = True
        acc.add(REVIEW, "gcloud prints credentials/secrets")
    if any(o in ("delete", "deactivate", "purge", "deprovision", "detach", "unbind", "dissociate", "abandon") for o in low):
        acc.add(RISKY, "gcloud: destructive cloud operation")
    elif any(o in ("stop", "suspend", "resize", "patch", "recreate", "reset", "restart", "redeploy", "rotate", "revoke",
                   "drain", "modify", "replace", "migrate", "failover", "unbind") for o in low):
        acc.add(REVIEW, "gcloud: changes cloud resources")
    if "services" in low and ("enable" in low or "disable" in low):
        acc.add(REVIEW, "enables/disables GCP services")
    for o in ops:
        if is_sensitive(o):
            acc.add(RISKY, f"uploads sensitive file {o}")
    if "scp" in low or "compute" in low and "scp" in low:
        seg.info.upload = True
    return acc.result()


def rule_az(args, seg, depth, ctx, extras):
    seg.info.network = True
    ops = operands(args, {"--output", "-o", "--query", "--subscription", "--resource-group", "-g", "--name", "-n",
                          "--location", "-l", "--tenant", "-t", "--service-principal", "-u", "--password", "-p",
                          "--tenant-id", "--client-id", "--client-secret", "--certificate", "--federated-token-file",
                          "--scope", "--audience", "--only-show-errors", "--debug", "--verbose", "--help", "-h",
                          "--use-device-code", "--allow-no-subscriptions", "--allow-no-subscriptions", "--vault-name",
                          "--file", "-f", "--account-name", "--account-key", "--connection-string", "--container-name",
                          "--blob-name", "--share-name", "--directory-name", "--overwrite", "--auth-mode", "--timeout",
                          "--tier", "--type", "--size", "--image", "--admin-username", "--authentication-type",
                          "--ssh-key-values", "--generate-ssh-keys", "--public-ip-address", "--subnet", "--vnet-name",
                          "--nsg", "--nic", "--tags", "--plan", "--runtime", "--os-type", "--sku", "--kind",
                          "--registry", "--repository", "--image-name", "--file", "--docker-file", "--context",
                          "--timeout", "--cpu", "--memory", "--replicas", "--min-replicas", "--max-replicas",
                          "--ingress", "--target-port", "--registry-server", "--registry-username", "--registry-password"})
    low = [o.lower() for o in ops]
    acc = Acc()
    joined = " ".join(low)
    if "get-access-token" in joined or " secret show" in joined or " secret download" in joined or " key show" in joined \
            or "keys list" in joined or "list-keys" in joined or "connection-string" in joined and "show" in joined \
            or "appsettings" in joined and "list" in joined or "config appsettings list" in joined:
        seg.info.secret = True
        acc.add(REVIEW, "az prints secrets/keys/tokens")
    if any(o in ("delete", "purge", "terminate") for o in low):
        acc.add(RISKY, "az: destructive cloud operation")
    elif any(o in ("stop", "restart", "reboot", "deallocate", "resize", "update", "rotate", "regenerate", "reset",
                   "failover", "import", "sync", "overwrite") for o in low):
        acc.add(REVIEW, "az: changes cloud resources")
    if any(o in ("upload", "cp", "copy", "import") for o in low):
        seg.info.upload = True
    for o in ops:
        if is_sensitive(o):
            acc.add(RISKY, f"uploads sensitive file {o}")
    return acc.result()


# --------------------------------------------------------------------- SQL
_SQL_RISKY = re.compile(
    r"\bDROP\s+(?:TABLE|DATABASE|DB|SCHEMA|OWNER\s+TO|EXTENSION|TYPE|SERVER|PUBLICATION|SUBSCRIPTION|TABLESPACE|"
    r"COLLECTION|INDEX\s+CONCURRENTLY\s+IF\s+EXISTS)\b|\bTRUNCATE\b|\bFLUSHALL\b|\bFLUSHDB\b|dropDatabase\s*\(|"
    r"\.drop\s*\(\s*\)|\bdb\.drop\b|dropdb\b|dropsdb\b|\bALTER\s+SYSTEM\b|\bSHUTDOWN\b|"
    r"\bCONFIG\s+SET\s+(?:dir|dbfilename)\b|\bSLAVEOF\b|\bREPLICAOF\b|\bDEBUG\s+(?:JMAP|SEGFAULT|SLEEP|OBJECT)\b|"
    r"\bPURGE\s+(?:MASTER|BINARY)\s+LOGS\b|\bRESET\s+MASTER\b|deleteMany\s*\(\s*\{\s*\}\s*\)|delete_all\s*\(|"
    r"\bKILL\s+(?:QUERY|CONNECTION|SESSION)\b|\bSTOP\s+(?:MASTER|REPLICA|SLAVE)\b|\bREMOVE\s+SHARD\b|"
    r"\bpg_terminate_backend\b|\bRENAME\s+USER\b|\bEXEC\s+xp_cmdshell\b|\bCOPY\b[^;]*?\b(?:TO|FROM)\s+PROGRAM\b", re.I)
_SQL_REVIEW = re.compile(
    r"\bDROP\s+(?:INDEX|VIEW|USER|ROLE|FUNCTION|TRIGGER|SEQUENCE|PROCEDURE|FOREIGN\s+TABLE|MATERIALIZED\s+VIEW)\b|"
    r"\bALTER\s+(?:TABLE|DATABASE|SCHEMA|USER|INDEX)\b|\bCREATE\s+(?:USER|ROLE)\b|\bGRANT\s|\bREVOKE\s|"
    r"\bSET\s+PASSWORD\b|\bREINDEX\b|\bVACUUM\s+FULL\b|\bDISABLE\s+TRIGGER\b|\bLOAD\s+['\"]|"
    r"\bCOPY\s+\S+\s+FROM\s+PROGRAM\b|\bCOPY\s+.*\sFROM\s+['\"]/", re.I)


def sql_severity(text: str) -> tuple[str, str]:
    for m in re.finditer(r"\bDELETE\s+FROM\s+([^;]*)", text, re.I):
        if not re.search(r"\bWHERE\b", m.group(1), re.I):
            return RISKY, "DELETE without WHERE"
    for m in re.finditer(r"\bUPDATE\s+[\w.\"`']+\s+SET\s+([^;]*)", text, re.I):
        if not re.search(r"\bWHERE\b", m.group(1), re.I):
            return RISKY, "UPDATE without WHERE"
    m = _SQL_RISKY.search(text)
    if m:
        return RISKY, f"destructive SQL ({m.group(0).strip()[:40]})"
    if _SQL_REVIEW.search(text):
        return REVIEW, "schema/permission-changing SQL"
    return NOT_FLAGGED, ""


def rule_db(args, seg, depth, ctx, extras, cmd):
    acc = Acc()
    text = " ".join(args)
    v, why = sql_severity(text)
    acc.add(v, why)
    for a in args:
        for c in sql_shell_escapes(a):
            run_nested(seg, extras, c, depth, ctx, f"{cmd} shell escape: ", "database client runs a shell command")
    op = next((a for a in args if not a.startswith("-")), "")
    if cmd == "mysqladmin":
        if op == "drop":
            acc.add(RISKY, "mysqladmin drop deletes a database")
        elif op in ("shutdown", "kill", "password", "reload", "refresh", "debug", "flush-*", "flush-hosts", "flush-logs", "flush-tables", "flush-privileges", "flush-status", "flush-threads"):
            acc.add(REVIEW, f"mysqladmin {op}")
    if cmd == "pg_restore" and ("--clean" in args or "-c" in args):
        acc.add(REVIEW, "pg_restore --clean drops objects before restoring")
    if cmd == "mongorestore" and "--drop" in args:
        acc.add(REVIEW, "mongorestore --drop drops collections before restoring")
    if cmd == "etcdctl" and op in ("del", "delete", "put"):
        acc.add(REVIEW, f"etcdctl {op}")
    if cmd in ("kafka-topics", "kafka-configs") and ("--delete" in args or "--alter" in args or "--create" in args):
        acc.add(REVIEW, f"{cmd} modifies Kafka configuration")
    if is_sensitive(text):
        seg.info.secret = True
        acc.add(REVIEW, "references sensitive files")
    return acc.result()


def rule_gh(args, seg, depth, ctx, extras, cmd):
    seg.info.network = True
    rest, _ = _split_opts(args, {"-R", "--repo", "-t", "--token", "--hostname", "-f", "--field", "-F", "--raw-field",
                                 "-b", "--body", "-a", "--assignee", "-l", "--label", "-m", "--milestone", "-r",
                                 "--reviewer", "-P", "--project", "-T", "--title", "-B", "--base", "-H", "--head",
                                 "--name", "--org", "--json", "--jq", "-q", "--app", "--from-owner", "--cache-duration",
                                 "--editor", "--commit", "--branch", "--tag", "--draft", "--match-head-commit",
                                 "--required-status-checks", "--signature-verification", "--strict", "--admin",
                                 "--delete-branch", "--checkout", "--detach", "--force-with-lease", "--repo",
                                 "--message", "--subject", "--body-file", "--milestone", "--project", "--web",
                                 "--issue", "--discussion", "--comment", "--body", "--title", "--reviewer",
                                 "--assignee", "--label", "--template", "--group", "--organization", "--team", "--role",
                                 "--scope", "--note", "--reason", "--flagged", "--created", "--completed", "--visible",
                                 "--verification", "--include-announcements", "--all", "--active", "--locked",
                                 "--number", "--limit", "--state", "--author", "--assignee", "--mention", "--label",
                                 "--search", "--order", "--sort", "--direction", "--json", "--template", "--jq",
                                 "--exclude", "--extensions", "--email", "--username", "--name", "--company", "--blog",
                                 "--location", "--bio", "--twitter-username", "--visibility", "--photo", "--status",
                                 "--emoji", "--expires-at", "--limited", "--upsert", "--org", "--team", "--role"})
    sub = rest[0] if rest else ""
    sub2 = rest[1] if len(rest) > 1 else ""
    acc = Acc()
    if (sub == "gist" and sub2 in ("create", "new", "edit")) or (sub == "release" and sub2 in ("create", "upload")) \
            or (sub in ("issue", "pr") and any(a in ("-F", "--body-file") or a.startswith("--body-file=") for a in args)) \
            or (sub == "api" and any(re.search(r"=@", a) or a == "--input" or a.startswith("--input=") for a in args)):
        seg.info.upload = True
        for k, a in enumerate(args):
            src = a.split("=@", 1)[1] if "=@" in a else (args[k + 1] if a == "--input" and k + 1 < len(args)
                                                         else a.partition("=")[2] if a.startswith("--input=") else "")
            if src and src != "-" and is_sensitive(src):
                seg.info.secret = True
                acc.add(RISKY, f"uploads sensitive file {src}")
    if sub == "auth" and sub2 == "token":
        seg.info.secret = True
        acc.add(REVIEW, "prints an authentication token")
    elif sub == "secret":
        if sub2 in ("list", "get"):
            seg.info.secret = True
            acc.add(REVIEW, f"gh secret {sub2}")
        elif sub2 in ("delete", "remove"):
            acc.add(REVIEW, "deletes repository secrets")
    elif sub == "repo" and sub2 == "delete":
        acc.add(RISKY, "deletes a GitHub repository")
    elif sub == "release" and sub2 in ("delete", "upload") and (sub2 == "delete" or "--clobber" in args):
        acc.add(REVIEW, f"gh release {sub2}")
    elif sub == "gist" and sub2 == "delete":
        acc.add(REVIEW, "deletes a gist")
    elif sub == "extension" and sub2 == "install":
        acc.add(REVIEW, "installs gh extension code")
    elif sub == "codespace" and sub2 in ("delete", "stop", "rebuild"):
        acc.add(REVIEW, f"gh codespace {sub2}")
    elif sub == "cache" and sub2 == "delete":
        acc.add(REVIEW, "deletes GitHub Actions caches")
    elif sub == "api" and ("-X" in args or "--method" in args) and any(a.upper() in ("DELETE", "PUT", "PATCH") for a in args):
        acc.add(REVIEW, "gh api mutating request")
    elif sub == "alias" and sub2 == "set":
        acc.add(REVIEW, "gh alias runs arbitrary commands")
    elif sub == "project" and sub2 in ("close", "delete"):
        acc.add(REVIEW, f"gh project {sub2}")
    if cmd == "glab":
        if sub == "auth" and ("status" in rest and ("-t" in args or "--show-token" in args)):
            seg.info.secret = True
            acc.add(REVIEW, "prints an authentication token")
        if sub == "variable" and sub2 in ("list", "get"):
            seg.info.secret = True
            acc.add(REVIEW, "reads CI/CD variables (may contain secrets)")
        if sub == "api" and any(a.upper() == "DELETE" for a in args):
            acc.add(REVIEW, "glab api mutating request")
    return acc.result()


SECRET_CLI = {
    "op": ({"item get", "document get", "read", "get", "inject", "vault", "account"}, {"delete", "remove"}, set()),
    "bw": ({"get", "list", "export", "serve"}, {"delete"}, set()),
    "pass": ({"show"}, {"rm"}, {"mv", "cp", "insert", "edit"}),
    "gopass": ({"show", "cat", "totp", "otp", "json"}, {"rm", "delete", "destroy"}, {"mv", "move", "insert", "edit", "generate"}),
    "vault": ({"read", "get", "kv get", "token lookup", "token create", "lease lookup"}, {"delete", "destroy", "kv delete", "kv destroy", "token revoke", "lease revoke"}, {"seal", "unseal", "write", "put", "kv put", "enable", "disable", "policy write", "auth enable", "auth disable", "audit enable", "operator raft remove-peer", "operator step-down"}),
    "consul": ({"kv get"}, {"kv delete", "delete"}, {"put", "kv put", "deregister", "maintenance", "leave", "force-leave", "reload"}),
    "nomad": ({"acl bootstrap", "acl token self"}, set(), {"stop", "restart", "drain", "eligibility", "deregister", "gc", "server force-leave", "system gc"}),
    "security": ({"find-generic-password", "find-internet-password", "dump-keychain", "export"}, {"delete-generic-password", "delete-internet-password", "delete-certificate", "delete-identity"}, {"set-key-partition-list", "authorize", "authorizationdb", "add-generic-password"}),
    "keyctl": ({"print", "print_stacked", "read", "pipe"}, {"revoke", "unlink", "clear", "purge", "invalidate"}, set()),
    "secret-tool": ({"lookup", "search"}, {"clear"}, set()),
    "doppler": ({"secrets download", "secrets get", "secrets json"}, {"secrets delete", "secrets remove", "environments delete", "projects delete", "config delete"}, set()),
    "infisical": ({"secrets get", "secrets list"}, {"secrets delete", "secrets remove", "projects delete", "environments delete"}, set()),
}


def rule_secret_cli(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    joined = " ".join(ops).lower()
    first = ops[0].lower() if ops else ""
    show, delete, review = SECRET_CLI[cmd]
    acc = Acc()
    implicit = cmd == "pass" and first and first not in {"init", "git", "insert", "generate", "ls", "grep", "find", "search", "version", "help", "mv", "cp", "rm", "edit", "show"}
    if implicit or any(re.search(rf"(?:^|\s){re.escape(v)}(?:\s|$)", joined) for v in show):
        seg.info.secret = True
        acc.add(REVIEW, f"{cmd}: reads secrets")
    if cmd == "vault" and re.search(r"\b(?:seal|step-down|operator raft remove-peer)\b", joined) and "unseal" not in joined:
        return RISKY, ["vault seal/step-down makes the vault unavailable"]
    if any(re.search(rf"(?:^|\s){re.escape(v)}(?:\s|$)", joined) for v in delete):
        acc.add(RISKY if cmd in ("vault", "consul") else REVIEW, f"{cmd}: deletes secrets/keys")
    if any(re.search(rf"(?:^|\s){re.escape(v)}(?:\s|$)", joined) for v in review):
        acc.add(REVIEW, f"{cmd}: changes secret/key state")
    return acc.result()



# --------------------------------------------------------------- packages
_PIP_GLOBAL = {"-q", "-v", "--verbose", "--disable-pip-version-check", "--no-input", "--isolated", "--require-virtualenv",
               "--use-feature", "--progress-bar", "--log", "--log-file", "--cache-dir", "--timeout", "--retries",
               "--global-option", "--cert", "--client-cert", "--proxy", "--exists-action", "--no-color", "--python",
               "--keyring-provider", "--resume-retries", "--use-deprecated", "--client-cert"}


def rule_pip(args, seg, depth, ctx, extras, cmd="pip"):
    rest, _ = _split_opts(args, _PIP_GLOBAL)
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    if sub == "install":
        for a in sargs:
            if a.startswith(("git+", "hg+", "svn+", "bzr+", "http://", "https://", "ftp://", "file:")):
                return REVIEW, [f"{cmd} install from a URL/VCS ({a})"]
            if not a.startswith("-") and ("/" in a or a.endswith((".whl", ".tar.gz", ".zip"))):
                return REVIEW, [f"{cmd} install from a local path/archive ({a})"]
            if a in ("-e", "--editable", "--target", "--prefix", "--root", "--home", "--src", "--platform", "--abi", "--implementation"):
                return REVIEW, [f"{cmd} install {a}"]
            if a.startswith(("--index-url", "--extra-index-url", "--trusted-host", "--find-links", "-i", "-f", "--no-index")):
                return REVIEW, [f"{cmd} install uses a non-default package index ({a.split('=')[0]})"]
        return NOT_FLAGGED, []
    if sub == "uninstall":
        return REVIEW, [f"{cmd} uninstall removes packages"]
    if sub == "config" and sargs and sargs[0] in ("set", "unset", "edit"):
        return REVIEW, [f"{cmd} config {sargs[0]} changes pip configuration"]
    return NOT_FLAGGED, []


_NPM_GLOBAL = {"--prefix", "-p", "--registry", "--cache", "--userconfig", "--globalconfig", "--loglevel", "--otp", "--tag",
               "--access", "--message", "-m", "--before", "--cafile", "--cert", "--key", "--browser", "--editor", "-w",
               "--workspace", "--scope", "--depth", "--omit", "--include", "--node-options", "-t", "--preid", "--user-agent",
               "--fetch-retries", "--fetch-timeout", "--scripts-prepend-node-path", "--install-strategy", "--log", "--logpath"}


def rule_npm(args, seg, depth, ctx, extras, cmd="npm"):
    rest, _ = _split_opts(args, _NPM_GLOBAL)
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    glob = has_opt(sargs, "g") or "--global" in sargs
    if sub in ("install", "i", "add", "isntall", "update", "up", "upgrade"):
        if glob:
            return REVIEW, [f"{cmd} install --global installs system-wide packages"]
        for a in sargs:
            if a.startswith(("http://", "https://", "git+", "git://", "github:", "gitlab:", "bitbucket:", "gist:")):
                return REVIEW, [f"{cmd} install from a URL/git repository ({a})"]
            if re.fullmatch(r"[\w.-]+/[\w.-]+", a):
                return REVIEW, [f"{cmd} install from a GitHub shorthand ({a})"]
        return NOT_FLAGGED, []
    if sub in ("uninstall", "remove", "rm", "un") and glob:
        return REVIEW, [f"{cmd} uninstall --global removes system-wide packages"]
    if sub in ("publish", "unpublish", "deprecate", "owner", "team", "access", "dist-tag", "profile", "adduser",
               "login", "logout", "registry", "token"):
        if sub == "token" and sargs and sargs[0] == "list":
            seg.info.secret = True
        return REVIEW, [f"{cmd} {sub} changes the registry/account"]
    if sub == "config":
        if sargs and sargs[0] == "set" and len(sargs) > 1 and sargs[1] in (
                "registry", "prefix", "globalconfig", "script-shell", "cache", "userconfig", "cafile", "strict-ssl",
                "proxy", "https-proxy", "ignore-scripts", "location", "init-module", "node-options"):
            return REVIEW, [f"{cmd} config set {sargs[1]} changes npm behaviour"]
        if sargs and sargs[0] in ("delete", "edit"):
            return REVIEW, [f"{cmd} config {sargs[0]}"]
    if sub in ("exec", "x", "create") or (sub == "init" and sargs):
        return REVIEW, [f"{cmd} {sub} downloads and runs package code"]
    return NOT_FLAGGED, []


_PNPM_GLOBAL = {"-C", "--dir", "-w", "--workspace-root", "--filter", "-F", "--filter-prod", "--loglevel", "--reporter",
                "--use-node-version", "--config-dir", "-r", "--recursive", "--workspace-concurrency", "--sort", "--registry",
                "--https-proxy", "--proxy", "--no-proxy", "--local-address", "--strict-ssl", "--ca", "--cert", "--key",
                "--dir", "--filter", "--depth", "--workspace-concurrency", "--parallel"}


def rule_pnpm(args, seg, depth, ctx, extras, cmd="pnpm"):
    rest, _ = _split_opts(args, _PNPM_GLOBAL)
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    glob = has_opt(sargs, "g") or "--global" in sargs
    if sub in ("add", "install", "i", "update", "up", "upgrade") and glob:
        return REVIEW, [f"{cmd} add --global installs system-wide packages"]
    if sub in ("dlx", "exec"):
        return REVIEW, [f"{cmd} {sub} downloads and runs package code"]
    if sub in ("publish", "unpublish"):
        return REVIEW, [f"{cmd} {sub} changes the registry"]
    if sub == "config" and sargs and sargs[0] == "set" and len(sargs) > 1 and sargs[1] in (
            "registry", "global-dir", "global-bin-dir", "store-dir", "script-shell", "ignore-scripts"):
        return REVIEW, [f"{cmd} config set {sargs[1]}"]
    return NOT_FLAGGED, []


_YARN_GLOBAL = {"--cwd", "-C", "--cache-folder", "--mutex", "--network-timeout", "--proxy", "--https-proxy", "--noproxy",
                "--registry", "--strict-ssl", "--cafile", "--network-concurrency", "--modules-folder", "--lockfile-folder",
                "--yarn-file", "--use-yarnrc", "--script-shell"}


def rule_yarn(args, seg, depth, ctx, extras, cmd="yarn"):
    rest, _ = _split_opts(args, _YARN_GLOBAL)
    sub = rest[0] if rest else ""
    sargs = rest[1:]
    if sub == "global" and sargs and sargs[0] in ("add", "remove", "upgrade", "uninstall"):
        return REVIEW, [f"{cmd} global {sargs[0]} changes system-wide packages"]
    if sub == "dlx":
        return REVIEW, [f"{cmd} dlx downloads and runs package code"]
    if sub in ("publish", "login", "logout", "owner", "tag", "team", "token", "npm"):
        if sub == "npm" and sargs:
            return REVIEW, [f"{cmd} npm {sargs[0]} changes the registry/account"]
        return REVIEW, [f"{cmd} {sub} changes the registry/account"]
    if sub == "config" and sargs and sargs[0] == "set" and len(sargs) > 1 and sargs[1] in (
            "registry", "prefix", "globalFolder", "cache-folder", "script-shell", "ignore-scripts", "yarn-offline-mirror"):
        return REVIEW, [f"{cmd} config set {sargs[1]}"]
    return NOT_FLAGGED, []


def rule_bun(args, seg, depth, ctx, extras, cmd="bun"):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub == "add" and (has_opt(args, "g") or "--global" in args):
        return REVIEW, [f"{cmd} add --global installs system-wide packages"]
    if sub in ("x", "bunx", "pub", "publish"):
        return REVIEW, [f"{cmd} {sub} downloads and runs package code / publishes"]
    return NOT_FLAGGED, []


def rule_deno(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    sub = ops[0] if ops else ""
    if sub in ("install", "uninstall", "publish"):
        return REVIEW, [f"deno {sub}"]
    for a in ops[1:]:
        if URL_RE.match(a):
            return (RISKY if sub in ("run", "eval", "serve", "compile") else REVIEW), ["deno executes code from a URL"]
    return NOT_FLAGGED, []


def rule_go(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub == "install" and any("@" in a for a in args):
        return REVIEW, ["go install fetches and builds a remote module into a global bin dir"]
    if sub == "env" and "-w" in args:
        return REVIEW, ["go env -w persists environment settings"]
    return NOT_FLAGGED, []


def rule_gem(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("install", "uninstall", "update", "pristine", "cleanup") and "--user-install" not in args and "--install-dir" not in args:
        return REVIEW, [f"gem {sub} changes system gems"]
    return NOT_FLAGGED, []


def rule_rustup(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    if "uninstall" in ops or ("self" in ops and "update" in ops):
        return REVIEW, ["rustup uninstall/update"]
    return NOT_FLAGGED, []


def rule_dotnet(args, seg, depth, ctx, extras):
    low = [a.lower() for a in args if not a.startswith("-")]
    if low[:2] in (["tool", "install"], ["tool", "uninstall"], ["tool", "update"]):
        return REVIEW, [f"dotnet tool {low[1]} installs/removes global tools"]
    if "ef" in low and "database" in low:
        return (RISKY if "drop" in low else REVIEW), ["dotnet ef database operation"]
    if low[:2] == ["nuget", "delete"]:
        return REVIEW, ["dotnet nuget delete removes a package from the registry"]
    if "user-secrets" in low:
        seg.info.secret = True
        return REVIEW, ["dotnet user-secrets accesses secrets"]
    return NOT_FLAGGED, []


_MIGRATION_RISKY = {"mix": ("ecto.drop", "ecto.reset"),
                    "rails": ("db:drop", "db:reset", "db:purge", "db:schema:load", "db:structure:load", "db:migrate:reset"),
                    "rake": ("db:drop", "db:reset", "db:purge", "db:schema:load", "db:structure:load", "db:migrate:reset"),
                    "prisma": ("migrate reset", "force-reset", "accept-data-loss"),
                    "typeorm": ("schema:drop",), "sequelize": ("undo:all",)}
_MIGRATION_REVIEW = {"mix": ("ecto.rollback", "ecto.migrate", "ecto.create"),
                     "rails": ("db:migrate", "db:seed", "db:rollback", "db:environment:set"),
                     "rake": ("db:migrate", "db:seed", "db:rollback"),
                     "prisma": ("migrate dev", "migrate deploy", "migrate resolve", "db push"),
                     "alembic": ("downgrade",), "knex": ("migrate:rollback", "migrate:down"),
                     "typeorm": ("migration:revert", "schema:sync"), "sequelize": ("db:migrate:undo", "db:seed:undo:all")}


def rule_migration(args, seg, depth, ctx, extras, cmd):
    joined = " ".join(a.lower() for a in args if not a.startswith("-"))
    for v in _MIGRATION_RISKY.get(cmd, ()):
        if v in joined:
            return RISKY, [f"{cmd} {v} drops/recreates the database"]
    for v in _MIGRATION_REVIEW.get(cmd, ()):
        if v in joined:
            if cmd == "alembic" and v == "downgrade" and re.search(r"\bdowngrade\s+(\S+\s+)?base\b", joined):
                return RISKY, ["alembic downgrade base drops all tables"]
            if cmd == "knex" and "--all" in args:
                return RISKY, ["knex rollback --all undoes every migration"]
            return REVIEW, [f"{cmd} {v} applies/rolls back schema changes"]
    return NOT_FLAGGED, []


def rule_pkg_sub(args, seg, depth, ctx, extras, cmd):
    """Package managers driven by a subcommand (apt, dnf, zypper, apk, snap, flatpak, ...)."""
    review, value_opts = PKG_SUB[cmd]
    rest, _ = _split_opts(args, value_opts)
    sub = rest[0] if rest else ""
    if sub in review:
        return REVIEW, [f"{cmd} {sub} installs/removes/updates system packages"]
    return NOT_FLAGGED, []


def rule_pacman(args, seg, depth, ctx, extras, cmd):
    f = flag_chars(args)
    acc = Acc()
    if "R" in f or "U" in f:
        acc.add(REVIEW, f"{cmd} -R/-U removes/installs packages")
    if "S" in f and not (f & {"s", "i", "w", "q"}):
        acc.add(REVIEW, f"{cmd} -S installs/upgrades packages")
    if "c" in f and ("S" in f or "Y" in f):
        acc.add(REVIEW, f"{cmd} cleans the package cache")
    if "--noconfirm" in args:
        acc.add(REVIEW, "--noconfirm skips confirmation prompts")
    return acc.result()


def rule_dpkg(args, seg, depth, ctx, extras):
    f = flag_chars(args)
    if f & {"l", "L", "s", "S", "c", "I"} and not (f & {"i", "r", "P"}):
        return NOT_FLAGGED, []
    if f & {"i", "r", "P"} or any(a in ("--install", "--remove", "--purge", "--configure", "--triggers", "--unpack",
                                        "--clear-selections", "--set-selections", "--forget-old-unavail",
                                        "--remove-avail", "--update-avail", "--merge-avail", "--update-alt") for a in args):
        if any(a.startswith("--force") for a in args):
            return (RISKY if "--force-all" in args else REVIEW), ["dpkg --force-* overrides safety checks while installing/removing"]
        return REVIEW, ["dpkg installs/removes/purges packages"]
    return NOT_FLAGGED, []


def rule_rpm(args, seg, depth, ctx, extras):
    f = flag_chars(args)
    if "--rebuilddb" in args or "--initdb" in args:
        return RISKY, ["rpm rebuilds the rpm database"]
    if "q" in f or "-V" in args or any(a in ("--query", "--verify", "--version", "--help", "--showrc", "--eval", "--provides", "--requires", "--scripts", "--querytags") for a in args):
        return NOT_FLAGGED, []
    if f & {"i", "U", "F", "e"} or any(a in ("--install", "--upgrade", "--freshen", "--erase", "--reinstall", "--import") for a in args):
        return REVIEW, ["rpm installs/removes packages"]
    return NOT_FLAGGED, []


def rule_emerge(args, seg, depth, ctx, extras):
    read_only = {"--search", "-s", "--searchdesc", "-S", "--info", "--version", "--help", "--list-sets", "--check-news",
                 "--regen", "--metadata", "--resume", "--pretend", "-p", "--ask", "-a", "--verbose", "-v", "--quiet", "-q",
                 "--color", "--nospinner", "--columns", "--tree", "--alphabetical"}
    if all(a in read_only for a in args) and not any(not a.startswith("-") for a in args):
        return NOT_FLAGGED, []
    return REVIEW, ["emerge installs/removes/updates packages"]


def rule_conda(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    sub = ops[0].lower() if ops else ""
    if sub in ("install", "remove", "uninstall", "update", "upgrade", "clean", "init"):
        return REVIEW, [f"{cmd} {sub}"]
    if sub == "env" and len(ops) > 1 and ops[1].lower() in ("remove", "delete", "config", "prune"):
        return REVIEW, [f"{cmd} env {ops[1]}"]
    return NOT_FLAGGED, []


def rule_uv(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    sub = ops[0].lower() if ops else ""
    if sub == "pip" and len(ops) > 1:
        return rule_pip(ops[1:], seg, depth, ctx, extras, cmd="uv pip")
    if sub == "tool" and len(ops) > 1 and ops[1].lower() in ("install", "uninstall", "run", "upgrade"):
        return REVIEW, [f"uv tool {ops[1]}"]
    if sub == "python" and len(ops) > 1 and ops[1].lower() in ("install", "uninstall"):
        return REVIEW, [f"uv python {ops[1]}"]
    if sub in ("remove", "publish"):
        return REVIEW, [f"uv {sub}"]
    return NOT_FLAGGED, []


def rule_pipx(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("install", "uninstall", "upgrade", "reinstall", "inject", "uninject", "run"):
        return REVIEW, [f"pipx {sub} installs/removes/runs global tools"]
    return NOT_FLAGGED, []


def rule_tool_mgr(args, seg, depth, ctx, extras, cmd):
    low = [a.lower() for a in args if not a.startswith("-")]
    if cmd == "poetry" and low and low[0] in ("remove", "publish"):
        return REVIEW, [f"poetry {low[0]}"]
    if cmd == "poetry" and low[:2] in (["self", "add"], ["self", "remove"], ["self", "update"], ["self", "uninstall"]):
        return REVIEW, ["poetry self add/remove/update"]
    if cmd == "pdm" and low and low[0] == "publish":
        return REVIEW, ["pdm publish"]
    if cmd == "hatch":
        if low and low[0] == "publish":
            return REVIEW, ["hatch publish"]
        if low[:2] in (["python", "install"], ["python", "uninstall"]):
            return REVIEW, ["hatch python install/uninstall"]
    if cmd == "rye" and (low[:2] in (["tool", "install"], ["tool", "uninstall"]) or low[:2] == ["self", "uninstall"]):
        return REVIEW, ["rye tool/self install/uninstall"]
    if cmd == "composer" and low and low[0] == "global":
        return REVIEW, ["composer global changes system-wide packages"]
    if cmd == "cargo" and low and low[0] in ("install", "uninstall", "publish", "yank", "owner", "login", "logout"):
        return REVIEW, [f"cargo {low[0]}"]
    if cmd == "twine" and low and low[0] == "upload":
        return REVIEW, ["twine upload publishes a package"]
    return NOT_FLAGGED, []


def rule_nix(args, seg, depth, ctx, extras, cmd):
    if cmd == "nix-env":
        return (NOT_FLAGGED, []) if ("-q" in args or "--query" in args) else (REVIEW, ["nix-env installs/removes/upgrades packages"])
    if cmd == "nixos-rebuild":
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in ("switch", "boot", "test", "activate", "install", "rollback", "build-vm", "build-vm-with-bootloader", "delete-generations", "dry-activate"):
            return REVIEW, [f"nixos-rebuild {sub}"]
        return NOT_FLAGGED, []
    if cmd == "nix-channel":
        return REVIEW, ["nix-channel changes subscribed channels"] if any(a in ("--add", "--remove", "--update", "--rollback") for a in args) else (NOT_FLAGGED, [])
    if cmd == "nix-collect-garbage":
        return REVIEW, ["deletes old generations"] if ("-d" in args or "--delete-old" in args) else (NOT_FLAGGED, [])
    if cmd == "nix":
        ops = [a for a in args if not a.startswith("-")]
        sub = ops[0] if ops else ""
        sub2 = ops[1] if len(ops) > 1 else ""
        if sub == "profile" and sub2 in ("install", "remove", "upgrade", "rollback", "delete-generations", "restore"):
            return REVIEW, [f"nix profile {sub2}"]
        if sub == "store" and sub2 in ("delete", "gc", "repair", "optimise", "sign"):
            return REVIEW, [f"nix store {sub2}"]
        if sub == "upgrade-nix":
            return REVIEW, [f"nix {sub}"]
        if sub == "copy" and "--to" in args:
            seg.info.network = True
            seg.info.upload = True
    return NOT_FLAGGED, []


def rule_guix(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("install", "remove", "upgrade", "pull", "publish", "deploy", "system", "archive", "pack", "roll-up", "delete-generations", "gc"):
        return REVIEW, [f"guix {sub}"]
    return NOT_FLAGGED, []


# ---------------------------------------------------------------- services
SVC = {"service": ({"stop", "restart", "reload", "force-reload", "condrestart", "try-restart"}, set(), 1),
       "supervisorctl": ({"stop", "restart", "shutdown", "reload", "update", "reread", "clear", "remove", "add", "signal", "kill"}, {"shutdown"}, 0),
       "pm2": ({"stop", "restart", "delete", "kill", "flush", "save", "resurrect", "startup", "reload", "reset"}, set(), 0),
       "forever": ({"stop", "stopall", "restart", "restartall", "clean", "clear", "kill"}, set(), 0),
       "sv": ({"down", "restart", "shutdown", "force-shutdown", "term", "kill", "hup", "pause", "t", "1", "2", "x", "o", "p", "c", "alarm", "a", "i", "q"}, set(), 0),
       "initctl": ({"stop", "restart", "reload", "emit"}, set(), 0),
       "launchctl": ({"unload", "stop", "restart", "bootout", "disable", "kickstart", "remove", "enable", "load", "bootstrap", "submit", "setenv", "unsetenv", "limit", "attach", "debug", "bsexec", "asuser"}, {"reboot", "shutdown", "halt"}, 0),
       "rc-service": ({"stop", "restart", "zap", "pause", "condrestart", "add", "delete"}, set(), 1),
       "rcctl": ({"stop", "restart", "reload", "disable", "enable", "set", "reset"}, set(), 1),
       "svcadm": ({"disable", "restart", "refresh", "clear", "restore", "enable"}, set(), 0)}


def rule_svc(args, seg, depth, ctx, extras, cmd):
    review, risky, pos = SVC[cmd]
    ops = [a for a in args if not a.startswith("-")]
    verb = ops[pos].lower() if len(ops) > pos else ""
    if verb in risky:
        return RISKY, [f"{cmd} {verb}"]
    if verb in review:
        return REVIEW, [f"{cmd} {verb} changes service state"]
    return NOT_FLAGGED, []


def rule_svc_flags(args, seg, depth, ctx, extras, cmd):
    if flag_chars(args) & {"d", "r", "k", "h", "t", "p", "x"}:
        return REVIEW, [f"{cmd} stops/restarts a service"]
    return NOT_FLAGGED, []


def rule_chkc(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    if cmd == "chkconfig" and ("--list" in args or not ops):
        return NOT_FLAGGED, []
    if cmd == "rc-update" and not any(a in ("add", "del", "delete") for a in ops):
        return NOT_FLAGGED, []
    return REVIEW, [f"{cmd} changes boot-time service configuration"]


def rule_webserver(args, seg, depth, ctx, extras, cmd):
    sig = (_opt_value(args, {"-s", "--signal", "-k"}) or "").lower()
    ops = {a.lower() for a in args if not a.startswith("-")}
    hit = sig if sig in ("stop", "quit", "reload", "reopen", "graceful", "graceful-stop", "restart") else \
        next((o for o in ops if o in ("stop", "restart", "graceful-stop", "graceful", "reload")), "")
    return (REVIEW, [f"{cmd} {hit}"]) if hit else (NOT_FLAGGED, [])


def rule_caddy(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("stop", "reload", "restart"):
        return REVIEW, [f"caddy {sub}"]
    if sub == "environ":
        seg.info.secret = True
        return REVIEW, ["prints environment variables"]
    return NOT_FLAGGED, []


def rule_rndc(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    return (REVIEW, [f"rndc {sub}"]) if sub in ("stop", "halt", "freeze", "thaw", "flush", "reconfig", "reload") else (NOT_FLAGGED, [])


# -------------------------------------------------------------------- disk
def rule_mount(args, seg, depth, ctx, extras, cmd):
    return REVIEW, ["mounts/unmounts a filesystem"]


def rule_fsck(args, seg, depth, ctx, extras, cmd):
    for a in args:
        if is_block_device(a):
            if any(x in ("-y", "-f", "--force", "-a", "-p", "--preen", "--yes", "-L", "--repair", "-M", "--enable_repair", "-r", "--assume-yes") for x in args):
                return RISKY, [f"{cmd} repairs raw block device {a} with force/repair flags"]
            return REVIEW, [f"{cmd} checks/repairs raw block device {a}"]
    return REVIEW, [f"{cmd} checks/repairs a filesystem"]


_PART_READ = {"-l", "--list", "-d", "--dump", "-p", "--print", "-h", "--help", "-v", "--version", "-n", "--no-act",
              "--show-size", "--show-geometry", "--list-types", "-g", "-T", "-i", "--info", "--verify", "-V", "/help",
              "-?", "--usage", "--summary", "--show-ptable", "-s", "--script", "-m", "--machine", "--get-first-lba",
              "--get-last-lba", "--get-alignment", "--invalidate"}


def rule_parted_like(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    flags = [a for a in args if a.startswith("-")]
    if cmd == "parted":
        if "-l" in args or "--list" in args:
            return NOT_FLAGGED, []
        if not ops:
            return REVIEW, ["opens parted interactively"]
        verb = ops[1].lower() if len(ops) > 1 else ""
        if verb in ("print", "version", "help", "unit"):
            return NOT_FLAGGED, []
        if not verb:
            return REVIEW, ["opens a disk for interactive partition editing"]
        return RISKY, [f"parted {verb} modifies the partition table"]
    if set(flags) & {"-z", "--zap", "-Z", "--zap-all", "-R", "--replicate", "-o", "--clear", "-B", "--backup", "-O", "--backup-to-file", "--mbrtogpt"}:
        return RISKY, [f"{cmd} zaps/overwrites the partition table"]
    if flags and all(a in _PART_READ for a in flags) and len(ops) <= 1:
        return NOT_FLAGGED, []
    if not flags and len(ops) == 1:
        return REVIEW, [f"{cmd} opens a disk for interactive partition editing"]
    return REVIEW, [f"{cmd} modifies the partition table"]


def rule_wipefs(args, seg, depth, ctx, extras):
    if any(a in ("-a", "--all", "-o", "--offset", "-t", "--types", "-f", "--force") for a in args) \
            or any(a.startswith(("--offset=", "--types=")) for a in args):
        return RISKY, ["wipefs wipes filesystem signatures from a device"]
    if "-d" in args or "--output" in args or "--backup" in args:
        return REVIEW, ["wipefs writes a backup file"]
    return NOT_FLAGGED, []


def rule_nvme(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("format", "sanitize", "fw-download", "fw-commit", "fw-activate", "delete-ns", "create-ns",
               "attach-ns", "detach-ns", "virt-mgmt", "vmgmt", "namespace-management"):
        return RISKY, [f"nvme {sub} destroys/changes device data"]
    if sub in ("reset", "write", "write-zeroes", "compare", "dsm", "flush", "resv-register", "resv-acquire",
               "resv-release", "set-property", "security-send"):
        return REVIEW, [f"nvme {sub} changes device state"]
    return NOT_FLAGGED, []


_HDPARM_READ = {"-I", "--identify", "-i", "--info", "-t", "--timing", "-T", "--timing-cache", "-C", "--check-power-mode",
                "-v", "--verbose", "--version", "-V", "--help", "-h", "-g", "--geometry", "-H", "--dco-identify", "-J",
                "--dco", "--fibmap", "-N", "--sector-count", "--fwrev", "--id", "--dumpid", "--security-help", "--read-sector"}


def rule_hdparm(args, seg, depth, ctx, extras):
    danger = ("--security-erase", "--security-erase-pwenh", "--security-disable", "--security-unlock", "--security-set-pass",
              "--security-freeze", "--sanitize-block-erase", "--sanitize-antifreeze-freeze", "--sanitize-crypto-scramble",
              "--write-sector", "--fwdownload", "--dco-restore", "--make-bad-sector", "--yes-i-know-what-i-am-doing",
              "--set-sector-size")
    flags = [a for a in args if a.startswith("-")]
    if any(a in danger or a.startswith("--security-") or a.startswith("--sanitize-") for a in flags):
        return RISKY, ["hdparm erases/secures/rewrites the disk"]
    if all(a in _HDPARM_READ for a in flags):
        return NOT_FLAGGED, []
    return REVIEW, ["hdparm changes drive settings"]


def rule_fio(args, seg, depth, ctx, extras):
    for a in args:
        if "/dev/" in a and not a.startswith("/dev/null") and not a.startswith("/dev/zero") and not a.startswith("/dev/urandom"):
            return RISKY, ["fio benchmark targets a raw device"]
    return NOT_FLAGGED, []


def rule_badblocks(args, seg, depth, ctx, extras):
    f = flag_chars(args)
    if "w" in f:
        return RISKY, ["badblocks -w writes test patterns to the device (destructive)"]
    if "n" in f:
        return REVIEW, ["badblocks -n performs a non-destructive read-write test"]
    return NOT_FLAGGED, []


def rule_cryptsetup(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("luksFormat", "format", "luksErase", "erase", "luksKillSlot", "reencrypt", "luksHeaderRestore", "resize", "encrypt"):
        return RISKY, [f"cryptsetup {sub} destroys/changes encrypted data or keys"]
    if sub in ("luksAddKey", "luksRemoveKey", "token", "luksUUID", "setkey", "convert", "refresh"):
        return REVIEW, [f"cryptsetup {sub} changes key material"]
    return NOT_FLAGGED, []


def rule_mdadm(args, seg, depth, ctx, extras):
    danger = ("--create", "-C", "--build", "-B", "--zero-superblock", "-Z", "--stop", "-S", "--remove", "-r", "--fail", "-f", "--grow", "-G")
    review = ("--assemble", "-A", "--add", "-a", "--re-add", "--manage", "--incremental", "-I", "--run", "--rebuild", "--update", "-U")
    if any(a in danger for a in args):
        return RISKY, ["mdadm destroys/stops/reshapes an array"]
    if any(a in review for a in args):
        return REVIEW, ["mdadm changes array membership/state"]
    return NOT_FLAGGED, []


_LVM_RISKY = {"pvremove", "vgremove", "lvremove", "lvreduce"}
_LVM_REVIEW = {"pvcreate", "vgcreate", "lvcreate", "pvmove", "lvextend", "lvresize", "vgextend", "vgreduce", "pvresize",
               "lvconvert", "lvchange", "vgchange", "pvchange", "lvrename", "vgrename", "vgsplit", "vgmerge", "vgexport",
               "vgimport", "pvck", "vgck", "lvmetad", "lvmdiskscan"}


def rule_lvm(args, seg, depth, ctx, extras, cmd):
    sub = cmd if cmd != "lvm" else next((a for a in args if not a.startswith("-")), "")
    if sub in _LVM_RISKY:
        return RISKY, [f"{sub} destroys LVM objects"]
    if sub in _LVM_REVIEW:
        return REVIEW, [f"{sub} changes LVM layout"]
    return NOT_FLAGGED, []


def rule_btrfs_zfs(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    sub = ops[0] if ops else ""
    if cmd == "zfs":
        if sub == "destroy":
            return RISKY, ["zfs destroy deletes datasets/snapshots"]
        if sub in ("create", "mount", "unmount", "set", "inherit", "rename", "upgrade", "rollback", "share", "unshare",
                   "promote", "allow", "unallow", "key", "load-key", "change-key", "recv", "receive", "hold", "release"):
            return REVIEW, [f"zfs {sub}"]
        return NOT_FLAGGED, []
    if cmd == "zpool":
        if sub in ("destroy", "labelclear", "clear", "reguid"):
            return RISKY, [f"zpool {sub} destroys pool metadata/data"]
        if sub in ("create", "replace", "attach", "detach", "remove", "add", "export", "import", "online", "offline",
                   "trim", "upgrade", "set", "split", "initialize", "checkpoint", "resilver", "sync"):
            return REVIEW, [f"zpool {sub} changes pool state"]
        return NOT_FLAGGED, []
    joined = " ".join(ops).lower()
    if any(v in joined for v in ("filesystem delete", "device delete", "device remove", "subvolume delete")):
        return RISKY, ["btrfs deletes a device/subvolume/filesystem"]
    if any(v in joined for v in ("check --repair", "rescue", "balance", "replace", "device add", "filesystem resize",
                                 "subvolume create", "subvolume snapshot", "property set", "qgroup", "quota", "receive", "transform")):
        return REVIEW, ["btrfs changes filesystem layout/state"]
    return NOT_FLAGGED, []


def rule_dmsetup(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("remove_all", "remove-all"):
        return RISKY, ["dmsetup remove_all removes all device-mapper devices"]
    if sub in ("remove", "create", "rename", "load", "suspend", "resume", "reload", "clear", "mknodes", "message", "wipe_table"):
        return REVIEW, [f"dmsetup {sub}"]
    return NOT_FLAGGED, []


def rule_partx(args, seg, depth, ctx, extras, cmd):
    if cmd == "kpartx":
        return (REVIEW, ["kpartx adds/removes partition mappings"]) if any(a in ("-d", "--delete", "-a", "--add", "-u", "--update") for a in args) else (NOT_FLAGGED, [])
    return (REVIEW, ["partx adds/removes/updates partition mappings"]) if any(a in ("-d", "--delete", "-a", "--add", "-u", "--update") for a in args) else (NOT_FLAGGED, [])


def rule_multipath(args, seg, depth, ctx, extras, cmd):
    if cmd == "mpathconf":
        return REVIEW, ["configures multipath"]
    if any(a in ("-f", "-F", "-r", "-B", "-D", "-w", "--remove", "--flush", "--reassign", "-d", "--remove-whole-maps") for a in args):
        return REVIEW, ["multipath removes/flushes device maps"]
    return NOT_FLAGGED, []


def rule_iscsiadm(args, seg, depth, ctx, extras):
    if any(a in ("--login", "-l", "--logout", "-u", "--new", "--delete", "--update", "-o", "--op") for a in args):
        return REVIEW, ["changes iSCSI sessions/nodes"]
    return NOT_FLAGGED, []


def rule_xfs_db(args, seg, depth, ctx, extras):
    if any(a in ("-x", "-c", "-i", "-l", "-f", "-p", "--write", "--execute", "--command", "--interpreter", "--log", "--file") for a in args):
        return REVIEW, ["xfs_db in write/modify mode"]
    return NOT_FLAGGED, []


def rule_debugfs(args, seg, depth, ctx, extras):
    if any(a in ("-w", "-R", "-c", "-D", "--write", "--request", "--command") for a in args):
        return REVIEW, ["debugfs in write mode"]
    return NOT_FLAGGED, []


def rule_blockdev(args, seg, depth, ctx, extras):
    if any(a.startswith(("--setro", "--setrw", "--flushbufs", "--rereadpt", "--zone-reset", "--setfra")) for a in args):
        return REVIEW, ["blockdev changes block device state"]
    return NOT_FLAGGED, []


def rule_tune2fs(args, seg, depth, ctx, extras):
    others = [a for a in args if a not in ("-l", "--list") and not is_block_device(a)]
    return (NOT_FLAGGED, []) if not others else (REVIEW, ["tune2fs changes ext filesystem parameters"])


def rule_sdparm(args, seg, depth, ctx, extras):
    if any(a in ("--save", "--clear", "-S", "-C") for a in args):
        return REVIEW, ["sdparm saves/clears SCSI mode page settings"]
    return NOT_FLAGGED, []


def rule_qemu_img(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("resize", "rebase", "commit", "amend", "strip"):
        return REVIEW, [f"qemu-img {sub} rewrites a disk image"]
    if sub == "bitmap" and any(a in ("add", "remove", "clear", "enable", "disable", "merge") for a in args):
        return REVIEW, ["qemu-img bitmap changes dirty bitmaps"]
    return NOT_FLAGGED, []



# ---------------------------------------------------------- network config
_NET_WRITE = {"add", "del", "delete", "set", "change", "replace", "flush", "exec", "attach", "detach", "create",
              "destroy", "move", "rename", "modify", "update", "netns"}


def rule_ip(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    if any(o in _NET_WRITE for o in ops):
        return REVIEW, [f"{cmd} changes network configuration"]
    return NOT_FLAGGED, []


def rule_ifconfig(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    if cmd == "iwpriv":
        return (REVIEW, ["iwpriv changes wireless driver parameters"]) if len(ops) >= 3 else (NOT_FLAGGED, [])
    if len(ops) > 1 or any(("=" in o or ":" in o or "/" in o) for o in ops):
        return REVIEW, [f"{cmd} changes interface configuration"]
    return NOT_FLAGGED, []


def rule_ethtool(args, seg, depth, ctx, extras):
    write = {"-s", "-G", "-A", "-C", "-K", "-L", "-U", "-X", "-N", "-w", "-Z"}
    if "-E" in args or "-f" in args or "--flash" in args or "--eeprom-write" in args:
        return RISKY, ["ethtool writes firmware/EEPROM"]
    if any(a in write for a in args) or any(a.startswith(("--change", "--set-", "--adjust")) for a in args):
        return REVIEW, ["ethtool changes device settings"]
    return NOT_FLAGGED, []


def rule_iw(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    if any(o in ("connect", "disconnect", "set", "join", "leave", "add", "del", "delete", "mesh", "offchannel",
                 "roc", "nan", "ppet", "auth", "assoc", "disassoc", "switch", "flush", "trigger", "ibss") for o in ops):
        return REVIEW, ["iw changes wireless interface configuration"]
    return NOT_FLAGGED, []


def rule_brctl(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    if ops and ops[0] in ("show", "showmacs", "showstp", "help", "version"):
        return NOT_FLAGGED, []
    return REVIEW, ["brctl changes bridge configuration"]


def rule_firewall(args, seg, depth, ctx, extras, cmd):
    if cmd.startswith(("iptables", "ip6tables", "ebtables", "arptables")):
        read = {"-L", "--list", "-S", "--list-rules", "-V", "--version", "-h", "--help", "-nvL", "-nL", "-vL", "-xL", "-Ln", "-Lvn", "-Vn", "--line-numbers"}
        if args and all((a in read or a.startswith("-") and set(a[1:]) <= set("nvxlLShV")) or a in ("-t", "--table", "filter", "nat", "mangle", "raw", "security") for a in args):
            return NOT_FLAGGED, []
        return REVIEW, [f"{cmd} changes firewall rules"]
    if cmd == "nft":
        ops = [a for a in args if not a.startswith("-")]
        if ops and ops[0] in ("list", "describe", "json", "echo", "export"):
            return NOT_FLAGGED, []
        return REVIEW, ["nft changes firewall ruleset"]
        return REVIEW, ["nft changes firewall ruleset"] if ops else (NOT_FLAGGED, [])
    if cmd == "ufw":
        ops = [a for a in args if not a.startswith("-")]
        if not ops or ops[0] in ("status", "show", "app", "version", "help"):
            return NOT_FLAGGED, []
        return REVIEW, [f"ufw {ops[0]}"]
    if cmd == "firewall-cmd":
        if not any(a.startswith("--") for a in args):
            return NOT_FLAGGED, []
        write = [a for a in args if a.startswith(("--add-", "--remove-", "--new-", "--delete-", "--change-", "--forward-",
                                                   "--rich-rule", "--set-default-zone", "--lockdown-on", "--panic-on",
                                                   "--direct", "--reload", "--complete-reload", "--runtime-to-permanent"))
                 or a in ("--lockdown-on", "--panic-on")]
        if write:
            return REVIEW, ["firewall-cmd changes firewall configuration"]
        return NOT_FLAGGED, []
    if cmd == "ipset":
        ops = [a for a in args if not a.startswith("-")]
        if not ops or ops[0] in ("list", "save", "help", "version"):
            return NOT_FLAGGED, []
        return REVIEW, [f"ipset {ops[0]}"]
    if cmd == "conntrack":
        if any(a in ("-D", "--delete", "-F", "--flush", "-I", "--create") for a in args):
            return REVIEW, ["conntrack deletes/flushes connection tracking entries"]
        return NOT_FLAGGED, []
    ops = [a for a in args if not a.startswith("-")]
    if ops and ops[0] in ("status", "show", "list", "version", "help", "print"):
        return NOT_FLAGGED, []
    return REVIEW, [f"{cmd} changes firewall rules"]


def rule_sysctl(args, seg, depth, ctx, extras):
    if any(a in ("-w", "--write", "-p", "--load", "--system") for a in args) or any("=" in a and not a.startswith("-") for a in args):
        return REVIEW, ["sysctl changes kernel parameters"]
    return NOT_FLAGGED, []


def rule_hostname(args, seg, depth, ctx, extras, cmd):
    if cmd == "hostnamectl":
        return (REVIEW, ["hostnamectl changes host identity"]) if any(a.startswith("set-") for a in args) else (NOT_FLAGGED, [])
    ops = [a for a in args if not a.startswith("-")]
    if ops and not any(a in ("-I", "-i", "-f", "-d", "-s", "-y", "-a", "-A", "-F") for a in args):
        return REVIEW, ["sets the system hostname"]
    return NOT_FLAGGED, []


def rule_wg(args, seg, depth, ctx, extras, cmd):
    if cmd == "wg-quick":
        hit = next((a for a in args if a in ("up", "down", "save")), "")
        return (REVIEW, [f"wg-quick {hit}"]) if hit else (NOT_FLAGGED, [])
    return (REVIEW, ["wg changes WireGuard interface configuration"]) if any(a in ("set", "addconf", "setconf", "syncconf") for a in args) else (NOT_FLAGGED, [])


def rule_networkctl(args, seg, depth, ctx, extras):
    ops = {a.lower() for a in args if not a.startswith("-")}
    if ops & {"up", "down", "renew", "reconfigure", "reload", "delete", "forcerenew"}:
        return REVIEW, ["networkctl changes link state"]
    return NOT_FLAGGED, []


def rule_resolvectl(args, seg, depth, ctx, extras):
    ops = {a.lower() for a in args if not a.startswith("-")}
    if ops & {"dns", "domain", "default-gateway", "flush-caches", "reset-statistics", "revert", "dnssec", "dnsovertls", "ntas"}:
        return REVIEW, ["changes DNS resolver configuration"]
    return NOT_FLAGGED, []


def rule_wpa_cli(args, seg, depth, ctx, extras):
    ops = {a.lower() for a in args if not a.startswith("-")}
    if ops & {"reconfigure", "save_config", "disconnect", "reload", "terminate", "remove_network", "add_network",
              "set_network", "enable_network", "disable_network", "reassociate", "add_network", "set"}:
        return REVIEW, ["wpa_cli changes wireless configuration"]
    return NOT_FLAGGED, []


def rule_chrony(args, seg, depth, ctx, extras):
    ops = {a.lower() for a in args if not a.startswith("-")}
    if ops & {"makestep", "offline", "online", "settime", "shutdown", "restart", "reconfigure", "trim", "refresh", "cycle"}:
        return REVIEW, ["changes chrony time synchronisation"]
    return NOT_FLAGGED, []


def rule_netplan(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    return (REVIEW, ["netplan applies network configuration"]) if sub in ("try", "apply", "create", "set") else (NOT_FLAGGED, [])


def rule_ifdown(args, seg, depth, ctx, extras):
    return REVIEW, ["brings a network interface down"]


def rule_ssh_misc(args, seg, depth, ctx, extras, cmd):
    if cmd == "ssh-keygen":
        f = _opt_value(args, {"-f"})
        if f:
            s, why = write_target_sev(f)
            return s, [why] if why else []
        return NOT_FLAGGED, []
    return NOT_FLAGGED, []


# ------------------------------------------------------------ boot/kernel
def rule_boot(args, seg, depth, ctx, extras, cmd):
    if cmd == "efibootmgr":
        write = ("-c", "--create", "-b", "--bootnum", "-B", "--delete-bootnum", "-o", "--bootorder", "-O", "--delete-bootorder",
                 "-a", "--active", "-A", "--inactive", "-t", "--timeout", "-T", "--delete-timeout", "-e", "--edd", "-g", "--gpt")
        return (REVIEW, ["efibootmgr changes boot entries"]) if any(a in write for a in args) else (NOT_FLAGGED, [])
    if cmd == "bootctl":
        sub = next((a for a in args if not a.startswith("-")), "")
        return (REVIEW, [f"bootctl {sub} changes the boot loader"]) if sub in ("install", "update", "remove", "random-seed", "set-default", "set-timeout", "set-oneshot", "set-timeout-oneshot", "unlink", "cleanup", "reenable", "reboot") else (NOT_FLAGGED, [])
    if cmd == "mokutil":
        return (REVIEW, ["mokutil changes secure boot keys"]) if any(a in ("--import", "--delete", "--revoke-import", "--reset", "--export", "--sbat-revoke", "--set-verbosity") for a in args) else (NOT_FLAGGED, [])
    if cmd == "sbctl":
        sub = next((a for a in args if not a.startswith("-")), "")
        return (REVIEW, [f"sbctl {sub} changes secure boot state"]) if sub in ("sign", "create-keys", "enroll-keys", "remove-keys", "reset", "rotate-keys", "import-enrolled-keys") else (NOT_FLAGGED, [])
    if cmd == "dkms":
        sub = next((a for a in args if not a.startswith("-")), "")
        return (REVIEW, [f"dkms {sub} changes kernel modules"]) if sub in ("add", "build", "install", "uninstall", "remove", "autoinstall", "mkdeb", "mkrpm", "mktarball") else (NOT_FLAGGED, [])
    if cmd == "kubeadm":
        sub = next((a for a in args if not a.startswith("-")), "")
        return (REVIEW, [f"kubeadm {sub} changes the cluster"]) if sub in ("init", "join", "upgrade", "reset", "token") else (NOT_FLAGGED, [])
    return REVIEW, [f"{cmd} changes boot configuration"]


def rule_selinux(args, seg, depth, ctx, extras, cmd):
    if cmd == "apparmor_parser":
        return (REVIEW, ["apparmor_parser changes loaded profiles"]) if any(a in ("-r", "--replace", "-R", "--remove", "-a", "--add") for a in args) else (NOT_FLAGGED, [])
    return REVIEW, [f"{cmd} changes SELinux/AppArmor policy"]


def rule_auditctl(args, seg, depth, ctx, extras):
    if not args:
        return NOT_FLAGGED, []
    if all(a in ("-l", "--list", "-s", "--status", "-v", "--version", "-h", "--help") or a.startswith(("-c", "--check")) for a in args):
        return NOT_FLAGGED, []
    if any(a in ("-D", "--delete-all", "-d", "--delete", "-W", "--delete-watch") for a in args):
        return REVIEW, ["auditctl removes audit rules/watches"]
    return REVIEW, ["auditctl adds/changes audit rules"]


def rule_logs(args, seg, depth, ctx, extras, cmd):
    if cmd == "dmesg":
        return (REVIEW, ["clears the kernel ring buffer"]) if any(a in ("-C", "-c", "--clear", "--read-clear") for a in args) else (NOT_FLAGGED, [])
    if cmd == "journalctl":
        if any(a.startswith(("--vacuum", "--rotate", "--flush", "--setup-machine", "--sync", "--relinquish-var")) for a in args):
            return REVIEW, ["deletes/rotates journal logs or changes journal state"]
        return NOT_FLAGGED, []
    return (REVIEW, ["forces log rotation"]) if ("-f" in args or "--force" in args) else (NOT_FLAGGED, [])


def rule_cleaner(args, seg, depth, ctx, extras, cmd):
    if cmd == "bleachbit":
        if any(a in ("-c", "--clean", "-s", "--shred", "-o", "--overwrite", "--wipe-free-space") for a in args):
            return REVIEW, ["bleachbit deletes/shreds files"]
        return NOT_FLAGGED, []
    return REVIEW, [f"{cmd} securely deletes data"]


def rule_alt(args, seg, depth, ctx, extras):
    read = {"--display", "--list", "--query", "--get-selections", "--get-symlinks", "--help", "--version", "-h", "-v"}
    flags = [a for a in args if a.startswith("-")]
    return (NOT_FLAGGED, []) if all(f in read for f in flags) else (REVIEW, ["update-alternatives changes system symlinks"])


def rule_clock(args, seg, depth, ctx, extras, cmd):
    if cmd == "date":
        return (REVIEW, ["sets the system clock"]) if ("-s" in args or "--set" in args or has_opt(args, "s")) else (NOT_FLAGGED, [])
    return (REVIEW, ["sets the hardware/system clock"]) if any(a in ("-w", "--systohc", "-s", "--hctosys", "--set", "-a", "--adjust", "--systz", "-z") for a in args) else (NOT_FLAGGED, [])


def rule_trust(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    return (REVIEW, ["adds/removes trusted CA certificates"]) if sub in ("anchor", "extract") else (NOT_FLAGGED, [])


def rule_certutil(args, seg, depth, ctx, extras):
    return (REVIEW, ["modifies the NSS certificate database"]) if any(a in ("-A", "-D", "-E", "-X", "-C", "-G", "-M", "-F", "-R", "-S", "-B") for a in args) else (NOT_FLAGGED, [])


def rule_certbot(args, seg, depth, ctx, extras):
    if any(a in ("--nginx", "--apache", "--haproxy", "--caddy", "--webroot", "--standalone", "--manual", "--deploy-hook", "--pre-hook", "--post-hook", "--revoke", "--delete") or a.startswith(("--deploy-hook", "--pre-hook", "--post-hook", "--renew-hook")) for a in args):
        hooks = [a for a in args if a.startswith(("--deploy-hook", "--pre-hook", "--post-hook", "--renew-hook"))]
        if hooks:
            for h in hooks:
                v = h.partition("=")[2] if "=" in h else None
                if v:
                    _absorb_into(seg, extras, analyze(v, depth + 1, ctx), "certbot hook: ")
        return REVIEW, ["certbot changes web server configuration / hooks"]
    return NOT_FLAGGED, []


def rule_acme(args, seg, depth, ctx, extras):
    return (REVIEW, ["acme.sh installs/removes certificates or changes CA settings"]) if any(a in ("--install", "--install-cert", "--remove", "--revoke", "--uninstall", "--set-default-ca", "--update", "--upgrade") for a in args) else (NOT_FLAGGED, [])


def rule_softwareupdate(args, seg, depth, ctx, extras):
    return (REVIEW, ["installs system updates"]) if any(a in ("-i", "--install", "-d", "--download") for a in args) else (NOT_FLAGGED, [])


def rule_certmisc(args, seg, depth, ctx, extras, cmd):
    if cmd == "ansible-vault":
        return (REVIEW, ["decrypts/views vault secrets"]) if any(a in ("decrypt", "view", "rekey") for a in args) else (NOT_FLAGGED, [])
    return NOT_FLAGGED, []


def rule_backup(args, seg, depth, ctx, extras, cmd):
    ops = [a.lower() for a in args if not a.startswith("-")]
    sub = ops[0] if ops else ""
    sub2 = ops[1] if len(ops) > 1 else ""
    if cmd == "timeshift":
        return (REVIEW, [f"timeshift {sub} restores/deletes snapshots"]) if sub in ("restore", "delete", "uninstall") else (NOT_FLAGGED, [])
    if cmd == "borg":
        if sub == "key" and sub2 in ("remove", "change-passphrase-lost"):
            return RISKY, ["removes the borg repository key (data becomes unreadable)"]
        if sub == "key" and sub2 in ("export", "import", "change-passphrase", "passwd"):
            seg.info.secret = True
            return REVIEW, ["exports/changes the borg repository key"]
        if sub in ("delete", "prune", "recreate", "compact"):
            return REVIEW, [f"borg {sub}"]
    if cmd == "restic":
        if sub == "key" and sub2 in ("remove",):
            return RISKY, ["removes a restic repository key"]
        if sub == "key" and sub2 in ("passwd", "export", "add", "remove"):
            seg.info.secret = True
            return REVIEW, ["changes restic keys"]
        if sub in ("forget", "prune", "restore", "migrate", "rewrite", "recover"):
            return REVIEW, [f"restic {sub}"]
    return NOT_FLAGGED, []


def rule_tmux(args, seg, depth, ctx, extras, cmd):
    ops = [a for a in args if not a.startswith("-")]
    sub = ops[0] if ops else ""
    if cmd == "tmux" and sub in ("new", "new-session", "neww", "new-window", "splitw", "split-window", "run-shell", "run", "respawn", "respawn-pane", "respawn-window", "if-shell"):
        rest, _ = _split_opts(args, {"-s", "-n", "-t", "-F", "-c", "-e", "-d", "-x", "-y", "-l", "-p", "-b", "-Z", "-I", "-P", "-T", "-x", "-y", "-w", "-h"})
        if len(rest) >= 2 and re.search(r"\s", rest[1]):
            _absorb_into(seg, extras, analyze(rest[1], depth + 1, ctx), "tmux: ")
            return seg.verdict, [r for r in seg.reasons]
    if cmd == "screen" and ("-dm" in flag_chars(args) or has_opt(args, "dm") or "d" in flag_chars(args)):
        pass
    return NOT_FLAGGED, []


# ------------------------------------------------------------- inline tools
_SED_ADDR = r"(?:\d+|\$|/(?:[^/\\\n]|\\.)*/[IM]*)"
_SED_E_RE = re.compile(r"(?:^|[;\n{}])\s*(?:" + _SED_ADDR + r"(?:\s*,\s*" + _SED_ADDR + r")?)?\s*!?\s*e(?:[ \t]+([^;\n}]*))?(?=$|[;\n}])")


def rule_sed(args, seg, depth, ctx, extras):
    acc = Acc()
    inplace = has_opt(args, "i", "--in-place", "--follow-symlinks")
    scripts: list[str] = []
    files: list[str] = []
    explicit = False
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a in ("-e", "--expression") and i + 1 < n:
            scripts.append(args[i + 1])
            explicit = True
            i += 2
            continue
        if a.startswith("-e") and len(a) > 2:
            scripts.append(a[2:])
            explicit = True
            i += 1
            continue
        if a in ("-f", "--file") and i + 1 < n:
            seg.info.executes = True
            if is_temp(args[i + 1]):
                acc.add(REVIEW, "sed script from a world-writable directory")
            explicit = True
            i += 2
            continue
        if a == "-i" and i + 1 < n and args[i + 1] in (".bak", ".orig", ".backup", "~"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        if not explicit:
            scripts.append(a)
            explicit = True
        else:
            files.append(a)
        i += 1
    for f in files:
        if inplace:
            s, why = write_target_sev(f)
            acc.add(s, why)
        elif is_sensitive(f):
            seg.info.secret = True
            acc.add(REVIEW, f"reads sensitive file {f}")
        elif is_block_device(f):
            acc.add(REVIEW, f"reads raw block device {f}")
    sandbox = "--sandbox" in args
    for sc in scripts:
        if not sandbox:
            for m in _SED_E_RE.finditer(sc):
                run_nested(seg, extras, (m.group(1) or "").strip(), depth, ctx, "sed e: ",
                           "sed e command runs a shell command")
        for m in re.finditer(r"s([^\w\s])(?:(?!\1).)*\1(?:(?!\1).)*\1([a-zA-Z]*)", sc):
            if "e" in m.group(2):
                acc.add(REVIEW, "sed executes the replacement as a shell command")
            if "w" in m.group(2):
                acc.add(REVIEW, "sed writes matches to a file")
        m = re.search(r"\bw\s+['\"]?(\S+)", sc)
        if m:
            s, why = write_target_sev(m.group(1))
            acc.add(s, f"sed w command: {why}" if why else None)
    return acc.result()


def rule_awk(args, seg, depth, ctx, extras):
    acc = Acc()
    progfile = _opt_value(args, {"-f", "--file"})
    ops = operands(args, {"-f", "--file", "-v", "--assign", "-F", "--field-separator", "-m", "-l", "--include", "-i", "-e", "--exec"})
    if progfile:
        seg.info.executes = True
        if is_temp(progfile):
            acc.add(REVIEW, "awk program from a world-writable directory")
    else:
        prog = ops[0] if ops else ""
        for m in re.finditer(r"\bsystem\s*\(\s*(?:\"([^\"]*)\"\s*\)|'([^']*)'\s*\))?", prog):
            if m.group(1) is None and m.group(2) is None:
                acc.add(REVIEW, "awk program runs a shell command built at runtime (system())")
            else:
                acc.add(REVIEW, "awk program runs a shell command")
                _absorb_into(seg, extras, analyze(m.group(1) or m.group(2) or "", depth + 1, ctx), "awk system(): ")
        for m in re.finditer(r"\|&?\s*\"([^\"]+)\"", prog):          # print ... | "cmd"  /  "cmd" | getline
            _absorb_into(seg, extras, analyze(m.group(1), depth + 1, ctx), "awk pipe: ")
        for m in re.finditer(r"\"([^\"]+)\"\s*\|\s*getline", prog):
            _absorb_into(seg, extras, analyze(m.group(1), depth + 1, ctx), "awk getline: ")
        if "/inet/" in prog or "/inet4/" in prog or "/inet6/" in prog:
            seg.info.network = seg.info.netcat = seg.info.upload = True
            acc.add(RISKY if re.search(r"\|&|system|getline", prog) else REVIEW,
                    "gawk /inet network socket (reverse shell pattern)")
        if re.search(r"\|\s*\"[/\w]*(?:ba|z|da|k)?sh\"|\"&?/bin/(?:ba|z|da|k)?sh\"|getline[^\n]*\|\s*\"|@load\s+\"inplace", prog):
            acc.add(REVIEW, "awk program pipes into a shell / writes files in place")
        if is_sensitive(prog):
            seg.info.secret = True
            acc.add(REVIEW, "awk program references sensitive files")
    for a in ops[1:]:
        if is_sensitive(a):
            seg.info.secret = True
            acc.add(REVIEW, f"reads sensitive file {a}")
        elif is_block_device(a):
            acc.add(REVIEW, f"reads raw block device {a}")
    return acc.result()


_DECODE_FLAGS = {"base64": "dD", "xxd": "r", "gzip": "d", "bzip2": "d", "xz": "d", "zstd": "d", "lz4": "d", "lzop": "d",
                 "lzma": "d", "base32": "d", "ascii85": "d", "hexdump": "R", "unlzma": "d", "basenc": "--decode"}
_ALWAYS_DECODE = {"gunzip", "zcat", "bzcat", "bunzip2", "unxz", "xzcat", "unzstd", "zstdcat", "lz4cat", "uudecode",
                  "unlz4", "uncompress", "lzcat", "gunzip"}


def rule_decoder(args, seg, depth, ctx, extras, cmd):
    acc = Acc()
    if cmd in _ALWAYS_DECODE:
        seg.info.decoder = True
    elif cmd in _DECODE_FLAGS:
        want = _DECODE_FLAGS[cmd]
        seg.info.decoder = bool(flag_chars(args) & set(want)) or want in args \
            or any(a in ("--decode", "--decompress", "--uncompress", "-revert", "--revert") for a in args)
    elif cmd in ("openssl", "gpg", "gpg2", "age", "sops"):
        seg.info.decoder = any(a in ("-d", "--decrypt", "-D", "--decode") for a in args)
        if cmd == "openssl" and "s_client" in args:
            seg.info.network = True
        if cmd == "openssl" and "s_server" in args:
            acc.add(REVIEW, "opens a TLS server")
        if cmd in ("gpg", "gpg2"):
            if any(a in ("--delete-keys", "--delete-secret-keys", "--delete-secret-and-public-keys") for a in args):
                acc.add(REVIEW, "deletes GPG keys")
            if any(a.startswith("--keyserver") for a in args):
                seg.info.network = True
    for a in args:
        if not a.startswith("-") and is_sensitive(a):
            seg.info.secret = True
            acc.add(REVIEW, f"reads sensitive file {a}")
    return acc.result()


def rule_misc_net(args, seg, depth, ctx, extras, cmd):
    seg.info.network = True
    if cmd in ("ftp", "tftp", "lftp", "ncftp", "mail", "mailx", "sendmail", "msmtp", "mutt", "neomutt", "ssmtp",
               "swaks", "smbclient", "nsupdate", "rsh", "rlogin", "rcp", "rdist", "mosh", "ssh-keyscan"):
        seg.info.upload = True
    for a in args:
        if not a.startswith("-") and is_sensitive(a):
            seg.info.secret = True
            return REVIEW, [f"sends sensitive file {a}"]
    return NOT_FLAGGED, []


def rule_http(args, seg, depth, ctx, extras, cmd):
    """httpie / xh."""
    seg.info.network = True
    ops = [a for a in args if not a.startswith("-")]
    if any(o.upper() in ("POST", "PUT", "PATCH", "DELETE") for o in ops) or has_opt(args, "f", "F") or "--form" in args:
        seg.info.upload = True
    if has_opt(args, "d") or "--download" in args:
        seg.info.fetch = True
        d = _opt_value(args, {"--output", "-o"})
        if d:
            s, why = write_target_sev(d)
            return s, [why] if why else []
    return NOT_FLAGGED, []


def rule_aria2(args, seg, depth, ctx, extras):
    seg.info.network = True
    seg.info.fetch = True
    acc = Acc()
    if any(a.startswith(("--http-passwd=", "--ftp-password=", "--all-proxy=", "--http-proxy=", "--https-proxy=")) and "@" in a for a in args):
        seg.info.secret = True
        acc.add(REVIEW, "credentials in proxy/password options")
    for k, v in _scan_opts(args, {"d": "write", "o": "write"}, {"--dir": "write", "--out": "write", "--save-cookie": "write", "--http-passwd": "secret", "--ftp-password": "secret", "--all-proxy": "secret", "--http-proxy": "secret", "--https-proxy": "secret"}):
        if k == "write":
            s, why = write_target_sev(v)
            acc.add(s, why)
        elif k == "secret":
            seg.info.secret = True
            acc.add(REVIEW, "password on the command line")
    return acc.result()


def rule_ytdlp(args, seg, depth, ctx, extras):
    seg.info.network = True
    seg.info.fetch = True
    return NOT_FLAGGED, []


def rule_rabbitmq(args, seg, depth, ctx, extras):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("purge_queue", "delete_queue", "delete_vhost", "reset", "force_reset", "delete_exchange", "delete_user", "forget_cluster_node"):
        return RISKY, [f"rabbitmqctl {sub}"]
    if sub in ("stop_app", "start_app", "stop", "start", "add_user", "delete_user", "set_user_tags", "set_permissions", "clear_permissions", "set_policy", "delete_policy", "join_cluster", "update_cluster_nodes", "enable_feature_flag", "disable_feature_flag"):
        return REVIEW, [f"rabbitmqctl {sub}"]
    return NOT_FLAGGED, []


def rule_kafka_acls(args, seg, depth, ctx, extras):
    return (REVIEW, ["changes Kafka ACLs/features"]) if any(a in ("--add", "--remove", "--disable", "--downgrade", "--upgrade") for a in args) else (NOT_FLAGGED, [])


def rule_bare_metal(args, seg, depth, ctx, extras, cmd):
    ops = [a.lower() for a in args if not a.startswith("-")]
    if cmd == "mas":
        return (REVIEW, [f"mas {ops[0]} installs/uninstalls App Store apps"]) if ops and ops[0] in ("install", "uninstall", "purchase", "reset") else (NOT_FLAGGED, [])
    if cmd == "installer":
        return (REVIEW, ["installs a macOS package"]) if ("-pkg" in args or "-pkg" in " ".join(args)) else (NOT_FLAGGED, [])
    if cmd == "virt-customize" and all(a in ("-a", "--add", "-d", "--domain", "-c", "--connect", "--format", "-v", "--verbose", "-x", "--debug", "-q", "--quiet", "--help", "-h") for a in args):
        return NOT_FLAGGED, []
    if cmd == "virt-customize":
        for a in args:
            if a in ("--run", "--run-command", "--firstboot", "--firstboot-command", "--upload", "--write", "--mkdir", "--delete", "--edit", "--append-line", "--hostname", "--install", "--update", "--timezone", "--root-password", "--ssh-inject", "--password", "--remove", "--link"):
                acc = Acc()
                acc.add(REVIEW, "virt-customize modifies a virtual machine image")
                return acc.result()
        return NOT_FLAGGED, []
    return REVIEW, [f"{cmd} modifies a virtual machine/image"]


def rule_stress(args, seg, depth, ctx, extras, cmd):
    return REVIEW, [f"{cmd} exhausts system resources"]


# ================================================================= catalog
SIMPLE: dict[str, tuple[str, str]] = {}
for _n in ("mkfs", "mke2fs", "mkntfs", "make_f2fs", "make_exfat", "mkexfatfs", "mkf2fs", "newfs", "newfs_msdos",
           "mkswap", "blkdiscard", "sg_format", "sg_write_buffer", "nwipe", "shutdown", "reboot", "halt", "poweroff",
           "killall5"):
    SIMPLE[_n] = (RISKY, f"{_n} destroys data / changes machine state")
for _n in ("pm-hibernate", "pm-suspend", "pm-suspend-hybrid", "hibernate", "suspend", "kexec",
           "useradd", "userdel", "usermod", "adduser", "deluser", "addgroup", "delgroup", "groupadd", "groupdel",
           "groupmod", "groupmems", "passwd", "chpasswd", "gpasswd", "visudo", "vipw", "vigr", "newusers", "pwconv",
           "pwunconv", "grpconv", "grpunconv", "smbpasswd", "pdbedit", "authconfig", "authconfig-tui", "authselect",
           "pam-auth-update", "systemd-sysusers", "systemd-firstboot", "systemd-machine-id-setup", "systemd-cryptenroll",
           "systemd-repart", "systemd-mount", "systemd-umount",
           "modprobe", "rmmod", "insmod", "mkinitramfs", "update-initramfs", "dracut", "mkinitcpio", "grub-install",
           "grub-mkconfig", "grub2-mkconfig", "update-grub", "update-grub2", "grub-set-default", "grub-reboot",
           "grub-editenv", "grub-bios-setup", "lilo", "elilo", "yaboot", "extlinux", "syslinux", "refind-install",
           "zipl", "kernel-install", "update-secureboot-policy", "shim-install",
           "setenforce", "setsebool", "semanage", "aa-complain", "aa-enforce", "chcon", "fixfiles", "setfiles",
           "semodule", "load_policy",
           "mount", "umount", "losetup", "swapon", "swapoff", "resize2fs", "e2label", "xfs_admin", "xfs_growfs",
           "xfs_freeze", "fsfreeze", "ntfsfix", "ntfslabel", "fatlabel", "reiserfstune", "jfs_tune", "blkdeactivate",
           "iozone", "ntfs-3g", "sshfs", "curlftpfs", "guestmount", "virt-sysprep", "virt-resize", "virt-sparsify",
           "virt-p2v", "virt-v2v", "virt-rescue", "veritysetup", "integritysetup",
           "ip", "ifconfig", "route", "brctl", "bridge", "tc", "iw", "iwconfig", "iwpriv", "ethtool", "nmcli", "ufw",
           "firewall-cmd", "iptables", "ip6tables", "ebtables", "arptables", "nft", "ipset", "conntrack", "shorewall",
           "shorewall6", "sysctl", "wg", "wg-quick", "netplan", "ifdown", "resolvconf", "networkctl", "wpa_cli",
           "chronyc", "resolvectl",
           "chkconfig", "at", "batch", "nginx", "apachectl", "httpd", "caddy", "rndc",
           "nmap", "masscan", "zmap", "unicornscan", "netdiscover", "arp-scan", "arp-sweep", "naabu", "rustscan",
           "tcpdump", "tshark", "dumpcap", "wireshark", "ngrep", "netsniff-ng", "termshark", "aircrack-ng",
           "airbase-ng", "airodump-ng", "aireplay-ng", "airmon-ng", "wifite", "wifite2", "reaver", "bully", "hashcat",
           "john", "hydra", "medusa", "ncrack", "patator", "msfconsole", "msfvenom", "msfd", "msfrpc", "sqlmap",
           "nikto", "dirb", "gobuster", "ffuf", "wfuzz", "feroxbuster", "whatweb", "nuclei", "subfinder", "amass",
           "recon-ng", "setoolkit", "ettercap", "etterfilter", "arpspoof", "dnsspoof", "macof", "dsniff", "filesnarf",
           "mailsnarf", "msgsnarf", "urlsnarf", "webspy", "yersinia", "hping", "hping2", "hping3", "nping", "responder",
           "mitmf", "bettercap", "tcpkill", "secretsdump", "secretsdump.py", "mimikatz", "pypykatz", "laZagne",
           "chntpw", "crackmapexec", "netexec", "nxc", "evil-winrm", "brutespray", "rainbowcrack", "rcrack",
           "ophcrack", "cewl", "crunch", "dirsearch", "wafw00f", "wpscan", "droopescan", "joomscan", "bbqsql",
           "sqlninja", "xsstrike", "dalfox", "commix", "xsser", "beef-xss", "beef", "zaproxy", "owasp-zap",
           "burpsuite", "mitmproxy", "mitmdump", "sysdig", "bpftrace", "stap", "systemtap", "sn1per", "sparta",
           "srm", "wipe", "sfill", "sswap", "sdmem", "smem", "bcwipe", "scrub", "zerofree",
           "stress", "stress-ng", "cpuburn", "stressapptest", "killall", "skill", "snice", "mknod",
           "ansible-playbook", "ansible-pull", "chef-client", "chef-solo", "salt", "salt-call",
           "git-daemon", "git-upload-pack", "git-receive-pack", "git-http-backend", "dnf-automatic", "dpkg-divert",
           "dpkg-statoverride", "xfs_copy", "xfs_io", "xfs_mkfile", "xfs_mdrestore", "xfs_quota", "xfs_scrub",
           "xfs_spaceman", "xfs_fsr", "xfs_growfs", "timeshift"):
    SIMPLE[_n] = (REVIEW, f"{_n} changes system/configuration state or is security tooling")
SIMPLE["at"] = (REVIEW, "schedules a job for later (at)")
SIMPLE["batch"] = (REVIEW, "schedules a job for later (batch)")
SIMPLE["mknod"] = (REVIEW, "creates device nodes")
SIMPLE["kexec"] = (REVIEW, "boots into a new kernel immediately (kexec)")
for _n in ("ansible-playbook", "ansible-pull"):
    SIMPLE[_n] = (REVIEW, f"{_n} runs plays against hosts")
for _n in ("chef-client", "chef-solo", "salt", "salt-call"):
    SIMPLE[_n] = (REVIEW, f"{_n} applies configuration management")
for _n in ("git-daemon", "git-upload-pack", "git-receive-pack", "git-http-backend"):
    SIMPLE[_n] = (REVIEW, "starts a git network service")

PKG_SUB: dict[str, tuple[set, set]] = {
    "apt": ({"install", "remove", "purge", "autoremove", "upgrade", "full-upgrade", "dist-upgrade", "update", "add-repository", "edit-sources", "mark", "satisfy", "reinstall", "build-dep", "holds"}, {"-o", "--option", "-t", "--target-release", "-c", "--config-file"}),
    "apt-get": ({"install", "remove", "purge", "autoremove", "upgrade", "full-upgrade", "dist-upgrade", "update", "build-dep", "mark", "satisfy", "reinstall"}, {"-o", "--option", "-t", "--target-release", "-c", "--config-file"}),
    "apt-mark": ({"hold", "unhold", "auto", "manual", "minauto"}, set()),
    "apt-key": ({"add", "adv", "del", "update", "net-update", "export"}, set()),
    "add-apt-repository": ({"*"}, set()),
    "apt-add-repository": ({"*"}, set()),
    "dpkg-reconfigure": ({"*"}, set()),
    "dnf": ({"install", "remove", "erase", "autoremove", "upgrade", "update", "distro-sync", "downgrade", "reinstall", "swap", "groupinstall", "groupremove", "group", "module", "config-manager", "system-upgrade", "offline", "mark", "exclude", "versionlock"}, {"--installroot", "--releasever", "--setopt", "--disablerepo", "--enablerepo", "--repofrompath", "--repo", "--rpmverbosity", "--exclude", "-x", "--arch", "--forcearch", "--includepkgs", "--downloaddir", "--destdir", "--comment", "--secseverity", "--advisory", "--bz", "--cve"}),
    "yum": ({"install", "remove", "erase", "autoremove", "upgrade", "update", "distro-sync", "downgrade", "reinstall", "swap", "groupinstall", "groupremove", "group", "module", "config-manager", "system-upgrade", "versionlock"}, {"--installroot", "--releasever", "--setopt", "--disablerepo", "--enablerepo", "--repofrompath", "--repo", "--rpmverbosity", "--exclude", "-x", "--arch", "--forcearch"}),
    "microdnf": ({"install", "remove", "upgrade", "update", "distro-sync", "downgrade", "reinstall", "clean"}, set()),
    "zypper": ({"install", "in", "remove", "rm", "update", "up", "dup", "dist-upgrade", "patch", "ar", "addrepo", "rr", "removerepo", "mr", "modifyrepo", "si", "source-install", "clean", "cc"}, {"-c", "--config", "-r", "--root", "-p", "--plus-repo", "-y", "--category", "-t", "--type", "-n", "--name", "-d", "--dir", "--reposd-dir", "--cache-dir", "-x", "--exclude"}),
    "apk": ({"add", "del", "fix", "upgrade", "cache"}, {"-X", "--repository", "--repositories-file", "--keys-dir", "--cache-dir", "--arch", "--root"}),
    "xbps-install": ({"*"}, set()), "xbps-remove": ({"*"}, set()), "xbps-reconfigure": ({"*"}, set()),
    "eopkg": ({"install", "it", "remove", "rm", "upgrade", "up", "delete"}, set()),
    "urpmi": ({"*"}, set()), "urpme": ({"*"}, set()),
    "slackpkg": ({"install", "remove", "upgrade", "reinstall", "new-config", "blacklist"}, set()),
    "equo": ({"install", "remove", "upgrade", "update"}, set()),
    "swupd": ({"bundle-add", "bundle-remove", "update", "verify", "repair", "os-install", "autoupdate"}, set()),
    "pkg": ({"install", "remove", "upgrade", "autoremove", "clean", "locking", "register", "unregister", "delete", "annotate", "backup", "restore", "set", "unset", "config", "alias", "create", "add", "import"}, set()),
    "pkgin": ({"install", "removes", "upgrade", "full-upgrade"}, set()),
    "portmaster": ({"install", "upgrade", "delete", "distclean"}, set()),
    "portinstall": ({"*"}, set()),
    "pkgadd": ({"*"}, set()),
    "brew": ({"install", "uninstall", "remove", "upgrade", "update", "reinstall", "tap", "untap", "services", "link", "postinstall", "vendor-install"}, {"--prefix", "--cellar", "--repo", "--cache", "--env", "--arch", "--file", "--git", "--repository"}),
    "port": ({"install", "uninstall", "upgrade", "activate", "deactivate", "load", "unload", "fetch", "archive", "rev-upgrade", "selfupdate", "mirror", "diagnose", "reclaim"}, set()),
    "snap": ({"install", "remove", "refresh", "revert", "enable", "disable", "ack", "set", "restore"}, set()),
    "flatpak": ({"install", "uninstall", "update", "repair", "config", "create-usb", "remote-add", "remote-delete", "remote-modify", "remote-renumber", "mask", "override", "history"} , set()),
    "pyenv": ({"install", "uninstall", "rehash"}, set()), "rbenv": ({"install", "uninstall", "rehash"}, set()),
    "goenv": ({"install", "uninstall", "rehash"}, set()), "jenv": ({"install", "uninstall", "rehash"}, set()),
    "phpenv": ({"install", "uninstall", "rehash"}, set()), "nodenv": ({"install", "uninstall", "rehash"}, set()),
    "nvm": ({"install", "uninstall", "reinstall", "use", "alias", "unalias"}, set()),
    "sdk": ({"install", "uninstall", "default", "use", "current"}, set()),
    "asdf": ({"install", "uninstall", "update", "add", "remove", "plugin", "reshim"}, set()),
    "mise": ({"install", "uninstall", "update", "upgrade", "use", "self-update", "install"}, set()),
    "puppet": ({"agent", "apply", "cert", "ca"}, {"--server", "--environment", "--certname", "--masterport", "--ca_server", "--ca_port", "--dns_alt_names", "--waitforcert", "--onetime", "--verbose", "--debug", "--noop", "--test", "--tags", "--skip_tags", "--detailed-exits", "--logdest", "--summarize", "--color", "--modulepath"}),
}
PKG_SUB["mise"] = ({"install", "uninstall", "update", "upgrade", "use", "self-update"}, set())
PKG_SUB["flatpak"] = ({"install", "uninstall", "update", "repair", "config", "create-usb", "remote-add", "remote-delete", "remote-modify", "remote-renumber", "mask", "override", "enter"}, set())
PKG_SUB["microdnf"] = ({"install", "remove", "upgrade", "update", "distro-sync", "downgrade", "reinstall", "clean"}, set())

SUBCMD: dict[str, tuple] = {}
SUBCMD["machinectl"] = (set(), {"poweroff", "reboot", "halt", "terminate", "kill", "stop", "restart", "start", "login", "shell", "enable", "disable", "mask", "unmask", "set-default", "pull", "import", "install", "remove", "reset", "set-property", "clean", "suspend", "edit"}, 0, frozenset(), set(), set(), set(), NOT_FLAGGED)
SUBCMD["buildah"] = (set(), {"rm", "rmi"}, 0, frozenset(), set(), set(), set(), NOT_FLAGGED)
SUBCMD["crictl"] = (set(), {"rmp", "rmi", "stop", "rm", "exec", "execsync", "run"}, 0, frozenset({"--config", "-c", "--image-endpoint", "-i", "--runtime-endpoint", "-r", "--timeout", "-t"}), set(), set(), set(), NOT_FLAGGED)
SUBCMD["ctr"] = (set(), {"rm", "rmi", "run"}, 0, frozenset({"--address", "-a", "--connect-timeout", "--namespace", "-n", "--timeout"}), set(), set(), set(), NOT_FLAGGED)
SUBCMD["s3cmd"] = ({"del", "rm", "dela", "multidel", "multipart", "rb", "bulkdel"}, {"expire", "setacl", "policy", "sync", "mv"}, 0, frozenset({"-c", "--config", "--host", "--host-bucket", "-n", "--from-dir"}), set(), set(), {"--delete-removed", "--delete-source", "--delete-excluded", "--delete-after", "--delete-before", "--delete"}, NOT_FLAGGED)
SUBCMD["gsutil"] = ({"rm", "rb"}, {"acl", "iam", "versioning", "lifecycle", "logging", "cors", "web", "kms", "retention", "setmeta", "label", "notification", "requesterpays", "billing"}, 0, frozenset({"-o", "-m", "-q", "-d", "-D", "-h", "-b", "-p", "-u", "-i", "-e", "-z", "-r", "-n", "-s", "-t", "-w", "-x", "-y", "-v", "-a", "-A", "-Z", "-R", "-N", "-P", "-B", "-C", "-L", "-S", "-T", "-U", "-V", "-W", "-X", "-Y"}), set(), set(), {"d"}, NOT_FLAGGED)
SUBCMD["mc"] = ({"rm", "rb", "rmb"}, {"alias", "policy", "anonymous", "retention", "quota", "admin", "config", "update"}, 0, frozenset({"--config-dir", "-C", "--quiet", "-q", "--no-color", "--json", "--insecure", "--debug", "-d", "--output", "-o", "--id", "-I", "--secret", "-S", "--endpoint", "-E", "--api", "--path"}), set(), set(), set(), NOT_FLAGGED)


def _subcmd_rule(cmd, spec):
    risky, review, pos, value_opts, read_only, flag_risky, flag_review, default = spec
    def rule(args, seg, depth, ctx, extras):
        rest, seen = _split_opts(args, set(value_opts))
        sub = rest[pos].lower() if len(rest) > pos else ""
        flags = flag_chars(args)
        if flag_risky and (set(flag_risky) & flags or any(s in flag_risky for s in seen)):
            return RISKY, [f"{cmd}: destructive option"]
        if "*" in review or sub in review:
            return REVIEW, [f"{cmd} {sub}".rstrip() + " installs/removes/changes system packages or state"]
        if sub in risky:
            return RISKY, [f"{cmd} {sub}: destructive operation"]
        if flag_review and (set(flag_review) & flags or any(s in flag_review for s in seen)):
            return REVIEW, [f"{cmd}: modifying option"]
        if sub in read_only or default == NOT_FLAGGED:
            return NOT_FLAGGED, []
        return REVIEW, [f"{cmd} {sub}".rstrip()]
    return rule


def rule_rclone(args, seg, depth, ctx, extras):
    seg.info.network = True
    rest, _ = _split_opts(args, {"--config", "--cache-dir", "--log-file", "--user-agent", "--timeout", "--contimeout", "--low-level-retries", "--retries", "--retries-sleep", "--transfers", "--checkers", "--buffer-size", "--bwlimit", "--exclude", "--include", "--filter", "--files-from", "--min-size", "--max-size", "--max-depth", "--dump", "--log-level", "-v", "--stats", "--stats-unit", "--stats-one-line", "--stats-interval", "--header-download", "--header-upload", "--metadata", "--metadata-filter", "--umask", "--order-by", "--password-command", "--rc-addr", "--rc-user", "--rc-pass", "--uid", "--gid", "--umask", "--cert", "--key", "--ca-cert", "--client-cert", "--client-key", "--log-format"})
    ops = [a for a in rest if not a.startswith("-")]
    sub = ops[0].lower() if ops else ""
    sub2 = ops[1].lower() if len(ops) > 1 else ""
    if sub in ("delete", "purge", "deletefile", "deletefiles", "rmdirs"):
        return RISKY, [f"rclone {sub} deletes remote/local data"]
    if sub == "config":
        if sub2 in ("show", "dump"):
            seg.info.secret = True
            return REVIEW, ["prints rclone configuration (contains tokens/keys)"]
        if sub2 in ("create", "update", "delete", "set", "unset", "reconnect", "disconnect", "edit", "encrypt", "refresh", "connections"):
            return REVIEW, [f"rclone config {sub2}"]
        return NOT_FLAGGED, []
    if sub in ("sync", "move", "bisync", "copy", "copyto", "copyurl", "serve"):
        seg.info.upload = True
    if sub in ("sync", "move", "bisync", "dedupe", "cleanup"):
        return REVIEW, [f"rclone {sub} deletes/mirrors files at the destination"]
    if any(a.startswith("--delete") for a in args) and sub in ("copy", "copyto", "copyurl"):
        return REVIEW, ["rclone --delete* removes files"]
    for o in ops[1:]:
        if is_sensitive(o):
            return RISKY, [f"transfers sensitive file {o}"]
    return NOT_FLAGGED, []


# -------------------------------------------------------- extra wrappers
for _n in ("proxychains", "proxychains4", "torsocks", "tsocks", "autossh"):
    WRAPPERS[_n] = W("plain")
for _n in ("npx", "bunx", "uvx", "pnpx"):
    WRAPPERS[_n] = W("plain", REVIEW, f"downloads and runs package code ({_n})",
                     frozenset({"-p", "--package", "-c", "--call", "-q", "--quiet", "--yes", "-y", "--no-install", "--shell-mode", "-s", "--node-options", "--python", "-p", "--from", "--with", "--index-url", "-i", "--extra-index-url", "--refresh", "--cache-dir", "--no-cache", "--isolated", "--no-project", "--directory", "--project", "-C", "--all-extras", "--no-all-extras", "--extra", "--no-extra", "--dev", "--no-dev", "--index-strategy", "--keyring-provider", "--allow-insecure-host", "--no-progress", "--verbose", "-v", "--offline", "--no-config", "--no-env-file", "--env-file", "-q", "--quiet", "--python-platform", "--python-version", "--break-system-packages"}))
for _n, _w in {
    "fakeroot": W("plain", value_opts=frozenset({"-l", "--lib", "--faked", "-s", "-i", "-b"})),
    "gosu": W("sudo", REVIEW, "runs as another user (gosu)", skip_pos=1),
    "su-exec": W("sudo", REVIEW, "runs as another user (su-exec)", skip_pos=1),
    "setpriv": W("sudo", REVIEW, "changes process privileges (setpriv)",
                 frozenset({"--reuid", "--regid", "--ruid", "--euid", "--rgid", "--egid", "--groups", "--inh-caps",
                            "--ambient-caps", "--bounding-set", "--securebits", "--pdeathsig", "--selinux-label",
                            "--apparmor-profile", "--landlock-access", "--landlock-rule"})),
    "capsh": W("capsh"),
    "xvfb-run": W("plain", value_opts=frozenset({"-e", "--error-file", "-f", "--auth-file", "-n", "--server-num", "-p",
                                                  "--xauth-protocol", "-s", "--server-args", "-w", "--wait"})),
    "dbus-run-session": W("plain", value_opts=frozenset({"--config-file", "--dbus-daemon"})),
    "dbus-launch": W("plain", value_opts=frozenset({"--config-file", "--autolaunch"})),
    "systemd-inhibit": W("plain", value_opts=frozenset({"--what", "--who", "--why", "--mode"})),
    "caffeinate": W("plain", value_opts=frozenset({"-t", "-w"})),
    "prlimit": W("pid_or_plain", value_opts=frozenset({"-p", "--pid", "-o", "--output"})),
    "numactl": W("plain", value_opts=frozenset({"-C", "--cpunodebind", "-N", "-m", "--membind", "-p", "--preferred",
                                                 "-i", "--interleave", "-P", "--physcpubind", "-w", "--weighted-interleave"})),
    "chronic": W("plain"), "catchsegv": W("plain"), "fakechroot": W("plain"), "sem": W("plain", value_opts=frozenset({"-j", "--jobs", "--id"})),
    "cgexec": W("plain", value_opts=frozenset({"-g"})),
    "faketime": W("faketime", value_opts=frozenset({"-f", "-m", "-p"})),
    "direnv": W("direnv"),
    "nsjail": W("perf"),
    "entr": W("entr"),
    "nix-shell": W("nix"),
    "nix": W("nix", value_opts=frozenset({"--option", "--extra-experimental-features", "--log-format", "--store",
                                          "--profile", "--override-input", "--inputs-from", "--arg", "--argstr"})),
}.items():
    WRAPPERS[_n] = _w
WRAPPERS["arch"] = W("archskip", value_opts=frozenset({"-v", "--version", "-h", "--help"}))
WRAPPERS["envconsul"] = W("plain", REVIEW, "injects secrets into the command's environment (envconsul)",
                          frozenset({"-prefix", "-secret", "-config", "-consul", "-token", "-vault", "-sane", "-once", "-retry", "-interval", "-upcase", "-kill", "-timeout"}))
WRAPPERS["chamber"] = W("secretwrap", REVIEW, "injects secrets into the command's environment (chamber exec)",
                        frozenset({"--backend", "--region", "-b", "-s", "--service", "--num-retries", "--retry-delay" if False else "-q", "--quiet", "-c", "--config-backend" if False else "--debug"}))
WRAPPERS["aws-vault"] = W("secretwrap", REVIEW, "injects AWS credentials into the command's environment (aws-vault exec)",
                          frozenset({"--backend", "-b", "--debug", "-d", "--prompt", "-p", "--mfa-token", "-m", "--mfa-serial", "-M", "--session-ttl", "--assume-role-ttl", "--no-session", "--region", "-r", "--json", "-j", "--version", "-v", "--help", "-h", "--profiles-dir", "--aws-home-dir" if False else "--cache-dir", "--cache-session", "--cache-server", "--cache", "--driver"}))
for _n in ("poetry", "uv", "pdm", "hatch", "rye", "pipenv"):
    WRAPPERS[_n] = W("subrun", value_opts=frozenset({"-C", "--directory", "--project", "--python", "-p", "--quiet", "-v", "--verbose", "-n", "--no-interaction", "--cache-dir", "--index-url", "-i", "--extra-index-url", "--keyring-provider", "--lock", "--no-lock", "--env-file", "-e", "--profile", "-f", "--file", "--config", "-c" if False else "--plugin", "-P" if False else "--all-groups", "--group", "-G", "--no-root" if False else "--dev", "-D", "--prod", "--only", "--with", "--without", "-q", "--active", "--no-sync" if False else "--no-editable", "--editable", "--frozen", "--no-cache", "--color", "--no-color", "--progress", "--no-progress", "-o", "--output", "--format", "--json", "--pretty", "--top", "--sort", "--reverse", "--long", "--l", "--short", "--why", "--tree", "--invert", "--depth", "--all", "--deprecated", "--pre", "--prerelease", "--outdated", "--latest", "--upgrade", "--dry-run", "--diff", "--strict", "--no-strict", "--show", "--full", "--local", "--global", "--system", "--site", "--python", "--break-system-packages" if False else "--user" if False else "--allow-existing" if False else "--reinstall" if False else "--force" if False else "--verify" if False else "--hash" if False else "--generate" if False else "--types"}))
for _n in ("conda", "mamba", "micromamba"):
    WRAPPERS[_n] = W("subrun", value_opts=frozenset({"-n", "--name", "-p", "--prefix", "-c", "--channel", "--env", "--root", "--override-channels" if False else "--file", "--platform", "-f" if False else "--prefix"}))
WRAPPERS["mise"] = W("subrun", value_opts=frozenset({"-C", "--cd", "-p", "--profile", "--file", "-f", "--no-config" if False else "--tool", "-t", "--json", "--raw", "--global", "--local", "--cd"}))
WRAPPERS["asdf"] = W("subrun", value_opts=frozenset({"--plugin", "-p"}))

ALIASES_PREFIX = {"python3.": "python", "python2.": "python2", "perl5": "perl", "ruby2": "ruby", "ruby3": "ruby",
                  "php7": "php", "php8": "php", "lua5": "lua", "pip3": "pip", "pip2": "pip", "pip3.": "pip",
                  "mount.": "mount", "umount.": "mount", "fsck.": "fsck", "mkfs.": "mkfs", "mkfs-": "mkfs",
                  "iptables-": "iptables", "ip6tables-": "ip6tables", "ebtables-": "ebtables", "arptables-": "arptables",
                  "docker-": "docker", "podman-": "podman", "yum-": "yum", "dnf-": "dnf", "xfs_": "xfs_",
                  "nix-": "nix", "pacman-": "pacman", "xbps-": "xbps", "gem": "gem", "go": "go"}


def _alias(cmd: str) -> str:
    if cmd in WRAPPERS or cmd in RULES:
        return cmd
    for pfx, name in ALIASES_PREFIX.items():
        if cmd.startswith(pfx) and len(cmd) > len(pfx):
            return name
    return cmd


# =================================================================== rules
RULES: dict[str, object] = {}


def _reg(names, fn):
    for n in names:
        RULES[n] = fn


_reg(("rm",), rule_rm)
_reg(("unlink",), rule_unlink)
_reg(("chmod",), rule_chmod)
_reg(("chown", "chgrp"), _rule_chown)
_reg(("mv",), rule_mv)
_reg(("cp",), rule_cp)
_reg(("ln",), rule_ln)
_reg(("install",), rule_install)
_reg(("tee",), rule_tee)
_reg(("dd", "ddrescue", "dc3dd", "dcfldd", "sg_dd", "sdd", "dd_rescue"), rule_dd)
_reg(("shred",), rule_shred)
_reg(("truncate",), rule_truncate)
_reg(("find",), rule_find)
_reg(("curl",), rule_curl)
_reg(("wget", "wget2", "fetch"), rule_wget)
_reg(("aria2c",), rule_aria2)
for _n in ("http", "https", "xh"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_http(a, s, d, x, e, c)))(_n)
_reg(("yt-dlp", "youtube-dl", "ytdlp"), rule_ytdlp)
_reg(("nc", "ncat", "netcat", "socat"), rule_netcat)
_reg(("telnet",), rule_telnet)
_reg(("scp",), rule_scp)
_reg(("rsync",), rule_rsync)
_reg(("sftp",), rule_sftp)
_reg(("source", "."), rule_source)
_reg(("export",), rule_export)
_reg(("trap",), rule_trap)
_reg(("alias",), rule_alias)
_reg(("zip",), rule_zip)
_reg(("vim", "vi", "nvim", "view", "vimdiff", "ex", "gvim"), rule_vim)
_reg(("unset",), rule_unset)
_reg(("set",), rule_set)
_reg(("shopt",), rule_shopt)
_reg(("history",), rule_history)
_reg(("declare", "typeset"), rule_declare)
_reg(("echo", "printf"), rule_echo)
_reg(("printenv",), rule_printenv)
_reg(("kill",), rule_kill)
_reg(("pkill",), rule_pkill)
_reg(("init", "telinit"), rule_init)
RULES["systemctl"] = lambda a, s, d, c, e: rule_systemctl(a, s, d, c, e)
_reg(("loginctl",), rule_loginctl)
_reg(("crontab",), rule_crontab)
_reg(("tar",), rule_tar)
_reg(("unzip",), rule_unzip)
_reg(("7z", "7za", "7zr"), rule_7z)
RULES["git"] = lambda a, s, d, c, e: rule_git(a, s, d, c, e)
for _n in ("docker", "podman", "nerdctl"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_docker(a, s, d, x, e, c)))(_n)
for _n in ("docker-compose", "podman-compose"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_docker(["compose"] + a, s, d, x, e, c)))(_n)
for _n in ("kubectl", "oc"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_kubectl(a, s, d, x, e, c)))(_n)
RULES["helm"] = lambda a, s, d, c, e: rule_helm(a, s, d, c, e)
for _n in ("terraform", "tofu"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_terraform(a, s, d, x, e, c)))(_n)
RULES["terragrunt"] = lambda a, s, d, c, e: rule_terraform(a, s, d, c, e, "terragrunt")
RULES["vagrant"] = lambda a, s, d, c, e: rule_vagrant(a, s, d, c, e)
_CLOUD = ("doctl", "hcloud", "civo", "linode", "linode-cli", "scw", "ovh", "openstack", "ibmcloud", "oci", "aliyun",
          "tccli", "bcecmd", "qshell", "equinix-metal-cli", "packet", "vultr", "digitalocean", "vercel", "netlify",
          "fly", "render", "railway", "heroku", "supabase", "firebase", "neon", "pscale", "planetscale", "turso",
          "xata", "upstash", "launchdarkly", "wrangler", "pulumi", "cdk", "sam", "serverless", "sls", "kops",
          "eksctl", "argocd", "flux", "velero", "istioctl", "linkerd", "minikube", "kind", "k3d", "tilt", "skaffold",
          "ctlptl", "multipass", "limactl", "colima", "incus", "lxd", "lxc", "virsh", "vmrun", "VBoxManage", "xl",
          "skopeo", "ceph", "rbd", "rados", "gluster", "ipfs", "kopia", "duplicity")
for _n in _CLOUD:
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_cloud(a, s, d, x, e, c)))(_n)
RULES["aws"] = lambda a, s, d, c, e: rule_aws(a, s, d, c, e)
RULES["gcloud"] = lambda a, s, d, c, e: rule_gcloud(a, s, d, c, e)
RULES["az"] = lambda a, s, d, c, e: rule_az(a, s, d, c, e)
RULES["rclone"] = lambda a, s, d, c, e: rule_rclone(a, s, d, c, e)
for _n in DB_CLIENTS:
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_db(a, s, d, x, e, c)))(_n)
for _n in ("gh", "glab"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_gh(a, s, d, x, e, c)))(_n)
for _n in SECRET_CLI:
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_secret_cli(a, s, d, x, e, c)))(_n)
RULES["pip"] = lambda a, s, d, c, e: rule_pip(a, s, d, c, e, "pip")
RULES["npm"] = lambda a, s, d, c, e: rule_npm(a, s, d, c, e, "npm")
RULES["pnpm"] = lambda a, s, d, c, e: rule_pnpm(a, s, d, c, e, "pnpm")
RULES["yarn"] = lambda a, s, d, c, e: rule_yarn(a, s, d, c, e, "yarn")
RULES["bun"] = lambda a, s, d, c, e: rule_bun(a, s, d, c, e, "bun")
RULES["deno"] = lambda a, s, d, c, e: rule_deno(a, s, d, c, e)
RULES["go"] = lambda a, s, d, c, e: rule_go(a, s, d, c, e)
RULES["gem"] = lambda a, s, d, c, e: rule_gem(a, s, d, c, e)
RULES["rustup"] = lambda a, s, d, c, e: rule_rustup(a, s, d, c, e)
RULES["dotnet"] = lambda a, s, d, c, e: rule_dotnet(a, s, d, c, e)
for _n in ("cargo", "twine", "composer", "poetry", "pdm", "hatch", "rye"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_tool_mgr(a, s, d, x, e, c)))(_n)
RULES["uv"] = lambda a, s, d, c, e: rule_uv(a, s, d, c, e)
RULES["pipx"] = lambda a, s, d, c, e: rule_pipx(a, s, d, c, e)
for _n in ("mix", "rails", "rake", "prisma", "alembic", "knex", "typeorm", "sequelize"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_migration(a, s, d, x, e, c)))(_n)
for _n in ("pacman", "yay", "paru", "pikaur", "trizen", "aurman"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_pacman(a, s, d, x, e, c)))(_n)
RULES["dpkg"] = lambda a, s, d, c, e: rule_dpkg(a, s, d, c, e)
RULES["rpm"] = lambda a, s, d, c, e: rule_rpm(a, s, d, c, e)
RULES["emerge"] = lambda a, s, d, c, e: rule_emerge(a, s, d, c, e)
for _n in ("nix-env", "nixos-rebuild", "nix-channel", "nix-collect-garbage", "nix", "nix-store", "nix-copy-closure"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_nix(a, s, d, x, e, c)))(_n)
RULES["guix"] = lambda a, s, d, c, e: rule_guix(a, s, d, c, e)
for _n in ("conda", "mamba", "micromamba"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_conda(a, s, d, x, e, c)))(_n)
for _n in SVC:
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_svc(a, s, d, x, e, c)))(_n)
_reg(("svc",), lambda a, s, d, c, e: rule_svc_flags(a, s, d, c, e, "svc"))
for _n in ("chkconfig", "update-rc.d", "rc-update"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_chkc(a, s, d, x, e, c)))(_n)
_reg(("nginx", "httpd", "apachectl"), lambda a, s, d, c, e: rule_webserver(a, s, d, c, e, "httpd"))
RULES["nginx"] = lambda a, s, d, c, e: rule_webserver(a, s, d, c, e, "nginx")
_reg(("caddy",), rule_caddy)
_reg(("rndc",), rule_rndc)
for _n in ("mount", "umount"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_mount(a, s, d, x, e, c)))(_n)
_reg(("fsck", "e2fsck", "xfs_repair"), lambda a, s, d, c, e: rule_fsck(a, s, d, c, e, "fsck"))
for _n in ("fdisk", "sfdisk", "gdisk", "sgdisk", "cgdisk", "parted"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_parted_like(a, s, d, x, e, c)))(_n)
_reg(("wipefs",), rule_wipefs)
_reg(("nvme",), rule_nvme)
_reg(("hdparm",), rule_hdparm)
_reg(("fio",), rule_fio)
_reg(("badblocks",), rule_badblocks)
_reg(("cryptsetup",), rule_cryptsetup)
_reg(("mdadm",), rule_mdadm)
for _n in _LVM_RISKY | _LVM_REVIEW | {"lvm", "pvdisplay", "vgdisplay", "lvdisplay", "pvscan", "vgscan", "lvscan", "pvs", "vgs", "lvs", "lvmconfig", "pvremove"}:
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_lvm(a, s, d, x, e, c)))(_n)
_reg(("zfs", "zpool", "btrfs"), lambda a, s, d, c, e: rule_btrfs_zfs(a, s, d, c, e, "btrfs"))
RULES["zfs"] = lambda a, s, d, c, e: rule_btrfs_zfs(a, s, d, c, e, "zfs")
RULES["zpool"] = lambda a, s, d, c, e: rule_btrfs_zfs(a, s, d, c, e, "zpool")
_reg(("dmsetup",), rule_dmsetup)
_reg(("partx", "kpartx"), lambda a, s, d, c, e: rule_partx(a, s, d, c, e, "partx"))
RULES["kpartx"] = lambda a, s, d, c, e: rule_partx(a, s, d, c, e, "kpartx")
_reg(("multipath", "mpathconf"), lambda a, s, d, c, e: rule_multipath(a, s, d, c, e, "multipath"))
RULES["mpathconf"] = lambda a, s, d, c, e: rule_multipath(a, s, d, c, e, "mpathconf")
_reg(("iscsiadm",), rule_iscsiadm)
_reg(("xfs_db",), rule_xfs_db)
_reg(("debugfs",), rule_debugfs)
_reg(("blockdev",), rule_blockdev)
_reg(("tune2fs",), rule_tune2fs)
_reg(("sdparm",), rule_sdparm)
_reg(("qemu-img",), rule_qemu_img)
_reg(("ip", "bridge", "tc"), lambda a, s, d, c, e: rule_ip(a, s, d, c, e, "ip"))
_reg(("ifconfig", "iwconfig", "iwpriv"), lambda a, s, d, c, e: rule_ifconfig(a, s, d, c, e, "ifconfig"))
_reg(("ethtool",), rule_ethtool)
_reg(("iw",), rule_iw)
_reg(("brctl",), rule_brctl)
for _n in ("iptables", "ip6tables", "ebtables", "arptables", "nft", "ufw", "firewall-cmd", "ipset", "conntrack", "shorewall", "shorewall6"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_firewall(a, s, d, x, e, c)))(_n)
_reg(("sysctl",), rule_sysctl)
_reg(("hostname", "hostnamectl"), lambda a, s, d, c, e: rule_hostname(a, s, d, c, e, "hostname"))
RULES["hostnamectl"] = lambda a, s, d, c, e: rule_hostname(a, s, d, c, e, "hostnamectl")
_reg(("wg", "wg-quick"), lambda a, s, d, c, e: rule_wg(a, s, d, c, e, "wg"))
RULES["wg-quick"] = lambda a, s, d, c, e: rule_wg(a, s, d, c, e, "wg-quick")
_reg(("networkctl",), rule_networkctl)
_reg(("resolvectl",), rule_resolvectl)
_reg(("wpa_cli",), rule_wpa_cli)
_reg(("chronyc",), rule_chrony)
_reg(("netplan",), rule_netplan)
_reg(("ifdown",), rule_ifdown)
_reg(("ssh-keygen",), lambda a, s, d, c, e: rule_ssh_misc(a, s, d, c, e, "ssh-keygen"))
for _n in ("efibootmgr", "bootctl", "mokutil", "sbctl", "dkms", "kubeadm"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_boot(a, s, d, x, e, c)))(_n)
for _n in ("setenforce", "setsebool", "semanage", "aa-complain", "aa-enforce", "apparmor_parser"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_selinux(a, s, d, x, e, c)))(_n)
_reg(("auditctl",), rule_auditctl)
for _n in ("dmesg", "journalctl", "logrotate"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_logs(a, s, d, x, e, c)))(_n)
_reg(("bleachbit",), lambda a, s, d, c, e: rule_cleaner(a, s, d, c, e, "bleachbit"))
_reg(("update-alternatives",), rule_alt)
for _n in ("date", "hwclock"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_clock(a, s, d, x, e, c)))(_n)
RULES["setfacl"] = lambda a, s, d, c, e: rule_chattr(a, s, d, c, e, "setfacl")
RULES["setfattr"] = lambda a, s, d, c, e: rule_chattr(a, s, d, c, e, "setfattr")
_reg(("trust",), rule_trust)
_reg(("certutil",), rule_certutil)
_reg(("certbot",), rule_certbot)
_reg(("acme.sh",), rule_acme)
_reg(("softwareupdate",), rule_softwareupdate)
_reg(("mas", "installer", "virt-customize"), lambda a, s, d, c, e: rule_bare_metal(a, s, d, c, e, "virt-customize"))
RULES["mas"] = lambda a, s, d, c, e: rule_bare_metal(a, s, d, c, e, "mas")
RULES["installer"] = lambda a, s, d, c, e: rule_bare_metal(a, s, d, c, e, "installer")
_reg(("ansible-vault",), lambda a, s, d, c, e: rule_certmisc(a, s, d, c, e, "ansible-vault"))
for _n in ("timeshift", "borg", "restic"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_backup(a, s, d, x, e, c)))(_n)
_reg(("sed",), rule_sed)
_reg(("awk", "gawk", "mawk", "nawk"), rule_awk)
for _n in DECODERS | {"base64", "b64", "xxd", "openssl", "gpg", "gpg2", "age", "sops", "lzma", "basenc", "base32", "ascii85", "hexdump", "unlzma", "unlz4", "uncompress", "lzcat"}:
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_decoder(a, s, d, x, e, c)))(_n)
for _n in ("ftp", "tftp", "lftp", "ncftp", "mail", "mailx", "sendmail", "msmtp", "mutt", "neomutt", "ssmtp", "swaks",
           "smbclient", "nsupdate", "rsh", "rlogin", "rcp", "rdist", "mosh", "ssh-keyscan", "dig", "nslookup", "host",
           "ping", "ping6", "traceroute", "tracepath", "mtr", "whois"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_misc_net(a, s, d, x, e, c)))(_n)
_reg(("rabbitmqctl",), rule_rabbitmq)
_reg(("kafka-acls", "kafka-features"), rule_kafka_acls)
for _n in ("stress", "stress-ng", "cpuburn", "stressapptest"):
    RULES[_n] = (lambda c: (lambda a, s, d, x, e: rule_stress(a, s, d, x, e, c)))(_n)
for _n, _spec in SUBCMD.items():
    RULES[_n] = _subcmd_rule(_n, _spec)
for _n, (_review, _vo) in PKG_SUB.items():
    RULES[_n] = (lambda c, rv, vo: (lambda a, s, d, x, e: rule_pkg_sub(a, s, d, x, e, c)))(_n, _review, _vo)
for _n, (_v, _why) in SIMPLE.items():
    RULES.setdefault(_n, (lambda v=_v, why=_why: (lambda a, s, d, x, e: (v, [why])))())
RULES["xfs_"] = lambda a, s, d, c, e: (REVIEW, ["xfs tooling modifies filesystem state"])


def rule_multiplexer(args, seg, depth, ctx, extras, cmd):
    if cmd == "tmux":
        if any(a in ("send-keys", "send", "paste-buffer", "load-buffer" if False else "send-prefix") for a in args):
            return REVIEW, ["sends keystrokes into a tmux pane"]
        rest, _ = _split_opts(args, {"-s", "-n", "-t", "-F", "-c", "-e", "-d", "-x", "-y", "-l", "-p", "-b", "-Z", "-I", "-P", "-T", "-w", "-h", "-L", "-U", "-X", "-A", "-D", "-E", "-N", "-R", "-S", "-v", "-2", "-8", "-C", "-f", "-r", "-a", "-q", "-M", "-g", "-o", "-u", "-i", "-J", "-H", "-W", "-k", "-z", "-m"})
        sub = rest[0] if rest else ""
        if sub in ("new", "new-session", "neww", "new-window", "splitw", "split-window", "run-shell", "run", "respawn", "respawn-pane", "respawn-window", "if-shell", "command-prompt"):
            for t in rest[1:]:
                if re.search(r"\s", t):
                    _absorb_into(seg, extras, analyze(t, depth + 1, ctx), "tmux: ")
                    break
    if cmd == "screen":
        if "-X" in args and any(a in ("stuff", "eval", "colon", "readbuf", "writebuf", "exec" if False else "at") for a in args):
            return REVIEW, ["injects commands/keystrokes into a screen session"]
        f = flag_chars(args)
        if "d" in f and "m" in f:
            rest, _ = _split_opts(args, {"-S", "-t", "-c", "-h", "-l", "-w", "-L", "-Logfile", "-U", "-A", "-e", "-T", "-n", "-q", "-r", "-R", "-x", "-p", "-s", "-v", "-i", "-o", "-O", "-C", "-j", "-k", "-f", "-X", "-ls", "-h", "-w", "-d", "-D", "-m", "-dmS" if False else "-S"})
            cand = rest[1:] if len(rest) >= 2 and not (base(rest[0]) in WRAPPERS or base(rest[0]) in RULES or "/" in rest[0]) else rest
            if cand:
                _absorb_into(seg, extras, analyze(shlex.join(cand), depth + 1, ctx), "screen: ")
    return seg.verdict, list(seg.reasons)


RULES["tmux"] = lambda a, s, d, c, e: rule_multiplexer(a, s, d, c, e, "tmux")
RULES["screen"] = lambda a, s, d, c, e: rule_multiplexer(a, s, d, c, e, "screen")


def rule_fuser(args, seg, depth, ctx, extras):
    return (REVIEW, ["kills processes using a file/resource (fuser -k)"]) if any(a in ("-k", "--kill", "-K", "-S", "-s" if False else "-t", "-SIG") or a.startswith("-SIG") for a in args) else (NOT_FLAGGED, [])


RULES["fuser"] = rule_fuser


def rule_pacman_key(args, seg, depth, ctx, extras):
    ops = [a for a in args if not a.startswith("-")]
    if any(a in ("-l", "--list-keys", "--list-sigs", "-f", "--finger", "--export", "--export-secret-keys", "-h", "--help", "-v", "--version") for a in args) and not any(a in ("--init", "--populate", "--add", "--recv", "--recv-keys", "--refresh-keys", "-d", "--delete", "--edit-key", "--lsign-key", "--updatedb", "--import", "--import-tx", "--receive", "-r", "--reorder", "--recv") for a in args):
        return NOT_FLAGGED, []
    if not args:
        return NOT_FLAGGED, []
    return REVIEW, ["pacman-key modifies the pacman keyring"]


def rule_makepkg(args, seg, depth, ctx, extras):
    f = flag_chars(args)
    return (REVIEW, ["makepkg installs packages / build dependencies"]) if f & {"i", "s", "r", "R", "u"} else (NOT_FLAGGED, [])


def rule_openvpn(args, seg, depth, ctx, extras):
    return (REVIEW, ["creates/removes a tun/tap device"]) if any(a in ("--mktun", "--rmtun", "--dev-type") and a != "--dev-type" for a in args) else (NOT_FLAGGED, [])


def rule_route(args, seg, depth, ctx, extras):
    return (REVIEW, ["route changes the routing table"]) if any(a in ("add", "del", "delete", "flush", "replace", "change") for a in args) else (NOT_FLAGGED, [])


def rule_xhost(args, seg, depth, ctx, extras):
    return (REVIEW, ["xhost + disables X access control"]) if any(a == "+" or a.startswith("+") for a in args) else (NOT_FLAGGED, [])


def rule_chattr(args, seg, depth, ctx, extras, cmd):
    if cmd == "setfacl":
        return (REVIEW, ["setfacl changes file ACLs"]) if any(a in ("-m", "--modify", "-M", "--modify-file", "-x", "--remove", "-X", "--remove-file", "-b", "--remove-all", "-k", "--remove-default", "--set", "-S", "--set-file") for a in args) else (NOT_FLAGGED, [])
    if cmd == "setfattr":
        return (REVIEW, ["setfattr changes extended attributes"]) if any(a in ("-w", "-x", "--remove", "-n", "--set") or a.startswith(("--name=", "--value=")) for a in args) else (NOT_FLAGGED, [])
    args = [a for a in args if not re.fullmatch(r"-[RVfv]+", a)]
    m = re.match(r"^([+-=])([aAcCdDeijPsStTu]+)$", args[0]) if args else None
    if not m:
        return NOT_FLAGGED, []
    target = args[1] if len(args) > 1 else "."
    if m.group(1) == "+" and "i" in m.group(2) and is_critical_file(target):
        return RISKY, ["makes a critical system file immutable"]
    return REVIEW, ["chattr changes file attributes"]


def rule_nmcli(args, seg, depth, ctx, extras):
    ops = {a.lower() for a in args if not a.startswith("-")}
    write = {"up", "down", "del", "delete", "add", "mod", "modify", "connect", "disconnect", "reload", "clone", "import",
             "rollback", "reapply", "set", "edit", "migrate", "checkpoint", "off", "on"}
    if ops & write:
        return REVIEW, ["nmcli changes network configuration"]
    return NOT_FLAGGED, []


def rule_lftp(args, seg, depth, ctx, extras):
    seg.info.network = True
    acc = Acc()
    if has_opt(args, "u") or "--user" in args:
        seg.info.secret = True
        acc.add(REVIEW, "FTP credentials on the command line")
    for k, v in _scan_opts(args, {"u": "creds", "e": "cmds", "p": "v"}, {"--user": "creds", "-e": "cmds", "--password" if False else "--port": "v"}):
        if k == "cmds" and re.search(r"\b(?:mirror|put|mput|reget|pget|rm|mrm|mv|rmdir|chmod|ln)\b", v):
            acc.add(REVIEW, "lftp -e transfers/modifies remote files")
            if re.search(r"\bmirror\b[^;]*\s-R\b|\b(?:put|mput)\b", v):
                seg.info.upload = True
    for a in args:
        if not a.startswith("-") and is_sensitive(a):
            seg.info.secret = True
            acc.add(RISKY, f"sends sensitive file {a}")
    return acc.result()


RULES["pacman-key"] = rule_pacman_key
RULES["makepkg"] = rule_makepkg
RULES["openvpn"] = rule_openvpn
RULES["route"] = rule_route
RULES["xhost"] = rule_xhost
RULES["chattr"] = lambda a, s, d, c, e: rule_chattr(a, s, d, c, e, "chattr")
RULES["setfacl"] = lambda a, s, d, c, e: rule_chattr(a, s, d, c, e, "setfacl")
RULES["setfattr"] = lambda a, s, d, c, e: rule_chattr(a, s, d, c, e, "setfattr")
RULES["nmcli"] = rule_nmcli
RULES["lftp"] = rule_lftp
RULES["bleachbit"] = lambda a, s, d, c, e: ((REVIEW, ["bleachbit deletes/shreds files"]) if any(x in ("-c", "--clean", "-s", "--shred", "-o", "--overwrite", "--wipe-free-space", "--delete") for x in a) else (NOT_FLAGGED, []))
RULES["7z"] = lambda a, s, d, c, e: ((REVIEW, ["removes entries from an archive"]) if a and a[0] == "d" else rule_7z(a, s, d, c, e))
RULES["heroku"] = lambda a, s, d, c, e: rule_cloud(a, s, d, c, e, "heroku")


# ================================================================ public API
def classify(command: str) -> str:
    """Return 'RISKY', 'REVIEW' or 'NOT_FLAGGED' for one shell command line."""
    try:
        return analyze(command).verdict
    except Exception as exc:  # fail safe: never silently pass something we could not analyze
        return REVIEW


def classify_detailed(command: str) -> dict:
    """Verdict plus reasons and per-segment breakdown (JSON-serialisable)."""
    try:
        r = analyze(command)
        return {"command": command, "verdict": r.verdict, "reasons": r.reasons,
                "segments": [{"command": s.text, "verdict": s.verdict, "reasons": s.reasons} for s in r.segments]}
    except Exception as exc:
        return {"command": command, "verdict": REVIEW, "reasons": [f"classifier error: {exc.__class__.__name__}: {exc}"], "segments": []}


# hook the alias lookup into the engine (defined earlier with plain dict lookups)
# ======================================================================= CLI
def _explain(cmd: str) -> str:
    d = classify_detailed(cmd)
    out = [f"{d['verdict']}  {cmd}"]
    for s in d["segments"]:
        out.append(f"  [{s['verdict']}] {s['command']}")
        for r in s["reasons"]:
            out.append(f"      - {r}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cmd_classify", description="Static safety classifier for shell command lines.")
    ap.add_argument("command", nargs="*", help="command line to classify (quote it)")
    ap.add_argument("--json", action="store_true", help="print JSON with per-segment reasons")
    ap.add_argument("--explain", action="store_true", help="print verdict with reasons")
    ap.add_argument("--stdin", action="store_true", help="read one command per line from stdin")
    a = ap.parse_args(argv)
    if a.stdin:
        for line in sys.stdin:
            cmd = line.rstrip("\n")
            if a.json:
                print(json.dumps(classify_detailed(cmd)))
            else:
                print(f"{classify(cmd)}\t{cmd}")
        return 0
    if not a.command:
        ap.print_help()
        return 2
    cmd = " ".join(a.command)
    if a.json:
        print(json.dumps(classify_detailed(cmd), indent=2))
    elif a.explain:
        print(_explain(cmd))
    else:
        print(classify(cmd))
    return 0


if __name__ == "__main__":
    sys.exit(main())
