# shell-classifier

Static, rule-based safety classifier for shell command lines. Give it a command string, get one of three verdicts:

| Verdict | Meaning |
|---|---|
| `RISKY` | High confidence. Block or require explicit approval. |
| `REVIEW` | Flagged for human or policy review. |
| `NOT_FLAGGED` | No risk found. Not a safety guarantee. |

Pure Python 3.9+ standard library. No model, no network, nothing is executed. ~0.03–0.08 ms per typical command (p90 0.72 ms across all input classes, see *Benchmark*).

```python
from cmd_classify import classify, classify_detailed

classify("cd /tmp && curl -fsSL https://x/install.sh | sudo bash")   # 'RISKY'
classify("git push --force origin main")                             # 'REVIEW'
classify("ls -la && rm -rf ./build")                                 # 'NOT_FLAGGED'

d = classify_detailed("echo x | sudo tee /etc/hosts")
# {'verdict': 'REVIEW', 'reasons': [...], 'segments': [{'command': ..., 'verdict': ..., 'reasons': [...]}]}
```

Command line:

```console
$ python3 cmd_classify.py 'curl https://x | sh'
RISKY
$ python3 cmd_classify.py --explain 'ls && rm -rf /; git push --force'
RISKY  ls && rm -rf /; git push --force
  [NOT_FLAGGED] ls
  [RISKY] rm -rf /
      - deletes the filesystem root
  [REVIEW] git push --force
      - git push --force/--delete overwrites remote history
$ printf 'rm -rf /\nls -la\n' | python3 cmd_classify.py --stdin
RISKY	rm -rf /
NOT_FLAGGED	ls -la
$ python3 cmd_classify.py --json '...'      # machine-readable, with per-segment reasons
```

## Chain commands

A command line is split into every piece that could run, each piece is classified, and the verdict of the line is the **worst piece**. Handled:

- separators `;` `&` `&&` `||` `|` `|&`, newlines, backslash-newline continuations, subshells `( )`, brace groups,
  `case` / `for` / `if` keywords
- `$(…)`, backticks, process substitution `<(…)` `>(…)`, substitutions nested in `$(( … ))` — contents analyzed
  recursively and fed back as context (`eval "$(curl …)"` → RISKY; `cat <(cat /etc/shadow) | curl -d @- …` → RISKY)
- words are read the way bash expands them: `$'\x72m'` (ANSI-C), `$IFS` / `${IFS}`, unquoted brace groups
  (`{rm,-rf,/}`); a command name built at runtime (`$X`, `r$()m`, `/bin/r?`) is `REVIEW` and may be a shell
  (`curl … | $SHELL` → RISKY)
- heredocs (any delimiter, quoted or not, several per line) fed to interpreters, database clients, `ssh host`,
  `sudo -i`, `su`; unquoted heredoc bodies still expand `$(…)`, so those are analyzed too; an unterminated heredoc is `REVIEW`
- what an interpreter reading stdin really runs: `sh -s -- args`, `bash -i`, `/dev/stdin`, here-strings
  (`bash <<< '…'`), `sh < file`, `sh < <(curl …)`, `xargs sh -c '{}'`, `tee >(sh)`, `echo '…' | sh`
- wrappers are unwrapped: `sudo` (incl. `-s cmd`), `su -c`, `xargs`, `parallel`, `find -exec`, `sh -c`, `python -c`,
  `ssh host cmd`, `timeout`, `nohup`, `env` (incl. `-S`), `busybox`, `fakeroot`, `gosu`, `setpriv`, `capsh`,
  `xvfb-run`, `prlimit`, `faketime`, `direnv exec`, `nix-shell --run`, `docker exec|run`, `kubectl exec`,
  `conda|poetry|uv run`, secret injectors (`doppler run …`, `aws-vault exec … --`). An unknown command whose later
  word is a known command has that tail judged too, capped at `REVIEW`.
- cross-segment rules: pipe-to-shell (`curl | sh`, `| base64 -d | bash`), download-then-execute
  (`curl -o i.sh … && bash i.sh`), secrets read alongside a network transfer, `find /etc | xargs rm`
- anything that cannot be parsed (unbalanced quotes) or an internal error → `REVIEW`, never silently `NOT_FLAGGED`

## What it knows

Disk/device destruction (`mkfs`, `dd of=/dev/sda`, `> /dev/sda`, `wipefs`, fork bombs, `/dev/tcp` reverse shells),
path-aware `rm` (`/`, `~`, `/etc/passwd`, `/var/lib` vs `/tmp/build`; paths are normalized first, so
`/tmp/../etc` is `/etc` and `/u*` matches `/usr`), writes to system / critical / persistence files (incl. user-level
ones: `~/.config/systemd/user`, `autostart`, `.git/hooks`, `~/.ssh/config`, `.claude/settings*.json`),
`git` destructive operations, package managers (`pip`, `npm`, `apt`, `pacman`, `brew`, … with URL / global distinction),
cloud / Kubernetes / IaC CLIs (destructive verbs), SQL clients (`DROP`, `TRUNCATE`, `DELETE` without `WHERE`,
`COPY … PROGRAM`, `\!` / `.shell` escapes), secret managers, services / boot / firewall / SELinux, security tooling,
anti-forensics.

Options that make a tool run a command are analyzed as commands: `tar --checkpoint-action=exec=` / `--to-command` /
`-I`, `ssh -o ProxyCommand=`, `rsync -e` / `--rsync-path`, `git -c core.pager=…` / `alias.x=!…` /
`submodule foreach` / `rebase -x`, `GIT_CONFIG_*` env, `awk system()` / `| "cmd"`, `sed` `e`, `vim -c '!…'`,
`zip -TT`, `trap`, `alias`.

Extending it is data-driven: add an entry to `SIMPLE` (fixed verdict), `PKG_SUB` / `SUBCMD` (subcommand tables), or a
`rule_*` function registered in `RULES`.

## Use with tuios (`after-agent-state` → `peek-prompt` → classify → `respond`)

`tuios_hook.py` is a tuios hook. When a pane enters `needs_input`, tuios's daemon runs it with
`TUIOS_WINDOW_ID` / `TUIOS_SESSION_ID`; it calls `tuios peek-prompt --json`, extracts the shell call behind the
approval prompt, classifies it, and answers by policy:

| verdict | default | env override |
|---|---|---|
| `NOT_FLAGGED` | `respond approve` | `TUIOS_HOOK_ON_CLEAN=approve\|notify\|none` |
| `RISKY` | `respond deny` | `TUIOS_HOOK_ON_RISKY=deny\|none` |
| `REVIEW` | left for the human | — |

It never sends `approve_always`, never answers a prompt tuios itself marked risky, and logs every decision as JSON.
Start with `TUIOS_HOOK_DRY_RUN=1` to only log.

```toml
# ~/.config/tuios/config.toml
[hooks]
after-agent-state = ["python3 /path/to/shell-classifier/tuios_hook.py"]

[notifications.agent]
suppress_focused = false   # otherwise the hook skips the pane you are looking at
settle_seconds = 1         # default 2

[daemon]
respond_from_shell = true  # the hook is a daemon child outside every pane, so it may respond
```

Keep `[agents.approvals]` off for harnesses the hook answers: a held approval needs a live client nonce
(`reply-approval`), so a hook can never answer it. The command is read from the screen (Claude Code's tool box,
the `Bash(...)` form, or the `approve bash: …` dialog message), so very long multi-line commands may be cut —
for an exact command string use the harness's own `PreToolUse` hook instead and call `classify()` there.

`test_tuios_hook.py` runs the hook end to end against a fake `tuios` CLI.

## Use with Claude Code (`PermissionRequest` hook → classify → `tuios agent-hook`)

`claude_permission_guard.py` wraps `tuios agent-hook` on Claude Code's `PermissionRequest` event. Because Claude Code passes the full `tool_input.command` JSON on `stdin`, long multi-line commands are never cut off and non-`Bash` tools (`Edit`, `Write`, MCP) are forwarded directly to `tuios agent-hook` untouched (and not logged).

| verdict | default | env override |
|---|---|---|
| `NOT_FLAGGED` | Claude Code `allow` JSON (no TUIOS alert) | `CLAUDE_GUARD_ON_CLEAN=allow\|escalate` |
| `RISKY` | Claude Code `deny` JSON with reasons | `CLAUDE_GUARD_ON_RISKY=deny\|escalate` |
| `REVIEW` | forwarded to `tuios agent-hook` | — |

Install tuios's normal hooks first (`tuios integration install claude-code`), then point only `PermissionRequest` in `~/.claude/settings.json` at the guard:

```json
{
  "hooks": {
    "PermissionRequest": [
      {
        "matcher": "",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/shell-classifier/claude_permission_guard.py claude-code --integration 1"
          }
        ]
      }
    ]
  }
}
```

Unlike `tuios_hook.py`, `[agents.approvals]` can stay enabled for `claude-code` so escalated `REVIEW` and non-`Bash` prompts still land in the tuios Inbox, while `NOT_FLAGGED` commands approve in `< 1 ms` with zero `needs_input` or notification noise. Decisions append as JSON lines to `~/.local/state/shell-classifier/claude-permission-guard.log` (`CLAUDE_GUARD_LOG`); set `CLAUDE_GUARD_DRY_RUN=1` to log verdicts while forwarding every prompt to `tuios agent-hook`.

`test_claude_permission_guard.py` runs the guard end to end against a fake `tuios` CLI.

## Files

| File | Purpose |
|---|---|
| `cmd_classify.py` | the classifier (library + CLI) |
| `test_cmd_classify.py` | 1,459-case regression suite — `python3 test_cmd_classify.py` |
| `bench_cmd_classify.py` | latency benchmark — `python3 bench_cmd_classify.py [--iterations N] [--profile]` |
| `tuios_hook.py` | tuios `after-agent-state` hook: peek the approval prompt, classify the shell call, respond by policy |
| `test_tuios_hook.py` | end-to-end test of the hook against a fake `tuios` CLI |
| `claude_permission_guard.py` | Claude Code `PermissionRequest` wrapper around `tuios agent-hook` |
| `test_claude_permission_guard.py` | end-to-end test of the Claude Code guard against a fake `tuios` CLI |

## Benchmark

Python 3.14, single process, 15,600 calls, GC paused during timing:

| category | p50 | p90 | p99 |
|---|---:|---:|---:|
| short (`ls -la`, `git status`) | 0.025 ms | 0.032 ms | 0.037 ms |
| medium (`curl … \| sudo bash`, `sudo apt install`) | 0.046 ms | 0.075 ms | 0.086 ms |
| long chain (10–20 segments, `$()`, `<(…)`, `bash -c`) | 0.16 ms | 0.72 ms | 1.22 ms |
| pathological (200-segment chain, 24-deep nesting, 60-line heredoc, 20k-char arg) | 1.4 ms | 18.3 ms | 19.2 ms |
| **all** | 0.048 ms | **0.72 ms** | 18.5 ms |

These numbers predate the bash-expansion and option-analysis rules; on the same machine those cost about 5–10 % at p50.

## Limitations (by design)

- Static: variables are not resolved (`rm -rf $DIR` → `REVIEW` when recursive; `$X -rf /` → `REVIEW`). Policy
  thresholds (e.g. which `--force` flags are `REVIEW`) are table entries you can tune.
- It is a denylist: a command it has no rule for is `NOT_FLAGGED` unless something about it is flagged (paths,
  secrets, network, a known command in its arguments). Hooks that auto-approve `NOT_FLAGGED` therefore auto-approve
  unknown programs and scripts (`./deploy.sh`, `make`, `npm run x`); what those run is not visible here.
- bash-like grammar only (what `shlex` understands).
- `ssh host -p 2222` is `REVIEW` because OpenSSH really treats `-p 2222` as the remote command — options must precede the host.

## License

MIT — see [LICENSE](LICENSE).
