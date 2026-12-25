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

- separators `;` `&` `&&` `||` `|` `|&`, newlines, subshells `( )`, brace groups, `case` / `for` / `if` keywords
- `$(…)`, backticks, process substitution `<(…)` `>(…)` — contents analyzed recursively and fed back as context
  (`eval "$(curl …)"` → RISKY; `cat <(cat /etc/shadow) | curl -d @- …` → RISKY)
- heredocs fed to interpreters or database clients (`bash <<EOF … EOF`, `psql <<EOF … EOF`)
- wrappers are unwrapped: `sudo`, `su -c`, `xargs`, `find -exec`, `sh -c`, `python -c`, `ssh host cmd`, `timeout`,
  `nohup`, `env`, `busybox`, `docker exec|run`, `kubectl exec`, `conda|poetry|uv run`, secret injectors (`doppler run …`)
- cross-segment rules: pipe-to-shell (`curl | sh`, `| base64 -d | bash`), download-then-execute
  (`curl -o i.sh … && bash i.sh`), secrets read alongside a network transfer, `find /etc | xargs rm`
- anything that cannot be parsed (unbalanced quotes) or an internal error → `REVIEW`, never silently `NOT_FLAGGED`

## What it knows

Disk/device destruction (`mkfs`, `dd of=/dev/sda`, `> /dev/sda`, `wipefs`, fork bombs, `/dev/tcp` reverse shells),
path-aware `rm` (`/`, `~`, `/etc/passwd`, `/var/lib` vs `/tmp/build`), writes to system / critical / persistence files,
`git` destructive operations, package managers (`pip`, `npm`, `apt`, `pacman`, `brew`, … with URL / global distinction),
cloud / Kubernetes / IaC CLIs (destructive verbs), SQL clients (`DROP`, `TRUNCATE`, `DELETE` without `WHERE`),
secret managers, services / boot / firewall / SELinux, security tooling, anti-forensics.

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

## Native Blood binary (`blood_impl/`)

`blood_impl/` is a zero-dependency native rewrite in [Blood](https://github.com/anomalyco/blood) that compiles into a single self-contained binary (`shell-classifier`) with ~1 ms cold start (~65× faster throughput and ~5–15× lower memory than Python). It includes all baseline classifier rules plus expanded detections (macOS admin/disk tools, reverse-tunnel CLIs, SUID/SGID `chmod`, shell obfuscation, interpreter heredocs & here-strings, list-form `subprocess` calls, `python -m http.server`, and AI agent sandbox-bypass flags), as well as native `claude-guard` and `tuios-hook` subcommands.

### Build & install

Requires [Blood](https://github.com/anomalyco/blood) (`0.0.23+`) and Clang 16+ (or download a prebuilt binary from [GitHub Releases](https://github.com/qapquiz/shell-classifier/releases) / Actions artifacts for `linux-x86_64`, `linux-arm64`, or `macos-arm64`):

```bash
cd blood_impl
blood build --opt 3 -o ~/.local/bin/shell-classifier
```

### CLI usage

```console
$ shell-classifier 'curl https://x | sh'
RISKY
$ shell-classifier --explain 'ls && rm -rf /; git push --force'
$ shell-classifier --json 'python3 -c "import shutil; shutil.rmtree(\"/\")"'
$ printf 'rm -rf /\nls -la\n' | shell-classifier --stdin
$ shell-classifier --bench --iterations 300
```

### Use with Claude Code (`shell-classifier claude-guard`)

Point Claude Code's `PermissionRequest` hook in `~/.claude/settings.json` directly at the native binary (~1 ms cold start instead of ~86 ms for Python):

**Standalone (without `tuios`):**

```json
{
  "hooks": {
    "PermissionRequest": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "CLAUDE_GUARD_TUIOS=true /path/to/shell-classifier claude-guard"
          }
        ]
      }
    ]
  }
}
```

**With `tuios`:** use `"matcher": ""` and forward `tuios agent-hook` arguments so `REVIEW` and non-`Bash` tools go to `tuios`:

```json
{
  "hooks": {
    "PermissionRequest": [
      {
        "matcher": "",
        "hooks": [
          {
            "type": "command",
            "command": "/path/to/shell-classifier claude-guard claude-code --integration 1"
          }
        ]
      }
    ]
  }
}
```

Behavior and environment overrides are identical to `claude_permission_guard.py`:

| Verdict | Default action | Override |
|---|---|---|
| `NOT_FLAGGED` | Auto-allow (`allow` JSON) | `CLAUDE_GUARD_ON_CLEAN=allow\|escalate` |
| `REVIEW` | Ask human / forward to `tuios` | — |
| `RISKY` | Auto-deny (`deny` JSON with reasons) | `CLAUDE_GUARD_ON_RISKY=deny\|escalate` |

Optional env vars: `CLAUDE_GUARD_DRY_RUN=1` (log only, escalate everything), `CLAUDE_GUARD_LOG` (default `~/.local/state/shell-classifier/claude-permission-guard.log`), `CLAUDE_GUARD_TUIOS` (path to `tuios`, or `true` when running standalone).

Quick smoke test:

```bash
echo '{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | shell-classifier claude-guard

echo '{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | shell-classifier claude-guard

echo '{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"python3 -c \"print(1)\""}}' \
  | CLAUDE_GUARD_TUIOS=true shell-classifier claude-guard
```

### Use with tuios (`shell-classifier tuios-hook`)

In `~/.config/tuios/config.toml`:

```toml
[hooks]
after-agent-state = ["/path/to/shell-classifier tuios-hook"]
```

Supports the same `TUIOS_HOOK_DRY_RUN`, `TUIOS_HOOK_ON_CLEAN`, `TUIOS_HOOK_ON_RISKY`, `TUIOS_HOOK_LOG`, and `TUIOS_HOOK_TUIOS` environment variables as `tuios_hook.py`.

### Testing & development (`blood_impl/`)

```bash
cd blood_impl
blood check
blood lint
blood test
blood test -k "fuzz" --fuzz 3s
blood build --opt 3 -o shell-classifier
python3 verify_parity.py ./shell-classifier
```

## Files

| File | Purpose |
|---|---|
| `cmd_classify.py` | the classifier (library + CLI) |
| `test_cmd_classify.py` | 1,100-case regression suite — `python3 test_cmd_classify.py` |
| `bench_cmd_classify.py` | latency benchmark — `python3 bench_cmd_classify.py [--iterations N] [--profile]` |
| `tuios_hook.py` | tuios `after-agent-state` hook: peek the approval prompt, classify the shell call, respond by policy |
| `test_tuios_hook.py` | end-to-end test of the hook against a fake `tuios` CLI |
| `claude_permission_guard.py` | Claude Code `PermissionRequest` wrapper around `tuios agent-hook` |
| `test_claude_permission_guard.py` | end-to-end test of the Claude Code guard against a fake `tuios` CLI |
| `blood_impl/` | native Blood implementation (`shell-classifier`, `claude-guard`, `tuios-hook`, unit/fuzz tests, parity harness) |

## Benchmark

Python 3.14, single process, 15,600 calls, GC paused during timing:

| category | p50 | p90 | p99 |
|---|---:|---:|---:|
| short (`ls -la`, `git status`) | 0.025 ms | 0.032 ms | 0.037 ms |
| medium (`curl … \| sudo bash`, `sudo apt install`) | 0.046 ms | 0.075 ms | 0.086 ms |
| long chain (10–20 segments, `$()`, `<(…)`, `bash -c`) | 0.16 ms | 0.72 ms | 1.22 ms |
| pathological (200-segment chain, 24-deep nesting, 60-line heredoc, 20k-char arg) | 1.4 ms | 18.3 ms | 19.2 ms |
| **all** | 0.048 ms | **0.72 ms** | 18.5 ms |

## Limitations (by design)

- Static: variables are not resolved (`rm -rf $DIR` → `REVIEW` when recursive). Policy thresholds (e.g. which `--force` flags are `REVIEW`) are table entries you can tune.
- bash-like grammar only (what `shlex` understands).
- `ssh host -p 2222` is `REVIEW` because OpenSSH really treats `-p 2222` as the remote command — options must precede the host.

## License

MIT — see [LICENSE](LICENSE).
