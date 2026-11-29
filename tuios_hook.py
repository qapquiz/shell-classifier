#!/usr/bin/env python3
"""
tuios_hook.py - tuios `after-agent-state` hook that feeds the shell call behind an
agent's `needs_input` approval prompt to cmd_classify and answers it by policy.

tuios runs this from its daemon when a pane enters needs_input:

    TUIOS_AGENT_STATE=needs_input TUIOS_SESSION_ID=work TUIOS_WINDOW_ID=a1b2c3d4 \
    TUIOS_AGENT_HARNESS=claude-code python3 tuios_hook.py

What it does
    1. `tuios peek-prompt --json` reads the prompt (lines, options, prompt_id, actions).
    2. The shell call is extracted: from the prompt's `message` when it has the
       `approve bash: <command>` form (Codex / Crush dialog rules), else from the screen
       lines above the options (Claude Code's tool box, `Bash(...)` form, or the plain
       tuios test shape).
    3. `cmd_classify.classify(command)` -> RISKY / REVIEW / NOT_FLAGGED.
    4. Policy (env, all overridable):
           TUIOS_HOOK_ON_CLEAN   approve (default) | notify | none
           TUIOS_HOOK_ON_RISKY   deny    (default) | none
           TUIOS_HOOK_ON_REVIEW  none    (always: a human decides)
       `approve` is `tuios respond ... --prompt-id <id> approve`. The hook never sends
       `approve_always`, and it never answers a prompt tuios marked risky (the daemon
       refuses an allow without risk_ack anyway, so those stay with the human).
    5. Every decision is appended to the log (TUIOS_HOOK_LOG, default
       ~/.local/state/shell-classifier/tuios-hook.log) as one JSON line.

tuios config (~/.config/tuios/config.toml):

    [hooks]
    after-agent-state = ["python3 /path/to/tuios_hook.py"]

    [notifications.agent]
    suppress_focused = false   # otherwise the hook skips the pane you are looking at
    settle_seconds = 1         # default is 2

    [daemon]
    respond_from_shell = true  # lets this hook (a daemon child, outside every pane) respond

Keep `[agents.approvals]` off for the harnesses this hook answers: a held approval is
answered only with a live client nonce (`reply-approval`), never from a hook.

Try it first with TUIOS_HOOK_DRY_RUN=1: it logs the verdict and presses nothing.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cmd_classify import classify, classify_detailed  # noqa: E402

TUIOS = os.environ.get("TUIOS_HOOK_TUIOS", "tuios")
LOG = Path(os.environ.get("TUIOS_HOOK_LOG") or Path.home() / ".local/state/shell-classifier/tuios-hook.log")
DRY_RUN = os.environ.get("TUIOS_HOOK_DRY_RUN", "") not in ("", "0", "false", "no")
ON_CLEAN = os.environ.get("TUIOS_HOOK_ON_CLEAN", "approve").lower()
ON_RISKY = os.environ.get("TUIOS_HOOK_ON_RISKY", "deny").lower()
ON_REVIEW = "none"  # REVIEW is for a person; not configurable on purpose.

# Option lines: " ❯ 1. Yes", "   2. No", "3) Edit" (cursors per tuios OptionCursors)
_OPTION_RE = re.compile(r"^\s*[❯›>▶→*]?\s*\d+[.)]\s")
_TOOL_BOX_TOP = re.compile(r"^\s*[╭┏┌┌─┎╒╓]*(?:[─━═]{3,})?\s*(?:Bash|Shell|Terminal|Command)\b.*[─━═]{3,}|^\s*[╭┏┌┎╒╓][─━═]{3,}.*\b(Bash|Shell|Terminal|Command)\b")
_BORDER_RE = re.compile(r"^\s*[╭╰┏┗┌└┎┖╒╘╓╙][─━═=]{3,}|^\s*[─━═]{6,}\s*$")
_BODY_RE = re.compile(r"^\s*[│|]\s?(.*?)\s*[│|]?\s*$")
_TOOL_CALL_RE = re.compile(r"^\s*[●○◦•]?\s*(Bash|Shell|Terminal|Command)\s*\(\s*(.*)$", re.I)
_APPROVE_MSG_RE = re.compile(r"^\s*approve\s+(?:bash|shell|command|execute|terminal|local_shell|run_shell_command)\s*:\s*(.+)$", re.I | re.S)


def log(record: dict) -> None:
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    line = json.dumps(record, ensure_ascii=False)
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    print(line, file=sys.stderr)


def tuios(args: list[str], timeout: float = 15.0) -> tuple[int, str]:
    try:
        p = subprocess.run([TUIOS, *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return p.returncode, (p.stdout or "") + (("\n" + p.stderr) if p.returncode else "")


def extract_command(peek: dict) -> str | None:
    """The shell call behind the prompt, or None when it cannot be found."""
    msg = (peek.get("message") or "").strip()
    m = _APPROVE_MSG_RE.match(msg)
    if m and not msg.rstrip().endswith("..."):
        return m.group(1).strip()
    lines = [str(l) for l in (peek.get("lines") or [])]
    # 1. a bordered tool box: take the body between the borders
    for i, l in enumerate(lines):
        if _TOOL_BOX_TOP.match(l):
            body = []
            for l2 in lines[i + 1:]:
                if _BORDER_RE.match(l2):
                    break
                mb = _BODY_RE.match(l2)
                body.append(mb.group(1) if mb else l2.strip())
            cmd = "\n".join(body).strip()
            return cmd or None
    # 2. `Bash(cmd)` call form, possibly across lines
    for i, l in enumerate(lines):
        m = _TOOL_CALL_RE.match(l)
        if m:
            rest = m.group(2)
            if rest.rstrip().endswith(")"):
                return rest.rstrip()[:-1].strip() or None
            body = [rest]
            for l2 in lines[i + 1:]:
                if l2.strip() in (")", ""):
                    break
                body.append(l2.strip())
            return "\n".join(body).strip() or None
    # 3. the lines above the question / first option that are not chrome
    first_opt = next((i for i, l in enumerate(lines) if _OPTION_RE.match(l)), len(lines))
    head = lines[:first_opt]
    q = next((i for i, l in enumerate(head) if re.search(r"\bDo you want\b|\bproceed\?|\bAllow\b|\bpermission\b", l, re.I)), len(head))
    head = head[:q]
    text = [l.strip() for l in head if l.strip() and not _BORDER_RE.match(l) and not re.match(r"^\s*(Bash|Shell|Command)\s+command\s*$", l, re.I)]
    text = [re.sub(r"^\s*[│|┃]\s?", "", l) for l in text]
    if text:
        return "\n".join(text)
    return None


def main() -> int:
    if os.environ.get("TUIOS_AGENT_STATE", "") != "needs_input":
        return 0
    session = os.environ.get("TUIOS_SESSION_ID", "")
    window = os.environ.get("TUIOS_WINDOW_ID", "")
    harness = os.environ.get("TUIOS_AGENT_HARNESS", "")
    base = {"session": session, "window": window, "harness": harness,
            "state": os.environ.get("TUIOS_AGENT_STATE"), "prev": os.environ.get("TUIOS_AGENT_PREV_STATE", "")}
    if not window:
        log({**base, "skip": "no TUIOS_WINDOW_ID"})
        return 0
    target = ["-s", session] if session else []
    code, out = tuios(["peek-prompt", *target, "-w", window, "--json"])
    if code != 0:
        log({**base, "skip": "peek-prompt failed", "error": out.strip()[-300:]})
        return 0
    try:
        peek = json.loads(out)
    except json.JSONDecodeError:
        log({**base, "skip": "peek-prompt output is not JSON", "error": out.strip()[-300:]})
        return 0
    base.update({"name": peek.get("name"), "kind": peek.get("kind"), "actions": peek.get("actions"),
                 "prompt_id": peek.get("prompt_id"), "waiting_ms": peek.get("waiting_ms")})
    if not peek.get("found") or not peek.get("answerable"):
        log({**base, "skip": peek.get("reason") or "prompt not answerable"})
        return 0
    if peek.get("kind") != "approval":
        log({**base, "skip": f"kind is {peek.get('kind')}, only approvals are classified"})
        return 0
    command = extract_command(peek)
    if not command:
        log({**base, "skip": "no shell call found in the prompt", "lines": peek.get("lines")})
        return 0
    detail = classify_detailed(command)
    verdict = detail["verdict"]
    action = {"NOT_FLAGGED": ON_CLEAN, "RISKY": ON_RISKY, "REVIEW": ON_REVIEW}[verdict]
    if action not in ("approve", "deny"):
        action = "none"
    offered = set(peek.get("actions") or [])
    if action != "none" and action not in offered:
        log({**base, "command": command, "verdict": verdict, "reasons": detail["reasons"],
             "skip": f"{action} is not offered (offers: {sorted(offered)})"})
        return 0
    record = {**base, "command": command, "verdict": verdict, "reasons": detail["reasons"], "action": action}
    if action == "none":
        log({**record, "note": "left for the human"})
        return 0
    if DRY_RUN:
        log({**record, "dry_run": True})
        return 0
    code, out = tuios(["respond", *target, "-w", window, "--prompt-id", str(peek.get("prompt_id")), "--timeout", "3000", action])
    record["respond_rc"] = code
    try:
        res = json.loads(out)
        record["respond"] = {k: res.get(k) for k in ("sent", "settled_by", "state", "message", "error", "hint") if res.get(k) is not None}
    except json.JSONDecodeError:
        record["respond"] = out.strip()[-300:]
    log(record)
    return 0


if __name__ == "__main__":
    sys.exit(main())
