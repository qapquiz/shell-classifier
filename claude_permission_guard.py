#!/usr/bin/env python3
"""Claude Code PermissionRequest hook wrapper using qapquiz/shell-classifier.

Reads Claude Code's PermissionRequest JSON from stdin:
- Non-Bash tools, unparseable inputs, or REVIEW verdicts are forwarded verbatim
  to `tuios agent-hook` so TUIOS handles notifications / Inbox approvals.
- Bash commands classified as NOT_FLAGGED return Claude Code's `allow` JSON
  immediately (zero TUIOS needs_input / notification noise).
- Bash commands classified as RISKY either return Claude Code's `deny` JSON
  (default) or escalate to `tuios agent-hook` depending on CLAUDE_GUARD_ON_RISKY.

Environment variables:
    SHELL_CLASSIFIER_DIR   Directory containing cmd_classify.py
    CLAUDE_GUARD_ON_CLEAN  allow (default) | escalate
    CLAUDE_GUARD_ON_RISKY  deny (default) | escalate
    CLAUDE_GUARD_DRY_RUN   1/true/yes -> log verdict, always escalate to tuios
    CLAUDE_GUARD_LOG       JSONL audit log path
    CLAUDE_GUARD_TUIOS     tuios binary name or path (default: tuios)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

TUIOS_BIN = os.environ.get("CLAUDE_GUARD_TUIOS", "tuios")
DEFAULT_TUIOS_ARGS = ["claude-code", "--integration", "1"]
LOG_PATH = Path(
    os.environ.get("CLAUDE_GUARD_LOG")
    or Path.home() / ".local/state/shell-classifier/claude-permission-guard.log"
)
DRY_RUN = os.environ.get("CLAUDE_GUARD_DRY_RUN", "").strip().lower() in ("1", "true", "yes")
ON_CLEAN = os.environ.get("CLAUDE_GUARD_ON_CLEAN", "allow").strip().lower()
ON_RISKY = os.environ.get("CLAUDE_GUARD_ON_RISKY", "deny").strip().lower()


def _load_classifier():
    """Locate and import classify_detailed from cmd_classify.py."""
    candidates: list[Path] = []
    if env_dir := os.environ.get("SHELL_CLASSIFIER_DIR"):
        candidates.append(Path(env_dir).expanduser())
    candidates.extend([
        Path(__file__).resolve().parent,
        Path.home() / ".local/share/shell-classifier",
        Path.home() / "shell-classifier",
    ])
    for directory in candidates:
        if (directory / "cmd_classify.py").is_file():
            sys.path.insert(0, str(directory))
            from cmd_classify import classify_detailed  # type: ignore
            return classify_detailed
    return None


def _log(record: dict[str, Any]) -> None:
    """Append a single JSON audit line; never fail the hook on log errors."""
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _forward_to_tuios(raw_stdin: str, args: list[str]) -> int:
    """Pass original stdin untouched to `tuios agent-hook`."""
    tuios_args = args if args else DEFAULT_TUIOS_ARGS
    try:
        proc = subprocess.run(
            [TUIOS_BIN, "agent-hook", *tuios_args],
            input=raw_stdin,
            text=True,
            capture_output=True,
        )
    except OSError as exc:
        _log({"action": "escalate_error", "error": str(exc)})
        return 0  # Fall back cleanly so Claude Code shows its interactive prompt.

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


def _emit_decision(behavior: str, message: str | None = None) -> None:
    """Print Claude Code PermissionRequest hookSpecificOutput JSON to stdout."""
    decision: dict[str, Any] = {"behavior": behavior}
    if message:
        decision["message"] = message
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": decision,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")


def main() -> int:
    raw_stdin = sys.stdin.read()
    forward_args = sys.argv[1:]

    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except json.JSONDecodeError as exc:
        _log({"action": "escalate", "reason": f"invalid_json: {exc}"})
        return _forward_to_tuios(raw_stdin, forward_args)

    tool_name = payload.get("tool_name")
    event_name = payload.get("hook_event_name")
    if event_name and event_name != "PermissionRequest":
        return _forward_to_tuios(raw_stdin, forward_args)

    if tool_name != "Bash":
        return _forward_to_tuios(raw_stdin, forward_args)

    tool_input = payload.get("tool_input") or {}
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or not command.strip():
        _log({"tool": tool_name, "action": "escalate", "reason": "empty_command"})
        return _forward_to_tuios(raw_stdin, forward_args)

    classify_detailed = _load_classifier()
    if classify_detailed is None:
        _log({"tool": tool_name, "command": command, "action": "escalate", "reason": "cmd_classify_not_found"})
        return _forward_to_tuios(raw_stdin, forward_args)

    detail = classify_detailed(command)
    verdict = detail.get("verdict", "REVIEW")
    reasons = detail.get("reasons", [])

    policy = {
        "NOT_FLAGGED": ON_CLEAN if ON_CLEAN in ("allow", "escalate") else "allow",
        "RISKY": ON_RISKY if ON_RISKY in ("deny", "escalate") else "deny",
        "REVIEW": "escalate",
    }
    action = policy.get(verdict, "escalate")

    record: dict[str, Any] = {
        "tool": tool_name,
        "command": command,
        "verdict": verdict,
        "reasons": reasons,
        "action": action,
        "dry_run": DRY_RUN,
        "session_id": payload.get("session_id"),
    }
    _log(record)

    if DRY_RUN or action == "escalate":
        return _forward_to_tuios(raw_stdin, forward_args)

    if action == "allow":
        _emit_decision("allow")
        return 0

    reason_text = "; ".join(reasons) if reasons else "flagged as RISKY by shell-classifier"
    _emit_decision("deny", f"Blocked by shell-classifier: {reason_text}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
