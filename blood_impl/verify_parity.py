#!/usr/bin/env python3
"""Verify 100% verdict & --stdin parity between the Blood binary and Python cmd_classify.py."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import bench_cmd_classify as bc  # noqa: E402
import cmd_classify as cc  # noqa: E402
import test_cmd_classify as tc  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/shell-classifier-binary", file=sys.stderr)
        return 2
    binary = sys.argv[1]

    single_line = [(i, c, exp) for i, (c, exp) in enumerate(tc.E) if "\n" not in c]
    multi_line = [(i, c, exp) for i, (c, exp) in enumerate(tc.E) if "\n" in c]

    # 1. Verify all single-line regression cases via --stdin (and byte-for-byte vs Python)
    stdin_data = "\n".join(c for _, c, _ in single_line) + "\n"
    bl = subprocess.run([binary, "--stdin"], input=stdin_data, text=True, capture_output=True, check=True)
    py = subprocess.run([sys.executable, str(ROOT / "cmd_classify.py"), "--stdin"],
                        input=stdin_data, text=True, capture_output=True, check=True)

    if bl.stdout != py.stdout:
        print("MISMATCH: --stdin stdout differs between Blood and Python!", file=sys.stderr)
        return 1

    out_lines = bl.stdout.splitlines()
    mismatches = []
    for (idx, cmd, exp), line in zip(single_line, out_lines):
        got = line.split("\t", 1)[0]
        if got != exp:
            mismatches.append((idx, cmd, exp, got))

    # 2. Verify multi-line cases (heredocs) via CLI argument
    for idx, cmd, exp in multi_line:
        r = subprocess.run([binary, cmd], text=True, capture_output=True, check=True)
        got = r.stdout.strip()
        if got != exp:
            mismatches.append((idx, cmd, exp, got))

    # 3. Verify all benchmark corpus commands against Python
    bench_mismatches = []
    for cat, cmds in bc.CORPUS.items():
        for cmd in cmds:
            py_v = cc.classify(cmd)
            r = subprocess.run([binary, cmd], text=True, capture_output=True, check=True)
            bl_v = r.stdout.strip()
            if bl_v != py_v:
                bench_mismatches.append((cat, cmd[:80], py_v, bl_v))

    print(f"test_cmd_classify: {len(tc.E)} cases, {len(mismatches)} mismatches")
    print(f"bench_cmd_classify corpus: {sum(len(v) for v in bc.CORPUS.values())} cases, {len(bench_mismatches)} mismatches")
    print(f"--stdin stdout byte-for-byte identical: YES ({len(bl.stdout)} chars)")

    for idx, cmd, exp, got in mismatches[:20]:
        print(f"  [{idx}] got={got:12} want={exp:12} cmd={cmd!r}", file=sys.stderr)
    for m in bench_mismatches[:20]:
        print(f"  BENCH MISMATCH: {m}", file=sys.stderr)

    return 1 if (mismatches or bench_mismatches) else 0


if __name__ == "__main__":
    sys.exit(main())
