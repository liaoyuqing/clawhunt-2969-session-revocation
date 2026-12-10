#!/usr/bin/env python
"""Run the AC test suite and emit machine-readable evidence.

Outputs:
  reports/ac1-*.log ... reports/ac5-*.log   pytest output per AC file
  reports/pytest-full.log                   one full-suite run
  reports/summary.json                      one JSON case per line

Exit code is 0 only when every AC file passes.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"

AC_FILES = [
    ("ac1", "tests/test_ac1_logout.py", "logout"),
    ("ac2", "tests/test_ac2_force_logout.py", "force-logout"),
    ("ac3", "tests/test_ac3_role_change.py", "role-change"),
    ("ac4", "tests/test_ac4_ip_masking.py", "ip-masking"),
    ("ac5", "tests/test_ac5_expiry.py", "token-expiry"),
    ("ac6", "tests/test_ac6_auto_triggers.py", "auto-triggers"),
]


def parse_cases(output: str) -> list[dict]:
    cases = []
    for line in output.splitlines():
        marker = line.find("CASE ")
        if marker < 0:
            continue
        try:
            cases.append(json.loads(line[marker + len("CASE "):]))
        except json.JSONDecodeError:
            continue
    return cases


def run_pytest(target: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-s", "--verbosity=0", target],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def main() -> int:
    REPORTS.mkdir(parents=True, exist_ok=True)
    summary: list[dict] = []
    failures = 0

    for ac, test_file, slug in AC_FILES:
        proc = run_pytest(test_file)
        log_path = REPORTS / f"{ac}-{slug}.log"
        output = (proc.stdout or "") + (proc.stderr or "")
        log_path.write_text(
            f"$ python -m pytest -q -s --verbosity=0 {test_file}\n\n{output}\nEXIT={proc.returncode}\n",
            encoding="utf-8",
        )
        cases = parse_cases(output)
        for case in cases:
            case["ac"] = ac
            case["evidence"] = str(log_path.relative_to(ROOT)).replace("\\", "/")
        summary.extend(cases)
        passed = proc.returncode == 0
        summary.append(
            {
                "ac": ac,
                "case": "ac_result",
                "passed": passed,
                "exit_code": proc.returncode,
                "cases": len(cases),
                "evidence": str(log_path.relative_to(ROOT)).replace("\\", "/"),
            }
        )
        if not passed:
            failures += 1
        print(f"{ac.upper()} {'PASS' if passed else 'FAIL'} cases={len(cases)} log={log_path.name}")

    full = run_pytest("tests")
    (REPORTS / "pytest-full.log").write_text(
        "$ python -m pytest -q -s --verbosity=0 tests\n\n"
        + (full.stdout or "")
        + (full.stderr or "")
        + f"\nEXIT={full.returncode}\n",
        encoding="utf-8",
    )
    summary.append(
        {
            "ac": "all",
            "case": "pytest_full",
            "passed": full.returncode == 0,
            "exit_code": full.returncode,
            "evidence": "reports/pytest-full.log",
        }
    )
    summary_path = REPORTS / "summary.json"
    summary_path.write_text(
        "\n".join(json.dumps(item, ensure_ascii=False, sort_keys=True) for item in summary) + "\n",
        encoding="utf-8",
    )
    print(f"summary={summary_path.relative_to(ROOT)} lines={len(summary)} failures={failures}")
    return 0 if failures == 0 and full.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
