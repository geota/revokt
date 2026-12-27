# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Every job with harden-runner's `egress-policy: block` checks next whether the block is in force (#604).

harden-runner can succeed without its block. The step after it tries two addresses that are on no allow-list, of two
operators. Where a job holds a credential or builds what is published, a connection stops the job; a test job only warns,
since NoHttpClientInTests is its second line. The step is the same text everywhere, right after harden-runner, so that no
YAML parser is needed, and JOBS lists every blocking job, so that none can drop out unseen.

Run: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' (ci.yml static). Standard library only.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def check(found: str) -> list[str]:
    return [
        "- name: the egress block is in force",
        "  run: |",
        "    for ip in 1.1.1.1 9.9.9.9; do",
        '      if timeout 5 bash -c "exec 3<>/dev/tcp/$ip/443" 2>/dev/null; then',
        "        " + found,
        "      fi",
        "    done",
    ]


STOP = check('echo "::error::$ip is reachable, so the egress block is not in force; rerun the job"; exit 1')
WARN = check('echo "::warning::$ip is reachable, so the egress block is not in force"')

JOBS = {
    (".github/workflows/ci.yml", "check"): WARN,
    (".github/workflows/ci.yml", "ci-extras"): WARN,
    (".github/workflows/fuzz.yml", "seed"): STOP,
    (".github/workflows/fuzz.yml", "prune"): STOP,
    (".github/workflows/nightly.yml", "android-images"): WARN,
    (".github/workflows/nightly.yml", "android"): WARN,
    (".github/workflows/release-seed.yml", "build"): STOP,
    (".github/workflows/release-seed.yml", "publish"): STOP,
    (".github/workflows/release-seed.yml", "denylist"): STOP,
    (".github/workflows/release-seed.yml", "denylist-publish"): STOP,
}

USES = re.compile(r"( *)- uses: step-security/harden-runner@[0-9a-f]{40} # v\S+")
POLICY = re.compile(r" *egress-policy: (audit|block)(?: +#.*)?")
JOB = re.compile(r"  ([\w-]+):(?: +#.*)?")


def code(lines: list[str]) -> list[str]:
    """[lines] without the blank ones and the comments, which YAML allows inside a step at any indentation."""
    return [x for x in lines if x.strip() and not x.lstrip().startswith("#")]


def scan(name: str, text: str) -> tuple[list[str], set[tuple[str, str]]]:
    """The problems of one file, and its blocking jobs."""
    out, blocking = [], set()
    lines = text.splitlines()
    job = ""
    for i, line in enumerate(lines):
        if m := JOB.fullmatch(line):
            job = m[1]
        if line.lstrip().startswith("#") or "step-security/harden-runner" not in line.lower():
            continue
        where = f"{name}:{i + 1}"
        m = USES.fullmatch(line)
        if not m:
            out.append(f"{where}: not the form test_harden_runner.py describes")
            continue
        inside = m[1] + " "
        end = i + 1
        while end < len(lines) and (lines[end].startswith(inside) or not code([lines[end]])):
            end += 1
        step = lines[i + 1 : end]
        policies = [p[1] for p in map(POLICY.fullmatch, step) if p]
        if len(policies) != 1:
            out.append(f"{where}: no single literal egress-policy")
        elif policies == ["block"]:
            blocking.add((name, job))
            want = JOBS.get((name, job), STOP)
            rest = code(lines[end + len(want) :])
            before = code(lines[:i])
            if not before or before[-1] != "    steps:":
                out.append(f"{where}: not the job's first step")
            elif any("1.1.1.1" in x or "9.9.9.9" in x for x in step):
                out.append(f"{where}: allows an address the check tries")
            elif lines[end : end + len(want)] != [m[1] + c for c in want]:
                out.append(f"{where}: the next step is not the check JOBS names")
            elif rest and rest[0].startswith(inside):
                out.append(f"{where}: the check has another key, which could switch it off")
    return out, blocking


class HardenRunnerTest(unittest.TestCase):
    def test_every_block_is_checked(self):
        listed = subprocess.run(
            ["git", "ls-files", "-z", "*.yml", "*.yaml"], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout
        found = [scan(n, (ROOT / n).read_text(encoding="utf-8")) for n in listed.split("\0") if n]
        self.assertEqual([p for problems, _ in found for p in problems], [])
        self.assertEqual(set().union(*(b for _, b in found)), set(JOBS), "the blocking jobs")

    def test_what_is_refused(self):
        steps = "    steps:\n"
        uses = steps + "      - uses: step-security/harden-runner@" + "a" * 40 + " # v2.22.4\n"
        block = "        with:\n          egress-policy: block   # why\n          allowed-endpoints: >\n            a.b:443\n"
        stop = "".join(f"      {c}\n" for c in STOP)
        warn = "".join(f"      {c}\n" for c in WARN)
        after = "      - uses: actions/checkout@" + "b" * 40 + " # v7\n"
        self.assertEqual(scan("x.yml", uses + block + stop + after)[0], [])
        self.assertEqual(scan("x.yml", uses + block + "      # why\n" + stop + after)[0], [])
        self.assertEqual(scan("x.yml", uses + block + "\n" + stop + "\n" + after)[0], [])
        self.assertEqual(scan("x.yml", uses + block.replace("block ", "audit ") + after), ([], set()))
        for bad in (
            uses + block + after,
            uses + block + after + stop,
            uses + block + warn + after,
            uses + block + stop.replace("exit 1", "exit 0") + after,
            uses + block + stop + "        continue-on-error: true\n" + after,
            uses + block + stop + "\n        if: false\n" + after,
            uses + block + stop + "      # why\n        if: false\n" + after,
            steps + after + uses.removeprefix(steps) + block + stop,
            uses + block + "            1.1.1.1:443\n" + stop + after,
            uses + block.replace("block ", "${{ inputs.policy }} ") + stop + after,
            uses + after,
            uses.replace(" # v2.22.4", "") + block + stop + after,
        ):
            self.assertEqual(len(scan("x.yml", bad)[0]), 1, bad)


if __name__ == "__main__":
    unittest.main()
