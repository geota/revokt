# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Every job with harden-runner's `egress-policy: block` checks next that the block is in force (#604).

harden-runner succeeds without installing its agent when StepSecurity answers that it is unavailable, and the job then
runs with no egress rules. The step below fails the job in that case. It is the same text in every such job, right after
harden-runner, so that no YAML parser is needed.

Run: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' (ci.yml static). Standard library only.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CHECK = """\
- name: the egress block is in force
  run: |
    for host in example.com 1.1.1.1; do
      if timeout 5 bash -c "exec 3<>/dev/tcp/$host/443" 2>/dev/null; then
        echo "::error::$host is reachable: harden-runner did not start its block"; exit 1
      fi
    done
""".splitlines()

USES = re.compile(r"( *)- uses: step-security/harden-runner@[0-9a-f]{40} # v\S+")
POLICY = re.compile(r" *egress-policy: (audit|block)(?: +#.*)?")


def problems(name: str, text: str) -> list[str]:
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#") or "step-security/harden-runner" not in line.lower():
            continue
        where = f"{name}:{i + 1}"
        m = USES.fullmatch(line)
        if not m:
            out.append(f"{where}: not the form test_harden_runner.py describes")
            continue
        end = i + 1
        while end < len(lines) and lines[end].startswith(m[1] + " "):
            end += 1
        policies = [p[1] for p in map(POLICY.fullmatch, lines[i + 1 : end]) if p]
        if len(policies) != 1:
            out.append(f"{where}: no single literal egress-policy")
        elif policies == ["block"] and lines[end : end + len(CHECK)] != [m[1] + c for c in CHECK]:
            out.append(f"{where}: the next step does not check that the block is in force")
        elif policies == ["block"] and lines[end + len(CHECK) :][:1] and lines[end + len(CHECK)].startswith(m[1] + " "):
            out.append(f"{where}: the check has another key, which could switch it off")
    return out


class HardenRunnerTest(unittest.TestCase):
    def test_every_block_is_checked(self):
        listed = subprocess.run(
            ["git", "ls-files", "-z", "*.yml", "*.yaml"], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout
        texts = {n: (ROOT / n).read_text(encoding="utf-8") for n in listed.split("\0") if n}
        self.assertEqual([p for n, t in texts.items() for p in problems(n, t)], [])
        self.assertIn("egress-policy: block", texts[".github/workflows/ci.yml"], "the scan reads the workflows")

    def test_what_is_refused(self):
        uses = "      - uses: step-security/harden-runner@" + "a" * 40 + " # v2.22.4\n"
        block = "        with:\n          egress-policy: block   # why\n          allowed-endpoints: >\n            a.b:443\n"
        check = "".join(f"      {c}\n" for c in CHECK)
        after = "      - uses: actions/checkout@" + "b" * 40 + " # v7\n"
        self.assertEqual(problems("x.yml", uses + block + check + after), [])
        self.assertEqual(problems("x.yml", uses + block.replace("block ", "audit ") + after), [])
        for bad in (
            uses + block + after,
            uses + block + after + check,
            uses + block + check.replace("exit 1", "exit 0") + after,
            uses + block + check + "        continue-on-error: true\n" + after,
            uses + block + check + "        if: false\n" + after,
            uses + block.replace("block ", "${{ inputs.policy }} ") + check + after,
            uses + after,
            uses.replace(" # v2.22.4", "") + block + check + after,
        ):
            self.assertEqual(len(problems("x.yml", bad)), 1, bad)


if __name__ == "__main__":
    unittest.main()
