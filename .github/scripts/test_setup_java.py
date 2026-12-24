# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Every Temurin download in the workflows has a GPG signature check that fails the job.

actions/setup-java checks a Temurin archive's signature by default but only warns when the check fails; an explicit
`verify-signature: true` makes it fatal. The action refuses the input for the distributions listed in UNSUPPORTED.

Run: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' (ci.yml static). Standard library only.
"""
import re
import unittest
from pathlib import Path

GITHUB = Path(__file__).resolve().parents[1]

# jdkfile: release-seed.yml checks the archive's pinned SHA-256 itself. oracle-openjdk: the nightly's early-access JDK.
UNSUPPORTED = {"jdkfile", "oracle-openjdk"}


def setup_java_steps(text: str) -> list[tuple[int, dict[str, str]]]:
    """The line number and the scalar keys of every step that uses actions/setup-java."""
    lines = text.splitlines()
    steps = []
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#") or not re.search(r"uses:.*actions/setup-java@", line):
            continue
        start = i
        while not re.match(r" *- ", lines[start]):
            start -= 1
        indent = len(lines[start]) - len(lines[start].lstrip())
        end = i + 1
        while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > indent):
            end += 1
        keys = {}
        for body in lines[start:end]:
            m = re.match(r" *(?:- )?([\w-]+): *(.*?)(?: +#.*)?$", body)
            if m:
                keys[m[1]] = m[2].strip("\"'")
        steps.append((i + 1, keys))
    return steps


def problems(text: str) -> list[str]:
    out = []
    for line, keys in setup_java_steps(text):
        distribution = keys.get("distribution")
        if distribution in UNSUPPORTED:
            continue
        if keys.get("verify-signature") != "true":
            out.append(f"line {line}: setup-java ({distribution}) without verify-signature: true")
    return out


class SetupJavaTest(unittest.TestCase):
    def test_every_download_is_verified(self):
        files = sorted(p for d in ("workflows", "actions") for p in (GITHUB / d).rglob("*.y*ml"))
        found = [f"{p.name} {x}" for p in files for x in problems(p.read_text(encoding="utf-8"))]
        self.assertEqual(found, [])
        # Fails if the steps are no longer recognised, which would pass the check above on nothing.
        texts = [p.read_text(encoding="utf-8") for p in files]
        uses = sum(len(re.findall(r"(?m)^[^#\n]*actions/setup-java@", t)) for t in texts)
        self.assertGreater(uses, 0)
        self.assertEqual(sum(len(setup_java_steps(t)) for t in texts), uses)

    def test_what_is_refused(self):
        step = "    steps:\n      - name: jdk\n        uses: actions/setup-java@abc # v6\n        with:\n          distribution: {}\n{}"
        verify = "          verify-signature: {}\n"
        after = "      - uses: other/action@abc\n        with:\n          verify-signature: true\n"
        self.assertEqual(problems(step.format("temurin", verify.format("true"))), [])
        self.assertEqual(problems(step.format("temurin", verify.format('"true"  # fatal'))), [])
        self.assertEqual(problems(step.format("jdkfile", "")), [])
        for bad in ("", verify.format("false"), "          # verify-signature: true\n", after):
            self.assertEqual(len(problems(step.format("temurin", bad))), 1, bad)
        self.assertEqual(len(problems(step.format("zulu", ""))), 1)


if __name__ == "__main__":
    unittest.main()
