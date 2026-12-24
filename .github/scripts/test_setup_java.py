# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Every Temurin JDK that actions/setup-java downloads has a GPG signature check that fails the job.

The action checks a Temurin archive's signature by default but only warns when the check fails; an explicit
`verify-signature: true` makes it fatal. So that no YAML parser is needed, each step is written in one form, and any
other mention of the action in a tracked YAML file fails:

    - uses: actions/setup-java@<commit> # <version>
      with:
        distribution: temurin
        verify-signature: true

Run: python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' (ci.yml static). Standard library only.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# The steps on a distribution the action refuses the input for. release-seed.yml checks its archive against a pinned
# SHA-256 in the step before; nightly.yml's is the early-access JDK.
EXCEPTIONS = {
    (".github/workflows/release-seed.yml", "jdkfile"),
    (".github/workflows/nightly.yml", "oracle-openjdk"),
}

USES = re.compile(r"( *)- uses: actions/setup-java@[0-9a-f]{40} # v\S+")


def problems(name: str, text: str) -> list[str]:
    out = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#") or "actions/setup-java" not in line.lower():
            continue
        where = f"{name}:{i + 1}"
        m = USES.fullmatch(line)
        rest = lines[i + 1 : i + 4] + [""] * 3
        indent = " " * (len(m[1]) + 2) if m else ""
        distribution = re.fullmatch(indent + r"  distribution: (\S+)", rest[1])
        if not m or rest[0] != indent + "with:" or not distribution:
            out.append(f"{where}: not the form test_setup_java.py describes")
        elif (name, distribution[1]) in EXCEPTIONS:
            continue
        elif distribution[1] != "temurin":
            out.append(f"{where}: distribution {distribution[1]} is not one of EXCEPTIONS")
        elif rest[2] != indent + "  verify-signature: true":
            out.append(f"{where}: no `verify-signature: true` right after the distribution")
    return out


class SetupJavaTest(unittest.TestCase):
    def test_every_download_is_verified(self):
        listed = subprocess.run(
            ["git", "ls-files", "-z", "*.yml", "*.yaml"], cwd=ROOT, check=True, capture_output=True, text=True
        ).stdout
        texts = {n: (ROOT / n).read_text(encoding="utf-8") for n in listed.split("\0") if n}
        self.assertEqual([p for n, t in texts.items() for p in problems(n, t)], [])
        self.assertIn("actions/setup-java@", texts[".github/workflows/ci.yml"], "the scan reads the workflows")

    def test_what_is_refused(self):
        uses = "      - uses: actions/setup-java@" + "a" * 40 + " # v6.1.0\n"
        temurin = "        with:\n          distribution: temurin\n"
        verify = "          verify-signature: true\n"
        good = uses + temurin + verify + '          java-version: "21"\n'
        self.assertEqual(problems("x.yml", good), [])
        self.assertEqual(problems("x.yml", "      # actions/setup-java resolves it\n" + good), [])
        jdkfile = uses + temurin.replace("temurin", "jdkfile")
        self.assertEqual(problems(".github/workflows/release-seed.yml", jdkfile), [])
        bad = {
            "missing": uses + temurin,
            "false": good.replace("true", "false"),
            "commented out": good.replace("verify-signature", "# verify-signature"),
            "under env": uses + temurin + "        env:\n" + verify,
            "on the next step": uses + temurin + "      - uses: other/action@abc\n        with:\n" + verify,
            "no with": uses,
            "quoted key": good.replace("uses:", '"uses":'),
            "dash on its own line": good.replace("- uses", "-\n        uses"),
            "flow style": uses + "        with: {distribution: temurin, verify-signature: true}\n",
            "not pinned": good.replace("a" * 40, "v6"),
            "other distribution": good.replace("temurin", "zulu"),
            "exempt elsewhere": jdkfile,
        }
        for why, text in bad.items():
            with self.subTest(why):
                self.assertEqual(len(problems("x.yml", text)), 1)


if __name__ == "__main__":
    unittest.main()
