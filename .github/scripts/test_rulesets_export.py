# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of rulesets_export.sh's repository.json (#270), run by ci.yml's static job with the other test_*.py.

A fake `gh` answers as GitHub does for a token without contents: write: the REST answer has none of the seven merge
settings, and GraphQL has them. Python 3.10 or later, standard library only, with bash and jq on the PATH.
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("rulesets_export.sh")
COMMITTED = SCRIPT.parents[2] / "docs" / "dev" / "rulesets" / "repository.json"

FAKE_GH = """#!/usr/bin/env bash
case "$*" in
  "api graphql "*) cat "$FAKE/graphql.json"; exit "$(cat "$FAKE/graphql.exit")" ;;
  "api repos/o/r/rulesets?"*) echo '[]' ;;
  "api repos/o/r/environments") echo '{"environments": []}' ;;
  "api repos/o/r") echo '{"has_issues": true, "web_commit_signoff_required": false, "allow_squash_merge": null}' ;;
  *) echo "unexpected: gh $*" >&2; exit 9 ;;
esac
"""

SETTINGS = {
    "squashMergeAllowed": True, "mergeCommitAllowed": False, "rebaseMergeAllowed": False, "autoMergeAllowed": True,
    "deleteBranchOnMerge": True, "squashMergeCommitTitle": "PR_TITLE", "squashMergeCommitMessage": "PR_BODY",
}


class RulesetsExportTest(unittest.TestCase):
    def run_export(self, graphql: str, graphql_exit: int = 0) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gh").write_text(FAKE_GH)
            (root / "gh").chmod(0o755)
            (root / "graphql.json").write_text(graphql)
            (root / "graphql.exit").write_text(str(graphql_exit))
            done = subprocess.run(
                ["bash", str(SCRIPT), str(root / "out")], capture_output=True, text=True, check=False,
                env=dict(os.environ, PATH=f"{root}{os.pathsep}{os.environ['PATH']}", FAKE=str(root), REPO="o/r"),
            )
            written = root / "out" / "repository.json"
            return done.returncode, written.read_text() if written.exists() else ""

    def test_the_merge_settings_come_from_graphql_in_the_committed_form(self):
        code, text = self.run_export(json.dumps({"data": {"repository": SETTINGS}}))
        self.assertEqual(code, 0)
        self.assertEqual(text, COMMITTED.read_text())

    def test_a_setting_graphql_does_not_give_is_null(self):
        given = {k: v for k, v in SETTINGS.items() if k != "autoMergeAllowed"}
        code, text = self.run_export(json.dumps({"data": {"repository": given}}))
        self.assertEqual(code, 0)
        self.assertIsNone(json.loads(text)["allow_auto_merge"])
        self.assertIs(json.loads(text)["allow_merge_commit"], False)

    def test_a_refused_graphql_read_writes_nulls_for_the_comparison_to_report(self):
        refused = {"data": {"repository": None}, "errors": [{"type": "FORBIDDEN"}]}
        code, text = self.run_export(json.dumps(refused), graphql_exit=1)
        self.assertEqual(code, 0)
        self.assertEqual(sum(v is None for v in json.loads(text).values()), 7)

    def test_a_failed_graphql_call_fails_the_export(self):
        for answer in ("", json.dumps({"message": "Bad credentials"})):
            with self.subTest(answer=answer):
                self.assertNotEqual(self.run_export(answer, graphql_exit=1)[0], 0)


if __name__ == "__main__":
    unittest.main()
