# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of the denylist job's script (release-seed.yml): denylist_previous.sh.

The jars are built here with zipfile in the denylist jar's layout; `gh` is a fake on PATH that serves canned releases,
assets and verified attestations from a directory, and fails unless called with the signer workflow and source ref the
script must pass. Nothing reaches the network and no Gradle runs.
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE / "denylist_previous.sh"
REPO = "geota/revokt"
SIGNER = f"{REPO}/.github/workflows/release-seed.yml"
PREDICATE_TYPE = "https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v1.md"

FAKE_GH = r"""#!/usr/bin/env bash
# A fake gh for test_denylist_scripts.py: serves $FAKE_GH_DIR.
set -euo pipefail
d=${FAKE_GH_DIR:?}
case "$1 ${2:-}" in
  "api --paginate")
    [ ! -e "$d/api-fails" ] || { echo "HTTP 502" >&2; exit 1; }
    case $3 in
      *matching-refs*) if [ -f "$d/refs.json" ]; then cat "$d/refs.json"; else echo '[]'; fi ;;
      *) cat "$d/releases.json" ;;
    esac ;;
  "release download")
    tag=$3; shift 3
    pattern="" out=""
    while [ $# -gt 0 ]; do
      case $1 in --pattern) pattern=$2; shift 2 ;; --dir) out=$2; shift 2 ;; *) shift ;; esac
    done
    [ -f "$d/assets/$tag/$pattern" ] || { echo "no assets match" >&2; exit 1; }
    cp "$d/assets/$tag/$pattern" "$out/" ;;
  "attestation verify")
    file=$3; shift 3
    args=" $* "
    [[ $args == *" --repo $FAKE_REPO "* && $args == *" --signer-workflow $FAKE_SIGNER "* &&
       $args == *" --source-ref refs/heads/main "* && $args == *" --deny-self-hosted-runners "* ]] ||
      { echo "unexpected verify flags: $*" >&2; exit 3; }
    [ ! -e "$d/attest-fails" ] || exit 1
    if [[ $args == *" --predicate-type "* ]]; then
      [[ $args == *" --predicate-type $FAKE_PREDICATE_TYPE --format json "* ]] || exit 3
      [ ! -e "$d/predicate-fails" ] || exit 1
      cat "$d/verified/$(basename "$file").json"
    fi ;;
  *) echo "fake gh: unexpected $*" >&2; exit 3 ;;
esac
"""

FILE = b'{"denylistFormat":1,"date":"2026.12.07","inputs":[],"spkiSha256":[]}'


class PreviousTest(unittest.TestCase):
    NEW = "2026.12.14"
    PREV = "2026.12.07"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.gh = self.tmp / "gh"
        (self.gh / "bin").mkdir(parents=True)
        fake = self.gh / "bin" / "gh"
        fake.write_text(FAKE_GH)
        fake.chmod(0o755)
        self.dir = self.tmp / "out"
        self.dir.mkdir()
        self.output = self.tmp / "github_output"
        self.output.write_text("")
        self.releases([])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def releases(self, entries):
        (self.gh / "releases.json").write_text(json.dumps(entries))

    def prev_release(self, version=None, predicate=None, jar=True, file=FILE):
        version = version or self.PREV
        tag = f"denylist-{version}"
        name = f"revokt-denylist-{version}.jar"
        assets = self.gh / "assets" / tag
        assets.mkdir(parents=True, exist_ok=True)
        if jar:
            with zipfile.ZipFile(assets / name, "w") as z:
                z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
                z.writestr("revokt/denylist.json", file)
        stated = {"version": version, "denylistFormat": 1,
                  "file": {"name": "revokt/denylist.json", "sha256": hashlib.sha256(file).hexdigest()},
                  "inputs": [], "entries": 0}
        if predicate:
            stated = predicate(stated)
        (self.gh / "verified").mkdir(exist_ok=True)
        (self.gh / "verified" / f"{name}.json").write_text(
            json.dumps([{"verificationResult": {"statement": {"predicate": stated}}}]))
        return tag

    def run_previous(self, version=None):
        env = dict(os.environ)
        env.update({
            "PATH": f"{self.gh / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "FAKE_GH_DIR": str(self.gh),
            "FAKE_REPO": REPO,
            "FAKE_SIGNER": SIGNER,
            "FAKE_PREDICATE_TYPE": PREDICATE_TYPE,
            "GH_TOKEN": "unused",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_OUTPUT": str(self.output),
            "DENYLIST_PREDICATE_TYPE": PREDICATE_TYPE,
            "SIGNER_WORKFLOW": SIGNER,
        })
        return subprocess.run(["bash", str(PREVIOUS), version or self.NEW, str(self.dir)],
                              capture_output=True, text=True, env=env, check=False)

    def assert_fails(self, says):
        out = self.run_previous()
        self.assertNotEqual(out.returncode, 0, out.stdout)
        self.assertIn(says, out.stderr)
        self.assertNotIn("previous=", self.output.read_text())

    def test_first_release_has_no_previous(self):
        self.releases([{"tag_name": "v0.2.0", "draft": False}, {"tag_name": "seed-2026.12.07", "draft": False}])
        out = self.run_previous()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.output.read_text(), "previous=\n")

    def test_the_newest_published_release_is_downloaded_and_verified(self):
        older = self.prev_release("2026.11.30")
        newest = self.prev_release()
        self.releases([{"tag_name": older, "draft": False}, {"tag_name": newest, "draft": False},
                       {"tag_name": "denylist-2026.12.10", "draft": True}])
        out = self.run_previous()
        self.assertEqual(out.returncode, 0, out.stderr)
        jar = self.dir / f"revokt-denylist-{self.PREV}.jar"
        self.assertEqual(self.output.read_text(), f"previous={jar}\n")
        self.assertTrue(jar.is_file())

    def test_tags_without_a_release_fail(self):
        (self.gh / "refs.json").write_text(json.dumps([{"ref": f"refs/tags/denylist-{self.PREV}"}]))
        self.assert_fails("denylist tags exist but no published denylist release does")

    def test_a_previous_release_not_older_fails(self):
        self.releases([{"tag_name": self.prev_release(self.NEW), "draft": False}])
        self.assert_fails("is not older than")

    def test_a_previous_release_without_its_jar_fails(self):
        self.releases([{"tag_name": self.prev_release(jar=False), "draft": False}])
        self.assert_fails("has no revokt-denylist-")

    def test_unattested_previous_release_fails(self):
        self.releases([{"tag_name": self.prev_release(), "draft": False}])
        (self.gh / "attest-fails").write_text("")
        self.assert_fails("has no provenance")

    def test_previous_release_without_the_predicate_fails(self):
        self.releases([{"tag_name": self.prev_release(), "draft": False}])
        (self.gh / "predicate-fails").write_text("")
        self.assert_fails("has no denylist-v1 attestation")

    def test_a_predicate_for_another_version_or_file_fails(self):
        for change in (lambda p: {**p, "version": "2026.11.30"},
                       lambda p: {**p, "file": {**p["file"], "sha256": "0" * 64}},
                       lambda p: {**p, "file": {**p["file"], "name": "revokt/seed-compat.zip"}}):
            with self.subTest(change=change):
                self.output.write_text("")
                self.releases([{"tag_name": self.prev_release(predicate=change), "draft": False}])
                self.assert_fails("attestation is not for")

    def test_api_errors_fail(self):
        (self.gh / "api-fails").write_text("")
        self.assert_fails("cannot list the releases")

    def test_usage(self):
        out = subprocess.run(["bash", str(PREVIOUS), "x"], capture_output=True, text=True, check=False)
        self.assertEqual(out.returncode, 2)


if __name__ == "__main__":
    unittest.main()
