# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of the denylist job's script (release-seed.yml): denylist_previous.sh.

The jars are built here with zipfile in the denylist jar's layout; `gh` is a fake on PATH that serves canned releases,
tags, assets (by release id and asset id) and verified attestations from a directory, and fails unless called with the
signer workflow, source ref and source digest the script must pass: the commit each jar was attested from is the
attestation's, so a jar under a tag at another commit does not verify. Nothing reaches the network and no Gradle runs.
"""

import hashlib
import io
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
PREDICATE_TYPE = "https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v2.md"

FAKE_GH = r"""#!/usr/bin/env bash
# A fake gh for test_denylist_scripts.py: serves $FAKE_GH_DIR.
set -euo pipefail
d=${FAKE_GH_DIR:?}
case "$1 ${2:-}" in
  "api --paginate")
    [ ! -e "$d/api-fails" ] || { echo "HTTP 502" >&2; exit 1; }
    case $3 in
      *matching-refs*)
        [ ! -e "$d/refs-fail" ] || { echo "HTTP 502" >&2; exit 1; }
        if [ -f "$d/refs.json" ]; then cat "$d/refs.json"; else echo '[]'; fi ;;
      */releases/*/assets*)
        id=${3#repos/$FAKE_REPO/releases/}; id=${id%%/*}
        [ -f "$d/releases/$id.json" ] || { echo "HTTP 404" >&2; exit 1; }
        cat "$d/releases/$id.json" ;;
      # --paginate prints each page's array in turn.
      *) cat "$d/releases.json" ;;
    esac ;;
  "api -H")
    [ "$3" = "Accept: application/octet-stream" ] || { echo "fake gh: unexpected $*" >&2; exit 3; }
    id=${4#repos/$FAKE_REPO/releases/assets/}
    echo "$id" >>"$d/downloads"
    [ -f "$d/blobs/$id" ] || { echo "HTTP 404" >&2; exit 1; }
    cat "$d/blobs/$id" ;;
  "attestation verify")
    file=$3; shift 3
    args=" $* "
    [[ $args == *" --repo $FAKE_REPO "* && $args == *" --signer-workflow $FAKE_SIGNER "* &&
       $args == *" --source-ref refs/heads/main "* && $args == *" --deny-self-hosted-runners "* &&
       $args == *" --source-digest "* ]] ||
      { echo "unexpected verify flags: $*" >&2; exit 3; }
    [ ! -e "$d/attest-fails" ] || exit 1
    # The jar was attested from the commit its .commit file names.
    [[ $args == *" --source-digest $(cat "$d/verified/$(basename "$file").commit") "* ]] || exit 1
    if [[ $args == *" --predicate-type "* ]]; then
      [[ $args == *" --predicate-type $FAKE_PREDICATE_TYPE --format json "* ]] || exit 3
      [ ! -e "$d/predicate-fails" ] || exit 1
      cat "$d/verified/$(basename "$file").json"
    fi ;;
  *) echo "fake gh: unexpected $*" >&2; exit 3 ;;
esac
"""

FAKE_SHA256SUM = r"""#!/usr/bin/env bash
# A fake sha256sum for test_denylist_scripts.py: the real one ($REAL_SHA256SUM) on standard input; on a file it fails
# when $FAKE_GH_DIR/sha-fails exists and prints a short digest when $FAKE_GH_DIR/sha-short exists.
set -euo pipefail
d=${FAKE_GH_DIR:?}
if [ $# -gt 0 ] && [ -e "$d/sha-fails" ]; then echo "read error" >&2; exit 1; fi
if [ $# -gt 0 ] && [ -e "$d/sha-short" ]; then echo "abc  ${!#}"; exit 0; fi
exec "${REAL_SHA256SUM:?}" "$@"
"""

def commit(version):
    """The commit a release of [version] was built at, 40 hex."""
    return hashlib.sha1(version.encode()).hexdigest()


FILE = b'{"denylistFormat":1,"date":"2026.12.07","inputs":[],"spkiSha256":[]}'
DATES = b'{"distrustFormat":1,"date":"2026.12.07","inputs":[],"anchors":[]}'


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
        sha = self.gh / "bin" / "sha256sum"
        sha.write_text(FAKE_SHA256SUM)
        sha.chmod(0o755)
        self.dir = self.tmp / "out"
        self.dir.mkdir()
        self.output = self.tmp / "github_output"
        self.output.write_text("")
        self.ids = {}
        self.refs = {}
        self.releases([])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def releases(self, *pages):
        """The release listing, one JSON array per page, as gh api --paginate prints it; a release made with
        prev_release gets its id."""
        pages = [[{"id": self.ids.get(r["tag_name"], 999), **r} for r in page] for page in (pages or ([],))]
        (self.gh / "releases.json").write_text("\n".join(json.dumps(page) for page in pages))

    def tags(self, *versions):
        """Tags with no release made here, each at its own commit."""
        for v in versions:
            self.tag(f"denylist-{v}", commit(v))

    def tag(self, tag, sha, kind="commit"):
        self.refs[tag] = {"ref": f"refs/tags/{tag}", "object": {"type": kind, "sha": sha}}
        (self.gh / "refs.json").write_text(json.dumps(list(self.refs.values())))

    def prev_release(self, version=None, predicate=None, jar=True, file=FILE, draft=False, dates=DATES):
        """A release with its jar; unless a draft, its tag at the commit the jar's attestations name."""
        version = version or self.PREV
        tag = f"denylist-{version}"
        name = f"revokt-denylist-{version}.jar"
        rid = 100 + len(self.ids) + (500 if draft else 0)
        aid = 1000 + rid
        if not draft:
            self.ids[tag] = rid
        (self.gh / "releases").mkdir(exist_ok=True)
        (self.gh / "blobs").mkdir(exist_ok=True)
        listed = [{"id": aid + 1, "name": f"revokt-denylist-{version}.intoto.jsonl"}]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
            z.writestr("revokt/denylist.json", file if not draft else file + b" ")
            if dates is not None:
                z.writestr("revokt/distrust.json", dates)
        (self.gh / "blobs" / str(aid)).write_bytes(buf.getvalue())
        if jar:
            listed.append({"id": aid, "name": name})
        (self.gh / "releases" / f"{rid}.json").write_text(json.dumps(listed))
        stated = {"version": version, "denylistFormat": 1,
                  "file": {"name": "revokt/denylist.json", "sha256": hashlib.sha256(file).hexdigest()},
                  "inputs": [], "entries": 0,
                  "distrust": {"distrustFormat": 1, "date": version, "inputs": [], "entries": 0,
                               "file": {"name": "revokt/distrust.json", "sha256": hashlib.sha256(DATES).hexdigest()}}}
        if predicate:
            stated = predicate(stated)
        (self.gh / "verified").mkdir(exist_ok=True)
        if not draft:
            (self.gh / "verified" / f"{name}.json").write_text(
                json.dumps([{"verificationResult": {"statement": {"predicate": stated}}}]))
            (self.gh / "verified" / f"{name}.commit").write_text(commit(version))
            self.tag(tag, commit(version))
        return {"id": rid, "tag_name": tag, "draft": draft} if draft else tag

    def downloads(self):
        log = self.gh / "downloads"
        return log.read_text().split() if log.exists() else []

    def outputs(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def run_previous(self, version=None):
        env = dict(os.environ)
        env.update({
            "PATH": f"{self.gh / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "FAKE_GH_DIR": str(self.gh),
            "REAL_SHA256SUM": shutil.which("sha256sum"),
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
        self.assertEqual(self.outputs(), {"previous": "", "previous-tag": "", "previous-sha256": ""})

    def test_the_newest_published_release_is_downloaded_and_verified(self):
        older = self.prev_release("2026.11.30")
        newest = self.prev_release()
        oldest = self.prev_release("2026.11.23")
        # Out of order across two pages: the newest on the second, ahead of an older one, so neither a resolver that
        # reads the first page alone nor one that takes the last entry without sorting finds it; and a draft.
        self.releases([{"tag_name": oldest, "draft": False}, {"tag_name": "denylist-2026.12.10", "draft": True}],
                      [{"tag_name": newest, "draft": False}, {"tag_name": older, "draft": False}])
        out = self.run_previous()
        self.assertEqual(out.returncode, 0, out.stderr)
        jar = self.dir / f"revokt-denylist-{self.PREV}.jar"
        self.assertTrue(jar.is_file())
        self.assertEqual(self.outputs(), {"previous": str(jar), "previous-tag": newest,
                                          "previous-sha256": hashlib.sha256(jar.read_bytes()).hexdigest()})

    def test_tags_without_a_release_fail(self):
        self.tags(self.PREV)
        self.assert_fails(f"the newest denylist tag denylist-{self.PREV} has no published release (the newest published is none)")

    def test_a_newer_orphan_tag_never_lowers_the_floor_to_an_older_release(self):
        older = self.prev_release("2026.11.30")
        self.releases([{"tag_name": older, "draft": False}])
        self.tags("2026.11.30", self.PREV)
        self.assert_fails(f"the newest denylist tag denylist-{self.PREV} has no published release (the newest published is {older})")
        self.assertFalse((self.dir / "revokt-denylist-2026.11.30.jar").exists(), "the older release was downloaded")

    def test_an_authentic_jar_under_a_tag_at_another_commit_fails(self):
        # The jar and its attestations are genuine, from the commit of an abandoned run; the tag names another commit.
        tag = self.prev_release()
        self.releases([{"tag_name": tag, "draft": False}])
        other = commit("another run")
        self.tag(tag, other)
        self.assert_fails(f"has no provenance from {SIGNER} on main at {other}, the commit its tag names")
        self.assertEqual(self.output.read_text(), "")

    def test_a_tag_that_is_not_a_lightweight_tag_on_a_commit_fails(self):
        tag = self.prev_release()
        self.releases([{"tag_name": tag, "draft": False}])
        for kind, sha in (("tag", commit(self.PREV)), ("commit", "abc"), ("commit", commit(self.PREV).upper())):
            with self.subTest(kind=kind, sha=sha):
                self.tag(tag, sha, kind)
                self.assert_fails(f"the tag {tag} is not a lightweight tag on a commit")
                self.assertEqual(self.downloads(), [], "a jar was downloaded")

    def test_the_jar_is_fetched_by_the_published_release_s_id_and_its_asset_s_id(self):
        # A draft under the same tag name holds another jar of the same name: never the one read.
        draft = self.prev_release(draft=True)
        tag = self.prev_release()
        self.releases([draft, {"tag_name": tag, "draft": False}])
        out = self.run_previous()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.downloads(), [str(1000 + self.ids[tag])])
        jar = self.dir / f"revokt-denylist-{self.PREV}.jar"
        self.assertEqual(jar.read_bytes(), (self.gh / "blobs" / str(1000 + self.ids[tag])).read_bytes())

    def test_a_jar_that_cannot_be_hashed_writes_no_floor(self):
        for flag, says in (("sha-fails", "cannot hash"), ("sha-short", "is not 64 hex digits")):
            with self.subTest(flag=flag):
                self.output.write_text("")
                self.releases([{"tag_name": self.prev_release(), "draft": False}])
                (self.gh / flag).write_text("")
                try:
                    self.assert_fails(says)
                    self.assertEqual(self.output.read_text(), "")
                finally:
                    (self.gh / flag).unlink()

    def test_a_tag_query_failure_fails_and_sets_nothing(self):
        self.releases([{"tag_name": self.prev_release(), "draft": False}])
        (self.gh / "refs-fail").write_text("")
        self.assert_fails("cannot list the denylist tags")
        self.assertEqual(self.output.read_text(), "")

    def test_a_previous_release_not_older_fails(self):
        self.releases([{"tag_name": self.prev_release(self.NEW), "draft": False}])
        self.assert_fails("is not older than")

    def test_a_previous_release_without_its_jar_fails(self):
        self.releases([{"tag_name": self.prev_release(jar=False), "draft": False}])
        self.assert_fails("has no single revokt-denylist-")

    def test_unattested_previous_release_fails(self):
        self.releases([{"tag_name": self.prev_release(), "draft": False}])
        (self.gh / "attest-fails").write_text("")
        self.assert_fails("has no provenance")

    def test_previous_release_without_the_predicate_fails(self):
        self.releases([{"tag_name": self.prev_release(), "draft": False}])
        (self.gh / "predicate-fails").write_text("")
        self.assert_fails("has no denylist-v2 attestation")

    def test_a_predicate_for_another_version_or_file_fails(self):
        for change in (lambda p: {**p, "version": "2026.11.30"},
                       lambda p: {**p, "file": {**p["file"], "sha256": "0" * 64}},
                       lambda p: {**p, "file": {**p["file"], "name": "revokt/seed-compat.zip"}},
                       lambda p: {**p, "distrust": {**p["distrust"], "file": {**p["distrust"]["file"], "sha256": "0" * 64}}},
                       lambda p: {**p, "distrust": {**p["distrust"], "file": p["file"]}},
                       lambda p: {k: v for k, v in p.items() if k != "distrust"}):
            with self.subTest(change=change):
                self.output.write_text("")
                self.releases([{"tag_name": self.prev_release(predicate=change), "draft": False}])
                self.assert_fails("attestation is not for")

    def test_a_jar_with_other_distrust_dates_or_none_fails(self):
        for dates, says in ((DATES + b" ", "attestation is not for"), (None, "cannot read")):
            with self.subTest(dates=dates):
                self.output.write_text("")
                self.releases([{"tag_name": self.prev_release(dates=dates), "draft": False}])
                self.assert_fails(says)

    def test_api_errors_fail(self):
        (self.gh / "api-fails").write_text("")
        self.assert_fails("cannot list the releases")

    def test_usage(self):
        out = subprocess.run(["bash", str(PREVIOUS), "x"], capture_output=True, text=True, check=False)
        self.assertEqual(out.returncode, 2)


if __name__ == "__main__":
    unittest.main()
