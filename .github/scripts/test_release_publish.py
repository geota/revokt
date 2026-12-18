# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of the publish jobs' gates (release-seed.yml): release_publish.sh, and where the workflow calls it.

`gh` is a fake on PATH that keeps the repository's tags as files and logs every call, so a test can see whether the
release was published after a failed claim and that no tag is ever deleted. The floor resolver is a stub that writes
canned lines to its GITHUB_OUTPUT. Nothing reaches the network.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "release_publish.sh"
WORKFLOW = HERE.parent / "workflows" / "release-seed.yml"
REPO = "geota/revokt"
SHA = "a" * 40
OTHER = "b" * 40
TAG_OBJECT = "e" * 40  # an annotated tag object, which points at SHA
TAG = "seed-2026.11.30"
ID = "4242"

FAKE_GH = r"""#!/usr/bin/env bash
# A fake gh for test_release_publish.py: the tags are $FAKE_GH_DIR/refs/<tag>, each a git object as JSON, and the
# annotated tag objects $FAKE_GH_DIR/tag-objects/<sha>, as GitHub serves them. Logs each call to $FAKE_GH_DIR/calls.
set -euo pipefail
d=${FAKE_GH_DIR:?}
echo "$*" >>"$d/calls"
[ "$1" = api ] || { echo "fake gh: unexpected $*" >&2; exit 3; }
shift
method=GET path="" fields=()
while [ $# -gt 0 ]; do
  case $1 in
    -X) method=$2; shift 2 ;;
    -f | -F) fields+=("$2"); shift 2 ;;
    -*) echo "fake gh: unexpected flag $1" >&2; exit 3 ;;
    *) path=$1; shift ;;
  esac
done
field() { local f; for f in "${fields[@]}"; do [ "${f%%=*}" != "$1" ] || { echo "${f#*=}"; return; }; done; }
case "$method $path" in
  "POST repos/$FAKE_REPO/git/refs")
    ref=$(field ref) sha=$(field sha) tag=${ref#refs/tags/}
    [ ! -e "$d/claim-fails" ] || { echo '{"message":"Server Error"}'; echo "HTTP 502" >&2; exit 1; }
    if [ -f "$d/refs/$tag" ]; then echo '{"message":"Reference already exists"}'; echo "HTTP 422" >&2; exit 1; fi
    printf '{"type":"commit","sha":"%s"}' "$sha" >"$d/refs/$tag"
    # Created, then the response is lost.
    [ ! -e "$d/claim-lost" ] || { echo "connection reset by peer" >&2; exit 1; }
    if [ -f "$d/claim-response" ]; then cat "$d/claim-response"
    else printf '{"ref":"%s","object":{"type":"commit","sha":"%s"}}\n' "$ref" "$sha"; fi ;;
  "PATCH repos/$FAKE_REPO/releases/"*)
    id=${path##*/}
    [ ! -e "$d/patch-fails" ] || { echo "HTTP 502" >&2; exit 1; }
    [ "$(field draft)" = false ] && [ "$(field make_latest)" = false ] || { echo "fake gh: bad publish" >&2; exit 3; }
    # Someone replaces the tag as the release is published.
    [ ! -f "$d/swap" ] || cp "$d/swap" "$d/refs/${TAG:?}"
    if [ -f "$d/patch-response" ]; then cat "$d/patch-response"
    else printf '{"id":%s,"draft":false,"tag_name":"%s"}\n' "$id" "${TAG:?}"; fi ;;
  "GET repos/$FAKE_REPO/git/ref/tags/"*)
    tag=${path#repos/$FAKE_REPO/git/ref/tags/}
    [ ! -e "$d/ref-read-fails" ] || { echo "HTTP 502" >&2; exit 1; }
    [ -f "$d/refs/$tag" ] || { echo '{"message":"Not Found"}'; echo "HTTP 404" >&2; exit 1; }
    if [ -f "$d/ref-response" ]; then cat "$d/ref-response"
    else printf '{"ref":"refs/tags/%s","object":%s}\n' "$tag" "$(cat "$d/refs/$tag")"; fi ;;
  "GET repos/$FAKE_REPO/git/tags/"*)
    sha=${path##*/}
    [ -f "$d/tag-objects/$sha" ] || { echo '{"message":"Not Found"}'; echo "HTTP 404" >&2; exit 1; }
    cat "$d/tag-objects/$sha" ;;
  *) echo "fake gh: unexpected $method $path" >&2; exit 3 ;;
esac
"""

RESOLVER = r"""#!/usr/bin/env bash
# A stub floor resolver: appends $FAKE_LINES to its GITHUB_OUTPUT, then exits $FAKE_EXIT.
set -euo pipefail
printf '%s' "${FAKE_LINES:-}" >>"${GITHUB_OUTPUT:?}"
exit "${FAKE_EXIT:-0}"
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.gh = self.tmp / "gh"
        (self.gh / "bin").mkdir(parents=True)
        (self.gh / "refs").mkdir()
        (self.gh / "tag-objects").mkdir()
        (self.gh / "tag-objects" / TAG_OBJECT).write_text(json.dumps(
            {"sha": TAG_OBJECT, "tag": TAG, "object": {"type": "commit", "sha": SHA}}))
        fake = self.gh / "bin" / "gh"
        fake.write_text(FAKE_GH)
        fake.chmod(0o755)
        self.output = self.tmp / "github_output"
        self.output.write_text("caller's\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, *args, **env):
        full = dict(os.environ)
        full.update({
            "PATH": f"{self.gh / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "FAKE_GH_DIR": str(self.gh),
            "FAKE_REPO": REPO,
            "GH_TOKEN": "unused",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_OUTPUT": str(self.output),
            "TAG": TAG,
            "GITHUB_SHA": SHA,
        })
        for k, v in env.items():
            if v is None:
                full.pop(k, None)
            else:
                full[k] = v
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, env=full, check=False)

    def calls(self):
        log = self.gh / "calls"
        return log.read_text().splitlines() if log.exists() else []

    def assert_no_delete(self):
        self.assertFalse([c for c in self.calls() if "DELETE" in c], "a ref or release was deleted")


class PublishTest(Base):
    def ref(self, tag=TAG):
        path = self.gh / "refs" / tag
        return json.loads(path.read_text()) if path.exists() else None

    def set_ref(self, kind, sha, tag=TAG):
        (self.gh / "refs" / tag).write_text(json.dumps({"type": kind, "sha": sha}))

    def publish(self, *args, **env):
        out = self.run_script("publish", *(args or (ID,)), **env)
        self.assert_no_delete()
        return out

    def published(self):
        return [c for c in self.calls() if c.startswith("api -X PATCH")]

    def assert_stops_before_publishing(self, out, says):
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn(says, out.stderr)
        self.assertEqual(self.published(), [], "the release was published after a failed claim")

    def test_claims_the_tag_publishes_the_draft_by_id_and_checks_the_exact_ref(self):
        out = self.publish()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.ref(), {"type": "commit", "sha": SHA})
        self.assertEqual([c.split(" -f")[0].split(" -F")[0] for c in self.calls()], [
            f"api -X POST repos/{REPO}/git/refs",
            f"api -X PATCH repos/{REPO}/releases/{ID}",
            f"api repos/{REPO}/git/ref/tags/{TAG}",
        ])
        self.assertIn(f"-f ref=refs/tags/{TAG} -f sha={SHA}", self.calls()[0])
        self.assertEqual(self.output.read_text(), "caller's\n")

    def test_a_tag_made_at_the_same_commit_stops_the_run(self):
        self.set_ref("commit", SHA)
        out = self.publish()
        self.assert_stops_before_publishing(out, "is a lightweight tag on this run's commit")
        self.assertIn(f"release {ID} is still a draft", out.stderr)
        self.assertIn("never delete a tag at this run's commit", out.stderr)
        self.assertEqual(self.ref(), {"type": "commit", "sha": SHA})

    def test_a_tag_made_at_another_commit_or_annotated_stops_the_run(self):
        for kind, sha in (("commit", OTHER), ("tag", TAG_OBJECT)):
            with self.subTest(kind=kind, sha=sha):
                (self.gh / "calls").unlink(missing_ok=True)
                self.set_ref(kind, sha)
                out = self.publish()
                self.assert_stops_before_publishing(out, f"names {kind} {sha}, not this run's commit")
                self.assertEqual(self.ref(), {"type": kind, "sha": sha})

    def test_a_claim_that_succeeds_but_loses_its_response_stops_and_keeps_the_tag(self):
        (self.gh / "claim-lost").write_text("")
        out = self.publish()
        self.assert_stops_before_publishing(out, "this run's own claim whose response was lost")
        self.assertEqual(self.ref(), {"type": "commit", "sha": SHA}, "the claimed tag is gone")

    def test_a_failed_claim_that_created_nothing_stops_the_run(self):
        (self.gh / "claim-fails").write_text("")
        out = self.publish()
        self.assert_stops_before_publishing(out, "does not exist or cannot be read")
        self.assertIsNone(self.ref())

    def test_a_claim_response_other_than_the_ref_stops_the_run(self):
        responses = {
            "another commit": json.dumps({"ref": f"refs/tags/{TAG}", "object": {"type": "commit", "sha": OTHER}}),
            "annotated": json.dumps({"ref": f"refs/tags/{TAG}", "object": {"type": "tag", "sha": TAG_OBJECT}}),
            "another ref": json.dumps({"ref": "refs/tags/seed-2026.11.23", "object": {"type": "commit", "sha": SHA}}),
            "an array": json.dumps([{"ref": f"refs/tags/{TAG}", "object": {"type": "commit", "sha": SHA}}]),
            "malformed": '{"ref": ',
            "empty": "",
            # A stream whose last object is the expected ref: the whole response must be one object.
            "a contradictory stream": json.dumps({"ref": "refs/tags/seed-x", "object": {"type": "commit", "sha": OTHER}})
            + "\n" + json.dumps({"ref": f"refs/tags/{TAG}", "object": {"type": "commit", "sha": SHA}}),
            "the ref twice": "\n".join(
                [json.dumps({"ref": f"refs/tags/{TAG}", "object": {"type": "commit", "sha": SHA}})] * 2),
        }
        for what, response in responses.items():
            with self.subTest(response=what):
                (self.gh / "calls").unlink(missing_ok=True)
                (self.gh / "refs" / TAG).unlink(missing_ok=True)
                (self.gh / "claim-response").write_text(response)
                out = self.publish()
                self.assert_stops_before_publishing(out, "answered something other than that ref")

    def test_a_failed_or_wrong_publish_fails_with_the_tag_claimed(self):
        cases = (("patch-fails", "", f"cannot publish release {ID} after claiming {TAG}"),
                 ("patch-response", json.dumps({"id": int(ID), "draft": True, "tag_name": TAG}), "is not the published"),
                 ("patch-response", json.dumps({"id": 1, "draft": False, "tag_name": TAG}), "is not the published"),
                 ("patch-response", json.dumps({"id": int(ID), "draft": False, "tag_name": "seed-x"}),
                  "is not the published"),
                 ("patch-response", json.dumps({"id": int(ID), "draft": True, "tag_name": TAG}) + "\n"
                  + json.dumps({"id": int(ID), "draft": False, "tag_name": TAG}), "is not the published"))
        for flag, content, says in cases:
            with self.subTest(flag=flag, content=content):
                (self.gh / "refs" / TAG).unlink(missing_ok=True)
                (self.gh / flag).write_text(content)
                try:
                    out = self.publish()
                    self.assertEqual(out.returncode, 1, out.stdout)
                    self.assertIn(says, out.stderr)
                    self.assertEqual(self.ref(), {"type": "commit", "sha": SHA})
                finally:
                    (self.gh / flag).unlink()

    def test_the_final_check_requires_a_lightweight_tag_on_this_run_s_commit_unpeeled(self):
        # An annotated tag whose object points at this run's commit, as GitHub serves it: peeling it would pass, so the
        # check must fail without ever reading the tag object.
        for kind, sha in (("tag", TAG_OBJECT), ("commit", OTHER)):
            with self.subTest(kind=kind, sha=sha):
                (self.gh / "calls").unlink(missing_ok=True)
                (self.gh / "refs" / TAG).unlink(missing_ok=True)
                (self.gh / "swap").write_text(json.dumps({"type": kind, "sha": sha}))
                out = self.publish()
                self.assertEqual(out.returncode, 1, out.stdout)
                self.assertIn(f"names {kind} {sha}, not this run's commit after publishing release {ID}", out.stderr)
                self.assertFalse([c for c in self.calls() if "/git/tags/" in c], "the tag object was read (peeled)")
        (self.gh / "swap").unlink()
        # A stream whose last object is the expected ref.
        (self.gh / "refs" / TAG).unlink()
        (self.gh / "ref-response").write_text(
            json.dumps({"ref": f"refs/tags/{TAG}", "object": {"type": "commit", "sha": OTHER}}) + "\n"
            + json.dumps({"ref": f"refs/tags/{TAG}", "object": {"type": "commit", "sha": SHA}}))
        out = self.publish()
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn(f"after publishing release {ID}", out.stderr)
        (self.gh / "ref-response").unlink()
        (self.gh / "refs" / TAG).unlink()
        (self.gh / "ref-read-fails").write_text("")
        out = self.publish()
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn(f"cannot read {TAG} after publishing release {ID}", out.stderr)

    def test_bad_inputs_fail_before_any_call(self):
        for args, env, says in ((("12x",), {}, "not a release id"),
                                ((ID,), {"GITHUB_SHA": "abc"}, "GITHUB_SHA is not a commit"),
                                ((ID,), {"TAG": None}, "TAG"),
                                ((ID,), {"GITHUB_SHA": None}, "GITHUB_SHA")):
            with self.subTest(args=args, env=env):
                out = self.publish(*args, **env)
                self.assertNotEqual(out.returncode, 0)
                self.assertIn(says, out.stderr)
                self.assertEqual(self.calls(), [])
        out = self.run_script("publish")
        self.assertEqual(out.returncode, 2)


class FloorTest(Base):
    DIGEST = "c" * 64

    def setUp(self):
        super().setUp()
        self.resolver = self.tmp / "resolver.sh"
        self.resolver.write_text(RESOLVER)

    def floor(self, lines, expected_tag="seed-2026.11.23", expected_sha=DIGEST, resolver_exit=0, **env):
        env = {"EXPECTED_TAG": expected_tag, "EXPECTED_SHA256": expected_sha, "FAKE_LINES": lines,
               "FAKE_EXIT": str(resolver_exit), **env}
        return self.run_script("floor", "floor-tag", "floor-sha256", "--", "bash", str(self.resolver), **env)

    def assert_refused(self, out, says):
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn(says, out.stderr)

    def test_an_unchanged_floor_passes(self):
        out = self.floor(f"floor-tag=seed-2026.11.23\nfloor-sha256={self.DIGEST}\n")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("the floor is still seed-2026.11.23", out.stdout)
        self.assertEqual(self.output.read_text(), "caller's\n", "the resolver wrote to the caller's GITHUB_OUTPUT")

    def test_no_floor_on_either_side_passes(self):
        out = self.floor("floor-tag=\nfloor-sha256=\n", expected_tag="", expected_sha="")
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_a_changed_tag_alone_fails(self):
        out = self.floor(f"floor-tag=seed-2026.11.27\nfloor-sha256={self.DIGEST}\n")
        self.assert_refused(out, "the floor is now seed-2026.11.27")

    def test_a_changed_digest_alone_fails(self):
        out = self.floor(f"floor-tag=seed-2026.11.23\nfloor-sha256={'d' * 64}\n")
        self.assert_refused(out, f"the floor is now seed-2026.11.23 ({'d' * 64}), not the seed-2026.11.23")

    def test_a_floor_that_appeared_or_vanished_fails(self):
        out = self.floor(f"floor-tag=seed-2026.11.23\nfloor-sha256={self.DIGEST}\n", expected_tag="", expected_sha="")
        self.assert_refused(out, "without a 64-hex digest")
        out = self.floor("floor-tag=\nfloor-sha256=\n")
        self.assert_refused(out, "without a 64-hex digest")

    def test_a_missing_or_malformed_digest_on_either_side_fails(self):
        for got, expected in (("", ""), ("", self.DIGEST), (self.DIGEST, ""), (self.DIGEST.upper(), self.DIGEST.upper()),
                              ("c" * 63, "c" * 63), (self.DIGEST, "c" * 65)):
            with self.subTest(got=got, expected=expected):
                out = self.floor(f"floor-tag=seed-2026.11.23\nfloor-sha256={got}\n", expected_sha=expected)
                self.assert_refused(out, "without a 64-hex digest")

    def test_a_resolver_that_fails_or_writes_no_single_line_fails(self):
        out = self.floor(f"floor-tag=seed-2026.11.23\nfloor-sha256={self.DIGEST}\n", resolver_exit=1)
        self.assert_refused(out, "the floor resolver failed")
        for lines, says in ((f"floor-sha256={self.DIGEST}\n", "no single floor-tag"),
                            ("floor-tag=seed-2026.11.23\n", "no single floor-sha256"),
                            (f"floor-tag=seed-2026.11.23\nfloor-tag=seed-2026.11.23\nfloor-sha256={self.DIGEST}\n",
                             "no single floor-tag")):
            with self.subTest(lines=lines):
                self.assert_refused(self.floor(lines), says)

    def test_the_expected_floor_must_be_set(self):
        lines = f"floor-tag=seed-2026.11.23\nfloor-sha256={self.DIGEST}\n"
        for name in ("EXPECTED_TAG", "EXPECTED_SHA256"):
            with self.subTest(unset=name):
                out = self.floor(lines, **{name: None})
                self.assertNotEqual(out.returncode, 0)
                self.assertIn(name, out.stderr)

    def test_usage(self):
        self.assertEqual(self.run_script("floor", "a", "b", "c").returncode, 2)
        self.assertEqual(self.run_script("other").returncode, 2)


class WorkflowTest(unittest.TestCase):
    """Where release-seed.yml calls the gates: each publish job checks the floor before it signs, and publishes only
    through release_publish.sh publish, after the read-back."""

    def job(self, name):
        text = WORKFLOW.read_text()
        start = text.index(f"\n  {name}:\n")
        nxt = re.search(r"\n  [a-z-]+:\n", text[start + 1:])
        return text[start:start + 1 + nxt.start()] if nxt else text[start:]

    def test_each_publish_job_runs_the_gates_in_order(self):
        for job, script, keys in (("publish", "seed_floor.sh --resolve", "floor-tag floor-sha256"),
                                  ("denylist-publish", "denylist_previous.sh", "previous-tag previous-sha256")):
            with self.subTest(job=job):
                text = self.job(job)
                self.assertIn(f".github/scripts/{script.split()[0]}\n            .github/scripts/release_publish.sh",
                              text, "the sparse checkout lacks a script")
                floor = text.index(f"release_publish.sh floor {keys} --")
                self.assertLess(floor, text.index(script, floor))
                self.assertLess(floor, text.index("uses: actions/attest@"), "the floor is checked after signing")
                publish = text.index('release_publish.sh publish "${ID:?}"')
                self.assertLess(text.index("- name: the draft's assets are"), publish)
                self.assertEqual(text.count("release_publish.sh publish"), 1)
                # The claim and the publication happen only in the script.
                for inline in ("draft=false", "git/refs", "git/ref/"):
                    self.assertNotIn(inline, text)


if __name__ == "__main__":
    unittest.main()
