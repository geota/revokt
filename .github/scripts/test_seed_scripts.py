# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests of the seed job's scripts (release-seed.yml): seed_predicate.sh, seed_floor.sh and seed_verify.sh.

The jars are built here with zipfile in the seed jar's layout; `gh` is a fake on PATH that serves canned releases,
tags, assets (by release id and asset id) and verified attestations from a directory, and fails unless called with the
signer workflow, source ref and source digest the floor check must pass: the commit each jar was attested from is the
attestation's, so a jar under a tag at another commit does not verify. SEED_VERIFY is a fake that prints the jar's records.json <ts> unless told otherwise, and
seed_verify.sh runs over a fake gradlew. Nothing reaches the network and no Gradle runs.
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
PREDICATE = HERE / "seed_predicate.sh"
FLOOR = HERE / "seed_floor.sh"
VERIFY = HERE / "seed_verify.sh"
REPO = "geota/revokt"
SIGNER = f"{REPO}/.github/workflows/release-seed.yml"
PREDICATE_TYPE = "https://github.com/geota/revokt/blob/main/docs/attestation/seed-v1.md"
PREDICATE_TYPE_V2 = "https://github.com/geota/revokt/blob/main/docs/attestation/seed-v2.md"

FAKE_GH = r"""#!/usr/bin/env bash
# A fake gh for test_seed_scripts.py: serves $FAKE_GH_DIR.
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
    [ ! -e "$d/unattested/$(basename "$file")" ] || exit 1
    if [[ $args == *" --predicate-type "* ]]; then
      # The jar is attested under the predicate type its .type file names (seed-v1 when there is none).
      want=$FAKE_PREDICATE_TYPE
      [ ! -f "$d/verified/$(basename "$file").type" ] || want=$(cat "$d/verified/$(basename "$file").type")
      [[ $args == *" --format json "* ]] || exit 3
      [[ $args == *" --predicate-type $want "* ]] || exit 1
      [ ! -e "$d/seed-attest-fails" ] || exit 1
      cat "$d/verified/$(basename "$file").json"
    fi ;;
  *) echo "fake gh: unexpected $*" >&2; exit 3 ;;
esac
"""

FAKE_SHA256SUM = r"""#!/usr/bin/env bash
# A fake sha256sum for test_seed_scripts.py: the real one ($REAL_SHA256SUM) on standard input; on a file it fails when
# $FAKE_GH_DIR/sha-fails exists and prints a short digest when $FAKE_GH_DIR/sha-short exists.
set -euo pipefail
d=${FAKE_GH_DIR:?}
if [ $# -gt 0 ] && [ -e "$d/sha-fails" ]; then echo "read error" >&2; exit 1; fi
if [ $# -gt 0 ] && [ -e "$d/sha-short" ]; then echo "abc  ${!#}"; exit 0; fi
exec "${REAL_SHA256SUM:?}" "$@"
"""

FAKE_VERIFY = r"""#!/usr/bin/env bash
# A fake SEED_VERIFY for test_seed_scripts.py: logs each call to $FAKE_VERIFY_DIR/calls, then fails, prints the
# file $FAKE_VERIFY_DIR/prints, or prints the jar's records.json <ts>, then its onecrl/records.json <ts> if it has one.
set -euo pipefail
d=${FAKE_VERIFY_DIR:?}
[ $# -eq 2 ] || exit 3
echo "$1 $(basename "$2")" >>"$d/calls"
[ ! -e "$d/fails" ] || { echo "not verified" >&2; exit 1; }
if [ -f "$d/prints" ]; then cat "$d/prints"; exit 0; fi
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT
unzip -p "$2" "revokt/seed-$1.zip" >|"$tmp"
unzip -p "$tmp" records.json | jq -r .last_modified
if unzip -Z1 "$tmp" | grep -xF onecrl/records.json >/dev/null; then unzip -p "$tmp" onecrl/records.json | jq -r .last_modified; fi
"""

FAKE_GRADLEW = r"""#!/usr/bin/env bash
# A fake gradlew for test_seed_scripts.py: logs its arguments, fails when GH_TOKEN or GITHUB_TOKEN reaches it, prints
# Gradle-like noise, and writes $FAKE_TS (when set) to the -Prevokt.seedTimestampOut file; fails when $FAKE_GRADLE_FAILS
# is set.
set -euo pipefail
printf '%s\n' "$@" >|"${FAKE_GRADLE_LOG:?}"
if [ -n "${GH_TOKEN+x}" ] || [ -n "${GITHUB_TOKEN+x}" ]; then echo "a token reached Gradle" >&2; exit 4; fi
echo "BUILD SUCCESSFUL in 1s"
[ -z "${FAKE_GRADLE_FAILS:-}" ] || exit 1
for a in "$@"; do
  case $a in -Prevokt.seedTimestampOut=*) out=${a#-Prevokt.seedTimestampOut=} ;; esac
done
[ -z "${FAKE_TS+x}" ] || printf '%b' "$FAKE_TS" >|"$out"
"""


def commit(version):
    """The commit a release of [version] was built at, 40 hex."""
    return hashlib.sha1(version.encode()).hexdigest()


def seed_zip(channel, ts, attachments, header_ts=None, header_channel=None, hash_override=None, extra_records=(),
             size_override=None, onecrl_ts=None, seed_format=None, onecrl_raw=None):
    """A seed archive: seed.json, records.json and attachments/<f> for each (record id, filename, bytes); with
    [onecrl_ts], seedFormat 2 with the OneCRL part's three entries after index.bin, its records.json [onecrl_raw] when
    given."""
    records = []
    for rid, name, data in attachments:
        digest = hash_override.get(name) if hash_override else None
        records.append({
            "attachment": {"filename": name, "hash": digest or hashlib.sha256(data).hexdigest(),
                           "size": (size_override or {}).get(name, len(data))},
            "channel": channel,
            "id": rid,
        })
    records.extend(extra_records)
    header = {
        "seedFormat": seed_format or (1 if onecrl_ts is None else 2),
        "channel": (header_channel or channel).upper(),
        "dataset": "CRLITE",
        "filterFormat": "V3",
        "recordsLastModified": header_ts if header_ts is not None else ts,
        "engineFloor": 1,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo("seed.json"), json.dumps(header, separators=(",", ":")))
        z.writestr("records.json", json.dumps({"data": records, "last_modified": str(ts)}, separators=(",", ":")))
        z.writestr("signature", "sig")
        z.writestr("x5u.pem", "pem")
        z.writestr("index.bin", b"\0")
        if onecrl_ts is not None:
            z.writestr("onecrl/records.json",
                       onecrl_raw if onecrl_raw is not None else
                       json.dumps({"data": [{"id": "o1"}], "last_modified": str(onecrl_ts)}, separators=(",", ":")))
            z.writestr("onecrl/signature", "sig")
            z.writestr("onecrl/x5u.pem", "pem")
        for _, name, data in attachments:
            z.writestr("attachments/" + name, data)
    return buf.getvalue()


def seed_jar(path, channel, archive):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
        z.writestr(f"revokt/seed-{channel}.zip", archive)
        z.writestr("META-INF/LICENSE-DATA", "No copyright claimed; contains Mozilla Remote Settings data\n")


def default_attachments(channel):
    return [
        ("id-full", f"20261017-1-{channel}.filter", b"full filter " + channel.encode()),
        ("id-delta", f"20261021-1-{channel}.filter.delta", b"delta " + channel.encode()),
    ]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_script(self, *args, env=None, drop=()):
        full = dict(os.environ)
        full.update({k: v for k, v in (env or {}).items() if v is not None})
        for name in drop:
            full.pop(name, None)
        return subprocess.run(["bash", *map(str, args)], capture_output=True, text=True, env=full, check=False)


class PredicateTest(Base):
    def jar(self, channel="compat", **kw):
        path = self.tmp / f"revokt-seed-{channel}-2026.11.30.jar"
        archive = seed_zip(channel, 1792587631204, kw.pop("attachments", default_attachments(channel)), **kw)
        seed_jar(path, channel, archive)
        return path, archive

    def predicate(self, jar, channel="compat"):
        env = {"JDK_RUNTIME_VERSION": "21.0.13.1+2-LTS", "JDK_ARCHIVE": "jdk.tar.gz", "JDK_ARCHIVE_SHA256": "ab" * 32,
               "ImageOS": "ubuntu24", "ImageVersion": "20261116.1"}
        return self.run_script(PREDICATE, "predicate", jar, channel, "2026.11.30", env=env)

    def test_predicate_lists_the_placed_records_in_archive_order(self):
        jar, archive = self.jar()
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 0, out.stderr)
        p = json.loads(out.stdout)
        self.assertEqual(p["channel"], "compat")
        self.assertEqual(p["version"], "2026.11.30")
        self.assertEqual(p["seedFormat"], 1)
        self.assertEqual(p["recordsLastModified"], 1792587631204)
        self.assertEqual(p["archive"], {"name": "revokt/seed-compat.zip", "sha256": hashlib.sha256(archive).hexdigest()})
        self.assertEqual([r["id"] for r in p["records"]], ["id-full", "id-delta"])
        data = default_attachments("compat")[0][2]
        self.assertEqual(p["records"][0], {"id": "id-full", "filename": "20261017-1-compat.filter", "size": len(data),
                                           "sha256": hashlib.sha256(data).hexdigest()})
        self.assertEqual(p["jdk"], {"vendor": "Eclipse Adoptium", "runtimeVersion": "21.0.13.1+2-LTS",
                                    "archive": "jdk.tar.gz", "archiveSha256": "ab" * 32})
        self.assertEqual(p["runner"], {"imageOs": "ubuntu24", "imageVersion": "20261116.1"})

    def test_a_seed_format_2_predicate_carries_the_onecrl_timestamp(self):
        # (oc5): attested under seed predicate version 2 with onecrl.recordsLastModified.
        jar, _ = self.jar(onecrl_ts=1792584031204)
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 0, out.stderr)
        p = json.loads(out.stdout)
        self.assertEqual(p["seedFormat"], 2)
        self.assertEqual(p["onecrl"], {"recordsLastModified": 1792584031204})
        self.assertEqual(list(p)[:5], ["channel", "version", "seedFormat", "recordsLastModified", "onecrl"])
        v1, _ = self.jar()
        self.assertNotIn("onecrl", json.loads(self.predicate(v1).stdout))

    def test_onecrl_ts_and_format_read_the_onecrl_part(self):
        jar, _ = self.jar(onecrl_ts=1792584031204)
        for mode, printed in (("onecrl-ts", "1792584031204\n"), ("format", "2\n"), ("ts", "1792587631204\n")):
            out = self.run_script(PREDICATE, mode, jar, "compat", "2026.11.30")
            self.assertEqual((out.returncode, out.stdout), (0, printed), out.stderr)
        v1, _ = self.jar()
        self.assertEqual(self.run_script(PREDICATE, "format", v1, "compat", "2026.11.30").stdout, "1\n")
        out = self.run_script(PREDICATE, "onecrl-ts", v1, "compat", "2026.11.30")
        self.assertEqual(out.returncode, 1)
        self.assertIn("carries no OneCRL part", out.stderr)

    def test_refuses_a_format_whose_onecrl_part_is_missing_or_extra(self):
        for kw, says in (({"onecrl_ts": 5, "seed_format": 1}, "seedFormat 1 holds onecrl/records.json"),
                         ({"seed_format": 2}, "seedFormat 2 holds no onecrl/records.json"),
                         ({"seed_format": 3}, "seedFormat 3 is neither 1 nor 2")):
            with self.subTest(kw=kw):
                jar, _ = self.jar(**kw)
                for mode in ("ts", "predicate"):
                    out = self.run_script(PREDICATE, mode, jar, "compat", "2026.11.30") if mode == "ts" else self.predicate(jar)
                    self.assertEqual(out.returncode, 1, out.stdout)
                    self.assertIn(says, out.stderr)

    def test_an_empty_or_unparsable_onecrl_records_json_is_no_timestamp(self):
        for raw in ("", "  \n", '{"last_modified":"1"}{"last_modified":"2"}', '[]', '{"last_modified":1}',
                    '{"last_modified":"5\\n"}'):
            with self.subTest(raw=raw):
                jar, _ = self.jar(onecrl_ts=5, onecrl_raw=raw)
                for mode in ("onecrl-ts", "predicate"):
                    out = (self.run_script(PREDICATE, mode, jar, "compat", "2026.11.30") if mode == "onecrl-ts"
                           else self.predicate(jar))
                    self.assertEqual(out.returncode, 1, out.stdout)
                    self.assertIn("onecrl/records.json has no signed last_modified", out.stderr)

    def test_ts_prints_the_signed_timestamp(self):
        jar, _ = self.jar()
        out = self.run_script(PREDICATE, "ts", jar, "compat", "2026.11.30")
        self.assertEqual((out.returncode, out.stdout), (0, "1792587631204\n"), out.stderr)

    def test_refuses_an_attachment_that_is_not_its_signed_hash(self):
        jar, _ = self.jar(hash_override={"20261017-1-compat.filter": "00" * 32})
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not its signed record's size and SHA-256", out.stderr)

    def test_refuses_an_attachment_that_is_not_its_signed_size(self):
        jar, _ = self.jar(size_override={"20261017-1-compat.filter": 1})
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not its signed record's size and SHA-256", out.stderr)

    def test_refuses_a_header_timestamp_other_than_the_signed_one(self):
        jar, _ = self.jar(header_ts=1792587631205)
        out = self.run_script(PREDICATE, "ts", jar, "compat", "2026.11.30")
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not records.json's last_modified", out.stderr)

    def test_refuses_another_channel(self):
        jar, _ = self.jar(header_channel="default")
        out = self.run_script(PREDICATE, "ts", jar, "compat", "2026.11.30")
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not a compat header", out.stderr)
        out = self.run_script(PREDICATE, "ts", jar, "default", "2026.11.30")
        self.assertEqual(out.returncode, 1)
        self.assertIn("holds no revokt/seed-default.zip", out.stderr)

    def test_refuses_an_attachment_no_signed_record_names(self):
        other = {"attachment": {"filename": "a.filter", "hash": hashlib.sha256(b"x").hexdigest(), "size": 1},
                 "id": "id-other"}
        jar, _ = self.jar(attachments=[("id-full", "a.filter", b"x")], extra_records=[other])
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 1)
        self.assertIn("not exactly one signed record names a.filter", out.stderr)

    def test_refuses_an_unexpected_entry_name(self):
        jar, _ = self.jar(attachments=[("id-full", "a[1].filter", b"x")])
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 1)
        self.assertIn("unexpected entry name", out.stderr)

    def test_refuses_an_archive_with_no_attachment(self):
        jar, _ = self.jar(attachments=[])
        out = self.predicate(jar)
        self.assertEqual(out.returncode, 1)
        self.assertIn("places no attachment", out.stderr)

    def test_predicate_needs_the_jdk_facts(self):
        jar, _ = self.jar()
        env = {k: v for k, v in os.environ.items() if not k.startswith("JDK_")}
        out = subprocess.run(["bash", str(PREDICATE), "predicate", str(jar), "compat", "2026.11.30"],
                             capture_output=True, text=True, env=env, check=False)
        self.assertNotEqual(out.returncode, 0)


class FloorTest(Base):
    NEW = "2026.11.30"
    PREV = "2026.11.23"

    def setUp(self):
        super().setUp()
        self.gh = self.tmp / "gh"
        (self.gh / "bin").mkdir(parents=True)
        fake = self.gh / "bin" / "gh"
        fake.write_text(FAKE_GH)
        fake.chmod(0o755)
        sha = self.gh / "bin" / "sha256sum"
        sha.write_text(FAKE_SHA256SUM)
        sha.chmod(0o755)
        self.new = self.tmp / "new"
        self.new.mkdir()
        self.output = self.tmp / "github_output"
        self.output.write_text("")
        self.ids = {}
        self.refs = {}
        self.releases([])
        self.verify = self.tmp / "verify"
        self.verify.mkdir()
        (self.verify / "seed_verify.sh").write_text(FAKE_VERIFY)

    def releases(self, *pages):
        """The release listing, one JSON array per page, as gh api --paginate prints it; a release made with
        prev_release gets its id."""
        pages = [[{"id": self.ids.get(r["tag_name"], 999), **r} for r in page] for page in (pages or ([],))]
        (self.gh / "releases.json").write_text("\n".join(json.dumps(page) for page in pages))

    def tag(self, tag, sha, kind="commit"):
        self.refs[tag] = {"ref": f"refs/tags/{tag}", "object": {"type": kind, "sha": sha}}
        (self.gh / "refs.json").write_text(json.dumps(list(self.refs.values())))

    def new_jars(self, ts, onecrl_ts=None):
        for ch in ("compat", "default"):
            seed_jar(self.new / f"revokt-seed-{ch}-{self.NEW}.jar", ch,
                     seed_zip(ch, ts, default_attachments(ch), onecrl_ts=onecrl_ts))

    def prev_release(self, ts, attested_ts=None, skip=(), version=None, predicates=None, attested=True,
                     onecrl_ts=None, attested_type=None, tagged=True, rid=None):
        """A release with both channels' jars (but those in [skip]), by id; when [tagged], its tag at the commit the
        jars' attestations name (a draft has no tag). [rid] gives a release that is not the tag's listed one its id."""
        version = version or self.PREV
        tag = f"seed-{version}"
        if rid is None:
            rid = self.ids.setdefault(tag, 100 + len(self.ids))
        (self.gh / "releases").mkdir(exist_ok=True)
        (self.gh / "blobs").mkdir(exist_ok=True)
        (self.gh / "verified").mkdir(exist_ok=True)
        listed = [{"id": 10 * rid, "name": f"revokt-seed-{version}.intoto.jsonl"}]
        (self.gh / "blobs" / str(10 * rid)).write_text("{}")
        if tagged:
            self.tag(tag, commit(version))
        for i, ch in enumerate(("compat", "default"), 1):
            if ch in skip:
                continue
            name = f"revokt-seed-{ch}-{version}.jar"
            seed_jar(self.gh / "blobs" / str(10 * rid + i), ch,
                     seed_zip(ch, ts, default_attachments(ch), onecrl_ts=onecrl_ts))
            listed.append({"id": 10 * rid + i, "name": name})
            (self.gh / "verified" / f"{name}.commit").write_text(commit(version))
            (self.gh / "verified" / f"{name}.type").write_text(
                attested_type or (PREDICATE_TYPE if onecrl_ts is None else PREDICATE_TYPE_V2))
            if not attested:
                (self.gh / "unattested").mkdir(exist_ok=True)
                (self.gh / "unattested" / name).write_text("")
            predicate = {"channel": ch, "version": version, "seedFormat": 1 if onecrl_ts is None else 2,
                         "recordsLastModified": attested_ts if attested_ts is not None else ts}
            if onecrl_ts is not None:
                predicate["onecrl"] = {"recordsLastModified": onecrl_ts}
            stated = predicates(ch, version, predicate) if predicates else [predicate]
            (self.gh / "verified" / f"{name}.json").write_text(
                json.dumps([{"verificationResult": {"statement": {"predicate": q}}} for q in stated]))
        (self.gh / "releases" / f"{rid}.json").write_text(json.dumps(listed))
        return tag

    def floor(self, resolve=False, **overrides):
        env = {
            "PATH": f"{self.gh / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "FAKE_GH_DIR": str(self.gh),
            "REAL_SHA256SUM": shutil.which("sha256sum"),
            "FAKE_REPO": REPO,
            "FAKE_SIGNER": SIGNER,
            "FAKE_PREDICATE_TYPE": PREDICATE_TYPE,
            "GH_TOKEN": "unused",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_OUTPUT": str(self.output),
            "PREDICATE_TYPE_V1": PREDICATE_TYPE,
            "PREDICATE_TYPE_V2": PREDICATE_TYPE_V2,
            "SIGNER_WORKFLOW": SIGNER,
            "SEED_VERIFY": str(self.verify / "seed_verify.sh"),
            "FAKE_VERIFY_DIR": str(self.verify),
        }
        env.update(overrides)
        args = ("--resolve", self.NEW) if resolve else (self.NEW, self.new)
        return self.run_script(FLOOR, *args, env=env, drop=[k for k, v in overrides.items() if v is None])

    def verified(self):
        calls = self.verify / "calls"
        return calls.read_text().splitlines() if calls.exists() else []

    def published(self):
        """The publish decision written, "" when none."""
        return "".join(line + "\n" for line in self.output.read_text().splitlines() if line.startswith("publish="))

    def outputs(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def floor_sha(self, version=None):
        """floor-sha256 of the release of [version]: the SHA-256 of `sha256sum`'s lines for its two jars."""
        version = version or self.PREV
        rid = self.ids[f"seed-{version}"]
        lines = "".join(
            f"{hashlib.sha256((self.gh / 'blobs' / str(10 * rid + i)).read_bytes()).hexdigest()}  "
            f"revokt-seed-{ch}-{version}.jar\n" for i, ch in enumerate(("compat", "default"), 1))
        return hashlib.sha256(lines.encode()).hexdigest()

    def downloads(self):
        log = self.gh / "downloads"
        return log.read_text().split() if log.exists() else []

    def test_first_release_has_no_floor(self):
        self.new_jars(2000)
        self.releases([{"tag_name": "v0.2.0", "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("no earlier seed release or tag", out.stdout)
        self.assertEqual(self.published(), "publish=true\n")
        self.assertEqual(self.verified(), [], "nothing to re-verify without a previous release")

    def test_newer_seed_publishes(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.published(), "publish=true\n")
        self.assertEqual(self.verified(), [f"compat revokt-seed-compat-{self.PREV}.jar",
                                           f"default revokt-seed-default-{self.PREV}.jar"])

    def test_equal_seed_skips_publishing(self):
        self.new_jars(1000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("nothing new to publish", out.stdout)
        self.assertEqual(self.published(), "publish=false\n")

    def test_older_seed_fails(self):
        self.new_jars(999)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("refusing an older seed", out.stderr)
        self.assertEqual(self.published(), "")

    def test_the_highest_published_seed_release_is_the_floor(self):
        self.new_jars(1500)
        older = self.prev_release(2000, version="2026.11.16")
        newest = self.prev_release(1000)
        oldest = self.prev_release(3000, version="2026.11.09")
        draft = self.prev_release(9000, version="2026.11.29", tagged=False)
        # Out of order across two pages: the newest on the second, ahead of an older one, so neither a resolver that
        # reads the first page alone nor one that takes the last entry without sorting finds it; and a draft.
        self.releases([{"tag_name": oldest, "draft": False}, {"tag_name": draft, "draft": True},
                       {"tag_name": "v0.2.0", "draft": False}],
                      [{"tag_name": newest, "draft": False}, {"tag_name": older, "draft": False},
                       {"tag_name": "seed-latest", "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs(), {"publish": "true", "floor-tag": newest, "floor-sha256": self.floor_sha()})
        rid = self.ids[newest]
        self.assertEqual(self.downloads(), [str(10 * rid + 1), str(10 * rid + 2)])

    def test_the_floor_is_written_with_the_decision_and_none_for_the_first_release(self):
        self.new_jars(1000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs(), {"publish": "false", "floor-tag": f"seed-{self.PREV}",
                                          "floor-sha256": self.floor_sha()})
        self.output.write_text("")
        self.refs.clear()
        (self.gh / "refs.json").unlink()
        self.releases([])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs(), {"publish": "true", "floor-tag": "", "floor-sha256": ""})

    # The publish job's recheck (--resolve): the same floor, by its tag and jars' digest, with nothing verified again.

    def test_resolve_writes_the_floor_the_full_check_wrote(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        full = self.outputs()
        self.output.write_text("")
        out = self.floor(resolve=True, PREDICATE_TYPE_V1=None, PREDICATE_TYPE_V2=None, SIGNER_WORKFLOW=None,
                         SEED_VERIFY=None, FAKE_VERIFY_DIR=None)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs(), {"floor-tag": full["floor-tag"], "floor-sha256": full["floor-sha256"]})
        self.assertEqual(len(self.verified()), 2, "--resolve verified the floor again")

    def test_resolve_follows_a_floor_that_moved(self):
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor(resolve=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        before = self.outputs()
        # The same tag, another jar: the digest changes.
        self.output.write_text("")
        self.prev_release(1001)
        out = self.floor(resolve=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs()["floor-tag"], before["floor-tag"])
        self.assertNotEqual(self.outputs()["floor-sha256"], before["floor-sha256"])
        # A newer release: the tag changes.
        self.output.write_text("")
        newer = self.prev_release(1002, version="2026.11.27")
        self.releases([{"tag_name": f"seed-{self.PREV}", "draft": False}, {"tag_name": newer, "draft": False}])
        out = self.floor(resolve=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs(), {"floor-tag": newer, "floor-sha256": self.floor_sha("2026.11.27")})
        # No release or tag: an empty floor.
        self.output.write_text("")
        self.refs.clear()
        (self.gh / "refs.json").unlink()
        self.releases([])
        out = self.floor(resolve=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.outputs(), {"floor-tag": "", "floor-sha256": ""})

    def test_resolve_fails_closed_as_the_full_check_does(self):
        tag = self.prev_release(1000)
        older = self.prev_release(900, version="2026.11.16")
        self.releases([{"tag_name": older, "draft": False}])
        out = self.floor(resolve=True)
        self.assertEqual(out.returncode, 1)
        self.assertIn(f"the newest seed tag {tag} has no published release (the newest published is {older})",
                      out.stderr)
        self.assertEqual(self.output.read_text(), "")

    # The release's commit (#583): the jars must be attested from the commit its tag names.

    def test_an_authentic_jar_under_a_tag_at_another_commit_fails(self):
        # The jars and their attestations are genuine, from the commit of an abandoned run; the tag names another.
        self.new_jars(2000)
        tag = self.prev_release(1000)
        self.releases([{"tag_name": tag, "draft": False}])
        other = commit("another run")
        self.tag(tag, other)
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn(f"has no provenance from {SIGNER} on main at {other}, the commit its tag names", out.stderr)
        self.assertEqual(self.output.read_text(), "")

    def test_a_tag_that_is_not_a_lightweight_tag_on_a_commit_fails(self):
        self.new_jars(2000)
        tag = self.prev_release(1000)
        self.releases([{"tag_name": tag, "draft": False}])
        for kind, sha in (("tag", commit(self.PREV)), ("commit", "abc"), ("commit", commit(self.PREV).upper())):
            for resolve in (False, True):
                with self.subTest(kind=kind, sha=sha, resolve=resolve):
                    self.tag(tag, sha, kind)
                    out = self.floor(resolve=resolve)
                    self.assertEqual(out.returncode, 1)
                    self.assertIn(f"the tag {tag} is not a lightweight tag on a commit", out.stderr)
                    self.assertEqual(self.downloads(), [], "a jar was downloaded")
                    self.assertEqual(self.output.read_text(), "")

    def test_the_jars_are_fetched_by_the_published_release_s_id(self):
        # A draft under the same tag name holds other jars of the same names: never the ones read.
        # Read, the draft's jars would fail: they hold <ts> 500, the attestations 1000.
        self.new_jars(2000)
        self.prev_release(500, tagged=False, rid=900)
        tag = self.prev_release(1000)
        rid = self.ids[tag]
        self.releases([{"id": 900, "tag_name": tag, "draft": True}, {"tag_name": tag, "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.downloads(), [str(10 * rid + 1), str(10 * rid + 2)])

    def test_jars_that_cannot_be_hashed_write_nothing(self):
        for flag, says in (("sha-fails", "cannot hash"), ("sha-short", "is not 64 hex digits")):
            for resolve in (False, True):
                with self.subTest(flag=flag, resolve=resolve):
                    self.new_jars(2000)
                    self.output.write_text("")
                    self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
                    (self.gh / flag).write_text("")
                    try:
                        out = self.floor(resolve=resolve)
                        self.assertEqual(out.returncode, 1, out.stdout)
                        self.assertIn(says, out.stderr)
                        self.assertEqual(self.output.read_text(), "")
                    finally:
                        (self.gh / flag).unlink()

    def test_a_previous_release_without_a_channel_jar_fails_closed(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000, skip=("default",)), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("has no single revokt-seed-default-2026.11.23.jar", out.stderr)

    def test_an_unverifiable_previous_release_fails_closed(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        (self.gh / "attest-fails").write_text("")
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("has no provenance from", out.stderr)

    def test_an_attested_timestamp_other_than_the_jar_s_fails(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000, attested_ts=1001), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("holds <ts> 1000, its attestation 1001", out.stderr)

    def test_an_attestation_for_another_channel_fails(self):
        self.new_jars(2000)
        swap = {"compat": "default", "default": "compat"}
        tag = self.prev_release(1000, predicates=lambda ch, v, p: [dict(p, channel=swap[ch])])
        self.releases([{"tag_name": tag, "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not for compat 2026.11.23", out.stderr)

    def test_an_older_genuine_jar_renamed_to_a_newer_release_fails(self):
        # A genuine 2026.11.16 attestation under a hand-made seed-2026.11.23 release: the version binding refuses it.
        self.new_jars(2000)
        tag = self.prev_release(1000, predicates=lambda ch, v, p: [dict(p, version="2026.11.16")])
        self.releases([{"tag_name": tag, "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not for compat 2026.11.23", out.stderr)

    def test_two_attestations_with_different_timestamps_fail(self):
        self.new_jars(2000)
        tag = self.prev_release(1000, predicates=lambda ch, v, p: [p, dict(p, recordsLastModified=1500)])
        self.releases([{"tag_name": tag, "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("with one <ts>", out.stderr)

    def test_a_failed_seed_attestation_after_provenance_passes_fails(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        (self.gh / "seed-attest-fails").write_text("")
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("has no seed-v1 attestation from", out.stderr)

    # The OneCRL floor (onecrl.md §2, B152): set by a seedFormat 2 release, attested under seed-v2.

    def test_an_older_onecrl_fails_and_an_equal_one_skips(self):
        self.releases([{"tag_name": self.prev_release(1000, onecrl_ts=500), "draft": False}])
        self.new_jars(2000, onecrl_ts=499)
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("refusing an older OneCRL: the compat OneCRL <ts> 499 is older than", out.stderr)
        self.assertEqual(self.published(), "")
        self.new_jars(1000, onecrl_ts=500)
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.published(), "publish=false\n")

    def test_a_newer_onecrl_alone_publishes(self):
        self.releases([{"tag_name": self.prev_release(1000, onecrl_ts=500), "draft": False}])
        self.new_jars(1000, onecrl_ts=501)
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.published(), "publish=true\n")

    def test_a_seed_format_1_release_sets_no_onecrl_floor(self):
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        self.new_jars(1000, onecrl_ts=1)
        out = self.floor()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("which seed-2026.11.23 did not (no OneCRL floor)", out.stdout)
        self.assertEqual(self.published(), "publish=true\n")

    def test_a_new_seed_without_onecrl_after_a_onecrl_floor_fails(self):
        self.releases([{"tag_name": self.prev_release(1000, onecrl_ts=500), "draft": False}])
        self.new_jars(2000)
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("refusing a compat seed without OneCRL", out.stderr)

    def test_a_seed_v2_statement_must_name_the_jars_seed_format(self):
        def wrong(format_):
            def edit(ch, version, predicate):
                q = dict(predicate)
                if format_ is None:
                    del q["seedFormat"]
                else:
                    q["seedFormat"] = format_
                return [q]
            return edit
        for format_ in (None, 1):
            with self.subTest(seedFormat=format_):
                self.releases([{"tag_name": self.prev_release(1000, onecrl_ts=500, predicates=wrong(format_)),
                                "draft": False}])
                self.new_jars(2000, onecrl_ts=500)
                out = self.floor()
                self.assertEqual(out.returncode, 1)
                self.assertIn("attestation is not for compat 2026.11.23 seedFormat 2", out.stderr)

    def test_a_seed_format_2_release_must_be_attested_under_seed_v2(self):
        self.releases([{"tag_name": self.prev_release(1000, onecrl_ts=500, attested_type=PREDICATE_TYPE),
                        "draft": False}])
        self.new_jars(2000, onecrl_ts=500)
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("has no seed-v2 attestation from", out.stderr)

    def test_an_attested_onecrl_timestamp_other_than_the_jar_s_fails(self):
        tag = self.prev_release(1000, onecrl_ts=500,
                                predicates=lambda ch, v, p: [dict(p, onecrl={"recordsLastModified": 501})])
        self.releases([{"tag_name": tag, "draft": False}])
        self.new_jars(2000, onecrl_ts=600)
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("holds OneCRL <ts> 500, its attestation 501", out.stderr)
        tag = self.prev_release(1000, onecrl_ts=500, predicates=lambda ch, v, p: [dict(p, onecrl=None)])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("has no single onecrl.recordsLastModified", out.stderr)

    def test_a_onecrl_part_that_verifies_at_another_timestamp_or_not_at_all_fails(self):
        self.releases([{"tag_name": self.prev_release(1000, onecrl_ts=500), "draft": False}])
        self.new_jars(2000, onecrl_ts=600)
        for printed, says in (("1000\n501\n", "OneCRL part verifies at <ts> 501, its attestation 500"),
                              ("1000\n", "printed no single <ts> per part"),
                              ("1000\n500\n7\n", "printed no single <ts> per part")):
            with self.subTest(printed=printed):
                (self.verify / "prints").write_text(printed)
                out = self.floor()
                self.assertEqual(out.returncode, 1, out.stdout)
                self.assertIn(says, out.stderr)
                self.assertEqual(self.published(), "")

    def test_a_previous_release_whose_content_signature_does_not_verify_fails_closed(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        (self.verify / "fails").write_text("")
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("revokt-seed-compat-2026.11.23.jar does not verify under Mozilla's pins", out.stderr)
        self.assertEqual(self.published(), "")

    def test_a_verification_that_prints_no_single_timestamp_fails_closed(self):
        for printed in ("", "garbage\n", "1000\n1000\n", "10 00\n", "-1000\n", "12345678901234567\n"):
            with self.subTest(printed=printed):
                self.new_jars(2000)
                self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
                (self.verify / "prints").write_text(printed)
                self.output.write_text("")
                out = self.floor()
                self.assertEqual(out.returncode, 1, out.stderr)
                self.assertIn("printed no single <ts>", out.stderr)
                self.assertEqual(self.published(), "")

    def test_a_verified_timestamp_other_than_the_attested_one_fails(self):
        # The attestation and records.json agree on 1000; the content signature verifies another <ts>.
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        (self.verify / "prints").write_text("1001\n")
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("verifies at <ts> 1001, its attestation 1000", out.stderr)
        self.assertEqual(self.published(), "")

    def test_an_older_new_seed_fails_on_the_verified_floor(self):
        self.new_jars(999)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("refusing an older seed", out.stderr)
        self.assertEqual(len(self.verified()), 1, "the floor is verified before it is compared")

    def test_no_seed_verify_fails_closed(self):
        for releases in ([], ["prev"]):
            for verify in (None, "", str(self.tmp / "absent.sh")):
                with self.subTest(releases=releases, verify=verify):
                    self.new_jars(2000)
                    self.releases([{"tag_name": self.prev_release(1000), "draft": False}] if releases else [])
                    self.output.write_text("")
                    out = self.floor(SEED_VERIFY=verify)
                    if verify == str(self.tmp / "absent.sh") and not releases:
                        # A path is set; with no previous release there is nothing to verify (the first release).
                        self.assertEqual(out.returncode, 0, out.stderr)
                        continue
                    self.assertNotEqual(out.returncode, 0)
                    self.assertEqual(self.published(), "")
                    if verify is None or verify == "":
                        self.assertIn("SEED_VERIFY", out.stderr)

    def test_a_failing_release_listing_fails(self):
        self.new_jars(2000)
        (self.gh / "api-fails").write_text("")
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("cannot list the releases", out.stderr)
        self.assertEqual(self.published(), "")

    def test_a_hand_made_higher_dated_prerelease_fails_closed(self):
        self.new_jars(2000)
        genuine = self.prev_release(1000)
        forged = self.prev_release(500, version="2026.11.27", attested=False)
        self.releases([{"tag_name": genuine, "draft": False},
                       {"tag_name": forged, "draft": False, "prerelease": True}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("seed-2026.11.27's revokt-seed-compat-2026.11.27.jar has no provenance", out.stderr)

    def test_seed_tags_without_a_published_seed_release_fail(self):
        self.new_jars(2000)
        self.releases([{"tag_name": "v0.2.0", "draft": False}])
        self.tag(f"seed-{self.PREV}", commit(self.PREV))
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn(f"the newest seed tag seed-{self.PREV} has no published release (the newest published is none)",
                      out.stderr)
        self.assertEqual(self.output.read_text(), "")

    def test_a_newer_orphan_tag_never_lowers_the_floor_to_an_older_release(self):
        self.new_jars(2000)
        older = self.prev_release(1000, version="2026.11.16")
        self.releases([{"tag_name": older, "draft": False}])
        self.tag(f"seed-{self.PREV}", commit(self.PREV))
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn(f"the newest seed tag seed-{self.PREV} has no published release (the newest published is {older})",
                      out.stderr)
        self.assertEqual(self.downloads(), [], "the older release was downloaded")
        self.assertEqual(self.output.read_text(), "")

    def test_a_published_release_without_its_tag_fails(self):
        self.new_jars(2000)
        tag = self.prev_release(1000, tagged=False)
        self.releases([{"tag_name": tag, "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn(f"the seed release {tag} has no tag", out.stderr)

    def test_a_tag_query_failure_fails_and_sets_nothing(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000), "draft": False}])
        (self.gh / "refs-fail").write_text("")
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("cannot list the seed tags", out.stderr)
        self.assertEqual(self.output.read_text(), "")

    def test_a_previous_release_not_older_than_the_version_fails(self):
        self.new_jars(2000)
        self.releases([{"tag_name": self.prev_release(1000, version=self.NEW), "draft": False}])
        out = self.floor()
        self.assertEqual(out.returncode, 1)
        self.assertIn("is not older than", out.stderr)


class VerifyTest(Base):
    """seed_verify.sh over a fake gradlew at the root of a copied tree, as $root/gradlew sits beside .github."""

    def setUp(self):
        super().setUp()
        self.tmp = self.tmp.resolve()  # the script's paths are physical (cd && pwd under macOS's /private)
        self.root = self.tmp / "repo"
        (self.root / ".github" / "scripts").mkdir(parents=True)
        self.script = self.root / ".github" / "scripts" / "seed_verify.sh"
        shutil.copy(VERIFY, self.script)
        gradlew = self.root / "gradlew"
        gradlew.write_text(FAKE_GRADLEW)
        gradlew.chmod(0o755)
        self.log = self.tmp / "gradle.log"
        self.jar = self.tmp / "jars" / "revokt-seed-compat-2026.11.23.jar"
        self.jar.parent.mkdir()
        self.jar.write_bytes(b"jar")

    def run_verify(self, *args, ts="1792587631204\n", **env):
        base = {"JAVA_HOME": "/opt/temurin-21", "FAKE_GRADLE_LOG": str(self.log), "FAKE_TS": ts}
        base.update(env)
        return self.run_script(self.script, *args, env=base, drop=[k for k, v in base.items() if v is None])

    def gradle_args(self):
        return self.log.read_text().splitlines()

    def test_runs_the_channel_s_task_on_the_pinned_jdk_and_prints_the_ts_alone(self):
        for channel, task in (("compat", "seedTimestampCompat"), ("default", "seedTimestampDefault")):
            with self.subTest(channel=channel):
                out = self.run_verify(channel, self.jar)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout, "1792587631204\n")
                self.assertIn("BUILD SUCCESSFUL", out.stderr)
                args = self.gradle_args()
                self.assertEqual(args[:3], ["-p", str(self.root.resolve()), f":revokt-seed:{task}"])
                self.assertIn(f"-Prevokt.seedJar={self.jar.resolve()}", args)
                self.assertIn("-Porg.gradle.java.installations.auto-detect=false", args)
                self.assertIn("-Porg.gradle.java.installations.paths=/opt/temurin-21", args)
                for flag in ("--no-daemon", "--no-build-cache", "--no-configuration-cache"):
                    self.assertIn(flag, args)

    def test_the_job_s_tokens_never_reach_gradle(self):
        for tokens in ({"GH_TOKEN": "gh-secret"}, {"GITHUB_TOKEN": "github-secret"},
                       {"GH_TOKEN": "", "GITHUB_TOKEN": ""}):
            with self.subTest(tokens=tokens):
                out = self.run_verify("compat", self.jar, **tokens)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout, "1792587631204\n")

    def test_a_relative_jar_is_passed_as_an_absolute_path(self):
        full = dict(os.environ, JAVA_HOME="/opt/temurin-21", FAKE_GRADLE_LOG=str(self.log), FAKE_TS="5\n")
        out = subprocess.run(["bash", str(self.script), "compat", self.jar.name], capture_output=True, text=True,
                             env=full, cwd=self.jar.parent, check=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"-Prevokt.seedJar={self.jar.resolve()}", self.gradle_args())

    def test_a_failing_task_fails(self):
        out = self.run_verify("compat", self.jar, FAKE_GRADLE_FAILS="1")
        self.assertEqual(out.returncode, 1)
        self.assertIn("does not verify as a compat seed", out.stderr)
        self.assertEqual(out.stdout, "")

    def test_a_onecrl_part_s_ts_follows_on_a_second_line(self):
        out = self.run_verify("compat", self.jar, ts="1792587631204\n1792584031204\n")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, "1792587631204\n1792584031204\n")

    def test_no_single_ts_fails(self):
        for ts in (None, "", "garbage\n", "1\n2\n3\n", "1\n\n", "1\nx\n", "12345678901234567\n"):
            with self.subTest(ts=ts):
                out = self.run_verify("compat", self.jar, ts=ts)
                self.assertEqual(out.returncode, 1, out.stdout)
                self.assertEqual(out.stdout, "")

    def test_usage_and_missing_inputs_fail(self):
        self.assertEqual(self.run_verify("COMPAT", self.jar).returncode, 2)
        self.assertEqual(self.run_verify("compat").returncode, 2)
        missing = self.run_verify("compat", self.tmp / "absent.jar")
        self.assertEqual(missing.returncode, 1)
        self.assertIn("no file", missing.stderr)
        no_jdk = self.run_verify("compat", self.jar, JAVA_HOME=None)
        self.assertNotEqual(no_jdk.returncode, 0)
        self.assertIn("JAVA_HOME", no_jdk.stderr)
        self.assertFalse(self.log.exists(), "Gradle ran on a refused call")


if __name__ == "__main__":
    unittest.main()
