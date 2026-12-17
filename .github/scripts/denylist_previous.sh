#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The denylist job's previous release (onecrl.md §3, docs/attestation/denylist-v1.md "Use"). The job releases only when
# its spkiSha256 differs from the last release's, so it needs that release's file, verified. The last release is the
# highest published denylist-YYYY.MM.DD release; drafts don't count. Its jar must pass `gh attestation verify` twice, as
# this workflow's work on main: once for provenance, once for the denylist-v1 predicate, whose version, file.name and
# file.sha256 must be that release's and its jar's file. The job (:revokt-denylist:writeDenylist) then reads the file,
# fails unless the engine's loader loads it, and compares the entries.
# The first release has none; a denylist-* tag with no published denylist release fails the run, so deleting the
# releases does not reset the comparison. A previous release that is missing its jar, or whose attestations do not
# verify, fails the run: the maintainer repairs it by hand.
#
#   denylist_previous.sh <version> <dir>   downloads the previous jar into <dir>; writes previous=<its path>, or
#                                          previous= when there is none, to $GITHUB_OUTPUT
# Needs GH_TOKEN, GITHUB_REPOSITORY, GITHUB_OUTPUT, DENYLIST_PREDICATE_TYPE and SIGNER_WORKFLOW.
set -euo pipefail

fail() {
  echo "::error::denylist previous: $*" >&2
  exit 1
}

[ $# -eq 2 ] || { echo "usage: denylist_previous.sh <version> <dir>" >&2; exit 2; }
version=$1 dir=$2
: "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}" "${DENYLIST_PREDICATE_TYPE:?}" "${SIGNER_WORKFLOW:?}"
[[ $version =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$ ]] || fail "not a version: $version"
[ -d "$dir" ] || fail "no directory $dir"
repo=$GITHUB_REPOSITORY

# Published releases only (a draft is not a release; a contents: read token does not list drafts anyway).
releases=$(gh api --paginate "repos/$repo/releases?per_page=100") || fail "cannot list the releases"
prev=$(printf '%s\n' "$releases" | jq -r '.[] | select(.draft | not) | .tag_name' |
  { grep -Ex 'denylist-[0-9]{4}\.[0-9]{2}\.[0-9]{2}' || true; } | sort | tail -n 1)

if [ -z "$prev" ]; then
  refs=$(gh api --paginate "repos/$repo/git/matching-refs/tags/denylist-") || fail "cannot list the denylist tags"
  tags=$(printf '%s\n' "$refs" | jq -r '.[].ref' | { grep -Ex 'refs/tags/denylist-[0-9]{4}\.[0-9]{2}\.[0-9]{2}' || true; })
  [ -z "$tags" ] || fail "denylist tags exist but no published denylist release does: restore the release or ask the maintainer"
  echo "::notice::denylist previous: no earlier denylist release or tag (the first release)"
  echo "previous=" >>"$GITHUB_OUTPUT"
  exit 0
fi
prev_version=${prev#denylist-}
[[ "$prev_version" < "$version" ]] || fail "the newest denylist release $prev is not older than $version"

name="revokt-denylist-$prev_version.jar"
jar="$(cd "$dir" && pwd)/$name"
gh release download "$prev" --repo "$repo" --pattern "$name" --dir "$dir" >/dev/null 2>&1 ||
  fail "$prev has no $name: repair or delete that release by hand"
[ -f "$jar" ] || fail "$prev has no $name: repair or delete that release by hand"
verify=(--repo "$repo" --signer-workflow "$SIGNER_WORKFLOW" --source-ref refs/heads/main --deny-self-hosted-runners)
gh attestation verify "$jar" "${verify[@]}" >/dev/null ||
  fail "$prev's $name has no provenance from $SIGNER_WORKFLOW on main"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
gh attestation verify "$jar" "${verify[@]}" --predicate-type "$DENYLIST_PREDICATE_TYPE" --format json \
  >|"$work/verified.json" || fail "$prev's $name has no denylist-v1 attestation from $SIGNER_WORKFLOW on main"
file_sha=$(unzip -p "$jar" revokt/denylist.json | sha256sum | cut -d' ' -f1) || fail "cannot read $prev's $name"
jq -e --arg v "$prev_version" --arg sha "$file_sha" '
  length > 0 and all(.[].verificationResult.statement.predicate;
    .version == $v and .file.name == "revokt/denylist.json" and .file.sha256 == $sha)' \
  "$work/verified.json" >/dev/null || fail "$prev's $name attestation is not for $prev_version and the file its jar holds"

echo "denylist previous: $prev, verified"
echo "previous=$jar" >>"$GITHUB_OUTPUT"
