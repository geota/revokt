#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The denylist job's previous release (onecrl.md §3, docs/attestation/denylist-v2.md "Use"). The job releases only when
# the entries of either file differ from the last release's, so it needs that release's files, verified. The last release is the
# highest published denylist-YYYY.MM.DD release; drafts don't count. Its jar is fetched by that release's id and the
# asset's id, never by a name, and must pass `gh attestation verify` twice, as this workflow's work on main at the commit
# the release's tag names: once for provenance, once for the denylist-v2 predicate, whose version, file and
# distrust.file must be that release's and its jar's files. So a jar attested by another run (an abandoned publish attempt,
# say) never passes under a tag at another commit. The job (:revokt-denylist:writeDenylist) then reads the files, fails
# unless the engine's loaders load them, and compares the entries.
# The first release has none. The newest denylist-* tag must have a published release, so deleting releases neither
# resets the comparison nor lowers it to an older release. A previous release that is missing its jar, whose tag is not
# a lightweight tag on a commit (the only kind this workflow makes), or whose attestations do not verify, fails the run:
# the maintainer repairs it by hand.
#
#   denylist_previous.sh <version> <dir>   downloads the previous jar into <dir>; writes previous=<its path>,
#                                          previous-tag=<its tag> and previous-sha256=<the jar's SHA-256>, each empty
#                                          when there is none, to $GITHUB_OUTPUT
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

# Published releases only (a draft is not a release; a contents: read token does not list drafts anyway), and every
# denylist tag: the newest tag must be the newest published release, so a deleted release never lowers the floor to an
# older one.
releases=$(gh api --paginate "repos/$repo/releases?per_page=100") || fail "cannot list the releases"
refs=$(gh api --paginate "repos/$repo/git/matching-refs/tags/denylist-") || fail "cannot list the denylist tags"
pattern='denylist-[0-9]{4}\.[0-9]{2}\.[0-9]{2}'
prev=$(printf '%s\n' "$releases" | jq -r '.[] | select(.draft | not) | .tag_name' |
  { grep -Ex "$pattern" || true; } | sort | tail -n 1)
newest_tag=$(printf '%s\n' "$refs" | jq -r '.[].ref' | sed -n 's|^refs/tags/||p' |
  { grep -Ex "$pattern" || true; } | sort | tail -n 1)

if [ -z "$newest_tag" ]; then
  [ -z "$prev" ] || fail "the denylist release $prev has no tag: ask the maintainer"
  echo "::notice::denylist previous: no earlier denylist release or tag (the first release)"
  { echo "previous="; echo "previous-tag="; echo "previous-sha256="; } >>"$GITHUB_OUTPUT"
  exit 0
fi
[ "$prev" = "$newest_tag" ] ||
  fail "the newest denylist tag $newest_tag has no published release (the newest published is ${prev:-none}): restore it or ask the maintainer"
prev_version=${prev#denylist-}
[[ "$prev_version" < "$version" ]] || fail "the newest denylist release $prev is not older than $version"

# The release by its id, and the commit its tag names: the attestations must be that commit's.
release_id=$(printf '%s\n' "$releases" | jq -rs --arg t "$prev" '
  [.[][] | select(.tag_name == $t and (.draft | not))]
  | if length == 1 and (.[0].id | type == "number") then .[0].id else error("not one release") end') ||
  fail "there is not one published release $prev: ask the maintainer"
commit=$(printf '%s\n' "$refs" | jq -rs --arg r "refs/tags/$prev" '
  [.[][] | select(.ref == $r)]
  | if length == 1 and .[0].object.type == "commit" and (.[0].object.sha | test("^[0-9a-f]{40}$")) then .[0].object.sha
    else error("not a commit") end') ||
  fail "the tag $prev is not a lightweight tag on a commit: ask the maintainer"

name="revokt-denylist-$prev_version.jar"
jar="$(cd "$dir" && pwd)/$name"
assets=$(gh api --paginate "repos/$repo/releases/$release_id/assets?per_page=100") || fail "cannot list $prev's assets"
asset_id=$(printf '%s\n' "$assets" | jq -rs --arg n "$name" '
  [.[][] | select(.name == $n)]
  | if length == 1 and (.[0].id | type == "number") then .[0].id else error("not one asset") end') ||
  fail "$prev has no single $name: repair or delete that release by hand"
gh api -H "Accept: application/octet-stream" "repos/$repo/releases/assets/$asset_id" >|"$jar" ||
  fail "cannot download $prev's $name"
verify=(--repo "$repo" --signer-workflow "$SIGNER_WORKFLOW" --source-ref refs/heads/main --source-digest "$commit"
  --deny-self-hosted-runners)
gh attestation verify "$jar" "${verify[@]}" >/dev/null ||
  fail "$prev's $name has no provenance from $SIGNER_WORKFLOW on main at $commit, the commit its tag names"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
gh attestation verify "$jar" "${verify[@]}" --predicate-type "$DENYLIST_PREDICATE_TYPE" --format json \
  >|"$work/verified.json" ||
  fail "$prev's $name has no denylist-v2 attestation from $SIGNER_WORKFLOW on main at $commit, the commit its tag names"
file_sha=$(unzip -p "$jar" revokt/denylist.json | sha256sum | cut -d' ' -f1) || fail "cannot read $prev's $name"
dates_sha=$(unzip -p "$jar" revokt/distrust.json | sha256sum | cut -d' ' -f1) || fail "cannot read $prev's $name"
jq -e --arg v "$prev_version" --arg sha "$file_sha" --arg dates "$dates_sha" '
  length > 0 and all(.[].verificationResult.statement.predicate;
    .version == $v and .file.name == "revokt/denylist.json" and .file.sha256 == $sha and
    .distrust.file.name == "revokt/distrust.json" and .distrust.file.sha256 == $dates)' \
  "$work/verified.json" >/dev/null || fail "$prev's $name attestation is not for $prev_version and the files its jar holds"

# The digest in a checked assignment, before any output: a floor is never written without its jar's SHA-256.
jar_sha=$(sha256sum -- "$jar" | cut -d' ' -f1) || fail "cannot hash $prev's $name"
[[ $jar_sha =~ ^[0-9a-f]{64}$ ]] || fail "the SHA-256 of $prev's $name is not 64 hex digits"
echo "denylist previous: $prev, verified"
{
  echo "previous=$jar"
  echo "previous-tag=$prev"
  echo "previous-sha256=$jar_sha"
} >>"$GITHUB_OUTPUT"
