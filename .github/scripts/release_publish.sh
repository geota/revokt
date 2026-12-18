#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The publish jobs' gates in release-seed.yml, for both lanes (CONTRIBUTING §9):
#
#   release_publish.sh floor <tag-key> <sha-key> -- <resolver> [args...]
#       Before anything is signed: runs the lane's floor resolver (seed_floor.sh --resolve, denylist_previous.sh) with
#       GITHUB_OUTPUT set to a file of its own, and requires the <tag-key> and <sha-key> it writes, one line each, to be
#       EXPECTED_TAG and EXPECTED_SHA256, the floor the build job compared with. Whenever either side names a floor, both
#       digests must be 64 hex, so two missing digests never match. A publish-only rerun after the floor moved fails.
#   release_publish.sh publish <release-id>
#       Claims TAG at GITHUB_SHA by creating the ref, which fails when the tag exists (422), then publishes the draft
#       <release-id> and requires the tag to be exactly a lightweight tag on GITHUB_SHA. A failed claim, or a claim
#       response that is not that ref, stops before the release is public, saying where the tag points now; a ref at
#       this run's commit may be this run's own claim whose response was lost, so it is never deleted blindly.
#
# Needs GH_TOKEN and GITHUB_REPOSITORY; floor also EXPECTED_TAG and EXPECTED_SHA256 (set, empty for no floor); publish
# also TAG and GITHUB_SHA.
set -euo pipefail

fail() {
  echo "::error::release publish: $*" >&2
  exit 1
}

usage() {
  echo "usage: release_publish.sh floor <tag-key> <sha-key> -- <resolver> [args...] | publish <release-id>" >&2
  exit 2
}

# One line <key>=<value> of the file, failing unless there is exactly one.
read_key() {
  local n
  n=$(grep -c "^$2=" "$1" || true)
  [ "$n" = 1 ] || return 1
  sed -n "s/^$2=//p" "$1"
}

floor() {
  [ $# -ge 4 ] && [ "$3" = -- ] || usage
  local tag_key=$1 sha_key=$2
  shift 3
  : "${EXPECTED_TAG?}" "${EXPECTED_SHA256?}"
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  : >|"$work/out"
  GITHUB_OUTPUT="$work/out" "$@" || fail "the floor resolver failed: fix its error, then re-run the whole workflow"
  local tag sha
  tag=$(read_key "$work/out" "$tag_key") || fail "the floor resolver wrote no single $tag_key"
  sha=$(read_key "$work/out" "$sha_key") || fail "the floor resolver wrote no single $sha_key"
  # A floor always comes with its digest: two empty digests never match.
  local digest
  for digest in "$sha" "$EXPECTED_SHA256"; do
    if [ -n "$tag$EXPECTED_TAG" ] && ! [[ $digest =~ ^[0-9a-f]{64}$ ]]; then
      fail "a floor without a 64-hex digest (now ${tag:-none}, built against ${EXPECTED_TAG:-none}): re-run the whole workflow"
    fi
  done
  if [ "$tag" != "$EXPECTED_TAG" ] || [ "$sha" != "$EXPECTED_SHA256" ]; then
    fail "the floor is now ${tag:-none} (${sha:-no digest}), not the ${EXPECTED_TAG:-none} (${EXPECTED_SHA256:-no digest}) the build compared with: re-run the whole workflow"
  fi
  echo "release publish: the floor is still ${tag:-none}"
}

# Where the tag points now, in words, for an error: read only, never changed.
ref_now() {
  local now
  now=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$TAG" 2>/dev/null |
    jq -r 'if type == "object" and (.object | type == "object") then .object.type + " " + .object.sha
      else "unreadable" end' 2>/dev/null) || now=
  case $now in
    "commit $GITHUB_SHA") echo "is a lightweight tag on this run's commit (this run's own claim whose response was lost, or a tag made at the same commit)" ;;
    "" | unreadable) echo "does not exist or cannot be read" ;;
    *) echo "names $now, not this run's commit" ;;
  esac
}

publish() {
  [ $# -eq 1 ] || usage
  local id=$1
  [[ $id =~ ^[0-9]+$ ]] || fail "not a release id: $id"
  : "${TAG:?}" "${GITHUB_SHA:?}"
  [[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]] || fail "GITHUB_SHA is not a commit: $GITHUB_SHA"
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  local recover="release $id is still a draft; recover by CONTRIBUTING §9, and never delete a tag at this run's commit"

  if ! gh api -X POST "repos/$GITHUB_REPOSITORY/git/refs" -f ref="refs/tags/$TAG" -f sha="$GITHUB_SHA" \
    >|"$work/claimed.json"; then
    fail "cannot claim $TAG at $GITHUB_SHA: the tag $(ref_now); $recover"
  fi
  jq -e '.ref == "refs/tags/" + env.TAG and .object.type == "commit" and .object.sha == env.GITHUB_SHA' \
    "$work/claimed.json" >/dev/null 2>&1 ||
    fail "the claim of $TAG answered something other than that ref at commit $GITHUB_SHA: the tag $(ref_now); $recover"

  gh api -X PATCH "repos/$GITHUB_REPOSITORY/releases/$id" -F draft=false -f make_latest=false \
    >|"$work/published.json" ||
    fail "cannot publish release $id after claiming $TAG at $GITHUB_SHA: read the release before anything else (CONTRIBUTING §9)"
  jq -e --argjson id "$id" '.id == $id and .draft == false and .tag_name == env.TAG' "$work/published.json" \
    >/dev/null 2>&1 || fail "release $id is not the published $TAG: check the release by hand (CONTRIBUTING §9)"

  # Exactly the claimed ref: a lightweight tag on this run's commit, never peeled.
  gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$TAG" >|"$work/ref.json" ||
    fail "cannot read $TAG after publishing release $id: check the release by hand (CONTRIBUTING §9)"
  jq -e '.ref == "refs/tags/" + env.TAG and .object.type == "commit" and .object.sha == env.GITHUB_SHA' \
    "$work/ref.json" >/dev/null 2>&1 ||
    fail "$TAG $(ref_now) after publishing release $id: check the release by hand (CONTRIBUTING §9)"
  echo "release publish: $TAG (release $id) is public at $GITHUB_SHA"
}

[ $# -ge 1 ] || usage
: "${GITHUB_REPOSITORY:?}"
cmd=$1
shift
case $cmd in
  floor) floor "$@" ;;
  publish) publish "$@" ;;
  *) usage ;;
esac
