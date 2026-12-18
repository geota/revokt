#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The seed job's monotonic freshness check (spec §7.2, CONTRIBUTING §9). A seed is never older than the last released
# seed of its channel. The last release is the highest published seed-YYYY.MM.DD release; drafts don't count. Each
# channel's jar is fetched by that release's id and the asset's id, never by a name, and must pass `gh attestation
# verify` twice, as this workflow's work on main at the commit the release's tag names: once for provenance, once for
# the seed predicate of its seedFormat (seed-v1 for 1, seed-v2 for 2; a jar attested under another version fails). So a
# jar attested by another run (an abandoned publish attempt, say) never passes under a tag at another commit. Its
# content signature is then verified again (SEED_VERIFY: seed_verify.sh, the engine's
# format-independent verifySeedSignature under Mozilla's pins, x5u validity at the signed <ts>), and the <ts> that
# verifies, its records.json <ts> and the attested recordsLastModified must be one value. A seedFormat 2 release sets the
# OneCRL floor the same way (onecrl.md §2, B152): its onecrl/ entries verified again (SEED_VERIFY's second line), and
# that <ts>, its onecrl/records.json <ts> and the attested onecrl.recordsLastModified one value; a seedFormat 1 release
# sets no OneCRL floor.
# Firefox's client does the same before it ignores an older changeset (RemoteSettingsClient.sys.mjs, _importChanges),
# but where its local data does not verify it imports the older changeset; here a release that does not verify fails
# the run. The new jar's signed <ts> is then compared with it, and its OneCRL <ts> with the OneCRL floor:
# - either older, or a new jar without OneCRL after a OneCRL floor (it would drop OneCRL): the run fails;
# - equal on every channel, with no OneCRL part newer or new: nothing new, so publishing is skipped and the run stays
#   green;
# - otherwise: publish.
# The first seed release has no floor. The newest seed-* tag must have a published seed release, so deleting releases
# neither resets the floor nor lowers it to an older release. A previous release that is missing a channel's jar, whose
# tag is not a lightweight tag on a commit (the only kind this workflow makes), or whose attestation or content
# signature does not verify, fails the run: the maintainer repairs it by hand.
# The floor's identity is its tag and floor-sha256, the SHA-256 of the two lines `sha256sum` prints for its jars
# (compat, then default, by file name). The publish job resolves it again before signing (--resolve) and requires the
# build's, so a publish-only rerun never releases against a floor that has moved since the build compared with it.
#
#   seed_floor.sh <version> <dir>      <dir> holds revokt-seed-<channel>-<version>.jar for both channels; writes
#                                      publish=true|false, floor-tag=<tag> and floor-sha256=<digest> (both empty
#                                      without a floor) to $GITHUB_OUTPUT
#   seed_floor.sh --resolve <version>  the floor alone, its jars downloaded and hashed but not verified again: writes
#                                      floor-tag and floor-sha256
# Needs GH_TOKEN, GITHUB_REPOSITORY and GITHUB_OUTPUT; the full check also PREDICATE_TYPE_V1, PREDICATE_TYPE_V2,
# SIGNER_WORKFLOW and SEED_VERIFY (a bash script run as `SEED_VERIFY <channel> <jar>`, printing the jar's verified <ts>,
# then its OneCRL part's verified <ts> on a second line when it carries one, failing when it does not verify).
set -euo pipefail

fail() {
  echo "::error::seed floor: $*" >&2
  exit 1
}

usage() { echo "usage: seed_floor.sh <version> <dir> | seed_floor.sh --resolve <version>" >&2; exit 2; }
[ $# -eq 2 ] || usage
if [ "$1" = --resolve ]; then
  resolve=1 version=$2 dir=
else
  resolve=0 version=$1 dir=$2
fi
: "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}"
if [ "$resolve" = 0 ]; then
  : "${PREDICATE_TYPE_V1:?}" "${PREDICATE_TYPE_V2:?}" "${SIGNER_WORKFLOW:?}" "${SEED_VERIFY:?}"
fi
[[ $version =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$ ]] || fail "not a version: $version"
repo=$GITHUB_REPOSITORY
here=$(cd "$(dirname "$0")" && pwd)
channels="compat default"

# Published releases only (a draft is not a release; a contents: read token does not list drafts anyway), and every
# seed tag: the newest tag must be the newest published release, so a deleted release never lowers the floor to an
# older one.
releases=$(gh api --paginate "repos/$repo/releases?per_page=100") || fail "cannot list the releases"
refs=$(gh api --paginate "repos/$repo/git/matching-refs/tags/seed-") || fail "cannot list the seed tags"
pattern='seed-[0-9]{4}\.[0-9]{2}\.[0-9]{2}'
prev=$(printf '%s\n' "$releases" | jq -r '.[] | select(.draft | not) | .tag_name' |
  { grep -Ex "$pattern" || true; } | sort | tail -n 1)
newest_tag=$(printf '%s\n' "$refs" | jq -r '.[].ref' | sed -n 's|^refs/tags/||p' |
  { grep -Ex "$pattern" || true; } | sort | tail -n 1)

if [ -z "$newest_tag" ]; then
  [ -z "$prev" ] || fail "the seed release $prev has no tag: ask the maintainer"
  echo "::notice::seed floor: no earlier seed release or tag, so no floor (the first seed release)"
  {
    [ "$resolve" = 1 ] || echo "publish=true"
    echo "floor-tag="
    echo "floor-sha256="
  } >>"$GITHUB_OUTPUT"
  exit 0
fi
[ "$prev" = "$newest_tag" ] ||
  fail "the newest seed tag $newest_tag has no published release (the newest published is ${prev:-none}): restore it or ask the maintainer"
prev_version=${prev#seed-}
[[ "$prev_version" < "$version" ]] || fail "the newest seed release $prev is not older than $version"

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

# Each channel's jar by its asset id, then the floor's digest, each in a checked assignment before any output.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
assets=$(gh api --paginate "repos/$repo/releases/$release_id/assets?per_page=100") || fail "cannot list $prev's assets"
sums=
for channel in $channels; do
  name="revokt-seed-$channel-$prev_version.jar"
  asset_id=$(printf '%s\n' "$assets" | jq -rs --arg n "$name" '
    [.[][] | select(.name == $n)]
    | if length == 1 and (.[0].id | type == "number") then .[0].id else error("not one asset") end') ||
    fail "$prev has no single $name: repair or delete that release by hand"
  gh api -H "Accept: application/octet-stream" "repos/$repo/releases/assets/$asset_id" >|"$work/$name" ||
    fail "cannot download $prev's $name"
  jar_sha=$(sha256sum -- "$work/$name" | cut -d' ' -f1) || fail "cannot hash $prev's $name"
  [[ $jar_sha =~ ^[0-9a-f]{64}$ ]] || fail "the SHA-256 of $prev's $name is not 64 hex digits"
  sums+="$jar_sha  $name"$'\n'
done
floor_sha=$(printf '%s' "$sums" | sha256sum | cut -d' ' -f1) || fail "cannot hash $prev's jars"
[[ $floor_sha =~ ^[0-9a-f]{64}$ ]] || fail "the SHA-256 of $prev's jars is not 64 hex digits"
if [ "$resolve" = 1 ]; then
  echo "seed floor: $prev, resolved"
  { echo "floor-tag=$prev"; echo "floor-sha256=$floor_sha"; } >>"$GITHUB_OUTPUT"
  exit 0
fi

newer=0
for channel in $channels; do
  jar="$dir/revokt-seed-$channel-$version.jar"
  new_ts=$(bash "$here/seed_predicate.sh" ts "$jar" "$channel" "$version") || fail "cannot read the new $channel seed"
  new_one=
  new_format=$(bash "$here/seed_predicate.sh" format "$jar" "$channel" "$version") ||
    fail "cannot read the new $channel seed's seedFormat"
  if [ "$new_format" = 2 ]; then
    new_one=$(bash "$here/seed_predicate.sh" onecrl-ts "$jar" "$channel" "$version") ||
      fail "cannot read the new $channel seed's OneCRL part"
  fi

  name="revokt-seed-$channel-$prev_version.jar"
  verify=(--repo "$repo" --signer-workflow "$SIGNER_WORKFLOW" --source-ref refs/heads/main --source-digest "$commit"
    --deny-self-hosted-runners)
  gh attestation verify "$work/$name" "${verify[@]}" >/dev/null ||
    fail "$prev's $name has no provenance from $SIGNER_WORKFLOW on main at $commit, the commit its tag names"
  # The predicate version follows the jar's seedFormat: seed-v1 attests 1, seed-v2 attests 2 (B152).
  old_format=$(bash "$here/seed_predicate.sh" format "$work/$name" "$channel" "$prev_version") ||
    fail "cannot read $prev's $name"
  case $old_format in
    1) predicate_type=$PREDICATE_TYPE_V1 ;;
    2) predicate_type=$PREDICATE_TYPE_V2 ;;
    *) fail "$prev's $name is seedFormat $old_format, neither 1 nor 2" ;;
  esac
  gh attestation verify "$work/$name" "${verify[@]}" --predicate-type "$predicate_type" --format json \
    >|"$work/verified.json" ||
    fail "$prev's $name has no seed-v$old_format attestation from $SIGNER_WORKFLOW on main at $commit, the commit its tag names"
  # The statement names the jar's channel, version and seedFormat, so a seed-v2 statement of seedFormat 1 is refused.
  attested=$(jq -r --arg ch "$channel" --arg v "$prev_version" --argjson f "$old_format" '
    [.[].verificationResult.statement.predicate
      | if .channel == $ch and .version == $v and .seedFormat == $f then .recordsLastModified
        else error("another seed") end]
    | unique | if length == 1 and (.[0] | type == "number") then .[0] | tostring else error("no single <ts>") end' \
    "$work/verified.json") ||
    fail "$prev's $name attestation is not for $channel $prev_version seedFormat $old_format with one <ts>"
  old_ts=$(bash "$here/seed_predicate.sh" ts "$work/$name" "$channel" "$prev_version") ||
    fail "cannot read $prev's $name"
  [ "$old_ts" = "$attested" ] || fail "$prev's $name holds <ts> $old_ts, its attestation $attested"
  old_one='' attested_one='' parts=1
  if [ "$old_format" = 2 ]; then
    parts=2
    attested_one=$(jq -r '
      [.[].verificationResult.statement.predicate.onecrl.recordsLastModified]
      | unique | if length == 1 and (.[0] | type == "number") then .[0] | tostring else error("no single <ts>") end' \
      "$work/verified.json") || fail "$prev's $name attestation has no single onecrl.recordsLastModified"
    old_one=$(bash "$here/seed_predicate.sh" onecrl-ts "$work/$name" "$channel" "$prev_version") ||
      fail "cannot read $prev's $name OneCRL part"
    [ "$old_one" = "$attested_one" ] || fail "$prev's $name holds OneCRL <ts> $old_one, its attestation $attested_one"
  fi
  verified=$(bash "$SEED_VERIFY" "$channel" "$work/$name") ||
    fail "$prev's $name does not verify under Mozilla's pins: repair or delete that release by hand"
  # One <ts> per line and part: the CRLite one, then the OneCRL part's exactly when the jar carries one.
  if [ "$(printf '%s\n' "$verified" | grep -c '')" != "$parts" ] ||
    printf '%s\n' "$verified" | grep -Evx '[0-9]{1,16}' >/dev/null; then
    fail "the verification of $prev's $name printed no single <ts> per part"
  fi
  verified_ts=$(printf '%s\n' "$verified" | sed -n 1p)
  [ "$verified_ts" = "$attested" ] || fail "$prev's $name verifies at <ts> $verified_ts, its attestation $attested"
  if [ -n "$old_one" ]; then
    verified_one=$(printf '%s\n' "$verified" | sed -n 2p)
    [ "$verified_one" = "$attested_one" ] ||
      fail "$prev's $name OneCRL part verifies at <ts> $verified_one, its attestation $attested_one"
  fi

  if [ "$new_ts" -lt "$old_ts" ]; then
    fail "refusing an older seed: the $channel <ts> $new_ts is older than $prev's $old_ts"
  elif [ "$new_ts" -gt "$old_ts" ]; then
    newer=1
    echo "seed floor: $channel <ts> $new_ts is newer than $prev's $old_ts"
  else
    echo "seed floor: $channel <ts> $new_ts equals $prev's"
  fi
  # The OneCRL floor: only a seedFormat 2 release sets one (onecrl.md §2).
  if [ -n "$old_one" ]; then
    [ -n "$new_one" ] || fail "refusing a $channel seed without OneCRL after $prev's, which carries OneCRL <ts> $old_one"
    if [ "$new_one" -lt "$old_one" ]; then
      fail "refusing an older OneCRL: the $channel OneCRL <ts> $new_one is older than $prev's $old_one"
    elif [ "$new_one" -gt "$old_one" ]; then
      newer=1
      echo "seed floor: $channel OneCRL <ts> $new_one is newer than $prev's $old_one"
    else
      echo "seed floor: $channel OneCRL <ts> $new_one equals $prev's"
    fi
  elif [ -n "$new_one" ]; then
    newer=1
    echo "seed floor: $channel carries OneCRL <ts> $new_one, which $prev did not (no OneCRL floor)"
  fi
  rm -f -- "$work/verified.json"
done

if [ "$newer" = 1 ]; then
  publish=true
else
  echo "::notice::seed floor: every channel's <ts> equals $prev's, and its OneCRL <ts> too; nothing new to publish"
  publish=false
fi
{ echo "publish=$publish"; echo "floor-tag=$prev"; echo "floor-sha256=$floor_sha"; } >>"$GITHUB_OUTPUT"
