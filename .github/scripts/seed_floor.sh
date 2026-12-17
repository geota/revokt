#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The seed job's monotonic freshness check (spec §7.2, CONTRIBUTING §9). A seed is never older than the last released
# seed of its channel. The last release is the highest published seed-YYYY.MM.DD release; drafts don't count. For each
# channel, that release's jar must pass `gh attestation verify` twice, as this workflow's work on main: once for
# provenance, once for the seed predicate of its seedFormat (seed-v1 for 1, seed-v2 for 2; a jar attested under another
# version fails). Its content signature is then verified again (SEED_VERIFY: seed_verify.sh, the engine's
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
# The first seed release has no floor; a seed-* tag with no published seed release fails the run, so deleting the
# releases does not reset the floor. A previous release that is missing a channel's jar, or whose attestation or content
# signature does not verify, fails the run: the maintainer repairs it by hand.
#
#   seed_floor.sh <version> <dir>   <dir> holds revokt-seed-<channel>-<version>.jar for both channels; writes
#                                   publish=true|false to $GITHUB_OUTPUT
# Needs GH_TOKEN, GITHUB_REPOSITORY, GITHUB_OUTPUT, PREDICATE_TYPE_V1, PREDICATE_TYPE_V2, SIGNER_WORKFLOW and
# SEED_VERIFY (a bash script run as `SEED_VERIFY <channel> <jar>`, printing the jar's verified <ts>, then its OneCRL
# part's verified <ts> on a second line when it carries one, failing when it does not verify).
set -euo pipefail

fail() {
  echo "::error::seed floor: $*" >&2
  exit 1
}

[ $# -eq 2 ] || { echo "usage: seed_floor.sh <version> <dir>" >&2; exit 2; }
version=$1 dir=$2
: "${GITHUB_REPOSITORY:?}" "${GITHUB_OUTPUT:?}" "${PREDICATE_TYPE_V1:?}" "${PREDICATE_TYPE_V2:?}" "${SIGNER_WORKFLOW:?}"
: "${SEED_VERIFY:?}"
printf '%s' "$version" | grep -Eqx '[0-9]{4}\.[0-9]{2}\.[0-9]{2}' || fail "not a version: $version"
repo=$GITHUB_REPOSITORY
here=$(cd "$(dirname "$0")" && pwd)
channels="compat default"

# Published releases only (a draft is not a release; a contents: read token does not list drafts anyway).
releases=$(gh api --paginate "repos/$repo/releases?per_page=100") || fail "cannot list the releases"
prev=$(printf '%s\n' "$releases" | jq -r '.[] | select(.draft | not) | .tag_name' |
  { grep -Ex 'seed-[0-9]{4}\.[0-9]{2}\.[0-9]{2}' || true; } | sort | tail -n 1)

if [ -z "$prev" ]; then
  # Deleting every seed release must not reset the floor: a seed-* tag left behind means one existed.
  refs=$(gh api --paginate "repos/$repo/git/matching-refs/tags/seed-") || fail "cannot list the seed tags"
  tags=$(printf '%s\n' "$refs" | jq -r '.[].ref' | { grep -Ex 'refs/tags/seed-[0-9]{4}\.[0-9]{2}\.[0-9]{2}' || true; })
  [ -z "$tags" ] || fail "seed tags exist but no published seed release does: restore the release or ask the maintainer"
  echo "::notice::seed floor: no earlier seed release or tag, so no floor (the first seed release)"
  echo "publish=true" >>"$GITHUB_OUTPUT"
  exit 0
fi
prev_version=${prev#seed-}
[[ "$prev_version" < "$version" ]] || fail "the newest seed release $prev is not older than $version"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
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
  gh release download "$prev" --repo "$repo" --pattern "$name" --dir "$work" >/dev/null 2>&1 ||
    fail "$prev has no $name: repair or delete that release by hand"
  [ -f "$work/$name" ] || fail "$prev has no $name: repair or delete that release by hand"
  verify=(--repo "$repo" --signer-workflow "$SIGNER_WORKFLOW" --source-ref refs/heads/main --deny-self-hosted-runners)
  gh attestation verify "$work/$name" "${verify[@]}" >/dev/null ||
    fail "$prev's $name has no provenance from $SIGNER_WORKFLOW on main"
  # The predicate version follows the jar's seedFormat: seed-v1 attests 1, seed-v2 attests 2 (B152).
  old_format=$(bash "$here/seed_predicate.sh" format "$work/$name" "$channel" "$prev_version") ||
    fail "cannot read $prev's $name"
  case $old_format in
    1) predicate_type=$PREDICATE_TYPE_V1 ;;
    2) predicate_type=$PREDICATE_TYPE_V2 ;;
    *) fail "$prev's $name is seedFormat $old_format, neither 1 nor 2" ;;
  esac
  gh attestation verify "$work/$name" "${verify[@]}" --predicate-type "$predicate_type" --format json \
    >|"$work/verified.json" || fail "$prev's $name has no seed-v$old_format attestation from $SIGNER_WORKFLOW on main"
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
  rm -f -- "$work/$name" "$work/verified.json"
done

if [ "$newer" = 1 ]; then
  echo "publish=true" >>"$GITHUB_OUTPUT"
else
  echo "::notice::seed floor: every channel's <ts> equals $prev's, and its OneCRL <ts> too; nothing new to publish"
  echo "publish=false" >>"$GITHUB_OUTPUT"
fi
