#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The seed job's reading of one seed jar (CONTRIBUTING §9; docs/attestation/seed-v1.md and seed-v2.md): the stored
# revokt/seed-<channel>.zip, its seed.json and the signed records.json, and for seedFormat 2 onecrl/records.json. The
# build already verified, self-loaded and smoke-loaded the archive; this reads facts out of it and cross-checks them,
# failing on anything it does not expect:
# - seed.json's channel is <channel>, its seedFormat 1 or 2 and its recordsLastModified the signed <ts>, which is
#   records.json's last_modified;
# - seedFormat 2 holds onecrl/records.json, whose last_modified is the OneCRL part's signed <ts> (onecrl.md §2), and
#   seedFormat 1 holds none;
# - every attachments/<f> entry is exactly one signed record's attachment.filename, with that record's size and
#   SHA-256, and there is at least one.
#
#   seed_predicate.sh ts <jar> <channel> <version>         prints the signed <ts>
#   seed_predicate.sh onecrl-ts <jar> <channel> <version>  prints the OneCRL part's signed <ts>; fails for seedFormat 1
#   seed_predicate.sh format <jar> <channel> <version>     prints seed.json's seedFormat, 1 or 2
#   seed_predicate.sh predicate <jar> <channel> <version>  prints the predicate (JSON): seed-v1 for seedFormat 1, seed-v2
#                                                          with onecrl.recordsLastModified for 2; needs
#                                                          JDK_RUNTIME_VERSION, JDK_ARCHIVE and JDK_ARCHIVE_SHA256, reads
#                                                          ImageOS and ImageVersion (the runner's) when set
set -euo pipefail

usage() {
  echo "usage: seed_predicate.sh ts|onecrl-ts|format|predicate <jar> <channel> <version>" >&2
  exit 2
}
fail() {
  echo "::error::seed_predicate: $*" >&2
  exit 1
}
sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

[ $# -eq 4 ] || usage
mode=$1 jar=$2 channel=$3 version=$4
case $mode in ts | onecrl-ts | format | predicate) ;; *) usage ;; esac
case $channel in compat | default) ;; *) usage ;; esac
printf '%s' "$version" | grep -Eqx '[0-9]{4}\.[0-9]{2}\.[0-9]{2}' || usage
[ -f "$jar" ] || fail "no file $jar"
if [ "$mode" = predicate ]; then
  : "${JDK_RUNTIME_VERSION:?}" "${JDK_ARCHIVE:?}" "${JDK_ARCHIVE_SHA256:?}"
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

entry="revokt/seed-$channel.zip"
# grep reads to the end (no -q), so unzip never writes into a closed pipe and dies of SIGPIPE under pipefail.
unzip -Z1 "$jar" | grep -xF "$entry" >/dev/null || fail "$jar holds no $entry"
unzip -p "$jar" "$entry" >| "$work/seed.zip"
unzip -p "$work/seed.zip" seed.json >| "$work/seed.json" || fail "$entry holds no seed.json"
unzip -p "$work/seed.zip" records.json >| "$work/records.json" || fail "$entry holds no records.json"

# A part's signed <ts>: its records file is exactly one JSON object whose last_modified is a decimal string (an empty
# file, which jq reads as no value, is no <ts>).
signed_ts() {
  jq -sr 'if length == 1 and (.[0] | type == "object") then .[0].last_modified else error("not one object") end
    | if type == "string" and test("\\A[0-9]{1,16}\\z") then . else error("not a <ts>") end' "$1"
}

# The signed <ts>: a decimal string in records.json, the same integer in seed.json.
ts=$(signed_ts "$work/records.json") || fail "records.json has no signed last_modified"
[ -n "$ts" ] || fail "records.json has no signed last_modified"
header=$(jq -r --arg ch "$channel" '
  if (.channel == ($ch | ascii_upcase)) and (.seedFormat | type == "number" and . == floor)
    and (.recordsLastModified | type == "number" and . == floor)
  then "\(.seedFormat) \(.recordsLastModified)" else error("unexpected header") end' "$work/seed.json") ||
  fail "seed.json is not a $channel header"
seed_format=${header%% *}
[ "${header#* }" = "$ts" ] || fail "seed.json's recordsLastModified ${header#* } is not records.json's last_modified $ts"

# The OneCRL part: present exactly in seedFormat 2 (the loader holds the same rule; seed-archive.md "Entry names").
has_onecrl=0
unzip -Z1 "$work/seed.zip" | grep -xF onecrl/records.json >/dev/null && has_onecrl=1
case "$seed_format $has_onecrl" in
  "1 0") one_ts= ;;
  "2 1")
    unzip -p "$work/seed.zip" onecrl/records.json >| "$work/onecrl.json" || fail "$entry's onecrl/records.json does not read"
    one_ts=$(signed_ts "$work/onecrl.json") || fail "onecrl/records.json has no signed last_modified"
    [ -n "$one_ts" ] || fail "onecrl/records.json has no signed last_modified"
    ;;
  "1 1") fail "seedFormat 1 holds onecrl/records.json" ;;
  "2 0") fail "seedFormat 2 holds no onecrl/records.json" ;;
  *) fail "seedFormat $seed_format is neither 1 nor 2" ;;
esac

case $mode in
  ts)
    printf '%s\n' "$ts"
    exit 0
    ;;
  format)
    printf '%s\n' "$seed_format"
    exit 0
    ;;
  onecrl-ts)
    [ -n "$one_ts" ] || fail "seedFormat $seed_format carries no OneCRL part"
    printf '%s\n' "$one_ts"
    exit 0
    ;;
esac

# The placed records, in the archive's order: each attachments/<f> entry against the one signed record naming f.
printf '[]' >| "$work/records.out"
while IFS= read -r name; do
  case $name in attachments/*) ;; *) continue ;; esac
  file=${name#attachments/}
  printf '%s' "$file" | grep -Eqx '[A-Za-z0-9._+-]+' || fail "unexpected entry name in $entry"
  unzip -p "$work/seed.zip" "$name" >| "$work/attachment"
  sha=$(sha256 "$work/attachment")
  size=$(wc -c <"$work/attachment" | tr -d ' ')
  jq -c --arg f "$file" '[.data[] | select(.attachment.filename == $f)]
      | if length == 1 then .[0] | {id, filename: .attachment.filename, size: .attachment.size, sha256: .attachment.hash}
        else error("not exactly one record") end' "$work/records.json" >| "$work/record" ||
    fail "not exactly one signed record names $file"
  jq -e --arg sha "$sha" --argjson size "$size" '.sha256 == $sha and .size == $size' "$work/record" >/dev/null ||
    fail "$file is not its signed record's size and SHA-256"
  jq -c --slurpfile r "$work/record" '. + $r' "$work/records.out" >| "$work/records.next"
  mv -f -- "$work/records.next" "$work/records.out"
done < <(unzip -Z1 "$work/seed.zip")
jq -e 'length > 0' "$work/records.out" >/dev/null || fail "$entry places no attachment"

jq -n \
  --arg channel "$channel" \
  --arg version "$version" \
  --argjson seedFormat "$seed_format" \
  --argjson ts "$ts" \
  --arg oneTs "$one_ts" \
  --arg entry "$entry" \
  --arg zipSha "$(sha256 "$work/seed.zip")" \
  --slurpfile records "$work/records.out" \
  --arg jdkVersion "$JDK_RUNTIME_VERSION" \
  --arg jdkArchive "$JDK_ARCHIVE" \
  --arg jdkSha "$JDK_ARCHIVE_SHA256" \
  --arg imageOs "${ImageOS:-}" \
  --arg imageVersion "${ImageVersion:-}" \
  '{
    channel: $channel,
    version: $version,
    seedFormat: $seedFormat,
    recordsLastModified: $ts
  }
  + (if $oneTs == "" then {} else {onecrl: {recordsLastModified: ($oneTs | tonumber)}} end)
  + {
    archive: {name: $entry, sha256: $zipSha},
    records: $records[0],
    jdk: {vendor: "Eclipse Adoptium", runtimeVersion: $jdkVersion, archive: $jdkArchive, archiveSha256: $jdkSha},
    runner: {imageOs: $imageOs, imageVersion: $imageVersion}
  }'
