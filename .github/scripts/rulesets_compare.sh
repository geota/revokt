#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The owner-power audit's comparison (CONTRIBUTING §7, #241): the committed export $1 (docs/dev/rulesets) against the
# live export $2 (rulesets_export.sh), with the issue text written to $3 (empty when they match). Only a ruleset's
# bypass_actors, which needs an admin read, is ever left out, and only when it comes back absent or null while ADMIN is
# not true; it is then named in a warning and in the issue text. Any other absent or null member is compared, so a
# protection removed from a live ruleset is a difference, and so is a bypass list that is unreadable with ADMIN true. A
# null in repository.json is a setting that could not be read (rulesets_export.sh), and always reported. Exits 0 whether
# or not the files differ; a missing or malformed file fails.
set -euo pipefail

committed=${1:?usage: rulesets_compare.sh <committed dir> <live dir> <issue text>}
live=${2:?}
news=${3:?}
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT
cp -R "$committed" "$work/committed"
cp -R "$live" "$work/live"

admin=${ADMIN:-false}
skipped=()
unread=()
for f in "$work/live"/ruleset-*.json; do
  [ -f "$f" ] || continue
  name=${f##*/}
  c=$work/committed/$name
  [ -f "$c" ] || continue
  # Whether the live file lacks bypass_actors or holds it as null, while either file has it.
  hidden=$(jq --slurpfile c "$c" '.bypass_actors == null and (has("bypass_actors") or ($c[0] | has("bypass_actors")))' "$f")
  [ "$hidden" = "true" ] || continue
  if [ "$admin" = "true" ]; then
    # An admin token reads it, so an absent or null one is reported, never left out.
    echo "::warning::$name: bypass_actors came back unreadable with RULESETS_AUDIT_TOKEN; reported as a difference"
    unread+=("\`$name\`: [\"bypass_actors\"]")
    continue
  fi
  echo "::warning::$name: bypass_actors needs an admin read, so not compared (RULESETS_AUDIT_TOKEN, CONTRIBUTING §7)"
  skipped+=("\`$name\`: [\"bypass_actors\"]")
  for x in "$f" "$c"; do
    jq -S 'del(.bypass_actors)' "$x" >| "$x.tmp"
    mv "$x.tmp" "$x"
  done
done
if [ -f "$work/live/repository.json" ]; then
  keys=$(jq -c '[to_entries[] | select(.value == null) | .key]' "$work/live/repository.json")
  if [ "$keys" != "[]" ]; then
    echo "::warning::repository.json: $keys came back unreadable; reported as a difference"
    unread+=("\`repository.json\`: $keys")
  fi
fi

: >| "$news"
differs=0
diff -ru "$work/committed" "$work/live" >| "$work/audit.diff" || differs=1
if [ "$differs" -eq 0 ] && [ "${#unread[@]}" -eq 0 ]; then
  echo "no change"
  exit 0
fi
{
  echo "The live settings differ from \`docs/dev/rulesets/\`. If the change is intended, refresh the files in a PR"
  echo "(\`.github/scripts/rulesets_export.sh docs/dev/rulesets\` with an admin token); otherwise revert the setting."
  if [ "${#unread[@]}" -gt 0 ]; then
    echo
    echo "Unreadable, so reported as a difference (check the token's permissions):"
    for s in "${unread[@]}"; do echo "- $s"; done
  fi
  if [ "${#skipped[@]}" -gt 0 ]; then
    echo
    echo "Not compared, as it needs an admin read (no RULESETS_AUDIT_TOKEN):"
    for s in "${skipped[@]}"; do echo "- $s"; done
  fi
  echo
  echo '```diff'
  sed -e "s|$work/committed|docs/dev/rulesets|; s|$work/live|live|" "$work/audit.diff" | head -c 50000
  echo
  echo '```'
} >| "$news"
echo "the settings differ from docs/dev/rulesets"
