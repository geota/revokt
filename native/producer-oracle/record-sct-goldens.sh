#!/bin/sh
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# Records certificate-transparency-go's answers for every committed replay input with an SCT-list extension
# (test-plan "M3: SCTs and what a log signed", SctOracleTest). Needs Go; the PR tier replays the committed goldens and does
# not. Run from the repository root:  sh native/producer-oracle/record-sct-goldens.sh
# Any arguments are passed to Gradle.
set -eu
root=$(pwd)
tab=$(printf '\t')
out="$root/revokt-engine/src/jvmTest/resources/dev/revokt/engine/parse/producer/sct.tsv"
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
( cd native/producer-oracle && go build -o "$work/producer-oracle" . )
./gradlew -q :revokt-engine:jvmTest --tests 'dev.revokt.engine.parse.producer.SctOracleTest' \
  -Drevokt.writeSctInputs="$work/inputs.tsv" --rerun "$@" </dev/null
cut -f2 "$work/inputs.tsv" > "$work/b64.txt"
"$work/producer-oracle" sct < "$work/b64.txt" > "$work/replies.txt"
[ -s "$work/inputs.tsv" ] || { echo "no inputs" >&2; exit 1; }
[ "$(wc -l < "$work/inputs.tsv")" -eq "$(wc -l < "$work/replies.txt")" ] || { echo "reply count mismatch" >&2; exit 1; }
{
  echo "# certificate-transparency-go's answers (native/producer-oracle sct, pinned in its go.mod) for the replay inputs with an SCT list."
  echo "# sha256 of the input <TAB> OK <precertificate TBS sha256> <items> | REJECT <error>. Regenerate, never edit."
  cut -f1 "$work/inputs.tsv" | paste -d "$tab" - "$work/replies.txt" | LC_ALL=C sort -u
} > "$out"
echo "wrote $(grep -vc '^#' "$out") goldens to $out"
