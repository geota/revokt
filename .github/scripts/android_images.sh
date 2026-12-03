#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The emulator matrix's pinned downloads (CONTRIBUTING §6, DECISIONS D13), read from gradle/oracle-matrix.properties:
#   android.emulator=<file>,<sha256>
#   android.image.<name>=<api>,<tag>,<file>,<sha256>
# each <file> under https://dl.google.com/android/repository/. An entry is `emulator` or an image name.
#
#   android_images.sh images                  the image names, a JSON list (the nightly android matrix)
#   android_images.sh entries                 emulator and the image names, a JSON list (the mirror's matrix)
#   android_images.sh get <entry> <field>     file, sha256, key (its Actions cache key), api or tag
#   android_images.sh fetch <entry> <out>     downloads the entry from Google to <out>, then verifies it
#   android_images.sh verify <entry> <file>   fails unless <file> has the pinned SHA-256
#
# The cache key names the SHA-256, so a new pin is a new entry, and every use verifies the file again: a cache entry
# is never trusted on its key alone.
set -euo pipefail

MATRIX=${ANDROID_IMAGES_MATRIX:-gradle/oracle-matrix.properties}
BASE=https://dl.google.com/android/repository/

die() {
  echo "::error::$*" >&2
  exit 1
}

# The value of a key (dots escaped by the caller), the last one if repeated.
value() { sed -n "s/^$1[[:space:]]*=[[:space:]]*//p" "$MATRIX" | tr -d ' \r' | tail -n 1; }

names() { sed -n 's/^android\.image\.\([A-Za-z0-9-]*\)[[:space:]]*=.*/\1/p' "$MATRIX"; }

json() { jq -cRn '[inputs | select(length > 0)]'; }

# Sets file, sha256, api and tag for entry $1, failing on a missing entry or a malformed field.
load() {
  local name=$1 v extra=
  [[ $name =~ ^[A-Za-z0-9-]+$ ]] || die "the entry '$name' is not [A-Za-z0-9-]+"
  api='' tag=''
  if [ "$name" = emulator ]; then
    v=$(value 'android\.emulator')
    IFS=, read -r file sha256 extra <<<"$v"
  else
    v=$(value "android\\.image\\.$name")
    IFS=, read -r api tag file sha256 extra <<<"$v"
    [[ $api =~ ^[0-9]+$ ]] || die "android.image.$name: the API level '$api' is not a number"
    [[ $tag =~ ^[a-z_]+$ ]] || die "android.image.$name: the tag '$tag' is not [a-z_]+"
  fi
  [ -n "$v" ] || die "$MATRIX has no entry for $name"
  [ -z "$extra" ] || die "$name: too many fields in $MATRIX"
  [[ $file =~ ^[A-Za-z0-9_][A-Za-z0-9_./-]*\.zip$ && $file != *..* ]] || die "$name: the file '$file' is not a relative .zip path"
  [[ $sha256 =~ ^[0-9a-f]{64}$ ]] || die "$name: the SHA-256 '$sha256' is not 64 lowercase hex"
}

verify() {
  load "$1"
  [ -f "$2" ] || die "$1: no file at $2"
  if ! printf '%s  %s\n' "$sha256" "$2" | sha256sum --check --status; then
    rm -f -- "$2"
    die "$1: $file does not have the pinned SHA-256 $sha256; the file is deleted"
  fi
  echo "$1: $file verified (SHA-256 $sha256)"
}

case ${1:-} in
  images) names | json ;;
  entries) { echo emulator; names; } | json ;;
  get)
    load "${2:?entry}"
    case ${3:?field} in
      file) echo "$file" ;;
      sha256) echo "$sha256" ;;
      key) echo "android-mirror-$2-$sha256" ;;
      api | tag)
        [ "$2" != emulator ] || die "the emulator has no $3"
        if [ "$3" = api ]; then echo "$api"; else echo "$tag"; fi
        ;;
      *) die "unknown field '$3'" ;;
    esac
    ;;
  fetch)
    load "${2:?entry}"
    out=${3:?out}
    mkdir -p "$(dirname "$out")"
    curl -fsSL --retry 3 --max-time 1800 -o "$out" "$BASE$file"
    verify "$2" "$out"
    ;;
  verify) verify "${2:?entry}" "${3:?file}" ;;
  *) die "usage: android_images.sh images | entries | get <entry> <field> | fetch <entry> <out> | verify <entry> <file>" ;;
esac
