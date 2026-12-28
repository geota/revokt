# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""The roots that had a server distrust date in NSS's certdata.txt and have left it (onecrl.md §3, "The distrust dates").

NSS drops a root some time after its date, and the date with it, while platform stores keep the root. This script walks
every version of `lib/ckfw/builtins/certdata.txt` a clone of NSS holds, from the newest commit back, and lists each key
that is no longer in the file and had a `CKA_NSS_SERVER_DISTRUST_AFTER` date in the last version that held it: the `departed` list of
`data/denylist/distrust-history.json`, sorted by key. Per entry:
- `spkiSha256`: the SHA-256 of the root's SubjectPublicKeyInfo;
- `distrustAfter`: the last date NSS held for it, in seconds since the epoch;
- `nssCommit`: the last commit whose file held that date;
- `reason`: the root's label in the file and the commit that removed it.

  git clone --bare --filter=blob:none https://github.com/mozilla/nss nss.git
  uv run --no-project python -I tools/distrust_history.py --nss nss.git [--commit <hex>]
  uv run --no-project python -I tools/distrust_history.py --nss nss.git [--commit <hex>] --check data/denylist/distrust-history.json

Without `--check` it prints the list. With it, it exits 1 unless the file's `departed` list has exactly the script's
keys, dates and commits. The weekly job does not run this: it reads the committed file, and fails when a dated root of
the previous release is in neither certdata.txt nor `departed`. Python 3.10 or later, standard library only.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

CERTDATA = "lib/ckfw/builtins/certdata.txt"
FIRST_DATED = "CKA_NSS_SERVER_DISTRUST_AFTER"
OCTAL = re.compile(r"(?:\\[0-3][0-7]{2})+")
TIME = re.compile(rb"[0-4][0-9](?:[0-9]{2}){5}Z")


class HistoryError(Exception):
    """A version of the file, or the clone, is not what this script reads."""


def git(clone: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(clone), *args], check=True, stdout=subprocess.PIPE).stdout


def tlv(der: bytes, at: int) -> tuple[int, int, int]:
    """The tag at [at], the start of its contents and the offset after them."""
    if at + 2 > len(der):
        raise HistoryError("a certificate ends early")
    length, start = der[at + 1], at + 2
    if length >= 0x80:
        n = length & 0x7F
        length, start = int.from_bytes(der[start:start + n], "big"), start + n
    if start + length > len(der):
        raise HistoryError("a certificate ends early")
    return der[at], start, start + length


def spki_sha256(der: bytes) -> str:
    """The hash of the SubjectPublicKeyInfo TLV: the TBSCertificate's sixth field after its optional version."""
    _, tbs, _ = tlv(der, 0)
    _, at, _ = tlv(der, tbs)
    if der[at] == 0xA0:
        at = tlv(der, at)[2]
    for _ in range(5):
        at = tlv(der, at)[2]
    return hashlib.sha256(der[at:tlv(der, at)[2]]).hexdigest()


def seconds(value: bytes) -> int:
    if not TIME.fullmatch(value):
        raise HistoryError(f"a distrust date is not YYMMDDHHMMSSZ: {value!r}")
    t = datetime.datetime.strptime("20" + value.decode(), "%Y%m%d%H%M%SZ")
    return int(t.replace(tzinfo=datetime.timezone.utc).timestamp())


def certificates(text: str) -> list[dict]:
    """The attributes of each certificate object: octal blocks as bytes, anything else as its text."""
    lines, objects, i = text.split("\n"), [], 0
    while i < len(lines) and lines[i] != "BEGINDATA":
        i += 1
    i += 1
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        name, _, value = line.partition(" ")
        if name == "CKA_CLASS":
            objects.append({})
        if value.split()[-1:] == ["MULTILINE_OCTAL"]:
            octal = []
            while lines[i].strip() != "END":
                octal.append(lines[i].strip())
                i += 1
            i += 1
            joined = "".join(octal)
            if joined and not OCTAL.fullmatch(joined):
                raise HistoryError(f"{name} holds a line that is not octal")
            objects[-1][name] = bytes(int(o, 8) for o in joined.split("\\")[1:])
        else:
            objects[-1][name] = value
    return [o for o in objects if o.get("CKA_CLASS", "").endswith("CKO_CERTIFICATE")]


def roots(text: str) -> dict[str, tuple[str, int | None]]:
    """Each root's key, its label and its server date, if it has one."""
    found: dict[str, tuple[str, int | None]] = {}
    for cert in certificates(text):
        date = cert.get(FIRST_DATED)
        after = seconds(date) if isinstance(date, bytes) else None
        key = spki_sha256(cert["CKA_VALUE"])
        label = cert["CKA_LABEL"].partition('"')[2].rpartition('"')[0]
        if key in found and found[key][1] != after:
            after = found[key][1] if after is None else after
        found[key] = (label, after)
    return found


def departed(clone: Path, head: str) -> list[dict]:
    commits = git(clone, "log", "--format=%H", head, "--", CERTDATA).decode().split()
    if not commits:
        raise HistoryError(f"{clone} holds no {CERTDATA} at {head}")
    # The keys met so far, walking back: a key not among them was last held by the commit at hand.
    seen = set(roots(git(clone, "show", f"{commits[0]}:{CERTDATA}").decode("utf-8")))
    out: dict[str, dict] = {}
    newer = commits[0]
    for commit in commits[1:]:
        text = git(clone, "show", f"{commit}:{CERTDATA}").decode("utf-8", "replace")
        if FIRST_DATED not in text:
            break
        for key, (label, after) in roots(text).items():
            if key in seen:
                continue
            seen.add(key)
            # A root whose date NSS withdrew before it left has none to keep.
            if after is not None:
                reason = f"{label}: left certdata.txt in {newer[:12]}"
                out[key] = {"spkiSha256": key, "distrustAfter": after, "nssCommit": commit, "reason": reason}
        newer = commit
    return [out[key] for key in sorted(out)]


def facts(entries: list[dict]) -> list[tuple]:
    return [(e["spkiSha256"], e["distrustAfter"], e["nssCommit"]) for e in entries]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="The dated roots that have left NSS's certdata.txt")
    parser.add_argument("--nss", type=Path, required=True, help="a clone of https://github.com/mozilla/nss")
    parser.add_argument("--commit", default="HEAD", help="walk back from this commit")
    parser.add_argument("--check", type=Path, help="compare with this distrust-history.json")
    args = parser.parse_args(argv)
    try:
        entries = departed(args.nss, args.commit)
    except (HistoryError, subprocess.CalledProcessError) as e:
        print(f"distrust_history: {e}", file=sys.stderr)
        return 1
    if args.check is None:
        print(json.dumps(entries, indent=2))
        return 0
    held = json.loads(args.check.read_text(encoding="utf-8"))["departed"]
    if facts(held) != facts(entries):
        for name, extra in (("missing", set(facts(entries)) - set(facts(held))), ("extra", set(facts(held)) - set(facts(entries)))):
            for fact in sorted(extra):
                print(f"distrust_history: {name} in {args.check}: {fact}", file=sys.stderr)
        return 1
    print(f"distrust_history: {len(held)} departed roots, as {args.commit} gives them")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
