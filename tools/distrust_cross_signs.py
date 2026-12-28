# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
"""Certificates a dated root issued whose key also leads to a root NSS trusts with no date (docs/design/distrust.md §5).

A browser stops at its own copy of the undated root. A platform store that lacks that root reaches the dated one, and
the distrust date then rejects a chain the browser accepts, unless another certificate of the key is at hand. Run this
when a key is added to `distrust.json`, and look at each case it prints before the release.

It reads CCADB's exports, which are not in this repository (https://www.ccadb.org/resources, or `issuer/ccadb-all` of
revokt-corpus): the all-records CSV and the PEM CSVs. A case is a live, unrevoked CA certificate that CCADB does not say
is for something else than server authentication (it derives those bits from the root, so under a removed root they are
blank), issued directly by a key of `distrust.json`, whose own key is, or through its other certificates leads
to, a root of `certdata.txt` with server trust and no date.

  uv run --no-project python -I tools/distrust_cross_signs.py --dates distrust.json --certdata certdata.txt
    --records AllCertificateRecordsCSVFormatv4.csv --pems <dir of CSVs> [--on YYYY-MM-DD]

Prints the certificates it looked at and each case, and exits 0: a case is for a person to judge. Python 3.10 or later,
standard library only.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import distrust_history as nss  # noqa: E402 (the directory of this file, which -I leaves out)


def spkis(pems: Path) -> dict[str, str]:
    """Each certificate's key hash by its fingerprint; one whose DER this reader cannot walk has none."""
    out = {}
    for path in sorted(pems.glob("*.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                body = "".join(row["X.509 Certificate (PEM)"].split("-----")[2].split())
                try:
                    out[row["SHA-256 Fingerprint"].lower()] = nss.spki_sha256(base64.b64decode(body))
                except (nss.HistoryError, IndexError, ValueError):
                    continue
    return out


def undated_roots(certdata: str) -> set[str]:
    """The keys NSS trusts for server authentication with no date."""
    trusted = set()
    for block in certdata.split("CKA_CLASS CK_OBJECT_CLASS ")[1:]:
        if block.startswith("CKO_NSS_TRUST") and "CKA_TRUST_SERVER_AUTH CK_TRUST CKT_NSS_TRUSTED_DELEGATOR" in block:
            trusted.add(identity(block))
    out = set()
    for block in certdata.split("CKA_CLASS CK_OBJECT_CLASS ")[1:]:
        if block.startswith("CKO_CERTIFICATE") and identity(block) in trusted:
            for key, (_, after) in nss.roots("BEGINDATA\nCKA_CLASS CK_OBJECT_CLASS " + block).items():
                if after is None:
                    out.add(key)
    return out


def identity(block: str) -> str:
    """An object's issuer and serial number, which a certificate and its trust object share."""
    start = block.index("CKA_ISSUER MULTILINE_OCTAL")
    return block[start:block.index("END", block.index("CKA_SERIAL_NUMBER", start))]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Cross-signs of undated roots by dated ones")
    parser.add_argument("--dates", type=Path, required=True)
    parser.add_argument("--certdata", type=Path, required=True)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--pems", type=Path, required=True)
    parser.add_argument("--on", type=datetime.date.fromisoformat, default=datetime.date.today())
    args = parser.parse_args(argv)
    dated = {a["spkiSha256"] for a in json.loads(args.dates.read_text(encoding="utf-8"))["anchors"]}
    undated = undated_roots(args.certdata.read_text(encoding="utf-8")) - dated
    key = spkis(args.pems)
    with args.records.open(encoding="utf-8", newline="") as f:
        records = {r["SHA-256 Fingerprint"].lower(): r for r in csv.DictReader(f)}
    today = args.on.strftime("%Y.%m.%d")

    def live(r: dict) -> bool:
        return (r["Revocation Status"] == "Not Revoked" and r["Valid To (GMT)"] >= today
                and (not r["Derived Trust Bits"] or "Server Authentication" in r["Derived Trust Bits"]))

    issuers: dict[str, set[str]] = {}
    for fingerprint, r in records.items():
        if live(r) and fingerprint in key:
            parent = key.get(r["Parent SHA-256 Fingerprint"].lower())
            if parent is not None:
                issuers.setdefault(key[fingerprint], set()).add(parent)

    def undated_above(start: str) -> set[str]:
        """The undated roots [start] is or leads to, by keys, past no dated one."""
        seen, todo, found = {start}, [start], set()
        while todo:
            k = todo.pop()
            if k in undated:
                found.add(k)
            for up in issuers.get(k, set()) - seen - dated:
                seen.add(up)
                todo.append(up)
        return found

    direct = [f for f, r in records.items()
              if live(r) and f in key and key[f] not in dated and key.get(r["Parent SHA-256 Fingerprint"].lower()) in dated]
    cases = [(f, undated_above(key[f])) for f in sorted(direct)]
    print(f"{len(dated)} dated keys, {len(undated)} undated roots, {len(direct)} live CA certificates issued by a dated key")
    for fingerprint, found in cases:
        if found:
            r = records[fingerprint]
            print(f"case {fingerprint}: {r['Certificate Name']}, issued by {r['Parent Certificate Name']}, "
                  f"valid to {r['Valid To (GMT)']}, bits {r['Derived Trust Bits'] or 'unknown'}; leads to {', '.join(sorted(found))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
