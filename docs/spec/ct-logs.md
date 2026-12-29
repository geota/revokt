<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The Certificate Transparency log list (§7.6) [M3]

Normative: §7.6, which points here. Section numbers are the core's, "the store" is [store.md](store.md), and a **log** is
a Certificate Transparency log. Three rules read the list (core §5.7), and no preset requires it
(`CtLogsSyncTest` "a required CT_LOGS is NO_DATA until the list is installed").

**The dataset.** `Dataset.CT_LOGS` is Mozilla's `security-state/ct-logs` Remote Settings collection, one record per log.
A `remoteSettings` source syncs it in every sync, last, after `CRLITE`, `ONECRL` and `INTERMEDIATES`, with no opt-out
(`CtLogsSyncTest` "the list is synced last"); `collection(CT_LOGS, name)` names its collection, `ct-logs` by default
(`MozillaRemoteSettingsTest`). It is verified exactly as §7.1 verifies any collection, with its own `updater.json`,
watermark and cursor, and its generation is the generation file alone under `ct-logs/all/`, with `"<ts>"` as its id
(`CtLogsSyncTest`, `StoreLayoutTest`). It has no seed. Neither preset requires it or ages it, so `NO_DATA` and `STALE`
fire for it only when a policy adds it (`RevoktPolicyTest`, `CtLogsSyncTest`).

**Records** (`CtLogRecordsTest`). Every record of a verified changeset, and of a stored generation at load, is checked:
- `id`: a string, which only a tombstone can lack, as in OneCRL ([onecrl.md §2](onecrl.md#2-onecrl));
- `key`: a string, the standard base64 with padding of the log's public key. The bytes are exactly one
  SubjectPublicKeyInfo in strict DER, and one that names the curve P-256 is the 91-byte form: `id-ecPublicKey`,
  the named curve and an uncompressed point;
- `logID`: a string, the same base64 of the SHA-256 of `key`'s bytes;
- `operator`: a string;
- `admissible` and `crlite_enrolled`: booleans;
- `tiled`: a boolean, or absent, which means `false`.

No other member is read. The changeset is `SyncOutcome.FAILED` with `SCHEMA_REJECTED`, for this dataset alone, when a
record breaks one of these, when two records have one `logID`, or when there is no record; the live generation, the
watermark and the cursor stay (`CtLogsSyncTest` "a refused changeset leaves the live list"). A stored generation that
breaks one does not load. So a sibling collection served on the `ct-logs` URL never installs, though the content signature
names no collection (§7.1; `CtLogsSyncTest` "a sibling collection is refused"). A key of another type than P-256 is no
error: its log is loaded as one whose signatures cannot be checked. A P-256 key whose point is not on the curve, or a key
of another type with odd algorithm parameters, loads too, and such a log can verify nothing. There is no record cap: a
record has no attachment, and the changeset is bounded by `MAX_JSON_BYTES`.

**Which logs count.** A log counts when `admissible` and `crlite_enrolled` are both true. No other log is in the loaded
list, so an SCT that names one is an SCT of an unknown log (`CtLogRecordsTest`).

**Freshness.** A generation is `LAST_VERIFIED_POLL`: its age is the time since a sync last verified a `ct-logs` changeset,
0 when the clock is behind that time ([intermediates.md](intermediates.md) "Freshness"). Without a poll time of its own it
ages from its signed `<ts>`, or from the time it was loaded when that is earlier (`CtLogsSyncTest` "a signed time ahead of
the clock counts from the load"). A sync that verifies only the
source's other datasets does not renew it (`CtLogsSyncTest` "a poll that fails for the list alone does not renew it").
**The list is usable while its age is under 70 days**; at exactly 70 days it is not (`CtLogsUsableTest`). An unusable
list is kept and stays the live generation, so the next verified poll makes it usable again.

**Readiness.** No handshake waits for the list: while `CT_LOGS` alone is `pending`, `dataReady` is complete (§5.1;
`CtLogsReadinessTest` "a handshake never waits for the CT log list"). In the first sync the state is published
before the list is fetched. Any other dataset still `pending` then, a CRLSet not yet installed for example, holds the wait up to
`dataDeadline` as before, and the list's fetch comes before the CRLSet's.

**Residual.** As for the preload set, whoever can replay an old, validly signed changeset keeps the list usable until the
signer's certificate leaves its validity ([intermediates.md](intermediates.md) "Residual"). A changeset with other records, validly
signed at the live generation's `<ts>`, is read as `UNCHANGED`, as for every dataset; only the signer can make one.
