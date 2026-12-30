<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Intermediate preloading (§7.4)

Normative: §7.4, Mozilla's intermediate preload, which §7.4 points to, so a citation of §7.4 means this file. Section
numbers here are the core's, flow and decision steps are §5.1's, and "the store" is [store.md](store.md). Everything
here is M2 scope (0.4); the test rows are test-plan.md's "M2: intermediate preloading" block, walker fixtures (at) to
(aw) and data-path fixtures (i) and (j).

**The dataset.** `Dataset.INTERMEDIATES` is Mozilla's `security-state/intermediates` Remote Settings collection, whose
records each name one CA certificate attachment. It is signed by `onecrl.content-signature.mozilla.org`, like every
security-state collection, and verified under §7.1 unchanged: `monitor/changes` and the changeset, `_expected`,
`_since`, the content signature and its x5u chain, the reset-and-retry, and the rollback guard with its watermark
(`PreloadSyncTest`). The Remote Settings source syncs it in every sync, with no opt-out, as Firefox does on desktop
and Android; `collection(INTERMEDIATES, name)` names its collection, `intermediates` by default
(`MozillaRemoteSettingsTest`). It has no channel, so its keys sit under `intermediates/all/` (§7.1, `PreloadStoreTest`). It has no seed: the
seed archive and the data artifact carry `CRLITE` and, in `seedFormat` 2, `ONECRL`, never this dataset, which has no generation until its first install
(data-path fixture (j)). The presets neither require it nor list it in the staleness map, so `NO_DATA` and `STALE`
never fire for it unless a policy adds it (`RevoktPolicyTest`).

**The sync.** `INTERMEDIATES` is the third dataset of each Remote Settings sync, after `CRLITE` and `ONECRL`, under
§7.1 "Datasets in one sync": its own `updater.json`, watermark and cursor, the source's one backoff and
`consecutiveFailures`, and `SyncResult.dataset` naming it when its outcome is the sync's (`MultiDatasetSyncTest`; data-path
fixture (j)).

**Records.** Every record of a verified changeset is schema-checked before any state change (§7.1;
`PreloadSchemaTest`): `id` is a string, `derHash` is a string, and `attachment` is an object whose `hash` is 64
lowercase hex digits, whose `size` is a non-negative integer and whose `location` is a string, joined to the attachment
base as a CRLite attachment's is. Nothing else is read: not `derHash`'s value, `attachment.filename`,
`attachment.mimetype`, or the older records' `subject`, `subjectDN`, `pubKeyHash`, `crlite_enrolled` and `whitelist`.
A CRLite or OneCRL record fails this schema (data-path fixture (i)), and an intermediates record fails CRLite's
(data-path fixture (g)), so a changeset served on the wrong collection's URL is `SCHEMA_REJECTED` and advances
nothing. The record cap is `MAX_PRELOAD_RECORDS` (8,192), a public `RevoktLimits` cap raised by
`limits { maxPreloadRecords }` (Java `maxPreloadRecords(…)`; §5.1 limits table); `MAX_CHANGESET_RECORDS` does not apply to this dataset, and a changeset over the cap is
`TOO_MANY_RECORDS` before any body is fetched. A record whose `size` exceeds `MAX_X5U_BYTES` is
`ATTACHMENT_OVER_CAP` before any body is fetched (`PreloadSchemaTest`).

**Attachments.** An install needs every record's attachment, each a blob under its signed `attachment.hash` (the
store). For each record a stored blob that re-hashes and has the record's signed `size` is reused; otherwise the bytes
come from the bundle or a fetch, are checked against the record's signed `size` and SHA-256, and are written one at a
time. A body over its cap, a
failed fetch or a mismatch fails the sync (`ATTACHMENT_OVER_CAP`, `ATTACHMENT_FETCH`, `ATTACHMENT_MISMATCH`): nothing
advances, the previous generation stays live, and the blobs already written are reused by the next sync (data-path
fixture (i)). **The bundle**: while no INTERMEDIATES generation is loaded, the sync first fetches
`<attachment base>bundles/<bucket>--<collection>.zip` (Mozilla's `security-state--intermediates.zip`), an unsigned body
capped at `MAX_FILTER_BYTES` and read under [seed-archive.md](seed-archive.md)'s "The zip the loader reads", with at
most 2 × the preload record cap + 1 central-directory entries, the cap as configured, in a central directory of at most
128 bytes per entry allowed (2,097,280 bytes at the default cap) in place of its 1 MiB; seed-archive.md's entry-name
rules do not apply. Mozilla's bundle of 2026-12-06 passes every clause, 3,702 entries in a 322,074-byte central
directory, and its 1,851 record entries match the live records (references.md, "#520 sources"; B148). For each
record it reads only the entry whose name is exactly the record's `id`, and those bytes count only when they match the
record's signed size and SHA-256. Entries named otherwise, Mozilla's `<id>.meta.json` among them, are never read. A
bundle that fails to fetch or to read, a missing entry and an entry that does not match are fetched per record from
`<attachment base><location>`; with a generation loaded no bundle is fetched (`PreloadBundleTest`).

**The generation.** The generation file is the store's, with `freshness` `LAST_VERIFIED_POLL` and `records` the whole
verified collection; `generationId` is `"<ts>"`. Load's step 2 schema-checks `records` with this schema under
`MAX_PRELOAD_RECORDS` over a `LAST_VERIFIED_POLL` file from no seed, its step 3 reads every record's blob, re-hashed and
of its signed `size`, one at a time, and its step 4 builds the preload set from them as they are read (below), in place
of `index.bin` and `GenerationFiles`; no INTERMEDIATES generation reaches `prepare()` (§3.2). An install is: the pointer
and the generations it names read (store.md), the bodies, the generation file, its load-back, the publication of the
generation with its preload set, every index republished with the set before the generation is served ("The preload
set"), the pointer flip and `updater.json`. A generation whose preload set fails to build is a failed load, and nothing of it is
published (`PreloadStoreTest`).

**Freshness** (`LAST_VERIFIED_POLL`; `PreloadFreshnessTest`). `DataState.sourceTimestampMillis` is the local time at
which a sync last verified the content signature over the served records, by an install or by an `UNCHANGED` whose
changeset verified, kept as the dataset-level `datasetVerifiedPollAtMillis` in `updater.json` beside the watermark, and
`ageMillis` is measured from it. An `UNCHANGED` of a generation the pointer does not name as `live` (one served in its
place) restarts its age in memory only; a load reads the stored time only for the pointer's `live`, only while the
configured source's `lastVerifiedLastModified` is its signed `<ts>` and that source's `lastVerifiedAtMillis` is the poll
time, which every verified poll stamps, and otherwise ages it from that `<ts>` (store.md, B169). A 304 verifies nothing, so this dataset never sends `If-None-Match`: every poll fetches
the changeset, with `_since` the served `<ts>` while a generation is served, and a `_since` changeset with no changes
verifies over the stored records (§7.1 "Datasets in one sync"). The rollback floor, `UNCHANGED` and `_since` (§7.1, the store) read the generation's
signed `<ts>`, never `sourceTimestampMillis`. `fromSeed` is always false.

**The preload set** (`PreloadIndexTest`). The loader reads each record's blob with the x5u body reader
([x5u-chain.md](x5u-chain.md)). A body holding exactly one `CERTIFICATE` block gives one certificate, read as a
presented candidate is (`MAX_CERT_BYTES`, §9.2 strict DER, the parser); a record whose body holds any other number of
blocks, or whose certificate is over the cap, not strict DER or unparseable, is left out, and the count left out is
logged once per generation at `WARN` through `RevoktLogger`. The **preload keys** are the `SHA-256(rawSpki)` of the
certificates kept. One immutable preload set per generation is shared by every trust manager's `CandidateIndex` and by
`Evaluator.evaluate`: publishing it republishes each index with its anchors as they are and the new set, under a new
`AnchorSnapshot.id` whose `preloadGenerationId` names the generation, so the next evaluation reads the new index, and no
anchor is read again. The set and its candidates are built at Load's step 4, so a set that does not build is a
failed load; republishing prepares every index's replacement before anything changes, then assigns them all with the
generation's publication, and a failure while preparing publishes nothing (an install fails before its pointer flip, a
load or a reset serves what it served), every reader keeping the previous set. A new set is
republished before its generation is published, so the state, readiness and a handshake that read the generation find
every index holding its set; a publication that serves no `INTERMEDIATES` generation (a reset that left none)
unpublishes the set once the generation is no longer served, every index republished with none, so until then every
index holds the set the generation reference serves. Either way an evaluation that read its index before the
republication reports that index's set, its walk, its split and its data state alike. A later publication of the same
generation (an `UNCHANGED` poll) republishes nothing and its metadata, the verified-poll time included, becomes the held
publication's; an evaluation reports the metadata of the publication its index holds, never another publication's of
the same `<ts>` (a reinstall after a reset). Republication runs on every loader write, `close()`'s included, and not
for `close()`'s final clear, after the loader has stopped. A `refreshAnchors()` rebuild keeps
the published set, rebuilds and republications run on the loader one at a time, and a rebuild keeps the current
snapshot and id only when its anchors' `sha256`, its `preloadGenerationId` and the shipped roots it read (§4.1) equal the current ones
(`RefreshAnchorsTest`). `Verdict.dataStates[INTERMEDIATES]` is the state of the set held by the index the decision read at flow step 2
(`PreloadIndexTest`).

**The walk** (decision step 5; walker fixtures (at) to (aw)). At every depth the preload certificates are candidates
after the anchors and the presented certificates, related, deduplicated and checked as every candidate is (§5.1
deferral rule and "Why this is sound"), each exploration charged to `MAX_EXPLORED`. A preload candidate whose link
verifies is not a terminal while an anchor may be reached through it: the walk continues from it, and when that search
ends with no anchor, the path from the leaf to it is recorded as a `PRELOAD` path, only the first recorded being kept
(the re-walk yields every one, [onecrl.md §4](onecrl.md#4-the-l1l2-path-layer)), and the walk goes on; a search ends
before the search it was continued from, so of nested preload certificates the path to the one nearest the root is
kept. The walk ends at the first `ANCHOR` path, which is `Found` with that path alone, or
at an exhausted budget, which is `Budget`; either drops a recorded `PRELOAD` path. A walk that reaches no anchor is
`NotFound` when it recorded no `PRELOAD` path, and otherwise goes to decision step 6 first, beside step 6's
`FallbackNotUsed` unless a fallback path is used: a fallback path decide can use is `Found([fallback], usedFallback =
true)`; failing that, an `ANCHOR` path through a certificate that is not strict DER (step 6's search for one, which
does not skip them, is decide's, not step 8's re-walk) makes it `NOT_DER`, and that search spending its budget
`PATH_BUDGET_EXCEEDED`; otherwise the `PRELOAD` path is `Found` with `terminalKind = PRELOAD` and `anchorCertSha256 = null`
(§5.1 invariant). A `PRELOAD` path is a found path for L3, so `NO_ISSUER` does not fire for it. A walk with no path at
all, where a path through a presented certificate that is not strict DER exists, is `NOT_DER` (§5.1 step 6) when that
path ends at a preload certificate as when it ends at an anchor (walker fixture (au)). A `PRELOAD` path that stands only
because such a certificate was skipped, and hides an L1/L2 hit, is `NOT_DER` at step 8
([onecrl.md §4](onecrl.md#4-the-l1l2-path-layer) "Certificates that are not strict DER").

**The `NOT_ENROLLED` split** (decision step 8; `EnrolmentSplitTest`). When the engine answers `NOT_ENROLLED` for an
evaluated key and the decision's index holds a preload set, the key is looked up among the preload keys: a key among
them fires `NOT_ENROLLED`, any other key fires `ISSUER_UNKNOWN_TO_MOZILLA`, and never both for one key. With no
INTERMEDIATES generation, `NOT_ENROLLED` fires. The collection holds no roots, so a leaf issued directly by a root
fires `ISSUER_UNKNOWN_TO_MOZILLA`. The upki engine never answers `NOT_ENROLLED` (§3.2's class collapse), so neither rule
fires on it (§9.3). Both rules are exemptable, and `exemptAnchors` covers both (§4).

**Android** (§5.2; `AndroidTrustManagerDeviceTest`). Where the walker meets the named residual, a missing intermediate
or cross-certificate that the served preload set holds completes the walk: an `ANCHOR` path when it leads to an anchor,
and a `PRELOAD` path under a `<domain-config>` whose own `<trust-anchors>` `getAcceptedIssuers()` does not return. A
missing certificate outside the set, or any before the first install, still yields `NO_ISSUER(PLATFORM_ONLY)`.

**The eMudhra suite** (`EmudhraSuiteTest`; test-plan.md "M2: intermediate preloading"). The October 2026 eMudhra
compromise is replayed from recorded public data under `DEFAULT` and `STRICT`, through every M2 layer that applies: the
eight leaves of "EM DV TLS CA - G3B" in the CT seed corpus that are not strict DER or fail the keyability profile,
presented with G3B's two CCADB certificates under their roots (six are `NOT_DER`; the two that fail K8 are walked and
rejected by the denylist, §5.1 decision step 3, B139); the OneCRL records Mozilla published for the compromise,
from the recorded OneCRL collection that lists them; and the intermediates collection as recorded on 2026-10-23, which
holds none of the listed intermediates. Where no real chain exists, a stand-in CA named like each listed intermediate
signs fixture leaves under a fixture root with a fixture key; no key is recovered or used from the incident. On the
Android plain delegate the omitted-intermediate case with a keyable stand-in leaf, where the platform accepts the
chain and the fallback does not complete a path, ends with no usable path as `NO_ISSUER(PLATFORM_ONLY)`: its rule
allows in `DEFAULT` and rejects in `STRICT` (§10 residual 19).

**Residual** (§10 residual 17). Remote Settings carries no signed time, so `LAST_VERIFIED_POLL` cannot detect a replay:
a party that replays an older, validly signed changeset keeps `ageMillis` low while holding back newer records, until
the x5u signer leaf in that changeset leaves its validity and the sync fails with `CLOCK_SKEW` (`PreloadFreshnessTest`).
