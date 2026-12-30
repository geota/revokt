<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# OneCRL, the bundled denylist and the L1/L2 path layer (§7.5, §5.5) [M2]

Normative: §7.5's OneCRL and bundled-denylist parts and §5.5's [M2] L1/L2 layer, which those sections point to, so a
citation of §7.5 for OneCRL or the denylist, or of §5.5 for L1/L2, means this file. Chrome's CRLSet, the other half
of §7.5, is [crlset.md](crlset.md), which defines what a CRLSet hit is and takes everything else about the layer from
§4 below. Section numbers outside this file are the core's; flow and decision steps are §5.1's. The references are
Firefox at `cac25a6fa321b0051932359b84c4e2fe3caabdc5`, Chromium at `87c0b533add1213dd5b7bbc6f2f3b1132941c1db` and
rustls-webpki 0.103.17 (references.md, "M2: OneCRL, the denylist and the path layer").

## 1. Datasets, rules and layers

| `Dataset` | Source | `Freshness` | `Rule` (class, `layer`, `exemptable`) | Layer |
|---|---|---|---|---|
| `DENYLIST` | the `revokt-denylist` data artifact (§3) | `ARTIFACT_DATE` | `DENYLIST` (`EVIDENCE`, `DENYLIST`, false) | L1 |
| `ONECRL` | Remote Settings `security-state/onecrl` (§2), and its seed | `LAST_VERIFIED_POLL` | `ONECRL` (`EVIDENCE`, `ONECRL`, true) | L2 |
| `CRLSET` | [crlset.md](crlset.md) | `NOT_AFTER` | `CRLSET` (`EVIDENCE`, `CRLSET`, false) | L2 |
| `DISTRUST_AFTER` | the `revokt-denylist` data artifact (§3 "The distrust dates") | `ARTIFACT_DATE` | `DISTRUST_AFTER` (`EVIDENCE`, `DISTRUST_AFTER`, true), `DISTRUST_AFTER_UNCHECKED` (`UNEVALUABLE`, `DISTRUST_AFTER`, true), core §4.2 | L5 |

`Rule.PRECEDENCE` holds the first three in the order `REVOKED`, `DENYLIST`, `ONECRL`, `CRLSET` at the head of the evidence group,
and each maps to `BasicReason.REVOKED` (§4; the §9 `Rule` test, `RuleGoldenTest`). Neither preset puts `DENYLIST` or `ONECRL`
in `requiredDatasets` or in its staleness map, so neither dataset fires `NO_DATA` or `STALE` unless a policy adds it
(`RevoktPolicyTest`; test-plan.md's 30-day-old OneCRL row). A consumer that adds one to `requiredDatasets` gets
`NO_DATA` while it has no generation, under §8's data rules (`OneCrlSyncTest`, `DenylistLoadTest`).

## 2. OneCRL

**The collection.** A `remoteSettings` source syncs `ONECRL` from the `onecrl` collection of its bucket
(`security-state`), the `MozillaRemoteSettings.Builder.collection(Dataset.ONECRL, …)` default, beside `CRLITE` in
every sync, with no opt-out, as Firefox registers its OneCRL client at startup (`RemoteSecuritySettings.sys.mjs:257-261`).
Its store segment is `onecrl/all/` (§4 `channel`; [store.md](store.md)): a generation is the generation file alone,
the verified records and the signature that verified them, with no blobs and no `index.bin`, and every store.md rule
about attachments and the index is void for it (`OneCrlSyncTest`, `StoreLayoutTest` "a OneCRL generation has no blobs"; fixture (oc1)).
Its `generationId` is `"<ts>"`, as an `INTERMEDIATES` generation's is, since no record is placed (§4 `DataState`).

**Verification.** Exactly §7.1: the changeset, `_since` delta, content signature with its x5u chain and its
`onecrl.content-signature.mozilla.org` SAN, rollback guard (the watermark per dataset, at `onecrl/all/updater.json`),
backoff and feed-failure accounting. `MAX_CHANGESET_RECORDS` bounds attachment fetches and does not apply: a OneCRL
record has no attachment, and the changeset is bounded by `MAX_JSON_BYTES` alone (`OneCrlSyncTest` "2,000 records
install"). **The records** (`OneCrlSchemaTest`, fixtures (oc2), (oc3)), read as Firefox reads them
(`RemoteSecuritySettings.sys.mjs:207-229`, `cert_storage/src/lib.rs:388-395`). Each record is an object with a string
`id` (§7.1's merge needs it; anything else makes the changeset `SyncOutcome.FAILED` with `SCHEMA_REJECTED`). §7.1's
earlier steps refuse most such changes first: a change that is not an object is `CHANGESET_MALFORMED`, and a record with
no string `id` that is not a tombstone leaves the payload no canonical form, `SIGNATURE_INVALID`. A tombstone with no
string `id` in a whole collection is left out of the signed payload, so the collection verifies as served and the
schema refuses it, `SCHEMA_REJECTED`. Each
record then gives at most one entry, by the first of two forms whose two members are both non-empty strings:
- `issuerName` and `serialNumber`: the DER bytes of an issuer Name and the content bytes of a serial INTEGER;
- else `subject` and `pubKeyHash`: the DER bytes of a subject Name and the SHA-256 of a SubjectPublicKeyInfo.

Each member is RFC 4648 §4 base64 with padding. A record with neither form is skipped, and so is a record whose chosen
form has a member that does not decode, which does not fall back to the other form; a `pubKeyHash` that is not 32
bytes can never equal a SHA-256 and is skipped too. A record with both forms is an issuer-and-serial entry only. A
skipped record is not an error: the changeset installs with the entries it gives, and the count skipped is logged once
per generation at `WARN` through `RevoktLogger`. Every other member, `enabled`, `details` and `schema` included, is not
read, so a record whose `enabled` is `false` is enforced like any other. Because the content signature binds no
collection id (§7.1), a sibling collection served as `onecrl` installs as whatever entries its records give, which
Firefox shares (§10 residual 18).

**One sync, several datasets.** `ONECRL` is the second dataset of each sync, after `CRLITE`, under §7.1 "Datasets in
one sync": one dataset's failure never stops the other's install (`OneCrlSyncTest` "a OneCRL schema failure leaves the
CRLite install"; fixtures (oc2), (oc4)), and each dataset's `updater.json` fields advance from its own outcome
([store.md](store.md)).

**The seed.** `seedFormat` 2 is `seedFormat` 1 ([seed-archive.md](seed-archive.md)) with three more fixed entries,
written after `index.bin` and before the attachments in the order `onecrl/records.json`, `onecrl/signature` and
`onecrl/x5u.pem`, which carry the `onecrl` collection as the CRLite entries carry `cert-revocations`: the canonical
signed payload byte for byte, the signature that verified and its x5u body (`OneCrlSeedTest`). `onecrl/records.json` is
capped at `MAX_JSON_BYTES` while inflating, the other two as `signature` and `x5u.pem` are. The entry set is fixed per
`seedFormat`, so a missing or extra entry fails the whole archive (`SEED_UNREADABLE`); once the entries read, the
`ONECRL` part is verified as a seed is (x5u validity at its own signed `<ts>`, §7.2) and schema-checked as above on its
own, and a failure of either part is `SEED_UNREADABLE` for that part's dataset alone (`RevoktWarning.dataset`), the other
part loading (`OneCrlSeedTest` "a OneCRL signature failure leaves the CRLite seed"; fixture (oc5)). The seed-load rule, the adopt scan
and `sync()`'s seed re-check apply per dataset ([store.md](store.md)). **A `seedFormat` 2 seed is the local data source
of `ONECRL`** for spec §4's configuration diagnostics and its sole-seed rule, as the seed is `CRLITE`'s: known from
`start()`'s header read, which `start()` follows with `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` for `ONECRL` again, so a
required `ONECRL` beside a `seedFormat` 1 seed fails `start()` under `ENFORCE` with `NO_DATA` rejecting; with `ONECRL` required under `ENFORCE`
and `NO_DATA` rejecting, the part loads inside `start()` when the `ONECRL` store holds no `live` that passes Load's steps
1 and 2, and one that leaves no `ONECRL` generation throws `SEED_UNREADABLE`; `SEED_PAST_REJECT_THRESHOLD` reads the
part's seed generation against `ONECRL`'s `fireStaleAfter` (spec §4 V and S bullets; `OneCrlSoleSeedTest`,
`OneCrlSeedSourceTest`). A seed's `ONECRL` generation keeps `freshness`
`LAST_VERIFIED_POLL`, with `fromSeed` true and `seedFormat` 2: a seed load is no poll, so the seed's install writes
`datasetVerifiedPollAtMillis` as the OneCRL part's signed `<ts>`, the one time the seed carries (a load that does not
read it under store.md's rule ages the generation from that same `<ts>`, B169), and `ageMillis` runs from it until a sync verifies the `onecrl` changeset, an `UNCHANGED` at the seed's `<ts>` included, which writes the local
time as for any generation ([intermediates.md](intermediates.md) "Freshness"; `OneCrlSeedTest`; fixture (oc5); B151).
When the job writes `seedFormat` 2 ([seed-archive.md](seed-archive.md) "The published format", B146), it writes the
OneCRL part from the `onecrl` changeset it fetched in the same run, refuses a OneCRL `<ts>` older than the previous
release's, or a seed without OneCRL after a `seedFormat` 2 release, releases a OneCRL `<ts>` newer than the previous
release's, or a first OneCRL part, even when every CRLite `<ts>` is unchanged, and applies §7.2's three-day bound to the
CRLite `<ts>` only (`test_seed_scripts.py`). The previous release's OneCRL `<ts>` is read
as §7.2 reads its CRLite one: its `onecrl/` entries verified again, and that `<ts>` equal to the release's attested
`onecrl.recordsLastModified` ([seed predicate version 2](../attestation/seed-v2.md)); a previous release in
`seedFormat` 1 sets no OneCRL floor (`SeedWriterTest`, `SeedTimestampTest`, `test_seed_scripts.py`; B152). Firefox bundles the same
collection and loads it at startup (`RemoteSecuritySettings.sys.mjs:262-275`, `services/settings/dumps/security-state/onecrl.json`).

**A OneCRL hit** on a certificate, the L2 test of §4 (`OneCrlMatchTest`, fixture (oc6)): a record whose `issuerName` and
`serialNumber` bytes equal the certificate's `rawIssuer` and `rawSerial` exactly, or whose `subject` and `pubKeyHash`
bytes equal its `rawSubject` and `SHA-256(rawSpki)` exactly (§5.5's fields; no name canonicalisation, the serial's
sign byte and leading zeros kept), as Firefox's `GetRevocationState` keys them (`NSSCertDBTrustDomain.cpp:1770-1793`,
`cert_storage/src/lib.rs:405-440`). Every certificate on a path is tested, the anchor included
(`NSSCertDBTrustDomain.cpp:477-517`, called first for every certificate, `pkixcheck.cpp:961-967`).

## 3. The bundled denylist

**What it holds.** The union of the SubjectPublicKeyInfo denylists compiled into two deployed verifiers, as SHA-256
hashes of the SPKI TLV (`DenylistJobTest`):
- Chromium's `kSPKIBlockList` (`net/cert/cert_verify_proc_blocklist.inc`), which Chromium merges into every CRLSet,
  the built-in one used before any download included, and tests against every certificate of every path
  (`net/cert/crl_set.cc:350-365, 511-518`; `net/cert/internal/revocation_checker.cc:340-381`), each 32-byte array
  taken as it is;
- rustls-webpki's `DISTRUSTED_SPKIS` (`src/verify_cert.rs:929-939`), the SPKI contents without tag and length, which
  webpki tests against every certificate and anchor of every path (`src/verify_cert.rs:66-71, 86-91`), each file
  wrapped as a DER SEQUENCE and hashed.

Neither list has an exemption in its verifier. The denylist holds no other entry.

**The artifact.** `revokt-denylist` is a data artifact of §7.2's job: date-versioned `YYYY.MM.DD`, weekly, attested, not
in the BOM, a jar holding only the manifest, `META-INF/LICENSE-DATA` with each input's licence, and two stored files,
`/revokt/denylist.json` and `/revokt/distrust.json` ("The distrust dates" below; `DataArtifactPluginFunctionalTest`). The denylist is compact JSON with the members, in this order,
`denylistFormat` (the integer 1), `date` (the version), `inputs` and `spkiSha256` (`DenylistJobTest`):
- `inputs`: `[{"name":"chromium","commit":<40 lowercase hex>,"sha256":<64 lowercase hex of the .inc file>},
  {"name":"rustls-webpki","version":<the crates.io version>,"cksum":<the crates.io index checksum of the .crate>}]`;
- `spkiSha256`: every entry as 64 lowercase hex, strictly ascending.

The job reads Chromium's `main` and rustls-webpki's newest release on crates.io (neither yanked nor a pre-release,
B173) at its run time, verifies the `.crate`
against the index checksum, extracts Chromium's list by the rules above and checks webpki's against the repository's
pin (the SHA-256 of `src/verify_cert.rs` and of each file the list names, as read at 0.103.17; the maintainer's
decision of 2026-12-16, B173): with every hash equal it takes the pinned hashes, and any difference fails the run,
naming the version and the changed files, for the maintainer to review and re-pin. It records the inputs, and releases only when
`spkiSha256` or the distrust file's `anchors` differ from the previous release's (one that drops an entry fails unless the maintainer names exactly
the dropped entries, B173); the GitHub attestation binds the jar, and with it the inputs it names,
to the run, under SLSA provenance and the [denylist predicate](../attestation/denylist-v2.md) (B152; `DenylistJobTest`, `DataArtifactPluginFunctionalTest`, fixture (dl3)). Anyone can rebuild the file from the inputs it names
and compare it byte for byte.

**Authenticity is the project's attestation, which revokt does not verify at run time; the denylist is
availability-only**: it can add a `DENYLIST` hit and nothing else, never removes a hit or a rule another layer fires,
and takes no part in path building, so the worst a forged denylist does is reject chains (§10).

**Loading** (`DenylistLoadTest`, fixtures (dl1), (dl2)). `start()` reads `/revokt/denylist.json` through `SeedSource::class.java.classLoader`,
then the thread context loader, synchronously before the lifecycle flip, so no handshake past flow step 1 runs without
it; there is no configuration member. For the configuration diagnostics in spec §4, a bundled denylist is a local
data source when the resource is present, including when unreadable; before the read, a failed resource lookup is
not treated as absence. Each validation pass that needs denylist presence observes it once. After the read, its
presence is the completed read's outcome for the life of the instance. Before the flip, startup reconciles the
configuration WARNINGs with that outcome; a resource that disappears after initial validation does not throw at
this step (`DenylistStartTest`). Absent from the classpath, `DENYLIST` has no generation and no loading warning. A file over
`MAX_JSON_BYTES`, one that is not that JSON (a `denylistFormat` other than 1, a `date`
that is not a calendar date, an entry that is not 64 lowercase hex, entries not strictly ascending, a member missing or
another member; member order and whitespace are not read, B162), or one whose read or parse
throws short of a fatal error, is ignored with the sticky warning `SEED_UNREADABLE` with `dataset = DENYLIST`, and
`start()` does not throw for it; warnings and logs name the failed clause or operation and exception class, never
file contents or exception text (`DenylistStepTest`); `inputs` is not read. A loaded file is the `DENYLIST` generation
for the life of the instance: `generationId` is its `date`, `sourceTimestampMillis` that date at 00:00 UTC, `fromSeed`
false and `seedFormat` null; it is never stored and never synced.

**A denylist hit** on a certificate, the L1 test of §4 (`DenylistMatchTest`): `SHA-256(rawSpki)` is in `spkiSha256`.

**The distrust dates** (`DistrustJobTest`, `DistrustLoadTest`, `DistrustStartTest`; what they decide: core §4.2). The jar's second file,
`/revokt/distrust.json`, holds the roots Mozilla trusts only for certificates issued up to a date. It is compact JSON with the
members, in this order, `distrustFormat` (the integer 1), `date` (the version of the run that wrote it), `inputs` and `anchors`:
- `inputs`: `[{"name":"nss","commit":<40 lowercase hex>,"sha256":<64 lowercase hex of certdata.txt>},
  {"name":"history","sha256":<64 lowercase hex of distrust-history.json>}]`;
- `anchors`: `{"spkiSha256":<64 lowercase hex>,"distrustAfter":<whole seconds since the epoch>}`, strictly ascending by key.

The job reads NSS's `master` commit and `lib/ckfw/builtins/certdata.txt` at it, the file Firefox compiles in, and
`data/denylist/distrust-history.json`, a reviewed file of the repository. Its rules, each of which fails when it does not hold:
- `certdata.txt` is read by a strict grammar of its objects, attributes and values, whole. `CKA_NSS_SERVER_DISTRUST_AFTER` is
  `CK_BBOOL CK_FALSE` or the 13 bytes `YYMMDDHHMMSSZ` of a real time in 2000 to 2049; an object without the attribute has no
  date, as NSS reads it.
- Every root with a server date counts, whatever its trust bits. Certificates of one key agree on the date; one with neither a
  date nor server trust has no say.
- The history's `departed` lists the dated roots that left `certdata.txt`, each with the last commit that held it
  (`tools/distrust_history.py` finds them again from NSS's repository), since a root's date leaves with it. A root whose date
  NSS withdrew before it left is not one of them. Its `corrections`
  override a key, last; a null date removes it. Each names in `answers` the date it corrects, NSS's or the departed list's, null for
  none, and fails once that is another one, so it never undoes a date NSS sets later. A `departed` key that is in `certdata.txt` again, a key twice in a list,
  and a correction that changes nothing fail, so neither list goes stale.
- Against the previous release a key that is gone or a later date fails unless `corrections` names it. So when NSS drops a dated
  root, a person records it in `departed`, and when NSS takes a date back or moves it later, a correction that says the same agrees to
  it; that one changes nothing only once a release holds it. An earlier date or a new key passes.

A failure here, a history file that cannot be read included, does not stop a denylist update: the jar then keeps the previous release's `distrust.json`, older `date` included, and the
workflow's last job fails, naming the reason, for a person to look. With no previous release the whole run
fails, and so does one that would keep dates whose NSS licence is no longer the pinned one, as after a re-pin: the maintainer
changed the pin and has to look.

The loader reads the file as it does the denylist's ("Loading" below applies, with `dataset = DISTRUST_AFTER`), each file on its own: one absent, unread
or refused leaves the other loaded. Beside the members and their forms, it refuses an empty `anchors` and a `distrustAfter` that is not
an integer from 1 to 253402300799. A jar older than the dates has no such file, which is no warning. The dates do not expire: a file
stays in force for as long as the app ships it.

A forged file can add hits, which reject chains, or leave them out, which returns the app to the platform's answer. A hit that moves
`Verdict.path` can also bring an exemption by anchor into play (core §10 residual 21).

## 4. The L1/L2 path layer

**Where it runs.** L1 and L2 run at decision step 8 over every path found for the chain: the first walk's, a `PLATFORM`
chain, step 2's anchor leaf, a fallback path, and every path the re-walk completes (`PathLayerTest`). On each path every
certificate from the leaf to the terminal is tested, the anchor or a `PRELOAD` terminal included, with the bytes the path
holds: presented, the anchor snapshot's or the preload's, and on a `PLATFORM` or fallback path the platform's or the
fallback's own certificates, which may be neither presented nor anchors. Each L1 and L2 dataset with a generation is
tested; a dataset with none tests nothing, and a hit needs no other dataset.

**With no path** (`NoPathLayerTest` and `NoPathAnchorTest`, fixtures (np1) to (np7); `NoPathPropertyTest`; `NoPathEvidenceTest`, over the JDK's
trust manager and TLS; B180). When the decision ends `NO_ISSUER` or `PARSE_FAILED` with no path to test, L1 and L2 test
every presented certificate the parser reads, and every anchor that issued a presented one, on every binding. Without
this the holder of a listed CA's key could issue a sub-CA that revokt's issuer rules refuse and the platform accepts,
and the listed certificate, presented in the same handshake or held as an anchor, would be tested by nothing.
- **Which certificates.** All of them, the leaf included, not only those a name links to the leaf: the platform found
  its path by its own rules, and a name comparison that differs from the platform's would reopen the hole. An honest
  chain revokt cannot build that also carries a listed certificate it does not use is rejected; that cost is accepted.
- **The outcome.** Each hit is a `PathHit` with `onReportedPath` false, and its rule fires beside the status's own. The
  status, its reason and `Verdict.path` do not change. No clean-path rule applies: there is no path that could be clean.
- **A CRLSet serial** needs its parent's key ([crlset.md](crlset.md)). With no path no certificate is known to be the
  parent, and a serial is unique within its issuer only, so a serial listed under the key of another presented
  certificate or of an anchor in the snapshot counts when that key verifies the certificate's signature, or may have
  made it ("undecided" below).
- **An anchor that was not presented** is listed in vain unless it is looked for: the platform needs no copy of it. Each
  anchor in the snapshot is tested, without the serial clause, as a found path's terminal is, and a hit counts only when
  the anchor's key verifies a presented certificate, so a listed anchor that merely is in the store rejects nothing.
  A certificate the parser rejects is verified too, by its envelope alone: the TBS bytes, the outer
  `signatureAlgorithm` and the signature. It names no issuer to compare, so an undecided link to it counts when the key's
  family fits; and one whose envelope does not read either, or that is over `MAX_CERT_BYTES`, may be any anchor's, so
  beside it every listed anchor in the snapshot counts. With every
  presented certificate readable an unrelated listed anchor never rejects. The remaining cost, accepted: a store that
  holds a listed anchor rejects a chain with no path that carries such an unreadable certificate, whoever issued it.
- **An undecided link** is one where the verifier answers `UNSUPPORTED` or throws, one past the bound below, or one where
  its `INVALID` may be a refusal. §3 has the verifier answer `INVALID` for much it never evaluates, and the platform
  verifies some of it: JDK 17, 21, 25 and 27 by default accept a CA certificate signed with SHA-1, with SHA3-256, with
  PSS on another salt length or MGF1 hash, or under an `id-RSASSA-PSS` key, and an ECDSA value whose INTEGER is negative
  (`NoPathEvidenceTest`). `INVALID` therefore says that another key signed only for RSA PKCS#1 v1.5 and ECDSA with
  SHA-256, SHA-384 or SHA-512 and no parameters, and for §3's three PSS encodings, under an `rsaEncryption` key or one on
  P-256, P-384 or P-521, an ECDSA value being in range and strict DER (`EvaluableTest`). An undecided issuer counts only
  if it is related to the certificate as a candidate is (§5.1: raw or canonical subject, or SKI; the canonical form is the
  one SunJSSE compares) and its key's family (§3) can have made the signature. Every link the platform accepted passes
  both. The cost: a listed CA whose name an unlisted one also bears counts for what the other signed that way.
- **One known difference.** `revokt-bc` refuses an RSA modulus divisible by 3, which the JDK does not, and that counts as
  "another key". It matters only for a listed CA whose own modulus has that factor, which its key holder cannot choose later.
- **The bound.** Only a listed serial's parents and the listed anchors are verified, at most `MAX_EXPLORED` signatures
  per decision, apart from the walk's; past that every link is undecided. A key whose family cannot have made the
  signature is not verified, and a repeated certificate is verified once, so repeats spend nothing.
- **Behind a leaf the parser rejects**, where step 3's presented cut never ran, the same limits bound what is parsed:
  the certificates within `MAX_PRESENTED`, in order while their encodings fit `MAX_PRESENTED_BYTES`. The leaf and any
  certificate over `MAX_CERT_BYTES`, which is never parsed, do not count toward the bytes. When a certificate is past
  either limit the decision ends `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)` in place of `PARSE_FAILED`, as any other
  leaf's chain does there, and the certificates within the limits are still tested. They serve this layer only: the
  exemptions' `PresentedChain` and the `DEBUG` line are as without it.
- **A caller's `verifiedPath`** whose leaf does not parse is ordered and holds its anchor: the next certificate is the
  parent, nothing is verified, and no snapshot is read.
- **One failure hides nothing.** A certificate that does not parse is not tested, and a matcher that throws is the
  boundary's `ENGINE_ERROR` beside every other hit (§5.5).
- **What stays untested.** A certificate that was not presented, such as an intermediate the server omits and the
  platform finds elsewhere (§10 residual 19, `EmudhraSuiteTest`); and a chain that ends `NOT_DER`, or `PATH_BUDGET_EXCEEDED`
  with a leaf the parser reads, which both presets reject.

This is stricter than the references, which test only the certificates of a path they build and fail when there is none:
revokt's `DEFAULT` allows `NO_ISSUER` and `PARSE_FAILED`, so it must look at the certificates itself.

**A leaf outside the keyability profile** (`PathLayerTest`, fixtures (pu1) to (pu3); B139) is walked like any leaf,
so the layer tests its paths. Its status stays `PARSE_FAILED(PRODUCER_UNKEYABLE)` where any leaf's would be `FOUND` or
`NO_ISSUER`, and no key is queried for it, so the re-walk adds no key for L3 (§5.1 decision step 3, which also states
the exception, an MTC path). With no
path found it is tested as "With no path" says, as is the chain of a leaf that does not parse or is oversize. A leaf
that is not strict DER is `NOT_DER`, and the layer tests nothing for its chain.

Firefox defers an end-entity error while it tests OneCRL on every issuer candidate (`pkixbuild.cpp:291-303, 344-357`;
`NSSCertDBTrustDomain.cpp:476-513`). Chrome parses such a leaf and checks its CRLSet on every path
(`revocation_checker.cc:340-381`). webpki checks its distrusted SPKIs on every certificate of a candidate path, after
the leaf's own validity (`src/verify_cert.rs:66-75`).

**Hits.** Each (rule, certificate, record) that hits is one `Finding.PathHit` (§4): `rule` and `dataset` the layer's,
`certSha256` the SHA-256 of the certificate's DER, `onReportedPath` whether this hit was made on `Verdict.path` (a CRLSet
serial hit depends on the path's parent key, so its certificate can lie on `Verdict.path` with the hit made on another), and
`recordId` the OneCRL record's `id` (null for the denylist; [crlset.md](crlset.md) for CRLSet). A certificate on several
found paths gives one finding per (rule, certificate, record). PathHits are ordered by path in the order found, then
leaf to terminal, then by rule precedence (`PathLayerTest`); with no path, in presented order, then the anchors in snapshot order, then by
rule precedence.

**In date** (`InDateLayerTest`, fixtures (id1) to (id8); `NoPathPropertyTest`; `InDateEvidenceTest`, over the JDK's trust manager and TLS;
B181). The walker does not look at validity dates, and the platform does. So without this rule a server could present its
real chain, through a listed certificate, and an expired certificate, not listed, for the same CA name and key: the
platform takes the real chain, and the path through the expired one would be the clean path.
- **The rule.** A path the walk or the re-walk built is in date when every certificate above the leaf, a `PRELOAD`
  terminal included and an anchor excepted, has a `notBefore` and a `notAfter` the parser read, and the clock lies
  between them, both ends included (RFC 5280 §4.1.2.5). Expired and not yet valid are the same here. The leaf is on
  every path, so its dates tell no path from another and are not looked at.
- **An anchor's dates** are not looked at, as the platforms do not by default: the JDK's `PKIX` trust manager and
  Conscrypt validate the certificates below the anchor only, and a store may hold an expired root on purpose.
- **The verdict's path** is in date only when it is so itself: one in date that could not be tested, beside the one reported, does not vouch for it (`CtExpiredPathTest`).
- **The clock** is the evaluation's one read (§5.1): the request's `nowMillis`, else the builder's `clock`. A clock that
  throws is `ENGINE_ERROR(BOUNDARY)` before any walk (§5.5), so no path is judged by it.
- **Paths taken as they are.** A `PLATFORM` chain, a `verifiedPath`, step 2's anchor leaf and a fallback path are in date
  whatever their certificates say: the platform, the caller or the platform's own path builder validated them, perhaps
  by another clock.
- **What it changes.** A path out of date is never clean, is not preferred over one in date ("Aggregation"), and shows no exemption its anchor ("Exemptions"). It is
  still a path: with nothing listed the status, the path and the keys L3 queries are what they would be
  without this rule, except that a path in date found by the re-walk is reported in its place and its key is queried too. The verdict is
  the same too, with two exceptions: the condition, the distrust dates and CT ask for a path in date (core §4.1, §4.2, §5.7), and an exemption
  that reads the anchor can change its answer. One that names it lifts nothing there, and an app's own that takes no anchor for a match lifts ("Exemptions").
- **No path in date.** When no path aggregated is in date, the platform's path is none of them, since the platform
  accepted the chain. Each rule with a hit on any path found then fires, a `PRELOAD` path's included, and what was
  presented is tested as "With no path" says, beside those hits, so an expired certificate cannot stand in for a listed
  one that revokt's issuer rules refuse either. A certificate the parser rejects and an
  undecided link count as they do there. The cost: an honest chain is rejected when it has no path in date, carries such a
  certificate, and the store holds a listed anchor, of a key family that fits where the certificate can be split.
- **No path in date, and the re-walk's budget spent.** Unless only the CT log list started it ("The re-walk"), the status is `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, as for a
  first walk that finds no path within its budget: no reported path, every hit kept with `onReportedPath` false and its
  rule beside it, the leaf-issuer keys still queried. Otherwise a server could hide a listed certificate that only the
  preload holds, by spending the budget on expired certificates before the re-walk reaches it. An honest chain does not
  come near the budget, on a wrong clock either: over 3,960 CA certificates of the issuer corpus, with the JDK 21 or the
  AOSP store and Mozilla's 1,903 preload certificates, a re-walk that never stops explores at most 20 candidates with the
  leaf and its CA presented, and 71 of the 256 with nine more certificates of the CAs above it.
- **A wrong device clock** can put every path out of date though the platform, on another clock or a lenient trust
  manager, accepted the chain. No L1 or L2 rule fires for that alone, and a path the walk found stays `FOUND` within the budget: L1 and L2 reject the chain only when a certificate
  that was presented, that lies on a path found, or that is an anchor which issued a presented one, is listed. The cost:
  a chain that carries a listed certificate it does not use, or has a clean path beside a listed one, is then rejected.
  A chain only the PKIX fallback can build is another matter, and not this rule's: the fallback checks dates itself, so
  under a wrong clock it finds no path and the chain ends `NO_ISSUER`, which `DEFAULT` allows and `STRICT` rejects.

mozilla::pkix (`pkixcheck.cpp`, `CheckIssuerIndependentProperties`) and webpki (`src/verify_cert.rs:391-392`) check the dates of
each certificate as they build, so a path out of date is never one of theirs. revokt cannot refuse it: the platform has
accepted the chain, and a chain with nothing listed must not fail on revokt's reading of the clock alone. It can lose an exemption by it ("Exemptions").

**Aggregation.** A path is **clean** when it is in date and carries no hit of any path-level evidence rule (L1, L2, a policy's
distrust condition and the distrust dates, L5). What the condition adds, for a policy that has one, is in core §4.1 "On a path", and what the dates add in core §4.2.
The paths aggregated are the `ANCHOR`-terminal ones, or the `PRELOAD`-terminal ones when no `ANCHOR` path was found (§4
step 8). When one of them is clean no path-level rule fires and `Verdict.path` is the first clean one; when none is,
`Verdict.path` is the first path with a hit, one in date before any other, and each path-level rule with a hit on it
fires, a hit elsewhere firing no rule by itself unless no path is in date (`PathLayerTest`, fixtures (pl1) to (pl4)).
When none is clean and none has a hit, `Verdict.path` is the first path found. Whether a path is clean never depends on the policy but for its condition: an
`ALLOW` outcome or an exemption applies afterwards, to the rules fired on `Verdict.path` (§8). Firefox reaches the same
outcome by building around a listed issuer and rejecting a listed leaf (`pkixbuild.cpp:95-123, 205-210, 288-303`), Chrome by
discarding a path that fails and trying more (BoringSSL `pki/path_builder.cc:1016-1033` at `3ee9d4fa`), and webpki by
treating a distrusted key as a non-fatal error that moves to the next candidate (`src/error.rs:363-381`).

**The re-walk** (`RewalkTest`, fixtures (pl5) to (pl8)). It needs something to ask of a path: L1/L2 data, a policy's
condition, the distrust dates, or a source of the Certificate Transparency log list, whatever its list's state (core §5.7).
The last starts it only when the first path is not in date, and then a path in date is the only thing it looks for: when none is
found, the first path stays, and a spent budget is no `PATH_BUDGET_EXCEEDED`, since nothing is loaded that could have been hidden (B247;
`CtExpiredPathTest`). It runs only when the first path is not in date, or has a hit
and none on the leaf: a leaf hit lies on every path, so the rule fires at once, as Firefox rejects a listed leaf after building
(`pkixbuild.cpp:354-358`). A CRLSet serial hit on the leaf stops it too, though it depends on the path's parent key:
another path could only differ by a parent that un-blocks the serial, which would weaken a rejection (`RewalkRobustnessTest`).
Past a first path that is not in date the search goes on whatever hits the leaf, since the leaf's rule may be allowed or
exempt while the platform's path carries another rule's hit; the leaf's hits then count on every path found, and their
`onReportedPath` is still false when only another path made them (`InDateLayerTest`). A
first path in date that is incomplete with no hit runs none; its `ENGINE_ERROR` stands
(`RewalkRobustnessTest`). It does not run for a fallback path or an `Evaluator.evaluate` `verifiedPath`, which are
evaluated alone. On a `PLATFORM` chain it is decision step 5's walk, and the verdict's `source` is `MIXED` only when the paths found
include one from the walk besides the platform's (`RewalkTest`, fixture (pl5)). It walks as step 5
does, under fresh `MAX_EXPLORED` and comparison budgets, sharing the first walk's verification memo, but does not stop at a path: it yields every sound path in candidate order, the first walk's
included and none skipped, tests each with L1 and L2 as it completes, and stops at the first clean `ANCHOR`-terminal
path, as each reference stops at its first valid one. It yields every `PRELOAD` path it completes, not only the first:
the first walk keeps one because it reports one ([intermediates.md](intermediates.md) "The walk"). After a first walk
whose path is `PRELOAD`, which ended with every candidate explored and no anchor reached, no `ANCHOR` path exists, so
the re-walk stops at the first clean `PRELOAD` path instead (fixture (pl9); B150). It ends otherwise when the candidates are exhausted or a budget
is spent (`rewalkEnd`, §4), and while an aggregated path is in date a spent budget never demotes the first walk's `Found`: the
aggregation runs over the paths completed so far. With none in date it is `PATH_BUDGET_EXCEEDED` ("In date"), but for a re-walk that only the CT log list started. `pathsFound` is the number of distinct paths found, paths compared by
their certificates' DER leaf to terminal, so the first walk's path, which the re-walk yields again, counts once
(fixture (pl2)). Every path it completes adds its leaf-issuer key to `issuerSpkiSha256s` for L3, in the order found,
unless the key is there already, since step 7 queries each distinct key once.

**Certificates that are not strict DER** (`WalkerPreloadHiddenHitTest`; B177). The walker skips them (§5.1), and
re-encoding a certificate's unsigned envelope takes no key, so on a chain whose every path ends at a preload certificate
it can cut the path at one below a listed certificate. Beside a path out of date ("In date") it can likewise hide the
platform's path, and with it a listed certificate that only the preload holds, or a listed anchor above one. Therefore,
when the first walk's path is `PRELOAD`, or the reported path is not in date, and a presented
certificate or an anchor is not strict DER, the paths are found once more, as the re-walk finds them but with those
certificates as candidates, and each is tested with L1 and L2, and beside a path out of date with the distrust dates (core §4.2). When one in date, of the kind the re-walk stops at (`PRELOAD` after a `PRELOAD` first walk, else `ANCHOR`), carries no path-level rule beyond those already
fired, a clean one where none fired, the decision stands, so a copy presented beside the honest certificate rejects
nothing. When none does and one carries such a rule, the status is `NOT_DER`, as step 6 decides when such a path ends at
an anchor: no reported path, `pathsFound` 0, and each hit a `PathHit` with `onReportedPath` false. Unlike step 6's exit
it keeps the leaf-issuer keys, which step 7 queries, and the rules already fired, an unkeyable leaf's
`PARSE_FAILED` among them, so a policy that allows `NOT_DER` still rejects what it rejected without the hidden hit; the
hit itself is then a finding only. A spent budget is `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, as for step 6's search. A hidden
hit is `NOT_DER` whatever the policy says of its own rule: where `ONECRL` is allowed or exempt, the re-encoded chain is
still rejected, as at step 6. An issuer the parser cannot read is dropped (§5.1), so this does not see it. Firefox counts no
path that ends at a preloaded intermediate and drops a certificate that is not DER, so it rejects such a chain in either
form (B171).

**Exemptions.** `ONECRL` is exemptable by any predicate passed to an explicit `exempt()`; `anchorCertIn` on
`Verdict.path`'s anchor is the enterprise-CA example, not a limit. `exemptAnchors` never covers it, since it skips
evidence rules (§4; `RevoktPolicyTest`). With no path there is no anchor, so `anchorCertIn` never matches. When
`Verdict.path` is not in date ("In date"), by revokt's own clock, revokt takes it for a path that is not the platform's, so an exemption of any rule, `exemptAnchors`' included, sees it without its
anchor and `anchorCertIn` does not match either: a server could otherwise present an expired certificate the exempt anchor
issued beside a chain to another anchor (`AnchorInDateTest`). `Verdict.path` itself keeps the anchor. What it costs, and only on a path the walk or the re-walk built with a certificate above the leaf and below the anchor that has expired, is not yet valid or
has no dates the parser read ("In date"; this rule hides no anchor of the paths taken as they are, so `MTC_UNCHECKED` never fires on one that does not):
- An exemption that names the anchor stops there. With a wrong clock that is so when the clock puts such a certificate outside its dates.
- An app's own exemption that takes no anchor for a match starts to lift there, for `NO_SCTS`, `NOT_ENROLLED`, `ISSUER_UNKNOWN_TO_MOZILLA`, `NO_DATA` and `STALE` too.
- A private CA's server that still sends its expired intermediate before the renewed one is exempt only if revokt looks for a second
  path and reports one in date to the exempt anchor. It looks with a generation of the denylist, OneCRL or a CRLSet, a source of the CT log list, a condition or
  the distrust dates. Mozilla's feed brings two of them. Without any, the first path counts, so the renewed certificate must come first (`CompiledExemptionStageTest`).

`DENYLIST` and `CRLSET` are not exemptable. Firefox has no exemption: it tests OneCRL before it trusts a third-party root
(`NSSCertDBTrustDomain.cpp:481-533`). Chrome and webpki apply their denylists to every path whatever the anchor
(`cert_verify_proc_builtin.cc:685-697`; webpki `src/end_entity.rs:119`).

## 5. The policy rows and the 0.4 → 1.0 transition

`DENYLIST`, `ONECRL` and `CRLSET` enter at 0.4 with `REJECT` in both presets, with no `ALLOW` minor, so 1.0's presets
are the ones 0.4 shipped (§8). The one-minor rule (§4 "Growability contract") binds rules introduced after a major's
x.0, from 1.0 on; before 1.0 the golden fixture's diff also accepts a new rule with `REJECT`, recorded with
`flippedIn` null, so `RULE_FLIPPED_THIS_MINOR` is never raised for it (`RuleGoldenTest`, `RevoktValidateTest`).
This holds for every rule introduced before 1.0, not only these three (B131): `ISSUER_UNKNOWN_TO_MOZILLA`
([intermediates.md](intermediates.md) "The `NOT_ENROLLED` split") enters at 0.4 with `ALLOW` in `DEFAULT` and `REJECT`
in `STRICT`, `flippedIn` null, as does `MTC_UNCHECKED` (spec §5.1 "MTC path"), and the build's check of the fixture accepts a `REJECT` row for any rule introduced
before 1.0, from whichever minor introduces it (B147).
