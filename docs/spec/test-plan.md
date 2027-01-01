<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# revokt test plan

Normative: the §9 tiers, the fixture rows and their ids, §9.1 (fuzzing and the walker properties) and §9.2 (the differential parser oracle). Moved out of `revokt-spec.md` at revision 59 (#216), with the section numbers kept, so a citation of §9.x still points here. `./gradlew specStatus` reads the fixture lists from this file.

## 9. Correctness and testing

Tiered CI: **every PR** runs unit tests, committed fixtures, corpus replay, the purity compile, BCV,
the POM license assertion, the `Rule`/precedence tests and a Maven consumer build, all offline and
JDK-only; **nightly and release branches** run the oracle, fuzzing, emulators and minified-build
tests; **live checks** are informational.

**M1**
- **End-to-end oracle**: `rust-query-crlite` and `clubcard-crlite` driven with tens of thousands of
  PEM chains from CT (where `rust-query-crlite` takes SCTs from `x509-parser`, its pair set gets the same
  per-extension ∅ expectation as D2 for an inner identifier other than `0x04`, and the §9.2 read for a primitive
  `[3]`; a chain whose leaf `x509-parser` rejects is counted and excluded, not compared; the 0.1 oracle issue verifies its SCT
  path); the 10⁶-key comparison as a second tier; `index.bin` byte comparison (against `upki`'s `Index::write` over the same filters and file names, which revokt's writer reproduces; #86's golden);
  canonical JSON against `canonical_json`, with three declared differences: duplicate keys, which revokt rejects; every non-integer number `canonical_json` accepts, which revokt refuses (`RECORDS`); and the 60 recorded inputs both refuse, `canonical_json` with "number out of range" (any other oracle error beside a non-integer number fails); a `deleted` of `1e-400` is a tombstone, removed by `merge` (zero is lexical, where Python's `float()` underflows to `0.0`).
- **Cross-engine suite** (0.2): chain corpus × generations against both `RevocationEngine`s under
  the §3.2 equivalence classes; the `CrliteQuery` is extracted once by revokt's parser and handed to
  both engines, so no input is abstained; any `REVOKED`/`NOT_REVOKED` disagreement and any class
  disagreement fails the job; and the §9.3 engine probes on every generation, against each engine.
- **Content-signature fixtures** (0.2 gates) with mutations; incremental fixtures; a seed with an expired signer
  leaf must load; a seed 25 h ahead of local now loads like any other, with `ageMillis = 0`, no warning and the watermark at its signed timestamp; a signed changeset 25 h ahead of local now installs against a dataset with no generation, and one 2 days ahead installs beside a live generation, each advancing the watermark, the cursor and `lastVerifiedAtMillis` with no warning, the next poll of the same changeset `UNCHANGED`, and the next server `<ts>` installs, (#147) the same sequence also through the loader's schedule from a seed 25 h ahead (`CrliteRuntimePollTest` "content-signature sequence through the schedule"); a `mode` other than `p384ecdsa` rejected (`NO_SIGNATURE`); a seed with a 70 MiB declared attachment → `SEED_UNREADABLE` before inflation; a seed with an `attachments/../x` entry, a second `records.json` entry, an extra `notes.txt` entry, an entry that differs from an expected name only in letter case (`RECORDS.JSON`, or an attachment's name with one letter's case changed) beside or instead of the expected entry, a central-directory name that differs from its local header's, a first entry other than `seed.json`, or no entry for an attachment `buildIndex` places in the generation → `SEED_UNREADABLE`, no attachment inflated and nothing installed (revision 52); a changeset whose attachment filenames are 33 and 64 characters → installs, with the generation's names the 32-character derived names; two attachment filenames that map to one name → `FAILED` with `INDEX_INCONSISTENT`, no body fetched; (revision 56) a channel with two full filters, or none → `FAILED` with `INDEX_INCONSISTENT`, the previous generation still live, and `SEED_UNREADABLE` for a seed; a delta whose `parent` names no record → placed by its time and installed; a full record without `parent` → loads, and a delta without one → `SCHEMA_REJECTED`; a changeset signed by a P-256 leaf (a 64-byte raw pair) → verifies; a changeset whose first `signatures` entry fails and whose second verifies → installs; one with 5 entries, or
  whose every entry has a `mode` other than `p384ecdsa` → `FAILED` with `SIGNATURE_INVALID`, or `NO_SIGNATURE` when none is tried; two entries sharing one `x5u` URL → that URL fetched once; one whose `metadata` holds only `signature`, or an empty `signatures` → `FAILED` with `NO_SIGNATURE`; an entry with no `mode`, or a `null` one, is tried and verifies, while one whose `mode` is `""` or a number is skipped; (revision 57, #198) an entry whose `x5u` or `signature` is `""` is skipped like a missing one;
  `signatures` of `[null, a valid entry]` → `FAILED` with `NO_SIGNATURE`, and `[a valid entry, null]` → installs; four failing entries and a fifth that would verify → the fourth's failure, `FAILED` with `SIGNATURE_INVALID`, the fifth never read, and four failing entries then `null` → the same, never `NULL_ENTRY`; a channel of `MAX_CHANGESET_RECORDS` (1,024) records after channel filtering → passes the cap, and one more → `FAILED` with `TOO_MANY_RECORDS`, before any attachment fetch; a first entry whose
  `x5u` fetch fails (404) and a second that verifies → installs; a lone entry whose `x5u` fetch fails → `FAILED` with
  `X5U_FETCH`; a lone entry whose `x5u` body has no `CERTIFICATE` block, or whose chain fails, or whose signature verifier
  answers `UNSUPPORTED`, or whose records share an `id` → `FAILED` with `SIGNATURE_INVALID`; a `_since` delta signed over the
  merged records → verifies over the merge, which is what installs, and fails over the delta's `changes` alone; a
  `_since` changeset that fails the content signature, or has an empty `signatures`, every entry skipped or a `null`
  entry → the whole collection fetched once, which installs; one with a change that has no `id` → the whole
  collection fetched once, with no x5u fetched for the `_since` one; one whose x5u fetch fails → `FAILED` with `X5U_FETCH`,
  whose x5u is not PEM or whose chain fails → `FAILED` with `X5U_CHAIN`, and whose x5u is outside its validity →
  `FAILED` with `CLOCK_SKEW`, each with the whole collection never fetched and nothing advanced; a whole collection
  that does not verify → fetched once; a
  v3 filter with `approx_m` of 2^32, or a rank of 256 → `FAILED`; signature
  over records with a tombstone merged vs not merged.
- **Data-path fixtures** ((a), (b), (d) and (g) less its fetcher items tagged [0.3] are 0.2 gates; those items and (e), (f), (h) need the store, lifecycle machine or the 0.3 fetcher modules and are 0.3 gates): (a) beside a live generation, a changeset older than the
  higher of the watermark and the live `<ts>`, by 1 ms or more → `ROLLBACK_REFUSED` before any body, whatever its
  coverage; equal to a watermark above the live `<ts>` → installs; **newer timestamp with lower coverage → installs
  and advances the watermark**; with no generation loaded (a fresh loader beside a stored generation, an absent or
  malformed pointer, or a live generation file that does not load) and a stored watermark above it, an older changeset →
  installs, the watermark and the cursor set to its `<ts>`, and once it is live it is the floor (100, then 80
  installed with no generation loaded, then 90 → installs); a stored watermark far ahead and no generation ever
  installed → the changeset installs and the watermark is its `<ts>`; an install with no generation loaded whose
  write of `updater.json` or flip fails → the watermark unchanged; beside a live generation whose pointer is
  malformed, or absent, an older changeset → `ROLLBACK_REFUSED`, no body fetched and the pointer unchanged; a
  stored watermark of 100, nothing loadable, a seed at 80 → installs with the watermark at 80, and a sync at 90 then
  installs; a seed beside a loaded generation (a trusted pointer at a fresh start, or one the engine serves beside a
  malformed pointer) → the higher watermark kept; with no generation loaded, an
  `updater.json` read that throws → `STORE_FAILED`, the file unchanged and nothing installed; a refused rollback leaves `consecutiveFailures` and `lastVerified*` unchanged;
  `Backoff: 100000000` → next poll ≤ 24 h and `backoffUntilMillis ≤ now + 24 h`; (#147, through the loader's schedule,
  `PollScheduleTest`, `RevoktPollTest`) after a poll that did not fail the next is 6 h plus a jitter in `[0, 36 min)` from
  a fixed random source, a 200 with `Backoff: 600` still waits 6 h plus the jitter and one with `Backoff: 100000000`
  exactly 24 h, a `FAILED` with `Retry-After: 60` waits 60 s, two `FAILED` with no header 15 min then 30 min, and a
  `FAILED` with `Retry-After: 0` 60 s (the floor); a sync scheduled before `close()` never runs, and `close()` during a
  fetch ends the sync with nothing installed and nothing scheduled; (#147, the #273 review moved from #143) a store whose
  first generation read throws, then reads, a watermark above the seed and a changeset between them → the first sync
  re-reads the store and is `ROLLBACK_REFUSED`, no body fetched; a read that keeps throwing → no request and nothing
  written, retried in 15 min; (#147, from #205's review) a cursor that is not the live generation's `<ts>` → `_since` the
  served generation's own `<ts>`, never the cursor, with `If-None-Match` only while `updater.json`'s cursor and
  watermark are at or past it, and the newer generation installed instead of a 304; a served file whose `<ts>` is not
  the snapshot's → the whole collection, with no `_since`; the first sync after a seed install → `_since` the seed's
  `<ts>`, with no `If-None-Match`; (revision 56, #131) a `CLOCK_SKEW` and
  a `STORE_FAILED` sync each advance `consecutiveFailures`, the first feed failure waiting 15 min, the second 30 min and
  the sixth capped at 6 h, while `ROLLBACK_REFUSED` and `BACKOFF` leave the count unchanged; after three
  failures an `INSTALLED` poll, a 304 and a timestamp-match `UNCHANGED` each reset it to 0; a
  200 with `Backoff: 600` → `backoffUntilMillis = now + 600 s`; a success without the header clears `backoffUntilMillis`; a
  `FAILED` with `Retry-After: 60` waits 60 s although its computed backoff is 15 min; (revision 56, #190) an absent or
  malformed `updater.json` beside a live generation, then a changeset older than that generation →
  `ROLLBACK_REFUSED`; an `updater.json` read that throws beside it → `STORE_FAILED`, the file unchanged; (b)
  a coverage `high` beyond the signed `<ts>` → installs, in a sync and in a seed (no coverage rule, §6.3); (d) x5u mutations: wrong leaf SAN (no dNSName equal to the signer name, `x.` or `x` before it included, a wildcard, an empty or malformed dNSName, or a name of another form beside it), a leaf extKeyUsage without codeSigning, root not pinned, non-CA
  certificate as intermediate, name-chaining break, `pathLenConstraint` violation, keyUsage without
  `keyCertSign`, an x5u URL on a host outside `allowedDomains` (`evilcdn.mozilla.net` included), an x5u over 64 KiB, expired intermediate or
  leaf at live fetch → `FAILED` with `CLOCK_SKEW`, expired leaf in seed → loads (revision 57: each `FAILED` x5u mutation in this row is
  `X5U_CHAIN`, except the host outside `allowedDomains`, which is `X5U_URL`, and the over-cap body, which is `X5U_FETCH`); a pinned SPKI as a non-terminal
  link → loads with the path truncated there; a leaf with no extKeyUsage → loads; a leaf SAN holding the signer name in upper or mixed case, or beside another dNSName → loads; a CA nameConstraint that one of the leaf's other dNSNames falls outside → `NAME_CONSTRAINTS`; the pinned terminal expired, or wrapped in a
  self-signed certificate with another subject → loads; (revision 54, each in the leaf and in the intermediate where both apply) a
  non-minimal length in the outer structure, a TLV after the SPKI, a second SEQUENCE inside `[3]`, bytes after an
  `extnValue`, an indefinite-length TBS or outer `signatureAlgorithm`, a constructed unique ID, a `UTCTime` without
  seconds, a time with a fraction or an offset, a year before 1970, notBefore after notAfter, a `critical` BOOLEAN of
  `01` and a signature BIT STRING with unused bits → `FAILED` (`PARSE`); (revision 55) trailing bytes inside an
  extension value revokt reads, a BOOLEAN `cA` of `01`, a non-minimal length inside basicConstraints, keyUsage,
  extKeyUsage, subjectAltName or nameConstraints, an empty keyUsage BIT STRING (`03 00`) or one with no named-bit byte (`03 01 00`), an empty extKeyUsage
  SEQUENCE (`30 00`), an extKeyUsage with a non-OID element, and a SAN with an unknown GeneralName tag → `EXTENSION`
  (the SAN case not `SAN`); a GeneralizedTime before 2050
  (Mozilla's intermediate's `20150317000000Z`), an explicitly encoded v1 version, an explicit FALSE `critical` or `cA`,
  an empty Extensions SEQUENCE, a zero or negative serial and a keyUsage with a non-minimal named-bit encoding →
  loads; a serial with a redundant leading `00` or `FF`, or an empty serial (`02 00`), → `PARSE`; a version INTEGER
  of 4 → `PARSE`, a version of 3, which is v4 → loads, and an implicit v1 with `[3]` → loads; an issuer with no RDN → `NAME`;
  an outer `signatureAlgorithm` that differs from the TBS one → `ALGORITHM`, and one that differs only by a NULL
  against an absent parameter → loads; an EC key with explicit curve parameters, a compressed point or a point one
  byte short, an `rsaEncryption` key with absent parameters or with NULL parameters that
  have content, a modulus with a redundant leading `00`, and an SPKI BIT
  STRING with unused bits → `ALGORITHM`; an ECDSA signature AlgorithmIdentifier with NULL parameters → loads; an
  extension OID twice, critical or not and understood or not → `EXTENSION`; an empty subjectAltName value →
  `EXTENSION`, and an empty critical `id-pkix-ocsp-nocheck` → loads; a `pathLenConstraint` of 128 → `EXTENSION`; an
  unknown critical extension → `EXTENSION`, and the same extension not critical → loads; a critical
  certificatePolicies → loads; a critical Netscape certificate type with basicConstraints and extKeyUsage → loads,
  without extKeyUsage → `EXTENSION`, and with an empty value → `EXTENSION`, while an empty non-critical Netscape certificate type → loads; (revision 55) a leaf whose embedded SCT
  list `extnValue` is an OCTET STRING followed by a byte, or is not an OCTET STRING → `EXTENSION`, and a well-formed
  one → loads; an intermediate with the TLS feature extension over a leaf without it, or with
  another value → `EXTENSION`, and the same value on both → loads; a terminal with the TLS feature over an
  intermediate without it → loads; a leaf with `cA = TRUE` → `LEAF_CA`; a
  malformed leaf basicConstraints or keyUsage → `EXTENSION`; a leaf extKeyUsage of codeSigning and
  `id-kp-OCSPSigning` → `EKU`; an intermediate extKeyUsage without codeSigning, or of anyExtendedKeyUsage alone →
  `EKU`, an intermediate with no extKeyUsage → loads, and a terminal extKeyUsage without codeSigning → loads; a PSS
  link whose salt is not the hash length, whose MGF1 hash differs from the message hash, whose hash is SHA-224, that
  encodes `trailerField` explicitly, or whose hash parameters are absent → `ALGORITHM`; an `id-RSASSA-PSS` key on a
  link → `ALGORITHM`; a chain whose only pinned SPKI is the leaf's → `NOT_PINNED`; the pinned terminal with a
  non-minimal length → loads; Mozilla's committed chain → loads, its intermediate's non-critical nameConstraints
  (`content-signature.mozilla.org` and `.content-signature.mozilla.org`) passing for the leaf; nameConstraints on the
  intermediate, critical or not: a permitted `""` → loads, an excluded `""` → `NAME_CONSTRAINTS`, a permitted
  `.onecrl.content-signature.mozilla.org` → `NAME_CONSTRAINTS` (a leading dot covers subdomains only), a permitted
  `ignature.mozilla.org` (a suffix off a label boundary) → `NAME_CONSTRAINTS`, a permitted
  `CONTENT-SIGNATURE.MOZILLA.ORG` → loads, an excluded `mozilla.org` → `NAME_CONSTRAINTS`, a permitted rfc822Name
  subtree alone → loads, a leaf outside the permitted subtree → `NAME_CONSTRAINTS`, an encoded `minimum` →
  `EXTENSION`, a wildcard or absolute base → `EXTENSION`, an empty NameConstraints → `EXTENSION`, and a directoryName
  subtree → `EXTENSION`; (e) store: power loss simulated after the pointer flip with a zero-length filter → start
  falls to `previous`, `storeFailures = 1`; a crash after the generation file is written and before the flip → `start()` loads the old `live`, the same
  changeset then writes no generation file and flips, and the prune after the next install that passes it deletes it;
  a failed install deletes nothing, and its retry fetches only the bodies not yet stored; a stop after the flip and
  before `updater.json` → `start()` loads the new generation and the next `UNCHANGED` rewrites `updater.json`;
  prune deletes generation files before blobs, and a stop that loses a generation file's delete but keeps its blob's →
  `start()` loads the new `live`, and the adopt scan beside a deleted `current` counts one failure and adopts nothing;
  [0.3] `JvmStorage` (`JvmStorageTest` and `JvmStorageLockTest`, on real directories, each fsync recorded through a
  seam that also runs it): a write forces its temp file, renames it, then fsyncs the key's directory, new key or not;
  every directory it creates, the root's parent included, has its parent fsynced; `lock()` deletes every temp file
  under the root, keeping every key (a 64-hex one included), then fsyncs every directory under it, the root included;
  a failed file fsync fails the write with the key as it was, and a failed directory fsync fails it after the rename,
  with the new bytes in place and no temp file; a second `lock()` in the process, through another path or a hard link
  to `.lock` too, and a child JVM holding the lock, are `StoreLockedException` after the 1 s wait (under 3 s), the
  failed attempt leaves the holder's lock in place, a lock released during the wait is taken within a poll, and a
  killed holder leaves no stale lock; a FIFO at `.lock` is `StoreUnreadableException` within the bound; `names()`
  lists no lock, temp file, non-key entry or link; a key file or a directory segment that is a symbolic link is never
  followed: `read`, `write` and `delete` of it throw and its target is untouched; `.lock` as a link is
  `STORE_UNREADABLE`, and the ownership check runs before `.lock` is opened; the ownership check refuses a
  group-writable root or subdirectory under `STRICT`, an other-writable one always and one whose uid is not a probe
  file's; a root with the wrong mode never gets a probe written, and a temp file in a subdirectory that fails stays;
  `lock()`'s sweep deletes every temp file outside a nested root, the ones the walk meets after leaving one included,
  and none inside one; the contract tests run over both stores, refusing uppercase keys `.LOCK` and `.Lock`
  (`JvmStorageContractTest`), and reading under a cap: a file of the cap whole, one byte past it of a longer one; a
  3 GiB (sparse) generation file, `current`, `updater.json` or CRX → malformed, a blob → a mismatch the next write heals,
  `store.version` → `STORE_UNREADABLE` (`OversizedStoreFileTest`); an oversized `live` → a valid `previous` is served, and
  with that oversized too the seed (`OversizedStoreRecoveryTest`); a blob whose size is not its record's → a mismatch, also
  when the capped read of it re-hashes (`StoreLayoutTest`);
  [0.3] the public storage (`RevoktStorageTest`, `RevoktStoreTest`, `RevoktValidateTest`, `RevoktBuilderTest`):
  `JvmStorage.directory(…)` does no I/O and carries `STRICT` and `IN_MEMORY` unless given others, in each Java overload;
  `inMemory()`'s identity is the instance, so one value given to two instances throws at the second `start()` until
  the first closes; the builder default is a fresh `inMemory()` at each `build()`, so two builds from one builder both
  start; a directory store is created and holds `store.version` from `start()`, a second instance through another
  spelling of the path throws, and it starts once the first closes; `IN_MEMORY_STORE_WITH_FETCHING_SOURCE` fires for
  the default and an explicit `inMemory()` with a fetching source, under every enforcement, and never for a directory;
  [0.3] `start()`'s store step (`StoreOpenTest` over `JvmStorage` on real directories, `CrliteRuntimeStoreTest`,
  `RevoktStoreTest`): an absent root, or one holding only `.lock` and a temp file (a crash in the first `store.version`
  write, swept before the read), gets `1` written, silently; a root with a key, a non-key file or an empty directory and
  no `store.version`, a malformed `store.version` (empty, `0`, `01`, `1\n`, ` 1`, ten digits), one that is a
  directory, a link, or whose read throws → `STORE_UNREADABLE`, nothing written or deleted; higher under `IN_MEMORY` →
  `STORE_NEWER_LAYOUT`, the directory untouched, and the seed installs in memory; higher under `REBUILD` and lower (the
  current version given as a test parameter) → rebuilt, every other key deleted before `store.version` is written, a
  non-key file kept; a rebuild whose delete or version write throws → `STORE_UNREADABLE` with the old version kept,
  and the next start rebuilds again (`STORE_MIGRATED`), leaving nothing old; a storage other than `JvmStorage` with a
  higher version → `STORE_NEWER_LAYOUT`, untouched; the registration is still held while the lock is released; a store
  nested inside another's root keeps its lock and keys through the outer one's open and rebuild, an outer key through
  an inner root throws on `read`, `write` and `delete`, and the inner rebuild leaves the outer files alone; a 0777
  subdirectory holding a `.lock` is still `STORE_UNREADABLE`; a lock held elsewhere →
  `STORE_LOCKED`, nothing written, and the fallback is never retried; after every fallback and every throw the lock is
  free and the identity deregistered; a second instance on one root in the process, through another spelling or a
  symbolic link to the root, throws `IllegalStateException` and takes no lock; `start()` registers and locks before the
  seed's header, a `start()` that throws before its loader runs releases both, one that throws after it (a throwing time
  source) keeps both until `close()`, and `close()` releases the lock after the loader's exit and before
  `engine.close()`; a seed installed into the directory is served from it after a restart;
  a `current` with a flipped hex digit at `start()` → `storeFailures = 1`, no `STORE_UNREADABLE` warning (which means
  only the in-memory fallback, and stays until `close()`), and the next install heals it (`CrliteRuntimeStartTest`;
  the count in `SeedLoaderStoreTest`);
  a sync against the served generation's `<ts>` while `current` does not name it → `UNCHANGED`, with §6.5's re-flip
  (no fetch, no `prepare`, no publish) or, when the served file or a blob fails Load's steps 1 to 3, its heal-install
  (the served `generationId` kept, `generationEpoch` + 1); either lands the cursor, `lastVerified*` and the watermark at
  `<ts>`, and no prune follows (`CrliteSyncFailureTest`, `CrliteDeltaBaseTest`);
  prune keeps a newer generation file that passes Load's steps 1 and 2 and the blobs it names; no prune after a seed
  load at `start()`, rule (a) or (b), or after a heal flip (`StoreCrashTest`, `StoreModelTest` I1–I10); a non-empty store with a lower `store.version` → rebuilt from seed, `STORE_MIGRATED`, `storeFailures = 0`; with a higher `store.version` under `JvmStorage` → no file written, the lock released, `storageFallback = true` with `STORE_NEWER_LAYOUT`, and the worker-style `sync()` still installs in memory; under `AndroidStorage` → rebuilt from seed with `STORE_NEWER_LAYOUT`; an instance on the ownership fallback whose directory is chowned during the session → stays in memory until its process restarts, `storageFallback = true`, nothing written; an empty
  directory → `storeFailures = 0`; a generation file without its signed members, with an unknown or a duplicate member, of the
  other channel, with a `generationVersion` too new, truncated, or with one byte flipped inside `records` that still
  parses → no generation, counted once; a generation file over the configured `maxJsonBytes` + 64 KiB at the write →
  `FAILED` with `STORE_FAILED`, nothing written; a first store read of the start task that throws, then one that reads →
  the stored generation loads and polling resumes; a restart under a persisted backoff, with no successful sync within
  `POLL_INTERVAL` − 1 h, after a newer seed installed →
  the first sync is `SKIPPED` with `BACKOFF` and opens the seed's `STALE` gate; a `current` with an unknown or a duplicate member, or with a hex digit flipped in `live` or `previous` → malformed, or
  naming an absent key, so nothing under `generations/` or `blobs/` is deleted: a fresh loader's heal flip beside a
  malformed one prunes nothing, while the next install over the healed pointer prunes; a pointed generation whose file
  is absent or does not re-hash → no `previous`, counted, and the sync install after it deletes nothing; two instances on one directory in one process → the second throws;
  a second JVM process on a held lock → starts within 1 s on `inMemory()` with `STORE_LOCKED` and `storageFallback =
  true`, the directory listing byte-identical before and after its start even with a newer seed configured
  (served in memory, `fromSeed = true`), and its `sync()` installs in memory, fetching in full; `close()` then a new instance on the same directory in the same process
  starts as owner; a directory owned by another uid or group-writable on POSIX → `STORE_UNREADABLE`
  and no file written for the session; two consecutive syncs whose `engine.prepare()` throws → `live`
  and `previous` still load, `storeFailures = 2` (sync-time `prepare()` throws count), both syncs `FAILED` with `ENGINE_FAILED`, nothing deleted, and a third, clean sync reuses every blob the two wrote; stored
  generation equal to the seed → no verification, `names()` unchanged; a changeset of 1,025 records after channel filtering or a 17 MiB declared filter → rejected before any
  body fetch; a channel whose
  coverage would make the built `index.bin` over 1 MiB → `FAILED` with `INDEX_INCONSISTENT`, no
  generation file written (a built index is always an even size, so not 1 MiB + 1 byte); (f) seed: `seedFormat` above supported → ignored with a warning; channel mismatch →
  `start()` throws on both platforms; a stored generation not older than the seed beside a valid pointer
  → seed skipped, nothing written; a mutated shipped `index.bin` → `SEED_UNREADABLE`; the seed-load
  rule's (b) (§6.5): a malformed or absent pointer beside a newer generation file that loads and re-verifies →
  served first, then `current` flipped to its `live` and `updater.json` written, no attachment staging; one the
  engine refuses → neither written, the next candidate or the seed loads, a late archive fault after that refusal
  leaves `current` and `updater.json` as read, and the refused one is never `previous` nor retried by the chain; a late
  archive fault (a read or the close, once the install's pass wrote its blobs) → `SEED_UNREADABLE`, the store
  byte-identical when it holds every blob of the seed intact; otherwise only the missing or malformed ones differ, each
  now matching its name, with no generation file, `current` or `updater.json` written, a malformed one counted once
  (after a refused adoptee, beside a blob write that fails, and not again when its generation was already counted as
  rejected), an older `live` that names it loading again, and a second such load writing nothing (`SeedLateFaultTest`); a
  `close()` while its `prepare` blocks → nothing published or written, no further candidate; a store read fault
  after its publish → never reported as not served; one that fails its signature under the seed's leaf, or is damaged →
  not adopted, counted once, kept, and the seed installed; one not newer than the seed → not adopted, not counted; two
  candidates of one `<ts>` → the first by name; never adopted below the served generation; the seed's install over its
  own stored blobs → reuses each that re-hashes and rewrites a rotted one (`storeFailures++`); no seed load prunes; a
  throwing `updater.json` or pointer read → `STORE_FAILED`, nothing written;
  a seed archive over 256 MiB, or a source that never ends → `SEED_UNREADABLE`, no store failure; (g) fetcher: [0.3] the feed host's own
  chain revoked in the stored generation → the fetch proceeds over the platform's trust manager and installs (the
  install `FeedHostRevokedSyncTest`, the JDK fetcher's handshake beside a revokt trust manager that rejects the host
  `FeedHostRevokedTest`); [0.3] an
  OkHttp base client whose trust manager is revokt's (wired with `.revokt(...)`) → `build()` throws
  `IllegalArgumentException` (`OkHttpFetcherBuildTest`; the message names the rule and never a URL, `RevoktBuilderTest`);
  [0.3] a JDK fetcher over a socket factory revokt's `sslContext()` made → `build()` throws `IllegalArgumentException`,
  and once the default is replaced after `build()` a sync → `FAILED` with `CHANGESET_FETCH` (`JdkHttpFetcherLockoutTest`);
  [0.3] an OkHttp base client over a bare socket factory revokt's `sslContext()` made, with a plain trust manager →
  `build()` throws `IllegalArgumentException` (`OkHttpFetcherBuildTest`), and a sync over it, wrapped → `FAILED` with
  `CHANGESET_FETCH` (`OkHttpFetcherTest`); a `.revokt(...)` client's socket factory as `HttpsURLConnection`'s default →
  the JDK fetcher's `build()` throws `IllegalArgumentException` (`RevoktOkHttpTest`);
  a signed `intermediates` changeset served on the `cert-revocations` URL → `FAILED` with
  `SCHEMA_REJECTED`, cursor, watermark and `lastVerified*` unchanged; a Remote Settings 3xx → `FAILED`; a gzip
  body inflating past its cap → `FAILED` before the cap is exceeded; a signed attachment whose size
  exceeds `MAX_FILTER_BYTES` → `FAILED` with `ATTACHMENT_OVER_CAP`, nothing advanced, not fetched; a test engine whose `formats` is `{V4}` with the v3 seed and no fetching source → `start()` throws `SEED_UNREADABLE` in the sole-seed `ENFORCE` configuration (V `FORMAT_UNSUPPORTED` cannot fire first, there is no fetching source); under `ENFORCE` with `NO_DATA` rejecting and `CRLITE` not required, an unreadable or absent seed → `start()` succeeds with `SEED_UNREADABLE` on `warnings` (`RevoktLifecycleTest`); a fetch answered 401 or 407 → `FAILED` with `httpStatus` set, on the JDK fetcher; [0.3] the same on the OkHttp fetcher, and on the Android fetcher for a 401, where a 407 is `FAILED` with no `httpStatus` with no proxy configured, and never a success through one (android.md); the JDK fetcher against a server whose certificate lacks the host's SAN → `FAILED` (endpoint identification); [0.3] the same on the Android fetcher; on the JDK
  fetcher, over SunJSSE and Conscrypt, a peer that sends a byte every 50 ms, so that no read times out, in a handshake, in
  the response headers, in a gzip header's file name (also as a flood), in a body with or without a length, in a proxy's
  answer to `CONNECT` and in a handshake inside the tunnel, or one that asks for TLS 1.3 key updates without end and reads
  no answer, so that the fetch blocks in a write → `SocketTimeoutException` at `timeoutMillis`, and neither the
  fetch's thread nor its deadline's left behind (`JdkHttpFetcherDeadlineTest`, `FetchDeadlineTest`); [0.3] the handshake,
  headers and gzip header cases end the same way on the OkHttp, Ktor and Android fetchers (`OkHttpFetcherDeadlineTest`,
  `KtorHttpFetcherTest`, `AndroidHttpFetcherTest`);
  (h) lifecycle: `close()` with a live client under `STRICT` → subsequent handshakes succeed on the
  platform verdict, `evaluations` frozen, no events; `close()` before ready → `readyFuture()` fails with
  `IllegalStateException`; `ready` is false in `CREATED` even with `requiredDatasets` empty; a
  `trustManager(d)` instance created before `start()` has its snapshot when `start()` returns on both platforms, and
  its first handshake waits for data only, under `needsData`, up to the flip to `STARTED` + `initialDataWait` (on the
  JVM `start()` has already joined the loader up to `initialDataWait`, so the handshake wait is what
  remains of it); `trustManager(d)` in `STARTED` with `d.getAcceptedIssuers()` throwing, and with it
  returning an empty array → `IllegalStateException`, `trustManagerCount` unchanged, `sslContext(d)`
  propagates it, a later call with a good delegate succeeds (JVM, and Android instrumented with a
  custom delegate); both platforms, a trust manager created in `CREATED` over an empty or throwing
  delegate → `start()` throws `IllegalStateException`, lifecycle stays `CREATED`, the store lock is
  not held and a second `Revokt` on the same directory starts as owner; `start()` over three
  pre-start instances whose second delegate throws once → the first `start()` throws, the second
  succeeds and all three report a snapshot; `trustManager(d)` racing `start()` → built by exactly
  one of the two, never left without a snapshot; a seed-only configuration with an empty default trust store →
  `start()` succeeds, and the same configuration after `revokt.trustManager` was read before `start()` → `start()` throws `IllegalStateException`; `revokt.evaluator.evaluate(...)` in `CREATED` and after `close()` → `IllegalStateException`; Android instrumented on API 28: `close()` with a pending `readyFuture()`, a pending `syncAsync()` and a `resetStoredDataAsync()` → every future completes exceptionally, no `NoSuchMethodError`; `limits { maxTrustManagers = 2 }` → the third distinct delegate throws, and after the second client is dropped and collected the third succeeds without waiting for the `ReferenceQueue`; the `STARTING` racers: a second `start()` entering during the sole-seed decode returns after the first completes and throws iff the first threw, with one `prepare` call on the engine; `close()` entering during the decode → the prepared generation is closed, never published, the store lock released, lifecycle `CLOSED`, `engine.close()` called once after the decode thread returned; a gap trust manager whose delegate throws → `start()` throws after the publish, the stored generation is complete, and the retry keeps serving the published generation, its start task skips the chain and the seed is not verified a second time; `refreshAnchors()` succeeds → `anchorSnapshotId` advances, when the anchor set changed, on that trust
  manager and the next handshake evaluates against the new snapshot; `resetStoredData()` → `anchorSnapshotId` unchanged on every live trust manager, the next
  handshake evaluates against the new generation; Android instrumented,
  wired on the main thread under `StrictMode.detectDiskReads()` → no violation on a
  cold process (the `start()` warm-up), after a trust-store change (the guarded delegate call) and
  with a Conscrypt `TrustManagerImpl` over `AndroidCAStore` as delegate;
  `resetStoredData()` on a seeded `DEFAULT` instance → the next handshake is served by the seed, never
  `NO_DATA`; `ResetStoredDataTest` (the data side's rows in `CrliteRuntimeResetTest`): `resetStoredDataAsync()`,
  `resetStoredDataBlocking()` and `resetStoredData()` in `CREATED` and after `close()` → `IllegalStateException`; a reset over a
  synced generation → the seed served at `generationEpoch` + 1, every key but `store.version` gone (`.lock` kept), the
  watermark at the seed's `<ts>`, no store failure counted; during the reset the old generation stays published and
  served, and a handshake is never `NO_DATA`; no local source yielding a generation → the empty snapshot published,
  while an evaluation that read the old one finishes on its generation (`OneGenerationTest`); a delete that throws →
  nothing re-run, the live generation kept, one store failure, the call failed, and the first sync still queued and due;
  a delete that throws at a generation file → the pointer already gone; a re-run whose seed write throws, one `close()`
  interrupts and one that throws a fatal error → nothing swapped, the old generation still answering, the call failed
  (the first fatal error itself, whatever a later step throws), and an interrupt or `close()` that lands once the
  re-run's `ONECRL` part has begun to write → the re-run finishes when its writes land, both datasets swapped at once
  (`OneCrlSeedCommitTest`), and with the directory backend, where the interrupt fails the next write → nothing swapped,
  the call failed, and the next start over that directory serves both parts of the seed (`OneCrlSeedInterruptTest`);
  a swap that throws before or after the new snapshot is readable → the call failed, the old
  or the new generation served; a reset over a stored synced generation → a
  handshake during it sees the synced generation, the next one the seed; the first sync runs with no `sync()` call although a success was just
  recorded, and a `sync()` after the reset joins it; the future completes on the io executor, a second call during a
  reset joins it, and `close()` fails a pending call of every form with `IllegalStateException("closed")`;
  `resetStoredDataBlocking()` on the loader thread → `IllegalStateException`; two listeners registered before the first handshake each receive every event in sequence order; an enqueue racing a drain's
  flag clear is still delivered without a further handshake.
  (i) (M2, §7.4 "Records" and "Attachments"; `PreloadSyncTest`, `PreloadSchemaTest`, `PreloadBundleTest`,
  `PreloadIndexTest`) the corpus intermediates changeset (1,903 records) and its bundle with no generation loaded (the
  corpus tier's `PreloadCorpusTest`, over revokt-corpus `issuer/mozilla-intermediates/`; a synthetic collection of
  1,903 records and its bundle in the PR tier) → the bundle fetched once, no attachment fetched per record, 1,903 certificates in the preload set (the three bodies with a
  space after the `BEGIN` line included); an entry changed by one byte and a missing entry → each fetched per record and
  the generation installs; the bundle answering 404, or over `MAX_FILTER_BYTES`, or not a zip → every attachment fetched
  per record; a bundle of 16,385 entries in a 2,097,280-byte central directory → read, and one of 16,386 entries, a
  central directory one byte longer, an end record with a comment, a zip64 record, two overlapping entries, or an
  unread `.meta.json` entry whose local header names another file → every attachment fetched per record (B148); the next sync with three new records → no bundle, three attachments fetched, every other blob reused; one
  attachment fetch answering 404 → `FAILED` with `ATTACHMENT_FETCH`, the previous generation live, and the next sync
  fetches only the attachments not yet stored; a body that does not match its signed hash → `ATTACHMENT_MISMATCH`; a
  record declaring a `size` over `MAX_X5U_BYTES` → `ATTACHMENT_OVER_CAP` before any body is fetched; a CRLite or a
  OneCRL changeset served on the intermediates URL → `SCHEMA_REJECTED`, nothing advanced; 8,193 records →
  `TOO_MANY_RECORDS`, and 8,192 → installs; a record with only `id`, `derHash` and `attachment` and one with the older
  members (`subject`, `pubKeyHash`, `crlite_enrolled` false) both pass; a `derHash` that is no hash of the certificate →
  no effect; a body with two `CERTIFICATE` blocks, with none, or whose certificate is not strict DER → that record left
  out, one `WARN` naming the count, the generation installed.
  (j) (M2, §7.1 "Datasets in one sync", §7.4 "Freshness"; `MultiDatasetSyncTest`, `PreloadFreshnessTest`) one sync
  over `CRLITE`, `ONECRL` and `INTERMEDIATES` → `monitor/changes` fetched once and the three changesets in that order;
  CRLite and OneCRL `INSTALLED` and intermediates `FAILED` → `SyncResult` `FAILED` with `dataset = INTERMEDIATES`,
  `installed = {CRLITE, ONECRL}`, their `updater.json` advanced and the intermediates' untouched, and the source's
  `consecutiveFailures` advanced; OneCRL `ROLLBACK_REFUSED` and intermediates `INSTALLED` → `SKIPPED` with
  `dataset = ONECRL`, `installed = {INTERMEDIATES}`; a sync under the source's backoff → `SKIPPED` with `BACKOFF`,
  `dataset` null, no request made; a seed-only start →
  `dataStates[INTERMEDIATES].generationId == null`, `pending` false after the start task, and under both presets no
  `NO_DATA`; an install at t0, then a `_since` changeset with no changes at t1 → `sourceTimestampMillis` t0, then t1,
  `UNCHANGED`, and no intermediates request ever carries `If-None-Match`; a 304 to that unconditional request →
  `FAILED` with `CHANGESET_FETCH`, `sourceTimestampMillis` unchanged; a changeset whose `<ts>` is below the live
  generation's `<ts>` → `ROLLBACK_REFUSED`, whatever `sourceTimestampMillis` is; a replayed older changeset whose x5u
  leaf has expired → `FAILED` with `CLOCK_SKEW`.
  **[M2] OneCRL and the denylist** (0.4 gates; [onecrl.md](onecrl.md) §2, §3): **(oc1)** a `remoteSettings` sync whose
  `monitor/changes` lists both collections changed → both installed, `installed = {CRLITE, ONECRL}`, `onecrl/all/`
  holding generation files, `current` and `updater.json` only, and `dataStates[ONECRL].generationId` its `<ts>`; only
  `onecrl` changed → `installed = {ONECRL}`, CRLite `UNCHANGED` from its conditional changeset request's 304 with no
  attachment, x5u or server-root request, and the intermediates changeset fetched with no `If-None-Match`, as on every
  poll; **(oc2)** a
  OneCRL changeset with one valid record beside records carrying neither form, one member of a form, an undecodable or
  unpadded base64 value, or a 31-byte `pubKeyHash` → installs with the one valid entry, the others skipped and their
  count logged once at `WARN`; a record whose issuer-and-serial form does not decode beside a valid subject-and-key form
  → skipped, with no fall back; a change that is not an object → `FAILED` with `CHANGESET_MALFORMED`, a record with no
  string `id` that is not a tombstone → `FAILED` with `SIGNATURE_INVALID` (no canonical payload), and a whole
  collection holding a tombstone with no string `id` → `FAILED` with `SCHEMA_REJECTED` (the tombstone is left out of
  the signed payload, so the collection verifies and reaches the schema), the live OneCRL generation, watermark and
  cursor unchanged; each for `ONECRL` alone, the CRLite install of the same sync kept, the sync's `outcome` `FAILED`
  and `consecutiveFailures` advanced; a
  `cert-revocations` changeset served for `onecrl` → installs with no entries (§10 residual 18); **(oc3)** 2,000 valid
  records (over `MAX_CHANGESET_RECORDS`) → installs; a record with `enabled: false` → enforced; a record with both
  forms → an issuer-and-serial entry only, a certificate matching only its subject and key not hit; **(oc4)** a OneCRL changeset older than the
  OneCRL watermark → `ROLLBACK_REFUSED` for `ONECRL` alone, the CRLite part installing; **(oc5)** a `seedFormat` 2
  archive → both datasets seeded, `fromSeed` on each, `dataStates[ONECRL]` with `freshness = LAST_VERIFIED_POLL`,
  `seedFormat = 2`, `generationId` and `sourceTimestampMillis` the OneCRL part's signed `<ts>`, then
  `sourceTimestampMillis` the local time of the first sync whose OneCRL changeset verifies, an `UNCHANGED` included; a
  `seedFormat` 1 archive → CRLite seeded and no `ONECRL` generation; a `seedFormat` 2 header over a `seedFormat` 1
  entry set, or `seedFormat` 1 over 2's, → `SEED_UNREADABLE`; the job with `revokt.oldestSupportedVersion` `0.3.0` →
  a `seedFormat` 1 archive that both minors' smoke loads read, and with `0.4.0` or none → `seedFormat` 2, attested
  under seed predicate version 2 with `onecrl.recordsLastModified`; a previous `seedFormat` 2 release whose OneCRL
  `<ts>` is newer than the run's → the job fails, and a previous `seedFormat` 1 release sets no OneCRL floor; the archive without `onecrl/x5u.pem` → `SEED_UNREADABLE` for
  the whole archive; a OneCRL part whose signature fails → `SEED_UNREADABLE` with `dataset = ONECRL`, the CRLite part
  loaded; with `ONECRL` required and `NO_DATA` rejecting (#567): any seed is its local source for `validate()` before
  `start()`, a `seedFormat` 1 seed → `start()` throws `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` under `ENFORCE` and keeps it a
  `WARNING` under `OBSERVE`, whose flip to `ENFORCE` is refused; a `seedFormat` 2 seed under `ENFORCE` → its `ONECRL`
  part loaded inside `start()` (with `CRLITE`'s in one publish when both decode there), a part that leaves no `ONECRL`
  generation or a header that does not read → `start()` throws `SEED_UNREADABLE`, a stored `ONECRL` `live` → the part
  left to the start task, which logs `NO_DATA` for `ONECRL` when it leaves none; an archive fault reported as `CRLITE`'s
  → `NO_DATA_AT_FLIP` for `ONECRL`; a OneCRL part past `ONECRL`'s `fireStaleAfter` under `STALE` rejecting →
  `SEED_PAST_REJECT_THRESHOLD` with `dataset = ONECRL` (`OneCrlSoleSeedTest`, `OneCrlSeedSourceTest`); **(oc6)** Firefox's bundled `onecrl.json` at `cac25a6` re-signed with the test signer and installed → each of
  its 1,909 issuer-and-serial records hits the certificate built to match it, each of its 9 subject-and-key records hits
  its subject with the SPKI hash it lists (no SPKI can be built from a SHA-256), and after one byte of the issuer,
  serial, subject or SPKI hash is changed none hits but a record that lists the changed bytes; **(dl1)** `/revokt/denylist.json` on the classpath → `dataStates[DENYLIST]` with `generationId`
  its `date`, `freshness = ARTIFACT_DATE`, `pending = false` when `start()` returns; absent → no generation and no
  warning; **(dl2)** a `denylistFormat` of 2, a `date` of `2026.02.30`, an upper-case entry, two equal entries, or a
  file over `MAX_JSON_BYTES` → `SEED_UNREADABLE` with `dataset = DENYLIST`, sticky, no generation, `start()` returning;
  **(dl3)** the job over recorded inputs (Chromium's `.inc` at `87c0b533`, rustls-webpki 0.103.17's `.crate`) → 109
  entries, the 8 webpki SPKIs among them, byte-identical on a second run; a `.crate` that fails its index checksum →
  the job fails; inputs whose union equals the previous release's → nothing released; the released jar attested under
  denylist predicate version 2, whose fields equal the files', and the job failing rather than attest a file it
  would not load.
- **[M3] The CT log list** (ct-logs.md): **(ct1)** a `ct-logs` changeset beside the source's other three → four datasets
  installed, `ct-logs` requested last and stored as its generation file alone under `ct-logs/all/`; a later `_since`
  changeset adds, changes and removes logs (`CtLogsSyncTest`); **(ct2)** a record with a field missing or mistyped
  (`tiled` alone may be absent), a `logID` that is not the hash of its `key`, a `logID` twice, no record, or a `key` that
  is cut, has bytes after it, is no strict DER, or names P-256 in any form but the 91-byte one, or a record with no
  string `id` → refused; a P-384, an
  ML-DSA and an unnamed algorithm's key → loaded, not checkable; a log with `admissible` or `crlite_enrolled` false →
  not in the list (`CtLogRecordsTest`); **(ct3)** a refused changeset, or a `cert-revocations` or `onecrl` changeset
  served for `ct-logs` → `FAILED` with `SCHEMA_REJECTED` for `CT_LOGS` alone, the live list, watermark and cursor
  unchanged and the source's other datasets installed; a changeset older than the watermark → `ROLLBACK_REFUSED`; a
  source that does not list the collection → `CHANGESET_MALFORMED` for `CT_LOGS` alone; a tombstone with no string `id`
  in a whole collection → `SCHEMA_REJECTED`; CRLite is polled again after the list alone fails when it is after OneCRL
  alone fails, at 15, 45 and 105 min; a stored generation that breaks a
  rule → does not load (`CtLogsSyncTest`); **(ct4)** a list 1 ms under 70 days old → usable, at exactly 70 days → not, a
  clock behind the poll → age 0 (`CtLogsUsableTest`); a verified `UNCHANGED` restarts the age, a poll that fails for the
  list alone does not, and a restart keeps it; with no poll time, a signed `<ts>` ahead of the clock → aged from the load
  (`CtLogsSyncTest`); the list's fetch held, on a new store and on one from before it → a handshake does not wait
  (`CtLogsReadinessTest`).
- **Verifier**: OID harvest; key-OID gaps; PSS: each of the three encodings (SHA-256, SHA-384, SHA-512) →
  `VERIFIED` for a real signature and `INVALID` with one bit flipped, under the JDK and under Conscrypt 2.9.0 and 2.10.0
  (`JcaPssProvidersTest`), where `id-RSASSA-PSS` is not in `unsupportedOids()`, and where a salt-20 and an MGF1-on-SHA-1
  signature under the SHA-256 hash, declared as the SHA-256 encoding, → `INVALID` from Conscrypt itself; each `INVALID` though the JDK verifies
  the signature: a SHA-1 message hash, the all-default parameters included, SHA-224, MGF1 on SHA-1 or on another SHA-2
  hash, a salt other than the hash length, `trailerField` 1 written out, hash parameters left out; absent or NULL
  parameters, a mask generation function other than `id-mgf1` and `trailerField` 2 → `INVALID`; an `id-RSASSA-PSS`
  key → `INVALID`, never `UNSUPPORTED`; PSS runs on the provider's `RSASSA-PSS` when it has one, else on the
  encoding's `<hash>withRSA/PSS` with its `PSSParameterSpec`, and a provider missing `RSASSA-PSS` and any of the three
  hash-specific services → `UNSUPPORTED`, whatever the parameters, SHA-1 included; raw-to-DER
  edge cases; an off-curve point
  on a supported OID → `INVALID`; [0.2, #172] ECDSA range (revision 54), on P-256, P-384 and P-521: r or s of 0,
  of n and of n + 1 → `INVALID` before `Signature` is called, and [0.3, #394] the same bounds on brainpoolP256r1,
  P384r1 and P512r1 under BC in `revokt-bc` (`BcEcdsaRangeTest`);
  an ECDSA signature on a curve the probe marks unsupported → `UNSUPPORTED`, whatever its r and s; r = s = 0, the CVE-2022-21449 form, → `INVALID` against a stub provider that answers `VERIFIED` to every
  signature, so the row tests revokt's check and not the JDK's; an `ECDSA-Sig-Value` with trailing bytes, a negative
  INTEGER, a redundant leading `00`, a non-minimal length or a missing s → `INVALID`; a key whose curve order cannot be
  read → `INVALID`; a valid signature rewritten to its high s (n − s) → `VERIFIED`; a throwing provider → `INVALID` plus `VerifierError`; PQ chain matrix.
  [0.3, #394] Under BC (`revokt-bc`): the probe, PSS parameters, key-OID gaps, an off-curve point, the ECDSA rows
  without a stub provider, and the PQ chain matrix with SLH-DSA, composite and brainpool links
  (`BcSignatureVerifierTest`, `BcEcdsaRangeTest`, `BcChainTest`).
- **Parser corpus** and the §9.2 differential parser oracle; **Android instrumented** (API 28, 31,
  34, 36) including the PKIX fallback (the jvmMain `PkixPathBuilderFallback` through ojluni, JVM-tested in 0.2), the
  null-host extension-call probe, the default file system listing the `unix` attribute view (so `JvmStorage`'s
  ownership check reads `unix:uid` there and is never skipped), and the §9.2 corpus replay against the
  platform `CertificateFactory` (a 0.3 gate; pinned system-image revisions, Conscrypt APEX version logged); **live checks**;
  **benchmarks** on a physical ARM device: warm fresh handshake evaluation with the signature memo populated
  (p95 < 1 ms), and first contact with an honest chain at most depth + 1 signature verifications (§2 goal 5).
- **Walker fixtures**, schema `id | presented (ordered) | snapshot | preload | verifier.unsupported |
  expected Walk (asserted only in the walker-only harness, revokt-engine's test set; every other path asserts the Finding.Path columns, and revokt-testing's recorded fixtures carry the Walk column as a string, in the grammar `head *(" " field)` with `head` one of `Found` with an optional `(label→…→label)` path of the row's own certificates (presented, snapshot and preload), each label naming exactly one of them, the path's terminal `PRELOAD` when its last certificate is not in the snapshot and `ANCHOR` otherwise, `NotFound(<PathReason of NO_ISSUER>)` or `Budget`, and the optional fields `leafKey=<64 lowercase hex, Found only>`, `unsupportedOids=[<sorted dotted OIDs>]`, `verifications=n`, `maxVerifications=n` and `candidatesExplored=n`, each at most once and in that order; `RecordedFixturesTest` holds every row to it) | expected PathStatus / PathReason | expected Path fields | verdict. The Path fields a row names beyond `status`, `reason`, `issuerSpkiSha256s` and `anchorCertSha256` (`walkerReason`, `keyabilityClause`, `anchorSnapshotId`, `usedFallback`, `pathsFound`, the reported path, `candidatesDropped` and the walk counters, `verifications` and `candidatesExplored`) are the decision's detail on the evaluation's `DEBUG` line (§4), which the tests assert on the decision; a `NO_ISSUER(X)` or `PARSE_FAILED(X)` row reads `X` as `Finding.Path.reason`, and a `PATH_BUDGET_EXCEEDED` row whose walk completed reads `reason = FALLBACK_LIMIT`
  relation to the honest chain`, on every platform path (JVM walker, JVM walker with the fallback
  disabled in the walker-only harness, Android CT-gap path, Android plain delegate, `Revokt.evaluate`; a row whose
  outcome depends on the fallback states its fallback-disabled expectation, decision step 6, revision 49; every row
  whose step-5 walk ends `NotFound` or `Budget` with `usedFallback = false` asserts exactly one `FallbackNotUsed` with
  step 6's reason, revision 50: `DISABLED` on the disabled path, where a row's "fallback skipped" is
  `FallbackNotUsed(DISABLED)`; else `SKIPPED` above `FALLBACK_MAX_PRESENTED`, as in a row's "fallback skipped"; else
  `FAILED`. **A row's leaf stays within the keyability profile (K1 to K8) unless the row tests `PRODUCER_UNKEYABLE`**
  (revision 56, the maintainer's decision). A row cut at step 3 never walks and carries none: the `PARSE_FAILED(STRUCTURE)` leaf, the 70-certificate chain, and
  the rows over `MAX_PRESENTED` on every trust-manager path and `Revokt.evaluate`, as the step-3 note below says):
  (a) random-key fake issuer; (b) ECDSA-recovered second key; (c) RSA duplicate-signature key;
  (d) recovered-key fake with an unsupported own signature, terminating at a real anchor; (e) 8, 16
  and 63 distinct-key related junk ahead of the real one → `Found`, one exploration each, verdict equals honest; (f)
  cross-signed chain with both roots in the snapshot → first path in M1, both when the first carries an L1/L2 hit and
  the second is clean (the re-walk stops at it, [onecrl.md](onecrl.md) §4);
  (g) chain omitting the intermediate → walker-harness `NO_ISSUER(NO_CANDIDATE)`; on trust-manager bindings `PLATFORM_ONLY` with `walkerReason = NO_CANDIDATE`; on Android with a warm intermediate index and a host, `Found(PLATFORM)` via step 4; (h) self-signed non-anchor and an
  A↔B loop; (i) the work budget at the leaf: 254 related junk ahead of the real intermediate → `Found` with
  `candidatesExplored = 256`, and 255 → `Budget`, `candidatesExplored = 256`, no path, fallback skipped (chain too
  long), `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`; (j) ML-DSA anchor on a JDK without ML-DSA →
  `NO_ISSUER(UNSUPPORTED_ALGORITHM)` in the walker-only harness and `Evaluator.evaluate`; on a trust-manager binding a chain the
  platform accepted is `NO_ISSUER(PLATFORM_ONLY)` with the same `UnsupportedAlgorithm` finding (revision 57); (j2) brainpool anchor on SunEC (walker harness) → `NO_ISSUER(ALL_CANDIDATES_INVALID)`, no `UnsupportedAlgorithm` (the curve OID is the candidate's); (k) same-key decoy with a garbage
  signature first, decoy issuer name equal to the root's → `Found`, `verifications = 3`,
  `candidatesExplored = 4` (the store anchor is tried under the decoy's garbage signature, then the leaf reaches the
  real intermediate by memo hit; every candidate shares the `keyFamily`);
  (k2) the same with the decoy carrying an EC key under an RSA-signed leaf → the RSA store candidates
  are tried first, `verifications = 3`;
  (l) public cross-certificate to a retired non-anchor root first → `Found`; (m) sound path then 62
  related junk → `Found`, `candidatesExplored = 2` (the walk stops at its first path); (n) unsupported candidate on a
  dead branch with a supported path found → `outcomeDepended = false`; (o) a second certified key verifying the leaf
  via an attacker CA under the real root, unconstrained (§10 residual 15), in both orders: the attacker CA first →
  `Found` through it, its key alone in `issuerSpkiSha256s`, not `REVOKED` when only the honest key is; the honest
  intermediate first → its key alone, `REVOKED`; (p) PrintableString/UTF8String
  issuer-name mismatch → `Found` via canonical ordering; (q) depth-9 bridge → `Found`; (r) TBS/outer
  signature OID mismatch on the leaf → `NOT_DER` (§9.2 strict DER, `ALGORITHM`; the walk `Found`) with the finding, and
  a NULL-vs-absent pair → `NOT_DER` with no finding;
  **(s1)** (o) with 62 related junk ahead of the honest intermediate and the attacker CA last → `Found` through the
  honest intermediate, `candidatesExplored = 64`, `REVOKED`; **(s2)** the same with 255 junk → `Budget`, no path,
  `Rejected` with `rejectingRule ∈ {REVOKED, PATH_BUDGET_EXCEEDED}`, and `REVOKED ⇔ honestKey ∈ issuerSpkiSha256s` (only a
  fallback path's key is evaluated); **(t)** the same with 300 junk → same expectation as (s2); **(i), (e) with 63
  junk, (s1), (s2), (t), (y) and (y2) present more than `MAX_PRESENTED` certificates and are walker-harness only; on
  every trust-manager path and `Revokt.evaluate` they are cut at step 3: `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`
  without a walk, no CRLite query and no `FallbackNotUsed`, as (ag) asserts**;
  (u) `getAcceptedIssuers()` throws during `refreshAnchors()` → the current snapshot is kept, `anchorSnapshotId` unchanged, the walk proceeds under it (the wiring and `start()` throw cases are lifecycle fixtures, (h));
  (v) honest chain against a 200-anchor snapshot → `verifications ≤ 4`, `COMPLETE`; (v2) the same
  with a retired-root cross-certificate presented → `≤ 4`; (w) dense cross-certified mesh (6 roots,
  12 cross-certs) → `Found`, reported path `leaf → I → anchor`; (x) self-signed anchor as server
  certificate → `Found([leaf])`, key = the leaf's own; **(y)** honest chain leaf → I1 → I2 → root with the root in the snapshot and 65 presented
  certificates whose subject equals I2's name and whose keys do **not** verify I1 (one `INVALID` exploration each), placed before I2:
  the budget is the walk's, so 253 of them → `Found` at `candidatesExplored = 256`, and 254 → `Budget`, the whole
  walk aborted below the leaf, fallback skipped, `PATH_BUDGET_EXCEEDED`; **(y3)** (M2) leaf whose issuer I has one certificate under OneCRL-listed anchor A and another under a retired root present only in the preload → paths `leaf → I_A → A` (ANCHOR, hit) and `leaf → I_B` (PRELOAD); `ONECRL` fires (the PRELOAD path is not a clean alternative), the re-walk yielding the `PRELOAD` path, `pathsFound = 2`; **(pl1)** leaf → I → A with I OneCRL-listed by issuer and serial and no other path →
  `Rejected(ONECRL)`, one `PathHit(ONECRL, I, onReportedPath = true, recordId)`; the same with A listed by subject and
  key hash → `Rejected(ONECRL)` (an anchor is tested); the same with I's SPKI in the denylist → `Rejected(DENYLIST)`
  under `exempt(ONECRL, anchorCertIn(A))` too; **(pl2)** I has a second certificate under anchor B, presented after the
  listed one → the re-walk finds `leaf → I_B → B`, clean: `Accepted`, `Verdict.path` that path, the hit kept as a
  `PathHit` with `onReportedPath = false`, `rewalkEnd` complete, `pathsFound = 2`; **(pl3)** path 1 carries a denylist
  hit and path 2 a OneCRL hit, no third path → `Rejected(DENYLIST)` with `Verdict.path` path 1 and `firedRules` holding only
  `DENYLIST`; with path 1's hit OneCRL and `exempt(ONECRL, anchorCertIn(A))` → `Accepted` with `Finding.Exempted(ONECRL)`;
  **(pl4)** the leaf itself OneCRL-listed while I has two clean issuers → `Rejected(ONECRL)` with no re-walk
  (`rewalkEnd` absent, `pathsFound = 1`); **(pl5)** a `PLATFORM` chain with a listed intermediate and a clean
  alternative the walker reaches → `Accepted`, `source = MIXED`; **(pl6)** a hit, then 300 presented decoys whose
  subject equals the listed intermediate's name and whose keys do not verify, before the clean alternative → the
  re-walk spends `MAX_EXPLORED`, `rewalkEnd` budget, `Rejected(ONECRL)` over the hit path, never
  `PATH_BUDGET_EXCEEDED`; **(pl7)** a clean `PRELOAD`-terminal path and a hit `ANCHOR` path → `Rejected` ((y3)'s
  shape); **(pl8)** `Evaluator.evaluate` with a `verifiedPath` through a listed intermediate → `Rejected(ONECRL)`, no
  re-walk; a fallback path with a hit → evaluated alone; **(pl9)** (B150) no `ANCHOR` path and two `PRELOAD` paths:
  I's certificate I_1 under preload P_1, OneCRL-listed by issuer and serial and found first, and I's certificate I_2
  under preload P_2, clean, P_1 and P_2 under roots in neither the snapshot nor the preload → the first walk reports
  leaf → I_1 → P_1, the re-walk yields it again, then leaf → I_2 → P_2, and stops there: no `ONECRL`, `Verdict.path`
  leaf → I_2 → P_2 with `terminalKind = PRELOAD`, `rewalkEnd` complete, `pathsFound = 2`, `issuerSpkiSha256s` I's key
  once; with I_2 listed too and a clean I_3 under P_3 after them → `Verdict.path` the P_3 path, `pathsFound = 3`; **(pu1)** (B139) a leaf failing K8 (a subjectAltName holding
  only a URI) → I → A with I's SPKI in the denylist → `Rejected(DENYLIST)` under `DEFAULT` and `STRICT`, `rules =
  {DENYLIST, PARSE_FAILED}`, status `PARSE_FAILED(PRODUCER_UNKEYABLE)`, `keyabilityClause = EXTENSION`,
  `anchorCertSha256` A's, `issuerSpkiSha256s` empty, no `Finding.Crlite` and no engine query; the same with I OneCRL-listed
  and `exempt(ONECRL, anchorCertIn(A))` → `Accepted` with `Finding.Exempted(ONECRL)` under `DEFAULT`, `Rejected(PARSE_FAILED)`
  under `STRICT`; **(pu2)** that leaf on a clean path → `Accepted` under `DEFAULT` with `firedRules = {PARSE_FAILED}` and
  `pathsFound = 1`, `Rejected(PARSE_FAILED)` under `STRICT`; with no candidate for its issuer →
  `PARSE_FAILED(PRODUCER_UNKEYABLE)`, never `NO_ISSUER`, `walkerReason = NO_CANDIDATE` and one `FallbackNotUsed`;
  **(pu3)** that leaf with (y)'s 254 decoys → `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)` with `keyabilityClause =
  EXTENSION`; over `MAX_PRESENTED` → `PATH_BUDGET_EXCEEDED` without a walk; a leaf that is not strict DER (a UTCTime
  `notBefore` in 1950) under the denylisted I → `Rejected(NOT_DER)`, no walk and no `PathHit`; **(np1)** leaf → X → I
  → A with X an extKeyUsage-limited sub-CA of I, which the walker refuses, and I listed by the denylist, OneCRL or the
  CRLSet → that rule fires in both presets, `firedRules` = {it, `NO_ISSUER`}, one `PathHit(I, onReportedPath = false)`, the
  status, reason and empty reported path as without a listing; nothing listed → `NO_ISSUER` alone; **(np2)** the leaf and
  an unrelated presented certificate listed → both hit; **(np3)** a CRLSet serial listed under the key that signed
  the certificate, an anchor's that is not presented or a presented one's that is not next → `CRLSET`; under a presented
  or anchor key that did not sign it, its own, or one neither presented nor an anchor's → no hit; under the
  named issuer's key when the link is undecided (the verifier is `UNSUPPORTED`, throws, or is `INVALID` for an algorithm it may refuse) → `CRLSET`; **(np4)** a `STRUCTURE` or `OVERSIZE` leaf, or an unparsed
  `verifiedPath` leaf, presented with a listed I → its rule beside `PARSE_FAILED`; **(np5)** the (pu1) leaf under X → the
  same, status `PARSE_FAILED(PRODUCER_UNKEYABLE)`; on a clean path with an unrelated listed certificate presented → no
  hit; **(np6)** the (np4) leaf with I the last certificate within `MAX_PRESENTED`, or within `MAX_PRESENTED_BYTES`, →
  rejected, and one past either → `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, a hit within them kept, a
  certificate over `MAX_CERT_BYTES` and the leaf spending no bytes; **(np7)** the (np1) chain one level up: X issued by a
  listed anchor A that is not presented → `PathHit(A, onReportedPath = false)` and its rule, X or the leaf rejected by
  the parser included; another anchor listed → no hit; X's signature undecided → a hit only for a listed anchor related
  to X whose key family fits; X signed by A with SHA-1, SHA3-256, PSS of another salt or MGF1 hash, or a negative ECDSA
  INTEGER, `INVALID` to the verifier and accepted by the JDK → a hit for A and none for an unrelated anchor; an undecided signature on a certificate the parser rejects, or a presented certificate
  that cannot be split, is over `MAX_CERT_BYTES` or whose read throws → a hit for any listed anchor; at most `MAX_EXPLORED` verifications, a repeated certificate verified once, and past them a certificate the parser rejects → a hit for a listed anchor whose
  key family fits; X under a composite ML-DSA signature OID (RFC 10073), undecided → none for an RSA or EC anchor; a private CA with small serials signing in any of those ways → no `CRLSET`; the property (`NoPathPropertyTest`): while a listed I is presented, or a listed A issued the chain, no sub-CA, leaf or other certificate its key
  holder adds makes the verdict an accept, for each dataset and preset, one to three unlisted certificates out of date for the
  listed one's name and key under another anchor included; **(np8)** (§5.1 step 7 "With no path"; `NoPathCrliteTest`) leaf → X as in (np1), the leaf `REVOKED` under X's key → `Rejected(REVOKED)` in both presets,
  `rules = {REVOKED, NO_ISSUER}`, the one `Finding.Crlite` X's, wherever X stands in the presented chain; any other answer, `REVOKED` under a presented key that did not sign the leaf, or an undecided signature → `NO_ISSUER` alone and no
  `Finding.Crlite`; the verifier called no more than by the walk until a key answers `REVOKED`, then once per such key, a repeated leaf never asked about, and a found path asks one key only; a query that throws after a confirmed hit → `REVOKED` and `ENGINE_ERROR`, the hit kept; L1/L2's bound spent and a listed anchor's link to the leaf undecided → the same hits in a shadow with a condition; the property: whichever certificates of the issuer's name and key are presented, a revoked leaf is rejected,
  and a leaf that is not is never `REVOKED`; **(id1)** (onecrl.md §4 "In date"; `InDateLayerTest`) leaf → I → A with I listed, and I_x, I's name and key,
  expired or not yet valid, issued by the anchor B and not listed, before I or after it → the rule, with the path through I;
  I_x in date, both ends included → accepted; **(id2)** (id1) with nothing listed → accepted, the path through I
  reported; **(id3)** leaf → I_x → B alone with nothing listed → accepted, status, path and key as if in date, `REVOKED` for
  the key still firing; **(id4)** (id3) with a listed certificate presented that the
  walker refuses, or issued by a listed anchor → its rule, `onReportedPath = false`, and with a path in date → accepted; a certificate the parser
  rejects counts for a listed anchor unless its key is ruled out, one that cannot be split for any; 20 certificates
  out of date for I under another CA and 20 for that CA, which spend the re-walk's budget, before I → `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, with
  I's rule or A's when listed, and the same before no I with a listed I only the preload holds; (id3) with 40
  preload certificates for I's name, all out of date → the re-walk completes, accepted; an
  exempt `ONECRL` hit on the leaf does not hide a `DENYLIST` hit on I, and `anchorCertIn(B)` does not exempt `ONECRL` while
  the reported path is the one out of date under B; **(id5)** a `PLATFORM`, verified or fallback path
  through I_x → taken as it is, and I_x beside a listed `PLATFORM` path → rejected; **(id6)** an expired anchor or leaf →
  no effect; **(id7)** a `PRELOAD` terminal out of date → no clean path, and an `ANCHOR` path out of date beside a listed
  `PRELOAD` path → rejected; **(id8)** (B177) a path out of date does not stand for one hidden by a certificate that is not
  strict DER, and leaf → I_x → B with I presented again under P, not strict DER, P only in the preload, and P or the anchor above it
  listed → `NOT_DER`, a clean `PRELOAD` path beside it or not, and accepted with nothing listed; `InDateEvidenceTest` has (id1) and (id4) over the JDK's trust manager and TLS; **(y2)** the same chain with 65 junk carrying the root's name and the
  root in the snapshot → `Found`, `verifications = 3` (leaf/I1, I1/I2, I2/root; the junk is never explored because the store root sorts first at I2, which pins store-first ordering); **(z)** `NotFound` where only
  an unrelated presented certificate has an unsupported key OID, never a candidate → `NO_ISSUER(UNANCHORED)`, no
  `UnsupportedAlgorithm`; (aa) root-issued leaf with the root also presented → `pathsFound = 1`;
  (ab) `PARSE_FAILED` leaf (strict-DER TLVs, a `Certificate` nested in a SEQUENCE) with no CRLite generation → `firedRules = {PARSE_FAILED, NO_DATA}`, `rejectingRule = NO_DATA`;
  (ac) a custom delegate's misclassification (on both default delegates every honest issuer
  is related, since `X500Principal`'s canonical form hex-encodes TeletexString and both platforms
  chain by it): issuer unrelated by encoding, the TeletexString difference on the issuer certificate's subject, not
  on the leaf's issuer field (K5), the leaf carrying a keyIdentifier AKI that matches no candidate, not the
  issuer-and-serial form (K8; revision 56, the maintainer's decision), and four unrelated junk ahead → walker-harness
  `NotFound(NO_CANDIDATE)`: an unrelated certificate is no candidate, so only the PKIX fallback can reach the honest
  issuer (§10 residual 1), and with the fallback disabled `NO_ISSUER`, with `REVOKED` beside it when the presented issuer's key says so ((np8), as in (j) and (aj)); with a related, anchored attacker CA ahead → `Found` through it alone (§10 residuals 1 and
  15); (ad) leaf,
  honest issuer unrelated by encoding, six same-name mutually cross-signing junk certificates ahead →
  `Budget`, `candidatesExplored = 256`, `usedFallback = true`,
  `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, `rejectingRule = REVOKED`, the fallback's honest key alone in
  `issuerSpkiSha256s`; with the fallback disabled the
  same walk → `PATH_BUDGET_EXCEEDED`, `usedFallback = false`, `FallbackNotUsed(DISABLED)`, no key evaluated, so
  `rejectingRule = PATH_BUDGET_EXCEEDED`; (ae) platform
  accepts, walker `UNANCHORED` and fallback fails → `NO_ISSUER(PLATFORM_ONLY)`,
  `walkerReason = UNANCHORED`, `FallbackNotUsed(FAILED)`; (af) 9 presented certificates with a link the walker cannot reproduce
  (custom delegate) → fallback skipped, `PATH_BUDGET_EXCEEDED`; with the fallback disabled → `PATH_BUDGET_EXCEEDED`
  as well, `usedFallback = false`, `FallbackNotUsed(DISABLED)`; (ag) 70 presented certificates →
  `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)` without a walk, no `FallbackNotUsed`; (ah) 12 presented certificates
  of distinct RSA duplicate-signature keys each verifying the leaf and recursing into a
  32-certificate dead-end subtree → `Budget`, `verifications = 256`, `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`; (ai)
  a 17-certificate honest path (16 non-terminal plus the anchor) → `Found`; an 18-certificate one →
  dead end; (aj) platform canonicaliser: no related path at the leaf (the
  leaf's issuer neither presented nor in the snapshot); two unrelated presented certificates U1 and U2 whose keys both
  verify the leaf, each certified by a snapshot anchor, in both orders, with and without a related candidate ahead that
  verifies the leaf but is unanchored → neither is a candidate: the walk `NotFound(NO_CANDIDATE)`, or
  `NotFound(UNANCHORED)` with the related candidate, `candidatesExplored ≤ 1`, and the outcome the fallback's. **Revision 57** (#196 and #197, the
  maintainer's decisions; in the first four rows the fallback finds no path, and the label is the same with it failed,
  `FallbackNotUsed(FAILED)`, or disabled, `FallbackNotUsed(DISABLED)`): (ak) the relabel: `[L]` →
  `NO_ISSUER(NO_CANDIDATE)`; `[L, D]`, where D is named like the leaf's issuer, verifies the leaf under a recovered key and signs itself with a probe-listed OID under an issuer no
  candidate matches → `NO_ISSUER(UNSUPPORTED_ALGORITHM)`, `walkerReason = UNANCHORED`; `[L, J]`, where J is the same but verifies
  nothing → `NO_ISSUER(UNSUPPORTED_ALGORITHM)`, `walkerReason = ALL_CANDIDATES_INVALID`; under `STRICT` all three are `Rejected`, and
  a `NO_ISSUER` exemption exempts all three alike; on trust-manager bindings and `Revokt.evaluate` all
  three are `NO_ISSUER(PLATFORM_ONLY)`, each with the walker's reason in `walkerReason` and D's or J's OID in an
  `UnsupportedAlgorithm(outcomeDepended = false)` finding, and `STRICT` plus `exempt(NO_ISSUER, hostSuffixIn(…) and
  platformOnly())` accepts each; (al) the leaf deferral: a leaf L2 whose own signature OID is probe-listed, presented
  alone → `NO_ISSUER(NO_CANDIDATE)`, no `UnsupportedAlgorithm`; `[L2, I]` → `NO_ISSUER(UNSUPPORTED_ALGORITHM)`, `walkerReason =
  ALL_CANDIDATES_INVALID`; on the bindings both `NO_ISSUER(PLATFORM_ONLY)`; (am) a related store anchor that signs
  itself with a probe-listed OID and does not verify the leaf → `NO_ISSUER(ALL_CANDIDATES_INVALID)`, its OID not
  recorded; (an) a presented certificate unrelated to the leaf that verifies it and signs itself with a probe-listed
  OID → never a candidate, so its OID is not recorded: `NO_ISSUER(NO_CANDIDATE)`; (ao) the
  candidate order: an issuer that is itself a self-signed snapshot anchor P, presented beside its cross-certificate
  under another anchor in both orders → reported path `[L, P]` and `anchorCertIn([P])` exempts in both; two cross-signed
  intermediates under two different anchors → the reported path follows the presented order, as Firefox's does;
  (ap) 256 snapshot anchors named like the leaf's issuer ahead of the presented issuer → `Budget`, no path,
  `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, `usedFallback = true` and only the fallback's key
  evaluated; with the fallback disabled, `usedFallback = false`, `FallbackNotUsed(DISABLED)` and no key evaluated;
  (aq) a non-anchor issuer must be a CA: leaf → I → R with I having no basicConstraints, `cA` omitted, `cA` explicitly
  FALSE, or two basicConstraints → `NotFound(ALL_CANDIDATES_INVALID)`, `verifications = 0`,
  `candidatesExplored = 1`; a `cA` of `01`, not strict DER (§9.2), → skipped, `NotFound(NO_CANDIDATE)`,
  `candidatesExplored = 0`. Three cases use an end-entity certificate E under the real root, named like I: E's key
  verifies the leaf and `[L, E, I]` is presented → `Found` through I alone, `verifications = 2`,
  `candidatesExplored = 3`; `[L, E]` → `ALL_CANDIDATES_INVALID`; E signs itself with a probe-listed OID → the OID is
  still recorded. The attack the check closes: `[L, C, F]`, where F is an end-entity certificate under the real root
  and C, named like I, is a CA certificate for a recovered key that F's key signed → `NotFound(UNANCHORED)`,
  `verifications = 1`, `candidatesExplored = 2` (without the check it is `Found([L, C, F, R])`, with C's key the only
  leaf-issuer key); `[L, C2, F]`, the same with C2's issuer name not matching F's subject, so that F is no candidate
  → `NotFound(UNANCHORED)`, `verifications = 1`, `candidatesExplored = 1`; leaf → I1 → I2 → R
  with I2 not a CA → `UNANCHORED`, `verifications = 1`, `candidatesExplored = 2`; a v3 anchor without
  basicConstraints still terminates → `Found`.
  (ar) (#237) a non-anchor issuer within its `pathLenConstraint`, with `keyCertSign` and the request's purpose:
  `pathLenConstraint` on I2 in leaf → I1 → I2 → R, 0 → `UNANCHORED`, 1 → `Found`, 128 → not a CA; 0 on the leaf's
  issuer → `Found`; keyUsage on I with `keyCertSign` → `Found`, without it or with no bits →
  `ALL_CANDIDATES_INVALID`, with bad padding (not strict DER, §9.2) → skipped, `NO_CANDIDATE`; extKeyUsage on I listing `serverAuth`, alone or beside `clientAuth` → `Found`,
  `emailProtection`, `anyExtendedKeyUsage` alone or empty → `ALL_CANDIDATES_INVALID`; a sub-CA S under the real root
  signing C, a CA for a key recovered from the leaf's signature, `[L, C, S]`: limited by `pathLen 0` or to
  `emailProtection` → `UNANCHORED`, unconstrained → `Found` through C (§10 residual 15).
  (as) (#237) nameConstraints, the leaf presenting `leaf.example`: on I, permitted `leaf.example` or `.example` →
  `Found`; excluded `leaf.example`, permitted `other.example`, or unreadable → `ALL_CANDIDATES_INVALID`;
  directoryName against the leaf's subject `CN=leaf.example`: permitted that Name, it as a PrintableString, the empty
  Name, or it beside another → `Found`; it in another case, a longer Name, any excluded Name (the empty one
  included), or a leaf subjectAltName directoryName outside the permitted Name → `ALL_CANDIDATES_INVALID`; an anchor
  permitting `O=Example` → `Found` with I and the leaf inside, `UNANCHORED` with either outside; rfc822Name against a
  subjectAltName `user@mail.example`: permitted `mail.example`, `.example` or `USER@Mail.Example` → `Found`;
  `example`, `other@mail.example`, excluded `mail.example`, or an invalid presented mailbox →
  `ALL_CANDIDATES_INVALID`; without a subjectAltName the subject's emailAddress binds (outside, or not an IA5String →
  `ALL_CANDIDATES_INVALID`), and beside one it does not; the CN-ID of a leaf without a subjectAltName dNSName or
  iPAddress: `leaf.example` under permitted `other.example`, with no subjectAltName or a mailbox-only one →
  `ALL_CANDIDATES_INVALID`, under `leaf.example` → `Found`; an IPv4 CN by its address; of two CNs the last counts; a
  BMPString CN or one that is no host name → `Found`; a clientAuth request and an intermediate present no CN-ID
  (`PkixNamesTest`), and a fallback path is checked with the same forms; a sub-CA name-constrained to `attacker.example`
  certifying a recovered key → `UNANCHORED`; an anchor's nameConstraints refusing the leaf → `UNANCHORED`; a wildcard
  `*.leaf.example` → `Found` under permitted `leaf.example`, refused under `a.leaf.example`; a leaf subjectAltName that
  does not read → `ALL_CANDIDATES_INVALID`; 500 names, each in one of 500 subtrees of its own → `Found`, the subject compared with none;
  a mailbox, a subject or a subtree of 245,000 octets, met by thousands of the other side → checked within 10 s (`PkixNamesTest`); 500 names against 501 subtrees → `Budget`; 300 names
  against two candidates of 501 subtrees each, neither past 250,000 alone → `Budget`, each
  `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`.
  (at) (M2, §7.4 "The walk") the leaf presented alone, its issuer I only in the preload, I under snapshot root R →
  `Found` (leaf→I→R), terminal `ANCHOR`, `leafKey` I's; the same with an empty preload → `NotFound(NO_CANDIDATE)`; I
  also presented → found through the presented copy, the preload's exact-byte duplicate never explored; a preload
  certificate equal to R's bytes → explored once, as the anchor.
  (au) (M2) the leaf presented alone, its issuer I only in the preload, I issued by a root in neither the snapshot nor
  the preload → `Found` (leaf→I), terminal `PRELOAD`, `anchorCertSha256` null, `leafKey` I's, and on a trust-manager
  binding no `NO_ISSUER`; the same with a fallback that returns leaf→I→R' for a snapshot root R' →
  `Found(fallback)`, `usedFallback = true`, terminal `ANCHOR`; a fallback that fails or is disabled → `Found` (leaf→I),
  terminal `PRELOAD`, with one `FallbackNotUsed` of step 6's reason; I's issuer I2 also only in the preload, under the
  unknown root → `Found` (leaf→I→I2), terminal `PRELOAD`, I2's search ending first; a preload issuer that is not a
  CA, one whose `pathLenConstraint` the path below exceeds, and one whose nameConstraints refuse the leaf → refused
  before their link, as any candidate (`ALL_CANDIDATES_INVALID`, or the path stopping below the refused one); a
  presented issuer that is not strict DER whose only path ends at a preload certificate → walk `NotFound(NO_CANDIDATE)`,
  decided `NOT_DER` (B144); leaf → X (preload) → Y → R with Y re-encoded → walk `Found` (leaf→X), `PRELOAD`, decided
  `NOT_DER`, listed or not; a re-encoded copy beside a `PRELOAD`-only chain → `PRELOAD` (`WalkerPreloadNotDerTest`);
  leaf → X → Y → P with X and P preload-only, no anchor, Y re-encoded and Y or P listed → `PRELOAD` from decide, `NOT_DER`
  after step 8; with nothing listed there, or a clean certificate beside Y → accepted; Y listed and the leaf `REVOKED`
  under a policy that allows `NOT_DER` → `Rejected(REVOKED)`; X with an allowed `ONECRL` hit and Y on the denylist →
  `NOT_DER` (`WalkerPreloadHiddenHitTest`, B177).
  (av) (M2) a recorded `PRELOAD` path dropped for an `ANCHOR` one: the leaf's issuer name carried by a presented I_a
  whose issuer is only a preload certificate P under an unknown root, and by a preload I_b under snapshot root R →
  `Found` (leaf→I_b→R) alone, `pathsFound = 1`, leaf→I_a→P never reported.
  (aw) (M2) preload candidates come last and are charged: 256 snapshot anchors named like the leaf's issuer ahead of a
  preload I under R → `Budget`, I never explored, `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`; two preload
  certificates named like the leaf's issuer, P1 under an unknown root (recorded as a `PRELOAD` path) and then P2 whose
  issuer's name 256 snapshot anchors carry → `Budget`, no path reported; the walker fixtures (a) to (as) with the
  corpus preload set (the 2026-10-23 recording) loaded → every row's expected Walk unchanged. A loop, a candidate repeating the raw subject and raw SPKI of a
  certificate on the path (the leaf's included), is skipped uncharged: a cross-signed pair A ↔ B with A's subject and
  key reissued under the root as A2 → leaf → A2 → R, not leaf → A → B → A2 → R, `candidatesExplored = 4`; A2's
  subject re-encoded (canonically equal, raw bytes different) is no loop → leaf → A → B → A2 → R; a copy of a
  self-issued leaf's subject and key is no candidate → `NO_CANDIDATE`. Fixtures run
  with the cross-call memo cleared; (aa) presents the root's exact bytes; (z) has a related candidate that verifies but
  is unanchored; stuffing fixtures present their junk.
- **Trust-manager invariants**: never accept what the platform rejected (the 3-arg overload's null-host retry only after a socket or engine overload accepted the chain and host); under `DEFAULT` never
  reject on a step-2 failure alone except `PATH_BUDGET_EXCEEDED`; one event per evaluation on Android OkHttp (the chain cleaner runs lazily, §5.1 flow step 1); at most two platform validations of the presented chain per 3-arg call, the second only the null-host retry; a direct 3-arg call for a chain and host no socket or engine overload accepted gets no retry; a plain delegate on the JVM throws `IllegalArgumentException` at wiring; an empty or throwing anchor set throws `IllegalStateException`
  at wiring (`STARTED`) or from `start()` (instances created in `CREATED`) on both platforms and
  consumes no cap slot; the cap throws at `maxTrustManagers + 1` live instances and instances are collected when their
  client is dropped; a trust manager that can go past flow step 1 has a snapshot; `enforcement = ENFORCE` after the start task found the sole seed unreadable → `IllegalStateException` `NO_DATA_AT_FLIP`, enforcement unchanged; two concurrent
  `trustManager(d)` calls return the same instance.
- **API rows** (revision 56; 0.2 gates unless tagged): `Exemptions.and`/`or` as CEL: `broken or true`, `true or
  broken` → exempt, no finding; `false and broken`, `broken and false` → not exempt, no finding; `broken and true` →
  not exempt plus one `EngineError(EXEMPTION)`; `broken or broken` → the left operand's error recorded once; a fatal
  error from either side propagates; `hostIn(["Foo.Example."])` matches the host `foo.example` and not
  `foo.example.com`; `hostIn` or `hostSuffixIn` with `""`, `"."`, `".x"`, `"*.x"` or `"bücher.de"` →
  `IllegalArgumentException`; a request host of `"."` → no host, matching nothing; `EvaluationRequest.Builder.build()`
  with an empty `presented` or an empty `verifiedPath`, a `verifiedPath` of more than `MAX_DEPTH + 1` certificates, [M3] a `tlsScts` of 65,538 bytes, or a
  `verifiedPath` whose first certificate is not byte-equal to `presented[0]` → `IllegalArgumentException` (revision
  57); a one-certificate `verifiedPath` whose leaf is a snapshot anchor outside the keyability profile → `FOUND` under
  its own key, the `DEBUG` line's `anchorSnapshotId` the entry snapshot's; the same leaf when it is not an anchor →
  `PARSE_FAILED(PRODUCER_UNKEYABLE)`, never queried; a longer `verifiedPath` → `anchorSnapshotId = 0` on the `DEBUG` line, the entry snapshot's under a condition, distrust dates or a source of `CT_LOGS`, an anchor at its
  head gated like any leaf; `STRICT.newBuilder().build().newBuilder()` keeps `STRICT`'s preset; `signedSourceFailingAfterMillis(-1)` and
  `signedSourceFailingAfter(Duration.ofSeconds(Long.MAX_VALUE))` → `IllegalArgumentException`, and so do a duration of
  −1 ns and an infinite one in every policy and `Staleness` method that takes one, Java and Kotlin; a policy that is an `ERROR` under
  `validate(ENFORCE)` has only `WARNING`s under `validate(OFF)`; a `PresentedChain` whose second certificate does not
  parse → `size = 2`, `parsed(1) = false`, `der(1)` its bytes and its other fields empty; an exemption over a
  `verifiedPath` of three certificates reads all three as parsed, the ones behind an issuer the parser rejects included,
  and none behind a leaf it rejects (`EvaluatorTest`); two `Verdict`s that differ
  only in `elapsedNanos` or `generationEpoch`, and two `SyncResult`s that differ only in `cause`, are equal;
  `validate()` with `ioDispatcher = Dispatchers.Unconfined` → V `IO_DISPATCHER_UNCONFINED`, a `WARNING` under both
  enforcements, and none for `Dispatchers.IO`; `RevoktLoggers.jul()` logs `DEBUG` at `FINE`, `INFO` at `INFO`, `WARN` at `WARNING` and `ERROR` at `SEVERE`;
  `MozillaRemoteSettings.Builder.build()` with a `collection` for `CRLSET` or `DENYLIST`, no pinned root, or a pin that is
  not 32 bytes → `IllegalArgumentException`, and with an `allowedDomains` entry, or either side of a rewrite, of `1.2.3.4`, `a.0x7f`,
  `host.`, a 64-character label, a 254-character name, `host:443`, `user@host`,
  `host/x`, `host?x`, `host#x`, `[::1]` or a non-ASCII name → `IllegalArgumentException`, while an upper-case entry
  builds; an x5u URL on
  `content-signature-2.CDN.mozilla.net` or `evilcdn.mozilla.net` against the default `allowedDomains` → `FAILED`, and one on any host under `cdn.mozilla.net` → fetched; a rewrite target outside `allowedDomains`, or a single-label `allowedDomains` entry (`net`) → `IllegalArgumentException`; the attachment base: by default `GET <baseUrl>/` once per sync, before the first attachment fetch, and its `capabilities.attachments.base_url` used; a `base_url` that is not https, carries userinfo, a port other than 443, a query or fragment, or a host outside `allowedDomains` (`evilcdn.mozilla.net`, `cdn.mozilla.net.evil.example`), a root that is not that shape, or a failed root fetch → `FAILED` with `ATTACHMENT_BASE`, no attachment fetched and nothing advanced; a pinned `attachmentBaseUrl` → no root request; every base the rules accept reads to `java.net.URI` and `java.net.URL` as https on 443 to an allowed host; [#141] a delta poll's changeset URL carries
  `_since=<ts>` bare, the served generation's, and `If-None-Match: "<ts>"`, and before #141 a sync with a stored cursor sends neither
  (revision 57); decision steps 7 and 8 (#133): a key answered `ENGINE_ERROR`
  while another is `REVOKED` → `Finding.Crlite(ENGINE_ERROR)` for it and no `EngineError(ENGINE)`; a boundary throw
  after one exemption ran → that exemption stands, no later one runs, rules = those fired plus `ENGINE_ERROR`; a
  required dataset the snapshot lacks → `dataStates` entry with `generationId` null and `NO_DATA`; a throwing clock →
  `ENGINE_ERROR(BOUNDARY)`, `NOT_WALKED`, `ageMillis` null, no `STALE`, `NO_DATA` still computed, no exemption; an
  engine whose `query` throws on the second key → `ENGINE_ERROR(BOUNDARY)` with `engineName` null, the first key's
  finding kept and no third query.
- **`Rule` model tests** (tagged by milestone: **0.1** the enum, preset tables, golden fixture, the `revokt-engine` jvmMain `Rule → BasicReason` map and precedence; **0.2** everything that needs `evaluate` alone; **0.3** exceptions, counters, the shadow policy, listeners and the Java compile; revision 49 moved the parts of [0.2] items that need 0.3 machinery to [0.3]): [0.1] both preset tables are total over `Rule.entries`, the two status-map ranges are subsets of it, the `Rule → BasicReason` map is total, and the `RevoktCounters` and `RevoktEvent` rule-keyed maps are zero-filled over `Rule.entries`; `entries == entries.sortedBy { ruleClass }`; the golden growability fixture diff is
  additive; the `PathStatus → Rule` and `CrliteQueryResult → Rule` tables; `parseFailed` zero-filled over the `PARSE_FAILED` `PathReason`s; [0.2] `Verdict.rejectingRule` is the
  first fired non-exempted `REJECT` rule; a leaf failing K5 →
  `PARSE_FAILED(PRODUCER_UNKEYABLE)` with `keyabilityClause = NAME` in the decision's detail and `crlite == null` (a
  leaf failing K6 is `NOT_DER`, strict DER coming first), and an issuer candidate outside the profile not dropped;
  `NOT_DER` → `Rejected(NOT_DER)` under `DEFAULT` and `STRICT`, `Accepted` under `rule(NOT_DER, ALLOW)`
  (`StrictDerTest`); per-dataset
  `NO_DATA` and `STALE` with a fresh CRLite and a 30-day-old OneCRL generation (M2) fire nothing;
  `DEFAULT.newBuilder().rule(STALE, REJECT)` with 4-day-old data → `Accepted`, `DataState.stale`,
  `firedRules` empty; the same with `fireStaleAfter(CRLITE, 3 d)` on a generation that is not `fromSeed` (or, when `fromSeed`, after a sync attempt has completed since the seed install: persisted `datasetLastAttemptAtMillis ≥ seedInstalledAtMillis`) → `Rejected(STALE)`, and with `exempt(STALE, anchorCertIn(privateCa))` a chain under that anchor → `Accepted` with `Finding.Exempted(STALE)`;
  `dataStates[CRLITE].firedRules == {STALE}`; a `NO_SCTS` chain under `DEFAULT` → `Accepted`;
  `requiredDatasets = {CRLITE}`, no generation after the start task completed (`pending == false`), and a walker that throws → `Rejected(NO_DATA)` with
  `firedRules == {ENGINE_ERROR, NO_DATA}`; the golden fixture accepts the `ALLOW → REJECT` flip exactly
  once per rule and preset and rejects a second; [0.3] the parts of former [0.2] items that need 0.3
  machinery (revision 49): `parseFailed.values.sum() == fired[PARSE_FAILED]`; `rejects` sums equal rejection counts; a `NOT_DER` verdict counts in
  `wouldRejects[NOT_DER]` under `OBSERVE` and never in `parseFailed`, unless step 8 left it on an unkeyable leaf (onecrl.md §4, B177), whose kept `PARSE_FAILED`
  counts as `PRODUCER_UNKEYABLE`, and whose `Verdict.rejectingRule`, so its `wouldRejects` key, is the first rejecting one
  (`LiveCountersTest`); the K5 leaf above on a repeated evaluation → the same `PARSE_FAILED(PRODUCER_UNKEYABLE)` clause; a `shadowPolicy = STRICT` under
  `DEFAULT`/`ENFORCE` with a `NO_SCTS` chain → `Accepted`, `shadowVerdict` is `Rejected(NO_SCTS)`,
  `shadowWouldRejects[NO_SCTS] == 1`, `rejects` unchanged, one event; `RevoktCertificateException.cause.reason` equals
  the declared reason for every rule (`REVOKED` for `REVOKED`, `UNDETERMINED_REVOCATION_STATUS` for `NO_DATA`, …); `Rejected.getRule()`
  is non-null from Java; every preset passes `validate(ENFORCE)` with no `ERROR` at every release
  (including the M3/M4 one-minor `ALLOW` rows), on the live builder too (`RevoktValidateTest`, `consumers/java-consumer`); ENFORCE with a revoked chain twice → two exceptions, `rejects[REVOKED] == 2`, two events; a Java consumer compile (`consumers/java-consumer`, run against
  the published artifacts) that builds a policy with `staleness` and
  `fireStaleAfter(Dataset, Duration)`, reads `verdict.getRejectingRule()`, non-null on a live `Rejected`, implements `Exemption` as a
  lambda over `ExemptionContext` and `RevoktListener` with only `onVerdict`.
- **0.3 API rows** (0.3 gates; each group is one test class):
  - `RevoktStartAsyncTest`: `startAsync()` returns before `start()` does, which runs on a daemon `revokt-start-<n>`
    thread, neither the caller's nor a `ForkJoinPool`'s, that then ends; the future stays pending while `start()` waits
    for the start task and completes once it returned, `STARTED`, on the configured I/O executor; a `SEED_CHANNEL_MISMATCH`
    fails it with `start()`'s `IllegalStateException`, logged once at `WARN` per attempt, `CREATED`, no loader; from
    `start()`'s own thread (a blocking `start()`'s and the start thread's seed step) and from a thread holding the factory
    lock → a future already failed with `start()`'s `IllegalStateException`, no thread; 32 concurrent first calls → one
    `revokt-start` thread, a fresh future each, all completing; a
    `VirtualMachineError` from `start()` fails it and never reaches the default uncaught-exception handler; in `STARTED`
    → a fresh completed future and no `revokt-start` thread; a second call during the sole-seed decode → a future of the
    same attempt, one thread, one decode, the same throwable on `SEED_UNREADABLE`, and a call after a failed attempt
    starts afresh; a call during a blocking `start()`'s decode ends as that one did, its failure with that throwable as
    cause; a `close()` during `start()`'s join → completed normally, `CLOSED`, `readyFuture()` failed; a `close()` during
    the decode → `IllegalStateException("closed")`; after either, and while the start thread is held in an inline
    collector, `close()`, a concurrent second one too, returns only once no `revokt-start` thread is alive, and a
    `close()` from that held thread returns without deadlock; after `close()`, also while the closed attempt is still in
    flight → failed with `IllegalStateException`, no thread, the attempt's own future completing normally; a start thread
    whose construction throws (an `InheritableThreadLocal`'s `childValue`) → the future fails with that throwable,
    `CREATED`, and a later call starts; a logger that throws a fatal error at a failed attempt's `WARN` leaves its future
    failed with the attempt's own throwable and no attempt in flight; one that calls `startAsync()` back gets the failure
    being logged, one `WARN` in all; one that calls `close()` back after `close()`, while a start thread whose attempt is
    over is still alive → returns once that thread has ended, without deadlock; a cancel touches only that future.
  - `RevoktSyncTest`: `sync()` in `CREATED` and after `close()` → `IllegalStateException`; a `sync()` during the start
    task returns after it, with one fetch; a `sync()` while a scheduled or explicit sync is queued or running → that
    sync's `SyncResult`, one fetch and no further sync; under a persisted `backoffUntilMillis` → `SKIPPED` with
    `BACKOFF`, nothing fetched; the next poll is rescheduled from the explicit sync's outcome as from a scheduled one's
    (a fixed random source); `syncAsync()`'s future is completed on the io executor, and a consumer's `cancel()`
    neither cancels the sync nor corrupts a later call; `close()` with a pending `syncAsync()` completes it
    exceptionally (the API-28 leg is the (h) row); a clock's `InterruptedException` at a sync's clock read, the start
    task's first sync's included → a `syncBlocking()` caller gets an `IllegalStateException` with it as cause, its own
    interrupt flag clear.
  - `RevoktStateTest` (the rows over a signed seed or feed in `CrliteRuntimeStateTest`): `ready` false in `CREATED`
    even with `requiredDatasets` empty, and true once started (fixture (h)); `ready` true once the start task
    installs; `start()` returns `Unit`, with `validate()`'s
    `WARNING`s and the S codes it found on `state.value.diagnostics` and `warnings`; a start task that leaves no
    generation beside an unreadable seed → `SEED_UNREADABLE` on `warnings` beside `generationId == null` and `pending ==
    false`; a restart serving a stored seed generation past `fireStaleAfter` → `SEED_PAST_REJECT_THRESHOLD` on `diagnostics`; a second process
    on the same directory → `STORE_LOCKED` on `warnings` and `storageFallback == true`; `lastSync` and
    `nextSyncAtMillis` set after the first sync; `signedSourceFailing` and `signedSourceFailingSinceMillis` set after
    `signedSourceFailingAfter` of `ROLLBACK_REFUSED` polls (§7.1), since the seed's install; after three failed polls, a
    restart whose first sync the due-time gate skips → both still set, from the store step's publish on, with
    `lastSync == null`, until a sync succeeds or `resetStoredData()` deletes the record; the count is the highest any
    dataset's `updater.json` holds, the time `CRLITE`'s file's, else the first other dataset's that has one
    (`OneCrlSeedRuntimeTest`), and one whose read throws leaves the start unharmed; a `syncBlocking()` caller
    reads its result on `state.value.lastSync`; a collector sees `CLOSED` after `close()`, with no warnings or
    diagnostics.
  - `RevoktTrustManagerTest` (SunJSSE over a local `SSLServerSocket` and the §9.1 chain generator; it also runs the
    trust-manager invariants and the (h) wiring rows): a revoked chain under `ENFORCE` → `RevoktCertificateException`
    carrying the `Rejected(REVOKED)` verdict, its cause's reason `BasicReason.REVOKED`, and under `OBSERVE` the
    handshake succeeds (the chain revoked through `FakeRevokt.setRevoked`, testing.md; "a revoked chain throws
    RevoktCertificateException carrying Rejected under ENFORCE, and OBSERVE passes it"); `isSameTrustConfiguration`
    → the delegate's public method of that name when it declares one, else `true`.
  - `RevoktCountersTest`: a live `counters()` is zero-filled over every key set; `rejects` advances under `ENFORCE` only
    and `wouldRejects` under `OBSERVE` only; `unevaluated[NOT_STARTED]` in `CREATED`, `[CLOSED]` after `close()` and
    `[OFF]` under `OFF`, each with `evaluations` unchanged; a `PLATFORM_ONLY` chain counts `noIssuer[PLATFORM_ONLY]`;
    `Evaluator.evaluate` advances no counter and emits no event, while `Revokt.evaluate` counts and emits as a
    handshake does.
  - `RevoktListenerTest`: a listener registered later sees only later events; a throwing `onVerdict` counts
    `listenerFailures` and the drain continues; an executor that is shut down removes its listener; 65 `Accepted`
    events with the listener's executor held drop the oldest (`droppedEvents == 1`); a `Rejected` event evicts an `Accepted` one; an `Exempted` event
    overflows to the side queue; under `OBSERVE` a revoked chain → `enforcement == OBSERVE` and
    `wouldRejects[REVOKED] == 1`; `onStateChanged` sees `STARTED`, then `CLOSED`; a listener whose executor is held
    while two states publish gets only the latest, and never one state twice. The ring, the side queue and the drain
    (§5.1 "Listeners"; the listener's executor held unless stated): 65 `Rejected` events → the oldest moves to the
    side queue, `droppedEvents == 0`, and the listener receives all 65 in sequence order; an `Accepted` event into a
    ring of 64 `Rejected` ones → that event dropped (`droppedEvents == 1`) and nothing moved to the side queue; 64 +
    4,097 `Rejected` events → `droppedRejectedEvents == 1`, the oldest dropped; 66 `Accepted` events → the listener
    receives the last 64, after a sequence jump; no listener registered → nothing enqueued and no drop counted; a
    `removeListener` during a drain → nothing after the current event is delivered to it; the side queue is empty once
    the slowest of two listeners has drained; with the listener drained, 64 `Rejected` events then one `Accepted` → the
    `Accepted` one delivered, `droppedEvents == 0`; `onVerdict` runs on the listener's executor, never on the
    handshake thread; every evaluation emits an event; a second `addListener` of the
    same instance on another executor → each event and the state delivered once, on the first executor, and one
    `removeListener` → nothing more delivered; 64 `Accepted` events, the drain blocked in `onVerdict(1)`, then one more
    `Accepted` → `droppedEvents == 0` and the listener receives 1..65; a state published while the drain holds its
    flag → delivered with no further event; a clock that throws in step 3b, with a listener, under `OBSERVE` and
    `ENFORCE` → the handshake returns or throws exactly as with no listener, `listenerFailures == 1`; a fatal error in
    `onVerdict(2)` → the next enqueue schedules a drain, which delivers from event 2 again; a fatal error from
    `execute` → the listener removed before it propagates; a listener's `InterruptedException` → counted, the interrupt
    restored.
  - `ReadinessTest` (a fake `TimeSource`): no wait under `OFF` or with `needsData` false; under `needsData` a socket
    handshake waits until the start task installs and then proceeds before `dataDeadline`, its verdict under the
    installed generation (`evaluationsWhilePending` unchanged); with no seed and the first
    sync's fetch held on the loader it proceeds at `dataDeadline`; the `SSLEngine` and 2-arg overloads never wait; `OBSERVE` waits
    as `ENFORCE` does; a handshake after `dataDeadline` does not wait; an interrupted handshake thread →
    `CertificateException("interrupted")`, no verdict, the interrupt flag set; a consumer `cancel()` on one
    `readyFuture()` leaves another pending; `evaluationsWhilePending` counts an accepted verdict reached while pending (`LiveCountersTest`: a rejected one, under `ENFORCE` and `OBSERVE`); a handshake waiting at
    step 0 when `close()` runs proceeds without an exception from the wait; a step-0 waiter under `ENFORCE` that
    `close()` wakes before the start task ran, during its seed load or during its first sync → `NO_DATA`, never an
    allow, since `close()` stops the loader and clears `pending` before it wakes the waiter; with a loader that ignores
    the interrupt, the waiter proceeds at `dataDeadline` while `close()` still waits for the loader, then returns
    once the loader stops. `ReadinessPublicationTest`: an inline collector holds the publisher of the first ready state,
    the loader or the policy setter's thread, while `close()` runs → `readyFuture()` completes normally, also when a
    later publish replaced that state before `close()`.
  - `ResumedSessionTest` [real loopback handshakes, each row on TLS 1.2 and 1.3; §8 "Resumed sessions",
    trust-managers.md]: with nothing changed a second connection resumes (`evaluations` stays 1); the next connection is
    refused after the leaf is published as `REVOKED`, after `OBSERVE` → `ENFORCE`, after `OFF` → `ENFORCE` and after a
    stricter policy, and is evaluated after `start()`; the same for a handshake under way at the change, a socket factory
    taken before it, `java.net.http` over one client, and Conscrypt; the key managers and the session timeout and cache
    size are kept; after `close()` a session still resumes; a consumer's own context over the trust manager still resumes
    (the residual). `CurrentContextTest` [a recording provider]: no lock is held while the provider makes a context; a
    context made under an older view never replaces a newer one's; `init` on the façade throws `KeyManagementException` and reaches no provider context; a session limit is
    written to the new context only when a consumer changed it; a null server session context is tolerated.
    `PreloadIndexWiringTest`: without a seed, a connection opened between a reset's publish and its drop of the preload
    set, the healing sync failing, leaves no session for the next connection.
  - `TrustManagerRegistryTest`: with `maxTrustManagers` instances live, the next distinct delegate →
    `IllegalStateException("<n> live trust managers; close clients or reuse delegates")`, `trustManagerCount`
    unchanged; one of them dropped and its `WeakReference` cleared through the registry's reference seam (an
    internal factory of the entries' references and their queue, which the test replaces so that it clears a reference
    and never delivers it to the queue) → the next succeeds; a dropped trust manager's reference, delivered to the
    queue while its delegate is still strongly reachable, is purged at the next factory call; the same delegate twice → one instance (`===`), counted once; `trustManager(d)` that would create an
    instance, from inside the delegate's `getAcceptedIssuers()` → `IllegalStateException("re-entrant trustManager()
    from a delegate")`; a failed
    build, then a good one for the same delegate → built again, succeeds; each `sslContext` call → a
    context of its own over the delegate's one trust manager, collected once dropped; a loader or
    refresh task holds no strong reference to a dropped trust manager, which is collected while the loader runs; under
    the sole-seed `ENFORCE` configuration with the seed's decode held, a `trustManager(d)` racing `start()` returns
    before the decode completes; a `RevoktState` collector and a listener executor that call `trustManager(d)` from
    inside `start()`'s publishes return without waiting for the lock.
  - `SharedSessionTest` (trust-managers.md "A session another client accepted"): with Conscrypt the default provider, `java.net.http` refuses a wrong host whose
    session a client without a host check left in another context of the same delegate; through that client's own context, the control, it does not.
  - `FreshEvaluationTest`: each eligible handshake evaluation decides, counts and emits, and query-bearing evaluations query afresh;
    a generation, anchor, policy or shadow policy change applies on the next call; clock-only staleness
    transitions apply immediately; pending allows count per evaluation and NO_DATA fires once pending ends; each
    exemption sees the live chain; one DEBUG line per evaluation reports the snapshot id; transient errors do not
    survive the next call, and shadow-only errors count each time. A walker reason of `UNANCHORED` schedules one
    `refreshAnchors()`, a second within `ANCHOR_REFRESH_MIN_INTERVAL` none, and the triggering verdict stands.
  - `ShadowPolicyTest`: a throwing shadow exemption → not exempt plus a shadow-only `EngineError`, the enforced verdict
    unchanged; under `OFF` no shadow runs; a shadow whose `validate(ENFORCE)` has an `ERROR` is accepted, with a `WARN`
    line; setting `null` disables the shadow.
  - `RevoktSettersTest`: a flip to `ENFORCE` while `pending` is accepted; a policy change that empties
    `requiredDatasets` makes `ready` true and completes `awaitReady()`; the next event's `policyEpoch` advances after a
    setter call; either setter in `CREATED` and in `CLOSED` succeeds.
  - `SyncGateTest` (§5.1 "The due-time gate", §6.5 `datasetLastSuccessAtMillis`; a fake clock, a fixed random source and
    `JvmStorage`): `INSTALLED`, `UNCHANGED` and `SKIPPED` with `ROLLBACK_REFUSED` write `datasetLastSuccessAtMillis` at
    the sync's clock read, in the write that sets `datasetLastAttemptAtMillis`, and `SKIPPED` with `BACKOFF` and
    `FAILED` leave it; after a fall back to the previous, a `FAILED` sync at the very time of the stored success leaves
    the next trigger due (another dataset's too, `DatasetStartTest`); with no fetching source, a seed re-check that ends `INSTALLED` or `UNCHANGED` writes it beside
    the attempt in one `updater.json` write, and a worker's or observer's re-check within the interval is skipped, the
    seed archive not opened; with a `seedFormat` 2 seed and no fetching source (`OneCrlSeedRuntimeTest`), a re-check
    whose `ONECRL` part fails beside `CRLITE`'s success → the retry within the interval is due and installs the part,
    and the next trigger is skipped; a restart is gated by the earlier of the two successes; an `ONECRL` store read
    unresolved at start leaves every trigger due until a re-check resolves it; a seed without the part is gated by
    `CRLITE`'s success alone, whatever the `ONECRL` store holds and also while it does not read; a re-check that read an
    archive now carrying the part leaves the next trigger due even when `CRLITE`'s load ended it with a fatal error; the start task's skip: a restart within `POLL_INTERVAL` − 1 h of a successful sync → the
    start task runs no sync, nothing fetched or written, `pending` cleared, `lastSync == null` and `nextSyncAtMillis`
    the stored success + `POLL_INTERVAL` + the jitter; a restart `POLL_INTERVAL` − 1 h after it → the first sync runs;
    with two datasets, one success within the interval and one before it → the first sync runs, and with both within it
    the next is at the earlier one + `POLL_INTERVAL` + the jitter; a stored success after now (the clock set back) → the
    sync runs; `updater.json` absent, malformed, or its read throwing → the sync runs; a malformed
    `datasetLastSuccessAtMillis` reads as absent and keeps the watermark; a newer seed installed after the success with
    no attempt since, then a restart within the interval → the first sync runs and opens the `STALE` gate; a restart
    within the interval with a corrupt `live` generation file → the first sync runs, and the same with `live` failing
    and `previous` loading; after that fall back a first sync that fails → the retry 15 min later is due, and after a
    sync that succeeds the next trigger within the interval is skipped; within the interval, a start task whose store
    read stays unresolved → the re-read runs and its retries follow its failure backoff from 15 min, none skipped; on
    `inMemory()` every start's first sync runs; within the
    interval under a persisted `backoffUntilMillis` → no `SKIPPED` result and nothing written (the gate is read before
    the backoff); the explicit bypass: `sync()`, `syncAsync()` and `syncBlocking()` within the interval → each fetches
    and returns its `SyncResult`; an explicit `sync()` within the interval that fails → the scheduled retry 15 min later
    is skipped, nothing fetched or written, and rescheduled at the success + `POLL_INTERVAL` + the jitter; an explicit
    `sync()` while a scheduled sync that is not due is queued → that sync runs, one fetch, and its `SyncResult` is
    returned; an explicit `sync()` arriving after the start task's gate read skipped → its own sync runs, one fetch;
    `syncIfDue()` within the interval → completes with `null`, no fetch, no `updater.json` write, `lastSync` unchanged;
    after it → the sync's `SyncResult`; while an explicit sync runs → that sync's `SyncResult`; in `CREATED` and after
    `close()` → `IllegalStateException`.
- **0.3 test-kit rows** (0.3 gates; each group is one test class in `revokt-testing`'s test set; testing.md):
  - `FakeRevoktTest` [JVM; SunJSSE over a local `SSLServerSocket`, certificates minted by the module's test PKI and
    checked by `JcaSignatureVerifier`]: two `builder()` calls → distinct builders, each with its own in-memory store
    and engine (`name == "fake"`, `formats` empty); the preset → `validate(ENFORCE)` only V `NO_REVOCATION_SOURCE`, `build()` and `start()`
    succeed with no `channel`, and `state.value.ready` is true after `start()`; a second `build()` of one builder →
    throws; a chain the delegate accepts under `ENFORCE` → `Accepted` with `firedRules` empty; a chain the delegate rejects → the delegate's `CertificateException`, no
    verdict; the preset with a `channel` and a seed added → `start()` succeeds under `ENFORCE` and `OBSERVE` with
    `SEED_UNREADABLE` on `warnings` and no generation, and with
    a `channel` and `remoteSettings` added → `validate(ENFORCE)` holds V `FORMAT_UNSUPPORTED` as an `ERROR`.
  - `FakeRevocationsTest` [JVM; as `FakeRevoktTest`, the leaves carrying no SCT extension unless the row says
    otherwise]: `setRevoked` with the leaf's `RevokedSerial.of(leaf, issuer)` → the next handshake under `ENFORCE`
    throws `RevoktCertificateException` carrying `Rejected(REVOKED)` with `crlite.result == REVOKED`, and under
    `OBSERVE` succeeds with one event whose verdict is that one; a leaf with another serial → `Accepted` with
    `NO_SCTS` fired, and with an SCT list that parses → `Accepted` with `crlite.result == NOT_REVOKED`; the revoked leaf
    with an SCT list that parses → `Rejected(REVOKED)` too; a second call
    without the leaf → the next handshake is `Accepted`, and
    `dataStates[CRLITE].generationId` goes `fake/1` → `fake/2`; an empty collection → `generationId == "fake/1"` and
    no leaf `REVOKED`; after a call, `fromSeed` and `pending` false, `freshness == RECORD_LAST_MODIFIED`,
    `sourceTimestampMillis` the fake clock's, and under `rule(STALE, REJECT)` and `fireStaleAfter(CRLITE, 3 d)` the
    clock moved 4 days → `Rejected(STALE)`; the store's `names()` unchanged, `lastSync == null`, and no event emitted by the call itself; a
    `Revokt` from `Revokt.builder()` → `IllegalArgumentException`; in `CREATED` and after `close()` →
    `IllegalStateException`; the engine's `query` after `close()` → `ENGINE_ERROR`; the runtime hook called on an instance with the Kotlin engine → `IllegalArgumentException`; `RevokedSerial.of` with a
    31-byte hash or an empty serial → `IllegalArgumentException`; `of(leaf, issuer)` equals `of` over the issuer's SPKI
    TLV hash and the leaf's serial content bytes, also for a serial with a leading zero byte; a getter's returned array
    changed by the caller leaves the value unchanged.
  - `TestOutputsTest` [JVM]: for each factory, a value built with every property set equals the one revokt builds
    from the same properties (each output type an evaluation, a sync or the state flow produces, read from a `FakeRevokt`
    instance or a revokt-engine evaluation, rebuilt property by property), and one built with only the factory's
    arguments has the stated starting values (`timeoutMillis == FETCH_TIMEOUT`; `RevoktCounters`'s maps zero-filled);
    `rejected(rule, path)` → `firedRules == {rule}`; an `ExemptionContext` host of `"Foo.Example."` → `"foo.example"`; `presentedChain` with a second
    certificate that does not parse → `parsed(1)` false and its other fields empty; each check of testing.md's
    "Checks" list → `IllegalArgumentException`, and a value revokt would never produce (`ready` true in `CREATED`)
    builds; a set collection or array changed afterwards leaves the value unchanged; reflection over revokt-engine's
    jar finds no public or `@RevoktTestingApi` constructor, builder or `newBuilder()` on any §4 output type,
    `FetchRequest` included.
  - `TestOutputsJavaTest` [JVM; a Java source test]: builds one value through every factory and setter from Java.
- **0.3 Android, OkHttp and Ktor rows** (0.3 gates; each group is one test class, its tier in brackets: JVM,
  Robolectric, or the emulator matrix on API 28, 31, 34 and 36; CONTRIBUTING §6: pure path-building and detection
  logic may run on Robolectric, and every assertion over platform trust runs on the emulator):
  - `RevoktOkHttpTest` [JVM; `MockWebServer`, certificates minted by the module's test PKI] (§4 OkHttp lines, §5.1
    "Shared connections"): a rejected leaf (`NO_ISSUER(PLATFORM_ONLY)` under `STRICT`; the `REVOKED` verdict itself is
    `HandshakeEvaluationTest`'s) under `ENFORCE` fails the call with `RevoktCertificateException` in the cause chain
    and sends nothing; under `OBSERVE` the call succeeds with one event; a later `sslSocketFactory(...)` replaces
    revokt (`evaluations` stays 0) and `revoktTrustManager()` is null; `revoktTrustManager()` is also null for a
    client whose socket factory was replaced while its revokt trust manager was kept, for one that pairs a wired factory
    with another revokt trust manager, and for one whose factory is a consumer wrapper around the wired one; two clients over the default delegate count once; over HTTP/2 a second
    host with the first one's address and certificate gets a handshake, an evaluation and an event of its own, also after `newBuilder()`, after a
    second `.revokt(…)` and with each host's pins, while calls to one host share a connection; each first leg asserted to be HTTP/2, and a derived client asked while its parent's connection is open; OkHttp's default verifier set after `.revokt(…)`, or a client wired by hand with `sslContext(delegate)` → one evaluation for both;
    an app's own verifier set before or after stays, and is asked for each host; other builder settings, before and after, stay; a certificate for another name or
    address fails; a `CertificatePinner` pin matching only an extra presented certificate fails the call,
    and one on the path cleaned over the client's trust manager passes; two clients wired over one
    delegate share no TLS session (trust-managers.md); a new
    connection resumes a TLS session until the enforcement changes, then handshakes anew, while a pooled connection is
    used until it closes (§8 "Resumed sessions", "Established connections").
  - `ResumedSessionDeviceTest` [emulator] (§8 "Resumed sessions"): over `sslContext(delegate)`, a second connection
    resumes on TLS 1.2 and, from API 29, 1.3, and one after a policy change does not; the platform's cached client session
    throws `UnsupportedOperationException` from `invalidate()`.
  - `KtorHttpFetcherTest` [JVM; Ktor's CIO engine against a loopback HTTPS server] (§4 `http`, §5.4): the (g) fetcher
    rows on this fetcher: a 401 or 407 is returned with its status and headers and no body (`FAILED` with `httpStatus`
    set); a Remote Settings 3xx is returned unfollowed (`FAILED`); a gzip body inflating past its cap throws before the
    cap is exceeded (`FAILED`); also a gzip or `x-gzip` body inflated with `Content-Encoding` and `Content-Length`
    dropped, an identity body over the cap and any other encoding throw, `Accept-Encoding: gzip` sent whatever the
    request says, the engine's trust manager decides the handshake and a certificate for another host fails, and
    `timeoutMillis` and an interrupt end a body that never ends, identity or gzip (`InterruptedIOException`, the flag
    left set). `EngineDispatcherTest` [JVM; CIO, also run by `testEngineDispatcher` under
    `io.ktor.client.statement.useEngineDispatcher=true`]: the body is read on the thread that called `fetch`.
    `KtorHttpFetcherMockTest` [JVM; Ktor's `MockEngine`]: the consumer client's cookies, default request headers,
    retries, cache and redirects never apply to a revokt request, and still apply to the consumer's own; only https
    reaches the engine; `timeoutMillis` and an interrupt end a request that never answers. `KtorHttpFetcherBuildTest`
    [JVM] (§4 self-lockout R, R `CIO_ON_ANDROID`): a client whose engine configuration an adapter marked, or a CIO
    client whose `https.trustManager` is a `RevoktTrustManager`, or an OkHttp engine whose `preconfigured` client is
    wired with revokt (as wired; revokt's socket factory with a plain trust manager; a bare `sslContext()` factory
    with a plain trust manager; a plain factory with revokt's trust manager), → `build()` throws
    `IllegalArgumentException`, and a fetch over it, wrapped, throws `IOException` before any request; a
    `preconfigured` client with a replaced `hostnameVerifier` → `build()` throws, and so does one whose verifier only has the class name of revokt's; one with the verifier `.revokt(…)` set and other TLS builds
    (`RevoktHostnameVerifiersTest` [JVM; revokt-jsse]: the record goes by identity, not `equals`); the OkHttp engine with no, a plain or
    a cleartext-only `preconfigured` client builds and fetches; CIO with the probe answering Android → `build()`
    throws naming `CIO_ON_ANDROID`, another engine on Android and CIO on the JVM build. A fetcher over a client wired by
    each adapter of §5.4 → `build()` throws `IllegalArgumentException`: a row of that adapter's test class.
  - `RevoktNettyTest` [JVM; on Netty 4.1 (`test`) and 4.2 (`testNetty42`), `NettyVersionTest` checks which] (§4): a rejected leaf fails the handshake under
    `ENFORCE` and nothing reaches the server; the `SSLEngine` overload; a certificate for another host, and an engine made without a host, fail; every way to
    make an engine has the host check on; a condition on the host refuses that host and no other; a session that resumes before a policy change does not
    after it; with Conscrypt the default provider, a session that another client of the same delegate left after refusing its host is not resumed; a null and an explicit delegate, and one the registry refuses; the key managers; ALPN, with a server that picks a protocol and one that does not.
    `GrpcNettyTest` [`testGrpc`]: a gRPC call is accepted, refused by revokt and refused for the host; a call with its own authority gets the channel's verdict (§5.1 "Shared connections"); the guide's two examples connect.
  - `RevoktKtorOkHttpTest`, `RevoktKtorJavaTest`, `RevoktKtorCioTest`, `RevoktKtorAndroidTest` [JVM; one class per
    adapter module, each running these rows] (§5.4): a revoked leaf fails a request under `ENFORCE`; a null delegate →
    `revokt.trustManager`, `trustManagerCount` unchanged; an explicit delegate → one further instance; a TLS
    configuration set in an earlier `engine { }` block is replaced, and one set in a later block replaces revokt's
    (`evaluations` stays 0); the overload the engine reaches is the socket overload for OkHttp and Android, the
    `SSLEngine` overload for Java and the 2-arg overload for CIO; under `needsData` with the start task held, a request
    through the OkHttp or Android engine waits at flow step 0 until the start task ends, and one through the Java or
    CIO engine does not wait; `KtorHttpFetcher` over the adapter's client → `build()` throws `IllegalArgumentException`
    (§4 self-lockout R), also once a later block replaced the TLS, and a fetch over it, wrapped, throws `IOException`
    before any request; a delegate `trustManager(delegate)` refuses throws and leaves the config unchanged; except for
    CIO, which has no `SSLContext`, two clients wired over one delegate share no TLS session (trust-managers.md);
    `RevoktKtorOkHttpTest` also: the clients the engine builds for two timeouts resume each other's sessions; over HTTP/2 a second host gets a handshake of its own, over a `preconfigured` client too, and a
    wired client's request after a plain client's, or after one wired to another `Revokt`, to the same host on Ktor's
    shared `ConnectionPool` handshakes anew (a rejecting configuration still fails it); `RevoktKtorCioTest` also: with
    the probe answering Android the adapter throws `IllegalStateException` naming `CIO_ON_ANDROID`, with
    `trustManagerCount` unchanged, no trust manager set and the engine not marked, and on the JVM the adapter wires and
    the fetcher over a plain CIO client builds (`KtorCioRefusalTest`'s JVM half), and a certificate for another host
    fails after the delegate trusted the chain; `RevoktKtorAndroidTest` also: every connection of a client takes the same
    socket factory, so a second request rides the first one's connection; a wired client's request never rides a plain
    client's pooled connection, nor the reverse; a certificate for another host fails. As in `RevoktOkHttpTest`,
    `NO_ISSUER(PLATFORM_ONLY)` under `STRICT` stands for the revoked leaf;
    the held start task is its first sync's fetch, held and then failed, since no adapter test installs data (as in
    `ReadinessTest`); the null-delegate row sets the JVM's default trust store to the test CA.
  - `KtorCioRefusalTest` [Robolectric; in revokt-android's unit tests, the Robolectric tier] (§4 R `CIO_ON_ANDROID`,
    §5.4): the CIO adapter throws `IllegalStateException` naming `CIO_ON_ANDROID` and leaves the engine config and
    `trustManagerCount` unchanged; `build()` with `revokt-ktor-core`'s fetcher over a CIO client →
    `IllegalArgumentException` naming `CIO_ON_ANDROID`, and over an OkHttp-engine client → builds; on the JVM both
    the adapter and `build()` succeed (`RevoktKtorCioTest`, `KtorHttpFetcherBuildTest`).
  - `AndroidPlatformTrustTest` [Robolectric] (§4 `platformTrust`, R and V codes, §5.2): `platformTrust` is
    auto-detected as `AndroidPlatformTrust`, with `requiresExtendedDelegate()` false and the default
    `canonicalSubject`; a `JvmPlatformTrust` → R `PLATFORM_TRUST_MISMATCH`; no `storage` → R `STORAGE_UNSET`; `STRICT`
    with no `NO_ISSUER` exemption → V `STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION` as a `WARNING`, and none with one.
  - `AndroidStorageTest` [Robolectric] (§3 `AndroidStorage`, §6.5, android.md "Storage"): `noBackup` and
    `deviceProtected` open their directories, rwx------, `deviceProtected`'s in device-protected storage; a higher
    `store.version` → rebuilt from the seed with `STORE_NEWER_LAYOUT` ((e)); a group-writable directory →
    `STORE_UNREADABLE`, in memory; the factories and `build()` look up no directory and `start()` looks it up once ((h)'s
    Robolectric half); a lookup that throws at `start()` → `STORE_UNREADABLE`, in memory; a `name` that is empty, `.`,
    `..` or holds a `/` → `IllegalArgumentException` with no lookup, and `..a`, `a..`, `.revokt` and `a.b` open.
  - `AndroidHttpDefaultTest` [Robolectric; run with and without `revokt-okhttp`'s jar on the class path] (§4 `http`,
    `logger`): the default `http` is `OkHttpFetcher` with `revokt-okhttp` on the classpath and `AndroidHttpFetcher`
    without it, chosen once; with a non-Android `platformTrust` it is `JdkHttpFetcher`; an explicit fetcher is kept; the
    default logger is `RevoktAndroid.logger()`; after a read, a `platformTrust` change chooses the default `http`
    again, and an explicit one stays.
  - `DefaultLoggerJvmTest` [JVM, without Robolectric's runner] (§3 `RevoktLogger`, android.md "The logger"): with
    `revokt-android` on a plain JVM class path, the default logger is `RevoktLoggers.jul()`.
  - `AndroidHttpFetcherTest` [JVM; a loopback HTTPS server] (android.md "The fetcher"): a 200 with a gzip body inflated,
    `Accept-Encoding: gzip` and `Connection: close` sent; an `http` URL refused; a 3xx unfollowed; a body over
    `maxBodyBytes`, inflated or not, throws; a certificate lacking the host's SAN fails under a permissive default
    hostname verifier; a default factory presetting endpoint identification is refused; a 401 with no default
    authenticator → its status, unanswered; with one, the 401 Basic is answered (residual 12); a 407 never ends in a 2xx
    and never carries `Proxy-Authorization`; an interrupt before connecting → `InterruptedIOException`.
  - `HostVerifierTest` [JVM; the test depends on OkHttp 4.12 and loads OkHttp 5.5.1's jar] (android.md "The host
    check"): against OkHttp 5.5.1's `OkHostnameVerifier` and 4.12's, the same answer for exact, absolute and mixed-case
    DNS names, wildcards (one whole left-most label, never across labels or for a single label), punycode and Unicode
    hosts (U+212A never folded), IP literals (IPv4, IPv6 compressed or not, IPv4-mapped, bracketed, leading zeros), no
    CN fallback, and a session without a peer certificate; seeded random patterns, hosts and IP literals against 5.5.1's
    domain match, `canParseAsIpAddress` and canonical form, the seed printed on failure.
  - `RevoktAndroidLoggerTest` [Robolectric] (§3 `RevoktLogger`, android.md "The logger"): each level at its `Log`
    priority under tag `revokt`; `DEBUG` hidden at the default `INFO` level; the cause's stack trace after the message,
    and its `toString()` where `Log.getStackTraceString` returns nothing.
  - `AcceptanceMemoTest` [JVM; a fake `X509TrustManagerExtensions` delegate] (§5.1 flow steps 1 and 2, §5.2): the
    trust-manager invariants' 3-arg rows (at most two platform validations per 3-arg call, the second only the
    null-host retry; no retry for a chain and host no socket or engine overload accepted); a memo hit takes the retry
    after a throw; the memo is written in `CREATED`, in `CLOSED` and under `OFF`, and never by a 3-arg call or
    `Revokt.evaluate`; the memo is keyed (chain hash, host'), so another host, another chain or the same certificates
    in another order get no retry, and it is per trust manager; an entry lives `ACCEPTANCE_MEMO_TTL` from insertion and
    the memo holds `ACCEPTANCE_MEMO_ENTRIES`; with no host' no retry runs, even over an entry written with no peer host;
    when the retry throws too or returns null, the host' call's throw propagates with the retry's suppressed (one
    instance thrown twice unchanged), and an `Error` from the host' call propagates with no retry; over a delegate
    that is not an `X509ExtendedTrustManager` the Socket and SSLEngine overloads write nothing; the SSLEngine overload
    keys by its handshake session's peer host, else the engine's; an `authType` of `"x"` reaches the delegate's Socket,
    SSLEngine and 2-arg calls unvalidated, while the extension call passes `UNKNOWN`.
  - `PlainDelegateChainTest` [Robolectric; `AndroidPlatformTrust` over a plain `X509TrustManager`; the test depends on
    OkHttp 4.12] (§3 `PlatformTrust`, §5.2 "Over a plain delegate"): differential: for §9.1-generated chains, with
    presented certificates reordered, duplicated or unrelated, anchors that are intermediates, and two anchors that sign
    each other, the 3-arg return equals the list OkHttp 5.5.1's `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors))
    .clean(chain, host)` returns, and OkHttp 4.12's where no presented signer is an end entity, or both throw (a
    `CertificateException` here, `SSLPeerUnverifiedException` there); a presented end-entity certificate that signs the
    leaf is not followed, as OkHttp 5 refuses it (4.12 follows it); an accepted root of `pathLenConstraint` 0 over its own
    key rollover certificate or an intermediate, and one without basicConstraints → the path with the root once, as 4.12
    (OkHttp 5 throws "Certificate chain too long");
    `verifiedChain` over a plain delegate → null, and over an extended one (a fake declaring the 3-arg method) → its
    list; `isSameTrustConfiguration` over a plain delegate → `false`; a `getAcceptedIssuers()` that throws at a call
    before the snapshot → `CertificateException`; an accepted anchor that is not self-signed → the path ends at it; a
    presented leaf and intermediate under an accepted root → the 3-arg call returns leaf, intermediate, root; presented
    out of order, or with an unrelated certificate among them → the same path, the unrelated one left out; a presented
    chain that also carries a self-signed certificate holding another key under the root's name → the path ends at the
    accepted root, never that certificate; a leaf whose issuer chain reaches no accepted issuer →
    `CertificateException`; ten signers with no anchor → `CertificateException`; an accepted self-signed leaf → that
    leaf alone; before `start()` and under `OFF` → the same path; the result is never the presented list unless it is
    that path. Append-the-pin (#431): a trusted chain plus an appended certificate whose key an OkHttp
    `CertificatePinner` pins, over `RevoktTrustManager` and a plain delegate, through OkHttp 4.12's
    `AndroidCertificateChainCleaner` → the pinner refuses (it accepts the presented list, the bypass); a pin on the path
    passes. Over an extended delegate the 3-arg call returns the delegate's verified list, asked once at host' with no
    2-arg call, and its throw propagates; the engine overload over it takes that chain at decision step 4
    (`source = PLATFORM`), a plain delegate's walks (`RECONSTRUCTED`).
  - `StepFourTest` [JVM; a fake platform call] (§5.1 decision step 4, flow step 2): the platform's chain at
    host' is the path, `PLATFORM`, keyed by its second certificate (a one-certificate chain by the leaf), with no walk;
    a throw takes the null-host retry; a retry that throws too, or a null (no retry), walks; a chain that is empty,
    holds a null or does not start with the presented leaf counts as a throw; an unparseable second certificate gives
    no key, `ENGINE_ERROR`; no host or no platform call → no step 4; step 4 asks the platform on every eligible call.
  - `RevoktLifecycleObserverTest` [Robolectric] (§5.2 "The lifecycle observer"): `onStart` syncs once; the gate's skip:
    a second `onStart` within `POLL_INTERVAL` − 1 h of that successful sync fetches nothing, writes nothing and leaves
    `lastSync` unchanged; an `onStart` during the start task, with no success within the interval → its sync queues
    behind the task, one fetch; under a persisted `backoffUntilMillis` with no success within the interval → `SKIPPED`
    with `BACKOFF`, nothing fetched; a `CREATED` instance is started first; the observer's `start()` during the app's
    sole-seed decode waits on `STARTING`, one decode, and ends as the app's did (`STARTED` and a joined first sync, or
    the app's throw and the observer's `WARN` with no sync); `onStart` returns while the provider is held, the work on
    one daemon `revokt-observer` thread that every observer shares; a provider or a `start()` that throws is logged at
    `WARN` and no sync runs, a `start()` that throws again on the same instance at `DEBUG`; a `CLOSED` instance is logged
    at `WARN` once, then at `DEBUG`, and that foreground skipped, and the next `onStart`, whose provider returns a fresh
    instance, syncs, a later failure being a `WARN` again; `syncOnForeground` on the main thread registers at once, and the
    process's `onStart` reaches the provider; off the main thread its registration is posted to the main looper; without
    AndroidX Lifecycle on the classpath nothing is registered and nothing throws (`RevoktLifecycleAbsentTest`, under
    `testDebugUnitTestNoLifecycle`, which drops Lifecycle's jars); a removal posted off the main thread runs behind the
    registration before it; one on the main thread before a posted registration has run leaves no observer.
  - `RevoktStartAsyncMainThreadTest` [Robolectric] (android.md "Starting off the main thread"): `startAsync()` on the
    main thread returns while `start()` is held in its seed step on a `revokt-start-<n>` thread, the instance still
    `CREATED`; once released the future completes, `STARTED`.
  - `RevoktSyncWorkerTest` [Robolectric; `WorkManagerTestInitHelper`] (§3 `revokt-android-work`): `INSTALLED`,
    `UNCHANGED` and `SKIPPED` → success, `FAILED` → retry; the gate's skip: a worker run within `POLL_INTERVAL` − 1 h of
    a successful sync → `syncIfDue()` completes with `null`, `Result.success()`, nothing fetched or written; one unique
    work per `name`; `install` twice keeps one request; a `CLOSED` instance and a missing provider → failure and the
    work cancelled; a `CLOSED` instance whose `install` was replaced during the run → retry and the new work kept; a
    provider that throws → retry, logged at `WARN`; a `start()` throw → retry, except
    `SEED_CHANNEL_MISMATCH` and a `validate()` `ERROR` → failure and the work cancelled; `uninstall` cancels the work
    and removes the provider; the default name's unique work is `dev.revokt.sync.default`, written out in the test, and
    `WorkManager.cancelUniqueWork` by that name alone cancels it; on an instance running on the in-memory fallback the
    worker's sync installs in memory;
    the request is periodic at 6 h with a 1 h flex, `CONNECTED`, exponential from 30 s, and carries its name under
    `dev.revokt.sync.name`; WorkManager creates the worker by its class name from the enqueued request and its run syncs;
    a missing provider and a `CLOSED` instance are logged at `ERROR`; `install` registers one lifecycle observer per name,
    a second `install` under it replacing it, and `uninstall` removes the observer `install` registered; on `onStopped`
    or an interrupt the worker returns while its sync is held, and that sync then completes on the loader; the
    missing-provider check finds a provider an `install` registered before it and cancels nothing; a `start()` waiting
    on the app's whose decode meets another channel's seed → failure and the work cancelled; a `close()` while the run
    waits on its sync, and a run during a `close()` that has not yet published `CLOSED` (`syncIfDue()` throws) → failure
    and the work cancelled.
  - `AndroidTrustManagerDeviceTest` [emulator] (§5.2): the PKIX fallback through ojluni; the null-host extension call
    with and without a `<domain-config>`; the CT-gap path, without a `<domain-config>` → the null-host retry's chain
    (`PLATFORM`), with one → `reconstruct` (`RECONSTRUCTED`); a host whose `<domain-config>` declares its own
    `<trust-anchors>` → `NO_ISSUER(PLATFORM_ONLY)` on the CT-gap path; the 3-arg memo leg on Android OkHttp (two events for each connection whose 3-arg call took the null-host retry; with a `<domain-config>` the retry throws and the call fails); an OkHttp
    `CertificatePinner` over a plain delegate pins against the path §5.2 builds, so a pin matching only an extra presented
    certificate fails the call; `isSameTrustConfiguration` through `X509TrustManagerExtensions`, and `false` over a
    plain delegate; the 2-arg overload throws its flow step 1 with a `<domain-config>`; the 5-arg `checkServerTrusted`
    recorded per image as present and public or not (the nightly's step summary), and never called. The test APK's
    network security config trusts a build-minted CA in its base config and gives one host a `<domain-config>` with
    another as its own `<trust-anchors>`; "without a `<domain-config>`" is the platform's `RootTrustManager` over a key
    store of the first CA. No test chain carries SCTs of a log that Android's own CT check trusts, so the CT gap is a delegate over the real
    `RootTrustManager` whose handshake-time call validates at the peer host and whose hostname-only call throws.
  - `CtDeviceTest` [emulator] [M3] (§5.7): over the path the platform names. Under a CA that only a `<domain-config>` trusts, judged as a shipped root is: good embedded
    SCTs → `MET`; none → `CT_UNVERIFIED`; no list → `CT_LIST_UNUSABLE`; `Evaluator.evaluate` with that path and a TLS list → `MET`, with an empty one → `CT_NOT_MET`. On an instance that
    judged such a chain so, one under an added root → accepted over a found path to that root, with no CT finding, with a list and without. The handshake is an engine's trust manager call, not a
    TLS-only server's.
  - `AndroidWiringStrictModeTest` [emulator] ((h)): wiring on the main thread under `StrictMode.detectDiskReads()`
    (a listener penalty, so a violation fails its test with its stack rather than ending the run as `penaltyDeath()`
    would) reports no read there: on a cold process (a service in a process of its own, killed before and after), with
    `revokt-okhttp` on the class path (`build()` creates `OkHttpClient()`) and with `AndroidHttpFetcher()`, the default
    `http` without it, passed explicitly since one test APK has one class path (`AndroidHttpDefaultTest` covers the
    lookup); after a trust-store change (`KeyChain.ACTION_TRUST_STORE_CHANGED` broadcast as root, on the userdebug
    image only, an assumption skipping it elsewhere; the change is first seen to clear the network security config's
    caches); and with a Conscrypt `TrustManagerImpl` over `AndroidCAStore` as delegate, whose own unguarded call is
    seen to read; `startAsync()` on the main thread over a `noBackup` store reads nothing there and starts the instance on
    a `revokt-start-<n>` thread; (h)'s custom-delegate rows.
  - `AndroidFetcherDeviceTest` [emulator] ((g), android.md "The fetcher"): on `AndroidHttpFetcher`, a 401 → `FAILED`
    with `httpStatus` set; with no proxy configured a 407 → `FAILED` with no `httpStatus` (the platform throws:
    `NullPointerException` for an empty body, `ProtocolException` for one with a body); through an HTTP proxy a 407 to
    the `CONNECT` → `FAILED` with no `httpStatus` for an origin reachable through the proxy alone, while a directly
    reachable origin answers on the direct route the platform falls back to (its 503, `FAILED` with `httpStatus` 503,
    the proxy bypassed); a 407 from inside the tunnel → `FAILED` with `httpStatus` 407 with a body and with no
    `httpStatus` (`NullPointerException`) with an empty one; no 407 succeeds; a certificate lacking the host's SAN →
    `FAILED`, also under a permissive `HttpsURLConnection` default hostname verifier; a certificate naming the host only
    in its CN → `FAILED` (no CN fallback); a resumed connection to a host its session's certificate does not name →
    `FAILED` (the verifier is asked on resumption; the session is one a handshake on the default factory cached, and the
    TLS 1.2 server sees its session ID again, with no request). On the JVM `HttpsURLConnection` matches the name itself
    first, so only the device shows the last two. A handshake, response headers, a gzip header, a proxy's answer to
    `CONNECT` and a handshake inside the tunnel that trickle in → the fetch ends with `SocketTimeoutException` soon after
    `timeoutMillis`. Each other row is an instance's first sync against a loopback server under
    the test APK's trusted CA, and a 503 from that server is the control (`FAILED` with `httpStatus` 503).
  - `AndroidFuturesApi28Test` [emulator, every image; API 28's libcore has only Java 8's `CompletableFuture`] ((h)):
    `startAsync()` completes; then `close()` with a pending `readyFuture()`, a pending `syncAsync()` and a `resetStoredDataAsync()` → every future completes
    exceptionally, no `NoSuchMethodError`.
  - `AndroidPssVerifierDeviceTest` [emulator] (§3 "`id-RSASSA-PSS`"): `JcaSignatureVerifier` over the platform
    `AndroidOpenSSL` alone and over the installed providers: `id-RSASSA-PSS` is not in `unsupportedOids()`, a
    platform-made PSS signature in each of the three encodings → `VERIFIED` and `INVALID` with one bit flipped, and a
    SHA-1 PSS signature → `INVALID`.
  - `CertificateFactoryReplayTest` [emulator] (§9.2): the committed corpus replayed against the platform
    `CertificateFactory`, each input's outcome, `getEncoded()` and D2 platform view kept in the image's committed
    recording, which the device must reproduce. `LargeCorpusReplayTest` [emulator] (#472) does the same over the large
    corpus (the seed corpus, `x509-limbo`, the issuer corpus), which the android job pushes to the device; its recording
    per image is in the corpus repository under its tag, in 16 shards by the first hex digit of each input's SHA-256,
    and the job uploads the one the device computed. `AndroidImageReplayTest` [JVM]
    runs D1, D2, D3 and D6 over each recording (the large corpus's with the corpus checkout) as oracle 2 at the image's
    system-image revision (`<tag>/x86_64-<api>_r<n>`), and `RecordsTest` records the classes that hold on it under
    that version. The issuer
    store read back from the device (`AndroidCAStore`'s system certificates through `getEncoded()`) is under D1, D2 and
    strict DER at zero tolerance (every certificate parses and is strict DER, its `Cert.tbs` is the platform's `getTBSCertificate()` and its
    normalised Java fields are the platform's), its SHA-256 set in the recording. The default file system lists the
    `unix` attribute view, and `JvmStorage`'s owner check reads the process uid there.
  - `MinifiedConsumerTest` [emulator, one image (the newest API's Play image), nightly and `run/android`; the
    R8-minified release build of `consumers/android-minified`, an app with AndroidX Lifecycle whose own rules keep
    nothing of revokt's] (§3, §5.2 "Consumer R8 rules"): each kept member (`AndroidPlatformTrust`,
    `RevoktTrustManager`'s two extension methods, `RevoktSyncWorker` and its `(Context, WorkerParameters)` constructor,
    `RevoktAndroid.logger()`, `AndroidHttpFetcher()`, `OkHttpFetcher(OkHttpClient)` and `OkHttpClient()`, the lifecycle
    observer's `onStart`) resolves by reflection under its original name, which the test hands the app as a string R8
    never sees; one handshake to a loopback server under a build-time test CA, through the app's instance on the Android
    defaults with no CRLite source and no required dataset, is `Accepted` on a `FOUND` path from the `PLATFORM` chain,
    and `X509TrustManagerExtensions` over revokt's trust manager returns that chain; WorkManager runs `RevoktSyncWorker`
    from its original name (§3 "an obfuscated worker fails silently"), which tags `RevoktWork.install`'s periodic work,
    and a one-time run of it ends after one attempt as a success (no fetching source, so the gated sync is skipped); and
    the process's `onStart` (an activity starting) reaches the provider on the observer's thread, so
    `syncOnForeground`'s `Class.forName` guard found `ProcessLifecycleOwner` under the name R8 gave it (#385).
  - `consumers/android-consumer` [its own build, AGP 8.10.0, minSdk 28, compileSdk 37] (§3, §11): an app depending on
    every Android artifact (`revokt-jsse`, `revokt-android`, `revokt-android-work`, `revokt-okhttp`, `revokt-ktor-core`,
    `revokt-ktor-android`, `revokt-ktor-okhttp`) passes `checkAarMetadata`, dexes each one (`verifyDex` finds a class of
    each in the debug APK, and none of CEL's), links them through R8 in the minified release build, and passes lint with
    `NewApi` fatal; its unit test `DistrustConditionJsonTest` compiles a condition and an exemption with the published `revokt-cel` and
    compares them with the JSON the app's sources hold (§4.1, §4.3).
  - `BaselineProfileTest` [JVM] (§6.4): each package of the shipped Baseline Profile has a class rule and a method rule and exists,
    and each of revokt's packages is in the profile or on the test's list of those left out.
  - `InitialDataWaitBenchmark` [a physical ARM device at API 28, no profile] (§5.1 limits, §6.4): `INITIAL_DATA_WAIT_<CHANNEL>`
    measured including the `start()` anchor build.
- **M2: intermediate preloading** ([intermediates.md](intermediates.md); 0.4 gates, beside walker fixtures (at) to
  (aw) and data-path fixtures (i) and (j)):
  - `EnrolmentSplitTest` (§7.4 "The `NOT_ENROLLED` split"): with a preload set, an engine answering `NOT_ENROLLED` for
    a key among the preload keys → `NOT_ENROLLED` alone, for any other key → `ISSUER_UNKNOWN_TO_MOZILLA` alone; with no
    `INTERMEDIATES` generation → `NOT_ENROLLED`; a leaf issued directly by a snapshot root → `ISSUER_UNKNOWN_TO_MOZILLA`;
    two evaluated keys, one of each → both rules, each on its own key; `STRICT` rejects either, `DEFAULT` allows both,
    and `STRICT` with the private CA's recipe (core §8) exempts both under that anchor; on the upki engine (§9.3) neither
    fires, the key's answer being `NOT_COVERED`.
  - `PreloadIndexTest` (§7.4 "The preload set"): an install republishes every live trust manager's index under a new
    `AnchorSnapshot.id` whose `preloadGenerationId` is the generation's, `getAcceptedIssuers()` not called, and the next
    handshake uses the new snapshot; a set whose build throws → the published set kept and a failed
    load counted; `Verdict.dataStates[INTERMEDIATES].generationId` equals the decision index's `preloadGenerationId`
    while an install races the handshake.
  - `AndroidTrustManagerDeviceTest` [emulator] (§7.4 "Android"): on a plain delegate whose platform accepts (standing in
    for Conscrypt's intermediate index), a chain whose intermediate is omitted and held by the preload → `Found` with
    terminal `ANCHOR`, and before any install `NO_ISSUER(PLATFORM_ONLY)`; a retired-root chain whose cross-certificate
    the preload holds → `Found`; an omitted private intermediate → `NO_ISSUER(PLATFORM_ONLY)`; a `<domain-config>` host
    with its own `<trust-anchors>` and a public intermediate → `Found` with terminal `PRELOAD`.
  - `EmudhraSuiteTest` (§7.4 "The eMudhra suite"), under `DEFAULT` and `STRICT`, with G3B's two CCADB certificates
    (`42C4ACCD…` under "emSign Root TLS CA - G3", `45A883F3…` under "AAA Certificate Services") presented after each
    recorded leaf and their roots as fixture anchors (B139): the four leaves with a `notBefore` in year 0000 or 0001
    (`03ab8066…`, `34182aa0…`, `a9975d64…`, `ea761b24…`) and the two with a UTCTime `notBefore` in 1950 (`93bc17bf…`,
    `eb473e31…`) → `Rejected(NOT_DER)` with `derClause = TIME` in both presets; the two that fail K8, `2c8fa089…`
    (nameConstraints in the leaf) and `b6d56ade…` (a URI-only subjectAltName) → walked, status
    `PARSE_FAILED(PRODUCER_UNKEYABLE)`, `Rejected(DENYLIST)` in both presets (G3B's SPKI `ebed6475…` is in
    `kSPKIBlockList`), and `ONECRL` fired beside it once the recorded OneCRL list (`corpus/onecrl`) is installed; stand-in leaves under a stand-in for each OneCRL-listed
    eMudhra intermediate, with its recorded issuer name and serial under a stand-in root, → the OneCRL rule (§7.5) on
    every path through it with the intermediate presented; on the
    Android plain delegate, with a keyable stand-in leaf, the intermediate omitted and absent from the preload, the
    platform accepting, the fallback not completing a path and CRLite data present with no data rule firing →
    `NO_ISSUER(PLATFORM_ONLY)`, allowed in `DEFAULT` and rejected in `STRICT`, with an empty reported path, no
    `Finding.PathHit` and no CRLite query (§10 residual 19);
    a stand-in leaf whose issuer key is in no preload, with the engine answering
    `NOT_ENROLLED` → `ISSUER_UNKNOWN_TO_MOZILLA`; the denylist and CRLSet rules (§7.5) once those datasets list the
    keys (`CRLSET` from `corpus/crlset`'s `BlockedSPKIs`). No fixture holds a key recovered from the incident. The CT
    seed leaves, the CCADB certificates and the 2026-10-23 recording are the large corpus's (`-Prevokt.corpus`).
- **M2 CRLSet rows** (0.4 gates; each group is one test class; crlset.md; fixtures are CRX files signed by test keys
  standing in for the two pins through `ChromeCrlSet.Builder`, plus the low-memory production CRX of `Sequence` 10970, fetched 2026-12-07 (references.md "#531 sources", 38,544
  bytes, BSD-3-Clause), committed as `corpus/crlset/android-low-memory-10970.crx3`, which verifies under the default
  pins):
  - `ChromeCrlSetBuilderTest`: no preset and no default configuration names a CRLSet source; `FULL` and
    `ANDROID_LOW_MEMORY` differ only in the cohort, which `newBuilder()` keeps; `updateUrl` follows §4's R source-URL
    rule and `allowedDomains` `MozillaRemoteSettings.Builder`'s checks (a single label, a host outside the grammar).
  - `Crx3VerifierTest` (each → `CRX_INVALID` unless stated): the production file verifies; `CrOD`, `Cr24` version 2
    or 4, a header length of 64 KiB + 1, a file shorter than its header; each of the three ZIP tokens inside the header;
    a header that is not a `CrxFileHeader`, a `signed_header_data` that is not a `SignedData`, a `crx_id` other than the
    CRLSet key's id; no proof under the CRLSet key; no proof under the publisher key; a proof under Chromium's test
    publisher key in place of it; nine proofs; a field-2 proof under an EC key and a field-3 proof under an RSA key; a
    proof whose key does not parse; one flipped bit in each proof's signature, in `signed_header_data` and in the
    archive, each also with every other proof valid; a fourth proof under an unknown key that verifies → verifies; an
    unknown header field and a `signed_header_data` given twice, the last one valid → verifies; a verifier answering
    `UNSUPPORTED` → `CRX_INVALID`.
  - `CrlSetArchiveTest` (each → `CRLSET_MALFORMED` unless stated): the production archive's extra entries are left
    unread; no `crl-set`, two `crl-set`, `CRL-SET` alone, a local header naming another file than its central entry;
    a deflated `crl-set` → reads; an entry that inflates past `MAX_CRX_BYTES`; a central directory of 1 MiB + 1 byte, an end record with a comment, a zip64 record, two overlapping entries, or
    offsets counted from the CRX's first byte rather than the archive's; an unread entry whose local header names
    another file; a stored `LICENSE` whose CRC-32 is wrong → reads, being unread (B148); a manifest that is not an object, has no
    `version`, a numeric `version`, `"1.02"`, `"1.2.3.4.5"`, `"4294967296"` or `""`; `"10968"` and `"1.0.0.0"` → read.
  - `CrlSetParseTest` (each → `CRLSET_MALFORMED` unless stated): the production file parses to its own counts (210 parents, 1,088 serials); a
    header length past the file; a trailing comma, a duplicate key; `ContentType` absent or `"crlset"`; `Version` 1, or
    `0.0`; `Sequence` absent, -1, 2^31, `1.5`; `NotAfter` absent, -1, 2^53, `1.5`; `BlockedSPKIs` a string, an object,
    holding a number, a 31-byte or unpadded hash, or one whose unused base64 bits are set (B158); `KnownInterceptionSPKIs` `null` → empty; `LimitedSubjects` an array,
    a value that is not an array, a key that is not a 32-byte hash; a record cut inside its parent, its count or a
    serial; a count of 2^25 + 1; a parent listed twice; `DeltaFrom` 7 and an unknown member → parse, unread; an empty
    body → no serials; `BlockedInterceptionSPKIs` entries block as `BlockedSPKIs` do.
  - `CrlSetSyncTest` [`FakeHttpFetcher`]: the update check's URL for each cohort with and without a live generation;
    `204` beside a live generation → `UNCHANGED` with no CRX fetched, and with none → `FAILED` with `UPDATE_CHECK`; a
    `302` whose `Location` is `http`, has a port other than 443, a query, userinfo, a host outside `allowedDomains`, or is missing or
    doubled → `FAILED` with `UPDATE_CHECK`, nothing fetched; a `500`, a thrown fetcher and a `200` to the check →
    `UPDATE_CHECK`; the CRX fetch `404`, thrown, or over `MAX_CRX_BYTES` → `CRX_FETCH`; with `Sequence` 100 live, 99 →
    `SKIPPED` with `ROLLBACK_REFUSED`, 100 with other bytes → `UNCHANGED` keeping the stored file, 101 → installs and the
    watermark is 101; with no generation loaded and a watermark of 100, 90 → installs and the watermark is 90; a
    `Location` swapped to an older signed CRX → `ROLLBACK_REFUSED`; `Retry-After: 60` on the check → a 60 s wait; each
    `FAILED` code advances `consecutiveFailures` and installs nothing; the source's state is its own `sourceId` entry
    beside Remote Settings'.
  - `CrlSetStoreTest`: an install writes the CRX as `crlset/<cohort>/generations/<sha256>` and the pointer; a restart
    loads it, verifying and parsing again; a stored file with one flipped bit, or over `MAX_CRX_BYTES`, is a failed load
    and the recovery chain takes `previous`; a cohort change neither reads nor floors on the other cohort's state.
  - `CrlSetEvaluateTest` (each over §4's path aggregation): a blocked SPKI on the leaf, an intermediate and the anchor
    → a hit on that certificate; a `LimitedSubjects` subject with its key listed → no hit, with another key → a hit; a
    serial listed under the issuer's SPKI hash → a hit, under another parent → none; the DER serial `00 80 01` matches
    the listed `80 01`, `80 01` (negative) matches nothing, `00` matches `00`; the anchor's serial is never looked up;
    each hit's `Finding.PathHit` carries its `recordId`; a hit on one path and a clean
    second path → `CRLSET` does not fire; an expired CRLSet (`NotAfter` one second before now) still fires `CRLSET` with
    `ageMillis` 1000, its `DataState.stale` false under the presets and true under a `CRLSET` staleness entry of
    `staleAfter` 0, while one expiring one second after now has `ageMillis` 0 and is not stale under that entry; a required `CRLSET` with no generation → `NO_DATA` once not pending, and V
    `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` for it; a known-interception SPKI on the path → no rule and no finding;
    a key of Chromium's compiled-in `kSPKIBlockList` absent from the file → no `CRLSET` hit (it is a `DENYLIST` hit,
    onecrl.md §3).
- **Distrust conditions on a path** (§4.1; 0.4 gates; written with `DistrustCondition.parse`, so without `revokt-cel`):
  - `ConditionPathTest`: a P-256 leaf or issuer under a shipped, an added and an unknown root against conditions on issuers, on
    the leaf and on both → `DISTRUST_CONDITION` where the table says so; a clean path beside it, before and after → accepted, the hit kept
    off the path; a blocked key in both certificates of a cross-signed CA; a root whose
    key cannot be read → `DISTRUST_CONDITION` with no `key`, lifted by another path; `restedOnUnknown` for a known and an unknown root; an expired certificate, decoys that spend the re-walk's budget, a certificate on no path → the hit stands; a
    OneCRL hit on the other path → both rejected; `anchorCertIn` on a path in date → exempted, on one out of date → rejected.
  - `ConditionUncheckedTest`: each status with no path, a throw before and during the walk, an unreadable certificate, a
    preload terminal, a path out of date, a path taken away by the search among certificates that are not strict DER →
    `DISTRUST_CONDITION_UNCHECKED`; the same with a condition that can distrust nothing in that position → accepted; an unreadable
    key in each position → `DISTRUST_CONDITION` where one could be distrusted; a throw once the path was tested → `ENGINE_ERROR` alone; a dated path
    in place of another, an issuer unreadable on either or both → not tested; no L1 or L2 generation.
  - `ConditionValuesTest`: a CA's root blocked for leaves from a date on → one second before it accepted, at it and after it rejected; the
    lifetime one second below, at and above a bound; a root by its key, under another certificate of that key too; a root that is not placed, and one above a
    preload certificate → tried as every key, `restedOnUnknown`; a leaf distrusted under one root's key and not under another's → the other path is taken; a leaf time that
    cannot be read, and a lifetime below zero → tried as every value; RSA lengths by position, and a modulus that cannot be read → a hit.
  - `RsaBitsTest`: 2,047, 2,048 and 2,049 bits under each of the four RSA identifiers; each malformed key → no length. `RsaBitsFuzzTest`: never throws, and
    a length read is `BigInteger`'s.
  - `HostNameTest`: each row of §4.1's host table, at each limit; for generated names, `==` and `dnsWithin` in a table equal `hostIn` and `hostSuffixIn`; both beside each other for each row.
    `HostNameFuzzTest`: never throws, an address read is one for the JDK, and every address the JDK writes is read.
  - `ConditionHostTest`: a condition for one host, for all but a suffix, and for a host and a root → on paths, for each row of the host table; `evilcorp.example` is
    not within `corp.example`; an unknown host → `DISTRUST_CONDITION` with `restedOnUnknown`, on the leaf ending the search, and lifted by
    another root where the condition needs one; the shadow. Every trust-manager overload with a host and without one, `Revokt.evaluate` and an
    `EvaluationRequest`; a TLS handshake over a socket, one whose peer host, SNI and certificate name differ too (`TrustManagerHostTest`).
    `ConditionHostDeviceTest` [emulator]: the socket's host in Conscrypt's handshake, not another name of the certificate.
  - `RevoktOkHttpTest`, `RevoktKtorOkHttpTest`, `RevoktKtorJavaTest`, `RevoktKtorAndroidTest`: a condition on the host refuses the named host in a handshake and no other;
    `RevoktKtorCioTest`: it refuses every server. With OkHttp it refuses that host
    while another host's HTTP/2 connection to the same server is open, and as the target of a redirect.
  - `JavaHttpClientTest` [JVM; in `revokt-okhttp`, whose tests have an HTTP/2 server] and rows of `RevoktKtorJavaTest`, `RevoktKtorCioTest` and `RevoktKtorAndroidTest` (§5.1
    "Shared connections"): a second host of the same server gets a handshake and an evaluation of its own.
  - `ConditionPropertyTest` [seeded worlds against an independent search for every path]: an accepted chain's reported path is in date,
    clean and tested in full; a chain with a clean path in date is accepted; where every rule rejects, a condition
    accepts nothing more; without one, where a root comes from changes nothing.
  - `ConditionPlatformPathTest`: the platform verifies the clean path → accepted; it throws, answers with another path, another
    issuer, another root, a null or nothing → the hit stands; the same root by name and key → accepted; two clean paths → one
    question; no answer from a delegate that named a path → the hit stands; an anchor trusted for another host alone; a
    refused path reported for its allowed OneCRL hit → `DISTRUST_CONDITION_UNCHECKED`; a plain delegate, no host, step 4 failed, a first path out of date; no
    condition → never asked; the shadow shares the answer.
  - `ConditionPlatformAttackTest`: a platform path that is not strict DER, a failed step 4, no host, an anchor leaf, a PKIX fallback path
    and a preload path → `DISTRUST_CONDITION_UNCHECKED` where the platform refuses the path, accepted where it verifies it (never for the
    preload path); an exempt anchor on a refused path; over generated chains, an accepted one reports a path the platform verifies
    for the host and the condition spares.
    A path that ends at no shipped root and no anchor of the snapshot (no root, a root missing from the snapshot, a shipped root's
    name with another key, an MTC authority) → as under a shipped root, with `DISTRUST_CONDITION_UNCHECKED` where the last certificate is not known
    to be the root; the root left out has the blocked key → `DISTRUST_CONDITION_UNCHECKED`; a walked path to a known root that the platform
    verifies → accepted; a certificate with a shipped root's name and key that the snapshot lacks → its root unknown.
  - `ConditionAttackRouteTest` [Robolectric, Conscrypt]: a CA certificate signed over a BOOLEAN of 1 or key-usage padding bits, for a
    host with its own anchors → `DISTRUST_CONDITION_UNCHECKED`; a path without its root → `DISTRUST_CONDITION` and `DISTRUST_CONDITION_UNCHECKED`; a root shipped after `start()` → `DISTRUST_CONDITION`; a CA of
    one host's configuration → rejected, accepted with an exemption of its anchor.
  - `DistrustConditionTest`: each refusal of §4.1 "The compiled form"; the longest of nested suffixes counts; a suffix of 250 characters and of 251; the round trip; equality; every known value answers as written, and
    an unknown one, alone and with others, as every value. `RevoktCelTest`: each refusal of "The language"; for generated expressions the
    table, read by a second reader, equals direct CEL evaluation for every algorithm, position, root, named hash and one other, a number or time
    at each bound named and one on each side, and each host named, one below it and one that only ends alike; equal
    answers → the same table, others → another. `DistrustConditionFuzzTest`: for generated tables, each set of unknown
    values answers as every value tried one by one.
  - `ConditionGoldenTest`: the JSON each release wrote → loads, is written back the same, and gives the recorded answers for twelve
    fixed keys, two of them ones a newer `facts` could name.
  - `ConditionRouteTest` [Robolectric]: the engine and 3-arg overloads' delegate calls, with and without a condition; a condition on the host, by each.
  - `AlternativePathDeviceTest` [emulator]: Conscrypt answers another path with the same path; a host with its own anchors
    refuses the base configuration's path, and the reverse; a cross-signed CA under a condition → accepted.
  - `ShadowConditionTest`, and `ConditionPropertyTest`'s worlds: with each pair of conditions, none included, on the two policies → the
    enforced verdict as without a shadow, and the shadow's as its policy gives alone; each key queried once; a budget of its own.
  - `ConditionEvidenceTest` [JDK trust manager, TLS]: an expired twin before and after the real chain → refused; a cross-certificate
    in date → accepted; a shipped, an added and an unknown root; a condition set after `start()` → an added root is still known
    as one; a root the platform dropped and the delegate still trusts → rejected, after a refresh, in the shadow and after
    a first read that failed too; a private CA after such a read → rejected until exempt.
  - `GuideExamplesTest` [JDK trust manager, TLS], over the blocks of `docs/guide/distrusting-keys.md` as the page holds them: each JSON
    parses, writes itself again and names the CEL beside it; a blocked CA → refused under a renewed certificate with the same key bytes too;
    a root blocked for new certificates, a short RSA key (under `pkcs-1` too), a leaf valid for over 200 days, another root for one host and a private root outside its domain → refused as the page says, and their neighbours accepted;
    the page's hash of an RSA key as usual, without its NULL parameters and under `2.5.8.1.1` → each blocks its own encoding alone; a file that is not one
    certificate → the page's Kotlin throws; each server of the page's table → as its row says; the condition in the
    shadow → nothing refused, one report; a first condition set late → a private CA accepted; an exempt private CA → accepted; a chain without its CA, over a trust manager that accepts any → refused, and accepted once
    `DISTRUST_CONDITION_UNCHECKED` is `ALLOW`; each Kotlin block equals the source the test runs.
    `GuideConditionsTest`, in `revokt-cel`: the CEL of each block compiles to the JSON beside it.
  - **Compiled exemptions** (§4.3). `CompiledExemptionTest`: each expression equals its helper, for generated hosts and roots; the rows of the host table and a root that is
    not known, where it lifts less; for generated tables, an unknown value lifts only where every value does; none lifts with both unknown; what names nothing → refused;
    a condition's text, a text cut anywhere and any text `toJson()` does not write → refused. `CompiledExemptionFuzzTest`: over any text the same. `ExemptionGoldenTest`: the
    JSON each release wrote. `RevoktCelExemptionTest`: the table equals direct CEL evaluation for generated expressions, and the refusals.
  - `CompiledExemptionStageTest`: each exemptable rule lifted by root and by host, on a path of its own, and each other rule left; a throw; the cases that hide the root, from `anchorCertIn` too;
    a platform path whose last certificate is not known to be the root, after a re-walk too → `anchorCertIn` lifts and the compiled exemption does not; the shadow policy, on a path of its own too; the place of the root worked out only when one asks;
    a path out of date → the root hidden for every rule, from `anchorCertIn`, core §8's recipe and an app's own exemption too, and kept in the verdict, in the shadow too; one that takes no anchor for a match lifts; an expired cross-certificate of the exempt root before another root's chain → nothing lifted; an old intermediate beside the renewed one.
  - `AnchorInDateTest` [TLS]: that chain under `STRICT`, with `anchorCertIn`, with and without a source of the CT log list, whose search reports the other root, for each rule of core §8's recipe but those of CT and `MTC_UNCHECKED` → refused; the private CA's own server → accepted.
  - `ExemptionGuideTest` [JDK trust manager], over `docs/guide/exemptions.md`: each JSON parses and names the CEL beside it; a private CA under `STRICT`, and a chain only the platform
    completes → accepted for the company's hosts alone; each rule exempted by root → that root's servers accepted and another's refused; over TLS, a public server with an expired certificate of the company's root → refused; watched first → nothing changes and the listener reports it.
  - `PrivateCaGuideTest` [JDK trust manager, TLS], over `docs/guide/private-ca.md`: the JDK's `PKIXRevocationChecker` inside the delegate, with an OCSP responder on loopback. Each row of the page's
    table, with and without soft fail → refused by the delegate with nothing evaluated or counted, or evaluated: accepted under `DEFAULT`, `NO_SCTS` under `STRICT`, accepted there once the root is exempt;
    a revoked certificate under each `Enforcement` → refused; a resumed session → no lookup; an issuing CA without a responder → refused, but for `ONLY_END_ENTITY`; a stapled answer → used in place of the lookup.
  - `HttpClientsGuideTest` [JDK trust manager, TLS], over `docs/guide/http-clients.md`: each Kotlin block equals the source the test runs; each of the JDK's two clients connects, is refused
    once the certificate is revoked, with no session resumed across that, and refuses a certificate for another host.
  - `CtGuideExamplesTest` [TLS], over `docs/guide/certificate-transparency.md`: each Kotlin block equals the source the test runs, and no two share a name; each row of its table, under `DEFAULT`, the guide's policy and
    `STRICT` → these rules do as it says; a leaf revokt cannot read, one outside the profile with no path, and a clock that throws → accepted without `PARSE_FAILED` and `ENGINE_ERROR`, refused with them; the caller's
    example under `DEFAULT`, with no source and while the first list is pending → allowed without `MET`; each arm of the joined exemption → exempts alone.
  - `GuideRunbookTest` [TLS]: the page's emergency runbook from end to end, a cached session, a forged instruction, a restart and the
    way back included.
- **Distrust dates** (§4.2; onecrl.md §3 "The distrust dates"; 0.4 gates):
  - `DistrustPathTest`: a leaf issued before a root's date, at it and a second after it → accepted, accepted, then
    `Rejected(DISTRUST_AFTER)` in both presets; the matcher alone, at the date, one millisecond and half a second after it and with no
    readable start → no hit, a hit, a hit; through the evaluator, a start with a fraction or one that is no time → `NOT_DER` alone; another certificate of the root's key → the
    same; a dated intermediate under a root with no date → accepted; an anchor leaf → its own date; a path to a root with no date
    beside the dated one, in both orders → accepted; an expired certificate, decoys that spend the re-walk's budget, an
    unreadable issuer, a certificate that is not strict DER → the hit stands; an allowed or exempt OneCRL hit on the other
    path → rejected; a condition and a date in one policy, on one path and on two → each its own answer; `anchorCertIn` on a path in
    date → exempted, on one out of date → rejected; no generation → as before, the shadow included.
  - `DistrustUncheckedTest`: a preload terminal, a path out of date, a root or leaf that cannot be read, a throw in the
    path rules → `DISTRUST_AFTER_UNCHECKED`, allowed in `DEFAULT` and rejected in `STRICT`; each status with no path → that status's rule
    alone; a fallback path and a caller's `verifiedPath` → judged alone.
  - `DistrustPlatformTest`: as `ConditionPlatformPathTest` for the dates; a first path the platform did not name → unchecked until it
    accepts it; a refused first path beside a dated one it verifies, in both orders and with no host → `DISTRUST_AFTER`; under a condition, a
    dated path it verifies beside one out of date → `DISTRUST_AFTER`, one it refuses beside an expired path with a denylist hit → `DENYLIST`,
    both in the shadow too; dates of an unrelated root beside a refused path → the report and its anchor's exemptions as before; a OneCRL
    hit lifted by a path the platform refuses → accepted with `DISTRUST_AFTER_UNCHECKED`; two clean alternatives, the store's refused →
    rejected; the platform's own path not strict DER and dated, beside
    one it refuses, dated or not, an expired one or one it accepts with an allowed OneCRL hit → `NOT_DER`; beside a dated one it accepts → `DISTRUST_AFTER` alone; the budget spent by either search, beside a refused dated path → `PATH_BUDGET_EXCEEDED` beside `NOT_DER`, with no CT finding and no SCT verified; a matcher that fails in either search there → `ENGINE_ERROR` stays;
    a refused dated path replaced with no budget spent → CT's rule stays, and embedded SCTs are checked over that path's own issuer key, once for the enforced policy and either kind of shadow; every path refused, the first out of date, a dated one in date → `DISTRUST_AFTER` and `DISTRUST_AFTER_UNCHECKED`; a last certificate
    that is neither an anchor nor self-signed → unchecked, a self-signed one with a forged signature too, and one whose key has a date →
    no hit and no anchor for an exemption; a dated path in place of a clean one, itself listed by the denylist, OneCRL or a CRLSet →
    that rule too; a delegate that leaves a dated root out → a hit when it verifies the whole path, else unchecked;
    an exempt anchor on a refused path → rejected; over generated chains, an accepted one has a path the platform verifies to a root its
    date spares, and where every rule rejects the dates accept nothing more.
  - `DistrustOracleTest`: §4.2 "Which path counts" stated again, against the evaluator: one to three paths in every order, each in date or
    not, dated or not, listed or not, accepted or not, the platform naming the first (with its root or without), failing or with no host,
    under no condition and one that hits no path, the first or the second, enforced and in the shadow → the same reported path, rules and
    questions, two at most for each policy, one both ask put once; the same where some of the paths go through a certificate that is not strict DER, so that a dated root it hides
    gives `NOT_DER`; both again with decoys that spend the budget, for one and two paths → `PATH_BUDGET_EXCEEDED` with no path in date, beside any `NOT_DER`; no path dated → only `DISTRUST_AFTER_UNCHECKED` differs from a run with no dates.
  - `DistrustEvidenceTest`, in `revokt-jsse`: over the JDK's trust manager and real handshakes, a CA certificate under a dated root that is
    not strict DER, beside an expired one under a root with no date → `NOT_DER`, in both orders.
  - `DistrustOldStoreTest` [real certificates]: SSL.com's root cross-signed by Entrust G2, on a store without it → rejected; with
    the preload's or the server's other certificate of the root → accepted.
  - `PlacedRootTest`: which last certificate is a root: an anchor by name and key with nothing verified; a self-issued one its key
    verifies, its name in one encoding or two; any other, or a verifier that throws → none.
  - `NamedRootErrorTest`: a verifier that throws for the root's own signature, asked by a condition, the dates, a compiled exemption and all three →
    one `VerifierError`, and the root not known; nobody asks → none; the shadow alone asks → in its verdict alone; the enforced policy alone → in both; another path reported, the platform's path set aside, no path left to report, a `verifiedPath` → one; the verifier asked once at most in every case.
  - `DistrustLoadTest`, `DistrustStartTest`: each malformed file → `SEED_UNREADABLE` with `dataset = DISTRUST_AFTER` and no generation, the
    denylist loaded beside it, and the reverse; absent → no generation and no warning.
  - `DistrustJobTest`: NSS's `certdata.txt` at `b6ab982f` and the history recorded with it → 33 dates, 7 and 26, byte-identical on a second
    run; every other form of the file, of a date or of the history → the job fails; a date gone or later than the previous
    release's → its file kept, with the reason; the same named in `corrections`, an earlier date, a new root → released; a correction that answers another value,
    a date NSS set again three releases on among them → held; a failure of
    the dates, a missing history file included, beside new denylist entries → released with the kept dates; the job's own history
    file → well formed; no previous release → the job fails.
- **M3: SCTs and what a log signed** (§5.6; pure functions, no rule):
  - `SctReaderTest`: each rule of the list and of an item, one byte short and one byte long at every length; an item that does not decode beside
    one that does; the extension's framing; two SCT-list extensions, and a TBS with skipped bytes → ignored; the time at `now`, `now + 1` and
    `Long.MAX_VALUE + 1`, and with a clock before 1970; the leaf index absent, twice, short, long, beside another type, truncated.
  - `PrecertTbsTest`: a real certificate → the TBS of its logged precertificate without the poison extension; the SCT list first, in the middle, last and alone;
    each length that shrinks across a length form.
  - `SctSignedDataTest`: real SCTs of RFC 6962 logs and of tiled logs, embedded, and certificate-transparency-go's vector for a TLS SCT → verify under the
    log's key; another issuer, and every signed field changed → do not.
  - `SctOracleTest`: every committed replay input that parses and has an SCT-list extension, and the logged certificate, against certificate-transparency-go's answers, recorded by
    `native/producer-oracle/record-sct-goldens.sh`: the precertificate TBS, the items, and the signed bytes of each SCT as embedded and as TLS.
- **M3: judging SCTs** (§5.7; pure functions, no rule):
  - `SctJudgeTest`: each line alone and each pair of lines on one SCT → the earlier one's answer, with no signature checked; each answer of the verifier, a throw
    included; the same SCT twice, also when it is unjudged for each reason; each line with no budget left; the 32nd check made and the 33rd not; what costs no check; one check per SCT, delivery and issuer key, a known answer still counted.
  - `CtEvidenceTest`: two logs of one operator, one log twice, a log that does not count; 180 days, one second more, and dates that cannot be read or are the wrong way
    round; embedded and TLS SCTs not added up; two unjudged SCTs that meet the policy only together; the issuer read, unreadable and absent; a full budget
    of one list leaves the other's; real certificates under their issuer and under another; the bytes checked for a TLS SCT; answers kept for one
    leaf → refused for the same certificate with another serial.
  - `SctJudgeOracleTest`: §5.7 stated a second time over how each SCT was made, against the evaluator on 100,000 generated leaves, paths and TLS lists; a set that
    meets the policy with no budget is, under any, met or not known.
  - `CtCorpusTest` [with the large corpus]: every final certificate of the CT seed valid on 2026-10-29 whose issuer the issuer corpus holds, against Mozilla's list of that
    week: the 38,953 with an SCT extension meet the policy but for one test certificate with an empty list, and none of a sample does under another issuer's key; the 141 without one do not.
- **M3: the CT rules** (§5.7 "The decision", "The shadow"):
  - `CtLayerTest`: each row, and each pair of neighbouring rows that can hold together → the earlier one's answer; invented SCTs that name real logs → `CT_NOT_MET` where
    TLS was observed and `CT_UNVERIFIED` where it was not, also with `CT_LIST_UNUSABLE` allowed; core §8's recipe covers the two non-answers and not `CT_NOT_MET`;
    the verifier's failures → findings of their own, any other throw, as the leaf is hashed too → `ENGINE_ERROR` beside a CRLite rejection; `DEFAULT` accepts all of it.
  - `CtDecisionOracleTest`: the table stated a second time over each of 4,320 combinations of root, MTC, list, embedded SCTs and TLS SCTs.
  - `CtExpiredPathTest`: a path with an expired intermediate to an added root → judged, and one in date beside it → reported and judged, or excused under an added root,
    in either order, with a list, none or a stale one, for both presets and a shadow; a first path in date → no search; a search that finds none or spends its budget →
    the first path, and no rule but CT's, though `PATH_BUDGET_EXCEEDED` stays with L1 data beside the list; an exemption by anchor of each of the three rules → lifts it on a path in date, not on one out of date; one by host → lifts each for that host alone; with a condition in force → it and CT both
    read the path found, for each origin of the root; a path in date that could not be tested
    → does not excuse the expired one reported; a path the fallback found after a spent budget → judged beside `PATH_BUDGET_EXCEEDED`; a second evaluation → no signature checked again.
  - `SctJudgeTest`, `SctJudgeOracleTest`: the memo across evaluations → another leaf, issuer, delivery, signature or log key is checked; `INVALID`, `UNSUPPORTED` and a throw
    are never kept; a certificate's key and an SCT's never answer for each other; a hit costs budget; 25,000 generated cases with a memo that evicts → the answers without one.
  - `CtShadowTest`: a shared path → no second check; a path of the shadow's own under another issuer key → each SCT checked again; one policy's path
    at a shipped root and the other's at an added one → judged, and no finding; CT never changes the reported path.
  - `MtcPathTest`: no finding for an MTC, and one for each path that only resembles it. `EvaluatorTest`: a verified path consults the snapshot.
  - `CtCorpusTest` [with the large corpus]: `STRICT` accepts every public leaf above but the one, and answers `CT_UNVERIFIED` for the 141.
  - `EvaluationRequestTest`: `tlsScts` unset, empty and with bytes → three requests that differ, also after `newBuilder()`; a caller's later change of its
    array → not seen; 65,537 bytes → accepted, one more → `build()` throws and the setter does not, until a shorter list replaces it; two lists of one length → unequal; `toString` shows a size and no bytes.
    `EvaluatorTest`: the same three through `evaluate`, for a verified path and a presented chain → `CT_UNVERIFIED`, `CT_NOT_MET`, and `MET`; bytes that are no list → `CT_NOT_MET`.
  - `TlsSctsTest` [TLS]: a Conscrypt server whose SCTs come only by the TLS extension, under a shipped root. A caller that reads them → `MET`; the same with none sent, or with
    SCTs made for another leaf, received as sent → `CT_NOT_MET`; revokt's trust manager, in a handshake that asks for them → `CT_UNVERIFIED`, refused until exempt by host. All under `STRICT` with `NOT_ENROLLED`,
    `NO_SCTS`, `STALE` and `ISSUER_UNKNOWN_TO_MOZILLA` allowed. Under `STRICT` itself → `MET`, and refused with `NO_SCTS`.
  - `CertificateTransparencyTest`: a running instance under an added root → never judged, also by a policy set later; the first list held → accepted; a first sync
    without a list → `CT_LIST_UNUSABLE`.
- **M5 step A: Merkle Tree Certificates** (§5.1 step 3 "MTC path"; 0.4 gates; over BoringSSL's CA and certificate,
  `corpus/mtc`, and certificates built from them):
  - `MtcPathTest` [each through decision step 4 and through a `verifiedPath`]: the MTC under its CA → `FOUND` with
    `MTC_UNCHECKED` alone, allowed in `DEFAULT` and rejected in `STRICT`, no key queried, also with an SCT under a key enrolled in the test engine that would answer `REVOKED`; the
    leaf's algorithm under an ordinary anchor, the CA's extension over an ordinary leaf, the extension repeated or not
    critical, one of the leaf's two algorithms, parameters present, a path of one or three certificates → as for any
    leaf; a revoked leaf that carries the algorithm under an ordinary anchor → `REVOKED`; a leaf that is not strict DER →
    `NOT_DER`; the same certificates on a path from the walk or the fallback, a spent budget included → as for any
    leaf, no `MTC_UNCHECKED`; the data rules beside it.
  - `MtcRevocationTest`: a denylist, OneCRL or CRLSet hit on the MTC or its CA → `Rejected` in both presets; with no
    platform path, a listed MTC CA in the trust store → `Rejected`; a re-walk that reports another path, one with an MTC
    path's certificates included → as for any leaf; the MTC or its CA expired by revokt's clock → the same verdict.
  - `MtcExemptionTest`: `STRICT` with `MTC_UNCHECKED` exempted under the private MTC CA accepts its certificates and no other CA's; an exemption of
    `NO_SCTS` covers none.
  - `MtcRouteTest` [Robolectric]: the socket, engine and three-argument overloads with a host, and `evaluate` with a
    `verifiedPath` → `MTC_UNCHECKED`; no host, the two-argument overload, a plain delegate, a platform path that throws,
    and `evaluate` with `presented` → `PARSE_FAILED`; the JDK's own trust manager refuses the certificate.
  - `MtcPlatformDeviceTest` [emulator]: logs whether the image's trust manager accepts the certificate under a CA in its
    key store; an accepted one → `MTC_UNCHECKED`, a refused one → the handshake fails and nothing is evaluated.

### 9.1 Fuzzing requirement

Mandatory for every component that parses bytes it did not produce; measured by coverage and bug
yield. **Targets**: v3/v4 filter decoders (differential against `clubcard-crlite`), and the coverage-only read
§6.5's Load uses (`ClubcardCoverageFuzzTest`, differential against the whole decode); `index.bin`
round trip; JSON and canonical JSON (differential against `canonical_json`); the TBS/DER parser and
SCT list (§9.2); DER ECDSA conversion and `AlgorithmIdentifier`; seed archive and x5u
PEM; the nameConstraints and subjectAltName readers of the walker's issuer rules, with the directoryName comparison,
the mailbox grammar, and the subject's emailAddress and CN-ID reader (`NameConstraintsFuzzTest`, #237); the store
readers of what a disk can rot: `current`, `updater.json`, the generation file and `store.version`, size cap and
re-hash included (`StoreJsonFuzzTest`, `GenerationFileFuzzTest`, `StoreVersionFuzzTest`);
the path walker (below); [M2] CRX3 with its protobuf header (`Crx3FuzzTest`), the CRX zip and manifest
(`CrlSetArchiveFuzzTest`), `crl-set` (`CrlSetFuzzTest`; `-max_len` `MAX_CRX_BYTES + 1` for the three), OneCRL records,
the denylist JSON, preload DER; the distrust condition's key readers and compiled form (§4.1, `KeyAlgorithmFuzzTest`,
`RsaBitsFuzzTest`, `HostNameFuzzTest`, `DistrustConditionFuzzTest`) and the compiled exemption's (§4.3, `CompiledExemptionFuzzTest`); [M4] the distrust-date JSON (`DistrustFuzzTest`), and the job's reads of NSS's `certdata.txt`
(`CertDataFuzzTest`) and of its history file (`DistrustHistoryFuzzTest`); [M3] the strict SCT list and
precertificate TBS (§5.6, `SctReaderFuzzTest`, `PrecertTbsFuzzTest`), and the CT log
list's records (`CtLogRecordsFuzzTest`). **Harness**: Jazzer `@FuzzTest` methods with a static `fuzzerTestOneInput` wrapper;
`-Xmx256m -rss_limit_mb=2560 -timeout=10` (the §9.2 parser target overrides with `-timeout=1`); `-max_len` = each target's cap + 1 (filters:
`MAX_FILTER_BYTES + 1`); allocation budgets in each decoder; differential oracles in-process through
the `revokt-oracle` Rust cdylib and the Panama shim; the Go producer oracle runs **out of process**
(the CLI, batched over a pipe: one base64 DER per line in; one line per input out, `OK <serial-hex> <spki-sha256-hex> <ct|lax|zc>` or `REJECT <error>` (an empty line, the encoding of an empty input, is answered `REJECT`), with `##` terminating a batch, so the Go CLI and the Kotlin driver are written independently) during fuzzing, since a third set of signal handlers beside the JVM's
and libFuzzer's is not safe in-process. **Tiers**: PR = committed-corpus
replay as unit tests, JDK only; nightly = `fuzz.yml`, every target for 300 s, one job per target, seeded from the private corpus repository,
which keeps each night's new corpus units and is merged weekly with `-merge=1` (CONTRIBUTING §6); OSS-Fuzz once the project has users. **Findings**: any exception other than the declared result, any
allocation above budget, any timeout, any difference between implementations outside a declared
equivalence class, any non-idempotent round trip; a nightly failure is a finding only when its saved input, replayed alone
under the harness, fails again (one attempt; any non-zero exit counts) while the empty input, a control against systematic failures,
passes (CONTRIBUTING §6). **Acceptance**: no open continuous-tier crash at
release; Kover branch coverage of each parser package not regressed, 90 % as the target; committed
corpus capped at a few MB, overflow in a corpus repository.

**Walker fuzzer** (a 0.2 deliverable: it compiles against `Walk`, `CandidateIndex` and `reconstruct`, which exist from 0.2; the generator, `SymVerifier` and the reference walker are 0.1). Crypto is replaced by `SymVerifier(ok: Set<Pair<CertId, KeyId>>, unsupported:
Set<String>)` (dotted OIDs), which implements `SignatureVerifier.verify(sigAlg, spki, message, signature)` over bytes with `KeyId = SHA-256(spki)` and `CertId = SHA-256(message)` (the TBS); the generator emits real DER and writes the key id into the SPKI BIT STRING under a private-arc key OID, and `unsupported` is matched against `tbsSigOid`/`keyOid`/`curveOid` exactly as the startup probe does, so recovered and duplicate-signature keys are free to generate. Generator (every certificate carries a critical basicConstraints `cA = TRUE` except the leaf and
`EndEntityIssuer`'s end-entity certificate, so the relatedness invariant covers CAs only): an honest
world (1–200 anchors, some with unsupported OIDs; chain depth 0–9, depth = the number of intermediates; cross-signs only between
snapshot roots), then **world mutations** (`NameEncoding`, `AlgMismatch` (whose certificate is not §9.2 strict DER),
`UnsupportedOwnSig` on honest certificates, `DropIntermediate`, and from 0.4 `Preload(child, retired)`, which moves the
honest certificate above the child from the presented ones into the preload set, or with `retired` puts there instead a
certificate of that one's name and key issued by a fresh root in neither the snapshot nor the preload and drops the
honest one, so the only path ends at a `PRELOAD` terminal; the preload set is otherwise empty, and no attacker mutation
touches it, since Mozilla signs it) and **attacker mutations** (`Recover(child)` with a fresh key
in `ok`, optionally `CertifiedBy(anchor)`; `SameKeyDecoy`; `CrossCertToNonAnchor`; `Stuff(n ≤ 300,
related)`; `SelfSignedNonAnchor`; `Loop`; `Permute`; `Duplicate`; `EndEntityIssuer(child, certifiedBy, unrelated)`, a recovered key
in an end-entity certificate issued by a snapshot anchor, named like the child's issuer or, with `unrelated`, a fresh
name no walker offers as a candidate, which leaves the result unchanged and is the one generated certificate that
verifies a child without being related to it; `DepthPad`, junk certificates off the honest path that never lengthen it, so P3 is not tripped by a dead end;
`ReEncode(target, replace)`, an honest presented leaf or intermediate with its outer `signatureAlgorithm` header in
long form, which the signature does not cover, presented beside it or in its place). **Oracle**: a
**relation-aware, uncapped reference walker** (a non-anchor candidate must be a CA as the JDK reads it; a candidate
that is not strict DER, in the generator's two forms, is never one, the leaf excepted; #237's other
issuer rules are not modelled, since the generator writes none of those extensions and `pathLenConstraint` and
nameConstraints depend on the path below a certificate, so fixtures (ar) and (as) carry them; at every node the
related candidates only, a certificate repeating the leaf's raw subject and raw SPKI never one; every key with a path,
so the result does not depend on the presented order; depth ≤ `MAX_DEPTH`; no other limits; the fuzzer runs both
walkers with the platform canonicaliser) → `refKeys`, and `refKeysByName` over name-related links only (the
walker's loop skip can cut a path whose repeated certificate was related to its child by SKI alone, a path neither
reference builds; over name-related links a repeat can always be cut out, so `refKeysByName` is exact); a CRLite stub mapping the honest key to `REVOKED` in half the runs and every other key to `NOT_ENROLLED` (so `firedRules` is predictable under `Recover(CertifiedBy)`); a fake
`PathBuilderFallback` equal to the reference. From 0.4 (B149) the reference also takes the preload certificates as
candidates, after the anchors and the presented ones, and gives `refPreloadKeys` and `refPreloadKeysByName`, the keys of
the paths that end at a preload certificate from which no anchor is reachable; an L1/L2 stub holds `listed`, empty in
half the runs and otherwise one or two certificates of the honest world above the leaf, each a OneCRL hit; and a
reference path is clean when it holds no listed certificate, `refClean` and `refCleanByName` being the clean paths of
the kind [onecrl.md §4](onecrl.md#4-the-l1l2-path-layer) aggregates (to an anchor, or to a preload certificate when the reference has no path to an
anchor). Properties:
- **P1 soundness**: every returned path's links are in `ok` and not unsupported; terminal bytes in the snapshot, or for
  a `PRELOAD` terminal in the preload set; every certificate on it above the leaf strict DER; from 0.4 every path the
  re-walk completes too.
- **P2 completeness**: `Found ⇒ |leafKeys| = 1`, and with `terminalKind = ANCHOR` `leafKeys ⊆ refKeys`; `NotFound ⇒ refKeysByName == ∅` and, from 0.4,
  `refPreloadKeysByName == ∅`; `Found` with `terminalKind = PRELOAD` ⇒ `refKeysByName == ∅ ∧ leafKeys ⊆
  refPreloadKeys`, and its terminal is the first whose search ended (B143): no related preload certificate off the path,
  other than a loop or one that is not strict DER, that may issue there verifies it, unless the path holds
  `MAX_DEPTH + 1` certificates; a `PATH_BUDGET_EXCEEDED` decision's `issuerSpkiSha256s` are empty or the fallback path's one key, which is in `refKeys`
  (a `Budget` walk stops before its first path, so it carries no key); a `NO_ISSUER` decision fires `REVOKED` exactly when the honest key is revoked, is
  the key of a presented certificate other than the leaf, and verifies the leaf (§5.1 step 7 "With no path"), a verifier that throws excepted.
- **P3 never-improve** (attacker mutations only, under `DEFAULT`, with the CRLite stub always
  holding data; honest is the world with its world mutations only): honest `Rejected ⇒` mutated `Rejected` with
  `rejectingRule ∈ {REVOKED, PATH_BUDGET_EXCEEDED, NOT_DER}`; if no limit was hit, `(mutated is Rejected, mutated.rejectingRule) ==
  (honest is Rejected, honest.rejectingRule)`, unless the mutated decision is `NOT_DER` under a `ReEncode` that replaces a
  certificate (a rewrite of the unsigned envelope, which an on-path attacker can cause and which only rejects), where a limit is a `Budget` walk or a `PATH_BUDGET_EXCEEDED` decision of either world, of
  either reason (`FALLBACK_LIMIT` included: attacker certificates can take a chain without a path past
  `FALLBACK_MAX_PRESENTED`). Not under `Recover(leaf, CertifiedBy(anchor))`: an anchor-certified CA for a recovered key
  can win the first path and hide the honest key, §10 residual 15 (such a key holder can mint a fresh leaf anyway);
  `Recover` of a deeper child leaves the honest leaf key. When the honest walk is `NotFound` and the mutated walk is
  `Found` under a `Recover(child, CertifiedBy(anchor))`, the anchor-certified CA supplied the path a world mutation
  (`DropIntermediate` or `UnsupportedOwnSig` above the child) removed: the walk finds the honest key (P2), and in
  place of both clauses the verdict follows that key's CRLite answer (`Rejected(REVOKED)` exactly when the stub
  revokes it), in either direction from the honest world's (§10 residual 16). From 0.4, with `listed` as generated,
  `ONECRL` joins the rules a mutated `Rejected` may carry, a re-walk that spends a budget counts as a limit, and with
  `listed` non-empty both clauses are lifted under any `Recover(child, CertifiedBy(anchor))`, whose anchor-certified CA can build a clean path
  around a listed certificate (§10 residual 15).
- **P4 order-independence**: `PathStatus` invariant under `Permute` when neither order produced `Budget`, and
  `leafKeys` too except under `Recover(leaf, CertifiedBy)`, where two keys verify the leaf and terminate and the
  presented order picks one, as in Firefox; `Budget` in one order ⇒ `Budget` or `Found` in the other.
- **P5 budgets**: `verifications ≤ candidatesExplored ≤ MAX_EXPLORED`; `Budget ⇒ candidatesExplored == MAX_EXPLORED`
  or the name-constraint comparison bound spent; the fallback invoked at most once; from 0.4 the re-walk's own
  counters obey the same bounds under its fresh budgets, and a re-walk that spends one never gives
  `PATH_BUDGET_EXCEEDED`.
- **P6 honest cost**: unmutated world, whose generator never emits two anchors with the same
  subject name, ⇒ `verifications ≤ depth + 1`.
- **P7 no throw**: no attacker mutation produces `ENGINE_ERROR`, run with the real `X500Principal`
  canonicaliser and a verifier that throws on a configurable candidate.
- **P8 honest acceptance** (goal 3's core guarantee): an unmutated world, or one with only
  `NameEncoding`, ⇒ `Found` with `PathStatus.FOUND`, never `Budget`, and
  `Rejected ⇔ the CRLite stub maps the honest key to REVOKED`; `AlgMismatch` ⇒ `Rejected(NOT_DER)`, on the leaf at
  decision step 3 and on an intermediate after a `NotFound` walk (the walker skips it, and the only path left runs
  through it), and with `UnsupportedOwnSig` or `DropIntermediate` too a `NotFound` walk decided `NOT_DER`, `NO_ISSUER`
  or `PATH_BUDGET_EXCEEDED`; `UnsupportedOwnSig` on a non-anchor certificate ⇒ a
  `NotFound` walk, never `Budget`, with the OID in `unsupportedOids` (an anchor's self-signature is never verified, so
  the mutation is applied to non-anchors only); `DropIntermediate` ⇒ a `NotFound` walk, never `Budget`, whose reason
  is the leaf level's: `NO_CANDIDATE` when the leaf's own issuer was dropped, `UNANCHORED` when a higher intermediate
  was (a world mutation under P3: the platform's acceptance of such a chain is the §5.2 residual, outside the
  fuzzer's model); with both, a `NotFound` walk, never `Budget`. The decision is then `NO_ISSUER(UNSUPPORTED_ALGORITHM)`, or `NO_ISSUER` with the walker's reason,
  for a chain of at most `FALLBACK_MAX_PRESENTED` certificates, and `PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT)` above it
  (§5.1 step 6; §10 residual 16). From 0.4, with `listed` empty, `Preload` without `retired` ⇒ the unmutated world's
  verdict, and with `retired` ⇒ `Found` with `terminalKind = PRELOAD` and `PathStatus.FOUND`.
- **P9 re-walk** (from 0.4, B149; `listed` non-empty, under `DEFAULT`, no limit hit by the first walk): a listed leaf ⇒
  no re-walk and `ONECRL` fires; otherwise `ONECRL` firing after a re-walk that spent no budget ⇒ `refCleanByName ==
  ∅`, and `ONECRL` not firing ⇒ `Verdict.path` holds no listed certificate and is of the kind aggregated, an
  `ANCHOR` one whenever `refKeysByName ≠ ∅`; `issuerSpkiSha256s` are distinct and each in `refKeys ∪ refPreloadKeys`;
  `pathsFound` is the number of distinct paths the first walk and the re-walk found. A `PRELOAD` first walk decided
  `NOT_DER` ⇒ the reference, with certificates that are not strict DER as candidates, has an anchor path or no clean path
  by name; decided `FOUND` without `ONECRL` ⇒ it has no anchor path by name and, for a leaf not listed, a clean path (B177).
Rounds 1–2 are `Recover` + P3; round 2's OID case is `UnsupportedOwnSig` + P1; round 3 is
`SameKeyDecoy`/`CrossCertToNonAnchor` + `Permute` + P4; round 4 is `Recover(CertifiedBy)` + `Stuff` +
P3; round 5 (0.4) is `Preload` + `listed` + P1, P2, P5 and P9. Run under Jazzer with the mutation list as the
structured input, plus the committed corpus.

### 9.2 Differential parser oracle

**Why it is load-bearing.** Every certificate the trust manager parses has already been accepted by
the platform: presented chain, platform-built chain, anchors and preloads all arrive as platform
`X509Certificate`s and are read through `getEncoded()` (SunJSSE returns the stored bytes;
Conscrypt returns `i2d_X509` of the parsed object). revokt parses those bytes once, as they are, whichever provider
made the object, and a parse failure fails the certificate, as webpki and mozilla::pkix fail a certificate whose
presented bytes do not parse (Appendix A, "#478 sources"); nothing is rebuilt from `getTBSCertificate()` or
`getSignature()` (`PlatformReadTest`; `FreshEvaluationTest` "a strict-DER issuer that is not a Certificate is never rebuilt
from its TBS and signature"; `AnchorSnapshotsTest` "anchors an anchor whose getEncoded() is strict DER but not a
Certificate is kept as it is and not indexed"). `PARSE_FAILED` on the leaf allows in `DEFAULT` and an unparseable
candidate is dropped (decision, §10 item 8); a certificate that is not strict DER is rejected or skipped instead
(below). Two
failure classes matter: (i) a certificate the platform accepts and revokt rejects is unchecked (a `PARSE_FAILED` leaf) or invisible
as an issuer (a dropped candidate ends the walk `NO_ISSUER`, which allows in `DEFAULT` for every leaf under that CA),
and a leaf revokt parses but cannot show producer-keyable is a sub-case, unchecked but never mis-answered (the D8
gap); (ii) a certificate from which revokt extracts **different bytes** than Mozilla's producer used to form the key
(`SHA-256(SHA-256(issuer SPKI TLV) ‖ serial content bytes)`) or different SCT timestamps queries the wrong key or the
wrong coverage, which can hide a revocation or, for a key outside the filter's universe, return an arbitrary answer.
The oracle bounds both.

**Parser contract under test.** One minimal parse of `Certificate` → `tbsCertificate` producing
`rawSerial` (INTEGER content bytes as encoded, sign and leading zeros preserved), `rawSpki` (complete
TLV), `rawSubject`, `rawIssuer` (complete Name TLVs), SKI/AKI, TBS `signature` and outer
`signatureAlgorithm` TLVs, the extension table (OID, critical, value bytes, offsets), and the SCT
pairs `(logId, timestamp)` as the **union** over every extension with OID `1.3.6.1.4.1.11129.2.4.2`
whose list parses under the SCT-list rule here. The rule follows `x509-parser` 0.18.1's `parse_ct_signed_certificate_timestamp_list` (oracle 3a; Appendix A pins it) except at the inner identifier.

- **Inner header.** The extension value must begin with the identifier octet `0x04` (universal, primitive `OCTET STRING`) and a definite length. The length is either short form, or long form `0x81`–`0xFE` followed by that many length octets, with leading zero octets allowed and the value below 2^64 and not past the end of the extension value; `0x80` and `0xFF` fail the list.
- **Divergence from 3a.** 3a also accepts tag number 4 in any class and in multi-octet form (asn1-rs checks the tag number only). That wider acceptance is the recorded D3 divergence class `3A_HEADER_LAX`. D2 expects no pairs from such an extension, so revokt yielding none is still asserted, never skipped. webpki yields none either, and Firefox rejects the certificate (D3, revision 46).
- **Items.** The inner content begins with a `u16` list length that must fit the content. Items are read only within that declared region. Each is a `u16`-prefixed item, whose length must fit the region, of: any version byte, 32-byte log id, u64 timestamp, `u16`-prefixed extensions, hash and signature algorithm bytes, `u16`-prefixed signature (a zero-length signature is accepted).
- **Ignored bytes.** Bytes after the inner `OCTET STRING`, after the declared region and inside an item after its signature are ignored and never parsed as items.
- **Partial lists.** The list keeps every item before the first item that fails to parse; a later item of length 0 ends the list like any failing item. It fails when its first item fails, which includes an empty list and a first item of length 0. A list that fails contributes nothing.

`NO_SCTS` iff the union is empty (the union is monotone under "one covered SCT
suffices" and SCTs never enter the key).

**Trailing elements are tolerated at least where the JDK's `X509CertInfo` tolerates them**; ct-go ignores extra elements at the end of a SEQUENCE, and every ignored element puts the leaf outside the keyability profile (K2; oracle 4 records what the producer does, D8). The JDK behaviour was probed on JDK 21 (Appendix A), and each case below is a D7 entry:
- **After `subjectPublicKeyInfo` in `tbsCertificate`,** the remaining elements are read in turn:
  - the next is `issuerUniqueID` if it is context tag 1 in either form (its content is not inspected);
  - then `subjectUniqueID` if it is context tag 2 in either form (likewise);
  - then `extensions` if it is a constructed context tag 3.

  The first element that does not fit ends the read. It must be a well-formed TLV; it and everything after it are ignored, and the bytes after it are not parsed and need not be TLVs. After `extensions`, the remaining bytes are ignored unparsed.
- **Inside `[3]`,** the bytes after the `Extensions` SEQUENCE are ignored unparsed.
- **Inside an `Extension`,** the bytes after `extnValue` are ignored unparsed.

- **Inside `[0]` the parse stays strict:** nothing may follow the version INTEGER, and anything there is `STRUCTURE`
  for the parser and `NOT_DER` for the leaf (strict DER's `SHAPE`, below). The JDK accepts it, but ct-go's explicit-tag walk does not bound `[0]` by its length (`parseField` advances by the inner element only), so ct-go reads the elements after the INTEGER as the next TBS fields. It rejects most such inputs. One it accepts carries an SPKI and other fields the JDK does not read, which matter when the certificate is an issuer, while the keyed serial comes from the length-bounded stdlib re-parse (Appendix A) and is the JDK's. Whether the producer keys the same bytes therefore depends on crafted content, and the case is excluded by rule: such input is D1-dom (D1 below), never queried. Confirmed by running the producer (Appendix A).

Ignored bytes contribute no field. Their offsets are recorded, and any ignored element makes the leaf unkeyable (K2). For example, `subjectUniqueID` before `issuerUniqueID` ends the read at the second, so the `extensions` after it are not read, as the JDK reads it. A constructed `[1]` then `[3]` yields the JDK's extensions where ct-go's struct walk yields none (outside the profile under K2, and a D8-gap entry where oracle 4 keys it); revokt takes the JDK's view, which only adds extensions and SCTs.

**Where revokt is more lenient than the JDK** (the platform rejects such input first, so D1 is unaffected):
- revokt does not gate on the version. The JDK rejects a v1 certificate with anything after `subjectPublicKeyInfo`, and a v2 certificate with any element after the unique IDs (a NULL or `extensions`).
- revokt does not inspect unique-id content. The JDK requires BIT STRING content.
- revokt's time decoding is more lenient, as follows.

**Times.** `notBefore` and `notAfter` decode at least as the JDK's `DerValue` does:
- seconds optional;
- `Z` or `±hhmm` in both `UTCTime` and `GeneralizedTime`;
- `GeneralizedTime` fractions after `.` or `,` of any length, truncated to milliseconds;
- a day of 1 to 31 in any month, a day past the month's end rolling into the next month as the JDK's lenient calendar does (2026-02-31 is 2026-03-03, 2026-04-31 is 2026-05-01).

Conscrypt 2.9.0 and 2.10.0 drop a `UTCTime` differential and reject a `GeneralizedTime` one (`CONSCRYPT_TIME_OFFSET`, D2),
and read a time before 1582-10-15 in the Julian calendar (`CONSCRYPT_TIME_JULIAN`, D2).

revokt also accepts optional minutes, second 60 (the first second of the next minute) and an absent zone, which it takes as UTC. A time outside these forms is null; only platform-rejected input reaches that. A rule that needs a null time fails closed: M4's distrust-after treats a null `notBefore` as after any distrust date.

**The unsigned headers.** The JDK verifies the signature over `DerValue.toByteArray()` of the TBS: its content under
a minimal definite header, after `DerIndefLenConverter` has re-encoded every indefinite length reachable from the TBS
through indefinite elements only. `getEncoded()` keeps the presented bytes. So the `tbsCertificate` header is not
signed, nor is any header on that indefinite chain (JDK 17, 21 and 27; Appendix A). A non-minimal definite header
inside the TBS, and an indefinite header under a definite parent, break the signature. The parser therefore accepts
these forms (indefinite lengths only at the first two and on the indefinite chain below them):
- the `tbsCertificate` header (`30`) in any definite form, or indefinite;
- the outer `signatureAlgorithm` (`30`) in any definite form, or indefinite; its content is parsed only for the §5.1
  `AlgorithmIdMismatch` comparison, where any form other than minimal DER counts as a mismatch, and yields no field;
- `signatureValue` as a primitive BIT STRING (`03`) with a definite length of any form. An indefinite `signatureValue`
  is `STRUCTURE`: JDK 17, 21 and 27 reject it (JDK 11, below the floor, verifies some; Appendix A).

An indefinite element at these two places is delimited and re-encoded as the JDK's converter does:
- Each TLV header met in the reading below, other than end-of-contents, is read as the JDK's converter reads it: one
  tag octet, whatever its low five bits, then a length octet that is `80`, short form, or `81` to `84` followed by
  that many octets. A definite length must be minimal; a non-minimal length, or any other length octet, is
  `STRUCTURE`: under the TBS it makes the JDK's message differ from the signed bytes, and under the outer
  `signatureAlgorithm` the JDK fails to parse the certificate (Appendix A). A multi-octet tag is so misread; it
  survives in `Cert.tbs` only where the TBS rules after this list leave bytes unparsed.
- From its first content octet, TLVs are read in turn. Every byte up to its end-of-contents is part of a TLV,
  including elements the trailing-element rule ignores.
- `00 00` at a tag position closes the innermost open indefinite element.
- A TLV whose length octet is `80`, constructed or primitive, opens a nested indefinite element whose content is read
  the same way.
- A definite TLV is skipped whole by its length, so `00 00` inside it is never end-of-contents.
- The re-encoding replaces each indefinite header and its end-of-contents octets with a minimal definite header, and
  copies every other octet unchanged.

`Cert.tbs` is the TBS so re-encoded, under a minimal definite header; for a definite TBS that is its content byte for
byte. It is the message the walker verifies, the input of every TBS field and of K1–K8, and the first element of
`canon(encoded)`. D2 requires it to equal oracle 1's `getTBSCertificate()`. `Cert.sig` is the `signatureValue` content
after its unused-bits octet u, with the last octet's u low bits cleared, as `DerValue.getBitString` returns it. Forms
the parser accepts and the JDK rejects are harmless for D1 and are not listed as accepted by the platform: a length of
five or more octets on the TBS or `signatureValue` header; an empty `signatureValue`, more than 7 unused bits, or
u > 0 with no further octet; outer AlgorithmIdentifier content the JDK refuses.

**Everywhere else the parse is structurally strict.** Lengths must be definite (except on the indefinite chain under the unsigned headers above), and tags and lengths well-formed (the SCT list's inner length follows the rule above). `Certificate`, `[0]` (exactly its INTEGER), `Validity`, the `Extensions` SEQUENCE and each `Extension` before its `extnValue` hold exactly their elements, and no bytes may follow `Certificate`; **non-minimal definite lengths are
accepted for extraction**, and the JDK preserves them through `getEncoded()`; whether the leaf is queried is the keyability profile's (below).

**`producerKeyable` is a conservative keyability profile, not a model of the producer.** It is true only when every
clause K1–K8 holds, and false for everything else, including certificates the producer does key (the D8 gap). It is
evaluated for the leaf only.

It reads the signed content of `tbsCertificate` alone. Nothing outside that content is signed, so a network attacker
can re-encode the envelope and the platform still verifies the certificate (Appendix A): the `tbsCertificate` header
itself, the outer `signatureAlgorithm` in any length form with its NULL parameters flipped, the `signatureValue`
header in any definite length form, and the RSA signature's unused-bits octet. The producer keyed the bytes
the CA logged, not the presented envelope. Oracle 4 therefore runs on `canon(encoded)`, which is
`SEQUENCE { the TBS re-encoded by the unsigned-header rule above, the signature AlgorithmIdentifier TLV taken from
that re-encoded TBS, a BIT STRING with zero unused bits holding the `signatureValue` content after its unused-bits
octet, with its padding bits not cleared }`, each located by the reference view (3a, else 3b), the TBS re-encoded by
3b's implementation of the rule, never by revokt's parser, so `canon` exists for inputs revokt fails to parse; for a
parsed input its first element is `Cert.tbs` (D2). The new outer SEQUENCE and BIT STRING headers are minimal; the
re-encoded TBS, and the AlgorithmIdentifier TLV from it, are copied byte for byte.

The producer path is `types.ParseCertificate` (certificate-transparency-go, a `lax` retry, then zcrypto) →
`NewSerialFromCertificate` (a stdlib `encoding/asn1` re-parse of the raw TBS). It keys on the serial's INTEGER content
and the SPKI TLV (Appendix A). `types.ParseCertificate` keeps ct-go's certificate whenever ct-go returns one, so each
clause is stated against ct-go's strict (non-`lax`) parse and the stdlib re-parse only. No clause relies on `lax` or
zcrypto, and D8 requires the strict path, so dropping either fallback cannot break D8.

The baseline is Go's checks with narrowed value domains, not X.690 DER everywhere. Go keys honest encodings that DER
forbids, such as an explicit `FALSE` BOOLEAN or an unsorted `SET OF`. A profile stricter there would reject valid
certificates under `STRICT`.
- **K1 headers**: every TLV header in the content of `tbsCertificate` (not its own header, which is unsigned) outside
  an opaque region, read on `Cert.tbs`, has a single-octet tag and a minimal definite length below 2^31.
  - The opaque regions are the content of each `extnValue` whose OID is not in K8's list: the SCT list, the
    precertificate poison, the RFC 3779 extensions and every unknown extension. There ct-go either reports errors as
    non-fatal or does not look. The list is matched on canonical OID content; a non-minimal spelling of a listed OID is
    opaque here and fails K4.
  - Inside them only the §9.2 SCT-list rule applies, and only for extraction.
- **K2 TBS shape**:
  - `[0]` is absent, or is constructed (`A0`) and holds exactly one INTEGER with content `00`, `01` or `02`; when `[3]`
    is present, `[0]` is present and holds `02`.
  - There is no `issuerUniqueID` or `subjectUniqueID`.
  - `[3]` is absent, or is constructed and holds exactly one non-empty `Extensions` SEQUENCE.
  - No element is one the trailing-element rule ignores, and no bytes follow an `extnValue`.
  - Each `AlgorithmIdentifier` is an OID and at most one further TLV. `Validity` holds exactly two times.
  - Every BIT STRING the profile reads is primitive, and its content is an unused-bits octet u ≤ 7, followed by at
    least one octet when u > 0, with the last octet's u low bits zero (Go's `parseBitString`; ct-go's keyUsage parse is
    fatal on anything else, with no `lax` retry).
  - Each name is a `SEQUENCE OF SET OF SEQUENCE { OID, value }`. Each `Extension` is an OID, an optional BOOLEAN and a
    primitive `OCTET STRING`. A repeated extension OID is allowed, as ct-go allows it, and each copy is checked on its
    own (K8).
- **K3 integers**: the serial's content is non-empty and minimal. Any sign, zero, and any length up to `MAX_CERT_BYTES` are
  accepted, because the producer keys them, mozilla::pkix and BoringSSL accept them, and private PKI issues them.
  Every other INTEGER the profile reads is non-empty, minimal and in the range its clause states.
- **K4 OIDs**: every OID the profile reads is non-empty, with minimal subidentifiers each below 2^31, the first
  (40X + Y) included. That covers algorithms, attribute types, extension IDs, curves, EKU purposes, policies and access
  methods. Minimality is stricter than the pinned ct-go, whose `parseBase128Int` keys a leading `80`; where the platform
  accepts a leaf with such an OID, it is a D8-gap entry by rule, and its record carries a written justification.
- **K5 names**: each attribute value is one of:
  - a `PrintableString` in Go's set: letters, digits, space, `'()+,-./:=?`, and the `*` and `&` Go also accepts;
  - a `UTF8String` that is valid UTF-8;
  - an `IA5String` of ASCII octets.

  Any other type is outside the profile.
- **K6 times**: `UTCTime` is `YYMMDDHHMMSSZ` and `GeneralizedTime` is `YYYYMMDDHHMMSSZ` with a year from 1950 to 9999.
  The month is 1–12 and the day falls within the Gregorian month; a `UTCTime` year below 50 is 20YY, else 19YY. The
  hour is at most 23, and the minute and second at most 59. revokt's own §9.2 time decoding is more lenient by design,
  and the profile does not reuse it.
- **K7 key**: the SPKI is an `AlgorithmIdentifier` and a BIT STRING with zero unused bits. The key is one of:
  - `rsaEncryption` with NULL parameters and `RSAPublicKey { n > 0, 0 < e < 2^31 }` filling the key, its three headers
    each with a single-octet tag and a minimal definite length, and both INTEGERs minimal (ct-go parses it out of the BIT
    STRING, which K1 does not walk);
  - `id-ecPublicKey` with `namedCurve` P-256, P-384 or P-521 and an uncompressed point `04 ‖ X ‖ Y` of the curve's
    length, with X and Y below p and on the curve;
  - Ed25519 with absent parameters and 32 octets.

  Any other algorithm is outside the profile, including those ct-go keys without inspecting them, so ct-go adding a
  parser later cannot break D8.
- **K8 extensions**: each extension ct-go parses with a fatal return is walked whole under K1 and must match the
  table's grammar for its OID:
  - keyUsage: a BIT STRING under K2's rule (so `03 00` and `03 01 05` are outside the profile);
  - basicConstraints: `SEQUENCE { cA BOOLEAN optional, pathLen INTEGER 0..2^31−1 optional }`;
  - subjectAltName: non-empty, with only `dNSName` and `rfc822Name` of ASCII octets and `iPAddress` of 4 or 16 octets;
  - cRLDistributionPoints: each point `[0] { [0] GeneralNames }`, holding only `[6]` URIs of ASCII octets;
  - authorityKeyIdentifier: exactly `SEQUENCE { [0] }`, primitive;
  - extKeyUsage: a non-empty `SEQUENCE OF OID`;
  - subjectKeyIdentifier: a primitive `OCTET STRING`;
  - certificatePolicies: `SEQUENCE OF SEQUENCE { OID, … }`;
  - authorityInfoAccess: non-empty, each entry `SEQUENCE { OID, [6] }` with ASCII octets.

  nameConstraints and subjectInfoAccess put the leaf outside the profile by their presence. A BOOLEAN anywhere is
  `00` or `FF`.

**The table is the proof.** Each clause's row cites the certificate-transparency-go and Go `encoding/asn1` return sites
it covers: every fatal return of `ParseCertificate`, `parseCertificate`, `parsePublicKey` and the dispatched extension
parsers, plus the per-type checks. It is pinned to the producer's toolchain: the `mozilla/crlite` commit, the
certificate-transparency-go and zcrypto versions, and the Go release (Appendix A). The argument runs:
1. Under K1 and K2, ct-go's struct walk visits exactly the TLVs revokt reads.
2. Every visited header is minimal, and every leaf decode maps to a clause.
3. So ct-go's strict parse succeeds, `lax` never runs and zcrypto is never reached.
4. The stdlib re-parse then sees minimal headers and an exact `[0]`, so the keyed serial is `rawSerial` and the keyed
   SPKI is `rawSpki`.

A pin bump re-runs the audit as a diff of those files. Oracle 4 and fuzzing test the table; they do not replace it. A
violation of D8's gated direction is a P0, fixed by narrowing the profile or adding the missed check, never by
weakening D8. A widening is allowed only under D8. Extraction is semantically lenient: unknown OIDs, unknown critical extensions, non-DER
times, any string type, negative or oversize serials and duplicate extensions are accepted and
reported, never rejected as `ParseFailed`; whether such a leaf is queried is the profile's, and whether a certificate
is used at all is strict DER's (below). Result: `Parsed | ParseFailed(reason)`; no other exception may escape.

**Strict DER** (`StrictDer`; `StrictDerTest`, `DecideTest`, `EvaluatorTest`, `StepFourTest`, `PlatformReplayTest`):
a certificate is strict DER when its bytes as read, the unsigned envelope included, fail none of these clauses
(`DerClause`, first failing in this order; on the `DEBUG` line as `derClause`). The walk covers every TLV of
`Certificate`, descending into constructed elements and into the `extnValue` of each extension on K8's list; every
other `extnValue` is opaque, as in webpki and mozilla::pkix, which parse no other extension.
- `HEADER`: every TLV header has a single-octet tag (no high-tag-number form), a definite length (no indefinite form)
  and a minimal one, and the content fits; no universal tag 0 (end-of-contents); no constructed universal type but
  SEQUENCE and SET (webpki `der.rs`, mozilla::pkix `pkixder.cpp` `ReadTagAndGetValue`).
- `BOOLEAN`: one octet, `00` or `FF`; an explicit FALSE is allowed, as both references allow it.
- `INTEGER`: non-empty, with no redundant leading `00` or `FF` (mozilla::pkix `IntegralBytes`; webpki reads the serial
  without that check, and revokt takes the stricter reading).
- `BIT_STRING`: an unused-bits octet of at most 7, `00` when it is alone, with zero padding bits; and the
  `signatureValue`'s and the key's BIT STRING with no unused bits (webpki `bit_string_with_no_unused_bits`,
  mozilla::pkix `BitStringWithNoUnusedBits`).
- `SHAPE`: no element the parse ignored, no constructed `issuerUniqueID` or `subjectUniqueID`, no fourth element in
  `Certificate`, nothing after the version INTEGER in `[0]`, and no bytes after
  `Certificate` (webpki `TrailingData`, mozilla::pkix `der::End`); every element of `Extensions` tagged SEQUENCE and
  every `extnValue` tagged OCTET STRING (webpki `nested_of_mut`, `expect_tag`; mozilla::pkix `NestedOf`,
  `ExpectTagAndGetValue`). JDK 17, 21, 25 and 27 read an `Extension` tagged SET and an `extnValue` tagged `0x64`, `0xa4`
  or `0xe4`.
- `TIME`: both times `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ` with a valid date and time and a year of 1970 or later, as
  webpki (`time.rs`) and mozilla::pkix (`TimeChoice`) read them, both of which reject an earlier year.
- `ALGORITHM`: the outer `signatureAlgorithm` byte for byte the TBS `signature` (webpki `cert.rs`; mozilla::pkix compares
  parsed values, and revokt takes the stricter reading).
- `KEY`: the `subjectPublicKeyInfo` an AlgorithmIdentifier and a BIT STRING, and an `rsaEncryption` or `id-RSASSA-PSS`
  key a DER `RSAPublicKey { INTEGER, INTEGER }` with minimal headers and INTEGERs (mozilla::pkix
  `CheckSubjectPublicKeyInfo`; aws-lc and ring at webpki's signature verification).

An input the parser rejects is checked for the encoding clauses (`HEADER`, `BOOLEAN`, `INTEGER`, `BIT_STRING`) and
for `SHAPE`'s four structural forms (bytes after its top-level element, a fourth element in `Certificate`, an element
after the version INTEGER in `[0]`, a mistagged `Extension` or `extnValue`) only: failing one, it is not strict DER (so a certificate followed by
bytes is `NOT_DER`, `StrictDerTest`, `EvaluatorTest`); otherwise, as with no bytes at all, it stays
`ParseFailed(STRUCTURE)`. Every certificate is held to the rule, the leaf, every issuer candidate and the anchors
alike, as both references hold them; an issuer the parser rejects is dropped before either walk, as before, so one
whose bytes are not strict DER ends a walk without it like any dropped candidate (`NO_ISSUER` when no other path).
A leaf that is not strict DER is `NOT_DER` at decision step 3, before step 2. The walker skips a candidate that is
not, before charging it, as webpki skips a candidate whose parse fails (`verify_cert.rs` 112-113) and mozilla::pkix
one whose `BackCert::Init` fails (`pkixbuild.cpp` 141-146), so a strict-DER path through other candidates wins. A
platform path (step 4) or a fallback path (step 6) holding such a certificate is not used. When no strict-DER path
is found and one runs through such a certificate (that platform or fallback path, or a second walk that does not
skip them), the decision is `NOT_DER`, ahead of `NO_ISSUER` and `FALLBACK_LIMIT`, as both references fail the chain
with the skipped candidate's error (webpki `verify_cert.rs` 761-776, mozilla::pkix `RecordResult`); a second walk
that spends its budget is `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`. A `verifiedPath` is the only path: any
certificate on it that is not strict DER makes it `NOT_DER`. The parser itself is unchanged: strict DER reads its
parse, and the oracle properties below compare strict-DER inputs only, since a certificate that is not is never
keyed, queried or reported.

**Oracles.** Each is wrapped to `Accept(fields, encoded) | Reject | Crash` by the rules in the table.

| # | Oracle | What it answers | Accept | Reject | Crash |
|---|---|---|---|---|---|
| 1 | `CertificateFactory.getInstance("X.509")`, `SUN` provider (the same `X509Factory` SunJSSE's `CertificateMessage` uses), per JDK in the matrix | platform acceptance on the JVM; `encoded = getEncoded()` | `generateCertificate` returns | `CertificateException` | any other `Throwable` |
| 2 | Conscrypt `CertificateFactory` (BoringSSL): `conscrypt-openjdk-uber` versions in the matrix; the **platform** Conscrypt on the instrumented tier | platform acceptance on Android; `encoded = getEncoded()` (`i2d_X509`) | as above | as above | as above |
| 3a | `revokt-oracle`: `x509-parser` on one certificate | raw `serial`, SPKI TLV, names, extension table, SCT list or `ParseError` or duplicate-extension error; the TBS TLV re-headed to minimal, its signature AlgorithmIdentifier and the `signatureValue` octets, for `canon` | `Ok` | `Err` | caught panic |
| 3b | `revokt-oracle`: a minimal independent TLV locator (delimit the `tbsCertificate`, the outer `signatureAlgorithm` and the `signatureValue` (an indefinite `signatureValue` is not located) and re-encode the TBS under the §9.2 unsigned-header rule, implemented independently of revokt; then walk the re-encoded TBS, with `[0]` read bounded as the JDK reads it, the TBS tail under the §9.2 trailing-element rule so extensions the JDK does not read are not located; slice from the re-encoded TBS the serial content, SPKI TLV, subject, issuer, TBS signature AlgorithmIdentifier, extension values by OID, the TLS-encoded `(logId, timestamp)` prefix of each SCT the §9.2 SCT-list rule keeps, under the same header, item and prefix rules; output the re-encoded TBS and the content of a definite `signatureValue` after its unused-bits octet, for `canon`; no other semantics; 3a needs no change, since x509-parser rejects every indefinite length, but its TBS is re-headed to minimal for `canon`) | raw bytes where 3a rejects, and the `canon` parts | located | not located | caught panic |
| 3c | `revokt-oracle`: webpki through `upki`'s `RevocationCheckInput::from_certificates` on `[cert, syntheticIssuer]` | the `rustls-upki` verifier's (webpki's) view of the certificate, no longer any engine's input (§3.2); **never a precondition** | `Ok` | `Err` | caught panic |
| 4 | **Producer**: Mozilla's `crlite/go/types` (`ParseCertificate`, `NewSerialFromCertificate`, `RawSubjectPublicKeyInfo`, `IsPreIssuer`) built as a Go CLI, pinned to the `crlite` commit of the filters in the fixture set; always out of process (fuzzing and corpus admission), batched over a pipe | whether the producer can key `canon(encoded)` (above), with which bytes and through which path (`ct` for certificate-transparency-go's strict parse, that is `ParseCertificate` without a `lax` retry returning a certificate, its non-fatal x509 errors included, `lax` for ct-go only through a `lax` retry, `zc` for the zcrypto fallback) | both calls return | a `ParseCertificate` error, or a panic anywhere in the producer (the shim recovers around the whole call) | unrecovered; counts as `Reject` under D8 |

3b's `CANON` reply (its `canon` parts located, its walk failed) is not located for D2's reference and still supplies
`canon`. A getter that throws on an accepted object (Conscrypt `getPublicKey()` on a damaged modulus is
common) marks that field `unavailable`: the comparison is skipped and counted. Oracle `Crash`
never fails revokt's gate, except oracle 4's under D8, where it counts as `Reject`; it is reported upstream. A `Crash` or `unavailable` rate above 0.1 % on
the secondary corpus fails the job as infrastructure. A Rust or Go abort that kills the JVM is
attributed by re-running the input through the out-of-process CLI before it is filed against revokt.
Java field normalisation: `getSerialNumber()` by value (`BigInteger` drops padding and sign-extends);
`getPublicKey().getEncoded()` by SHA-256 against `rawSpki` with a recorded allow-list of
re-encoding cases, three rules on the bytes alone: `rawSpki` with every header outside the BIT STRING minimal (Java
re-encodes RSA parameters; no strict-DER input has such a header, so the rule holds on none D2 compares),
`rawSpki` with every header minimal and NULL parameters added to an AlgorithmIdentifier that has none, nothing
else differing (a generic key of an algorithm the platform does not know, revision 41), and an `id-ecPublicKey`
`rawSpki` with explicit parameters (an ECParameters SEQUENCE) whose curve carries the optional X9.62 seed BIT STRING,
re-encoded with only the seed removed, every other byte identical (Android 28's platform Conscrypt, #472); the getter is never hashed for
a lookup, since every SPKI hash revokt computes is `SHA-256(rawSpki)`; `getIssuerX500Principal()` and
`getSubjectX500Principal()` as `X500Principal(raw).getName(CANONICAL)`; `getExtensionValue(oid)`
unwrapped; `getCriticalExtensionOIDs()`; `getNotBefore()`/`getNotAfter()` in epoch milliseconds against
`notBefore`/`notAfter`, where oracle 2's difference on a `UTCTime` with a `±hhmm` differential (read from the input
bytes) is recorded as `CONSCRYPT_TIME_OFFSET` (a `D3_DIVERGENCE` record per Conscrypt version, revision 41) when oracle
2's value is revokt's plus the signed differential, revokt's being the local time minus the differential ("Times"),
and, on a matrix run, revokt's equals oracle 1's: Conscrypt drops the differential; oracle 2's difference on a `Z` time
without fractional seconds before 1582-10-15 is recorded as `CONSCRYPT_TIME_JULIAN` (a `D3_DIVERGENCE` record per
Conscrypt version, revision 44) when oracle 2's value is the time's fields read in `java.util.GregorianCalendar`'s
Julian–Gregorian hybrid and revokt's, the proleptic Gregorian reading, equals oracle 1's; on oracle 1,
`id-pkix-ocsp-nocheck`'s value is expected empty (in effect, presence only), since the JDK reports it empty whatever
the certificate carries (revision 44). Raw-byte equality is asserted against 3a, else 3b.

**Properties.** For each platform oracle *i* ∈ {1, 2} and each version *v* in the matrix:
- **D1 leniency (security)**: `Accept_i,v(b)` ⇒ `parse(encoded_i,v)` is `Parsed`, where `encoded` is what revokt
  itself reads, the platform's `getEncoded()`, for every input in the D1 domain: platform-accepted, strict DER (one that is not is `NOT_DER`, rejected, never unchecked) and
  producer-keyable (oracle 4 `Accept` on `canon(encoded)`, through any path (`ct`, `lax` or `zc`), with serial and SPKI equal to the
  reference view's, 3a else 3b). This is the producer's keyability, not revokt's profile, so the domain includes the D8 gap
  and every issuer; over its end-entity inputs each is exactly one of: keyable as a leaf (`producerKeyable`), a D8-gap
  entry, or a D1 violation. An input with any bytes after the version INTEGER inside `[0]` is D1-dom whatever
  oracle 4 keys. A violation is a P0 and
  a security advisory class once the input is CA/B-lint clean.
- **D1-dom (recorded)**: platform-accepted inputs on whose `canon(encoded)` oracle 4 rejects, or accepts with key bytes other than the
  reference view's, and any input with content after the INTEGER inside `[0]`, excluded by rule (the `[0]`
  flattening above). That case is excluded conservatively, not because its key is outside the universe. Such a leaf
  is `NOT_DER` (strict DER's `SHAPE`) and such an intermediate a dropped candidate; such certificates are not
  CA/B-conformant. Also by rule, bytes read that are not strict DER and have no canon are D1-dom. For the other
  D1-dom inputs, no filter can contain such a certificate and its key is outside the filter's
  universe, so it must never be queried (a query would answer arbitrarily, a false `REVOKED` at about 2^-(rank+1) and
  with high probability under an inverted issuer block); D8's gated direction enforces that; each entry is kept with
  the producer's error (a by-rule entry with its rule) so a producer change can be re-evaluated.
- **D8 producer-keyability (0.1 gate, zero tolerance, one direction)**: `producerKeyable(encoded)` ⇒ oracle 4 on
  `canon(encoded)` returns `Accept` through certificate-transparency-go's strict parse (`ct`), with serial content equal to
  `rawSerial` and SPKI equal to `rawSpki`.
  - It holds for every input where `parse(encoded)` is `Parsed`, platform-accepted or not (on `b` when no platform oracle
    accepts it), on every corpus (committed,
    boundary and secondary) and on the fuzz corpus.
  - An oracle-4 `Crash` counts as `Reject`. Requiring the strict `ct` path means a producer that drops the `lax` retry
    or the zcrypto fallback cannot break D8.
  - The predicate has no value on `ParseFailed`. Go ignores trailing `SEQUENCE` elements; revokt ignores them only
    where the rule above does and elsewhere rejects them as `STRUCTURE`; over-cap inputs never reach the parser.
    Oracle-4 outcomes on `ParseFailed(STRUCTURE)` inputs outside the D1 domain are recorded as information. Inside the
    domain they are D1 violations.
  - The **boundary corpus** is committed inputs at each clause's edge, accept-side unless marked, each with its oracle-4
    golden:
    - OID arcs at 2^31 − 1, and a first subidentifier at the limit;
    - 29 February in 2000 and in 2024, and as `UTCTime` year 52;
    - the years 1950, 2049, 2050 and 9999;
    - RSA e = 2^31 − 1, and an EC coordinate of p − 1;
    - an explicit `FALSE`, a negative serial and a 21-octet serial;
    - `*` and `&` in a PrintableString;
    - NIST and JDK-generated EC points, and single-bit flips of them;
    - the unsigned-header forms: a `tbsCertificate` header with a long-form length carrying leading zero octets, and
      one with an indefinite length, each with the base certificate's key bytes and a `VERIFIED` link;
    - reject-side, each outside the profile with its golden: keyUsage `03 00` and `03 01 05`, which only zcrypto keys.
- **D8 gap (measured)**: end-entity inputs in the D1 domain where `parse(encoded)` is `Parsed` and `producerKeyable`
  is false. The issuer corpus and CA certificates are never counted, since `producerKeyable` is a leaf predicate.
  - Each record carries oracle 4's path (`ct`, `lax` or `zc`), the first failing clause and the pinned zlint result,
    whatever its class; an entry admitted for that reason alone has class `KEYABILITY_GAP`.
  - They are never queried: `DEFAULT` allows them and `STRICT` rejects them (§10 item 8).
  - The gap is zero on the committed real end-entity fixtures (the parser's real-certificate test resources).
  - The PR replay fails on a gap entry in the committed corpora that is not in the recorded baseline, until its record
    carries a written justification.
  - A gap entry with no zlint error is a profile defect. It blocks the release until the profile is widened under D8
    or the entry is justified. Revision 46 keeps K6, K7 and K8 narrow for those found so far (#57): the lint-clean
    `x509-limbo` entries at SAN, AIA, nameConstraints, extKeyUsage and K7 (and the P-192 key, which zcrypto cannot
    parse), and the seed corpus's year-0000 and 0001 times; their written justifications stand.
  - The count by clause over the seed corpus's CT leaves of index issuers is reported in each release's notes and in
    `docs/dev/status.md`. A leaf is of an index issuer when the test JDK verifies its signature under the key of an
    issuer-corpus certificate whose SPKI hashes to a key of the fixture generation's indexes and whose subject is the
    leaf's issuer. The filters hold no revocation of any other issuer's leaf, so a gap entry there leaves no revocation
    unchecked (revision 45). A gap leaf is `PARSE_FAILED(PRODUCER_UNKEYABLE)` whatever its issuer; a keyable leaf of
    another issuer would be `NOT_ENROLLED`, which `STRICT` also rejects. The two differ only where `NOT_ENROLLED` is
    exempted, as under `anchorCertIn` for a private anchor, since `PARSE_FAILED` is not exemptable; revision 34's caveat for
    a gap entry under a private anchor (§10 item 8) covers that case.
  - **Re-decision**: if gap entries among the seed corpus's unexpired CT leaves of index issuers exceed 10^-4 of them
    once at least 100 000 leaves are pinned (re-evaluated whenever a later pin changes them), exact keyability is
    reconsidered in a spec revision before 0.1 ships.
- **D1-raw (informational)**: inputs where `encoded ≠ b`, or `parse(b)` fails while
  `parse(encoded)` succeeds. This is the `EvaluationRequest.presented` raw-DER surface (§4), documented,
  not gated.
- **D2 extraction agreement (security)**: on `parse(encoded_i,v)` of a strict-DER `encoded`: `Cert.tbs` equals `canon(encoded)`'s first element
  and oracle 1's `getTBSCertificate()`, while a difference from oracle 2's is recorded as a divergence, not a violation
  (Conscrypt verifies over the presented TBS TLV, so a difference marks an input it cannot verify); `Cert.sig` equals
  `canon(encoded)`'s signature octets with the last octet's u low bits cleared, u being `encoded`'s unused-bits
  octet as located by 3a, else 3b;
  `rawSerial` equals oracle 4's serial bytes and `SHA-256(rawSpki)` equals `SHA-256` of oracle 4's SPKI where `producerKeyable` (implied by D8's gated direction, restated so that a mismatch names the field);
  `rawSerial`, `rawSpki`, `rawSubject`, `rawIssuer`, extension values and the SCT pair set equal 3a's
  where 3a accepts, else 3b's. The expected SCT pair set is the union over SCT extensions of a per-extension
  expectation: the reference's pairs for that extension, or ∅ when the extension value's first octet is not `0x04`.
  That octet is read by 3b's locator, never by revokt. An extension whose expectation is ∅ while 3a yields pairs is
  recorded as `3A_HEADER_LAX`, so the comparison substitutes ∅ rather than skipping. Where 3a takes as extensions an
  element with tag number 3 that is not a constructed context-specific `[3]` (a primitive `[3]`, or tag number 3 in
  another class; decided by 3b's TBS walk), the reference extension table and SCT pairs are the §9.2 read (∅),
  recorded as `3A_TBS_LAX`; the normalised Java fields equal oracle *i,v*'s, except that a `notBefore`/`notAfter`
  difference from oracle 2 meeting the `CONSCRYPT_TIME_OFFSET` or `CONSCRYPT_TIME_JULIAN` condition (Java field
  normalisation, above) is recorded, not a violation. A violation is a P0.
  The count of platform-accepted inputs whose `encoded` has no raw-byte reference (3a rejects, and 3b does not locate
  it: its re-encoding or its walk fails), other than inputs revokt does not parse on whose `canon(encoded)` oracle 4
  rejects, is a gate metric and must be zero on the committed corpora.
- **D3 SCT classification**: mapping from 3a: no extension → `NO_SCTS`; `ParseError` → `NO_SCTS`
  (an empty list is a `ParseError`; `x509-parser` 0.18.1 never returns `Ok([])`); `Ok(list)` → pair-set equality (D2), with the per-extension ∅ expectation for an inner identifier other than `0x04` (`3A_HEADER_LAX`); 3a's duplicate-extension error →
  the union rule, recorded as a divergence class. Firefox's divergences and 3c's errors are
  recorded as divergence entries, never gate failures. Firefox's decoder fails the whole list on version ≠ 0, trailing
  bytes in the OCTET STRING and per-item length errors; mozilla::pkix rejects the certificate itself where an
  end-entity certificate's SCT `extnValue` is not exactly one DER OCTET STRING (a non-minimal length on the inner
  OCTET STRING, or bytes after it) and where it carries a second SCT extension (revision 46). A divergence is recorded
  where revokt extracts pairs, so every recorded one is in the more-checking direction (revokt queries where Firefox
  or the `rustls-upki` verifier would not); where revokt's list fails as well, §10 item 7 applies. Firefox is not an
  oracle and is not run in CI; its stricter behaviour is argued here, and its divergences are hand-recorded
  `D3_DIVERGENCE` entries (record schema) in the D7 corpus. A 3c error where revokt yields pairs is recorded, never a gate failure. A 3c pair that
  revokt does not yield blocks the release until a spec revision resolves it; revokt follows §9.2, never 3c. A
  further class, also against 3a only, is `3A_TBS_LAX`: 3a takes as extensions an element with tag number 3 that is not
  a constructed context-specific `[3]` (`x509-parser` checks the tag number only), which the JDK and revokt do not, so
  D2's reference for that certificate's extension table and SCT pairs is the §9.2 read (∅), asserted, not skipped. A
  separate class, against 3a only, is `3A_HEADER_LAX`: 3a yields pairs under an inner identifier other than
  `0x04`; webpki and revokt do not, and Firefox rejects the certificate. revokt's reading is equivalent to issuing without SCTs. For a key outside the filter's universe
  a query answers arbitrarily. That is the M1 unverified-SCT residual (§10 item 7), unchanged by revision 33,
  because every pair set revision 33 newly accepts is also produced by some well-formed list.
- **D4 strictness bound (informational)**: revokt `Parsed` while every oracle rejects; the platform
  rejects such input first.
- **D5 crash-freedom and budgets**: no exception other than `ParseFailed`; allocation ≤ budget;
  `-max_len` = `RevoktLimits.MAX_CERT_BYTES + 1` (262145), so the over-cap behaviour is asserted;
  parse steps ≤ 8·len + 1024, asserted by a step counter in the replay; `-timeout=1`.
- **D6 determinism and round trip**: `parse(b) == parse(b)`; offsets of TBS fields index `Cert.tbs` from its tag
  octet and re-slice it to the reported values, and, shifted by the TBS content's start in `b` less `Cert.tbs`'s header
  length, also re-slice `b` when the TBS header is definite; `parse(encoded_i,v)` has the same status and fields as
  `parse(b)` whenever both are `Parsed` and both are strict DER, for oracle 1 and for oracle 2 on the uber artifact and on the platform tier.
- **D7 leniency corpus**: a committed corpus of real-world oddities, each entry carrying the
  recorded outcome of every oracle version and revokt's required outcome (the SCT-list outcomes named below, which
  follow from the rule above, and every outcome stated with an entry are normative; for an entry with no stated
  outcome the corpus is the record): negative serial, serial over 20 bytes, serial with leading
  zeros, TBS/outer algorithm mismatch (NULL vs absent), `GeneralizedTime` with fractional seconds,
  `UTCTime` used for a date in 2050 or later, PrintableString/UTF8String/TeletexString/BMPString
  names, an empty subject, duplicate extension OIDs, **two SCT extensions** (empty list first,
  covered SCT second → union queries), on which Firefox rejects the certificate (`FIREFOX_SCT_STRICT`), an unknown critical extension, an SCT list whose declared
  length is longer than its content (the list fails) or shorter (the items that fit extracted), a malformed first SCT followed by valid ones (the list fails), a non-minimal length on the SCT extension's inner OCTET STRING, `81 nn` with nn < 0x80 and `84 00 00 00 nn` (required outcome: `Parsed`, the list's SCTs extracted, `producerKeyable` unaffected because the SCT extension is opaque to the profile, K1), on which Firefox rejects the certificate (`FIREFOX_SCT_STRICT`), an inner length `0x80` or `0xFF` (the list fails), an inner identifier other than `0x04` that is tag number 4 (for example `0x44`, `1F 04`; `3A_HEADER_LAX`: no pairs), a constructed inner OCTET STRING (the list fails), a non-zero SCT version (extracted), a truncated last SCT (the items before it extracted), trailing bytes after the inner OCTET STRING (on which Firefox rejects the certificate), after the declared list region and inside an SCT after its signature (ignored), an SCT hidden in ignored bytes (never extracted), a zero-length signature (extracted),
  an inner identifier that is not tag number 4, such as `0x30` (the list fails in revokt and 3a alike, not `3A_HEADER_LAX`),
  the trailing-element cases of the §9.2 rule (bytes after `[3]`; an element between `subjectPublicKeyInfo` and `[3]`,
  dropping the extensions; `[2]` before `[1]` and `[1]` twice, dropping them; constructed `[1]`/`[2]`; a primitive
  `[3]`, ignored; an element with tag number 3 in another class or form holding an Extensions SEQUENCE (`03`, `23`,
  `43`, `63`, `C3`, `E3`), ignored, `Parsed` and outside the profile (K2), `3A_TBS_LAX`; a stop element with a
  multi-octet identifier (`9f 03` or `bf 03` holding the Extensions SEQUENCE; `9f 01 01 00`, `bf 02 01 00`, or `9f 1f`
  and 31 octets, before `[3]`), `STRUCTURE`, which JDK 17 and later reject; two `[3]`, the second ignored;
  bytes after the Extensions SEQUENCE inside `[3]` and after `extnValue`, ignored; anything after the INTEGER
  inside `[0]`, `STRUCTURE`, with the flattening case whose producer SPKI differs; a zero-length primitive `[3]`
  (`83 00`), `Parsed` and outside the profile; a constructed `[1]` then `[3]` carrying a non-minimal length, `Parsed`
  and outside the profile (K1, and K2), a D8-gap entry because ct-go never visits `[3]` there and keys it), the
  more-lenient-than-JDK cases (a v1 or v2 certificate carrying elements its version does not allow; unique-id content
  that is not BIT STRING content), times with an offset (on a `UTCTime`, a `CONSCRYPT_TIME_OFFSET` record against oracle
  2; on a `GeneralizedTime`, oracle 2 rejects), without seconds and with a day past the month's end
  (2026-02-31, rolling over to 2026-03-03), a 64 KB extension, BER indefinite lengths, non-minimal definite lengths, and
  a `Certificate` with trailing bytes; the envelope re-encodings (a non-minimal length on the outer `signatureAlgorithm`
  or `signatureValue` header, the outer NULL parameters flipped, a non-zero unused-bits octet on an RSA
  `signatureValue`, an indefinite outer `signatureAlgorithm`, an OID header `06 81 08` or a NULL as `05 81 00` inside
  it, a `tbsCertificate` header with a long-form length carrying leading zero octets or an indefinite length, an
  indefinite TBS with an indefinite Validity, subject RDN chain, `[0]`, or `[3]` down to an `extnValue` as
  `04 80 … 00 00`, an outer AlgorithmIdentifier `30 80 <OID> 05 80 00 00 00 00`, an RSA `signatureValue` with
  unused-bits octet `01` and the padding bit set; required outcome for each: `Parsed`, with
  the `producerKeyable` and key bytes of the unmodified certificate and a `VERIFIED` link, since the profile reads
  `Cert.tbs`; an indefinite TBS holding a non-minimal definite child (`02 81 …`, an SPKI `30 83 00 …`), which the
  JDK accepts and fails to verify (`parse(b)` is `STRUCTURE`; oracle 1's read is `Parsed` through the platform
  canon); and on the reject side an indefinite outer AlgorithmIdentifier holding a
  non-minimal OID header (`30 80 06 81 08 … 00 00`), which the JDK rejects, and an indefinite `signatureValue`
  (`03 80 <content> 00 00`, whether or not its content reads as a chain of minimal TLVs), which JDK 17 and later
  reject; each `STRUCTURE`); and a CA-signed TBS whose extensions are followed by a trailing element with a
  multi-octet tag (`9f 01 02 05 00`), presented with a definite and with an indefinite TBS header (`Parsed`, outside
  the profile (K1, and K2 for the ignored element), the same outcome for both); and the D8-gap examples (a serial with non-minimal INTEGER
  content, a keyUsage or basicConstraints value only zcrypto accepts, a `UTCTime` without seconds; each `Parsed` and
  outside the profile).

**Issuer corpus (zero tolerance).** Every certificate in Mozilla's `intermediates` Remote Settings
collection, the CCADB all-certificate-records export (its PEMs from `AllCertificatePEMsCSVFormat` by `NotBeforeYear`,
and from crt.sh by fingerprint where that export lacks one), the CCADB `MozillaAllUnexpiredPEMs` report (the source of
the producer's program set), the JDK `cacerts` store, and Android's system
store (for 0.1 taken from the AOSP `ca-certificates` sources of the pinned images; the 0.3 instrumented tier replaces it with the device read-back through the platform `X509Certificate.getEncoded()`),
under D1 and D2 with no tolerated violation; each snapshot is recorded in revokt-corpus with its URL, its retrieval
time and the SHA-256 of the raw download. The **producer SPKI check** (revision 42) runs against the committed fixture
generation (`corpus/clubcard`: its full filter and each delta, each with its own index map, §6.2, §6.3). The
producer's program set is the report's intermediates that zcrypto parses, that are not revoked, that zcrypto verifies
to a Mozilla root for serverAuth, and that certificate-transparency-go's `ParseCertificate` returns with no error,
non-fatal included, each keyed by `SHA-256(RawSubjectPublicKeyInfo)`; every index is a subset of the program set the
producer computed for that generation. Oracle 4 runs on `canon` of each certificate, as everywhere (revision 43):
on every `ct`-path input its TBS, and so the SPKI it hashes, is the TBS of the DER the producer would read (the PEM-
or store-decoded DER), since `canon` keeps the TBS content and ct-go's parse requires minimal headers; the envelope
can differ (an outer `signatureAlgorithm` other than the TBS's, which `canon` replaces and ct-go rejects on the DER),
which leaves the SPKI unchanged. revokt's `rawSpki` is taken from the DER (and from each platform's `encoded` under
D2). (1) **SPKI agreement**: for every issuer-corpus certificate oracle 4 parses through
`ct` (a superset of the program set: it also holds ct-go's non-fatal x509 errors), `SHA-256(rawSpki)` equals oracle
4's SPKI hash; a difference is a producer/revokt SPKI-byte divergence and fails, and a certificate revokt does not
parse counts as one where oracle 4's hash is an index key (elsewhere D1 and D1-dom decide). (2) **Index coverage**:
every key of each index equals oracle 4's `ct` SPKI hash of an issuer-corpus certificate whose `canon` is its DER (one
the producer could read), and so, by (1), revokt's;
for a key no snapshot covers (for example, its certificate left the report after the generation), every CA
certificate CT holds for that SPKI hash is fetched (crt.sh, by `spkisha256`, its id and retrieval time recorded in
revokt-corpus) and admitted, and a key still uncovered fails.

**Corpus record schema (one for all four kinds; committed).**
`{sha256, path, revokt: {outcome, rawSerial, spkiSha256, scts[]}, oracles: [{id, version, outcome, read?, holds?,
fields | unavailable}], class ∈ {D7_LENIENCY, D2_REENCODE_ALLOW, D3_DIVERGENCE, D1_DOM,
KEYABILITY_GAP, FUZZ_FINDING, ISSUER_CORPUS}, divergence: String? (required for D3_DIVERGENCE: `3A_HEADER_LAX`, `3A_TBS_LAX`, `CONSCRYPT_TBS` (D2: `Cert.tbs` differs from oracle 2's `getTBSCertificate()`), `CONSCRYPT_TIME_OFFSET` (D2: oracle 2 drops a `UTCTime` differential, revision 41), `CONSCRYPT_TIME_JULIAN` (D2: oracle 2 reads a pre-1582 time in the Julian calendar, revision 44), the
duplicate-extension class, or a named 3c/Firefox class), keyability: {parser, clause, zlint}? (required on every D8-gap entry whatever its class, and on every `KEYABILITY_GAP` record: `parser ∈ {ct, lax, zc}` from oracle 4, `clause` a `KeyabilityClause`, `zlint` the pinned zlint result), justification, added}`. Goldens for 3a/3b/4 are computed at admission
so the PR replay evaluates D1–D3 and D8 offline, JDK-only. A platform oracle's entry carries `holds` on an oracle-dependent record (`D1_DOM`, `D2_REENCODE_ALLOW`,
`KEYABILITY_GAP`, the `CONSCRYPT_*` divergences): whether the class holds on that version. Its `version` is the
matrix's name for it: the JDK feature release, the Conscrypt uber release, or on the platform tier the system-image
revision, with the Conscrypt APEX version recorded beside it; a JDK patch or an APEX update that changes an outcome
fails the run until the records are regenerated. Oracle 1's `read` is the SHA-256 of the bytes revokt reads
for that version where they differ from the input (`getEncoded()` drops bytes after the `Certificate`), recorded with their goldens; a matrix job that
meets a read without goldens fails as infrastructure until they are recorded, never as a violation. The release review
mechanically lists entries whose oracle version has left the matrix. The seed corpus (≥ 100 000 CT leaves of the
enrolled CAs, below; the `x509-limbo` vectors, the D7 corpus, the issuer corpus) is pinned by a committed SHA-256
manifest and a corpus-repository tag. On the platform tier each image's view of the corpus is a recording the device
must reproduce, the large corpus's in the corpus repository under that tag and manifest.

**The seed corpus's CT leaves** (revision 45) are two sets. The **log sample** reads random entries of every
CRLite-enrolled log and drops CT test traffic: the leaves whose issuer Name is one of the test issuers of Appendix A,
which log operators and monitors use to test logs and no root program trusts. The **crt.sh top-up** adds, for each key
of the fixture generation's indexes, at most 120 of the most recently issued certificates (issued in the last 400 days)
of the crt.sh CAs whose public key hashes to that key that are valid at the top-up's start and cannot issue
certificates; crt.sh holds a precertificate and its final certificate as two. Nothing crt.sh sends is trusted: a
certificate is kept only when it is one DER Certificate with nothing after it, minimal lengths in the headers checked
(the Certificate, the TBSCertificate's header, the AlgorithmIdentifier and its OID, the BIT STRING) and a v3
TBSCertificate, whose signature verifies under that key, and a TBSCertificate already kept, in either set, is not kept
again, so an attacker on the path can withhold certificates, which the recorded per-key counts show, but not add one. A
leaf counts for an index key only when the test JDK verifies its signature under the key of an issuer-corpus certificate
whose SPKI hashes to that index key and whose subject is the leaf's issuer; at least 100 000 such leaves are pinned, a
precertificate and its final certificate counting as two. The index keys are those of the fixture generation's indexes,
a stand-in for the live filters' issuers, and are taken again whenever the fixture generation changes. An index key with
no such certificate in crt.sh, or whose crt.sh query timed out, has none from the top-up, recorded per key with the
counts of certificates returned, rejected, filtered, duplicated and kept and any CA's timeout; its leaves in the log
sample still count.

**Generators.** (1) Mutational, Jazzer byte-level, seeded from the pinned seed corpus. (2)
Structure-aware: a DER grammar generator for `Certificate` mutating at TLV level (length forms, tag
classes, element reorder, duplicate and dropped elements, extension insertion, SCT-list specific
mutations, serial and SPKI variants, algorithm-identifier parameter variants). (3) Platform-accepted
bias: a mutant oracle 1 or 2 accepts enters the **secondary corpus** only if it adds revokt-parser
coverage (`-merge=1` over the accepted set) or is a D1/D2/D3 divergence; hash-keyed, capped by
entry count and bytes, stored in the corpus repository, re-seeded each run.

**Tiers and matrix.** Fuzzing runs on one pinned JDK ≥ 22 (Panama) with oracle 1 of that JDK, one Conscrypt uber
artifact and 3a/3b/3c in-process, oracle 4 out of process; one `fuzz.yml` job per generator. The **version
matrix** is a replay of the union corpus (committed, secondary, divergence): one job per JDK, each running every
Conscrypt version of the matrix, with 3a/3b/4 goldens read from the records so no matrix job needs a native oracle.
Versions are named in a committed matrix file, `gradle/oracle-matrix.properties` (JDK: 17, 21, the current LTS, the
current feature release, each at its latest patch at run time; the nightly's JDK EA release, rolled by hand; Conscrypt uber: current and previous minor,
named by their catalog keys; Android system images by revision (from 0.3), with the Conscrypt APEX version logged per
run since it is updated out of band) with the roll rule "add the new version, keep the old until its support ends",
except that the bytecode target (JDK 17) stays while it is the target. A nightly job replays the committed corpus
against the newest JDK EA and fails on any new D1 violation against the recorded baseline. A Conscrypt release newer
than the matrix's current one fails the nightly, and so blocks a release, until it is admitted like any dependency
(checksums and signing key verified) and rolled into the matrix, after which every PR replays it; no unverified
Conscrypt artifact is resolved in CI. A scheduled **producer job** (weekly, on every change to the producer,
certificate-transparency-go, zcrypto or Go pin, and before each release) builds oracle 4 at the pin and at
`mozilla/crlite` `main`, replays D8's gated direction over the union corpus with both, and runs at least 100 000 fresh
entries from CRLite-enrolled logs, precertificates included, through oracles 1 and 4 and the profile. A violation at
the pin is a P0; one only at `main` is a P0 for the next release and bumps the pin in a spec revision, since live
filters come from Mozilla's current producer. The sample's gap by clause is published with each release; a new clause,
or D8-gap entries above 10^-4 of the sample's unexpired entries (precertificates and certificates counted alike),
needs a recorded decision before the release. This per-release check on fresh entries is separate from the D8 gap's
re-decision on the pinned seed corpus (§9.2 D8), which can reopen the D8 decision itself.

**Scope limits, stated.** The oracle set is a version matrix, not a proof; platform parsers drift
and the platform Conscrypt differs per device. `Revokt.evaluate` over raw bytes is outside the
platform-accepted premise and is documented as such (§4).

**Acceptance.** 0.1 gate: zero D1, D2, D3 and D8 violations on the pinned seed corpus, `x509-limbo`, the D7 corpus and
the issuer corpus against oracles 1 (every JDK in the matrix), 2 (uber versions in the matrix), 3a/3b and 4; the
producer SPKI check green; the D8-gap baseline recorded, and zero on the real end-entity fixtures; zero
platform-accepted inputs without a raw-byte reference, outside the unparsed inputs D2's metric excludes; Kover branch
coverage of the parser package ≥ 90 % measured over the committed replay (fuzz-run coverage is reported only). 0.3
gate: the same replay on the platform Conscrypt tier (API 28, 31, 34, 36) at zero tolerance. Continuous: no open D1,
D2 or D8 finding at any release; the divergence, D1-dom and D8-gap records reviewed at each release with every entry
justified in writing.

### 9.3 The upki-backed engine and the cross-engine suite (CI only)

Moved here from the spec's §3.2 at revision 59 (#216), verbatim; references to §3.2 for the adapter mean this section.

**upki adapter (`revokt-engine-upki`, Panama, JDK 22+; CI-only until the §12 trigger).**
Verified against upki at tag v1.0.5 (crates.io: 1.0.5; the shim's `Cargo.lock` pins the git tag) `ffi.rs`, `revocation/mod.rs` and `rustls-upki` (Appendix A).
- *Name*: `"upki"`, the `engineName` of its `ENGINE_ERROR` findings.
- *Formats*: `{V3, V4}`. upki's `clubcard-crlite` dependency (`bincode` feature) decodes both version bytes (`Encoding::read` accepts 3 and 4), so Mozilla's v3 filters are read as served; the C2SP spec says v4 and the crate is laxer than the spec. The engine never transcodes.
- *Lifecycle*: `prepare` writes the files verbatim into a fresh directory's `revocation/` (upki reads
  `<cache-dir>/revocation/`), writes a TOML config whose `cache-dir` is that directory (with upki's default
  `[revocation] fetch-url`, which its config requires and the shim never uses) and calls
  `revokt_upki_config_new`, a refused config failing `prepare`; the returned `PreparedGeneration`
  owns that handle and directory and its `query` runs `revokt_upki_check` against the handle, so the
  engine probes below exercise the real native path; `PreparedGeneration.close()`, the loader's for a
  generation it never published, frees the handle with `revokt_upki_config_free` once in-flight queries on it
  leave (per-handle in-flight counter) and deletes its directory; a published one, replaced or not, stays until
  the engine's `close()`, so a run holds every generation it published. `Store::from_config` re-opens `index.bin` on
  every check, so a handle has no state to invalidate. `close()` frees every handle it still holds and
  deletes the directories, each even when another's free throws; a handle a query is still on is freed when it leaves.
  `coverageEndMillis`, each prepared generation's, is read from `index.bin` by revokt's own reader.
- *Query*: **not** the stock `upki_check_revocation`, which parses the leaf with webpki and
  resolves the issuer by byte-equal subject name and would make the verdict depend on webpki's
  profile. The adapter loads exactly one native artifact, `revokt-upki-shim` (§3 module table), a
  cdylib of ours that statically links the `upki` crate and is built by the native CI job; it
  exposes `revokt_upki_config_new/free` and `revokt_upki_check(handle, serial, serial_len,
  spki_hash[32], scts, n)` over upki's public library API, `RevocationCheckInput::new(CertSerial,
  IssuerSpkiHash, Vec<CtTimestamp>)` + `Store::check` (verified in upki 1.0.5 `revocation/mod.rs`),
  and returns ffi.rs's result codes, mapping `Store::check`'s `Result` exactly as
  `upki_check_revocation` does, so the table below is unchanged; upstreaming the check function to
  rustls/upki is attempted but not required. The shim enables upki's `capi` feature and returns
  `ffi.rs`'s own `upki_result`, errors through its `From<Error>`. upki takes no time. Panics surface as
  `UPKI_ERR_PANICKED` through `catch_unwind` in the shim; a throw from the native call is `ENGINE_ERROR`,
  and a throw of the free a query runs as the last one out of a discarded generation leaves its answer as it was; a fatal
  error of either propagates (`UpkiEngineLifecycleTest`).
- *Result mapping* (fixed; the suite asserts the table):

| upki result | `CrliteQueryResult` | Suite treatment |
|---|---|---|
| `UPKI_REVOCATION_NOT_REVOKED` / `_REVOKED` | `NOT_REVOKED` / `REVOKED` | compare, exact |
| `UPKI_REVOCATION_NOT_COVERED` | `NOT_COVERED` | compare by class (below) |
| `UPKI_ERR_REVOCATION_NO_DATA` (76; `Error::NoData`, outside the `UPKI_REVOCATION_*` range) | `NO_DATA` | compare, exact |
| `UPKI_ERR_PANICKED`, any other code (76 excepted) | `ENGINE_ERROR`, `engineName = "upki"` | failure |

(No abstain rows: with the extracted triple as input, upki parses nothing and resolves no issuer.)

**Cross-engine equivalence classes.** Through the shim the class
`{NOT_COVERED, NOT_ENROLLED, NO_SCTS}` is one value, `UPKI_REVOCATION_NOT_COVERED`: `Store::check`
applies no `cert_has_no_scts` policy (that is `rustls-upki`'s verifier), and with no SCT timestamps
no filter covers the certificate.
`REVOKED`, `NOT_REVOKED` and `NO_DATA` compare exactly; any `REVOKED`/`NOT_REVOKED` disagreement
between the two engines is a release blocker (no input is abstained). The finer split of that
class is compared against `revokt-oracle`'s `clubcard-crlite` binding instead. What an engine swap
can still change is therefore only the lookup itself and the data decoding, both pinned by this
suite. Documented, out of scope: the `rustls-upki` verifier, a different product, fails the
handshake on a malformed SCT list and on a leaf webpki cannot parse; revokt yields `NO_SCTS` when no
list parses under §9.2 (otherwise it queries the items §9.2 keeps) and `PARSE_FAILED`, both allowing in
`DEFAULT`. Generations: (i) Mozilla's v3 generations as served, both engines directly (no transcoder
in the oracle path); (ii) the v4 generations `upki.rustls.dev` serves, fetched by the oracle job; (iii) the v3
generations re-encoded as v4 by `revokt-oracle`, a bare `clubcard-crlite` `to_bytes(V4)` (upki-mirror
v1.0.5's transcoder also sorts the coverage, so the bytes may differ
from the live mirror's, while verdicts cannot), a third leg; every generation whose `index.bin` revokt did not write passes the spec's §3.2 selection-equivalence check (`C2spIndex.inconsistencies`) before it enters the suite. Lands in 0.2; published only if the §12 trigger fires, which first
needs the internal `RevocationEngine` seam published (spec §3.2).

**Engine probes.** On every generation of the suite, each engine is prepared and its `PreparedGeneration.query` is
asked a fixed set of probes; they catch an engine that answers a constant, while the oracles
above cover decoder bugs. The loader never runs them: with one shipped engine, a per-install check would compare the
clubcard port with itself. The Kotlin engine runs them in `check` on the committed generations. Every input is named,
so the probes are deterministic, never probabilistic: the absent issuer hash is `SHA-256("revokt-self-check")`,
incremented in its last byte until absent from every filter's index; a filter's inside SCT is (`logId`, `low`) of its
first non-empty coverage entry in `index.bin` order; its outside SCT is (`logId`, `high + 1` unsigned), or `low − 1`
when `high` is the maximum, and none for `[0, MAX]`; filters are iterated in `index.bin` order and index entries by
ascending issuer hash. The absent issuer hash, serial `0x01`, with each filter's inside and with its outside SCT
answers in the class `{NOT_COVERED, NOT_ENROLLED, NO_SCTS}`. The `REVOKED` probe answers exactly `REVOKED`, with a
serial `revokt-clubcard`'s reference evaluator (spec §6.2) calls `Revoked` under the inside SCT of the block's filter,
chosen first-match (one branch per generation, the first that yields): the first of the serials `0x01`..`0x1000`
(minimal DER INTEGER content, ascending) that is `Revoked` against some inverted block (`approxM == 0`: every serial;
`approxM > 0`: a non-member), else an exception-list serial of an inverted block (exceptions make `member` false, so
`false xor inverted` is `Revoked`), else the first such candidate that is a member of a non-inverted block with
`approxM > 0`. A probe with no input (no coverage entry, every candidate issuer enrolled, no block that yields) is
skipped and logged at `INFO`. The first mismatch fails the suite with the probe named.
