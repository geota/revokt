<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Chrome CRLSets (§7.5)

Normative: §7.5's Chrome CRLSet source, the `CRLSET` rule's evidence and the `CRLSET` dataset, which §7.5 points to,
so a citation of §7.5 "CRLSet" means this file. Section numbers here are the core's, and "below" means this file.
OneCRL and the bundled denylist, the other half of §7.5, are [onecrl.md](onecrl.md)'s (#507), and so is the L1/L2
path layer, [onecrl.md §4](onecrl.md#4-the-l1l2-path-layer): which certificates of which paths are checked (the
paths of a leaf outside the keyability profile too, B139), the per-path hit, the aggregation, the exhaustive re-walk,
`Finding.PathHit` and precedence. This file says what a CRLSet hit on one certificate is. Chromium is cited at the
commit Appendix A's "#508 sources" pins.

**Opt-in.** No preset and no default configuration fetches a CRLSet: a consumer opts in with
`sources { crlSet(ChromeCrlSet.FULL) }` or `crlSet(ChromeCrlSet.ANDROID_LOW_MEMORY)` (`ChromeCrlSetBuilderTest`).

```kotlin
class ChromeCrlSet private constructor(…) { class Builder { fun updateUrl(url: String): Builder /* default https://clients2.google.com/service/update2/crx, §4's R source-URL rule */; fun allowedDomains(domains: Set<String>): Builder /* default google.com and gvt1.com; the CRX's host, read as MozillaRemoteSettings.allowedDomains is, with its build() checks */; fun crlSetKeySha256(hash: ByteArray): Builder /* default 75daf8cb…edb84397, below */; fun publisherKeySha256(hash: ByteArray): Builder /* default 61f7f2a6…366367cf, below */; fun userAgent(ua: String): Builder; fun sourceId(id: String): Builder /* default "chrome-crlset" */; fun build(): ChromeCrlSet }; companion object { @JvmField val FULL: ChromeCrlSet; @JvmField val ANDROID_LOW_MEMORY: ChromeCrlSet }; fun newBuilder(): Builder }   // jvmMain beside MozillaRemoteSettings, a configuration input with no public getters; FULL and ANDROID_LOW_MEMORY differ only in the cohort, which newBuilder() keeps
```

**The cohort.** Google's update server serves one CRLSet `Sequence` in two cohorts: `FULL` asks for the "Auto full"
cohort with `tag=force_full`, and `ANDROID_LOW_MEMORY` sends no tag and gets "Auto androidlowmem" (Appendix A: on
2026-12-06 both were `Sequence` 10968 with the same 177 `BlockedSPKIs` and 9 `BlockedInterceptionSPKIs`, the full one
9,632,848 bytes with 514,190 serials under 437 parents, the low-memory one 38,525 bytes with 1,087 serials under
210). Recommended: `FULL` for backends, `ANDROID_LOW_MEMORY` for Android apps, as for the CRLite channel (§7.2). The
cohort takes the channel's place in the store's keys (`crlset/full/`, `crlset/android-low-memory/`), so changing it
starts the dataset afresh (`CrlSetStoreTest` "a cohort change neither reads nor floors on the other cohort's state").

**The update check.** Each sync of the source first sends `GET <updateUrl>?response=redirect&x=<x>`, with
`&tag=force_full` for `FULL`, where `<x>` is the form-encoded `id=hfnkpimlhhgieaddgfemjhofmfblmnib&v=<version>&uc&acceptformat=crx3`:
the id is the CRLSet component's, the first 16 bytes of `crlSetKeySha256` in Chromium's `a`–`p` alphabet, and
`<version>` is the live generation's manifest `version` (below), empty while no generation is loaded
(`CrlSetSyncTest` "the update check names the component, the live version and the cohort"). The answer is read as
data; the fetcher still follows no redirect (§4 `HttpFetcher`):
- `204` is "no update": `UNCHANGED` beside a live generation, and `FAILED` with `UPDATE_CHECK` when the check sent an
  empty version (`CrlSetSyncTest` "a 204 is UNCHANGED beside a live generation and FAILED without one");
- `302` with exactly one `Location`, read by the x5u URL grammar ([x5u-chain.md](x5u-chain.md)) with no query or
  fragment and a host `allowedDomains` allows, names the CRX, which the sync fetches next (`CrlSetSyncTest` "a
  Location outside allowedDomains, with a query, http or a port other than 443 is FAILED with UPDATE_CHECK and fetches nothing");
- any other status, a failed fetch included, is `FAILED` with `UPDATE_CHECK`.

The CRX fetch takes `MAX_CRX_BYTES` (32 MiB, a `RevoktLimits` cap the builder raises with `limits { maxCrxBytes }`,
Java `maxCrxBytes(…)`; §5.1 limits table) as its `maxBodyBytes`; a status
other than 200, a failed fetch or a body over the cap is `FAILED` with `CRX_FETCH`. §7.1's transport rules apply to
both requests as to Remote Settings: `User-Agent`, gzip, and `Backoff` and `Retry-After` honoured up to `MAX_BACKOFF`
(`CrlSetSyncTest` "a Retry-After on the update check is honoured as on Remote Settings"). The source syncs on §5.1's
schedule beside the others, with its own entry, keyed by `sourceId`, in `updater.json`'s per-source map (B168): each
sync step syncs Remote Settings (or, with none, `sync()`'s seed re-check), then the CRLSet, which keeps its own backoff
(under it alone `SKIPPED` with `BACKOFF`), `consecutiveFailures` and count of unresolved store re-reads (15 min doubled
to 6 h; a fatal one rethrown after scheduling). The one `SyncResult` takes the first `FAILED`, else `SKIPPED`, else
`INSTALLED` result's `sourceId`, `dataset`, `httpStatus` and `cause` as it has them, nulls included, else the first
`UNCHANGED` with the last response's status; `installed` holds both, and the next sync is the earlier time. The
due-time gate reads only the sources that sync (a CRLite channel alone is none), the CRLSet held due while its store
step served no `live` generation or after a `resetStoredData()`, until a sync of it succeeds; `signedSourceFailing` stays
Remote Settings'. A CRLSet without Remote Settings polls alone. `close()`'s signal, which the loader's interrupt cannot
lose, admits no CRLSet request after it, and a CRLSet install cancelled before its commit point (the last check of the
signal, just before the publish) writes, publishes and flips nothing more, keeping a CRX it staged for reuse or prune;
one admitted there finishes, even if the signal comes after
(`CrliteRuntimeCrlSetTest`, `CrliteRuntimeCrlSetCancelTest`, `RevoktPollTest`). With the
defaults the fetcher contacts `clients2.google.com` and CRX hosts under `google.com` and `gvt1.com`, today
`dl.google.com`, `www.google.com` and `edgedl.me.gvt1.com` (the NSC and egress allowlist; Appendix A).

**CRX3 verification**, as Chromium's `crx_file::Verify` with `CRX3_WITH_PUBLISHER_PROOF` and the CRLSet key as the
required key, which is how the component updater installs the CRLSet component, with three stricter bounds
(`Crx3VerifierTest`, one case per clause):
- the file is `Cr24`, the little-endian version 3 and the little-endian header length N, then N header bytes and the
  archive; a header length over 64 KiB, a short file, `CrOD` (a differential CRX) or any other magic or version is
  `CRX_INVALID`;
- the header bytes holding any of the ZIP tokens `PK\x05\x06`, `PK\x06\x07` or `PK\x06\x06` are `CRX_INVALID`;
- the header is a protobuf `CrxFileHeader` (`components/crx_file/crx3.proto`): `sha256_with_rsa` (field 2) and
  `sha256_with_ecdsa` (field 3) repeated `AsymmetricKeyProof`s of a `public_key` SPKI (1) and a `signature` (2), and
  `signed_header_data` (10000), the bytes of a `SignedData` whose `crx_id` (1) must equal the first 16 bytes of
  `crlSetKeySha256`; other fields are skipped as protobuf skips unknown fields, a field that is not repeated keeps
  its last value when given twice, and a message that does not parse is `CRX_INVALID`; at most 8 proofs in all;
- every proof verifies over `"CRX3 SignedData\x00"`, the little-endian length of `signed_header_data`, its bytes and
  the archive: a field-2 proof under an RSA key as `sha256WithRSAEncryption` (PKCS #1 v1.5), a field-3 proof under an
  EC key as `ecdsa-with-SHA256` (a DER `ECDSA-Sig-Value`), through §3's `SignatureVerifier`; a proof whose key is of
  the other kind or does not parse, or any answer but `VERIFIED`, is `CRX_INVALID`;
- among the proofs are one whose key's SHA-256 (over the SPKI as carried) is `crlSetKeySha256` and one whose key's is
  `publisherKeySha256`, else `CRX_INVALID`.

The pins: the CRLSet key, `75daf8cb77684033654c97e5c51bcd817b1eeb112ce1a4338cf5725eedb84397`
(Chromium's `kCrlSetPublicKeySHA256`, RSA-2048), and Google's CRX3 publisher key "ecdsa_2017_public",
`61f7f2a6bfcf74cd0bc1fe2497cc9b04254c658f79f2145392867ea8366367cf` (Chromium's `kPublisherKeyHash`, P-256); Chromium's
test publisher key is never accepted. Both production CRX files of 2026-12-06 carry three proofs, all verifying: the
CRLSet key, the publisher key and a third RSA-2048 key (Appendix A).

**The archive** is read from the bytes after the header only, as a zip under [seed-archive.md](seed-archive.md)'s "The
zip the loader reads", its offsets counted from the archive's first byte, with no entry cap beyond that of its 1 MiB
central directory, and each entry read inflated under `MAX_CRX_BYTES`; seed-archive.md's entry-name rules do not apply.
Both production archives of 2026-12-06 pass every clause (references.md, "#520 sources"; B148). It must hold exactly one entry named `crl-set` and exactly one named `manifest.json`, compared byte
for byte; every other entry (`LICENSE` and `_metadata/` today) is signed and left unread. `manifest.json` is a JSON
object (§7.1's JSON rules) whose `version` is a string of one to four dot-separated decimal components, each 0 to
4294967295 with no leading zero but `0` itself; the rest of the manifest is not read. Anything else is
`CRLSET_MALFORMED` (`CrlSetArchiveTest`).

**The `crl-set` file**, read as Chromium's `CRLSet::Parse` reads it except where this paragraph says stricter
(`CrlSetParseTest`, one case per clause):
- a little-endian `uint16` header length, then that many bytes of header, a JSON object under §7.1's JSON rules
  (duplicate keys refused, and no trailing comma, which Chromium accepts);
- `ContentType` is the string `"CRLSet"`, `Version` the integer 0 and `Sequence` an integer from 0 to 2^31 − 1
  (Chromium casts a negative `Sequence` to `uint32`); `NotAfter` is required, an integer from 0 to 2^53 − 1 seconds
  since the Unix epoch (Chromium accepts its absence as "never expires", and a fraction, which it truncates);
- `BlockedSPKIs`, `KnownInterceptionSPKIs` and `BlockedInterceptionSPKIs` are each absent, `null` or an array of
  strings, and `LimitedSubjects` is absent, `null` or an object whose every value is such an array; each string, and
  each `LimitedSubjects` key, is RFC 4648 base64 with padding of exactly 32 bytes, its last character's unused bits
  zero (B158; Chromium ignores them); any other value is refused, where
  Chromium reads a member of another type as absent (production carries `"KnownInterceptionSPKIs": null`); other
  members (`DeltaFrom` and `NumParents` today) are not read, as Chromium reads neither;
- the rest of the file is records until it ends: a 32-byte parent SPKI SHA-256, a little-endian `uint32` count of at
  most 2^25, and that many serials, each a length byte and that many bytes; a record that does not fit is refused, and
  so is a parent that appears twice, whose earlier serials Chromium silently drops;
- `BlockedInterceptionSPKIs` joins the blocked SPKIs, as Chromium adds it to both lists.

A file that breaks a clause is `CRLSET_MALFORMED`, and nothing is installed.

**Install, rollback and the store.** The `Sequence` orders CRLSets as the signed `<ts>` orders Remote Settings
generations (§7.1): it is the watermark, persisted per dataset and cohort, and while a generation is live the floor is
the higher of the watermark and the live `Sequence`. A verified CRLSet whose `Sequence` is above the floor installs;
one equal to the live `Sequence` is `UNCHANGED`, whatever its bytes; one below the floor is `SKIPPED` with
`ROLLBACK_REFUSED`, decided after the CRX is verified, since the `Sequence` is inside it. With no generation loaded
the watermark is not read and a verified CRLSet installs, as §7.1 states for Remote Settings (`CrlSetSyncTest`
"sequence 100 live: 99 is ROLLBACK_REFUSED, 100 is UNCHANGED, 101 installs"). The generation file is the verified CRX
as fetched, under `crlset/<cohort>/` with store.md's layout, install order, Load, prune and crash recovery; Load
verifies the CRX and parses the `crl-set` again, a file over `MAX_CRX_BYTES` or one that fails either being a failed
load in the recovery chain (`CrlSetStoreTest`). `DataState.generationId` is the decimal `Sequence`. There is no
CRLSet seed.

**A CRLSet hit on one certificate.** The L1/L2 layer ([onecrl.md §4](onecrl.md#4-the-l1l2-path-layer)) consults a
loaded CRLSet generation for each certificate it checks, and a certificate is a hit when one of these holds
(`CrlSetEvaluateTest`, one case per clause):
- the SHA-256 of its SPKI TLV is a blocked SPKI;
- the SHA-256 of its subject Name TLV, as encoded, is a `LimitedSubjects` key whose list lacks the SHA-256 of its SPKI;
- it is not the terminal, and its serial is listed under the parent that is the SHA-256 of the SPKI of the next
  certificate toward the terminal on that path. The serial is the INTEGER's content bytes as encoded; a serial whose
  first byte has its high bit set is never listed, and leading `00` bytes are removed down to one byte before the
  comparison, which is byte for byte. When no path was found (onecrl.md §4 "With no path") no next certificate is known,
  so the serial counts when it is listed under the key of any other presented certificate, or of any anchor in the
  snapshot, that verifies the certificate's signature, or that is its named issuer where the verifier cannot decide
  (`NoPathLayerTest`, fixture (np3)). A serial is unique within its issuer only: this file lists serials such as `01` and `02` under public roots,
  which a private CA's certificates also carry (`NoPathEvidenceTest`).

A hit's `Finding.PathHit` has `rule` and `dataset` `CRLSET` and `recordId` `"BlockedSPKIs"`, `"LimitedSubjects"` or
`"serials"`, the part of the file that matched (its other fields are the layer's). The first two clauses apply to the
terminal whatever its `TerminalKind`, so a blocked anchor key is a hit (`CrlSetEvaluateTest` "a blocked root SPKI is
a hit on the terminal").

**Expiry, freshness and `NO_DATA`.** `Freshness.NOT_AFTER`: a CRLSet generation's `sourceTimestampMillis` is its
`NotAfter` in milliseconds, so `ageMillis` is 0 until `NotAfter` and the time past it after. The presets' staleness
map does not hold `CRLSET` (§4: a new `Dataset` never joins a preset's map within a major), so `DataState.stale` is
false for it and `STALE` never fires; `staleness(Dataset.CRLSET, Staleness.ofMillis(0, null))` makes `stale` exactly
Chromium's `IsExpired()` (the local clock past `NotAfter`), and a `fireStaleAfter` makes `STALE` fire that long
after it. An expired CRLSet still fires `CRLSET`: Chromium keeps the newest parsed CRLSet whatever its
`NotAfter`, and expiry ends only its leaf `GOOD` answer, which revokt has no use for (`CrlSetEvaluateTest` "an
expired CRLSet still fires CRLSET"). Neither preset requires `CRLSET`; a consumer may, and then
`NO_DATA` fires for it under §8's data rules until the first install, and, since there is no CRLSet seed, V
`NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` applies whenever `NO_DATA` rejects (`CrlSetEvaluateTest` "a required CRLSET
with no generation is NO_DATA once not pending"). Chromium verifies with its built-in CRLSet (`Sequence` 0, holding
only its compiled-in lists) until the component has loaded, and never refuses a connection for want of one.

**Not taken from Chrome.** The known-interception SPKIs (`KnownInterceptionSPKIs`, and `BlockedInterceptionSPKIs`
beyond its blocking) are parsed and checked but fire no rule and make no finding: in Chrome they only label a
verification for the interstitial. Chromium's compiled-in `kSPKIBlockList` and `kKnownInterceptionList`, which its
`Parse` appends to every CRLSet, are not part of `CRLSET`: they ship in Chrome's binary, not in the signed component; `kSPKIBlockList` is in the bundled
denylist instead ([onecrl.md §3](onecrl.md#3-the-bundled-denylist)), so a key on it is a `DENYLIST` hit.
The component updater's `update2/json` endpoint, whose responses Chromium describes as always signed
(`component_updater_url_constants.cc`), is not used: the update check above is the GET form of Google's update protocol, and integrity rests on the CRX proofs and the `Sequence` floor
(`CrlSetSyncTest` "a swapped Location to an older signed CRX is ROLLBACK_REFUSED").

**Sync failures** (§4 `SyncStopReason`, `FAILED` codes joining the enum with this source): `UPDATE_CHECK` (the update
check failed or answered neither a `204` nor a usable `302`), `CRX_FETCH` (the CRX fetch failed), `CRX_INVALID` (a
CRX3 clause above) and `CRLSET_MALFORMED` (the archive, the manifest or the `crl-set` file). Each is a feed failure
that advances nothing, with §7.1's backoff; `STORE_FAILED` and `INTERNAL_ERROR` keep their §4 meaning
(`CrlSetSyncTest` "each failure code advances consecutiveFailures and installs nothing").
