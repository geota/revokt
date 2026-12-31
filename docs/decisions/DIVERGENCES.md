# revokt divergences from reference implementations

A running log of every known place where revokt behaves differently from a reference implementation, and why.
The point is to re-evaluate each one as revokt and the references change. Moved here from the maintainer's working
notes on 2026-11-16 (#217); decisions are in [DECISIONS.md](DECISIONS.md).

**Updating it:**
- Add a row whenever a review, an audit or a decision finds a difference.
- Never delete a row; when a difference is removed, set its status to `aligned` and say in which commit.
- When a reference version is bumped (for example the upki pin in `gradle/oracle-matrix.properties`), re-check every
  `open` and `kept` row against the new version.

**References, with the version each row was checked at:**
- **upki:** rustls/upki v1.0.5 (95900f2), revokt's second engine. It builds paths with rustls-webpki
  0.103.17 (`Cargo.toml:32`; the only webpki in its Cargo.lock) and reads PEM with rustls-pki-types 1.16.0. The rows
  were re-checked against these on 2026-12-30 (#240), v1.0.1 (9821cce, webpki 0.104.0-alpha.7) before; the log entry of
  that day says what changed. A line cited "at `9821cce`" is v1.0.1's. upki has no content-signature, x5u or
  chain-walker code of its own, and webpki builds its paths.
- **Firefox:** mozilla-central, as fetched on the date in the row. `ContentSignatureVerifier.cpp`,
  `AppTrustDomain.cpp`, `nsSecurityHeaderParser.cpp`, `RemoteSettings.worker.mjs`, `RemoteSettingsClient.sys.mjs`,
  and for x5u `ReadChainIntoCertList`. Rows that say "cac25a6" were checked at that commit.
- **Signer:** Mozilla Remote Settings, `kinto_remote_settings/signer/serializer.py`. It defines the bytes that get
  signed.
- **NSS:** `dsautil.c` (ECDSA raw to DER).
- **canonical_json:** the crate, `=0.7.0` (the #97 oracle).
- **JDK:** the platform TLS stack revokt runs on (JDK 17/21/25/27, SunEC, Conscrypt 2.9/2.10).

**Columns:**
- **Dir:** `stricter`, `looser` or `different`, from revokt's side.
- **Status:**
  - `kept`: deliberate, with a justification;
  - `open`: undecided, or a fix is pending;
  - `aligned`: removed; the row is kept for history.
- **Decided by:** maintainer (date), reviewer, or spec (§, revision).
- **Code refs:** `file:line` at the commit named; lines drift, so re-check them against main.

**Verified vs inferred.** Every row says how the reference behaviour was established: `src` (source read, file and
line), `probe` (run against the real implementation) or `memory` (not checked; treat it as a lead, not a fact).

---

## 1. x5u PEM reader

Code: `revokt-engine/src/commonMain/kotlin/dev/revokt/engine/parse/X5uPem.kt` (PR #164, e92566f). Reference:
rustls-pki-types 1.16.0 `pem.rs` and `base64.rs` (the probe ran at 1.15.1, whose decoder is the same), src and a probe through a scratch Rust harness. Firefox
`ReadChainIntoCertList` at cac25a6, src.

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| P1 | The 64 KiB cap (`MAX_X5U_BYTES`) is checked before any split or decode (`X5uPem.kt:71`) | rustls-pki-types: 256 MiB per section | stricter | Bounds memory on an unsigned download | spec §6.5 caps table, `MAX_X5U_BYTES` | kept |
| P2 | Inside a block, padding must be canonical and leftover bits zero | rustls-pki-types accepts missing padding and drops leftover bits; Firefox accepts unpadded base64 | stricter | None for security: every certificate is path-validated to the pinned root | maintainer 2026-11-06: **match fully** | aligned (#165, a10583e) |
| P3 | Skips malformed BEGIN lines, text after BEGIN, and an unterminated other-label block at the end of the body | rustls-pki-types treats all three as errors | looser | Accidental (follow-up nit in the #164 review) | maintainer 2026-11-06: match fully | aligned (#165, a10583e) |
| P4 | Rejects `-----BEGIN CERTIFICATE--- --` | rustls-pki-types accepts it | stricter | Accidental | maintainer 2026-11-06: match fully | aligned (#165, a10583e) |
| P5 | A nested BEGIN inside a block is a BASE64 failure | rustls-pki-types concatenates the two blocks | stricter | Arguably safer; under "match fully" it would become rustls's behaviour | maintainer 2026-11-06: match fully | aligned (#165, a10583e) |
| P6 | Reads every CERTIFICATE block | upki's mirror calls `from_pem_slice`, which takes the first block only | different | upki reads one certificate per CSV row; an x5u file is a whole chain. Firefox reads every block | issue #106 | kept |
| P7 | Firefox: exact boundary lines, no whitespace inside the base64 | revokt follows rustls-pki-types (spaces after BEGIN, END matched by prefix, whitespace skipped) | looser than Firefox | The maintainer chose upki's library as the reference over Firefox | maintainer 2026-11-06 | kept |
| P8 | Text, blank lines and other labels outside blocks are skipped; LF, CR and CRLF line endings; any line length | Same in rustls-pki-types and Firefox | none | Aligned in #164 (it was strict at 8fe2433) | maintainer 2026-11-06 | aligned (e92566f) |

## 2. Certificate extension readers

Code: `revokt-engine/src/commonMain/kotlin/dev/revokt/engine/parse/ExtensionValues.kt` (PR #164, e92566f). Reference:
rustls-webpki 0.103.17, src (re-read 2026-12-30 for #240); the
JDK, by probe.

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| E1 | Checks keyUsage keyCertSign on the x5u chain | webpki never reads keyCertSign; it reads keyUsage only for CRL signing | stricter | Required by spec | spec §7.1 | kept |
| E2 | A non-minimal OID spelling in an extension is MALFORMED (fails closed) | webpki treats it as an unknown extension, an error only if critical | stricter | Stops a respelled OID from hiding basicConstraints or keyUsage | #164 review | kept |
| E3 | pathLen is accepted up to 2^31−1 by the parser; the x5u chain fails one above 127 (§7.1) | webpki accepts 0 to 255 only (`u8::from_der`, `verify_cert.rs:450-451`) | looser | RFC 5280 allows the full range, and the 0.1 K8 grammar did too | #164 review | kept |
| E4 | `dnsNames` returns raw IA5 strings | webpki's `valid_dns_names` drops non-DNS-syntax entries (NUL, space, empty) | looser | None yet; it doesn't matter for #126's exact match | — | open: #120 (filter like webpki, or document it) |
| E5 | keyUsage BIT STRING with untrimmed trailing zero bits is accepted (`03 02 00 04`) | webpki, the JDK and Go accept it; mozilla::pkix not checked (memory) | none known | Matches the references | #164 review | kept |
| E6 | K8 (the CRLite leaf keyability grammar) reads non-minimal lengths leniently (`strict = false`) | webpki rejects them everywhere (`der.rs:166-190`) | looser | §9.2 parser contract: on the CRLite leaf, revokt must be at least as lenient as the platform TLS stacks. The x5u reads are strict | spec §9.2 | kept |
| E7 | BIT STRING with non-zero padding bits (`03 01 05`) is MALFORMED | The JDK reads a value; Go and webpki reject it | stricter than the JDK | DER X.690 §11.2.1 | #164 review | kept |
| E8 | BOOLEAN `cA = 0x01` is MALFORMED | The JDK reads TRUE; webpki requires `00`/`FF` (`der.rs:446-462`) | stricter than the JDK | DER; matches webpki | #164 review | kept |
| E9 | The TLS-side parser reads any non-zero critical octet as TRUE (`CertificateParser.kt:389`); the x5u chain requires `00`/`FF` (`X5uDer.kt`, `criticalIsDer`), and so does K8 for its extensions | webpki requires `00`/`FF` for the flag too: `Extension::from_der` reads it with `bool::from_der` (`x509.rs:37`, `der.rs:446-462`), now checked | looser on the TLS parser only | §9.2: the CRLite leaf parser is at least as lenient as the platform TLS stacks; the x5u chain matches since #170 | spec §9.2, §7.1 | kept (TLS parser); aligned on the x5u chain (#170) |
| E10 | GeneralName identifier octets: exactly `a0 81 82 a3 a4 a5 86 87 88` | webpki, the same (`subject_name/mod.rs:290-311`) | none | Aligned in #164 | #164 review | aligned (e92566f) |
| E11 | Duplicate extension → DUPLICATE (FAILED for #126) | webpki rejects duplicates of the extensions it tracks (`set_extension_once`, `x509.rs:49-62`); the JDK rejects them at parse | none | — | #164 review | kept; #126 also rejects a duplicate of any OID |

## 3. Content signature

Code: `revokt-engine/src/commonMain/kotlin/dev/revokt/engine/verify/ContentSignature.kt` and `RawSignature.kt`
(#163, merged 8f4e442). References: Firefox and NSS sources fetched 2026-11-06, the signer's `serializer.py`.
upki has no equivalent.

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| C1 | An entry is tried when its `mode` is absent, `null` or `p384ecdsa`; any other value is skipped, `""` and non-strings included | Firefox: `mode && mode !== "p384ecdsa"` skips a truthy other mode and tries a falsy one (`RemoteSettingsClient.sys.mjs:1103`) | stricter (a falsy non-absent mode only) | revokt verifies P-384 only, so an unknown mode gains nothing; requiring `mode` had no security reason (the algorithm is never derived from it) | maintainer 2026-11-06 (keep §7.1); reversed by the lead on #223 under the audit (A-1) | aligned for an absent mode (24f2656); kept for `""` and non-strings |
| C2 | Signature text is base64url without padding only | Firefox's header parser rejects `=` and `/` but accepts `+` | stricter | Mozilla emits base64url | #163 builder, src | kept |
| C3 | Raw signature: a non-empty even length ≤ 132 bytes | Firefox and NSS: any non-zero even length, no maximum | stricter (the cap) | 132 is P-521's size; the cap bounds work | #163 | kept |
| C4 | Unused tail bits of the base64 are not checked, so several texts give one signature | Firefox decoder (not compared) | — | Harmless: the signature text is never an identity or a cache key (KDoc rule) | #163 review | kept |
| C5 | Record ids sort by Unicode code point | The signer sorts by code point (Python `sorted`); Firefox JS compares UTF-16 units | differs from Firefox | The signer defines the signed bytes. Kinto ids are ASCII (memory, not checked) | #163 review | kept |
| C6 | Tombstone = Python-truthy `deleted` | The signer is the same; Firefox JS also treats `[]` and `{}` as deleted | differs from Firefox | The signer defines the signed bytes | #163, maintainer parity | kept |
| C7 | No leaf curve check (P-256/384/521) | Firefox: the same (`CheckECDSACurveIsAcceptable`) | none | Firefox parity | maintainer 2026-11-06 | aligned (87e294b) |
| C8 | High-s ECDSA accepted | NSS and SunEC accept it; real Mozilla data has s > n/2 | none | Rejecting it would reject Mozilla's own data | #163 review, probe on ct-logs | kept |
| C9 | Reads `metadata.signatures[]`, as Firefox does; `metadata.signature` is no longer read | Firefox reads `metadata.signatures` (an array); real changesets carry both | none | — | maintainer 2026-11-13 (rev56) | aligned (#198) |
| C10 | signatures[]: the first 4 entries tried in array order and the rest never read, an already-fetched x5u is reused and a failed one is not retried, and when none verifies the last error is reported | Firefox tries every entry and throws the first error (`RemoteSettingsClient.sys.mjs:1100-1132`) | stricter, bounded | A hostile changeset cannot force unbounded x5u fetches and chain validations; ignoring the rest, rather than failing on a fifth entry, keeps a client working if Mozilla ever publishes more | lead under the maintainer's signatures[] decision, 2026-11-13 (#188, #191); the 2026-11-16 design audit (A-1) | kept, the fifth entry no longer fails (1a08929, #223) |

## 4. Canonical JSON

Code: `revokt-engine/src/commonMain/kotlin/dev/revokt/engine/json/` (#97). Reference: `canonical_json` 0.7.0, src
and a 200k-input differential.

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| J1 | A duplicate object key is `DUPLICATE_KEY` (rejected) | `canonical_json` accepts it (4 of 4,198 vectors; all 7,295 differences in the 200k differential) | stricter | Two documents with the same bytes could mean different things; fails closed | #97 review | kept |

## 5. CRLite engine (filters, index, query, issuer, SCTs, fetch)

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| Q1 | A filter decodes by its own prefix, whatever the declared format | upki, the same | none | An extra rule was removed in #95 to match upki | #95 review | aligned (de48c02) |
| Q2 | `coverageEndMillis` for an open-ended `u64::MAX` window is clamped to `Long.MAX_VALUE` | upki uses u64 natively | different (representation) | Kotlin `Long` is signed | #95 review | kept |

### From the upki audit (2026-11-06)

**Scope and sources:**
- revokt: main at 45de107, spec revision 51.
- upki: v1.0.5 (95900f2), with clubcard 0.3.4, clubcard-crlite 0.6.2, rustls-webpki 0.103.17 (upki's lockfile) and bincode 1.3.3. Its fetcher is now `upki/src/fetch.rs` and its manifest `upki/src/data.rs`; a `fetch.rs` or `mod.rs` line in a row marked "moot" is v1.0.1's.
- C2SP `upki-revocation.md` at 7e6ded4.
- The live mirror `upki.rustls.dev`, read 2026-11-06.
- Everything below is src (code read) unless it says otherwise. The auditor ran nothing from upki.

**Short forms used in the code refs:**
- `BincodeV3.kt`, `Codec.kt`, `CrliteQuery.kt`: under `revokt-clubcard/src/commonMain/kotlin/dev/revokt/clubcard/`.
- Every other `.kt` file: under `revokt-engine/src/commonMain/kotlin/dev/revokt/`.
- `index.rs`, `fetch.rs`, `mod.rs`: `upki/src/revocation/`.

**Already covered by the recorded differential,** so not listed:
- the per-filter results (5,719 goldens, v3 and v4);
- the v3/v4 transcode check;
- the index.bin writer (byte-identical) and reader.

**Not covered:**
- upki's `Index::check`, i.e. filter selection and aggregation;
- upki's error mapping (the shim is a skeleton);
- oracle 3c (webpki's view of the SCTs);
- generations with more than one filter;
- fetching and the manifest.

| # | Area | revokt | upki | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| Q3 | v3 filter caps | Rejects approx_m/exact_m/offsets > u32, rank > 255, > 255 columns (`BincodeV3.kt:50,90-97,150`) | `usize` via serde, no caps | stricter | No real filter is near them; availability only | code KDoc only (`BincodeV3.kt:79-84`), not in the spec | open: add to the §6.3 strictness list (#160) |
| Q4 | Filter decode | Rejects rank > columns, `inverted` ∉ {0,1}, unsorted or duplicate block index, duplicate coverage log id (`Codec.kt:129,176,212`; `CrliteQuery.kt:108`) | rank > columns panics at query; `inverted` read as `!= 0` (clubcard-crlite `codec.rs:144`); duplicates overwrite | stricter | revokt is the safer side | spec §6.3 | kept |
| Q5 | Filter selection | Every filter is consulted by its own coverage (`CrliteGeneration.kt:48-64`) | Only the filters named by a matching index.bin entry (`index.rs:274-336`) | different | §3.2 selection equivalence. The loader builds every index it installs, so no install path checks one; `C2spIndex.inconsistencies` remains as the tests' oracle against upki's selection | spec §3.2 | kept (#218 cut the MIRROR and SYSTEM sources) |
| Q6 | Decode timing | Every filter is decoded at `prepare`, so a query can't fail on data (`CrliteGeneration.kt:78-88`) | Lazy; REVOKED vs error depends on SCT and entry order (`index.rs:284-370`) | different | Deterministic | spec §6.3 (partly) | kept |
| Q7 | index.bin magic | Only `upkiidx1` (`C2spIndex.kt:96,122`) | Also reads legacy `upkiidx0` (`index.rs:88-99,318-321`), which upki-1.0.0-beta.1 wrote (beta.2 not checked) | stricter | C2SP allows rejecting it. A system cache from an early beta is unreadable until the next `upki fetch` | not in the spec | open: document in §3.2/Appendix A (#160) |
| Q8 | index.bin validation | Rejects the whole file on: unsorted or duplicate log ids, out-of-bounds or overlapping sections, filter_idx ≥ the name count, non-zero name padding, an empty section past the end of the file, an illegal filename (`C2spIndex.kt:140-223`) | Checks the header and table fit only; the rest is checked lazily or never (`index.rs:88-155,274-370,380-392`); `upki verify` also compares the names with the manifest and decodes every filter (`index.rs:157-188`) | stricter | Fails closed | spec rev48, "C2SP index rules for every source"; the individual rules are in code only | kept |
| Q9 | index.bin size cap | 1 MiB (`C2spIndex.kt:94,114`) | None | stricter | The live index is about 63 KB (estimate) | spec §3.2 | kept |
| Q10 | Issuer choice | The issuer on the verified path (§6.1) | The stock `from_certificates` takes the first byte-equal subject, the end entity itself last (`mod.rs:128-162,301-321`); webpki's verified path uses the immediate issuer | different (from the stock API) | revokt calls upki through the shim, never the stock API | spec §3.2 | kept |
| Q11 | SCT parsing | Keeps items with any version and empty signatures, keeps the items before the first failure, and takes the union of several SCT extensions (`SctList.kt:91,100`; `CertificateParser.kt:333-335`) | webpki rejects version ≠ 0, empty signatures (`sct.rs:62-86`) and a second SCT extension (`x509.rs:49-62`); rustls-upki skips an SCT of an unsupported version since v1.0.3 (`lib.rs:108-114`) and fails the handshake on the others | looser (queries more) | The more-checking direction; the SCTs sit inside the CA-signed leaf | spec §9.2 | kept; oracle 3c not yet built |
| Q12 | **Manifest entry cap** | `MAX_MANIFEST_ENTRIES` was 32, and is 256 since rev56 (`RevoktLimits.kt`) | No cap (`fetch.rs:202-212`). **The live manifest lists 40 files (1 full + 39 deltas, 14.3 MB)** | stricter | Its premise ("about four days" of deltas, §7.2; about 8 deltas in §6.4's memory table) no longer held | maintainer 2026-11-06: 32 → 256 (rev56) | decided; moot with the MIRROR source cut (#218) |
| Q13 | **Manifest protocol** | §7.3 says only "Protocol as `upki fetch`" | `GET {base}manifest.json` with If-Modified-Since from the file's mtime, reusing it on 304 (`fetch.rs:44,64-117`). JSON: `generated_at` (u64 s), `comment` (required), `files` (alias `filters`), each `{filename, size, hash hex}` (`mod.rs:86-158`). 30 s timeout (`fetch.rs:479`); reqwest follows up to 10 redirects (checked in 0.12.28, not 0.13.0). C2SP leaves the manifest out of scope | — | Accidental gap. The pin doesn't cover it, and the live mirror runs upki main, not v1.0.1 | maintainer 2026-11-06, 2026-11-13: the grammar went into §7.3 and redirects are followed by one `RedirectingFetcher` (rev56, rev58) | decided; moot with the MIRROR source cut (#218) |
| Q14 | Mirror freshness | `Freshness.MANIFEST_LAST_MODIFIED` (`Freshness.kt:15`) is never defined | `generated_at` is when the mirror job ran (every 6 h by cron), not how old Mozilla's data is | — | Accidental. ageMillis wouldn't show the data's age | maintainer 2026-11-06: the newest coverage end (rev56, §7.2) | decided; moot with the MIRROR source cut (#218) |
| Q15 | Filename validation | Validates every manifest and index filename per C2SP filename rules before it is used (`C2spIndex.kt:105`) | The manifest's only, since v1.0.2: 1 to 32 bytes, a letter or digit first, no `..`, but any Unicode letter or digit (`data.rs:96-138`); a name in `index.bin` is not checked (`index.rs:380-392`) | stricter | Defence in depth | spec §6.3 Hardening | kept |
| Q16 | Failed index rebuild | A file that can't be stored or decoded fails the sync loudly | A filter that cannot be indexed leaves the old index.bin in place, and the sync still succeeds (`fetch.rs:337-345`) | stricter | Loud vs silently stale | maintainer 2026-11-06: mirror names over 32 bytes get §6.5's derived names, with the collision check before any fetch (rev52) | decided; moot with the MIRROR source cut (#218) |
| Q17 | Hash check, body caps | Hashes before writing; per-kind body caps (§6.5) | Since v1.0.4 hashes a temporary file, size included, before it replaces the old one (v1.0.1 wrote in place first); no body cap (`fetch.rs:337-368`) | stricter | Security and availability, on upki's side | spec §6.5 | kept |
| Q18 | Oracle transcoder wording | §3.2 says the oracle "pins upki-mirror's transcoder", but the oracle does a bare `to_bytes(V4)` (`native/revokt-oracle/src/main.rs:107-111`) | upki-mirror transcodes since c2ba5e3 (2026-10-21; v1.0.5 has it) and also sorts the coverage | — | Inaccurate wording; bytes differ, verdicts can't | — | open: fix the wording (#160); sort coverage in the oracle if byte identity matters |
| Q19 | Overlapping windows (Appendix A open item) | — | `upki fetch` writes the index, one entry per (log, filter) in manifest order; `check` queries each matching filter once (`index.rs:192-263,284-370`) | none | The answer to the open item | — | open: close the item in #160 |
| Q20 | Cache path | The §4 example uses `c2spCache("/var/cache/upki")`, and the spec doesn't say whether `revocation/` is appended | Data lives in `<cache_dir>/revocation/`; the root is `/var/cache/upki` on Linux, `/Library/Caches/dev.rustls.upki` on macOS (`lib.rs:90-111,184-198`) | different | As written, the example would have found no index.bin | maintainer 2026-11-13: no helper; the caller passes the directory that holds index.bin (rev56) | decided |
| Q21 | Engine and parse errors | ENGINE_ERROR and PARSE_FAILED allow in DEFAULT (`PolicyTable.kt:56-58`) | rustls-upki fails closed on everything except NoData (`lib.rs:137-141`) | looser | A deliberate availability trade-off | ADR-0001, spec §8 | kept |
| Q22 | Stale data | STALE never fires in DEFAULT; STRICT rejects data over 30 days old (`PolicyTable.kt:75,86`) | No clock at query time (`mod.rs:96-112`) | stricter in STRICT | — | spec §8 | kept |
| Q23 | Missing filter file | n/a (immutable in-memory generations) | Immediate error, no retry (`index.rs:338-347`); C2SP SHOULD retry | — | upki-only | — | kept (no action) |
| Q24 | **Empty generation** | An index with no filters is valid (`GenerationFiles.kt:30-36`); queries answer NOT_COVERED, so NO_DATA stops firing | The same (`index.rs:496-506`) | none | Security: an empty mirror or system-cache bootstrap would turn the NO_DATA reject into an allow | maintainer 2026-11-06, 2026-11-13: refused, with `SOURCE_EMPTY` (rev56) | stricter; decided |
| Q25 | buildIndex: exactly one full filter (else refused) plus every delta of the channel, `parent` not read | upki-mirror: the channel's full, then the `parent` chain from it | different on unusual data only | Firefox parity (RemoteSecuritySettings.sys.mjs:646-659); fails closed, since an extra delta only adds revocations | maintainer 2026-11-08 | kept |

**Agreements checked (src unless noted):**
- **Query math:** key hash, `a[0] |= 1`, `s mod m`, offset shift, bounded eval, exceptions and the inverted flag. Read side by side; the golden replay also covers it.
- **Within one filter:** the first covering SCT decides.
- **Across filters:** revoked > not revoked > the rest. upki's "not enrolled" is revokt's "not covered" class. Both match C2SP step 3.
- **Coverage windows:** inclusive, compared unsigned.
- **Trailing bytes:** v4 rejects them and v3 accepts them, as bincode 1.3.3 does. The reserved byte and versions match.
- **index.bin layout:** byte-identical (golden test).
- **Query inputs:** the serial is the raw content bytes, and the key is SHA-256(spkiHash ‖ serial). revokt hashes the full SPKI TLV; webpki re-wraps it but rejects non-canonical lengths, so the hashes match for every certificate webpki accepts. The issuer is the immediate one in both.
- **SCTs:** log ids match on all 32 bytes, timestamps compare as u64, and no SCTs means "not covered" in both.
- **Policy defaults:** missing data is rejected; "not covered" and "no SCTs" are allowed. The FFI codes match `ffi.rs:148-203`.
- **Rollback:** neither protects mirror data against it (a shared weakness, already on record).
- **The live mirror:** default channel only, v4, 81 logs per filter. Every cap holds except Q12.

## 6. Chain walker and decide

There is no direct reference: upki hands path building to webpki, which builds a single path and reports a limit hit
as an error kind with no detail.

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| W1 | Stops at the first sound path at every depth, under one work budget (#226); Budget, NotFound and Found carry diagnostics (`walkerReason`, `WalkStats`) | webpki: the first path only, and a budget error with no depth (0.103.17 `verify_cert.rs:52, 783-802`); Firefox: the first issuer that verifies, and a revocation failure stops the search (`pkixbuild.cpp:211-260`) | stricter than webpki; none against Firefox | Both stop at the first path. Firefox's revocation check is on that path's issuer and a failure ends the search; webpki's `CertRevoked` is not fatal (`error.rs:363-382`, `verify_cert.rs:172-182`), so it tries the next candidate. A second terminating key for the leaf needs an unconstrained CA key holder, or a second SPKI encoding of the honest key (§10 residual 15) | maintainer 2026-11-16 (audit B-F7, A-9; #226); #291 security review | aligned with Firefox (#226) |
| W2 | No `maxDepth` diagnostic | — | — | Nothing reads it | maintainer 2026-11-06 | kept |

## 7. x5u chain (#126, merged in #170 at 0b6895c; spec revisions 54 and 55)

References: mozilla::pkix at Firefox cac25a6fa321b0051932359b84c4e2fe3caabdc5 (the model), and rustls-webpki (consulted:
0.103.15 when #126 was decided, re-read against 0.103.17, upki's own, for X14 on 2026-12-30). upki has no x5u
code.

| # | revokt | Reference | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|
| X1 | Terminal = the pinned SPKI hash only; nothing else about the root is read (no validity, CA bits, KU, EKU, TLS feature) | Firefox matches the whole root DER and checks the anchor's properties; webpki: (subject, SPKI) | looser | §7.1: the root is pinned, so its other fields cannot widen trust | spec §7.1 | kept |
| X2 | The x5u order is the path: leaf first, each link verified under the next; no reordering or depth cap (the 64 KiB cap bounds it) | Both build by issuer name in any order, with at most 6 sub-CAs; Firefox runs mozilla::pkix over the certificates after the leaf | stricter | No path search over an unsigned body: each link is verified once, so the cost is linear in the chain; Mozilla serves leaf first, and a misordered chain fails SIGNATURE | spec §6.5/§7.1; kept by the lead on #223 under the audit (A-1) | kept |
| X3 | Name chaining: raw bytes or canonicalSubject | Bytes only | looser | Each link is signature-verified under the next key, so this is not a trust boundary | spec §7.1 | kept |
| X4 | Leaf SAN: dNSNames only, each a plain DNS host name, one equal to `onecrl.content-signature.mozilla.org` with ASCII case ignored; no wildcard match; nameConstraints checked against every dNSName | Firefox: any matching dNSName, case-insensitive, wildcards; every name checked against nameConstraints | stricter (two narrowings) | A wildcard never matches: the signer name is exact, and a wildcard leaf would sign for every content-signature signer. Other name forms fail: nameConstraints are evaluated for dNSNames only (X6), so such a name could escape a CA's constraint | spec §7.1; the lead on #223 under the audit (A-1) | kept for the two narrowings; aligned for several names and case (24f2656) |
| X5 | Leaf EKU: absent passes; present must hold codeSigning and not OCSPSigning | Firefox requiredEKUIfPresent (absent passes) | none | The leaf is bound by the pinned root, the CA constraints and the signer name; requiring EKU had no security reason | spec §7.1; the lead on #223 under the audit (A-1) | aligned (24f2656) |
| X6 | nameConstraints checked against the leaf only; a directoryName subtree fails closed | Both check every descendant; Firefox evaluates directoryName | narrower/stricter | Mozilla's leaf carries only a dNSName; this avoids a brittle fail-closed on other forms | lead under "match Firefox" (#173 review) | kept |
| X7 | Any duplicate OID rejected | mozpkix: only remembered extensions | stricter | RFC 5280 MUST NOT | lead (#173 review) | kept |
| X8 | Validity checked at millisecond `at` and separately (a seed checks at `<ts>`) | Both truncate to seconds and check at Now() | stricter by <1 s | Seed loading (§6.5) | spec §6.5/§7.2 | kept |
| X9 | RSA counted in significant bits (2047 fails); no upper cap | Firefox: bytes × 8; webpki/ring cap 8192 | mixed | Unchanged policy | maintainer | kept |
| X10 | Bytes after the terminal are never parsed (an empty block loads) | Both read only what they need | same in effect | §7.1 "anything after it ignored" (#165 review) | spec §7.1 | kept |
| X11 | No revocation check of chain certificates | Firefox checks OneCRL on every link | looser | Not in §7.1 | spec | kept |
| X12 | Unread extension contents (SKI, AKI, policies, AIA) are not held to strict DER | mozpkix parses the extensions it reads | same | Firefox does not read them on this path | #170 review | kept |
| X13 | The anchor's TLS feature is not read | Firefox CheckTLSFeatures also covers the anchor | looser | The root is pinned; a TLS feature there could only add a constraint | lead (#173) | kept |
| X14 | webpki-only differences, at 0.103.17: its smaller understood set (keyUsage, subjectAltName, basicConstraints, nameConstraints, cRLDistributionPoints, extKeyUsage and the SCT list; `cert.rs:292-343`); keyUsage recorded but read only for a CRL issuer (`verify_cert.rs:163, 186`); v3 required (`cert.rs:260-274`); the outer and TBS algorithms compared as bytes (`cert.rs:90-92`). Unique IDs rejected (`cert.rs:99-102`), where mozilla::pkix and revokt skip them, as 0.104.0-alpha.7 did | — | — | revokt follows mozilla::pkix | maintainer (follow Firefox) | kept |

Now matching Firefox, so no longer differences: strict DER (mozpkix leniencies included); outer = TBS algorithm; LEAF_CA; malformed leaf BC/KU; leaf OCSPSigning; unknown critical extensions; CA EKU codeSigning; the TLS feature below the terminal; nameConstraints dNSName semantics; CheckSubjectPublicKeyInfo; pathLen ≤ 127; non-empty keyUsage; minimal serials; explicit v1; the three PSS encodings and rsaEncryption/id-ecPublicKey keys; the leaf SCT list; the reason boundary (PARSE vs EXTENSION).

Also: the ECDSA r/s range check (#174, f8410e9) matches ring and aws-lc-rs (SEC 1 §4.1.4 step 1). It is stricter than SunEC, which accepts a negative-encoded r.

## 8. Decisions since 2026-11-06 (from the 2026-11-16 design audit)

Rows the 2026-11-16 design audit (#230) found missing from this log. References: upki v1.0.5 with rustls-webpki
0.103.17 ("webpki-103"; re-read 2026-12-30, #240), and Firefox at cac25a6 ("RSC" = `RemoteSettingsClient.sys.mjs`, "RSS" =
`RemoteSecuritySettings.sys.mjs`, "NSSTD" = `NSSCertDBTrustDomain.cpp`). Every reference cell is src, read by the
audit. Rows with a follow-up issue change when that issue lands.

### Walker

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| W3 | Candidate order at every depth: store anchors, presented certificates by index, then store non-anchors | Anchors first, then presented intermediates (webpki-103 `verify_cert.rs:79-125`) | Built-in and third-party roots, then handshake certificates, third-party intermediates, preloaded (NSSTD:214-322) | none | Firefox's order, which also matches webpki | maintainer 2026-11-13 (#196 F2) | aligned |
| W4 | A candidate is related by raw name, canonical name, or SKI = AKI | Raw name bytes only (webpki-103 `verify_cert.rs:82, 126`) | Raw name bytes only; AKI and SKI ignored (`pkixbuild.cpp:154`, `pkixcheck.cpp:1023-1025`) | looser (candidate set) | The walker must reproduce the platform's path, and the JDK compares canonical names. Each link is still signature-verified | spec §5.1 | kept |
| W5 | **No unrelated loop:** a certificate that is not related is never a candidate (until #226, presented ones were tried when no related path existed, for custom delegates, #98) | none: an unrelated candidate is never tried (webpki-103 `verify_cert.rs:126-128`) | none (`pkixbuild.cpp:154-157`) | none | Removed: the PKIX fallback covers the same residue with the platform's own name matching | maintainer 2026-11-16 (audit B-F7; #226) | aligned (#226) |
| W6 | **Loop prevention:** a candidate with the raw subject and raw SPKI of a certificate on the path, the leaf included, is skipped uncharged | A candidate with the same subject and SPKI as one on the path is skipped (webpki-103 `verify_cert.rs:130-136`) | The same (`pkixbuild.cpp:162-171`) | none | Both references | maintainer 2026-11-16 (audit B-F7; #226) | aligned (#226) |
| W7 | A non-anchor issuer must have basicConstraints `cA = TRUE`, checked before its link is verified; an anchor is exempt (`walker/IssuerProfile.kt`, `walker/Reconstruct.kt`; fixture (aq)) | `EndEntityUsedAsCa` (webpki-103 `verify_cert.rs:437-469`) | `ERROR_CA_CERT_INVALID` (`pkixcheck.cpp:712-715`) | looser | Undeclared until the audit; it was the premise behind W5 | maintainer 2026-11-16 (accept the audit) | aligned (#225, #234); the anchor itself follows webpki (no basicConstraints check) |
| W8 | Budgets: depth 16, and one work budget of 256 explorations (memo hits, anchors and refused candidates included) beside the 250,000 name-constraint comparisons; exhaustion rejects (`PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`) (#226) | 6 sub-CAs, 100 signatures, 200,000 calls; exhaustion is fatal (webpki-103 `verify_cert.rs:143, 353-371, 873`) | 6 sub-CAs, 200,000 calls; exhaustion is `ERROR_UNKNOWN_ISSUER` (`pkixbuild.cpp:195-200, 324-330, 392`) | different (values) | Same failure class; the server controls the stuffing, so exhaustion must reject | spec §5.1 | kept |
| W9 | `NO_ISSUER` and `ISSUER_UNVERIFIED` share one outcome and exemption | none | Both errors are in one override category (`SSLServerCertVerification.cpp:250-266`) | different (shape) | The shared slot is right; two names for one rule are not | maintainer 2026-11-13; the 2026-11-16 design audit | open: #225 (one `NO_ISSUER` rule with a reason) |
| W10 | `EvaluationRequest` takes one platform-verified path; a mismatched leaf throws | One `VerifiedPath` (`rustls-upki/src/lib.rs:95-127`) | Revocation inside path building (`pkixbuild.cpp:237-260`) | none | It closed a fail-open | maintainer 2026-11-13 (#195) | aligned |
| W11 | `pathLenConstraint` on every non-anchor issuer, self-issued certificates counted; above 127 is not a CA (`walker/IssuerProfile.kt`) | `sub_ca_count > len` (webpki-103 `verify_cert.rs:464-465`); reads a `u8` | `subCACount > pathLenConstraint` (`pkixcheck.cpp:718`); reads 0 to 127 | none | Both references; neither applies RFC 5280's self-issued exemption | lead 2026-11-17 (#237 R3) | aligned (#237) |
| W12 | `keyCertSign` required when an issuer has keyUsage | ignored for path building (webpki-103 `verify_cert.rs:385-389`) | `CheckKeyUsage` (`pkixcheck.cpp:405 ff.`, `pkixbuild.cpp:205`) | stricter than webpki | Firefox and the JDK's `KeyChecker` enforce it | lead 2026-11-17 (#237 R4) | kept |
| W13 | An issuer's extKeyUsage must list the request's purpose; anyEKU does not count; serverAuth unless a binding says clientAuth | `KeyUsage::validate` (webpki-103 `verify_cert.rs:396, 586-616`) | `CheckExtendedKeyUsage` (`pkixcheck.cpp:816-846`) | none | Both references | lead 2026-11-17 (#237 R5) | aligned (#237) |
| W14 | nameConstraints by mozilla::pkix's rule (`pkixnames.cpp` at `cac25a6`), the anchor's included: directoryName subtrees as an RDN prefix of the subject and any subjectAltName directoryName, every excluded one refusing; rfc822Name subtrees against subjectAltName mailboxes and, without a subjectAltName, the subject's emailAddress attributes; dNSName and iPAddress subtrees also against a serverAuth leaf's CN-ID when its subjectAltName has no dNSName or iPAddress; URI and other shared forms a violation; 250,000 comparisons per walk, only between a name and a subtree of its form (webpki charges the others too, B321), one more per directoryName AVA pair (`walker/NameConstraints.kt`, `walker/PkixNames.kt`) | directoryName and URI subtrees fail closed, an rfc822Name subtree is a violation, no CN or emailAddress fallback (webpki-103 `verify_cert.rs:297-316, 368`; `subject_name/mod.rs:32-222`) | the same (`pkixbuild.cpp:173-186`; `pkixnames.cpp:327-357, 377-702, 836-977, 1405-1651`) | against Firefox, stricter only in the comparison bound, webpki's iPAddress mask check, and a subjectAltName revokt's reader refuses (empty, or a non-ASCII dNSName); against webpki, looser on directoryName and rfc822Name subtrees, stricter through the CN-ID and emailAddress fallbacks | Firefox is the main CRLite client; with webpki's rule a directoryName- or rfc822-constrained issuer gave `NO_ISSUER`, allowed unchecked under `DEFAULT` (spec §10 residual 15) | lead 2026-11-17 (#237 R1, R2, R7); maintainer 2026-11-19 (match mozilla::pkix, R4a and R4b ported) | aligned with Firefox (#261) |
| W15 | A fallback path must end at an anchor by bytes and meet W7, W11–W14 | n/a (no fallback) | n/a | stricter than the JDK | The JDK exempts self-issued certificates and the anchor's own nameConstraints, and does not read a CA's extKeyUsage | lead 2026-11-17 (#237 R6), #253's review | kept |
| W16 | The JVM PKIX fallback fetches AIA `caIssuers` when the JDK runs with `com.sun.security.enableAIAcaIssuers=true`; revokt neither sets nor clears it, and step 6 applies W7 and W11–W15 to a fetched issuer (`PkixPathBuilderFallback`) | no network fetch in path building | no AIA fetching; missing intermediates come from preloading (§7.4, M2), not re-checked against mozilla-central | looser | The delegate fetches under the same property, so the fallback reproduces what the platform accepted | spec §10 item 13; #127 | kept |
| W17 | **Read fallback (removed):** a certificate the JDK accepts whose `getEncoded()` revokt's parser rejects as `STRUCTURE` was read again as the platform canon, rebuilt from `getTBSCertificate()` and `getSignature()`. Now each certificate's `getEncoded()` is parsed once, and a failure fails it (`engine/parse/PlatformRead.kt`) | the presented bytes are parsed once; a failure fails the certificate (`end_entity.rs` 68-72, `verify_cert.rs` 112-113) | the same (`pkixbuild.cpp` 374-378, 141-146 at `cac25a6`) | none | Strict DER (#471) left the fallback only DER-clean grammar failures and non-JDK providers, which neither reference rescues | spec §9.2; #127; maintainer 2026-12-05 (#478, B113) | aligned (#478) |

### Remote Settings sync

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| S1 | The x5u URL host (after the rewrite) must be under `allowedDomains` (default `cdn.mozilla.net`, on a label boundary, exact case) | none | No host check; the URL is fetched as given (RSC:1109) | stricter | The x5u URL is unsigned: the rule keeps a compromised settings host from pointing clients at arbitrary hosts; the suffix rule no longer freezes a client on one host | spec §7.1; the 2026-11-16 design audit; the lead on #223 | kept, narrowed to a suffix rule (c473fe8) |
| S2 | The attachment base is the server root's `capabilities.attachments.base_url`, read once per sync before the first attachment fetch and never persisted, unless `attachmentBaseUrl` pins it; the value must pass the x5u URL grammar (no query) and `allowedDomains`, else `FAILED` at `ATTACHMENT` with no fallback | Configured (`upki-mirror/src/bin/mozilla-crlite.rs:75-82`) | Read from the server's capabilities and cached in a pref keyed by the server URL; no host check (`Utils.sys.mjs:335-387`) | stricter (the host rule, no persistence) | The server root response is unsigned: the rule keeps a compromised settings host from pointing clients at arbitrary hosts, while the attachment bytes are bound to the signed hashes | spec §7.1; the audit; the lead on #223 | kept, narrowed (c473fe8) |
| S3 | `Backoff` and `Retry-After` honoured on every response, capped at 24 h | none (no backoff in `fetch.rs`) | `Backoff` from `/changes` only (`remote-settings.sys.mjs:493-516`) | stricter | The cap bounds the cost | maintainer 2026-11-08 (#131 R3) | kept |
| S4 | Rollback floor: max(stored watermark, the live `<ts>`) while a generation is live, a loaded generation counted as verified; with none loaded (none stored, or each absent or malformed, never a read that threw, and no seed) the stored watermark is not read and the install sets it to its `<ts>` | No rollback check | The local data's timestamp is the floor, but the local data is verified again at the comparison, and older data is imported when that check fails or throws for any reason, an x5u it cannot fetch included (RSC:1203-1230); a local read that throws fails the sync (RSC:744-750) | stricter | revokt does not re-verify a loaded generation at each sync, so a live generation whose x5u could not be fetched now still floors; a read that threw is never read as no data | maintainer 2026-11-13 (#190); 2026-11-19 (#224) | kept (#224: the watermark is not read, and is set to the install's `<ts>`, with no generation loaded) |
| S5 | A changeset older than the floor is `ROLLBACK_REFUSED`, however little older, and one equal to it installs; no window and no coverage rule | No rollback check | Anything older than local verified data is ignored (RSC:1203-1226) | none | Firefox's rule | maintainer 2026-11-19 (#224) | aligned (#224: `rollbackWindow` and the in-window coverage rule removed) |
| S6 | Reset-and-retry once as the whole collection on a content-signature mismatch, on no usable signature entry (`NO_SIGNATURES`, `NONE_TRIED`, `NULL_ENTRY`) and on an unmergeable change list; never on an x5u failure (fetch, PEM, chain, validity) | none (the first error aborts, `fetch.rs`) | On every `InvalidSignatureError` (RSC:862-889): a mismatch, `MissingSignatureError`, `CorruptedDataError`, and x5u chain and validity failures. A `null` entry throws a `TypeError` in the destructuring (RSC:1102), which is not retried. The x5u response status is never checked (RSC:1108), so a 404 or 500 body fails in the verifier and is retried; only a rejected network fetch escapes | different: broader on `NULL_ENTRY`, narrower on an HTTP-error x5u and on x5u PEM, chain and validity | The sync holds one x5u result per URL, so a retry of an x5u failure fails the same way; the `NULL_ENTRY` retry is harmless, since the retry must verify | maintainer 2026-11-19 (#224) | kept, narrowed (#224) |
| S7 | No per-sync byte total (`MAX_SYNC_BYTES` removed); per-file and count caps only | No caps | No total | none | Neither reference has one | maintainer 2026-11-14 (#137 Q1) | aligned |
| S8 | `MAX_CHANGESET_RECORDS` = 1,024; over it fails the sync | none | none | stricter | About four deltas a day reached 256 in 64 days; 1,024 is about 256 days, and the per-file caps still bound the bodies | spec §5.1; the audit (A-1) | kept, raised from 256 (1a08929, #223) |
| S9 | All-or-nothing install: one failed body fails the generation | The first error aborts (`fetch.rs:148-150`) | A failed delta is skipped and the rest installs (RSS:718-724) | stricter than Firefox | Generations are immutable | spec §6.5 | kept |
| S10 | No metered deferral: a full downloads in the same sync on any network | none | none | none | Neither reference has one | maintainer 2026-11-19 (#224) | aligned (#224: `meteredNetwork`, `DEFERRED` and `METERED_DEFERRED` removed) |
| S11 | No rule compares signed data with the local clock: no changeset `CLOCK_SKEW`, no `clockBehind`, no coverage bound; `CLOCK_SKEW` is the x5u validity at stage `X5U` only | No clock (`revocation/mod.rs:124-139`) | No clock comparison on data; the x5u validity at `Now()` (X8) | none | Both references | maintainer 2026-11-19 (#224) | aligned (#224) |
| S12 | A far-future `<ts>` (a server bug) installs and advances the watermark; `ageMillis` reads 0 until local time passes it, so `stale` and `STALE` fire late by as much if the feed then stops | No `<ts>`; no data age | Installs too; `ageSeconds` is server time minus `<ts>`, telemetry only (RSC:957-958, 1367-1368) | different | revokt's `STALE` reads data age from the local clock, which neither reference does; the next server `<ts>` passes the far-future one (Kinto's monotonic timestamps; the signer drops `last_modified`, `updater.py:366-368` at 92b74ed), so the feed does not freeze | maintainer 2026-11-19 (#224); spec §10 | kept (residual) |
| S13 | After an older changeset installs with no generation loaded, the watermark is set to its `<ts>` in the install's own write, so once that generation is live anything newer installs (100, then 80, then 90 installs) | No rollback check | The imported data's timestamp is the local one (RSC:1203) | none | Firefox's rule | maintainer 2026-11-19 (#224) | aligned (#224) |
| S14 | A seed that installs with no generation loaded (no trusted pointer, nothing the engine serves) sets the watermark to its `<ts>` in its own write; beside a loaded generation it keeps `max(watermark, <ts>)` | No rollback check | The dump's timestamp is the local one once imported (RSC:756-773) | none | Firefox's floor after a dump import, as S13 | maintainer 2026-11-19 (#224) | aligned (#224) |

### Store and install

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| T1 | Content-addressed keys: every attachment a blob named by its signed SHA-256, one generation file (the verified records and their signature) named by its own SHA-256, and the pointer `current` as the one write that makes a generation live; `index.bin` rebuilt at every load, never stored | One directory: filters replaced under their file names, then `index.bin` and `manifest.json` (`fetch.rs:217-248, 378-411` at `95900f2`), each by temp file, fsync and rename (`fetch.rs:643-672`) | Records, timestamp and signature commit in one IndexedDB transaction (`Database.sys.mjs:105-187` at `cac25a6`); cert_storage deletes the old filters before writing the new full (`cert_storage/src/lib.rs:494-514`) | different | Neither reference is atomic across files; a hash name cannot hold another generation | spec §6.5; #229 design, #287 | kept |
| T2 | Store recovery heals, never bricks, never deletes what it cannot read: a malformed `updater.json` reads as absent; a read that throws writes nothing (#209); a failed install deletes nothing; prune deletes nothing beside a pointer that does not read, or one that names a generation failing Load's steps 1 and 2, before or after the install, and never after a seed load at `start()` or a heal flip | upki reads the old manifest and goes on without one that fails (`fetch.rs:74-80`), so an unreadable one protects nothing, and deletes every filter and delta outside the new and old manifests (`fetch.rs:189-252`) | Clears a local database that fails verification (`RemoteSettingsClient.sys.mjs:1286-1291`); prunes attachments by record id after a successful timer sync (`:849-860`) | different | The house fail-closed rule (#230): on any store read that is not `Found`, never delete | lead 2026-11-16 (#236, #242); coordinator 2026-11-25 (#287) | kept |
| T3 | Durable writes: every `write()` forces its temp file, renames it into place and fsyncs the key's directory; each created directory's parent is fsynced; `lock()` fsyncs every directory under the root once it holds the lock, after deleting every temp file | Since v1.0.4 each file is fsynced before its rename (`persist_file`, `fetch.rs:664-672` at `95900f2`), but no directory is; v1.0.1 did neither. A crash's `.tmp*` file is never swept (`fetch.rs:196-214`) | No fsync: rkv SafeMode writes `data.safe.tmp` and renames it (`rkv/src/backend/impl_safe/environment.rs:266-279` at `cac25a6`); cert_storage writes each filter straight to its name (`cert_storage/src/lib.rs:514, 543`) | stricter | `current` must never name a blob or generation file that a power loss can take back (design note §8, property 2); a daily install writes only a few files | lead 2026-11-26 (#330) | kept |
| T4 | The store lock: `FileChannel.tryLock` on `.lock`, tried every 100 ms for 1 s, `.lock` never deleted, one channel per `.lock` in a process; a second process runs on `inMemory()` for its life with `STORE_LOCKED` | No lock: two fetchers on one directory race, and checkers read without one | The profile lock: `fcntl(F_SETLK)` on `.parentlock`, never removed (`toolkit/profile/nsProfileLock.cpp:206-241, 560-564`), retried every 100 ms for 5 s (`toolkit/xre/nsAppRunner.cpp:3207-3236`); a second process does not start (`:2922-2999`) | between the two | Firefox's lock and retry, with a shorter bound; the second process keeps TLS working on its seed and never touches the store, as Firefox's never does (Q3) | maintainer 2026-11-22 (#229, Q3); lead 2026-11-26 (#330) | kept |
| T5 | `store.version`, ASCII `[1-9][0-9]{0,8}`, `1` written into an empty root: a root with entries and no `store.version`, or one that does not parse or cannot be read, is `STORE_UNREADABLE`, in memory, the store untouched; a lower version is rebuilt, every other key deleted first and `store.version` written last, so a failed rebuild keeps the old version and runs again; a higher one runs in memory (`JvmStorage`) or is rebuilt (`AndroidStorage`) | No layout version: `manifest.json` carries none; `index.bin` reads magic `upkiidx0` or `upkiidx1`, and anything else is `IndexDecode`, with nothing deleted (`index.rs:88-99` at `95900f2`); the next fetch rewrites it | Remote Settings opens IndexedDB at `DB_VERSION = 3`: a lower one is upgraded in place (`services/settings/IDBHelpers.sys.mjs:162-187` at `cac25a6`), a higher one fails to open and the packaged dump is read in memory (`:189`; `RemoteSettingsClient.sys.mjs:571-597`); cert_storage deletes and recreates a database that fails to open (`cert_storage/src/lib.rs:225-230`) | between the two | revokt takes the caller's directory as its root, so a directory without `store.version` may not be revokt's, and deleting there is unsafe (#230); a newer layout is left alone, as Firefox leaves a newer database | lead 2026-11-26 (#330, option (b)) | kept |

### C2SP mirror (cut, #218)

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| M1 | The mirror was bootstrap only: it never displaced signed data | The mirror is the only source and updates continuously (`fetch.rs:37-155`) | none | different | Security; the largest divergence from upki | spec §7.3 | moot: the MIRROR source is cut (#218) |
| M2 | Redirects followed by one `RedirectingFetcher`: https only, 10 hops, strict RFC 3986 `Location`, credential headers stay stripped, no Referer | reqwest's default, 10 hops, https not enforced; Referer on | none | stricter | upki follows redirects only because reqwest does by default | maintainer 2026-11-13, 2026-11-15 (#192, #208) | removed with the mirror (#218): no fetch follows a redirect, and the code is in git history |

### Policy (§8)

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| R1 | `NO_DATA` rejects in `DEFAULT` (exemptable) | `missing_data = Error` (`rustls-upki/src/lib.rs:265-273`) | No filter is `Success`, and it accepts with no OCSP request, as for `NOT_COVERED` (NSSTD:711-714, 1010-1013; #709) | stricter than Firefox | Matches upki | spec §8 | kept; the §8 table now cites both (#217) |
| R2 | `ENGINE_ERROR` allows in `DEFAULT` | Hard fail (`rustls-upki/src/lib.rs:137-141`) | `FATAL_ERROR_LIBRARY_FAILURE` (NSSTD:716-720) | looser than both | ADR-0001; see Q21 | ADR-0001, spec §8 | kept |
| R3 | A Merkle Tree Certificate the platform verified fires `MTC_UNCHECKED`, allowed in `DEFAULT`, rejected in `STRICT` and exemptable | No MTC code (rustls-webpki `65b61256cecb`, upki `0e5a125e7105`, src) | No revocation source for one (`mozilla/crlite` `eb3b48887546`, src; Firefox's own code not read). Chromium tests the CRLSet and its root store's revoked ranges (`cert_verify_proc_builtin.cc:746-762` at `7e7b34a1c788`, src) | looser than Chromium in `DEFAULT` | Chromium's ranges are not published for others; the certificate's status is unknown, and the rule says so | DECISIONS B188 | open until a source exists (M5) |

### Trust manager

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| TM1 | A trust manager runs flow step 1 only (the platform verdict alone) in `CREATED` before `start()` and after `close()`, counting `unevaluated[NOT_STARTED]` or `[CLOSED]`; once `STARTED`, a dataset with no generation and not `pending` fires `NO_DATA` (`RevoktTrustManager.kt`) | No such window: `ServerVerifier::new` returns an error on `NoData` under `missing_data = Error`, so there is no verifier to handshake with (`rustls-upki/src/lib.rs:44, 70-75`, src, via B30) | Before a filter loads, CRLite has no filter, which is `Success`, and it accepts with no OCSP request (as R1); no not-started state was read | looser than upki | Creating trust managers before `start()` is the recommended main-thread pattern (§4 `NOT_STARTED` bullet), and clients that outlive `close()` keep working (§5.1 lifecycle); the window is counted, never silent | spec §4, §5.1; reviewer (#404 N7) | kept |

### OneCRL, the denylist and the L1/L2 layer (M2, #507)

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| L1 | `ONECRL` is exemptable per anchor by an explicit `exempt(ONECRL, anchorIn(…))` (onecrl.md §4) | No OneCRL (upki v1.0.5 checks CRLite only) | No exemption: `GetCertTrust` tests OneCRL before it trusts a third-party root (`NSSCertDBTrustDomain.cpp:481-533`) | looser than Firefox, opt-in | The enterprise-CA case (§8 row); off unless a consumer writes it | DECISIONS B129, spec §8 | kept |
| L2 | A OneCRL record with neither form, or whose chosen form does not decode, is skipped; with both forms, issuer and serial only | n/a | The same (`RemoteSecuritySettings.sys.mjs:207-229`, `cert_storage/src/lib.rs:388-395`) | same | Matches Firefox (maintainer, 2026-12-06); a sibling collection served as `onecrl` installs as whatever entries it gives, §10 residual 18, shared | DECISIONS B126 | kept |
| L3 | OneCRL's changeset is bounded by `MAX_JSON_BYTES`, not `MAX_CHANGESET_RECORDS` | n/a | No record cap | aligned in effect | OneCRL records carry no attachment; 1,918 records today | DECISIONS B126 | kept |
| L4 | The denylist is the union of Chromium's `kSPKIBlockList` and webpki 0.103.17's `DISTRUSTED_SPKIS`, by SPKI SHA-256, on every certificate and anchor, not exemptable | v1.0.5's webpki, 0.103.17, has the 8 eMudhra SPKIs, by SPKI contents (`src/verify_cert.rs:929-939`); v1.0.1's had no list | No compiled-in SPKI list; its eMudhra keys are OneCRL records | stricter than each | The union of both deployed lists; neither has an exemption | DECISIONS B128 | kept |
| L5 | From M2 a leaf outside the keyability profile is walked and L1/L2 test its paths; only its CRLite query is skipped, and its status is `PARSE_FAILED(PRODUCER_UNKEYABLE)` where any leaf's would be `FOUND` or `NO_ISSUER` (§5.1 decision step 3, onecrl.md §4) | webpki 0.103.17 checks `DISTRUSTED_SPKIS` on every certificate of a candidate path once the leaf's own checks pass (`src/verify_cert.rs:66-75`); upki v1.0.5 has no distrust layer of its own, and gets webpki's | No keyability notion; an end-entity error is deferred while `GetCertTrust` tests OneCRL on every issuer candidate (`pkixbuild.cpp:291-303, 344-357`, `NSSCertDBTrustDomain.cpp:476-513`) | same | The two K8 leaves of eMudhra's "EM DV TLS CA - G3B" reach the denylist, as in Firefox, Chrome and webpki | DECISIONS B139 | kept |
| L6 | A leaf that is not strict DER is `NOT_DER` at decision step 3 and is not walked, so L1/L2 never test its chain; `rule(NOT_DER, ALLOW)` passes it with no L1/L2 check | webpki rejects the leaf's time (`BadDerTime`, `src/time.rs:141-145`) before trying any issuer | Defers the leaf's `ERROR_INVALID_DER_TIME` and reports OneCRL's `ERROR_REVOKED_CERTIFICATE` for a listed issuer (`pkixder.cpp:463-465`, `pkixbuild.cpp:349-357`) | different | Same outcome in both presets (reject); only the reported rule differs, and walking a leaf the references refuse to use would change no preset outcome | DECISIONS B139 | kept |
| L7 | With no path, on `NO_ISSUER` or `PARSE_FAILED`, L1/L2 test every presented certificate the parser reads, related to the leaf or not, a CRLSet serial under any other presented key or anchor's that verifies the certificate, and each anchor whose key verifies a presented certificate (onecrl.md §4 "With no path") | Tests distrusted SPKIs on the certificates of a candidate path only; no path is `UnknownIssuer` | Tests OneCRL on issuer candidates only; no path is `ERROR_UNKNOWN_ISSUER` | stricter in the test, looser in the status | The references reject when they find no path; revokt's `DEFAULT` allows it, since the platform accepted the chain, so a listed certificate must be looked for without one. An honest chain revokt cannot build that carries an unused listed certificate is rejected | DECISIONS B180 | kept |
| L8 | The walk does not refuse a certificate out of date. L1/L2 do not count a path through one, above the leaf and below the anchor, as clean, and with no path in date they also test what was presented; an anchor's dates are not looked at (onecrl.md §4 "In date") | Refuses a certificate out of date while building, the leaf included; a trust anchor carries no dates (0.103.17 `src/verify_cert.rs:391-392, 415-440`) | The same, and an anchor's dates too: `CheckIssuerIndependentProperties` ends with `CheckValidity` at every trust level (`pkixcheck.cpp:1177`) | looser in the walk, aligned in what counts as clean | The platform has already accepted the chain, so a refusal could only reject an honest one on revokt's reading of the clock. For anchors revokt does what its platforms do by default | DECISIONS B181 | kept |

## 9. Chrome CRLSet (#508, spec crlset.md)

Rows from the #508 spec promotion. References: Chromium at `87c0b533` ("CS" = `net/cert/crl_set.cc`, "RC" =
`net/cert/internal/revocation_checker.cc`, "CV" = `components/crx_file/crx_verifier.cc`, "CVSF" =
`services/cert_verifier/cert_verifier_service_factory.cc`); Firefox at cac25a6 and upki v1.0.5 have no CRLSet, so
their cells name the nearest counterpart or "none". Every Chromium cell is src, read 2026-12-06 (Appendix A, "#508
sources").

| # | revokt | Chromium | Firefox / upki | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| CS1 | Update check by `GET update2/crx?response=redirect`; the `302`'s `Location` read as data and fetched under `allowedDomains`, https only | `update2/json` with "always signed" responses and an `http` fallback; the CRLSet component needs no encryption (`component_updater_url_constants.cc:9-21`, `configurator_impl.cc:78-90`, `crl_set_component_installer.cc:119-121`) | Remote Settings (§7.1) / none | different | `HttpFetcher` is GET-only; integrity is the CRX | spec (crlset.md), B132 | open |
| CS2 | `NotAfter` required, an integer | optional (0 = never expires), a double truncated (CS:272-278) | none | stricter | without it the dataset has no freshness | B134, B135 | open |
| CS3 | A hash list or `LimitedSubjects` of a type other than array, object or `null` is refused | read as absent (CS:163-232) | none | stricter | absent would drop every block | B134 | open |
| CS4 | No trailing comma, no duplicate key in the header | `JSON_ALLOW_TRAILING_COMMAS` (CS:82-83) | none | stricter | §7.1's JSON rules | B134 | open |
| CS5 | `Sequence` 0 to 2^31 − 1 | `int` cast to `uint32`, so a negative one outranks all (CS:267-277) | none | stricter | | B134 | open |
| CS6 | A parent listed twice is refused | the last record's serials replace the earlier (CS:309-310, 323-324) | none | stricter | dropping serials fails open | B134 | open |
| CS7 | Each hash exactly 32 bytes of padded base64 | any base64; a hash of another length never matches (CS:163-192) | none | stricter | | B134 | open |
| CS8 | An expired CRLSet keeps firing `CRLSET`; `DataState.stale` is the expiry | the same: expiry ends only the leaf `GOOD` (RC:378-396, CVSF:404-414) | OneCRL has no freshness gate (`cert_storage/src/lib.rs:405-441`) / none | — | | B135 | aligned |
| CS9 | `KnownInterceptionSPKIs` fire nothing | a status flag for the interstitial (`cert_verify_proc.cc:498-515`) | none | different | no interstitial in a library | B136 | open |
| CS10 | Chromium's compiled-in `kSPKIBlockList` and `kKnownInterceptionList` are not part of `CRLSET` | appended to every parsed CRLSet (CS:350-360) | Firefox's built-in OneCRL dump / none | different | not in the signed component; `kSPKIBlockList` is in the bundled denylist (onecrl.md §3, B128) | B136 | open |
| CS11 | CRX3: a 64 KiB header cap, at most 8 proofs, `crx_id` must be the CRLSet key's id | no header cap but `INT_MAX`, no proof cap, any proof whose key's id is the declared one (CV:128-136, 204-244) | content signature (§7.1) / none | stricter | bounds work on unsigned input | B133 | open |
| CS12 | The stored CRX is verified again at every load | the unpacked `crl-set` is read back unverified (`crl_set_component_installer.cc:43-52`) | none | stricter | everything stored stays signed | B138 | open |

## 10. Intermediate preloading (§7.4, M2; #506)

References and abbreviations as in section 8: upki v1.0.5 with rustls-webpki 0.103.17, Firefox at cac25a6
("RSS" = `RemoteSecuritySettings.sys.mjs`, "NSSTD" = `NSSCertDBTrustDomain.cpp`). Every reference cell was read for #506.

| # | revokt | upki / webpki | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| I1 | Every bundle entry is hashed against its signed record's size and SHA-256 before use | no client preload; the mirror checks each PEM's SHA-256 against CCADB's (`upki-mirror/src/bin/intermediates.rs:64-71`) | A cached bundle entry is used when its own `meta.json` matches the signed record's `last_modified`, `size` and `hash`, with no hash of the bytes (`Attachments.sys.mjs:83-91`) | stricter | The bundle is unsigned | B119 | kept |
| I2 | All-or-nothing install: a failed fetch or mismatch fails the sync; a verified body that is not one readable certificate drops its record | none | A failed download or decode skips the record, retried next poll (RSS:418-423, 492-534) | stricter (transport); none (content) | Generations are immutable (S9); a bad signed record must not freeze the dataset | B119 | kept |
| I3 | No preload before the first install: no seed | none | Desktop ships the records dump without certificates; Android ships nothing (`services/settings/dumps/security-state/moz.build:10-14`) | none | A seed would cost about 4 MB per app for the time until the first sync | B120 | kept |
| I4 | A verified preload candidate with no anchor reachable is a `PRELOAD` terminal, used only after the fallback and only when no `ANCHOR` path exists | none (no preload; anchors then presented, webpki-103 `verify_cert.rs:79-125`) | No such terminal: a path ending at a preloaded intermediate is `ERROR_UNKNOWN_ISSUER` (NSSTD:296-319) | looser (evaluation only; the platform has accepted the chain) | CRLite needs the leaf's issuer key, which the preload certificate supplies | B123 | kept |
| I5 | Preload candidates related by raw name, canonical name or SKI, as other store certificates (W4) | n/a | Exact subject bytes (`cert_storage/src/lib.rs:716-748`) | looser (candidate set) | One relation for every candidate | B123 | kept |
| I6 | `NOT_ENROLLED` split by the preload's SPKI hashes into `NOT_ENROLLED` and `ISSUER_UNKNOWN_TO_MOZILLA` | `NotEnrolled` collapsed into `NotCoveredByRevocationData` (`upki/src/revocation/index.rs:368`) | No split; `NOT_ENROLLED` is accepted with no OCSP request (NSSTD:701-705, as R1) | different | `STRICT` can tell an unknown issuer from a known, unenrolled one | B122 | kept |
| I7 | Verified-poll freshness: a 304 never refreshes it, so the dataset sends no `If-None-Match` | n/a | No staleness rule; `lastCheckTimePref` set from the server's time after a `maybeSync` (`remote-settings.sys.mjs:543-548`) | stricter | An unsigned 304 must not stand for a verified poll | B121 | kept |
| I8 | The bundle is read under the seed archive's zip rules (one disk, no zip64, no end-record comment, local headers equal to the central entries, no overlap, at most 2 × the record cap + 1 entries in 128 bytes each); one that fails is not used, and every attachment is fetched on its own | n/a | `nsIZipReader` with no such rules; an entry that fails is skipped and the rest used (`Attachments.sys.mjs:222-282`) | stricter | The bundle is unsigned; failing costs only fetches. Mozilla's bundle of 2026-12-06 passes | B148 | kept |

## 11. SCTs, what a log signed and what they are worth (§5.6, §5.7, M3)

References: Firefox at cac25a6 ("CTO" = `security/ct/CTObjectsExtractor.cpp`), Chromium at `28653eed92b7`, and
certificate-transparency-go v1.3.2 ("ct-go"). Firefox and Chromium cells are src, as read for `docs/design/certificate-transparency.md`
§6.1 and again for CTO; ct-go's are probe (`SctOracleTest`). upki v1.0.5 does not check CT. CRLite's own reading of SCTs is section 5.

| # | revokt | Chrome / ct-go | Firefox | Dir | Why | Decided by | Status |
|---|---|---|---|---|---|---|---|
| T1 | A list with a length that does not fit, an empty item, or bytes after it is ignored as a whole | Chrome the same (`ct_serialization.cc:251-264`); ct-go refuses it | keeps the items before the error | stricter than Firefox | one reading of a malformed list | B221 | open |
| T2 | An item with bytes after its signature does not decode | Chrome ignores the bytes; ct-go the same as revokt | accepts it | stricter than both | the corpus has none | B221 | open |
| T3 | With two SCT-list extensions, both are ignored | ct-go refuses | refuses the certificate (`pkixcert.cpp:301`) | looser than Firefox | an SCT that does not count, not a verdict on the certificate | B221 | open |
| T4 | An SCT's time is at most `now` | Chrome allows 60 s more | the same, with the time cut to whole seconds (`MultiLogCTVerifier.cpp:166-174`) | stricter than Chrome | the design's rule | B222 | open |
| T5 | With skipped bytes in the leaf's TBS, embedded SCTs are ignored | ct-go drops trailing bytes or refuses | refuses the certificate (CTO wants `[3]` and its SEQUENCE to end exactly) | different | what was signed is not known | B220 | open |
| T6 | Non-minimal lengths in kept fields stay as they are; those of the TBS, `[3]` and its SEQUENCE are written anew | ct-go refuses them | the same as revokt for what its parser accepts (CTO:166-311) | looser than ct-go | revokt reads such certificates (§9.2) | §5.6 | kept |
| T7 | `[3]` goes when the SCT list was the only extension | Chrome and ct-go leave an empty `[3]` | the same as revokt (CTO) | different from Chrome | X.509 allows no empty `Extensions` | §5.6 | kept |
| T8 | A kept extension keeps its bytes, an explicit `critical FALSE` and a non-minimal OID arc included | Chrome the same; ct-go writes the extensions anew, without that FALSE and with minimal arcs | the same as revokt (CTO) | different from ct-go | a log that signs with ct-go's code signed other bytes, so its SCTs for such a certificate do not verify in revokt or a browser; none was found in the corpus | §5.6 | kept |
| T9 | A log counts when Mozilla's record is `admissible` and `crlite_enrolled`; when a log was retired is not known | a retired log counts for an SCT, and a certificate, from before that (`chrome_ct_policy_enforcer.cc:249`) | the same as Chrome (`CTPolicyEnforcer.cpp`) | both: looser for a retired log Mozilla keeps enrolled, stricter for one it un-enrols | `ct-logs` has no state or time | B210 | open |
| T10 | Embedded SCTs need no log that is good today | one | one | looser | the same | B210 | open |
| T11 | At most 32 signatures are checked for each list; what is beyond is not judged | no limit | no limit | different | the server chooses how many SCTs it sends; 13 is the most seen in one certificate | B240 | open |
| T12 | N is 3 when a date cannot be read or the two are the wrong way round | refused earlier | refused earlier | different | revokt reads certificates the references refuse | B240 | open |

## Log
- 2026-12-31 (#709): R1, TM1 and I6 said that Firefox falls back to OCSP. It sends no request there and accepts.
- 2026-12-30 (#240), upki v1.0.5 (95900f2) against v1.0.1: the pin rolled, and every `open` or `kept` row that cites
  upki or webpki re-read. The other rows stay as they were:
  - **X14:** webpki 0.103.17 rejects unique IDs, which 0.104.0-alpha.7 skipped, so that difference is back.
  - **Q11:** rustls-upki skips an SCT of an unsupported version (v1.0.3) instead of failing the handshake; revokt still
    queries such SCTs.
  - **Q15, Q17, T3:** upki now validates a manifest's file names (v1.0.2), checks a download before it replaces the old
    file, and fsyncs each file (v1.0.4). revokt stays stricter: it also checks the names in `index.bin`, caps bodies and
    fsyncs directories.
  - **L4, L5:** rustls-upki now gets webpki's list of 8 eMudhra SPKIs. The engine revokt compares with queries CRLite
    only, so it does not see the list.
  - **Q18:** upki-mirror transcodes v3 filters to v4 and sorts the coverage.
  - Also new, with no row: one retry of a failed request after 300 ms (v1.0.4), and an optional download of intermediates
    that nothing reads yet (v1.0.5).
- 2026-12-28: Section 11 gained T9 to T12, the judging of SCTs.
- 2026-12-28: Added section 11, the strict SCT reader and the precertificate TBS.
- 2026-12-27 (#629): L8 added, paths out of date at the L1/L2 layer, against rustls-webpki 0.103.17 and mozilla::pkix
  (`pkixcheck.cpp`, `pkixbuild.cpp` on Firefox main, read 2026-12-27).
- 2026-12-27 (#635): R3 added, Merkle Tree Certificates, against Chromium at 7e7b34a1c788, rustls-webpki at
  65b61256cecb, upki at 0e5a125e7105 and mozilla/crlite at eb3b48887546.
- 2026-12-27 (#622): L7 added, the presented certificates and their anchors tested with no path. A mistagged `Extension` or `extnValue`
  is now `NOT_DER`, checked against rustls-webpki 0.103.17 (`src/cert.rs:136-142`, `src/x509.rs:35-39`) and the
  mozilla::pkix header NSS 3.135 installs (`pkixder.h:442-488`), so it is no divergence.
- 2026-12-06 (#520): I8 added, the zip rules for the intermediates bundle, against Firefox at cac25a6
  (`Attachments.sys.mjs:197-282`) and Mozilla's bundle of 2026-12-06.
- 2026-12-06 (#513): L5 and L6 added, a leaf outside the keyability profile and a leaf that is not strict DER at the
  L1/L2 layer, against Firefox at cac25a6 (`pkixbuild.cpp:291-357`, `pkixcheck.cpp:961-976`, `pkixder.cpp:463-465`,
  `NSSCertDBTrustDomain.cpp:476-513`), Chromium at 87c0b533 with BoringSSL at 3ee9d4fa and rustls-webpki 0.103.17.
- 2026-12-06 (#506): §10 added, I1 to I7 for the M2 intermediate preload, against Firefox at cac25a6
  (`RemoteSecuritySettings.sys.mjs`, `Attachments.sys.mjs`, `remote-settings.sys.mjs`, `cert_storage/src/lib.rs`,
  `NSSCertDBTrustDomain.cpp`, `services/settings/dumps/security-state/moz.build`) and upki v1.0.1 at 9821cce
  (`upki-mirror/src/bin/intermediates.rs`, `upki/src/revocation/index.rs`) with rustls-webpki 0.104.0-alpha.7.
- 2026-12-06 (#508): §9 added, the Chrome CRLSet rows CS1 to CS12 from the spec promotion (crlset.md, B132 to B138).
- 2026-12-06 (#507): L1 to L4 added, OneCRL, the denylist and the L1/L2 layer, against Firefox at cac25a6
  (`RemoteSecuritySettings.sys.mjs:167-275`, `cert_storage/src/lib.rs:388-440`, `NSSCertDBTrustDomain.cpp:477-547`),
  Chromium at 87c0b533 (`crl_set.cc:350-376, 511-518`, `revocation_checker.cc:340-381`) and rustls-webpki 0.103.17.
- 2026-11-28 (#358, #404 review N7): TM1 added, the trust manager's step-1-only window in `CREATED` and `CLOSED`,
  against upki at 9821cce (`rustls-upki/src/lib.rs:44, 70-75`) and Firefox as R1 records it.
- 2026-11-25 (#287): T1 restated for the content-addressed store (blobs, generation files, the pointer). T2 widened:
  a failed install deletes nothing, and prune deletes nothing beside a pointer, or a pointed generation, that does
  not read, before or after the install. Checked against upki at 9821cce (`fetch.rs:64, 178-231, 337-390, 430-447`)
  and Firefox at cac25a6 (`RemoteSettingsClient.sys.mjs:849-860, 1286-1291`, `Database.sys.mjs:105-187`,
  `cert_storage/src/lib.rs:494-514`).
- 2026-11-19 (#224): S5, S10, S11 and S13 aligned with Firefox (no rollback window or coverage rule, no metered
  deferral, no clock rule on signed data, the watermark set to an install's `<ts>` with no generation loaded); S4
  extended and marked stricter (a loaded generation counts as verified; a read that threw is never no data); S6
  narrowed, with its `NULL_ENTRY` and HTTP-error x5u differences named; S12 (the far-future residual) added; S14
  (a seed that installs with nothing loaded sets the watermark to its `<ts>`) aligned. Checked against
  `RemoteSettingsClient.sys.mjs` at cac25a6 (lines 744-750, 756-773, 862-889, 1102, 1108, 1203-1230, 1367-1368), Kinto 26.6.0 and mozilla/remote-settings at 92b74ed.
- 2026-11-19 (#223, the audit's A-1): C1 and X5 aligned with Firefox, X4 narrowed to two stated narrowings, X2
  kept with its reason, S1 and S2 narrowed to `allowedDomains` and the server's `base_url`, C10 and S8 loosened
  (the first 4 signatures, 1,024 records). Checked against the Firefox copies at cac25a6
  (`RemoteSettingsClient.sys.mjs:1097-1132`, `Utils.sys.mjs:335-387`).
- 2026-11-16 (#217): moved into the repository. The upki pin's webpki version corrected to 0.104.0-alpha.7, and rows
  E3, E8, E9, E10, E11 and X14 re-read against it: E9 is now checked and documented (the x5u chain already requires
  `00`/`FF`), and X14 loses the unique-ID difference. Stale rows closed (C9, Q5, Q12, Q13, Q14, Q16, Q20, Q24), Q15
  restated, W1's reference cell checked, and §8 added from the 2026-11-16 design audit.
- 2026-11-16 (#217), upki v1.0.3 against v1.0.1 (the pin; admitting it is #240). What it changes for these rows:
  - **The webpki pin moves back to 0.103.17** (`Cargo.toml`, 8905bf0). Once #240 admits v1.0.3, the webpki rows (§2,
    W1, W3 to W8, X14) are re-read against 0.103.17. Unique IDs (X14) are rejected again on that line.
  - **Q11, SCTs:** an SCT with an unsupported version is now skipped instead of failing the check
    (`rustls-upki/src/lib.rs` and `revocation/mod.rs`, 65701c6). revokt still keeps such SCTs and queries them, so it
    is still the more-checking side, but upki no longer fails the handshake on one.
  - **Q18 and Q25, the mirror tool** (upki-mirror 0.2.0): v3 filters are transcoded to v4 (c2ba5e3) and the channel
    is selectable; it still walks the `parent` chain. Moot for revokt with the MIRROR source cut (#218).
  - **No other behaviour change:** the fetcher is refactored (`fetch.rs` moved to `upki/src/fetch.rs`, a
    `FetchContext`, a `PostProcess` step), with the same requests, plan and deletions.
- 2026-11-06: P2–P5 aligned in #165 (a10583e). X5uPem now matches rustls-pki-types 1.15.1 (0 differences over 30,065 inputs), except that the cap is checked first and only CERTIFICATE blocks are returned. An empty block yields an empty DER; #126 ignores whatever follows the terminal.
- 2026-11-06: Added the upki audit (Q3–Q24). Maintainer decisions for Q12–Q16, Q20 and Q24 are in DECISIONS.md, and the spec items are on #160. #164 merged as eb3af7a.
- 2026-11-06: Created from the #163/#164 reviews, the #95 and #97 reviews, and the maintainer's decisions. P2–P5 set
  to match rustls-pki-types fully.
