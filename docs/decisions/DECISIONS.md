# revokt decision log

Every maintainer and lead decision on an ask-first question, newest last, with the references (upki and webpki, and
Firefox) each was compared against. Spec text follows from these through the next spec revision. Moved here from the
maintainer's working notes on 2026-11-16 (#217); earlier entries keep their wording, except where noted below.

**Conventions.**
- Numbers such as "#1" and "A1" in the first sections are items of the 0.2 plan (its ask-first list and its critique),
  which is not in the repository.
- "The 2026-11-16 design audit" is the Fable 5.2 audit of decisions, architecture and process, tracked in #230.
- Divergences from the references are in [DIVERGENCES.md](DIVERGENCES.md).
- Rewritten on the move: an entry about filename validation is stated in generic terms, and the reproduction detail
  of a CI hardening finding is summarised.

---

## 0.2 ask-first decisions (maintainer, 2026-11-05)

Numbers are INDEX.md's "Ask-first items" (1–11) and CRITIQUE.md's missed items (A1–A8).

### Behaviour
- **#1 FetcherTls:** A. In 0.2, FetcherTls carries the platform fetcherDelegate only. The fetcher trust managers,
  FETCHER_TRUST_UNAVAILABLE and the BLOCKED_BY_SELF hold arrive in 0.3. §11 (rev49) says the §8 fetcher policy does
  not run in 0.2.
- **#2 sync():** internal in 0.2 and runs only on its schedule. SyncResult, SyncOutcome and SyncStage still ship
  public (T2). §11 note in rev49.
- **A3 empty or throwing default trust store:** start() succeeds; evaluator.evaluate throws IllegalStateException
  until an index exists. Fix R2's acceptance and drop the false (h) attribution.
- **A4 step 6 with the fallback disabled:** PATH_BUDGET_EXCEEDED, the same as enabled. D1 gains the disabled branch.
  H1/H2 list per-path expectations: (ad) disabled → PATH_BUDGET_EXCEEDED, usedFallback = false.
- **#8 engineName:** RevocationEngine gains `val name: String`, defaulting to the class's simple name. Our engines
  override it with "kotlin" and "upki". engineName is then never null for producer ENGINE. This needs the rev49 spec
  PR (§3.2, §4 line ~1618) and an API change to the RevocationEngine merged in #95.

### Spec revision 49 (one PR): retag [0.2] → [0.3], and record the above
- **#3** Rule-model items: the counter sums (parseFailed, rejects), shadowPolicy, the c2spCache/SYSTEM items, and
  the clause on a path-cache hit. Their verdict-level half stays in 0.2 (E1).
- **#6** PKIX "both platforms": the jvmMain PkixPathBuilderFallback is JVM-tested in 0.2; Android instrumented in 0.3.
- **A1** (g): the Android and OkHttp halves of the 401/407 and SAN items move to 0.3; the JDK half stays.
- **A2** U4's clock-behind restart, the mirror index.bin window, and the 1 MiB + 1 cap via a mirror.
- Also in rev49: #1, #2, A3, A4 (step 6 disabled branch), #8 (engine name), and Appendix A's full SPKI SHA-256 of
  root-ca-production-amo (#10).

### Dependencies, assets, workflows
- **#5 benchmarks:** uncached Evaluator.evaluate in 0.2; the cached p95 in 0.3. kotlinx-benchmark (pulls JMH) in a
  separate, never-published benchmark source set, with a GPL-2.0-with-Classpath-Exception licence exception scoped
  to that configuration only (security.yml allow-licenses).
- **#7 R0:** review the walker implementation after W2/D1 and before Z1. A kind/test tracking issue that also covers
  the Rule model; its findings become fixture PRs. Fix ROADMAP's "before the walker is coded" sentence.
- **#9 upki crate:** add it to native/revokt-upki-shim, pinned `=1.0.1`. CI-only, with cargo-deny and licence checks.
- **#10 / A6 assets, all approved:** the AMO root pin through the spec (full SPKI hash in Appendix A, no committed
  certificate); revokt-corpus v7 with a real cert-revocations changeset plus its x5u chain, and the
  corpus-pin.properties bump; recorded MIRROR v4 generations from upki.rustls.dev for X2 leg (ii), after closing
  Appendix A's open check on upki-mirror's overlapping windows.
- **#11 workflows, both approved:**
  - CI1 nightly fuzzing: built now but disabled. `runs-on: [self-hosted, revokt-fuzz]`, workflow_dispatch only, with
    the nightly cron present but commented out. Never on pull_request (self-hosted runner). No ClusterFuzzLite.
  - S3 weekly seed job: publishing defaults to off; harden-runner egress allow-list of the three Mozilla hosts;
    CODEOWNERS entry and seed-publish environment. A data-only Central Portal account is still needed to publish.
- **A5 parser glob:** one kind/ci PR adds `**/parse/**` to protected-paths.txt, labeler.yml and CODEOWNERS, with a
  retro note listing #18, #24, #26, #27, #31, #41, #44 and #47. J1's read fallback and C2 go in engine/parse/.
- **A7 data licence:** approved. verifyPomLicenses accepts the "No copyright claimed; contains Mozilla Remote
  Settings data" text only for the data artifact's coordinates; code artifacts stay on the allow-list.

### Not asked
- **#4** fixture (b)'s MIRROR item: not ask-first (CRITIQUE). Assert it on the coverage function in 0.2 and say so in
  the PR. The MIRROR branch is dead code in 0.2, and G1 must not delete it.
- **A8** parallel lanes: already decided on 2026-11-04. It's a per-session instruction, and CONTRIBUTING is not amended.

## #124 decide readings (maintainer, 2026-11-06)
- `endDepth`: null on a completed walk; set only on Budget, and 0 on the step-3 cut. A `maxDepth` in WalkStats was considered and dropped: nothing reads it, and upki/webpki report no depth either. **Superseded by #226** (2026-11-22): `endDepth` and `WalkEnd` are removed; a walk has one budget and a `Budget` carries no path.
- `walkerReason`: set on every walk NotFound, whatever the status (so a fallback Found after UNANCHORED also triggers refreshAnchors).
- Budget with a fallback path and no partial path: the reported path is the fallback path; terminalKind/anchorSha256 follow it (keeps issuerSpkiSha256s[0] = reported path's key). Wording for #160.
- `AlgorithmIdMismatch` before the walk: once per certificate decide parsed (the leaf only at the step-2/PRODUCER_UNKEYABLE/MAX_PRESENTED exits).
- Standing direction: when in doubt, look at how upki handles it, and audit revokt against upki's approach.
- #163 content signature: Firefox parity on the leaf curve (any EC; no P-384 rule). High s stays accepted (real Mozilla data has s > n/2).
- #164 x5u PEM: lenient like upki/Firefox outside blocks (skip text and blank lines); each block strict.
- #163 mode: keep §7.1 (mode == p384ecdsa), a narrowing from Firefox, which accepts a missing mode.

## upki audit decisions (maintainer, 2026-11-06); rows in [DIVERGENCES.md](DIVERGENCES.md)
- Q12: MAX_MANIFEST_ENTRIES 32 → 256; fix §7.2 "about four days" and recompute §6.4's memory table (now in [core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage)) from live mirror sizes.
- Q24: a MIRROR/SYSTEM generation with no filters or no coverage is refused (NO_DATA keeps firing), with a warning naming the source.
- Q15: validate every mirror and index filename per C2SP filename rules before it is used.
- Q13: the mirror fetch follows up to 10 redirects, HTTPS only; write upki's manifest/fetch grammar into §7.3.
- Q14: a mirror generation's age = now − newest coverage end, capped at now (a future end raises clock-behind).
- Q16: mirror filenames over 32 bytes get §6.5's derived names, with the collision check before any fetch.
- Q20: c2spCache takes the directory holding index.bin (…/revocation); fix the §4 example; add a helper with upki's per-OS default roots.
- 2026-11-06, #168 (rev52): the seed's expected attachments are those buildIndex(records, channel) places in the generation, not every records.json filename (records.json holds every channel's records). The maintainer confirmed; it matches upki-mirror's one-channel walk (mozilla-crlite.rs:55-66). Rules 8 and 9 adopted with the case clauses; rules 1, 2, 5, 6, 7 and 10 omitted; rule 4 is a #109 test.
- 2026-11-06: a mirror's index.bin is built locally from the downloaded filters, as upki fetch does (fetch.rs PlanStep::SaveIndex → Index::write); revokt never fetches index.bin from a mirror. This makes renamed names over 32 bytes work. The maintainer chose the upki approach; it lands in spec revision 53.
- 2026-11-06: #170 x5u chain: match Firefox/webpki on a leaf with cA=TRUE, malformed leaf BC/KU, unknown critical extensions, and EKU on intermediates (maintainer).
- 2026-11-07: #170 x5u floor: accept only the three RSA-PSS encodings that Firefox and webpki accept (SHA-256/384/512, matching MGF1 hash, salt = hash length, trailer 1) and only rsaEncryption/id-ecPublicKey keys; the general TLS verifier (§3, rev51) keeps any SHA-2 pair (maintainer). The ECDSA r/s range check (CVE-2022-21449) is still open.
- 2026-11-07: ECDSA r/s range check (1 ≤ r,s ≤ n−1, before the provider) in JcaSignatureVerifier, as ring does; guards JDK 17.0.0–17.0.2 (CVE-2022-21449). Issue #172; the spec lands in revision 54 (maintainer).
- 2026-11-07, #173 review: the x5u chain follows mozilla::pkix, with webpki divergences listed. The lead applied the maintainer's 'match Firefox' rule: nameConstraints use mozpkix dNSName semantics and fail closed only on a directoryName subtree (other forms cannot affect a dNSName-only leaf), with the new reason NAME_CONSTRAINTS; mozpkix leniencies are accepted (explicit FALSE, empty Extensions, negative serials, mozpkix time forms); CheckSubjectPublicKeyInfo is adopted; any duplicate OID is rejected (stricter, RFC 5280 MUST NOT); ECDSA n comes from the key's params.order (brainpool included); the CVE range is Java 15–18 GA per the reporter's write-up.
- 2026-11-07: CEL readiness for the types lane (#120, #122, #123, #133). Facts are plain data with no JVM-only types in commonMain; enum constant names are the policy vocabulary, frozen within a major, with a golden list; rules are table-driven, with fired rules an explicit intermediate result so #84's Rule.POLICY is one more row; exemptions stay pure and cached. #81 notes the 60 s TTL for time-based exemptions (maintainer asked; lead's criteria).
- 2026-11-08: PresentedChain keeps every presented certificate in order (index = AlgorithmIdMismatch.certIndex); an unparseable entry keeps its DER with empty parsed fields; parsed(i) tells them apart (maintainer, #120/#180). Needs a §4 spec line.
- 2026-11-08: buildIndex record selection follows Firefox (RemoteSecuritySettings.sys.mjs:646-659 at cac25a6): a channel must have exactly one full filter, otherwise the install is refused (sync FAILED/INDEX_INCONSISTENT/INDEX; seed SEED_UNREADABLE) and the previous generation stays live. Every delta of the channel is placed, ordered by time; parent is not read. Fails closed (an extra delta only adds revocations). Delta-chain logic stays in #141 (maintainer; differs from upki-mirror's parent walk, so a DIVERGENCES row is needed).
- 2026-11-08: Exemption and/or follow CEL's &&/||: short-circuiting but commutative. The side that decides the result wins whatever the other side did; an error is absorbed (and not recorded) when the other side decides, otherwise it is rethrown and recorded as not exempt plus EngineError(EXEMPTION). Fatal errors propagate. The outcome and findings never depend on operand order (maintainer; #122/#182).
- 2026-11-08: #133 readings R1–R5 accepted (maintainer). R1: a non-firing engine error is recorded in Finding.Crlite, and EngineError(ENGINE) is attached only when ENGINE_ERROR fires. R2: no exemption runs after a boundary catch. R3: Verdict.dataStates = requiredDatasets ∪ configured datasets, independent of the path. R4: a throwing clock gives BOUNDARY with nothing walked, no staleness and no exemptions. R5: engine.query throwing is a BOUNDARY error; earlier keys keep their findings, later keys are not queried. #112 folds into #133.
- 2026-11-08: #131 readings R1–R4 accepted (maintainer). R1: CLOCK_SKEW and STORE_FAILED count as feed failures, like FAILED; ROLLBACK_REFUSED does not; BACKOFF and DEFERRED leave the count unchanged. R2: every successful poll (INSTALLED, including clock-behind, and UNCHANGED) resets consecutiveFailures. R3: Backoff and Retry-After are honoured on every response, 2xx included (Firefox and Kinto). R4: UNCHANGED writes only the attempt fields plus the R2/R3 effects; the crash-repair rewrite is 0.3's. The lead: the coverage bound compares against the signed <ts>, per §6.3.
- 2026-11-08: the #119 ClusterFuzzLite nightly runs on GitHub-hosted ubuntu runners (free compute for the public repo); storage is protected by the separate corpus repository and short artifact retention. #185's dispatch-only self-hosted workflow stays for ad-hoc runs (maintainer).
- 2026-11-08: #175 skipped. No bcprov test dependency; the spec's BC brainpool range-check rows are dropped, relying on the curve-agnostic n = params.order and the NIST-curve tests. The BC path gets tested when revokt-bc is built (maintainer).
- 2026-11-08: §9 rows (e) with 63 junk, (s1) and (y2) are marked harness-only; their trust-manager expectation is "cut at step 3 (PATH_BUDGET_EXCEEDED)", as (ag) (maintainer; from the #171 review).
- 2026-11-08: §9 row (ac) keeps its purpose but moves the oddity off the leaf: the Teletex encoding goes on the issuer certificate's subject, and the leaf gets a non-matching keyIdentifier AKI instead of issuer-and-serial. New §9 rule: a row's leaf stays within K1–K8 unless the row tests PRODUCER_UNKEYABLE (maintainer; from the #171 review).
- 2026-11-08: add per-package Kover floors for walker/ and store/ (variants plus the koverExternalArtifactsWalker/Store lockfile lines), with floors a little under today's coverage (walker 99.4%, store 91%). Lockfile change approved (maintainer; #161).
- 2026-11-08: MozillaRemoteSettings.build() also rejects an x5uHosts entry or a rewrite target that isn't a bare ASCII DNS name (':', '@', '/', '?', '#', '[' or non-ASCII); this is a second throw case (maintainer; from the #177 review).
- 2026-11-08: the #160 spec pass is approved as one revision (56) covering every queued item; decided items are written as decided, open ones flagged. It runs when work resumes after the pause (maintainer).
- 2026-11-13: #185's dispatch workflow runs on GitHub-hosted runners too, not self-hosted, which removes the fork-PR runner risk (this replaces DECISIONS #11's runs-on). Fuzz findings file a private DRAFT repository security advisory through the API (a token secret with advisory-write from the maintainer), not a public issue; no public reproducer artifact. Private vulnerability reporting is already enabled (maintainer).
- 2026-11-13: #185 keeps one fuzz job, hardened. Java and Gradle processes are killed before the token step, the advisory script runs from the committed copy, crash inputs are minimised before inlining, and dedup uses the finding hash. Residual risk is recorded in the PR (maintainer chose this over the split job plus age-encrypted artifacts).
- 2026-11-13: rollback watermark floor. The effective watermark is max(stored, the live SIGNED generation's sourceTimestampMillis) unless that generation is clockBehind; it lives in SyncRules (maintainer; #190).
- 2026-11-13, rev56 (#188) decisions (maintainer):
  - B1: a MIRROR/SYSTEM coverage end beyond now + clockSkew is rejected (§6.3 stands). Within (now, now + clockSkew] it installs with ageMillis 0 and clockBehind false.
  - The empty MIRROR/SYSTEM generation warning gets a new DiagnosticCode, SOURCE_EMPTY: for a mirror it goes on SyncResult.warnings with FAILED at stage INDEX; for a system cache it is a start-time warning.
  - A mirror's If-Modified-Since is the local file time, as upki does: the time the live MIRROR generation's manifest was stored.
  - No c2spCache helper: the caller passes the directory.
  - validate() warns when ioDispatcher is exactly Dispatchers.Unconfined (#139).
  - Read metadata.signatures[] like Firefox and accept any entry that verifies under the pinned chain (a code change to #181's client).
  - The compat memory figure is measured from the corpus's signed attachment.size values.
  - Redirects are followed in the fetch layer by one shared RedirectingFetcher that wraps any HttpFetcher and runs every per-hop check: https; no userinfo or port rules; FetcherTls and the host checks; 301/302/303/307/308 on GET only; relative Location; at most 10 hops and no loops; one 30 s deadline for the chain; cross-origin header stripping; the body cap on the final response. The underlying client never follows redirects.
- 2026-11-13 (lead, under the maintainer's decisions): each redirect hop applies the same URL rule as the initial source URL; signatures[] is capped at 4 entries tried, in order, reusing an x5u URL already fetched in the same sync, with more than 4 SCHEMA-rejected; the mirror's If-Modified-Since timestamp lives in the MIRROR generation's meta.json; the memory figures come from the live 2026-11-12 changeset (52 deltas per channel).
- 2026-11-13 (lead, #188 follow-up): a mirror redirect hop is https, no userinfo, query allowed, fragment dropped, no port rule; more than 4 signatures[] entries, or none tried, is FAILED at stage SIGNATURE; a malformed updater.json's dataset members read as absent and count as a store failure.
- 2026-11-13: setup done. FUZZ_ADVISORY_TOKEN and CFL_CORPUS_TOKEN are revokt secrets; geota/revokt-fuzz-corpus is private, with Actions and issues off (maintainer).
- 2026-11-13, #196 F1, revised after the upki/Firefox audit (maintainer): follow Firefox. Any non-anchor certificate's own unsupported signature algorithm counts toward ISSUER_UNVERIFIED, as mozpkix's CheckIssuerIndependentProperties does (pkixcheck.cpp:993; pkixbuild.cpp:106-117). In exchange, ISSUER_UNVERIFIED and NO_ISSUER can no longer be exempted separately, as Firefox puts both errors in one override category (SSLServerCertVerification.cpp:247-252). So a decoy that relabels one as the other changes only the diagnostic. Lead's reading, to confirm in the spec pass: the two share one outcome and one exemption (an exempt() or rule() on either applies to both). This replaces the "leaf only" answer given earlier the same day.
- 2026-11-13 (standing, maintainer): every decision question shows how upki/webpki and Firefox handle the case, and answers are audited against them. An audit of that session's other decisions was kept in the maintainer's notes.
- 2026-11-13, #195 (maintainer): EvaluationRequest takes one platform-verified path, like upki's single webpki VerifiedPath (rustls-upki lib.rs:95-127); Firefox checks revocation inside path building, so it never has a leaf/issuer mismatch either (pkixbuild.cpp:237-247). verifiedPaths(List<List<ByteArray>>) becomes verifiedPath(List<ByteArray>). build() throws IllegalArgumentException when presented is set and presented[0] differs from the verified leaf. This closes r171's fail-open (mismatched leaves accepted under STRICT). Nothing is released, so there is no compatibility concern. Spec line for rev57 (#160).
- 2026-11-13, #196 F2 (maintainer, after the Firefox comparison): anchorIn matches the reported, first-found path, as Firefox applies its anchor-dependent rules (CT, CertVerifier.cpp:312-315) to the one chain it built. "Every found path" is dropped. Candidate order is still open: Firefox's order at every depth (roots, presented, preloaded) versus revokt's (below the leaf, store first, then presented).
- 2026-11-13, #196 F2 order (maintainer): the walker tries candidates in Firefox's order at every depth: store anchors, then presented certificates in index order, then store non-anchors (preloaded). This replaces related()'s per-depth split. The builder first measures the §9 padded-chain fixtures; any new PATH_BUDGET_EXCEEDED is reported before merge.
- 2026-11-14, #195 (maintainer, after the r171 follow-up): a one-certificate verified path skips the keyability gate only when its leaf is byte-equal to an anchor in the snapshot read at entry (step 2's rule); otherwise it is gated like any leaf. Like Firefox (GetCertTrust) and upki (webpki roots), anchor status comes from the library's own store, never from the caller. anchorSnapshotId is non-zero on that route.
- 2026-11-14 (lead, under the maintainer's "follow Firefox" for F1): labels follow pkix's literal order. Any related name-matching candidate with an unsupported own signature algorithm counts, verified or not (CheckIssuerIndependentProperties runs before VerifySignedData). The leaf's own algorithm counts only when an issuer was otherwise found (pkix defers end-entity errors, pkixbuild.cpp:281-292, 354-357). pkix's collapse to UNKNOWN_ISSUER on mixed candidate errors is not mirrored, a divergence. Labels only; verdicts are unchanged because of the shared slot. Order measurement: 66 §9 rows show no change.
- 2026-11-14, #197 (maintainer, after r197's must-fix): on a trust-manager binding (and Revokt.evaluate), any walk NotFound whose fallback failed reads NO_ISSUER(PLATFORM_ONLY), whatever the label; ISSUER_UNVERIFIED appears only on Evaluator.evaluate. UnsupportedAlgorithm still names the OID. Neither reference has a platform layer; this keeps F1 verdict-neutral, as Firefox's single override category is.
- 2026-11-14 (maintainer): #8 closed and #7 not planned. The clubcard port stays 1:1 with upstream, as upki (clubcard 0.3.3 / clubcard-crlite 0.6) and Firefox cert_storage (0.3 / 0.4) use it unmodified.
- 2026-11-14 (lead, under "read signatures[] like Firefox", from r198 on #198): an empty x5u or signature string is skipped like a missing one (Firefox `!x5u`). A null signatures[] element is FAILED at SIGNATURE, as Firefox throws there. Verified carries the records and timestamp it verified, and #137 installs from those.
- 2026-11-14, #137 (maintainer, after the upki/Firefox comparison):
  - Q1: MAX_SYNC_BYTES is removed, as neither upki nor Firefox has a per-sync total. Only the per-file caps and the count caps (MAX_MANIFEST_ENTRIES, MAX_CHANGESET_RECORDS) remain; worst case about 4 GiB from a malicious mirror, accepted.
  - Q2: prune after every INSTALLED (once the flip and updater.json are written), never after a failure. Matches upki (Delete steps after a successful plan) and Firefox (old deltas dropped when a new full installs).
  - Q4: mixed filter encodings are allowed. meta.format is the full's encoding, and each filter is read in its own. Matches Firefox cert_storage and upki.
  - Q5: until #141, #137 always fetches the whole changeset (no _since, no If-None-Match); the cursor is written but not read.
- 2026-11-14 (lead, #137 Q3): generationId's "last applied record" is the last filter in buildIndex placement order (the full, then deltas by (effectiveTimestamp, id)). Neither reference has a generation id. Narrow fixes approved: SignedMeta accepts any non-empty even-length signature (any EC leaf curve per #163), and DatasetGeneration publishes the loader-decoded maximum coverage.
- 2026-11-14 (lead, from r199 on #199): the format check applies to every placed filter. A full or delta whose encoding isn't in engine.formats is FAILED, FORMAT_UNSUPPORTED, at PREPARE, and the previous generation stays. This follows from 'each filter is read in its own encoding' plus the existing refusal of an unsupported full. Firefox would install the files and lose coverage (cert_storage decode failure → NO_FILTER); upki errors on read.
- 2026-11-15, #185 (maintainer): after a security review of the token route, the fuzz job ran as a second user (later replaced by the two-job design). It stays one job. Neither reference runs fuzzing in CI with a write token.
- 2026-11-15 (lead, from r200 on #200): following §6.5's literal text (install is the whole sequence from the body fetch on), an OOM during the body phase also counts storeFailures++. Neither reference has a store-failure counter. Prune with an Absent pointer deletes nothing (a data-loss guard).
- 2026-11-15, #200 (maintainer): a same-<ts> re-sign during the activated-STORE_FAILED retry reuses the stored directory when meta.json differs only in `signed` and index.bin and records.json are byte-equal; it then finishes the flip and the updater.json write. Matches Firefox's equal-timestamp rule (RemoteSettingsClient.sys.mjs:778).
- 2026-11-15, #185 (maintainer): findings go out as an age-encrypted artifact, and the workflow holds no secret at all. A finding fails the run and uploads each minimised crash, encrypted to the maintainer's public key (repo variable FUZZ_AGE_RECIPIENT). The maintainer decrypts locally with rage and files any advisory by hand. The second user, the isolation check, the path locks, the advisory script and FUZZ_ADVISORY_TOKEN are all removed. This replaces the 2026-11-15 separate-user decision.
- 2026-11-15, #185 (maintainer, replaces the same-day encrypted-artifact-only entry, whose notification could go unnoticed): two jobs. Job 1 fuzzes with no secrets. It uploads each minimised finding age-encrypted (ASCII armour) to FUZZ_AGE_RECIPIENT, with its finding hash, and fails. Job 2 runs on a fresh VM with FUZZ_ADVISORY_TOKEN and no checkout of anything but the committed advisory script at github.sha, with no Gradle and no project code. It validates the artifact (names, sizes, armour format, at most 8 findings) and files one private draft advisory per new hash, with the armoured ciphertext inline. Encryption is needed because the artifact moving between the jobs is downloadable on a public repo.
- 2026-11-15, #192 (maintainer): Q2: a strict RFC 3986 parse of Location with no repair; anything malformed fails the hop. It reuses revokt's commonMain X5uUrl grammar as the one shared strict parser (no KMP library exists; OkHttp HttpUrl and ktor Url are lenient WHATWG-style). The fetcher is handed the URL revokt serialised, never the raw header. Q3: hops and the configured mirror URL may use IPv4 and [IPv6] literals as well as DNS names, as reqwest and Firefox allow.
- 2026-11-15 (lead, #192): Q1: a 3xx without Location is returned unchanged, as both references do. Q4: differing duplicate Location headers fail, identical ones collapse (Firefox nsHttpHeaderArray). Q5: the loop key is the resolved URL without the fragment, with scheme and host lowercased and :443 dropped; the path and query compare exactly; the initial URL counts. b192's other readings are accepted: unfollowed statuses are returned unchanged, maxBodyBytes applies per hop, the five named headers are stripped and stay stripped, no Referer, and each hop gets the time left.
- 2026-11-15 (lead, #185, from the security review): FUZZ_ADVISORY_TOKEN moves into a GitHub Environment `fuzz-advisory` restricted to the default branch. The advisory job declares it and runs only when github.ref == refs/heads/main, so a dispatch on another branch can't reach the token.
- 2026-11-15, #141 (maintainer): Q1: every verification failure of a `_since` changeset triggers the one reset-and-retry. That includes an x5u network error, CLOCK_SKEW at X5U, and a change list that can't be merged. The retry reuses the sync's x5u cache, and a failed retry ends with its own outcome and stage. This is broader than Firefox, which retries only on InvalidSignatureError. Q2: with no CRLITE staleness entry there is no metered deferral, and the full downloads; neither Firefox nor upki defers on metered. b141's listed readings are accepted. The corpus-tier acceptance item waits for #113.

- 2026-11-15 #119: crash reports follow #185 (age-encrypted, private draft advisory via the fuzz-advisory environment), not the public security issue and artifacts in the issue text. References, from general knowledge and not checked in-session: OSS-Fuzz keeps crash reports restricted until they are fixed, and Firefox files fuzzing crashes as hidden security bugs. upki at 9821cce has no fuzzing workflow to compare with (checked: .github/workflows has only bench, build, lints, mirror and release).
- 2026-11-15 #194/#207 (maintainer): Q1, when the bootstrap condition fails, MirrorSync returns an internal "not run" value that the loader never publishes, not UNCHANGED (upki has no bootstrap rule; Firefox has no mirror client). Q2, the manifest fetch, a malformed manifest and an over-cap manifest are stage CHANGESET, and spec §7.3 says so in rev58 (upki splits manifest and file errors only by URL, fetch.rs:82-104 vs 290-319). Lead, from r207: bootstrapHolds fails closed (a malformed pointer, an unreadable pointed meta, or any SIGNED gen-*/meta.json); mirror files get §4's body CAP_NEAR_LIMIT; a generated_at past 9999-12-31 is refused, as upki does; the mirror client fails any 3xx except the manifest's 304 (a 304 to a filter request included).
- 2026-11-15 (lead, rev58 from r208): revokt keeps credential headers dropped for the rest of a chain, which is stricter than reqwest (it rebuilds each hop's headers from the original request); no Referer, unlike reqwest's default, which upki doesn't turn off.
- 2026-11-15 (lead, #207 from b194): Q3, spec §9's built-index row says "over 1 MiB" (a built index is always even; rev58). Q4, partly done fixtures use `fixture (x)` test names so specStatus doesn't mark them done.
- 2026-11-15 (lead, #205 from r205/r205b): a directory nothing holds (not live, not pointed) is always completed afresh, keeping only files that re-hash to a placed delta; a held directory with a mismatch stays "holds another generation". This narrows the maintainer-accepted reuse reading. The 304/snapshot note for a persisted store is on #147.
- 2026-11-16 (lead, #205 round 3-4): `StoreLayout.reopen` fails closed. It proceeds only when the pointer is Absent, or Found and not naming the directory, and throws on a Malformed pointer. Accepted trade-off: with a corrupt pointer, a complete orphan at the same `<ts>` fails each sync (FAILED at STORE) until the next `<ts>`. That costs availability, never data, and is preferred over possibly deleting the pointer's `previous`.
- 2026-11-16 (maintainer, after the 2026-11-16 design audit): finish #207 and stop new mirror work (#148); pause #119 and schedule fuzz.yml as the nightly tier; put builders on the 0.2 vertical slice, #110 → #127/#128 → #139 → #143, plus #138. The audit's other recommendations are not decided yet.
- 2026-11-16, later (maintainer): **accept every recommendation of the Fable 5.2 audit.** This supersedes the entry
  above on #207: the MIRROR source is cut (#218), so #207 is parked and closed unmerged, and #194 and #148 are closed
  as not planned. The follow-ups are #210 to #229, tracked with their order in #230. Decisions this reverses or
  narrows:
  - #141 Q1, retry on every verification failure → retry only on a signature mismatch or an unmergeable change list,
    as Firefox does (#224);
  - 2026-11-13, the NO_ISSUER/ISSUER_UNVERIFIED shared slot → one NO_ISSUER rule with a reason (#225);
  - #198, more than 4 `signatures[]` entries fails → try the first 4 and ignore the rest (#223);
  - the exact x5u host and attachment URL → a suffix rule over Mozilla's CDN, reading `base_url` from the server
    (#223);
  - the 24 h rollback window → refuse anything older than the watermark, as Firefox does (#224);
  - #141's metered deferral → dropped until Android (#224);
  - the walker → requires a CA issuer, as webpki and mozilla::pkix do (#225).
- 2026-11-16 (lead, store recovery principle, #236 and #138): **heal, never brick, never delete.** Neither upki nor
  Firefox has a pointer file or an updater record; both heal by fetching again.
  - A malformed `updater.json` reads as absent (§6.5), counted.
  - A read that *throws* writes nothing (#209).
  - With a malformed pointer, a complete target directory is treated as held: compared and reused if it is the same,
    never reopened, rewritten or deleted. The next flip writes a valid pointer.
  - A seed load with a malformed pointer scans the complete directories and skips if any signed generation is not
    older than the seed. Otherwise it installs, and doesn't prune in that load.
  - This replaces the 11-16 trade-off above, where a corrupt pointer blocked every sync until the next `<ts>`.
- 2026-11-16 (lead, #234): the walker follows webpki on anchors: no basicConstraints check on a trust anchor, where
  mozilla::pkix does check one. `pathLenConstraint` and `keyCertSign` are filed as #237. Rule removal before the first
  release is unblocked by #211 pausing RuleGrowability.
- 2026-11-16 (maintainer, #110): trust PGP key CE4B22DFBAE4458F43D3D5D3AD228764EA2E4BE9 (Toast Open Source, rsa4096, 2023-01-05), scoped to com.toasttab.android:gummy-bears-api-26, for animal-sniffer in revokt-jsse. The lead verified it on keyserver.ubuntu.com, with a good signature on the Maven Central 0.16.0 POM; the same key signed 0.15.0. The trust is pinned to version 0.16.0 in verification-metadata.xml, so each gummy-bears bump needs a new trusted-key line.
- 2026-11-16 (lead, #235): a seed load with a malformed or unreadable pointed meta.json gets the same no-delete treatment as a malformed pointer. A store fault is counted once, by Install.previous, not again by the loader. An archive over SeedArchive.MAX_BYTES (256 MiB) is SEED_UNREADABLE, a source fault, not a store failure.
- 2026-11-16 (lead, #242 from r242): beside a malformed pointer, a directory whose meta.json is present but malformed is held (never rewritten or deleted; STORE_FAILED at that <ts>, healed by the next <ts>), matching #178 beside a valid pointer. Only an absent meta.json is staged. A running loader offers liveDirectory() as the healed pointer's previous, when it qualifies, so its fallback survives the heal; a fresh loader's healed pointer has no previous.
- 2026-11-16 (lead, #234 second review): a PKIX fallback path's intermediates must also pass isCa, checked in Decide.path(), so a consumer fallback that skips basicConstraints cannot reopen the non-CA-issuer route. The JDK's CertPathBuilder enforces cA anyway. #237 widened to name constraints and EKU nesting.
- 2026-11-16 (lead, #235 from r235): a seed always compares against every complete directory's timestamp (pointed or not), so it never prunes a newer complete generation. Under an unknown store, a complete directory with the seed's own name is the same generation, so it is installed as it stands (re-hashed, prepared without reopening, flipped, which heals the pointer) instead of Skipped, which would leave nothing live. A seed-named directory with a present but malformed meta.json may be rewritten by the seed (same generation, freshly verified), unlike the sync (#242), which holds it until the next <ts>, because a seed's <ts> only changes with an app update. Store faults are counted once, where they are found.
- 2026-11-16 (lead, #237): the walker enforces pathLenConstraint and name constraints on issuers (both references); keyCertSign when keyUsage is present (mozilla::pkix and the JDK's KeyChecker; webpki ignores it on purpose, so this is stricter than webpki); and EKU on issuers by webpki's rule (none passes, one present must include the request's purpose, internal, default serverAuth).
- 2026-11-16 (lead, #237 R1/R2/R6/R7): the anchor's nameConstraints apply; webpki's name-constraint rule exactly (directoryName/URI fail closed, CN fallback a residual); all issuer checks apply to fallback-path intermediates; a 250,000-comparison name-constraint budget per walk, as webpki's default.
- 2026-11-16 (lead, #235 follow-up): one seed-load rule. (a) A valid pointer whose live generation reads and is not older: Skipped. (b) Otherwise, adopt the newest complete re-verifying directory if it is newer than the seed (flip only), else install the seed; a same-generation seed-named directory is installed as it stands (compared on everything except freshness and signed); a (b) load never prunes or deletes. A valid seed always leaves a live generation.
- 2026-11-19 (lead, #235 third review): a seed adopt never goes below the generation the engine serves; the adopted
  directory must be newer than the seed, not the watermark. An adopt writes `updater.json` with the watermark at its
  max, and re-verifies the signature when the signer leaf matches the seed's. A same-name directory that fails
  re-verification is rewritten from the verified seed, and a rejected directory counts once.
- 2026-11-19 (lead, #249): when a flip fails after activation, the next install's `previous` is the generation the
  engine served before it (when that one qualifies and differs from the new live), not the stale pointer's live, so
  prune never deletes the served generation. It matches #242's malformed-pointer branch. Neither reference keeps a
  fallback generation, so there is nothing to compare with.
- 2026-11-19 (maintainer, #215): trust PGP key 18CD85CBC5C1DB1684C5E59FA8E3B39F19E1CCE7 (Henry Coles, ed25519,
  2023-01-03 to 2029-01-01), scoped to `org.pitest` `pitest`, `pitest-entry` and `pitest-junit5-plugin`; the lead
  verified good signatures on the Central jars. Pitest runs through a `pitest-entry` runner (the Gradle plugin does not
  handle KMP, and the CLI pulls an unsigned jar and a DSA-1024 key), weekly or on dispatch, never as a PR gate.
- 2026-11-19 (lead, #256 from r256): a heal flip (the pointer `Malformed` before the install) never prunes; the next
  install with a valid pointer prunes. Nothing a damaged pointer may have named is deleted by a heal, the same as the
  seed's (b) loads.
- 2026-11-19 (lead, #223 under the maintainer's A-1 acceptance): the x5u and attachment hosts become `allowedDomains`
  (default `cdn.mozilla.net`, matched on a label boundary), with `base_url` read from the server when
  `attachmentBaseUrl` is null, failing closed at ATTACHMENT (rows S1 and S2 in DIVERGENCES.md). An absent or `null`
  signature `mode` passes; a present mode other than `p384ecdsa` still fails (reverses #163; row C1). The positional
  x5u chain is kept, so there is no path search over an unsigned body (X2). The leaf matches any dNSName with no
  wildcard, and only dNSNames are allowed in its SAN (X4). An absent leaf EKU passes; a present one must include
  codeSigning (X5).
- 2026-11-19 (maintainer, #253 review, #261): issuer name constraints in directoryName and rfc822Name form match
  Firefox. webpki refuses an issuer that carries such subtrees (`NameConstraintViolation`; x509-limbo
  `permitted-dn-match`, `nc-permits-email-*`), so the path is `NO_ISSUER`, which `DEFAULT` allows unchecked: a revoked
  leaf below such an issuer was accepted. mozilla::pkix (`pkixnames.cpp`) evaluates them: directoryName as an RDN
  prefix of the subject, rfc822Name against the presented mailboxes. URI and unknown forms still fail closed. R4a, the
  subject `emailAddress` fallback when there is no subjectAltName, and R4b, pkix's CN-ID fallback for a serverAuth
  leaf whose subjectAltName holds no dNSName or iPAddress, are both ported (maintainer); webpki and upki ignore the CN.
  W14 in DIVERGENCES.md.
- 2026-11-19 (lead, #261): the other readings of `pkixnames.cpp` at `cac25a6` posted on #261 are accepted as posted.
  Among them, R3: the iPAddress constraint keeps webpki's mask check, which refuses a mask that is not ones then zeros,
  where pkix applies the mask as written. §10 residual 15 lists it with the other two places revokt stays stricter
  than Firefox there (the 250,000-comparison bound, and a subjectAltName revokt's reader refuses).
- 2026-11-19 (maintainer, #224): the sync rules follow Firefox.
  - **Rollback floor:** when no stored generation loads, the stored watermark is ignored and older signed data
    installs. Firefox imports when its local data does not verify ("prefer stale data over corrupt"); upki has no
    rollback check. With a generation loaded, the floor is max(watermark, live `<ts>`), with no `rollbackWindow`.
    This reverses part of #190.
  - **Retry set:** retry once, as the whole collection, on a signature mismatch, `NO_SIGNATURES`, `NONE_TRIED`,
    `NULL_ENTRY`, or an unmergeable change list. All but `NULL_ENTRY` are Firefox's InvalidSignatureError family. In
    Firefox a null entry throws a TypeError and is not retried, so `NULL_ENTRY` is revokt's addition, harmless because
    the retry must verify. Never on an x5u failure, which narrows Firefox: it retries an x5u HTTP-error body (S6).
    upki never retries.
  - **Dropped:** the metered deferral and the clock rules on signed data, which neither reference has. `CLOCK_SKEW`
    stays for x5u validity only. The far-future `<ts>` residual (STALE fires late) is in §10 and DIVERGENCES.md.
  - **S13:** after a recovery install (no generation loaded, older data accepted), the watermark is lowered to that
    install's `<ts>`, as Firefox's floor is the local data's timestamp. The #273 review noted the alternative: keeping
    the high-water mark would refuse newer-than-held data until the server passed the old watermark.
- 2026-11-19 (lead, #224):
  - **S14, under S13:** a seed installed with no generation loaded also sets the watermark to its `<ts>`, as Firefox
    does after a dump import.
  - **"No stored generation loads" (from the #273 review):** it means the stored generation is absent or malformed,
    never that a read threw. A read that throws writes nothing (#209), so a transient fault never lowers the floor.
    Spec §6.5 and §7.1, row S4.
- 2026-11-21 (lead, #266): `fetch/` and `store/` move to jvmMain with their public types (`MozillaRemoteSettings`,
  `RevoktStorage`), unedited, so their FQNs and the JVM API dump are unchanged. Phase 1 (#267) moved
  `KotlinRevocationEngine` the same way. The walker and `verify/` stay in commonMain (W1), so the linuxX64 compile
  keeps checking the purity of the walker and the content-signature and x5u logic. `LruMap` becomes an internal
  interface made by `expect fun lruMap`, so no expect class remains. The pairs left (`lruMap`,
  `isFatal`/`restoreInterrupt`, `canonicalSubject`) are there for that compile. Rejected:
  - keeping both public types common, which leaves `ReadWriteGuard` behind and splits `StrictUrl` for no target;
  - W2, moving the walker and `verify/` too, which removes two pairs and loses that coverage.

  Source-set layout has no observable behaviour, so no reference comparison applies.
- 2026-11-21 (lead, #222 under the maintainer's B-F9 acceptance):
  - **`SyncFailure`:** one public code per step a sync stops at (22), so the code names the stage and `SyncStage`
    goes. `SyncOutcome` is `INSTALLED`, `UNCHANGED`, `SKIPPED` and `FAILED`. `ClientFailure`, `SignatureFailure` and
    `IndexRefusal` are removed. The leaf verifier and parser enums stay internal, and their value is in the detail
    text and the log. upki has one coarse `FetchError` of about 11 variants with the cause attached. Firefox reports a
    flat UptakeTelemetry status of about 15. A throw outside the store is `INTERNAL_ERROR`, with its cause kept.
  - **`STORE_LOCKED` dropped:** nothing produces it, and neither reference has an equivalent. The enum is growable.
  - **Failures leave `warnings`:** `SyncResult.failure` and its cause replace `SYNC_FAILED`, `SYNC_SCHEMA_REJECTED`,
    `INDEX_INCONSISTENT`, sync-time `FORMAT_UNSUPPORTED` and an over-cap `CAP_NEAR_LIMIT`. `DiagnosticCode` keeps the 6
    configuration codes main produces. Runtime conditions are a new `WarningCode` (`CAP_NEAR_LIMIT`,
    `SEED_UNREADABLE`, `SEED_CHANNEL_MISMATCH`) on `RevoktWarning` (code, dataset, message).
  - **`Finding.Path`:** keeps `status`, one `reason` (`PathReason`: the no-issuer, parse and budget reasons, set only
    for `NO_ISSUER`, `PARSE_FAILED` and `PATH_BUDGET_EXCEEDED`), the issuer keys, the anchor and the source. The walk
    counters go to one DEBUG line. webpki reports one error per failed build, with no counters.
  - **Two PRs:** split by area, both from `main`. #284 has the sync vocabulary and the `DiagnosticCode` split; the
    `Finding.Path` change follows in its own PR.
- 2026-11-21 (lead, then maintainer, #222 §4): the 21 §4 diagnostic bullets main does not produce yet
  (`NO_FETCHING_SOURCE`, `CHANNEL_UNSET`, `STORE_MIGRATED`, `RULE_FLIPPED_THIS_MINOR` and the rest) stay as specified
  behaviour. The enum lines list only produced codes, and a code joins its enum when its producer is built.
  Configuration codes join `DiagnosticCode`; store and seed state codes join `WarningCode`. The maintainer decided not
  to cut those bullets from the spec yet. Neither upki nor Firefox has a configuration-lint vocabulary, so the
  references give no guidance.
- 2026-11-22 (lead, #280 C): when every stored unit of a fuzz target is over its `-max_len`, the weekly prune fails
  closed. `stage --prune` leaves the target out with `::error::` and exit 3, the prune job fails the run once the other
  targets are pushed, and CONTRIBUTING §6 has the hand-trim step. There is no new delete path. When a target has any
  unit within `-max_len`, its over-length units are dropped, with no cut-down copies kept. ClusterFuzz's
  `corpus_pruning_task` replaces the corpus with the `-max_len` merge output, which adds cut-down prefixes, and raises
  `CorpusPruningError` on an empty merge without syncing. ClusterFuzzLite's prune passes no `-max_len` and keeps such
  units. revokt's prune can only delete, so it takes ClusterFuzz's drop and its fail-on-empty.
- 2026-11-22 (#229, design note `docs/design/content-addressed-store.md`, #289):
  - **Q1 (lead):** the pointer keeps `{live, previous}`, as #249 decided. upki keeps the old manifest's files on
    disk; Firefox keeps nothing.
  - **Q2 (maintainer):** the seed-load rule (b) adopt scan stays (#256). An offline start adopts a complete, verified
    generation already on disk, and the watermark is max(stored, adopted `<ts>`). Neither reference scans: Firefox
    falls back to its dump and syncs again, and upki has no pointer. Keeping the scan avoids the rollback window a
    lost pointer would otherwise open.
  - **Q3 (maintainer):** on a lock collision, an unreadable store or a newer layout, the instance runs in memory for
    the process, with the warning and no retry. The accepted costs are the seed's rollback floor and a full fetch in
    every such process. Rejected: throwing, as Firefox's profile lock does (from memory, not checked in source), and
    read-only instances, which the audit deferred. upki takes no lock.
- 2026-11-22 (lead, #226 under the maintainer's B-F7/A-9 acceptance; security review agreed, #291):
  - **One budget:** one count of candidate explorations at 256, charged for each candidate that passes the loop
    check. Each charged exploration makes at most one verifier call. Name-constraint comparisons keep an internal
    250,000 bound in the same budget. `MAX_VERIFICATIONS`, `MAX_RELATED_PER_LEVEL`, `RELATED_BUDGET`,
    `VERIFICATION_BUDGET` and the public `WalkEnd` are removed. An exhausted budget is `PATH_BUDGET_EXCEEDED`, which
    fails closed. webpki has three fatal counters (signatures 100, build calls 200,000, name constraints 250,000).
    mozilla::pkix has one build-call budget (200,000) and reports exhaustion as an unknown issuer.
  - **The first sound path at every depth, the leaf included:** as mozilla::pkix, which stops on a failed revocation
    check because "all paths through this certificate will fail". This is stricter than webpki, where `CertRevoked`
    is not fatal and the next candidate is tried. §10 residual 15 widens: when an unconstrained CA certificate
    holding a recovered key comes first in candidate order, only its key is queried. It also covers a second SPKI
    encoding of one honest key. A holder of such a key can mint a fresh leaf anyway. M2's order, with presented
    certificates before the preload as in Firefox's `FindIssuer`, does not close it.
  - **No unrelated-candidate loop and no `customCanonicaliser`:** neither reference has a relatedness class. A
    misclassified honest issuer goes to the PKIX fallback, then `FALLBACK_LIMIT` or `PLATFORM_ONLY`.
  - **Loop skip:** a candidate whose raw subject and raw SPKI match a certificate already on the path is skipped
    before the budget is charged, as both references do.
- 2026-11-22 (lead, #128, PR #290): `JdkHttpFetcher()` runs over the platform default TLS (#219 superseded the
  issue's `FetcherTls`).
  - **Host check:** each connection gets a hostname verifier that always refuses, and endpoint identification is left
    unset, so `HttpsURLConnection` matches the host against the peer certificate after every handshake, resumed ones
    included. A socket that arrives with an algorithm preset is refused. The first design forced endpoint
    identification instead. The #290 review showed that on Conscrypt a session resumed from a laxer connection then
    skipped the SAN check.
  - **Authentication:** a per-connection authenticator answers proxies only, so a 401 is never answered. upki
    (reqwest) takes proxy credentials only from the proxy URL.
  - **Connections and bodies:** `useCaches` is false and `Connection: close` is sent. Only gzip, x-gzip and identity
    bodies are accepted, and the cap applies while inflating.
  - **Residuals:** JDK transparent Negotiate/NTLM, and the process `CookieHandler`.
- 2026-11-22 (lead, #139 under rev61, PR #293): `dev.revokt.jsse.Revokt` and its builder.
  - **Where the issue and the spec differ, the spec wins:** no `fetcherDelegate`, `FetcherTls`, `Factory` or
    extended-delegate check (#219), and `http` defaults to `JdkHttpFetcher()`. No `meteredNetwork` (#224) and no
    `maxTrustManagers` (0.3). `revocationEngine` is `@RevoktInternalApi` (#220). The URL check covers `baseUrl` and
    a pinned `attachmentBaseUrl`, since the x5u host list is gone (#223). `IO_DISPATCHER_UNCONFINED` joins
    `validate()`.
  - **API:** no `storage(…)` setter in 0.2 (always in memory until the 0.3 store, #221) and no `platformTrust`
    member. `pkixFallback(enabled)` is public. Java gets flat fluent members, and the `sources {}` and `limits {}`
    DSL is `@JvmSynthetic`. There is one remote-settings source and one seed per `Revokt`, as upki has one
    `fetch_url` and Firefox one server pref. `clock` takes a kotlin.time clock or a `java.time.Clock`, and
    `timeSource` is internal. `close()` is #143's.
  - **Engines:** an injected engine may back only one `Revokt` ever, tracked in a weak identity set that `build()`
    registers last.
  - **Behaviour:** `CHANNEL_UNSET` counts the implicit bundled seed, so `Revokt {}` with no channel throws. The spec
    has no default channel, where Firefox picks one by platform. A local data source is a seed that is not `none()`
    after resolution. A cap below its constant throws at `build()`. The seven V and R codes join `DiagnosticCode`.
    `pkixFallback(false)` needs a policy that rejects `NO_ISSUER`.
  - **Source URLs:** `build()` refuses every URL the default fetch path would refuse, so a configuration can't build
    and then fail every sync. A source URL is `https` with a host read by `java.net.URI`, no userinfo, no query or
    fragment, and no port or one from 1 to 65535. A host outside a DNS name, such as one with an underscore, is
    refused, since public CAs issue no certificate for it. Messages name the field and the rule, never the URL,
    which may carry credentials. upki checks nothing, and Firefox accepts any server pref.
  - **`awaitData`:** one rule in Kotlin and Java: a negative duration, `INFINITE`, or one too long for a `Long` count
    of milliseconds throws. The default is an internal 2 s (§5.1), and the per-channel constants are 0.3.
- 2026-11-22 (lead, #127, PR #295; security review approved): `JvmPlatformTrust`, the PKIX fallback and the read
  fallback.
  - **Canonical subjects:** `CandidateIndex` takes `platformTrust::canonicalSubject` (no `customCanonicaliser`,
    which #226 removed).
  - **Bytes:** a fallback path's element 0 is the presented leaf's exact bytes, intermediates map by identity to
    their presented bytes, and the anchor is the snapshot's bytes read. `getEncoded()` is used only for a certificate
    outside the presented set, that is an AIA fetch. In 0.2 the read fallback serves only the anchor snapshot; the
    presented-chain wiring is 0.3.
  - **Internal in 0.2:** `PlatformTrust`, `PkixPathBuilderFallback` and `JvmPlatformTrust` are
    `@RevoktInternalApi`, with no public `platformTrust(…)` setter, under #221's first-consumer rule (as #139 did for
    storage). This changed from the builder's public proposal.
  - **Read fallback:** the §9.2 canon runs only on a `STRUCTURE` parse failure, keeps the `MAX_CERT_BYTES` checks
    and has a Jazzer target. An anchor whose `getEncoded()` throws is dropped. Firefox and webpki require strict DER
    and have no equivalent.
  - **Builder parameters:** the spec's list, otherwise JDK defaults (`maxPathLength` 5, as SunJSSE's
    `PKIXValidator` uses). A malformed presented non-leaf certificate is skipped rather than making the fallback
    null: a null fallback means `PLATFORM_ONLY`, which `DEFAULT` allows unchecked, while a found path still has its
    issuer checked. webpki and mozilla::pkix also skip a bad candidate.
  - **The snapshot fails closed:** an empty, null or throwing `getAcceptedIssuers()`, a null element, or no
    parseable anchor throws `IllegalStateException`, for #143's `start()` to catch (§4's start()-throws line is
    scoped [0.3]). The snapshot's sha256 is over the distinct bytes read, sorted.
  - **AIA** follows the JDK property, untouched and asserted, with a DIVERGENCES row (W16). Firefox preloads
    intermediates, and webpki never fetches. `defaultDelegate` is the default `TrustManagerFactory` algorithm and
    provider, so FIPS providers are respected.
  - **Review follow-ups:** a two-intermediate test pins the bytes mapping, which step 6 doesn't re-check. Keying the
    anchor memo on the snapshot's sha256 and guarding an empty JDK path are #296.
- 2026-11-23 (lead, #143, PR #298; security review approved after one fix): `Revokt.start()` and `close()`. Firefox's
  cert_storage loads CRLite on one serial background queue, and a query before the load gets `STATE_NO_FILTER`.
  `RemoteSecuritySettings.init()` is idempotent and logs its errors. upki's `Verifier::new` reads synchronously, fails
  on no data, and has no thread or close.
  - **Where the issue and the spec differ, the spec wins:** no `CLOCK_BEHIND` (§7.1) and no §6.5 self-check.
    `SEED_PAST_REJECT_THRESHOLD`, `UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP` and `RULE_FLIPPED_THIS_MINOR` join
    `DiagnosticCode`, and nothing joins `WarningCode`. The pre-start trust-manager, storage-identity and factory-lock
    throws are 0.3.
  - **start():** returns `List<PolicyDiagnostic>` (§11), logs runtime `RevoktWarning`s at WARN, and has no
    `StartResult`. One private monitor guards it. A `start()` or `close()` called back from the start thread throws,
    from the CREATED check onwards, the anchor step included: the review found that a logger calling back during the
    anchor step could otherwise reopen a closed instance. `SEED_CHANNEL_MISMATCH` always throws. In the sole-seed
    `ENFORCE` configuration (`ENFORCE`, `NO_DATA` rejected, a seed configured), an unreadable, absent or failed
    un-activated seed throws.
  - **Loader:** one daemon `revokt-loader-<n>` thread, created at `start()`. The join is a bounded wait on the start
    task's latch, up to `awaitData`, and keeps the caller's interrupt. `pending` is cleared at the end of the start
    task. A store read the start task couldn't resolve is re-read by #147's first sync.
  - **close():** flips to CLOSED, stops scheduling, cancels the loader and waits for it with no bound, clears the
    reference, and calls `engine.close()` last. A non-fatal `engine.close()` throw is rethrown after every step,
    since try-with-resources and `use {}` attach it as suppressed; an earlier step's throw wins and carries the
    engine's as suppressed. A second `close()` is a no-op that waits for the first. Firefox's shutdown blocker also
    waits without a bound. The accepted residual is a seed opener that ignores interrupts, which `close()` waits for.
    The okio-backed sources end the load at the next read.
- 2026-11-23 (lead, #221, PR #301, under the maintainer's 2026-11-16 acceptance of audit B-F3 and B-F10): the 0.2
  public API is what a caller of `evaluate` reaches. A type, member or enum value is public once a public member
  produces or consumes it; until then it is `internal`, or `@RevoktInternalApi` where another revokt module uses it.
  webpki keeps a small public surface with private constructors and limits, and Firefox exposes no sync status.
  - **Sync types internal in 0.2:** `SyncResult`, `SyncOutcome`, `SyncFailure`, `RevoktWarning` and `WarningCode`
    go public with `sync()` in 0.3. This supersedes the "ship public" part of #2 (2026-11-05). upki's `FetchError` is
    public only because `fetch()` is.
  - **Construction:** output types have internal builders. `FetchRequest.Builder` stays `@RevoktTestingApi` for
    fetcher tests. Test factories come with a `revokt-testing` module in 0.3, since a new published module is
    ask-first.
  - **Storage:** `RevoktStorage` is `@RevoktInternalApi`, and `StoreLockedException` is internal. In 0.3 the store is
    a sealed type built by factories and never implemented by a consumer. The #229 store design is unchanged. upki
    takes only a cache directory, and Firefox uses the profile directory.
  - **Limits:** only the four caps the builder raises stay public (`MAX_FILTER_BYTES`, `MAX_JSON_BYTES`,
    `MAX_X5U_BYTES`, `MAX_CHANGESET_RECORDS`). `MAX_DEPTH` and the other limits are internal, and constants for
    features not built yet are gone.
  - **Removed until they have a producer:** `CredentialType` and `ExemptionContext.credentialType` (M5),
    `ChainSource.PRESENTED`, and three `Freshness` values (M2). `MozillaRemoteSettings` has no public getters.
  - **Internal for good:** `NoIssuerReason`, `ParseReason`, `KeyabilityClause` and `TerminalKind`, the DEBUG line's
    vocabulary. The 0.3 status counters are keyed by `PathReason`.
  - **Kept:** `Exemptions.and` and `or`. The engine seam's data types and `PathBuilderFallback` are
    `@RevoktInternalApi` with the seam, as #127 did for `PlatformTrust`.
- 2026-11-23 (lead, #147, PR #303; security review approved): polling Remote Settings on the `Revokt` loader.
  Firefox polls every 24 h with no jitter and relies on Push, with a 120 s floor. upki leaves scheduling to the
  packager.
  - **First sync:** it runs in the start task after the seed (§5.1), and `start()`'s join stays bounded by
    `awaitData`, so an instance with no seed can wait briefly for its first data. `pending` clears after it. The
    builder proposed a separate task; the lead kept the spec.
  - **Schedule:** after a poll that didn't fail, the next is 6 h plus U[0, 36 min), and the jitter only lengthens the
    wait. A `FAILED` sync waits exactly the backoff #131 persists. `INSTALLED`, `UNCHANGED` and `ROLLBACK_REFUSED`
    wait the longer of the interval and the backoff. Every delay is clamped to [60 s, 24 h]; the floor stops a
    `Retry-After: 0` loop. The target is computed on the wall clock and waited for on the monotonic one. A sync that
    writes nothing retries in 15 min, in memory only.
  - **Fail closed on an unresolved store read:** while the start task's store read is unresolved, each sync re-runs
    the seed load first and syncs only if that load installs. 0.3's stored-generation load must clear the flag
    (#287).
  - **Conditional requests:** `_since` and `If-None-Match` are sent only when the cursor equals the live
    generation's timestamp; otherwise the whole collection is fetched. This closes the #205 review's case of a 304
    keeping an instance on a fallback. Firefox keys `_since` on its own database, and upki sends
    `If-Modified-Since` only when its local manifest parses. *Superseded 2026-11-26 by #319 (PR #341), below.*
  - **STALE gate:** after the first completed attempt, the seed generation is republished with the gate open (§8).
  - **close():** it blocks the reschedule and interrupts the running sync. A sync waiting on a fetch ends `FAILED`
    and installs nothing, and one in prepare or activate is waited for (#143's residual).
  - **Failures never end polling:** the schedule catches every throwable and reschedules in a `finally`. A fatal
    error is logged at ERROR and then rethrown, since the scheduled task swallows it. A consumer clock that throws
    is a logged failure. The accepted residual is a fatal error inside the timer's own `schedule` call.
  - **Open for 0.3:** after a stale cursor, send the live generation's timestamp as `_since` instead of a full fetch,
    which keeps the delta path, as Firefox does. 0.2 fetches the whole collection.
- 2026-11-23 (#145, PR #306; supply-chain review approved): the seed writer and the `data/seed` build. Firefox ships
  no `cert-revocations` dump and takes CRLite on the first sync, and its periodic Remote Settings dump job verifies
  nothing, relying on human review. upki-mirror checks hash and size only and deploys raw files to Pages.
  - **No Maven for seeds yet (maintainer):** in 0.2 a seed is a `revokt-seed-<channel>` jar attached to a GitHub
    release with attestations, and an app bundles it itself. CONTRIBUTING §9 wanted a separate Portal account that
    owns only a data namespace, but `dev.revokt:revokt-seed-*` would have given that account's token the code
    namespace too, and neither reference publishes its data to Maven. Maven publishing, with its own namespace and
    account, is a later decision. The data licence is in the jar's manifest and a `META-INF/LICENSE-DATA` entry, so
    `verifyPomLicenses` gains no exception.
  - **Verify before write (lead):** the job fetches and verifies as a whole-collection sync does, builds, self-loads
    the archive in memory, then writes it through a temporary file in the same directory, so the final path holds
    either the previous file or the whole new archive. The signed `<ts>` must fall between the default CRLite
    `staleAfter` (3 days) before the version day and that day's end; the review added the lower bound. #149 is to add the
    check that a seed is no older than the last release's.
  - **The archive (lead):** `seed.json` is compact, first and stored, and `filterFormat` comes from the decoded full
    filter (the loader's cross-check is #305). A minimal writer of its own, since `ZipOutputStream` always writes
    data descriptors for deflated entries, gives a fixed entry order, a fixed DOS time and level-9 deflate. The bytes
    are reproducible for the same Temurin 21 build.
  - **Mixed encodings (lead, on the builder's evidence):** allowed, as the sync and the loader read each filter as
    served (the maintainer's #137 decision, as Firefox and upki do). Refusing them would fail the weekly job during
    a V3-to-V4 transition that a live sync installs. Only an encoding the engine doesn't list is refused.
  - **Placement (lead):** `buildSeed`, `SeedJob` and `SeedZip` are internal code in revokt-engine, reached only by an
    explicit call. The job's entry in `data/seed` ships nowhere. The version is `-Prevokt.seedVersion=YYYY.MM.DD`,
    and the attachment base is discovered as a live sync does.
- 2026-11-23 (lead, #149, PR #310; supply-chain review approved): the weekly seed release job, `release-seed.yml`,
  so cooling's `release` prefix covers it. Firefox's periodic Remote Settings dump job runs weekly, verifies nothing
  and gates on human review, and its client ignores an older changeset. upki-mirror builds with `contents: read` and
  deploys with `pages` and `id-token`, with no rollback check or attestation.
  - **Off by default:** a release happens only from main, in the `seed-publish` environment, with
    `SEED_PUBLISH_ENABLED` true and the `dry-run` input false. The maintainer creates the environment and sets the
    variable last; a missing environment would be created with no protection.
  - **One release per run:** the tag is `seed-YYYY.MM.DD`. The draft is created through the API, and its id is kept
    for the upload, the read-back and the publish, with `make_latest=false`. The assets are read back and checked
    against the smoke-loaded jars (`sha256sum -c --strict`) and both attestations, each attached bundle included,
    before publishing. The tag is re-checked before attesting, and its commit is compared with `GITHUB_SHA` after.
  - **Attestations:** SLSA provenance, also attached as `.intoto.jsonl`, plus a seed predicate. The predicate holds
    the signed `<ts>`, each placed record with its hash, the zip's hash and the JDK build, and its type is a document
    in the repository, not `revokt.dev`, which nothing shows the project owns. The predicate is the build's own
    account of its output; what stays independent is Mozilla's content signature, which every load checks.
  - **Monotonic floor:** the job verifies the last published seed's attestation (signer workflow, source ref main)
    and refuses an older `<ts>`. An equal one skips the publish, the first release passes, and a missing or
    unverifiable previous release, or a seed tag without a published release, fails closed. The Gradle re-check of
    the previous content signature is #308, and the smoke load against the oldest published minor is #309.
  - **Runner:** the JDK is a Temurin 21 tarball pinned by SHA-256, with Gradle's auto-detect off. Each job has
    harden-runner egress in block mode. The schedule is Monday 05:41 UTC, with concurrency per ref and no cancel.
- 2026-11-24 (lead, #144, PR #316; independent review approved after one fix): the §9.1 walker fuzzer, the 0.2
  release gate. Neither webpki nor mozilla::pkix fuzzes path building: their fuzz targets are parsers. Both
  unit-test budget exhaustion and detect loops by subject plus SPKI.
  - **§9.1 follows the code after #226:** P2's Budget clause is stated on the decision's keys. P3's limit hit is any
    walk `Budget` or any `PATH_BUDGET_EXCEEDED`, `FALLBACK_LIMIT` included. P8's clauses hold at the decision level
    only up to `FALLBACK_MAX_PRESENTED` (8) presented certificates. `DropIntermediate` gives `NO_CANDIDATE` only
    when the leaf's own issuer is dropped, and `UNANCHORED` otherwise.
  - **The certified bridge:** a mutation holding an anchor-certified CA key can complete a broken path. P3 excludes
    that case only when the honest walk is `NotFound` and the mutated walk is `Found`, and then asserts that the
    verdict follows the CRLite answer for the honest key, which P2 requires. Such a key holder can mint a fresh leaf
    anyway (§10 residual 15).
  - **Residual 16 (corrected by the review):** `FALLBACK_MAX_PRESENTED` counts presented certificates, while
    mozilla::pkix's `MAX_SUBCA_COUNT` caps the path it builds. So a padded chain, with more than 8 presented and a
    short real path the walker can't build, is accepted by Firefox and rejected under `DEFAULT`, even on a
    trust-manager binding. Example causes are an unsupported algorithm, a missing intermediate that Firefox's preload
    would supply, or a misclassified issuer. It follows from #226's limit, and the lead's first comparison, which
    called revokt narrower, was wrong.
  - **Tests only:** the stronger P6 (verifications equal depth + 1) and P2's issuer-identity clause stay out of the
    spec. The gate record is the nightly fuzz batch after merge.
- 2026-11-24 (lead, #322, PR #323; independent review approved after one fix), from the maintainer-authorised fuzz
  triage of GHSA-m4x5-jjf8-642j: an x5u host, and a Builder host, is a run of labels that each start and end with a
  letter or digit, and the last label starts with a letter. The old rule let `java.net.URI` read no host where the
  oracle read one (for example a label of `-`). The fetcher still reached the checked host, so the fix restores the
  invariant that every JDK parser reads that host.
  - **References:** webpki also refuses a leading or trailing hyphen, and refuses only an all-numeric last label.
    WHATWG URL parsing, and so Firefox, accepts more. The binding parser is `java.net.URI` (RFC 2396 `toplabel`),
    which `JdkHttpFetcher` uses, so revokt follows it.
- 2026-11-24 (maintainer, #321, PR #324; independent review approved after one fix): "only report it if its an
  actual issue and not a failure to run the tests".
  - **The memory limit:** the fuzz job's `-rss_limit_mb` goes from 1024 to 2560, ClusterFuzz's libFuzzer
    `DEFAULT_RSS_LIMIT_MB` and OSS-Fuzz's documented 2.5 GB per-input limit. It is not a default for every engine:
    OSS-Fuzz's Centipede uses 4096. Kover is off while fuzzing. The 16 drafts of 2026-11-21 and 2026-11-22 were
    RSS-limit OOMs at the JVM's own footprint (1107–1804 MB) and were closed as not vulnerabilities.
  - **Reproduce before filing:** the job replays the empty input as a control, then each crash, timeout or OOM input
    alone. An advisory is filed only for an input that fails again while the control passes, as ClusterFuzz re-runs
    a crash to check that it reproduces. Anything else is a run failure: a red job and sealed logs, no advisory.
  - **Gate record:** the 0.2 walker-fuzzer gate (#144) passed in the nightly runs of 2026-11-24 (45412705975) and
    2026-11-25 (45624833898) on 4714c68, all 17 targets clean, `WalkerFuzzTest.walk` included.
- 2026-11-25 (lead, #305, PR #326; independent review approved, two nits applied): a seed's `seed.json`
  `filterFormat` must name the decoded full filter's encoding, else `SEED_UNREADABLE`, like every other header check.
  A delta may still be in another listed encoding (#137). The check runs only on a seed that installs, as the existing
  listed-encoding rule does. The writer derives the field from the same full, so the seeds we write are unchanged.
- 2026-11-25 (lead, #296, PR #327; lead review): three fail-closed checks on the PKIX fallback's output. The anchor
  memo is keyed on the snapshot's id and `sha256`, so a hand-built snapshot that reuses an id is parsed again. The
  JDK's empty path for a target that is itself an anchor is no path. Each element's issuer must equal the next
  element's subject under `X500Principal` equality. webpki and mozilla::pkix build linked paths by name; the last
  check holds the JDK's builder to the same shape.
- 2026-11-25 (lead, #308, PR #328; independent review should-fix, then approved): the weekly seed job re-verifies
  the previous seed release before it trusts its `<ts>` as the floor, as Firefox's `RemoteSettingsClient`
  `_importChanges` re-verifies its local data (`verifySignatureLocalData`) before it ignores an older changeset.
  - **What it checks:** only what does not depend on the format, so a `seedFormat`, schema or `filterFormat` change
    cannot strand the job. That is `seed.json`'s `channel` alone, the content signature with the archived x5u
    validated to the pins, validity at the signed `<ts>`, and the canonical payload, through the engine's own
    functions (`verifySignedRecords`, shared with the seed loader). The review found that the first version's full
    seed load would have made every earlier release unreadable after such a change.
  - **Divergences from Firefox:** a previous release that does not verify fails the run, where Firefox imports the
    older data ("we prefer stale data over corrupt/tempered"). Validity is checked at the signed `<ts>` against the
    archived x5u, where Firefox checks at `Now()` against an x5u it fetches.
  - **Signer scope:** the content signature names no collection, since one signer serves every security-state
    collection, and Firefox binds the collection only by the URL it fetched. The floor adds no schema check. The
    attestation binds the jar to the job that fetched `cert-revocations` and schema-checked it in its full
    self-load, and a compromised publisher could only raise the floor, which stops publishing.
  - **Also:** the job's `GH_TOKEN` is kept out of Gradle. A pin rotation makes the previous release unverifiable,
    and recovery is then the maintainer's.
- 2026-11-25 (lead, #287, the implementation of the #229 design; spec PR first, per CONTRIBUTING §1.2): the store
  becomes content-addressed: blobs named by their signed SHA-256, one generation file named by its own SHA-256, and
  `current` as the one write that makes a generation live (§6.5; DIVERGENCES T1, T2). Q1 to Q3 stand as recorded for
  #229 above.
  - **Moot:** #200 (a same-`<ts>` re-sign reused): a re-signed collection is another file. #205 and its rounds 3 and 4
    (an orphan completed afresh; `reopen` failing closed): nothing is reopened. #236 and #242 (directories held beside
    a malformed pointer): nothing is rewritten, and prune deletes nothing there.
  - **Widened:** #201's re-hash before reuse covers every blob, deltas included. **Restated:** #235 (the adopt scan,
    now over generation files; "a (b) load never prunes or deletes", now every seed load at `start()`). **Kept:** #249
    (the served generation is the first `previous` candidate), #256 (no prune after a heal flip), #209 and #224.
  - **Prune beside an unreadable pre-install pointer (B2):** a sync install whose pointer read `Found` before it, but
    named a generation that fails Load's steps 1 and 2, does not prune; the next install over a pointer that loads
    does. This diverges on purpose from upki, which reads the old manifest with `.ok()` (`fetch.rs:64` at `9821cce`),
    and from Firefox, which clears local data that fails verification (`RemoteSettingsClient.sys.mjs:1286-1291` at
    `cac25a6`), under the fail-closed rule (#230). A newer generation file is kept when it passes steps 1 and 2 (B3).
  - **Start (B4, B5):** the recovery chain decides on each candidate's `<ts>` against the seed's and loads only the
    winner in full, as Firefox compares its local timestamp with the dump's before importing (RSC:460-461, 520-546).
    Residual: a stored generation older than the seed is not decoded at `start()`. The sole-seed `ENFORCE` check reads
    the pointer and its `live` file through steps 1 and 2 on the calling thread, as Firefox's `hasLocalData` reads only
    a timestamp.
  - **The generation file (B6, B8):** an optional hashed `seedFormat`, present exactly for a seed's generation, so
    `DataState.seedFormat` survives a restart. A file over `maxJsonBytes` + 64 KiB is `FAILED` with `STORE_FAILED`,
    counted, with a `WARN` naming the cap; the cap at read is the reading process's. Neither reference caps local state.
  - **Install and sync (B7, B9):** the load-back re-reads and re-hashes the file and every blob and keeps the index
    built from the same bytes, so an install still decodes its filters once beside the index build (Firefox's
    cert_storage loads a filter back once after writing it, `cert_storage/src/lib.rs:513-517`). The delta base is the
    served generation's file, re-read at each sync, as Firefox merges over what it serves (RSC:740-748).
  - **Kept as §8 states (B10):** a `SKIPPED`/`BACKOFF` sync is an attempt and opens the seed's `STALE` gate. Firefox's
    backoff records no check (`remote-settings.sys.mjs:381-396`), but opening the gate only lets `STALE` fire.
  - **Deferred to #330 (B11 to B13):** `JvmStorage` (directory fsync at open and on create, the temp sweep, the lock,
    `store.version`) and the in-memory entry points; #287 writes the §3 and §4 text only. `RevoktState.readOnly`,
    `READONLY_POLL_INTERVAL` and the `STORE_LOCKED` sync result go. §6.4's `MAX_CHANGESET_RECORDS` (now in [core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage)) reads 1,024, and
    §6.3's reserved attachment names stay (B14).
  - **Process (B1, B15):** the spec lands first, as its own PR (CONTRIBUTING §1.2; the issue had it in the code PR), then
    the codec, the store switch and the `start()` recovery chain, each on `main`. The air-gapped `sync()` of a replaced
    seed prunes as a sync install does, which is spec text only until that path is built.
  - **From the independent review of the spec PR:** a damaged pointer counts `storeFailures` and raises no warning, and
    `STORE_UNREADABLE` means only that the instance runs in memory (the lead's option (a); neither reference warns
    there). Any read prune makes that throws stops it with nothing deleted. A start counts each fault once: the adopt
    scan passes over a generation the chain already failed to load. A generation file reads only as its own canonical
    bytes, so a change to the canonical encoder's output is a `store.version` change.
- 2026-11-26 (lead, #287, PRs #332, #335 and #336; each with an independent review and fix rounds): decisions from
  building the store switch and the `start()` recovery chain.
  - **Load time (B16):** `start()`'s load runs over §6.4's columns (now in [core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage)): 25 ms on `compat` and 43 ms on `default` under
    HotSpot's JIT, about 1.5 to 2.5 times the estimate, with ART not yet measured. As design note §16 planned, the
    fallbacks are a follow-up, #333, which measures on ART first. §6.4's numbers stay until then. upki persists
    `index.bin` (`fetch.rs:337-376`, `index.rs:69-80`); Firefox keeps no index, and each filter carries its own coverage
    (cert_storage `lib.rs:521-534`).
  - **The repairs (B17):** an `UNCHANGED` whose pointer does not name the served generation re-flips it, to
    `{live: served, previous: by the candidate rule}`, after Load's steps 1 to 3, and never prunes. When the served file
    fails those steps, the sync heal-installs the collection as served instead: it reuses every blob that re-hashes and
    publishes epoch + 1 with the same `generationId`, since a re-signed collection can rebuild to another file name.
    Both report `UNCHANGED`, since what is served does not change, and both write the cursor, `lastVerified*` and the
    watermark as the install of that `<ts>` does. A repair that fails is `FAILED` with its own failure. Firefox
    re-imports a full changeset when its local data does not verify (RSC:1286-1300); upki has no pointer.
  - **Counting and the pointer (B18):** a store fault is counted once, where it is first found, at sync and at
    `start()`. A sync records the delta-base fault, the step-3 fault of a re-flip that falls through, and the blobs of a
    generation it rewrites. A `start()` counts across all its passes with one shared fault set, and `recover` returns
    the count. A pointed `UNCHANGED` rewrites `updater.json` when the cursor or the watermark is behind `<ts>`, which
    repairs a crash between the flip and that write. A re-flip never replaces a pointed `live` that is newer than the
    served generation and passes steps 1 and 2, so the pointer never moves back. Neither reference keeps a pointer:
    this follows revokt's no-rollback rule.
  - **The `start()` chain (B19):** a `previous` older than the seed is never decoded at `start()`; it is left to the
    seed. When the pointed `live` fails to load, the seed's install lowers the watermark to the seed's `<ts>`, as
    Firefox's floor drops after a dump import (RSC:1292-1300) and as §6.5 says. Residual: a one-off engine refusal at
    start lowers the floor too, and once #330 lands that persists. The chain's bound is the number of stored
    generations plus 2, and running out leaves the read unresolved, which fails closed. Once the chain has served a
    `previous` not older than the seed, the seed's second pass still runs rule (b), but over the other generations
    only. Residual: in that case `previous` and the adopted generation are both decoded, which needs a failed flip and
    rolls nothing back. The review's other start points are follow-up #338.
  - **From the independent review of #337 (#334):** `close()` waits for the loader thread itself to exit as well as
    the pool's termination, which the JDK signals first. The remaining wait on consumer code is the JVM's
    uncaught-exception handler, after a JDK-internal `Error` kills the worker. That is a residual, since no revokt
    path reaches it.
- 2026-11-26 (maintainer, #338): B19 is confirmed as built. When the pointed `live` fails to load at `start()`, the
  seed's install lowers the watermark to the seed's `<ts>`, as Firefox's floor drops after a dump import
  (RSC:1292-1300). Once the store is durable, that lowered floor persists. This is the intended behaviour, not a
  residual.
- 2026-11-26 (lead, #319, PR #341; independent review, one fix round): `_since` is the served file's own `<ts>`, read
  from the same file that is the merge base. It is sent only while that file loads, its `<ts>` equals the snapshot's
  live `<ts>`, and the pointer names it. The `updater.json` cursor is never sent, so the #205 hazard cannot occur.
  `If-None-Match` is sent only while `updater.json`'s cursor and watermark are at or past that `<ts>`, so an unsigned
  304 never stands in for B18's repair, which is written only from a changeset that verified. The first sync after
  every seed install is now a delta. Firefox keys `_since` on its local data's own timestamp, the dump's after an
  import (RSC:744-769, 1164). upki keys `If-Modified-Since` on its local manifest (`fetch.rs:64-80`). The review's
  live check found that production answers `If-None-Match` with a 200 and no `ETag` (Appendix A).
- 2026-11-26 (lead, #330, PRs #342 and #344; independent review of each, with three fix rounds on #342 and two on
  #344): the durable `JvmStorage` and its start integration. The public surface is #340.
  - **Durability:** stricter than both references, neither of which fsyncs (upki `fetch.rs:430-447`; Firefox's rkv
    SafeMode writes and renames with no fsync). Each write goes to a temp file, which is forced, atomically renamed
    and followed by a fsync of its parent. Every directory under the root is fsynced at open, and the parent of each
    directory created. The Windows rename retry is bounded at 1 s.
  - **Temp files:** `<segment>~<32 hex>`, with no pid, since `ProcessHandle` is missing from the API-26 signature.
    `lock()` sweeps them before `store.version` is read.
  - **The lock:** `FileChannel.tryLock` on `.lock`, tried every 100 ms for 1 s and never deleted, as Firefox keeps
    `.parentlock` (`nsProfileLock.cpp:206-241`). A second process runs in memory with `STORE_LOCKED`, where Firefox
    refuses to start. `.lock` is checked with lstat and must be a regular file, then opened for reading and writing,
    which closes a FIFO race. The in-process lock table and the store registry key on `.lock`'s `fileKey()`, so a
    hard link or a bind mount cannot drop a held lock.
  - **Trust:** the root's mode, then its owner, are checked before the probe is written. Every directory under the
    root follows the same rule and is checked before it is swept. Any other failure in `lock()` is
    `STORE_UNREADABLE`. Below the root's real path no link is followed, and a read through one throws (#236). Keys
    are lowercase only. A directory that holds a `.lock` is another store: `names()` and the sweep skip it, and every
    read, write or delete through it throws. Residual: a check-then-use window that only the owner, or the group
    under `OWNER_OR_GROUP`, can race.
  - **`store.version` (fail closed, #230):** an empty root gets `1` written. A non-empty root with no
    `store.version`, or with one that is malformed or cannot be read, is `STORE_UNREADABLE`, and the store is left
    untouched but for `.lock`. The spec's earlier rebuild would have deleted files in a caller's directory that is not revokt's.
    Higher is `STORE_NEWER_LAYOUT`, then `IN_MEMORY` or `REBUILD`. Lower is `STORE_MIGRATED`. A rebuild deletes the
    other keys first and writes the version last, so an interrupted rebuild runs again at the next start. Firefox
    opens a newer IndexedDB as unusable and reads its dump (IDB:189, RSC:571-597). upki's `index.bin` magic refuses
    an unknown version without deleting anything (`index.rs:84-94`).
  - **Lifecycle:** once the loader has started, only `close()` releases the store, after the loader has stopped. If
    the loader's stop throws, the lock stays held. 0.3 has no read-only, promotion or storage-fallback modes: the
    in-memory fallback covers a second instance.
  - **CI:** every test's result is printed in the CI logs (#343), so a matrix leg shows which tests ran. Builders
    never pass `--no-verify` (#345).
- 2026-11-27 (maintainer, PR #348; independent supply-chain review, two nits): Gradle 9.7.0 → 9.9.2. Kotlin stays at
  2.4.21, the latest stable. Gradle Inc.'s new signing subkey `F3FF33E96F18AA62DD580F9651FBF517CE6D6B80` (primary
  `EA96F38569C044AAEF7FCF732887F479B0B9771A`, created 2026-08-14) is trusted, scoped to
  `org.gradle.kotlin:gradle-kotlin-dsl-plugins:6.7.13`. The old key `1BD97A6A…` is revoked as superseded (gradle/gradle
  `KEYS.md`). Because the trust is version-scoped, each later bump that moves `kotlin-dsl` needs a new version entry and
  a key check. The build runs ahead of KGP 2.4.21's tested range, whose newest is 9.7.0, with no compatibility warning;
  revisit at Kotlin 2.5. The stale 6.7.3 and Kotlin 2.4.0 verification entries are pruned, after a regeneration from
  empty on both versions. 9.9.2's embedded Kotlin 2.4.21 also removes the Kotlin 2.4.0 behind Dependabot alert #1,
  which #275's constraint had already fixed.
- 2026-11-27 (maintainer, #338, PR #350): the start chain's three follow-ups from #336's review, each as the builder
  recommended. upki is `9821cce`; Firefox is `cac25a6` (CS = `security/manager/ssl/cert_storage/src/lib.rs`, RSC =
  `services/settings/RemoteSettingsClient.sys.mjs`).
  - **A restart is a first start for the seed's age (B24):** when the start task's store step ends on a stored
    `fromSeed` generation (`live`, `previous` or adopted), its signed `<ts>` becomes the seed's for
    `SEED_PAST_REJECT_THRESHOLD`, which `start()` returns and the loader logs, as for a seed this start installed. It
    is taken once, from the generation the step leaves served, so a step that serves a seed `previous` and then adopts
    a synced generation reports none (r350's review). A stored synced generation does not trigger it; `STALE` covers it.
    Firefox checks CRLite's freshness on every query against the stored time of its last update (`is_crlite_fresh`,
    CS:464-483, 10 days), so a restart behaves as a first start, and it has no start-up diagnostic. upki has no age
    rule and logs the manifest's `generated_at` at `INFO` (`upki/src/revocation/mod.rs:124-141`).
  - **The unresolved re-read backs off (B25):** while the start task's store read stays unresolved, each sync's re-read
    that leaves it so waits §7.1's computed failure backoff over the consecutive re-reads, 15 min doubled up to 6 h,
    held in memory and reset once the read resolves. Every retry is still a full re-read, and nothing is remembered
    between them, so no candidate is skipped on remembered state. Remembering the failures was rejected: a blob that a
    failed seed install rewrote, or an engine refusal that was transient, would then fall to the seed, whose install
    lowers the floor (B19). It does not wait for #333: it bounds the number of re-reads, not their cost. The trade:
    nothing is live while the read is unresolved, so `NO_DATA` rejects, and a transient fault heals up to the current
    wait later (at most 6 h; a restart re-reads at once). Firefox reopens a cert_storage database that fails to open on
    every query (`get_security_state!`, CS:1288-1300), decodes a filter once per open (CS:216-250, 521-533) and never
    retries one that fails to decode until the next download (CS:527-532); its sync, whose local read throws, fails
    (RSC:743-751) and is retried at the next 24 h poll. upki keeps no retry state and re-reads the index and every
    filter it consults on each check (`index.rs:69-155`, 311-323).
  - **The sole-seed `ENFORCE` cost stays (B26, B5):** a `live` that passes Load's steps 1 and 2 on the calling thread
    but fails step 3 or 4 on the loader, beside a seed that does not install, leaves no generation after `start()`
    returned. The start task logs one `ERROR` naming `SEED_UNREADABLE` and `NO_DATA`, also when its store read threw
    and stays unresolved (r350's review: `NO_DATA` rejects there too), but not while `close()` interrupts the loader.
    With 0.3's `state` it is
    `SEED_UNREADABLE` on `RevoktState.warnings` beside `generationId == null` and `pending == false`, the triple
    `NO_DATA_AT_FLIP` already reads, so no new code value. With a fetching source the first sync installs the collection
    and heals it. Reading steps 3 and 4 on the calling thread (undoing B5 and B16) and a JVM `start()` that throws after
    its join (after the flip, and Android does not join) were rejected. upki matches: `rustls-upki`'s
    `ServerVerifier::new` reads only `index.bin`'s header and fails only on `NoData` (`rustls-upki/src/lib.rs:70-75`),
    and a damaged filter fails each check as a hard error (`index.rs:311-323`, `lib.rs:132-136`). Firefox drops a
    filter that does not decode with no log (CS:527-532) and answers `STATE_NO_FILTER` (CS:557-563).
- 2026-11-28 (maintainer, #333): `start()`'s load after the store switch, measured on ART and brought down. upki is
  v1.0.1 `9821cce`; Firefox is main `86c8e13` (CS = `security/manager/ssl/cert_storage/src/lib.rs`).
  - **Load reads coverage alone (B27, fallback (a) of design note §16):** on an API 31 arm64 emulator, #287's Load,
    which decoded every filter for `buildIndex` and again in `prepare`, ran 86 ms cold and 360 ms interpreted on
    `compat` and 112 and 621 ms on `default` (the 2026-11-27 measurement: 91, 370, 113 and 631; before #287 61, 199,
    76 and 338), over §6.4's estimate (now in [core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage)). Load at `start()` now reads each filter's coverage alone, the first field after
    the 2-byte prefix in v3 and v4, through a coverage-only read in revokt-clubcard's Apache glue that reuses the
    port's v4 `CRLiteCoverage` reader and the v3 reader's coverage map, so no MPL file changes. It has its own Jazzer
    target, `ClubcardCoverageFuzzTest`, differential against the whole decode. `prepare` is the one decode; a body
    that does not decode past its coverage fails there, in the `Failed` arm `serveStored` already had, and the chain
    falls down as for a failed load. The result, the same shapes measured interleaved with the old Load: `compat` 73
    ms cold, 28 warm, 190 interpreted; `default` 86, 51 and 332. §6.4's load columns are these numbers, labelled
    emulator lower bounds. HotSpot's JIT total drops from 25 to 18 ms on `compat` and 43 to 31 ms on `default`
    (`StoreLoadTimeTest`). Fallback (b), storing `index.bin` as a blob the generation file names, was not taken, so
    `index.bin` stays derived. upki persists an unhashed `index.bin` built by fully decoding each filter at fetch
    (`Index::write`, `index.rs:156-235`; `PlanStep::SaveIndex`, `fetch.rs:337-376`) and has no start load:
    `Store::check` (`mod.rs:75-78`) reopens `index.bin` per check, reads its header (`index.rs:69-150`) and decodes
    only the filters that match (`index.rs:245-350`). Firefox keeps no index: `Filter::load` decodes each filter once
    (CS:132-149) and reads coverage from the decoded filter at query time (`in_universe(clubcard.universe())`,
    CS:151-178), loading the full filter at database open (CS:247, 520-533) and the deltas on a background queue
    (`BackgroundReadDeltasTask`, CS:1084-1135, 1152-1167); its per-filter SHA-256 is for reporting only
    (`get_crlite_filter_hashes`, CS:335).
  - **The adopt scan and installs decode whole (B27, adopt scan (i)):** the adopt scan writes `updater.json` and flips
    `current` before anything is prepared, so it keeps the whole-decode `buildIndex` and never adopts a generation
    `prepare` would refuse. Installs (sync, seed, heal) keep it too, so this binary never writes a generation whose
    filter does not decode; such a filter fails a sync with `FILTER_UNREADABLE`, and a seed with `SEED_UNREADABLE`,
    before the generation file is written, as upki builds its `index.bin` only from filters it has fully decoded
    (`index.rs:156-235`).
- 2026-11-28 (maintainer, #354): the 0.3 scope of the trust manager, sync and state, D1 to D7 of #354, which #356 to
  #362 build. upki is `9821cce`, where the `rustls-upki/src/lib.rs` and `upki/src/revocation/mod.rs` line numbers
  below were checked for this entry. The Firefox points marked "fetch summary" come from summaries of mozilla-central's
  `RemoteSettingsClient.sys.mjs` and `remote-settings.sys.mjs`, with no line numbers, and were not read as source.
  - **The trust manager is 0.3 scope (B28, D1):** §11's 0.3 row names `RevoktTrustManager` (flow steps 0 to 4),
    `RevoktCertificateException`, `sslContext()`, the enforcement and policy setters, `resetState()`, listeners and
    `refreshAnchors()`, which §4 already specified and no row scheduled. Nothing is cut and §4's text is unchanged.
    upki ships its check as a rustls `ServerCertVerifier` (`ServerVerifier`, `lib.rs:23, 140`, with the check at
    `:92-137`), the trust-manager equivalent, and Firefox checks CRLite inside its certificate verifier: both make the
    verifier the product, not a separate evaluate call.
  - **The clock-behind fixture reference is dropped (B29, D2, option (a)):** §11 and `test-plan.md` no longer cite a
    [0.3] content-signature item "the restart with the clock behind", which #273 deleted with `clockBehind`.
    Restating it as a plain row (b) was declined for the smaller core. Neither reference reads the local clock against
    signed data (DIVERGENCES S11): upki only logs the manifest's `generated_at` (`mod.rs:124-141`), and Firefox
    compares only the x5u validity with `Now()`.
  - **`start()` returns `Unit` from 0.3 (B30, D3, option (a)):** its diagnostics are only on `state.diagnostics` and
    `state.warnings`. Keeping `List<PolicyDiagnostic>` (b) would duplicate `state`; 0.x allows the break and nothing is
    released. Firefox's `RemoteSecuritySettings.init()` returns nothing, is idempotent and logs its errors (#143,
    above). upki's `ServerVerifier::new` returns a `Result` and fails only on `NoData` (`lib.rs:44, 70-75`; B26).
  - **A `sync()` during a sync gets that sync's result (B31, D4):** like Firefox's `maybeSync()`, a `sync()` that
    arrives while a sync is running gets that sync's `SyncResult`, and no extra sync is queued. This replaces the
    draft's "at most one pending" recommendation, which queued one more sync after a running one. The spec reads
    "queued or running", the start task's first sync included, so a call that finds a sync waiting joins it too (#356's
    row: a `sync()` during the start task returns after it, with one fetch). The trade: a call that arrives after a
    sync started gets a result that may not reflect data changed since (a replaced seed, #363). Firefox (fetch
    summary): `RemoteSettingsClient.maybeSync()` returns at once with a warning while `_syncRunning`, so a second call
    is neither queued nor awaited, and `pollChanges()` has no in-progress guard. revokt differs in one point: the
    joining call returns the running sync's `SyncResult`, where Firefox's dropped call has no result of its own. upki
    has no in-process sync: `upki fetch` is a CLI the packager runs, and two fetchers on one directory race
    (DIVERGENCES T4).
  - **`Evaluator.evaluate` counts and emits nothing (B32, D5, option (a)):** `Revokt.evaluate` and the trust-manager
    paths count, emit and run the shadow policy; counting both (b) was declined. rustls-upki has no counters, status,
    callbacks or report-only mode (fetch summary of `lib.rs` on `main`): at `9821cce` its `Policy` is `{missing_data,
    cert_not_covered, cert_has_no_scts}`, each an `Outcome` of `Allowed`, `TreatAsRevoked` or `Error`
    (`lib.rs:243-287`). Firefox records CRLite results as telemetry inside its certificate verifier, so every
    verification it performs is counted; which callers that includes was not verified.
  - **`onStateChanged` is conflated and distinct (B33, D6, option (a)):** it is delivered as the `StateFlow` is, so a
    slow listener gets the latest state and may skip intermediate ones, and the Java and Kotlin views agree; every
    state in order through a queue like the event ring (b) was declined, since `state` holds slow-changing fields
    only. upki has no listener. Firefox (fetch summary) sends observer notifications per poll
    (`remote-settings:changes-poll-start`, `remote-settings:sync-error`, `remote-settings:broken-sync-error`,
    `remote-settings:changes-poll-end`) and a per-client `sync` event `{current, created, updated, deleted}`, emitted
    only when listeners exist; its state is read on demand through `RemoteSettings.inspect()`, not pushed. Events per
    change and state on request is closest to (a).
  - **`RevoktStatus.unsignedData` is removed (B34, D7):** every generation is Mozilla-signed since #218 cut the MIRROR
    and SYSTEM sources, and under the first-consumer rule (#221) a member nothing produces is not public. A future
    unsigned source adds it back, which is not a break. Firefox serves only signed Remote Settings data; upki's mirror
    data is unsigned, and it has no such counter.
- 2026-11-28 (maintainer, #356): **a sync while the store read stays unresolved ends `FAILED` with `STORE_FAILED`
  (B35).** While the start task's store read is unresolved, a sync re-reads the store and, if the read still does not
  resolve, fetches nothing, writes nothing, and its `SyncResult` is `FAILED` with `STORE_FAILED` (§5.1 "The sync
  schedule"). A new `SKIPPED` code was declined: a sync that has no local state to trust has failed, and it adds no
  enum value. `consecutiveFailures` does not advance, since nothing is written; the in-memory re-read backoff (15 min,
  doubled per re-read up to 6 h) is unchanged. Firefox fails a sync whose local read throws, and retries it at the
  next poll (`services.settings.poll_interval`) (`services/settings/RemoteSettingsClient.sys.mjs:743-751, 928-944`
  at `cac25a6`); upki has no in-process sync to compare (B31).
- 2026-11-28 (maintainer, #356): **an explicit `sync()` re-reads at once during B25's wait (B36).** While the start
  task's store read stays unresolved, B25's backoff (15 min doubled per re-read, up to 6 h) paces the loader's own
  re-reads only; a `sync()` the caller asks for re-reads now, like any explicit sync that ignores the poll interval
  (§5.1), and the next wait doubles from it. Honouring the wait, with a `FAILED`/`STORE_FAILED` and no re-read inside
  it, was declined: the caller asked. The cost is bounded by the caller's own pacing: the WorkManager worker retries
  on WorkManager's exponential backoff, and a lifecycle observer syncs once per foreground. Firefox runs an explicit
  sync whenever it is called, whatever its poll timer, and a sync whose local read throws fails again
  (`services/settings/RemoteSettingsClient.sys.mjs:743-751, 928-944` at `cac25a6`; B35); it also reopens a
  cert_storage database that failed to open on every query (CS:1288-1300, B25). upki has no in-process sync (B31).
- 2026-11-28 (maintainer, #357): **`RevoktState.signedSourceFailingSinceMillis` is the time of the last verified data
  (B37).** While `signedSourceFailing`, it is the source's `lastVerifiedAtMillis` in `updater.json`, else the seed's
  `seedInstalledAtMillis`: the last time signed data verified, which the source has been failing since. It is null
  while the source is not failing, and null when nothing ever verified. It is read from the persisted record, so it
  survives a restart. The time the flag turned true was declined: the record does not persist it for the
  three-consecutive-failures arm, so it would reset at every restart. Firefox Remote Settings reports
  `isSynchronizationBroken` beside `lastCheck` and each collection's `localTimestamp`, and has no "failing since";
  cert_storage's `note_crlite_update_time` records the last CRLite update, the same instant read from the other side.
  upki records nothing of the kind.
- 2026-11-28 (lead, #355; independent review of PR #406): two readings taken in promoting the 0.3 trust-manager,
  readiness and listener notes, where the notes left a case open, both confirmed. upki is `9821cce` and Firefox
  `cac25a6`.
  - **`dataReady` also completes once no required dataset is `pending`** (§5.1 "Readiness"), not only at
    `dataDeadline` and on `close()`, and only after the generation snapshot that clears the last `pending` is
    published, so a handshake it wakes never pending-allows a chain `NO_DATA` should reject. Completed at the deadline
    alone, it would hold every waiting handshake to the full `awaitData` after the seed or the first sync had
    installed. The note's "a slow download never delays the deadline" assumed a loader that hands each fetch off; this
    loader waits on its fetch (`FetchWithin`), so the spec bounds the wait by the handshake's own
    `get(max(0, dataDeadline − now))`, which no loader task can lengthen. upki has no readiness wait:
    `ServerVerifier::new` checks the store once and fails only when `policy.missing_data` is an error (`rustls-upki/src/lib.rs:70-75`).
    Firefox never waits: cert_storage loads CRLite deltas on a background queue, verifications before it completes have
    no delta information (`security/manager/ssl/cert_storage/src/lib.rs:1152-1158`), and with no filter
    `get_crlite_revocation_state` returns `STATE_NO_FILTER` (`lib.rs:555-564`). Completing as soon as data exists is
    closer to both than a deadline-only wait.
  - **The ring's overflow** (§5.1 "Listeners"): the ring and the side queue hold, count and evict only the entries some
    cursor has not passed. An `Accepted` event into a ring that holds only unread `Rejected`-priority events is itself
    dropped (`droppedEvents`), so `Accepted` traffic never takes side-queue room meant for reject and exemption
    evidence; the side queue takes the ring's oldest `Rejected`-priority event, and a full side queue drops its own
    oldest (`droppedRejectedEvents`), drop-oldest as the ring is. The note said only that the ring "overflows into"
    the side queue, and without the occupancy rule this reading would drop every `Accepted` event once 64
    `Rejected`-priority events had ever been seen. upki has no event stream (B33); how Firefox's telemetry drops events
    was not checked.
  - **The companion** (CONTRIBUTING §1): "Trust managers per delegate" and "Caches" go to `docs/spec/trust-managers.md`
    rather than into the core, which is 38,276 words with this change (main: 37,733), leaving room for #373 under the
    40,000 budget; "Readiness" and "Listeners", shorter and bound to flow steps 0 and 3b, go into §5.1.
- 2026-11-28 (maintainer, #364): **every spec §3 module is approved, `revokt-okhttp` first (B38).** Each module
  §3's table lists is approved as a published artifact, with the dependency §3 names for it, which answers AGENTS.md's
  ask-first on adding a dependency for those: `revokt-okhttp` (OkHttp, `api`) is created and joins `revokt-bom`.
  `revokt-bc`'s release gating is decided later. Neither reference has an OkHttp binding to compare: upki is a Rust
  crate whose check is a rustls `ServerCertVerifier`, and Firefox fetches Remote Settings through its own network
  stack.
- 2026-11-28 (maintainer, #364, D9): **OkHttp 4.12 to compile, the newest 5.x stable as a PR leg (B39).**
  `revokt-okhttp` compiles against OkHttp 4.12 (spec §3), and its tests also run on the newest 5.x stable on every PR,
  as #364 recommended: the binding's correctness depends on OkHttp's `Platform` code. In the build the 4.12 pin is the
  catalog's `okhttp` (4.12.1, the 4.12 patch of 2026-10-22 that blocks the compromised eMudhra intermediates) and the
  5.x one is `okhttp5` (5.5.1), which `testOkHttp5` runs inside `check`, so every `check (…)` job runs both. Neither
  upki nor Firefox uses OkHttp.
- 2026-11-29 (lead, #360, PR #408): **`addListener` of a listener already registered is a no-op (B40).** A second
  `addListener` with the same instance (compared by `===`), on any executor, leaves the first registration as it is,
  and one `removeListener` removes it (§4 `addListener`, `RevoktListenerTest`), so no event is delivered twice and no
  `listenerFailures` or drop is counted twice for one listener. Allowing duplicates, each its own registration as the
  JDK's `java.beans.PropertyChangeSupport.addPropertyChangeListener` does (where `removePropertyChangeListener` removes
  one), was declined for that double delivery and double counting. Neither upki nor Firefox has a comparable listener
  API to follow: upki has no event stream (B33), and Firefox's CRLite telemetry and Remote Settings events are not a
  per-instance listener registration revokt exposes.
- 2026-11-29 (lead, #360, the independent review of PR #408): **the listener drain's room, its fatal path and step 3b's
  catch (B41).** A drain advances its listener's cursor when it copies a slice, not after delivering it, so the
  slice's ring and side-queue room is released at once and `droppedEvents` counts only an event no drain had copied;
  advancing after delivery made an event that was then delivered count as dropped once the ring filled behind a slow
  `onVerdict`. After a fatal error (§5.5) from a listener call, which propagates, the next drain delivers the rest of
  that slice first, from the event whose call threw: at least once after a fatal error, accepted over losing the
  rest. A fatal error from `execute` propagates only after the registration is removed and its flag cleared, so it
  never leaves a listener that is registered but never drained. All of flow step 3b (the chain hash, the leaf serial,
  the clock read, the enqueue) runs under one catch, so a consumer clock that throws counts `listenerFailures` and
  the handshake returns or enforces as with no listener. The executor must hand the task off without blocking; a
  direct executor runs listener code on the handshake thread. Neither reference has a bounded event ring or consumer
  callbacks to compare: upki has no event stream (B33), and how Firefox's telemetry drops events was not checked
  (#355 entry).
- 2026-11-29 (maintainer, #373, D12): **the 5-arg `checkServerTrusted` is probed and recorded only (B42).** AOSP's
  `RootTrustManager` and `X509TrustManagerExtensions` carry a 5-arg `checkServerTrusted(chain, ocspData, tlsSctData,
  authType, host)`. In 0.3 the emulator matrix records, per image, whether it is public
  (`AndroidTrustManagerDeviceTest`, spec `android.md`), and revokt does not call it: it would close the §5.2 CT gap only
  with the TLS SCT bytes, which app code cannot read from a platform Conscrypt session. There is no behaviour change
  until M3's CT layer. Neither reference has a counterpart, since neither calls Android's platform trust manager: upki's
  check is a rustls `ServerCertVerifier` over webpki, and Firefox, GeckoView on Android included, verifies with NSS's
  mozilla::pkix.
- 2026-11-30 (maintainer, #373, D10): **the Ktor binding is one extension per engine config, and CIO is refused on
  Android at wiring (B43).** `HttpClientConfig<XConfig>.revokt(revokt, delegate = null)` for the OkHttp, Java, CIO and
  Android engines (spec `ktor.md`), mirroring §4's `OkHttpClient.Builder.revokt`; there is no Ktor plugin, since a
  client plugin cannot reach the engine's TLS configuration. On Android the CIO adapter throws `IllegalStateException`,
  and `revokt-ktor-core`'s fetcher over a CIO engine fails `build()` with the new R code `CIO_ON_ANDROID`, because CIO
  calls the 2-arg `checkServerTrusted`, which `RootTrustManager` throws on with any `<domain-config>`, never runs CT,
  and negotiates TLS 1.2 only. The code is listed in §4's R bullets and joins `DiagnosticCode` when its producer is
  built, as `PLATFORM_TRUST_MISMATCH` and `STORAGE_UNSET` will; `validate()` returns no R code, so its order is
  unchanged. Neither reference has a Ktor binding: upki plugs in as the client's verifier (`rustls-upki`'s
  `ServerCertVerifier`), the closest shape to a per-engine extension, and Firefox fetches through its own network
  stack.
- 2026-11-30 (maintainer, #373, D11): **one due-time gate for every automatic sync trigger (B44).** The in-process
  schedule, the start task's first sync, the WorkManager worker and the foreground lifecycle observer each skip when
  the last successful sync is younger than `POLL_INTERVAL` (6 h); an explicit `sync()` always runs (spec §5.1 "The
  due-time gate"). The 0.3 plan had kept both schedulers ("overlap with the worker is harmless"); since production
  answers `If-None-Match` with a 200 and no `ETag` (#319), every extra poll was a real changeset fetch. Firefox polls on
  one 24 h timer (`services.settings.poll_interval`) plus Push broadcasts, never two schedulers (#147), and upki leaves
  scheduling to its packager; the gate keeps revokt at one poll per interval however many triggers an app wires.
  Firefox's closest counterpart is `UpdateTimerManager.sys.mjs`, which fires a timer at its persisted last fire time
  plus the interval and resets a last fire time in the future (references.md, #147 sources): a persisted due-time gate
  too, and the source of the rule that a stored time after `now` leaves a trigger due. It differs in its key: Firefox
  keys on the last fire, an attempt, so after a failure it waits the interval, while revokt keys on the last success,
  so after a failure the triggers stay due and the failure backoff (§7.1) paces them.
  Readings taken by the builder in specifying it:
  - **Where the success is stored.** A new dataset-level `updater.json` member, `datasetLastSuccessAtMillis`, written
    with `datasetLastAttemptAtMillis` by every `INSTALLED` or `UNCHANGED` sync (§6.5), the seed re-check's (#363) included, beside the attempt in one write, so with no fetching source a re-check within the interval is skipped rather than re-verifying the seed archive at every foreground and worker run (lead, at the merge of #363). No stored value fitted:
    `lastVerifiedAtMillis` advances only on an install, so production's polls, which end `UNCHANGED`, would never
    close the gate, and the attempt times also move on `SKIPPED` and `FAILED`. It is internal store state, on no
    public type. An absent or unreadable value, and a time after `now`, leave a trigger due.
  - **What a skipped trigger returns.** Nothing observable: no fetch, no `updater.json` write, no `SyncResult`, and
    `lastSync` unchanged. The schedule waits until the success + `POLL_INTERVAL` + the jitter, the start task clears
    `pending` without a sync, and the worker and the observer call the internal `Revokt.syncIfDue()`
    (`@RevoktInternalApi`), which completes with `null`; the worker maps that to `Result.success()`. No `SyncOutcome`
    or `SyncFailure` is added.
  - **Joining.** An explicit call that joins a queued automatic sync lifts the gate for it, so the caller always gets
    a sync that ran; one that arrives after the start task's gate read skipped queues its own sync.
  - **Independent review of PR #424:**
    - A trigger is also due while the start task's store read is unresolved, so the re-read and its retries are never
      gated, and while the store step served no `live` generation for a dataset (it fell to `previous`, the seed or
      nothing). Gating those would hold off the sync that heals the store for up to about 6.6 h.
    - With several datasets, the gate and the next scheduled time use the earliest dataset's success.
    - After the start task's skip, as after a scheduled sync's, the next sync is at the success + `POLL_INTERVAL` +
      the jitter.
    - **Lead decisions, confirmed by the maintainer 2026-12-04:** (1) the gate skips only when the success is younger than
      `POLL_INTERVAL` − 1 h, the worker's WorkManager flex, for every trigger, so a worker run early by the flex still
      polls and a worker-only app polls about every 6 h rather than every 10 to 12 h; (2) `SKIPPED` with
      `ROLLBACK_REFUSED` writes `datasetLastSuccessAtMillis` as `INSTALLED` and `UNCHANGED` do, as the schedule
      already counts it a sync that did not fail, so a rolled-back server is not polled on every foreground.
  - **Lead decisions at #426 (PR #429 and its independent review), confirmed by the maintainer 2026-12-04:**
    - **When the not-served-live condition ends.** At the first sync after the store step that writes
      `datasetLastSuccessAtMillis`. A fetching sync's `INSTALLED` or `UNCHANGED` already repairs the pointer to the
      served generation (the re-flip and the heal-install); `ROLLBACK_REFUSED` and a seed re-check that skips under
      rule (a) heal nothing, but a repeat of the same sync would heal nothing either. Read literally, the condition
      would last the whole process and every worker run and foreground trigger would fetch. The unresolved-read
      condition still holds until a re-read resolves it. Firefox's `UpdateTimerManager` keys only on the last fire
      time and reads no store health, and Remote Settings repairs a corrupt local copy inside the sync itself (it
      retries the import from scratch) without touching the timer; upki leaves scheduling to its packager. Neither
      has the condition.
    - **A seed installed since the last success.** A trigger is also due while `seedInstalledAtMillis` is after `s`.
      Otherwise a process that installs a newer seed and stops before its first sync, then a restart within the
      interval, would keep the seed's §8 `STALE` gate shut for up to about 6.6 h, since the gate opens only once an
      attempt follows the install.
    - **A malformed `datasetLastSuccessAtMillis`** reads as absent (the trigger due) and never makes `updater.json`
      malformed, so a bad scheduling hint never costs the rollback watermark (§10).
- 2026-11-30 (lead, #373, the N3 note on the issue; confirmed by the maintainer 2026-12-04): **over a plain delegate on Android,
  the 3-arg overload returns the path OkHttp's `BasicCertificateChainCleaner` would build (B45).** After flow step 1
  (the delegate's 2-arg call), it returns the list `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors))
  .clean(chain, host)` returns (`okhttp3/internal/tls/BasicCertificateChainCleaner.kt:48-96`, OkHttp 4.12), over the
  anchors of the delegate's `getAcceptedIssuers()`, with `SSLPeerUnverifiedException` thrown as `CertificateException`
  and a throwing `getAcceptedIssuers()` a `CertificateException`; it never returns the presented list unless that is
  the cleaner's path (spec `android.md`, `PlainDelegateChainTest` with a differential row against OkHttp). The final
  class tells a plain delegate from an extended one through two new `PlatformTrust` members, settled before #379 makes
  the type public: `verifiedChain` returns null for a delegate `X509TrustManagerExtensions` refuses, `cleanedChain`
  gives the 3-arg return then (the presented list on the JVM), and `isSameTrustConfiguration` lives on `PlatformTrust`
  (spec §3, §5.1 overload table). The anchors are the trust manager's anchor snapshot's, and `getAcceptedIssuers()` read
  at the call only before it has one (B57, `android.md`). Amended at #379 (lead, PR #437 review N1): the list is the
  cleaner's as of OkHttp 5, with its basic-constraints check (square/okhttp#6921: a signer whose `basicConstraints` is
  below the intermediates beneath it is not followed), so the cleaner matches the strictest OkHttp and a presented
  end-entity certificate never signs the leaf into the path; OkHttp 4.12 follows it, and is the differential only for
  chains whose signers are CAs. Declaring
  the 3-arg method makes OkHttp pick `AndroidCertificateChainCleaner` (`AndroidCertificateChainCleaner.kt`,
  `buildIfSupported`); without revokt a plain delegate gets the Basic cleaner, so this keeps the deployed behaviour.
  Declined: (a) throwing, whose residual is that every pinned call and every `Handshake.peerCertificates` read fails on
  a plain delegate; (b) returning the presented list, whose residual is a pin bypass, a pinned key carried by an extra
  presented certificate passing `CertificatePinner`. Firefox is the direct counterpart and supports (c): it checks its
  pins against the chain mozilla::pkix built, never the presented list. upki's verifier likewise works on webpki's one
  verified path. With it, N2: on Android
  `isSameTrustConfiguration` answers through `X509TrustManagerExtensions(delegate)`, since a reflective lookup may not
  see `RootTrustManager`'s method under the hidden-API restrictions, and `true` over a plain delegate (`false` from
  #379, B62).
- 2026-11-30 (maintainer, #378): **the Android modules build on AGP 9.5.3 with its built-in Kotlin (B46).** No AGP 8.x
  applies on the repository's Gradle 9.9.2: Gradle 9.6.0 removed the internal `InternalProblems` API that AGP 8's
  library plugin uses, and applying AGP 8.13.2, CONTRIBUTING §3's former pin, fails with "a Gradle internal API that was
  removed in Gradle 9.6.0 … use Gradle 9.5" (Gradle's upgrading guide, `agp_8x_incompatible`). AGP 9.5.3, the newest
  release (2026-11-25), was chosen over the AGP 9.3 line that Kotlin 2.4 states support for, and was verified to apply
  and build on Kotlin 2.4.21 and Gradle 9.9.2 (#378: `./gradlew check -Prevokt.ci` with the empty `revokt-android`).
  The android-library convention uses AGP 9's built-in Kotlin and no `org.jetbrains.kotlin.android`; since the
  binary-compatibility validator's Android support keys on that plugin, the convention registers the validator's
  `apiBuild`, `apiCheck` and `apiDump` over the release variant itself. Declined: going back to Gradle 9.5, which
  reverses the 9.9.2 bump. The consumer floor is unchanged: consumers still need the AGP 8.5.2 or later that Kotlin 2.4
  requires (spec §3, #388's fixture build). Neither upki nor Firefox builds with Gradle or AGP, so there is no
  reference to compare.
- 2026-11-30 (lead, #378; confirmed by the maintainer 2026-12-04): **the build and lint classpaths take fixed versions of what
  AGP 9.5.3 and Android lint pull in with advisories (B47).** OSV-Scanner reads every lockfile, build-logic's and the
  Android lint tool's included, and AGP 9.5.3 and lint 32.5.3 resolve guava 33.4.0-jre (GHSA-xxph-c9ww-hj94),
  commons-lang3 3.16.0 (GHSA-j288-q9x7-2f5v), httpclient 4.5.6 on lint's classpath (GHSA-7r82-7xv7-xcpj), jose4j 0.9.5
  (GHSA-3677-xxcr-wjqv), bcprov 1.80.2 (GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26), bcpkix 1.80.2 (GHSA-wg6q-6289-32hp)
  and jdom2 2.0.6 (GHSA-2363-cqg2-863c). Each is raised to its fixed version by a dependency constraint, as build-logic
  already does for detekt's freemarker and the conventions for ktlint's logback: guava 33.7.2-jre, commons-lang3 3.18.0,
  httpclient 4.5.14, jose4j 0.9.6, bcprov, bcpkix and bcutil 1.87, jdom2 2.0.6.1, each released at least two weeks
  before. The constraints sit in build-logic's `implementation` (the plugin classpath, which the root buildscript
  inherits) and on `androidLintTool` from the android-library convention. Declined: `osv-scanner.toml` entries, which
  CONTRIBUTING §6 keeps for findings with no fix. Neither upki nor Firefox builds with Gradle or AGP.
- 2026-11-30 (lead, #374, PR #430; confirmed by the maintainer 2026-12-04): **the self-lockout R also refuses revokt's socket
  factory (B48).** `OkHttpFetcher`'s §4 `http` R refuses a base client whose `sslSocketFactory` is the binding's
  `ContextSocketFactory` (a `.revokt(...)` client's), whatever `x509TrustManager` it is paired with, as well as one
  whose `x509TrustManager` is a `RevoktTrustManager`; the wrapper type is how it is detected (trust-managers.md,
  `OkHttpFetcherBuildTest`). Failing closed: such a client's fetches run behind revokt whatever OkHttp's trust manager
  says. Neither upki nor Firefox has a comparable check: both fetch over their own stack, outside the verifier
  (B38).
- 2026-11-30 (lead, #374, PR #430; confirmed by the maintainer 2026-12-04): **a fetch over a base client the self-lockout R
  refuses throws (B49).** `OkHttpFetcher.fetch()` re-checks the trust manager and the socket factory and throws
  `IOException` before any request, for a fetcher that reached `build()` wrapped in another `HttpFetcher`, as the
  hostname-verifier R does (trust-managers.md, `OkHttpFetcherTest`). Neither reference has a fetcher seam to wrap.
- 2026-11-30 (lead, #374, PR #430; confirmed by the maintainer 2026-12-04): **the self-lockout residuals are documented, not
  detected (B50).** On OkHttp 5 a per-call `Interceptor.Chain.withSslSocketFactory` over a revokt trust manager is the
  consumer's, under §4 `http`'s existing text on the `with*` overrides: `Handshake` does not expose which trust manager
  ran, so no network interceptor can tell. Likewise a socket factory or trust manager not made by the binding, whose
  context or delegate chain holds a `RevoktTrustManager` (a bare `sslContext(...)` factory, a consumer `SSLContext`
  over `revokt.trustManager`, or a wrapper around either), paired with a plain trust manager, cannot be told from the
  platform's without reflection. Both are named in `OkHttpFetcher`'s KDoc and the README. A thread-local marking the
  engine's fetch thread, so that `RevoktTrustManager` runs only flow step 1 there, would close every variant; it is a
  spec change, left to the maintainer. Neither reference uses OkHttp (B38, B39).
- 2026-11-30 (lead, #374, PR #430; confirmed by the maintainer 2026-12-04): **`withRevokt(revokt)` wires the default delegate
  (B51).** It is `newBuilder().revokt(revokt).build()`, so its trust manager is `revokt.trustManager`, per §4's "a null
  delegate on every binding resolves to revokt.trustManager"; it does not front a trust manager the client already
  had (`RevoktOkHttpTest`). No reference has an OkHttp binding.
- 2026-11-30 (lead, #374, the N2 review note on PR #430; confirmed by the maintainer 2026-12-04): **`revoktTrustManager()`
  fails closed (B52).** It answers the client's `x509TrustManager` only when that is a `RevoktTrustManager` and the
  client's `sslSocketFactory` is the binding's `ContextSocketFactory`, else null, so a client whose factory was
  replaced while revokt's trust manager was kept, which runs no revokt check, fails the startup assertion it exists
  for. The cost: a consumer wrapper around the wired factory answers null even where it still delegates to revokt's
  (test-plan.md `RevoktOkHttpTest`). No reference has an OkHttp binding.
- 2026-11-30 (maintainer, #434): **revokt's Android minSdk is 28, Android 9 (B53).** From API 28 the platform enforces
  its hidden-API restrictions, so a reflective lookup of a platform trust manager's methods cannot be relied on, and
  `X509TrustManagerExtensions.isSameTrustConfiguration` is public (N2 above uses it), so no pre-28 branch is needed.
  That means fewer code paths and one less emulator image: the matrix is API 28, 31, 34 and 36. The jvm modules'
  animal-sniffer check uses `gummy-bears-api-28` 0.16.0, signed by the same Toast Open Source key that #110 trusted for
  the API-26 signature (CE4B22DFBAE4458F43D3D5D3AD228764EA2E4BE9, a good signature on the Maven Central POM and
  signature file), and the trust line moves to the new artifact. The consumer floor's AGP is unchanged: the AGP 8.5.2
  `android-consumer` fixture now builds at minSdk 28. Declined: staying at 26, which keeps the pre-28 paths and the
  API-26 emulator image.
- 2026-11-30 (lead, #375; confirmed by the maintainer 2026-12-04): **the Ktor fetcher's engine settings are the consumer's
  (B54).** `KtorHttpFetcher` forces what the Ktor client layer reaches, and the engine's own configuration (a redirect
  policy in OkHttp's `config { }` or `preconfigured` or Java's `config { }`, an authenticator, a cookie store, a cache,
  a replaced hostname verifier, and the JVM defaults Android's `HttpURLConnection` reads) is a documented residual
  (ktor.md "The fetcher"), as OkHttp's interceptors are; reading each engine's configuration by reflection and refusing
  at `build()` was declined as fragile and partial, since those settings sit in opaque lambdas. Neither reference has a
  Ktor binding or fetches over a consumer's client: upki v1.0.1's `fetch.rs` builds its own reqwest client
  (`Client::builder().use_rustls_tls()`, a timeout and a user agent), and Firefox fetches Remote Settings over its own
  network stack.
- 2026-11-30 (lead, #375; confirmed by the maintainer 2026-12-04): **the Ktor fetcher sends through a client of its own (B55).**
  `HttpClient(client.engine) { followRedirects = false; expectSuccess = false }`, so no consumer plugin (cookies, cache,
  auth, default request, retry, logging) sees a revokt request (`KtorHttpFetcherMockTest`); `client.config { }` was
  declined because Ktor cannot remove an installed plugin. No reference fetches over a consumer client (B54).
- 2026-11-30 (lead, #375; confirmed by the maintainer 2026-12-04): **the Ktor self-lockout R is detected by a mark (B56).** Each
  adapter's `engine { }` block marks the engine configuration it receives (`RevoktKtorWiring`, `@RevoktInternalApi`),
  and the fetcher refuses a marked client at `build()` and at each fetch; a later block that replaces revokt's TLS
  leaves the mark, failing closed. A CIO engine's `https.trustManager` and an OkHttp engine's `preconfigured` client
  (wired with `.revokt(...)`, as B46 reads a base client; with a replaced `hostnameVerifier`, as `OkHttpFetcher`'s R)
  are read by reflection, from the independent review of PR #436. A revokt trust manager wired by hand into an
  engine's `config { }`, `requestConfig` or `sslManager` lambda is not detected (ktor.md). Each adapter's "wired
  client → `build()` throws" row lives in its own test class (#376, #377). No reference has a Ktor binding (B54).
- 2026-11-30 (lead, #379, PR #437; confirmed by the maintainer 2026-12-04): **a plain delegate's 3-arg return is cleaned
  against the anchor snapshot (B57).** `PlatformTrust.cleanedChain(delegate, chain, host)` takes no anchors, so
  `RevoktTrustManager` passes a view of the delegate whose `getAcceptedIssuers()` answers its anchor snapshot's anchors
  (their platform encodings), and the delegate itself before it has a snapshot, as `android.md` states; the §3
  signature is unchanged (`PlainDelegateChainTest`). upki's verifier takes its roots once, when it is built (a rustls
  `WebPkiServerVerifier` over an `Arc<RootCertStore>`), which is a snapshot; Firefox reads the NSS certificate database
  at each verification and checks pins against the chain mozilla::pkix built. Declined: a live read at every call,
  which the signature alone suggests and which diverges from the walker's anchors after a trust-store change.
- 2026-11-30 (lead, #379, PR #437; confirmed by the maintainer 2026-12-04): **`AndroidPlatformTrust.verifiedChain` passes the
  authType `UNKNOWN` (B58).** `verifiedChain` has no authType parameter; the overload's own authType already reached the
  delegate at flow step 1, and Conscrypt's `TrustManagerImpl` only refuses an empty one, so the extension call passes
  `UNKNOWN`, as `Revokt.evaluate` does (§4; `android.md`). #381's `AcceptanceMemoTest` row ("an authType of `x` reaches
  the delegate unvalidated") therefore holds for the 2-arg call, not the extension call. Neither reference has an
  authType: webpki checks key usage by role (`KeyUsage::server_auth`), and mozilla::pkix by EKU and KU per role.
  Declined: an authType parameter on `PlatformTrust.verifiedChain`, a core §3 change.
- 2026-11-30 (lead, #379, PR #437; confirmed by the maintainer 2026-12-04): **`STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION`
  reads "`STRICT`" as `outcome(NO_ISSUER) == REJECT` (B59).** It warns on `AndroidPlatformTrust` when the policy rejects
  `NO_ISSUER` and has no exemption registered on it, whatever preset it derives from, since that is when the §5.2 gap
  rejects (`AndroidPlatformTrustTest`). Declined: "derives from the `STRICT` preset", which misses `DEFAULT` with
  `NO_ISSUER` raised to `REJECT` and warns for `STRICT` with it lowered. Neither reference has a counterpart.
- 2026-11-30 (lead, #379, PR #437; confirmed by the maintainer 2026-12-04): **an unusable step-4 chain is a failed step 4
  (B60).** A `verifiedChain` list that is empty, holds a null or does not start with the presented leaf's bytes counts
  as a throw at decision step 4: the null-host retry, then step 5. Otherwise the path is read as a verified path is
  (`decideVerified`): the second certificate's key, the leaf's own for one certificate, and no key (the boundary's
  `ENGINE_ERROR`) when the second does not parse (`android.md`, `StepFourTest`). Used as it is, a list not starting with
  the leaf would pair the presented leaf's serial with another chain's issuer key. webpki and mozilla::pkix build the
  path from the end-entity, so theirs always starts with it.
- 2026-11-30 (lead, #379, PR #437; confirmed by the maintainer 2026-12-04): **the Android unit tests run on JUnit 4, with no
  junit-vintage-engine (B61).** Robolectric's runner is JUnit 4's, so the android-library convention sets `useJUnit()` on
  the unit-test tasks and each Robolectric test class bounds its tests with a JUnit 4 `Timeout` rule of at most 60 s;
  revokt-android takes `junit:junit` 4.13.2 (and hamcrest-core 1.3) as `testImplementation`, since Robolectric 4.18 does
  not bring it, reusing #374's verification entries. Declined: junit-vintage-engine on the JUnit Platform, a further
  dependency that pulls the same JUnit 4. Neither reference builds with Gradle.
- 2026-11-30 (lead, #379, PR #437 push review; confirmed by the maintainer 2026-12-04): **`AndroidPlatformTrust
  .isSameTrustConfiguration` fails closed (B62).** Where `X509TrustManagerExtensions` cannot wrap the delegate (a plain
  delegate), it answers `false`, not the `true` B45's N2 gave, so a consumer that coalesces or shares results by trust
  configuration never does so across hosts on a configuration revokt cannot read (`android.md`, `PlainDelegateChainTest`).
  The cost: no HTTP/2 coalescing across hosts over a plain delegate where a client asks. `X509TrustManagerExtensions`
  itself answers `true` for a delegate without the method, and the JVM binding keeps that answer (§3). Neither reference
  has a counterpart, since neither calls Android's platform trust manager.
- 2026-11-30 (lead, #376; confirmed by the maintainer 2026-12-04): **the Ktor OkHttp adapter wires the engine with the OkHttp
  binding (B63).** `revokt-ktor-okhttp`'s `engine { }` block calls §4's `OkHttpClient.Builder.revokt(revokt, delegate)`
  in the engine's `config { }`, so the engine's clients hold their `SSLContext` through revokt-okhttp's
  `ContextSocketFactory`, their `x509TrustManager` is revokt's (pins clean over it), and the class-name checks that
  `OkHttpFetcher` and `KtorHttpFetcher` read recognise them; the module depends on `revokt-okhttp` (`implementation`),
  beyond §3's "`revokt-ktor-core`, that engine", with revokt-okhttp's OkHttp 4.12 excluded: the engine's POM names
  `okhttp-jvm` 5.x, a different artifact id with the same classes, so a Maven consumer would otherwise get both jars.
  `verifyPublishedOkHttp` asserts the exclusion in the published POM and module metadata, and the tests run on the
  engine's OkHttp. §3's row names `revokt-okhttp` at the next cut (the core is frozen until then; ktor.md carries it).
  Declined: a copy of the context-holding socket factory in the adapter, two copies of TLS wiring that the checks would
  not recognise. Neither reference has an OkHttp or Ktor binding (B54); upki's client integrations build on its one
  shared verifier crate, `rustls-upki`, rather than re-implementing it, the closest analogue.
- 2026-11-30 (lead, #377; confirmed by the maintainer 2026-12-04): **`KtorCioRefusalTest` runs in revokt-android's unit tests
  (B64).** Robolectric runs only under the android-library convention, and `revokt-ktor-cio` is a JVM module (§3), so
  the Robolectric class lives in revokt-android's test source set, which takes `revokt-ktor-cio` and Ktor's OkHttp
  engine as `testImplementation`; the engine's OkHttp 5 is excluded there, so `PlainDelegateChainTest` keeps OkHttp
  4.12, and the "OkHttp-engine client builds" row only builds a client and runs `build()`'s checks, which touch no
  OkHttp class: `preconfigured` is null, the engine's client cache and prototype are lazy, and `close()` touches no
  client when none was made. That is the sharp edge: the engine is compiled against OkHttp 5 and runs here on 4.12, so
  a later fetcher check that reads OkHttp members fails this row with a linkage error, loudly, never silently passing;
  such a change moves the row to an OkHttp 5 classpath. The JVM half runs in `RevoktKtorCioTest` with the probe
  injected (test-plan.md). The CIO adapter reads `revokt-ktor-core`'s Android probe (`@RevoktInternalApi`), so the
  adapter and the fetcher detect Android alike.
  Declined: Robolectric in a JVM module (a second Robolectric setup outside the convention), and a test-only Android
  module. Neither reference has a Ktor binding or a Robolectric tier (B54).

- 2026-11-30 (lead, #380; confirmed by the maintainer 2026-12-04): **`AndroidHttpFetcher` verifies the host with a port of
  OkHttp's `OkHostnameVerifier` (B65).** Android's `HttpsURLConnection` has no host match of its own: it asks the
  connection's `HostnameVerifier` on every new connection, resumed ones included (AOSP `external/okhttp`
  `RealConnection.connectTls`), so `JdkHttpFetcher`'s refusing verifier would refuse every host there. The fetcher sets,
  per connection, a port of `okhttp3/internal/tls/OkHostnameVerifier.kt` and the IP helpers of `-HostnamesCommon.kt` at
  tag `parent-5.5.1` (B45's line), subject alternative names only, so a consumer's
  `HttpsURLConnection.setDefaultHostnameVerifier` never applies (`android.md`, `HostVerifierTest`, a differential against
  OkHttp 5.5.1 and 4.12). The default-factory refusal of a socket with endpoint identification preset is kept for parity
  with the JDK fetcher. Firefox matches the name inside mozilla::pkix (`CheckCertHostname`), and upki inside rustls's
  webpki verifier; neither is replaceable by process-global state. Declined: the per-connection
  `HttpsURLConnection.getDefaultHostnameVerifier()`, which a consumer can make lax.
- 2026-11-30 (lead, #380; confirmed by the maintainer 2026-12-04): **§10 residual 12 covers a 401 Basic challenge too (B66).**
  Android's `HttpsURLConnection` answers a server's Basic 401 from `Authenticator.getDefault()` (`RequestorType.SERVER`)
  as it answers a proxy's 407, with no per-connection switch (AOSP `external/okhttp` `AuthenticatorAdapter.authenticate`),
  so §3's "no fetcher ever answers a challenge" does not hold for `AndroidHttpFetcher` in an app that sets a default
  authenticator. `android.md` states it; §10 picks it up at the next cut, the core being at its word budget
  (`AndroidHttpFetcherTest`). Firefox (necko) and upki (reqwest) run their own HTTP stacks, which answer no challenge
  unasked. Declined: a raw-socket HTTP client in revokt-android.
- 2026-11-30 (lead, #380; confirmed by the maintainer 2026-12-04): **`AndroidHttpFetcher`'s self-lockout check waits for #432
  (B67).** The fetcher takes no client, so its only lockout surface is `HttpsURLConnection.getDefaultSSLSocketFactory()`;
  revokt-android cannot see revokt-jsse's `sslContext` memo, and Conscrypt and SunJSSE return a new factory at each
  `getSocketFactory()`, so no identity check works without a revokt-jsse hook. One mechanism for the JDK and the Android
  fetchers is decided under #432. Neither reference has a pluggable default context.
- 2026-11-30 (lead, #380; confirmed by the maintainer 2026-12-04): **`AndroidStorage.deviceProtected` is the device-protected
  context's `noBackupFilesDir`, `STRICT` and `REBUILD` (B68).** §3 gives only `noBackup`'s formula. One package owns the
  directory, so `REBUILD` holds there for the same reason, and the no-backup directory keeps Auto Backup from restoring
  a store (`android.md`, `AndroidStorageTest`). Firefox for Android keeps its profile in credential-encrypted storage,
  and upki takes a cache directory from its caller.
- 2026-11-30 (lead, #380; confirmed by the maintainer 2026-12-04): **`AndroidStorage` resolves its directory at the store's first
  use (B69).** `Context.getNoBackupFilesDir()` stats, and on first use creates, its directory (AOSP `ContextImpl`), so a
  factory that read it would put disk I/O on the main thread, where the (h) StrictMode row wires revokt. The factories
  keep the application `Context` and look the directory up in `start()`'s store step, which reads the disk anyway; a
  lookup that throws there is `STORE_UNREADABLE` (`android.md`, `AndroidStorageTest`, `StoreOpenTest`), through an
  internal `JvmStorage.deferred(…)`. Declined: reading it under `StrictMode.allowThreadDiskWrites()`, which hides the
  I/O rather than moving it. Neither reference has a counterpart.
- 2026-11-30 (lead, #380; confirmed by the maintainer 2026-12-04): **on `AndroidHttpFetcher` with no proxy configured a 407 is
  `FAILED` with no `httpStatus` (B70).** With no HTTP proxy on the route, Android's `HttpsURLConnection` throws
  `ProtocolException` on an origin's 407 (AOSP `external/okhttp` `HttpEngine.followUpRequest`); through a proxy, a 407
  to the `CONNECT` the default authenticator does not answer throws `IOException` (`RealConnection.createTunnel`), and a
  407 from inside the tunnel is returned with its status. Each is `FAILED` and none a success; the test-plan rows say
  so (`AndroidFetcherDeviceTest`, with and without a proxy). Firefox (necko) and upki (reqwest) report the status from their own stacks. Declined:
  synthesising a 407 response from those exceptions' messages, which are not API.
- 2026-11-30 (lead, #380, PR #441; confirmed by the maintainer 2026-12-04): **`RevoktAndroid.logger()` is the default only
  on an Android runtime, and logs where `Log.isLoggable("revokt", priority)` (B71).** §3 makes it the default when
  revokt-android resolves by class name; it is so only where §4's `android.os.Build` probe also passes, so a JVM with
  revokt-android over `android.jar` stubs, whose `Log` would swallow every line, keeps JUL (`DefaultLoggerJvmTest`). Android's convention: a tag logs `INFO` and above unless
  `log.tag.revokt` says otherwise, so `DEBUG`, one line per evaluation, is hidden by default, as it is under
  `RevoktLoggers.jul()` at JUL's default `INFO` level (`android.md`, `RevoktAndroidLoggerTest`). Firefox for Android
  gates its logs by build and pref; upki leaves the level to the `log` crate's logger. Declined: `Log.println` at every
  level, which writes every `DEBUG` line to logcat.
- 2026-11-30 (lead, #380, PR #441; confirmed by the maintainer 2026-12-04): **`AndroidStorage`'s `name` is one path segment
  (B72).** §3's formula resolves `name` against `noBackupFilesDir`, where an absolute or `..` name would leave it; both
  factories throw `IllegalArgumentException` for an empty name, one holding a `/`, `.` or `..`, before any lookup (fail
  closed; `android.md`, `AndroidStorageTest`). upki and Firefox take a directory from their caller and resolve nothing
  beneath it.
- 2026-12-01 (lead, #381; confirmed by the maintainer 2026-12-04): **with no host' the 3-arg overload takes no null-host retry
  (B73).** §5.1 flow step 1 gives a memo hit "the extension call with host' and, on a throw, the null-host retry of
  decision step 4", and decision step 4 runs only with a host', so a null or empty `host` argument meeting an entry a
  Socket or SSLEngine overload wrote with no peer host gets the one extension call, and its throw propagates
  (`android.md`, `AcceptanceMemoTest`). OkHttp always passes a host; only a direct caller passes none. Declined: the
  literal reading, which repeats the identical null-host call within the two-validation cap and buys nothing. Neither
  reference has a counterpart: webpki (and upki over it) runs one verification and returns its one error, and Firefox
  checks pins and CT inside one mozilla::pkix build at one hostname, never re-validating without one.
- 2026-12-01 (lead, #381; confirmed by the maintainer 2026-12-04): **when the null-host retry fails too, the host' throw
  propagates (B74).** The 3-arg overload throws the extension call's throw at host', with the retry's throw (or nothing,
  for a retry that returned null) added as suppressed (`android.md`, `AcceptanceMemoTest`): it names the real refusal,
  a CT or pin failure, where the retry on an app with a `<domain-config>` only says that the hostname must be provided;
  OkHttp's `AndroidCertificateChainCleaner` carries its message into `SSLPeerUnverifiedException`. Declined: the
  retry's throw, so that the last validation decides as it does for the return value. Neither reference retries
  without a host (B73). The memo write on every Socket and SSLEngine overload, on the JVM too as §5.1 states with no
  platform condition, costs one more SHA-256 of the chain per handshake there.

- 2026-12-02 (maintainer, #390, D16): **`FakeRevokt.builder()` is the production builder with a test preset (B75).**
  It sets a fresh `RevoktStorage.inMemory()`, `SeedSource.none()`, no fetching source and `DEFAULT` with
  `requiredDatasets` empty, so `NO_DATA` never fires and readiness never waits. It injects a revokt-testing engine
  through the §3.2 seam as the test data source (B76). Every other setting stays the builder's default, so a handshake
  runs the real trust-manager flow and signature verifier (spec `testing.md`, `FakeRevoktTest`). Declined: the same
  preset without a data source, which could never produce a `REVOKED` verdict. Neither reference publishes a fake.
  Firefox's tests drive the real `nsICertStorage`, whose `setFullCRLiteFilter`, `addCRLiteDelta` and `setRevocations`
  are production methods, and only `testNoteCRLiteUpdateTime` is marked "For use in tests only". upki's tests use
  fixture directories.
- 2026-12-02 (maintainer, #390, D17): **a consumer test makes a chain `REVOKED` through a `@RevoktTestingApi`
  `FakeRevokt` member that installs a revoked (issuer SPKI, serial) set directly into the engine (B76).**
  `FakeRevokt.setRevoked(revokt, revoked)` replaces the set and publishes it as the `CRLITE` generation `fake/<n>`
  (spec `testing.md`, `FakeRevocationsTest`). The production pins stay untouched and no key material ships. Declined:
  a seed builder that signs with a test key under a test pin, which exercises more of the real path but publishes a
  test signing route; and recorded fixtures alone, which cannot revoke a consumer's own chain. Firefox's tests take
  this shape: they install revocations and filters through `nsICertStorage`'s own setters (`setRevocations`,
  `setFullCRLiteFilter`, `addCRLiteDelta`), not through a signed Remote Settings feed. upki's tests use fixture
  directories, closer to the recorded-fixture option. Two lead decisions, confirmed by the maintainer 2026-12-04:
  - **The member publishes a generation as well.** Decision step 7 queries no engine for a dataset whose snapshot has
    no generation (spec §4 status-to-rule table), so installing into the engine alone would never fire `REVOKED`. The
    member also publishes a `CRLITE` snapshot (`generationEpoch++`, so the verdict cache misses as on any install)
    through one `@RevoktInternalApi` runtime hook on the loader. The hook refuses any engine but revokt-testing's
    (`IllegalArgumentException`), writes no store, seed, pin, rollback floor or `updater.json`, and no production path
    calls it.
  - **A listed pair is `REVOKED` whatever the SCTs.** The fake answers `REVOKED` for an (issuer SPKI, serial) in its
    set even when `q.scts` is empty, and follows §3.2's precedence for every other leaf. That is a stated
    non-conformance of a test engine on one point, since §3.2 puts `NO_SCTS` first for every engine, and the engine
    conformance tests (test-plan.md §9.3) do not run against it. Without it D17 could not revoke a typical test chain,
    which carries no SCTs, and revokt-testing has no SCT builder. Declined: the full §3.2 precedence, which needs an
    SCT list on every chain a test revokes. Firefox's `setRevocations` takes the same shape: it is the OneCRL store,
    keyed by issuer and serial with no SCT, while its CRLite path, like revokt's, needs the SCTs to pick a filter.
- 2026-12-02 (lead, #390; confirmed by the maintainer 2026-12-04): **the output-type test factories are one `TestOutputs`
  object in revokt-testing, each taking what revokt's builder requires (B77).** A type with few properties gets a
  function that returns the value; a larger one gets a builder nested in `TestOutputs`, with one setter per remaining
  §4 property. Each builds through revokt-engine's own builder, so it checks exactly what that builder checks and no
  more, and its value equals the one revokt builds (spec `testing.md`, `TestOutputsTest`, `TestOutputsJavaTest`). The
  engine's builders stay off every public and `@RevoktTestingApi` surface: revokt-testing reaches them as
  `@RevoktInternalApi` builders, the cross-artifact plumbing of §3.1 item 4, and `FetchRequest`'s builder leaves
  `@RevoktTestingApi`. Declined: a friend-module route (`friendPaths`) in a published artifact; making the engine's builders `@RevoktTestingApi`, which would put test
  construction on the production artifact that #221 kept it off; and a Kotlin-only factory with default arguments,
  which Java could call only positionally. Neither reference publishes output-type factories: upki and webpki are Rust
  crates whose tests build their own types from inside the crate, and Firefox's tests read results through XPCOM.
- 2026-12-02 (lead, #449; confirmed by the maintainer 2026-12-04): **`close()` wakes a step-0 waiter only once the loader has
  stopped and `pending` is cleared (B82).** `close()` completed `dataReady` before it stopped the loader, so a waiter it
  woke while the start task was still queued (dropped unrun by the loader's `shutdownNow()`), or still in its seed load
  or first sync, read `pending = true` and was allowed under `ENFORCE`: a fail-open path, against the #367 decision that
  a step-0 waiter `close()` wakes under `ENFORCE` meets `NO_DATA`. Now `close()` stops the loader, then publishes every
  dataset still `pending` as not pending, then completes the readiness futures. Once the loader has terminated `close()`
  is the generation reference's only writer, so the clear needs no claim between the start task and `close()`: it is a
  no-op when the start task ran, and it covers one that never did. A step-0 waiter now stays parked while the loader
  stops, bounded by its own `dataDeadline`; `close()` never waits on it, only on the loader. When stopping the loader
  throws (an `Error`, or a `SecurityException` from `shutdownNow()` under a security manager), the clear is skipped,
  since the loader may still write, and a waiter then woken can get a pending allow; accepted, since that needs such a
  throw, and holding the drain until `dataDeadline` would buy little. Declined: clearing `pending` before stopping the
  loader, behind a compare-and-set claim the start task would lose, which needs that claim only because the loader may
  still be writing; and failing the waiter as `CLOSED`, which a handshake that read `STARTED` never is. Neither
  reference has the case: upki has no loader and no readiness wait (`rustls-upki/src/lib.rs:70-75`), and Firefox never
  waits for CRLite data (`security/manager/ssl/cert_storage/src/lib.rs:1152-1158`).
- 2026-12-01 (lead, #382; confirmed by the maintainer 2026-12-04): **the lifecycle observer runs its work on one
  `revokt-observer` daemon thread per process (B83).** `ProcessLifecycleOwner` calls `onStart` on the main thread,
  while §5.1 has `start()` run off it (it reads the disk, and the sole-seed decode runs on its calling thread) and §3's
  worker runs `Provider.revokt()` off it; android.md named no thread for the observer. Its `onStart` hands the provider,
  `start()` and `syncIfDue()` to a single-thread executor created at the first `onStart` and returns at once, so a
  second foreground queues behind the first (`android.md`, `RevoktLifecycleObserverTest`). Declined: the main thread
  under `StrictMode.allowThreadDiskReads`, which risks an ANR in the seed decode and in consumer code inside the
  provider. Neither reference has a lifecycle trigger: Firefox syncs on one 24 h timer plus Push, and upki leaves
  scheduling to its packager; AndroidX itself splits the same way, lifecycle callbacks on the main thread and
  WorkManager's workers on a background executor.
- 2026-12-01 (lead, #382; confirmed by the maintainer 2026-12-04): **a `CLOSED` instance makes the observer skip that foreground
  (B84).** The worker answers a `CLOSED` instance with `Result.failure()` and cancels its work (§3); android.md said
  nothing for the observer, whose `syncIfDue()` throws `IllegalStateException` at once there. It is logged at `WARN` and
  that foreground skipped, as a provider or `start()` that throws is, and the observer stays registered: there is no
  removal API for `observeLifecycle`, and the provider may return a fresh instance at the next foreground
  (`android.md`, `RevoktLifecycleObserverTest`). The `WARN` is logged once per instance: while the same instance keeps
  failing (a `CLOSED` one, or a `start()` that cannot succeed, such as `SEED_CHANNEL_MISMATCH`), each later foreground
  logs at `DEBUG`, until a foreground succeeds (#382 review). Declined: removing the observer, which would end the
  foreground syncs of an app whose provider replaces a closed instance. Neither reference has a counterpart (B83).
- 2026-12-01 (lead, #382; confirmed by the maintainer 2026-12-04): **the observer logs through `RevoktAndroid.logger()` (B85).**
  android.md's `WARN` named no logger. A provider that throws leaves no instance, so its line can only go to the
  Android default; a `start()` throw goes there too, since `Revokt` does not expose its configured logger and an
  accessor would widen revokt-jsse for one line (`android.md`, `RevoktLifecycleObserverTest`). The worker (#383) meets
  the same choice. Declined: a `@RevoktInternalApi` logger accessor on `Revokt`. Firefox logs through its own console
  per module; upki through the `log` crate's global logger, which the packager sets.
- 2026-12-01 (lead, #382; confirmed by the maintainer 2026-12-04): **`observeLifecycle` registers on the main thread and adds
  one observer per call (B86).** `LifecycleRegistry.addObserver` throws `IllegalStateException` off the main thread,
  and android.md said nothing of the calling thread or of a second call. It registers at once on the main thread and
  otherwise posts the registration to the main looper; it returns `Unit`; each call adds an observer, two meaning two
  `syncIfDue()` calls per foreground that join one sync, and its KDoc says to call it once, in `Application.onCreate`;
  without AndroidX Lifecycle it returns silently, logging nothing (`android.md`, `RevoktLifecycleObserverTest`,
  `RevoktLifecycleAbsentTest`). Declined: throwing off the main thread, and deduplicating providers, which a fun
  interface's lambdas cannot be compared for. Neither reference has a counterpart (B83).
- 2026-12-02 (lead, #383; confirmed by the maintainer 2026-12-04): **the WorkManager worker's open readings (B88).** §3's
  `revokt-android-work` row fixes the request, the outcome mapping and the cancelling cases; the builder took these
  readings where it is silent (`android.md` "The WorkManager worker", `RevoktSyncWorkerTest`):
  - **Logging.** Every line goes to `RevoktAndroid.logger()`, B85's choice for the observer, since the worker has no
    instance when the provider throws or none is registered. A missing provider and a `CLOSED` instance are logged at
    `ERROR`, as §3's other cancelling cases (`SEED_CHANNEL_MISMATCH`, a `validate()` `ERROR`) are: each stops the sync
    for good until the app installs again.
  - **Telling the cancelling `start()` throws apart.** `start()` throws `IllegalStateException` in every case. A seed
    for another channel is recognised by the runtime's message, which starts with the code (`SEED_CHANNEL_MISMATCH:`);
    a `validate()` `ERROR` by calling `validate(state.enforcement)` again after the throw. The mismatch is looked for
    along the cause chain, which carries the first throwable to a `start()` that waited on it. A closed instance is
    read from the internal `@RevoktInternalApi Revokt.isClosed`, the lifecycle itself, never from `state`, which
    `close()` publishes last: a run that meets a `close()` in progress (a failed pending future, or a `syncIfDue()` that
    throws) would otherwise see `STARTED` and retry for ever. Declined: matching `close()`'s `IllegalStateException
    ("closed")` message, since a message is not API and a rewording would turn the cancel into endless retries; and a
    typed exception or a code on `RevoktState`, which widen revokt-jsse's public surface for one caller.
  - **No provider.** The worker re-reads the registry and cancels under `install`'s lock (`cancelIfUninstalled`), so a
    run that started before `Application.onCreate` (WorkManager's own initialiser, after a reboot or an update) never
    cancels the work an `install` racing it has just enqueued.
  - **The request.** The name's input data key is `dev.revokt.sync.name`, persisted by WorkManager as the work name is;
    the exponential backoff starts at WorkManager's default delay, 30 s, as §3 names no delay: a retry after `FAILED`
    meets the instance's own failure backoff (§7.1) and ends `SKIPPED`, a success, so the short start costs no fetch.
  - **One observer per name.** A second `install` under a name replaces the observer the first registered, so
    reinstalling with a new provider never leaves an observer over the old one, and `uninstall` removes it; both run
    on the main thread, or are posted to the main looper in order, since `LifecycleRegistry.removeObserver` refuses
    other threads as `addObserver` does (B86). revokt-android exposes the register and remove hooks as
    `@RevoktInternalApi` on `RevoktAndroid`, outside the API dump.
  - **Stop semantics.** On `onStopped` or an interrupt the worker returns at once from its wait on the sync
    (WorkManager ignores the result; the run returns `Result.retry()`), and the interrupt is kept. A provider or a
    `start()` in progress runs to its end first: a waiting `start()` is uninterruptible, and the sole-seed decode runs
    on the calling thread, both well inside WorkManager's 10-minute limit.
  WorkManager 2.12.0 (2026-09-23) is the newest stable at least two weeks old (B38). Neither reference has a periodic
  worker: upki leaves scheduling to its packager, and Firefox polls on one timer plus Push (B44).
- 2026-12-03 (maintainer, #384, D13; supersedes the 2026-12-02 plan): **each emulator job downloads its pinned system
  image and emulator from Google and verifies the SHA-256 before use; nothing goes into the Actions cache (B87).** The
  2026-12-02 plan mirrored the images into the Actions cache, seeded by a mirror workflow, with the emulator jobs
  restoring only and falling back to Google on an eviction. The #454 review found the repository on GitHub's default
  10 GB cache limit and already full (10.57 GB, the Gradle caches and the corpus), so the mirror's 6.7 GB would evict
  the Gradle entries every week and the nightly would mostly take the fallback anyway. Now
  `gradle/oracle-matrix.properties` pins the emulator and each image by file and SHA-256 (docs/dev/deps.md records the
  derivation: one download checked against the size and SHA-1 in Google's repository XML), each nightly `android` job
  downloads its two files from `dl.google.com` (about 1.2 to 2.3 GB per job) and `.github/scripts/android_images.sh`
  verifies them before anything is unpacked, and the jobs' Gradle cache is read-only. The integrity check is the same
  on every run, and the download is the only cost. Declined: the Actions-cache mirror (above); release assets on a
  private sibling repository (the 0.3 plan's recommendation), which needs a token and a second place to roll a pin; and
  an external bucket, which spends money. The core's §11 still says "mirrored into project storage"; a spec revision
  follows. Neither upki nor webpki has an Android tier. Firefox builds its emulator and system images as Taskcluster
  toolchain artifacts, a mirror in its own storage, which a personal account does not have.
- 2026-12-03 (maintainer, #388, D15): **the Android consumer floor is the first AGP that builds every Android artifact,
  measured: AGP 8.10.0 (B89).** D15 chose an independent build for `consumers/android-consumer`, with its own Gradle 8.x
  wrapper and verification metadata, since no AGP 8.x applies on the repository's Gradle 9 (B46). Built that way, AGP
  8.5.2, the floor §3 stated, cannot consume `revokt-android-work` (WorkManager 2.12.0's AAR declares
  `minAndroidGradlePluginVersion=8.6.0`) or `revokt-ktor-okhttp` (OkHttp 5.5.0's `okhttp-android` AAR declares
  `minCompileSdk=37`, which the SDK installs as `platforms;android-37.0`). The maintainer chose one stated floor for
  every Android artifact over per-artifact floors or pinning WorkManager back, and asked for it to be measured: AGP
  8.6.0 to 8.9.3 cannot name `android-37.0`, and 8.10.0 is the first release that builds all seven (`references.md`).
  The fixture pins exactly that AGP with `checkAarMetadata` on, on Gradle 8.14.8 (the newest 8.x, which Gradle tests
  with AGP up to 8.13); §3, README, CONTRIBUTING and the catalog's `agp-floor` say 8.10.0. Its wrapper,
  verification metadata and keyring are protected paths. Every key its metadata trusts is pinned to the exact versions
  it signs there (#446's rule for every key, since the fixture's dependencies only change with the floor). Declined:
  keeping 8.5.2 for five artifacts with per-artifact floors for the other two (a), and disabling `checkAarMetadata`,
  which would hide the failure. Neither upki nor webpki publishes an Android artifact; Firefox's GeckoView AAR was
  not compared.
- 2026-12-04 (maintainer, #386): **the SPKI re-encoding allow-list covers the encapsulated RSAPublicKey (B90).**
  *Superseded 2026-12-04 by B91 (#471), below: the allowance is dropped.*
  Android 34's and 36's platform Conscrypt return `getPublicKey().getEncoded()` as the whole SPKI in DER, the
  RSAPublicKey inside the BIT STRING included, so 13 committed inputs whose RSAPublicKey header (or its n or e header)
  is long-form with a superfluous leading zero failed D2's normalised `spki` field; the uber Conscrypt on the JVM hands
  the key to the JDK's key factory and shows none. §9.2's first re-encoding rule now reads "every header minimal,
  including those of the RSAPublicKey an `rsaEncryption` key's BIT STRING encapsulates" (`JdkReplayTest`,
  `PlatformReplayTest` per image through `AndroidImageReplayTest`); the inputs carry `D2_REENCODE_ALLOW` records on
  those images. revokt is unaffected: every SPKI hash it computes is `SHA-256(rawSpki)`, and such a leaf fails K7 and
  is `PARSE_FAILED(PRODUCER_UNKEYABLE)`, never queried. Compared: webpki (upki's verifier) keeps the SPKI opaque at
  parse and rejects the key at signature verification (aws-lc's and ring's RSAPublicKey parsers require minimal DER);
  mozilla::pkix rejects the certificate in `CheckSubjectPublicKeyInfo` during path building; the producer rejects it;
  upki and Firefox hash the issuer's raw SPKI bytes for CRLite, as revokt does (sources with file and line in #469).
  Declined: keeping the narrow rule and recording the 13 as a divergence class per image.
- 2026-12-04 (maintainer, #471): **revokt rejects a certificate that is not strict DER, in every preset (B91).** A
  new rule `NOT_DER` (`UNEVALUABLE`, `PATH`, not exemptable) rejects in `DEFAULT` and `STRICT`, fired by
  `PathStatus.NOT_DER`; `rule(NOT_DER, ALLOW)` is the operator's override, `OBSERVE` counts it, and the failing clause
  (`DerClause`) is on the `DEBUG` line only. It carves non-DER out of ADR-0001's `DEFAULT` allow for `PARSE_FAILED`,
  which stands for DER-clean bytes that are not a Certificate, oversize input and `PRODUCER_UNKEYABLE`. No `!`: no
  compatibility concern before a release. Found by #386 (API 28 and 31 accept BER). Compared:
  - webpki (upki's verifier, rustls-webpki 0.104.0-alpha.7): its DER reader rejects the high-tag-number form,
    non-minimal and indefinite lengths on every TLV it reads (`der.rs` 160-210), a BOOLEAN other than `00`/`FF`
    (444-466, an explicit FALSE allowed), a BIT STRING with unused bits where it reads the signature and the key
    (335-349; `signed_data.rs` 127, 269), trailing data (`cert.rs` 79-80, 129-139) and a TBS/outer algorithm that is
    not byte-equal (`cert.rs` 86-92); it reads only `YYYYMMDDHHMMSSZ` from 1970 (`time.rs` 24-87), and the key at
    signature verification, where aws-lc and ring reject a non-minimal `RSAPublicKey` (#469 OQ2).
  - Firefox (mozilla::pkix, NSS 8d3f542d): `ERROR_BAD_DER` on the high-tag-number form and on non-minimal or indefinite
    lengths (`pkixder.cpp` 42-82), BOOLEAN `00`/`FF` only with an explicit FALSE allowed (`pkixder.h` 283-310),
    minimal INTEGERs (`IntegralBytes`, `pkixder.cpp` 596-632, the serial through `pkixder.h` 416-429), no unused bits
    in the signature or key BIT STRING (`pkixder.cpp` 397-419, `pkixcheck.cpp` 290), times `YYMMDDHHMMSSZ`/
    `YYYYMMDDHHMMSSZ` from 1970 (`pkixder.cpp` 458-593), `der::End` after the TBS (`pkixcert.cpp` 181), the RSA key
    of every non-distrusted certificate (`pkixcheck.cpp` 398-428, 1103-1110), and a parsed-value TBS/outer algorithm
    comparison (`pkixcheck.cpp` 78-90).
  - Which certificates: both skip a candidate that fails (webpki `verify_cert.rs` 112-113, 761-776; mozilla::pkix
    `pkixbuild.cpp` 141-146 through `RecordResult`, 95-124) and fail the chain when no path remains; revokt's walker
    skips such a candidate and `NOT_DER` fires when the leaf is not strict DER or no strict-DER path remains while
    one through such a certificate does (step 4's, step 6's or a second walk's); a second walk that spends its budget
    is `PATH_BUDGET_EXCEEDED`. Declined: rejecting on the reported path only (stricter than both, without the skip).
  - Measured (revokt-corpus v6, inputs as v7): no certificate of the AOSP store (149), the JDK 17, 21, 25 and 27
    cacerts (118 to 120), CCADB's unexpired Mozilla set (2660) or Mozilla's intermediates (1903) fails; 12 of the
    10 335 all-time CCADB certificates do, every one expired or distrusted, and 4 of 137 203 CT leaves (eMudhra
    `.invalid` test certificates with a notBefore in year 0 or 1, which both references reject).
  - B90 is dropped: its 13 inputs fail `KEY`, and D1, D2 and D6 now compare strict-DER inputs only, so no allowance
    for re-encoding an encapsulated `RSAPublicKey` is needed. The allow-list's first rule (outer headers made minimal)
    holds on no strict-DER input either; it stays, documenting the `D2_REENCODE_ALLOW` records of the large corpus.
  - The §9.2 read fallback no longer re-reads a `getEncoded()` that is not strict DER: the nine indefinite-TBS inputs
    it rescued are `NOT_DER`, and on the committed corpus no input is rescued any more.
  - 2026-12-06 (#513, correction): the CT count is **6** of 137 203, not 4. `StrictDer.firstViolation` at `7e9f13e1`,
    run over every distinct leaf of revokt-corpus `ct-seed/logs` and `ct-seed/crtsh`, fails these six at `TIME`, all
    issued by eMudhra's "EM DV TLS CA - G3B": the four with a `notBefore` in year 0000 or 0001 (`03ab8066…`,
    `34182aa0…`, `a9975d64…`, `ea761b24…`) and two with the UTCTime `notBefore` `500101000000Z` (`93bc17bf…`,
    `eb473e31…`). Those two fall inside K6's 1950 floor and below `TIME`'s 1970 floor. Both references reject them
    too: mozilla::pkix `TimeChoice` and webpki `time.rs` refuse a year before 1970. The decision stands.
- 2026-12-04 (lead decision, confirmed by the maintainer 2026-12-30, #471): **how strict DER reads where the references differ or are
  silent (B92).**
  - Anchors are held to the rule: #469's note that Firefox skips its key check for anchors misread
    `pkixcheck.cpp` 1093-1097, which skips only `CheckSignatureAlgorithm`; `CheckSubjectPublicKeyInfo` runs after the
    trust switch for anchors too (1103-1110), `BackCert::Init` reads every candidate strictly (`pkixbuild.cpp`
    141-146), and webpki parses anchors with the same reader (`trust_anchor.rs` 39, `cert.rs` 54-55). No platform
    anchor in the corpus fails.
  - An input the parser rejects is `NOT_DER` when its TLVs fail an encoding clause (`HEADER`, `BOOLEAN`, `INTEGER`,
    `BIT_STRING`) or fails `SHAPE`'s structural forms: bytes after its top-level element, a fourth element in
    `Certificate`, or an element after the version INTEGER in `[0]` (webpki `read_all`/`TrailingData`, mozilla::pkix
    `der::End`; the JDK's `CertificateFactory` accepts a certificate followed by bytes and reads past the `[0]` one,
    so the byte API and revokt-jsse would otherwise allow them, review r476); DER-clean bytes that are not a Certificate, and no bytes, stay `PARSE_FAILED(STRUCTURE)`.
  - Every INTEGER walked is minimal: Firefox checks the serial, webpki does not (`cert.rs` 292-306); the producer
    rejects it too.
  - Times from 1970: both references reject an earlier year as a DER time error, though the floor is not a DER rule.
  - The TBS/outer algorithms byte for byte, as webpki (and the Baseline Requirements); Firefox compares parsed values.
  - Not adopted, outside the scope: an explicit `[0]` v1, `SET OF` order, OID minimality, Firefox's 64 KiB length
    cap, the content of context-specific IMPLICIT primitives (an AKI `[2]` serial, unique-id padding, a nameConstraints
    minimum) and a primitive SEQUENCE or SET tag inside opaque content, none of which either reference checks where it
    does not parse.
- 2026-12-04 (maintainer, the #442 review of pending items): **every lead decision taken from 2026-11-29 to 2026-12-03
  is confirmed.** The entries above marked "confirmed by the maintainer 2026-12-04" carried "for the maintainer to
  confirm" until then. The lead decisions below had no entry here; each is logged as confirmed, with the references it
  was compared against. #377's `KtorCioRefusalTest` placement (B64) and #383's worker readings (B88), which the notes
  did not list, are lead decisions of the same kind and are confirmed too.
  - **#361, `shadowPolicy` readings (B93).** The builder's `shadowPolicy(p)` is validated and its diagnostics logged at
    `WARN` at `build()`, where §4 names only the setter; only the policy-dependent codes are logged with the
    `shadowPolicy:` prefix (the maintainer's 2026-11-29 answer); the shadow reuses the enforced evaluation's clock read
    and computes the data states outside the shadow boundary; and `Revokt.setterLock` serialises the setters, so each
    (value, epoch) pair publishes atomically. Neither upki nor Firefox has a report-only policy.
  - **#362, the runtime policy setter refuses `NO_ISSUER` `ALLOW` with `pkixFallback(false)` (B94; maintainer).** As
    `build()` does: `IllegalStateException` in every enforcement mode (§10 item 1, fail closed; `OFF` stays the kill
    switch); the setters take `Revokt.setterLock` (B93). Declined: allowing it, and a V code that is an `ERROR` under
    `ENFORCE` only. upki and webpki cannot change policy at runtime (a new verifier for a new policy); Firefox always
    builds paths, so it has no such toggle.
  - **#363, the air-gapped seed re-check (B95).** Every re-check that does not fail writes the attempt to
    `updater.json`, an older seed's included, and no generation, blob or pointer; an absent seed or a channel mismatch is
    `FAILED` with `SEED_UNREADABLE` (the mismatch named in the log), a store read that throws is `STORE_FAILED`, and a
    failure after `activate` is the install's failure, with no sticky `RevoktState` warning; an outcome that adopts a
    stored generation at sync time is served (Load, `prepare`, `activate`, publish) and reported `INSTALLED`, with no
    prune; the unresolved-read gate applies, `seedAge` stays session-sticky, and the watermark is never lowered while a
    generation is live. No reference has a re-check: Firefox's packaged dump compares timestamps before an import.
  - **#367, the loader thread and `close()` (B96).** The loader thread is `revokt-loader-<build sequence>` (a storage
    identity would leak a path into thread names); `close()`'s drain is a two-slot epoch, switched after the flip and
    waiting only for the old slot, which cannot starve under constant load as one counter could; `close()` from a thread
    holding the factory lock, or with a handshake in flight on its own thread (a direct-executor listener, the logger,
    the engine or the verifier), throws `IllegalStateException` rather than deadlock in its own drain; a second
    `start()` waiting on `STARTING` waits uninterruptibly, keeps its interrupt, and throws a new
    `IllegalStateException` with the first's cause when the first threw; outcome (iii) reads as the code does (the retry
    keeps serving the activated generation, the start task skips the chain, no second seed verification); the
    per-delegate racer rows moved to #368, and the jsse tests build a real seed from `data/seed`'s test-signed fixture;
    a step-0 waiter `close()` wakes under `ENFORCE` is rejected `NO_DATA` (fail closed), counted before the counters
    freeze (B82 makes it hold in production). upki and Firefox have no loader thread or drain: an in-flight check holds
    its data through `Arc` or reference counts.
  - **#368, `Revokt.evaluate` outside `STARTED` or under `OFF` (B97).** It runs step 1 (a step-1 reject propagates),
    counts `unevaluated[reason]` as a handshake does, then throws `IllegalStateException` with no verdict. Readings: an
    `sslContext` after `close()` is fresh and not memoised; `close()` leaves the registry alone; the default delegate's
    trust manager is held strongly and takes one cap slot; null and the default delegate share a memo key;
    `MAX_TRUST_MANAGERS` = 16 is internal, and below 1 is `IllegalArgumentException`. Declined: throwing before step 1,
    as `Evaluator.evaluate` does, and returning a verdict under `OFF`. rustls-upki maps missing data to
    `policy.missing_data` (default `Error`) and has no lifecycle or evaluate API; Firefox's `CheckRevocation` was not
    verified (its source returned 404).
  - **#369, the path and verdict caches (B98).** A path-cache entry is `decide`'s result minus the presented parses (the
    path, its detail, the issuer keys, the serial, the SCTs and `decide`'s findings verbatim), never a presented non-leaf
    certificate and, after the #369 review, not the leaf's DER either; a hit's verdict equals the miss's; a non-`FOUND`
    decision carrying a `VerifierError` is cached in neither cache. `caches { pathEntries; verdictEntries }` are each at
    least 1 (`IllegalArgumentException` in `build()`, no off value; Java `pathCacheEntries`/`verdictCacheEntries` and a
    `Caches` scope); a verdict-cache hit logs no `DEBUG` line. webpki and upki have no path cache; Firefox's
    mozilla::pkix rebuilds every time and keeps only an `OCSPCache` (issuer, serial, origin attributes; 1024 entries; no
    certificates).
  - **#370, `refreshAnchors()` (B99).** Calls within the 60 s window share one deferred rebuild at the window's end (the
    walker's trigger drops), an in-flight call returns that future, and a call during an in-flight rebuild gets the
    deferred one, started at the later of the in-flight rebuild's end and the window's end; `close()` cancels it with
    `IllegalStateException("closed")`; a failed rebuild completes the future exceptionally with an
    `IllegalStateException` cause, logs a `WARN`, counts and records its time; `CREATED` and `CLOSED` throw
    `IllegalStateException` synchronously; the trigger fires on every step-3 result whose walker reason is
    `NO_CANDIDATE` or `UNANCHORED`, cache hits included (`Revokt.evaluate` counts, `revokt.evaluator` does not); a
    rebuild whose anchor set is byte-identical (SHA-256) keeps the current snapshot and id, with no cache flush. webpki
    and upki fix anchors per verifier; Firefox and Chromium reload on an OS signal, with no rate limit.
  - **#371, `resetState()` (B100).** It re-runs as a fresh loader into a private snapshot view (nothing served, the
    watermark at the seed's `<ts>`), then publishes with `generationEpoch++`; a delete that throws stops it, re-runs
    nothing, keeps the live generations, counts `storeFailures`, logs a `WARN`, fails the future with an
    `IllegalStateException` cause and still schedules the first sync; "schedules the first sync" queues it as the start
    task's first sync (gated, `sync()` joins it), and the gate needs no reset case (`updater.json` deleted reads due); a
    `resetState()` during a queued or running reset joins it; deletes run `*/current`, `generations/*`, `blobs/*`, the
    rest, and `updater.json` last. Firefox clears `cert_storage` and imports into an empty store; upki removes its cache
    directory.
  - **#391, the revokt-testing kit (B101).** The kit has its own DER reader and writer and `isFatal`, so its oracle is
    independent of revokt's parser (not the `@RevoktInternalApi` parser, not friend paths); `SymVerifier`, `CertId`,
    `KeyId` and `ReferenceWalker` are public in the API dump (`CertId` and `KeyId` final classes with a private
    constructor, `of()` and content equality; dotted `String` OIDs, so the test plan's `Set<Oid>` reads
    `Set<String>`), and `ChainGenerator`, `World`, `SymOids` and `Mutation` are under `@RevoktTestingApi`; recorded
    fixtures are a public record type built at runtime (the Walk column as a string, plus `PathStatus` and
    `PathReason`), with no committed DER assets, while the path, findings and verdict stay in the engine until #392;
    `RecordedFixture` and `RecordedFixtures` are public in the dump, their builders under `@RevoktTestingApi`; two
    sequential PRs (the module and kit, then the fixtures). webpki's tests use rcgen and x509-parser, upki's
    revoke-test uses x509-parser; x509-limbo and webpki record a result and a reason, upki's revoke-test records a status
    per site, and Firefox asserts in code.
  - **#394, revokt-bc (B102).** `public class BcSignatureVerifier() : SignatureVerifier` in `dev.revokt.bc.verify`
    delegates to `JcaSignatureVerifier` over a private `BouncyCastleProvider` and never calls `Security.addProvider`
    (detekt.yml's `allowedClasses` gains one line); bcprov-jdk18on 1.87 (2026-11-11), its key
    `7B121B76A7ED6CE6E60AD51784E913A8E3A748C0` matched against bouncycastle.org's published key, MIT text. rustls and
    upki take their verification algorithms from a pluggable `CryptoProvider` value; Firefox has NSS only.
- 2026-12-04 (maintainer, #452): **the S `SEED_UNREADABLE` rule applies only when a required dataset is affected
  (B103).** §4's S bullet made `start()` throw under `ENFORCE` with `NO_DATA` rejecting whenever the seed was the only
  local data source, without asking whether its dataset is required; V `NO_DATA_AT_FLIP` asks for "a required dataset".
  The S rule now takes V's condition. It is fail-safe: a dataset that is not required never produces `NO_DATA`, so its
  unreadable seed is a warning on `RevoktState.warnings` and `start()` succeeds (`FakeRevoktTest`, whose preset requires
  no dataset, `RevoktLifecycleTest`). upki's `ServerVerifier::new` fails only on `NoData` (B26), and Firefox never
  waits for CRLite data (B82).
- 2026-12-04 (maintainer, #417): **`revokt-testing/**` is a protected path (B104)**, in CODEOWNERS and
  `.github/protected-paths.txt`: it holds the published oracle that the walker properties P1 to P8 rest on
  (`SymVerifier`, `ReferenceWalker`, `ChainGenerator`), beside the protected `**/walker/**`. Neither reference has a protected-path rule to compare.
- 2026-12-04 (maintainer): **`check (macos)` keeps running on every PR and on pushes to `main`, but is no longer a
  required status check (B105)**, since runner shortages kept stalling merges. The maintainer changed ruleset 25692310 on
  2026-12-05 (14 required checks remain); CONTRIBUTING Appendix B and `docs/dev/rulesets/` follow. No reference to compare: upki and Firefox run their own CI.
- 2026-12-04 (maintainer, #442): **the core's 0.3 deletion pass moves text, cutting no behaviour (B106).** Approved
  move list: a new companion `store.md` takes §3's storage seam (`RevoktStorage`, `OwnershipCheck`, `NewerLayout`,
  `JvmStorage.directory`, `AndroidStorage` and the storage default) and §6.5's store (layout, Load, the order of an
  install, prune, crash recovery, the allocation budgets and the seed-load rule), and android.md "The WorkManager worker"
  takes §3's `revokt-android-work` row, each verbatim but one duplicate sentence. The core goes from 39,973 to 34,188
  words (`wc -w`), and the normative-clause list of the core and its companions is unchanged by the moves. Declined:
  moving §3's verifier contract as well (the next candidate when headroom is needed). Neither reference keeps a word
  budget: upki's spec is the C2SP format, and Firefox documents its code in place.
- 2026-12-05 (lead, #480, PR #486; confirmed by the maintainer 2026-12-05): **the self-lockout R reads the factory record (B107).** It supersedes B48's
  wrapper-type detection: revokt-okhttp's `ContextSocketFactory` records itself in #479's `RevoktSocketFactories`, and
  `OkHttpFetcher` and the Ktor OkHttp-engine check find a `.revokt(...)` client's factory through the record, as
  `JdkHttpFetcher` and `AndroidHttpFetcher` now do too. It narrows B50: a bare `sslContext()` factory paired with a
  plain trust manager is refused at `build()` and at fetch time in `OkHttpFetcher` and the Ktor OkHttp-engine check,
  matching #479's `JdkHttpFetcher` (trust-managers.md, `OkHttpFetcherBuildTest`, `OkHttpFetcherTest`,
  `KtorHttpFetcherBuildTest`). Residuals that remain: a per-call `withSslSocketFactory`, a factory that wraps revokt's,
  and a consumer `SSLContext` over `revokt.trustManager`. upki v1.0.1 fetches over a plain `reqwest` client with no
  custom verifier and no revocation check on its own fetches (`upki/src/revocation/fetch.rs`), so it cannot lock itself
  out. For Firefox, whether Remote Settings' own download goes through CRLite was not confirmed from source (absence of
  evidence; no exemption asserted either way).
- 2026-12-05 (maintainer, #158, PR #489): **the TLS verifier accepts `id-RSASSA-PSS` only in mozilla::pkix's and
  webpki's three encodings on every provider, and runs Conscrypt's `<hash>withRSA/PSS` (B108).** It supersedes the
  2026-11-07 note's "keeps any SHA-2 pair" (the general TLS verifier, §3, rev51), under #170: §3 now takes the same
  three encodings the x5u floor takes (SHA-256, SHA-384 or SHA-512 with NULL hash parameters, MGF1 on the same hash, a
  salt of the hash length, `trailerField` omitted), matched byte for byte, under an `rsaEncryption` key; anything else
  is `INVALID`, and an `id-RSASSA-PSS` key leaves the key table (`INVALID`, never `UNSUPPORTED`). With the salt fixed,
  `MAX_SALT_LENGTH` and the `RSASSA-PSS-params` reader are gone. A provider without `RSASSA-PSS` but with all three
  `<hash>withRSA/PSS` (Conscrypt 2.7.0 and 2.8.0) verifies PSS through the one for the encoding's hash, with the same
  `PSSParameterSpec`; `RSASSA-PSS` is preferred where both exist (the JDK has only it, BC both). Firefox: `pkixder.cpp`
  lines 186 to 214 and 244 to 256 at `cac25a6` accept the three encodings by `MatchRest` and nothing else, `pkixnss.cpp`
  lines 137 to 181 verify with the same hash for MGF1 and `sLen` the hash length, and `pkixcheck.cpp` line 365 refuses
  every key algorithm but `rsaEncryption` and `id-ecPublicKey`. upki v1.0.1 on rustls-webpki 0.104.0-alpha.7:
  `signed_data.rs` lines 178 and 237 compare the signature and key `AlgorithmIdentifier`s byte for byte against
  rustls-webpki 0.103.15's `RSA_PSS_2048_8192_SHA{256,384,512}_LEGACY_KEY` (`ring_algs.rs` lines 175, 187, 199), which
  pair rustls-pki-types 1.15.1's `alg_id::RSA_PSS_SHA256/384/512` (`alg_id.rs` lines 221, 265, 309) with
  `alg_id::RSA_ENCRYPTION`. Neither reference accepts any other PSS encoding or a PSS key (Appendix A, "#158 sources").
- 2026-12-05 (lead, #132; confirmed by the maintainer 2026-12-05): **`revokt-engine-upki` is built and tested on JDK 25 with
  JDK 22's API and bytecode (B109).** The spec's module table keeps "jvm 22+": the module compiles with
  `-Xjdk-release=22` and `jvmTarget` 22 (Panama is final from 22), on a JDK 25 toolchain, and the nightly `native` job
  runs its tests on Temurin 25. #132's text said `jvmToolchain(22)` and a JDK 22 install; JDK 22's support has ended, so
  under the matrix's roll rule (gradle/oracle-matrix.properties) it would not be kept, while 25 is the matrix's LTS
  and already installed wherever the matrix runs. The pattern is the project's own: JDK 17 bytecode built on 21. Neither
  reference has a JVM side: upki and Firefox are native code.
- 2026-12-05 (lead, #132; confirmed by the maintainer 2026-12-05): **the upki shim reuses upki's own `ffi.rs` mapping
  through its `capi` feature (B110).** `revokt_upki_check` returns `upki::ffi::upki_result`, `Store::check`'s statuses
  mapped line for line as `upki_check_revocation` maps them and its errors through upki's `From<Error> for
  upki_result`, so no code table is copied and a variant upki adds is mapped as upki maps it. The feature adds no crate;
  it also exports upki's `upki_check_revocation` and `upki_config_*` from the cdylib, which the engine never binds
  (`PanamaUpkiShim` looks up the three `revokt_upki_*` symbols only). Cargo resolves upki's dependencies to the newest
  compatible versions, which cargo-deny's advisory and yanked checks then judge; the crates on the verdict path
  (`clubcard-crlite` 0.6.2, `clubcard` 0.3.4, `bincode` 1.3.3) are the versions upki v1.0.1's own `Cargo.lock` pins.
  upki: `ffi.rs` is upki's C API over the same `Store::check`; Firefox: not applicable (no upki).
- 2026-12-05 (lead, #142, confirmed by the maintainer 2026-12-06): **the cross-engine suite's inputs and its non-answer oracle
  (B111).** The suite (`CrossEngineSuiteTest`, nightly `native` job) runs legs (i) and (iii) on two generations each,
  Mozilla's `compat` full filter of 2026-10-17 alone and with its delta of 2026-10-21 (`corpus/clubcard`), the states a
  signed channel passed through; a delta alone is not a generation, since a channel needs exactly one full (the
  2026-11-08 buildIndex entry, Firefox's rule). Its chains are revokt-corpus's CT seed leaves of index issuers, each
  with the issuer `CtSeedTest` pairs it with (subject and a JDK signature check against an issuer-corpus certificate whose SPKI is an
  index key): spec §11's "the issuer taken from the corpus chain's presented order" assumes chains, and the corpus holds
  leaves. Leaves of other issuers are left out, since no recorded pairing names their issuer. The committed
  `compat-full` and `compat-delta` goldens' queries run too, so the suite has `REVOKED` answers without the large corpus.
  The finer split of the non-answer class is judged against `revokt-oracle goldens` (`clubcard-crlite` 0.6.2) per
  filter, aggregated over the generation's filters by spec §6.2 (`NOT_ENROLLED` when a filter covers an SCT,
  `NOT_COVERED` when none does), with `NO_SCTS` expected exactly when the query has no SCT. upki: `Index::check`
  (`index.rs` at `9821cce`) is the same aggregate over the filters whose index windows hold an SCT, folding
  `NotEnrolled` and `NotCovered` into one answer, which is why the split needs `clubcard-crlite` rather than upki;
  Firefox: not applicable (one engine, cert_storage, with no second engine to compare).
  - 2026-12-06 (maintainer): **`NOT_ENROLLED` and `NOT_COVERED` stay separate rules.** `STRICT` treats them oppositely
    (§8): `NOT_COVERED`, a certificate newer than every filter's coverage, allows and is not exemptable, while
    `NOT_ENROLLED`, an issuer outside a covering filter's index, rejects and is exemptable by anchor. One rule would
    either reject every fresh certificate until the next filter or let `STRICT` pass any issuer CRLite does not know,
    upki's fold into `NOT_COVERED` (allow). `clubcard-crlite` 0.6.2 returns the two as separate statuses.
- 2026-12-05 (lead, #118, confirmed by the maintainer 2026-12-06): **the `revokt-oracle` Panama binding is a jvm compilation of
  revokt-engine, `jvmOracle`, that exists only under `-Prevokt.native` (B112).** Of #118's two layouts it is the
  source set of revokt-engine's tests rather than a module beside `revokt-engine-upki`: the compilation is associated
  with the jvm tests, so the binding's tests replay the corpus `ProducerCorpus` builds and the goldens `Oracle3a`,
  `Oracle3b` and `canonical-json.tsv` hold, and #100's differential target can call revokt's JSON code, without a
  second copy of the test tree. A module would have to sync or re-export most of revokt-engine's jvmTest, which
  `ProducerCorpus` pulls in through the platform oracles and the corpus builders. Without the flag the compilation does
  not exist, so `./gradlew check`, releases and every publication neither compile nor load it; with it, the
  compilation's configurations are in revokt-engine's lockfile and `jvmOracleTest` is part of `check`. JDK 22 API and
  bytecode on a JDK 25 toolchain, as B109. The ABI: one export per oracle taking a pointer and a length, returning a
  status code for the pipe's status word (`OK`/`LOCATED` 0, `ERR`/`NOT_LOCATED` 1, `CANON` 2, `PANIC` 3, a bad
  argument 4) and a buffer the library allocates with the rest of the pipe's line (`canonical_json`'s `OK`: the
  canonical JSON itself, not base64), freed by `revokt_oracle_free`; the CLI and the exports share each reply's code.
  upki: its `ffi.rs` (the `capi` feature) returns result codes and maps a caught panic to its own code,
  `UPKI_ERR_PANICKED`, as these exports do with theirs; Firefox: not applicable (no JVM, no oracle).
- 2026-12-05 (maintainer, #478): **the JDK read fallback is deleted: each platform certificate's `getEncoded()` is
  parsed once, and a parse failure fails it (B113).** It supersedes the 0.2 note's "Read fallback" (the §9.2 canon on
  a `STRUCTURE` failure) and narrows #127. With B91 rejecting non-DER as `NOT_DER`, the fallback could still rebuild
  only a DER-clean grammar failure (strict-DER bytes that are not a `Certificate`) or an object from a non-JDK
  provider, from `getTBSCertificate()` and `getSignature()`. Both are now read from their presented encoding like any
  other: a leaf stays `PARSE_FAILED(STRUCTURE)`, as ADR-0001 says, an issuer is a dropped candidate, and an anchor is
  kept in the snapshot but not indexed. §9.2 loses the platform canon, D1's `encoded` is what revokt itself reads,
  and the D1-dom rule "no platform canon" goes; the snapshot no longer keeps a second, platform encoding of each
  anchor. Neither the committed corpus nor revokt-corpus v7 had an input read through the canon on JDK 21, so no
  record changes. Compared (Appendix A, "#478 sources"):
  - Firefox (`cac25a6`): `BuildCertChain` returns `BackCert::Init`'s error for the end-entity (`pkixbuild.cpp`
    374-378), a failing candidate issuer is recorded and skipped (141-146), and `Init` reads the one `Input` it is
    given (`pkixcert.cpp` 29-56).
  - upki v1.0.1 and webpki 0.104.0-alpha.7: upki fails on `EndEntityCert::try_from`'s error over the presented
    `CertificateDer` (`revocation/mod.rs` 187-188, `rustls-upki/src/lib.rs` 149), which is `Cert::from_der` over those
    bytes (`end_entity.rs` 68-72, `cert.rs` 58-77); a failing candidate issuer is skipped (`verify_cert.rs` 112-113).
    Neither reads a certificate a second way.
- 2026-12-05 (maintainer, #483): **`Revokt` gains `startAsync(): CompletableFuture<Void>`, `start()` on revokt's own
  start thread (B114).** It completes when `start()` returns and fails with `start()`'s exception, is idempotent as
  `start()` is, and meets `close()` as `start()` does; the future completes on `ioExecutor`, as `syncAsync()`'s and
  `resetStateAsync()`'s do, and is `Void` as `readyFuture()`, `resetStateAsync()` and `refreshAnchors()` are and as the
  JDK's `runAsync` is. It follows those, Guava's `Service.startAsync()` and the JDK's `...Async` convention. The API
  stays dual, Java futures and blocking calls beside Kotlin `suspend` functions, and does not move to suspend-only,
  because of Java callers and the synchronous trust-manager callback; `start()` has no `suspend` form, so `startAsync()`
  adds none. Implementation note (lead): the thread is a daemon `revokt-start-<build sequence>`, one per attempt, a
  second call while one is in flight getting a future of it, `STARTED` a completed future and `CLOSED` a failed one;
  every throw on it goes to the future, never to the default uncaught-exception handler, and `close()` returns only once
  it has ended. It is not the loader thread, because `start()` creates the loader and joins its start task. upki and
  Firefox: not applicable (no Java lifecycle API).
- 2026-12-05 (lead, #100, confirmed by the maintainer 2026-12-06): **the JSON differential is its own fuzz target in jvmOracle,
  which `fuzz.yml` fuzzes nightly under `-Prevokt.native` (B115).** `JsonDifferentialFuzzTest.againstCanonicalJson`
  holds every input to `JsonFuzzTest`'s properties, then compares revokt with `canonical_json` 0.7.0 in process through
  B112's binding by `CanonicalJsonDifferential`, the comparison the recorded goldens now make too, so the two cannot
  drift. It admits the test plan's three declared differences and no other, and a `canonical_json` panic fails. The
  duplicate-key class ("duplicate keys, which revokt rejects") is admitted only when `ReferenceDuplicateScan`, test code
  that shares nothing with revokt's parser, finds two members of one object with the same name after unescaping, so a
  duplicate revokt only claims is a finding; `CanonicalJsonDifferentialTest` holds every failing branch on made-up
  oracle answers.
  `JsonFuzzTest` stays the JDK-only target whose committed inputs the PR tier replays; the build copies them as the new
  target's seeds rather than committing them twice. `fuzzTargets` also scans `src/jvmOracle/kotlin` and marks such a
  target `oracle`. For it `fuzz.yml` installs the pinned Rust toolchain, runs `jvmOracleTest` with `-Prevokt.native`,
  and passes the flag to `fuzzReplay`, `fuzzMinimize` and `fuzzMerge`, which under it run on the jvmOracle classpath
  with `jvmOracleTest`'s JVM settings on top of jvmTest's. So the oracle target gets the nightly's corpus, reproduce,
  sealing and advisory path unchanged, at the cost of a cargo build in its jobs; fuzzing in the nightly `native` job
  instead would print a finding into a public log. The comparison parses without the input cap, so the parser is
  compared at every length up to `-max_len`. `-max_len` stays a number in each target's KDoc, as `fuzzTargets` reads
  it; build-logic cannot read `RevoktLimits`, so `JsonFuzzLimitsTest` keeps both JSON targets' number at
  `MAX_JSON_BYTES + 1`. upki and Firefox: not applicable (neither runs a JVM fuzz target against an in-process oracle).
- 2026-12-05 (lead, #472, confirmed by the maintainer 2026-12-06): **the emulator images' large-corpus recordings are revokt-corpus
  files the device writes and the job uploads (B116).** Each image's recording of the large corpus is
  `replay/android/<key>/<0-f>.tsv.gz` in revokt-corpus, sharded by the first hex digit of each input's SHA-256 like the
  goldens, each shard a whole recording in #386's format (its `@` fields, its digit's observations in corpus order, no
  store lines, its `E` line), so a shard cut anywhere fails to decode and the JVM reads it with the committed
  recordings' decoder. The device writes the shards to the test APK's files directory, where connectedCheck leaves
  them (`android.injected.androidTest.leaveApksInstalledAfterRun`), and the job reads them with `run-as` and uploads
  the `android-large-<key>` artifact; #386's logcat path does not carry them (about 16 MB gzipped per image, some 7 000
  paced lines against the 16 MB log buffer). The inputs reach the device as revokt-engine's `deviceLargeBundle`, pushed
  to `/data/local/tmp` and read through the shell, with each shard's line count and SHA-256 checked. As for the
  committed corpus there is no recording mode and no skip: a missing bundle or recording fails on the device, and
  under `-Prevokt.corpus` a matrix image without its large-corpus recording, or with one from another device than its
  committed recording names, fails `check`; the first run/android run records them, as #386's did. upki: not
  applicable (no platform parser to replay against; webpki runs x509-limbo natively); Firefox: its Android test harness
  (mozdevice) likewise pushes test data to a test root on the device over adb and pulls the results back.
  - 2026-12-06 (maintainer, #472): **D2 gets a third byte-level re-encoding rule; minSdk stays 28 (B53).** The large
    corpus's first recordings showed Android 28's platform Conscrypt returning, for x509-limbo's
    `webpki::explicit-curve` root and leaf (explicit P-256 parameters with the optional X9.62 seed),
    `getPublicKey().getEncoded()` with the seed BIT STRING removed and nothing else changed; API 31, 34 and 36 return
    the raw SPKI. The allow-list now admits exactly that: an `id-ecPublicKey` `rawSpki` whose ECParameters curve carries
    the seed, re-encoded with only the seed removed, every other byte identical (`PlatformReplay.dropsEcSeed`), recorded
    as `D2_REENCODE_ALLOW`. No revocation lookup changes: every SPKI hash revokt computes is `SHA-256(rawSpki)`, and the
    getter is never hashed. Neither reference accepts such a key, so the rule only lets D2 compare what Android 28
    reports:
    - Firefox (mozilla::pkix, NSS `8d3f542d`): `CheckSubjectPublicKeyInfo` ([pkixcheck.cpp:474](https://github.com/nss-dev/nss/blob/8d3f542d585405b9619a22715e78311af4a84a45/lib/mozpkix/lib/pkixcheck.cpp#L474))
      reads an `id-ecPublicKey` AlgorithmIdentifier's parameter as an OID only, "we only supported the NamedCurve form"
      ([pkixcheck.cpp:320-330](https://github.com/nss-dev/nss/blob/8d3f542d585405b9619a22715e78311af4a84a45/lib/mozpkix/lib/pkixcheck.cpp#L320-L330)),
      and `ExpectTagAndGetValue` returns `ERROR_BAD_DER` for another tag ([pkixder.h:82-90](https://github.com/nss-dev/nss/blob/8d3f542d585405b9619a22715e78311af4a84a45/lib/mozpkix/include/pkix/pkixder.h#L82-L90)),
      so explicit parameters are rejected.
    - webpki (rustls-webpki 0.103.15 and rustls-pki-types 1.15.1, the versions upki v1.0.1 `9821cce2` pins in its Cargo.lock for the signature algorithms): `verify_signature`
      compares the SPKI's AlgorithmIdentifier bytes with the algorithm's `public_key_alg_id` exactly and fails with
      `UnsupportedSignatureAlgorithmForPublicKeyContext` otherwise (`src/signed_data.rs:229-236`); the ECDSA algorithms'
      ids are `alg_id::ECDSA_P256`/`P384`/`P521` (`src/aws_lc_rs_algs.rs:80-136`), each `id-ecPublicKey` with a
      named curve (pki-types `src/alg_id.rs:66-71`, `data/alg-ecdsa-p256.der`). x509-limbo's own expectation for
      `webpki::explicit-curve` is `FAILURE`.
- 2026-12-05 (maintainer, #146, PR #493): **JMH's licence check is waived by package, with no expiry (B117).**
  `security.yml`'s `allow-dependencies-licenses` names `org.openjdk.jmh` `jmh-core`, `jmh-generator-asm`,
  `jmh-generator-bytecode` and `jmh-generator-reflection` (GPL-2.0 with the Classpath Exception); `allow-licenses` is
  unchanged, so that licence is admitted for no other dependency. The packages reach only revokt-engine's unpublished
  `jvmBenchmark` compilation, and `verifyDependencyScopes` fails a published variant, constraint, POM or Gradle module
  file (the BOM's included) that names JMH or kotlinx-benchmark. Only the licence check is waived; the vulnerability check
  still applies. Unlike #33's Go-oracle waiver (expiring 2027-04-30) it has no expiry, because the benchmarks and their
  dependencies stay; the waiver step's summary names it beside #33's. The 2026-11-05 decision (#146) chose the scoped
  waiver over adding the licence to `allow-licenses`; the lead applied it with the maintainer's authorization after the
  session's classifier refused the builder's edit. Neither reference has an equivalent: upki and Firefox do not use
  GitHub's dependency review.
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **`INTERMEDIATES` is the third dataset of the Remote
  Settings sync, always synced, under the one sync model §7.1 now states for every dataset (B118).** One sync reads
  `monitor/changes` once and syncs `CRLITE`, `ONECRL` and `INTERMEDIATES` in that order, each with its own
  `updater.json`, watermark and cursor, so one dataset never stops or rolls back another; the source keeps one backoff
  and one `consecutiveFailures`, and any `FAILED` dataset is a feed failure; the `SyncResult` follows onecrl.md's rule
  (first `FAILED`, else first `SKIPPED`, else `INSTALLED` or `UNCHANGED`), and a new `SyncResult.dataset` names the
  dataset the outcome comes from, which `installed` cannot say for a failure. That model, first written in onecrl.md
  (#507), now sits in §7.1 "Datasets in one sync" and both companions point at it. There is no opt-out,
  as for `ONECRL`, although Firefox has a pref for it. The dataset has no channel and is stored under `all`
  (`intermediates/all/`), as `ONECRL` is, `default` being a CRLite channel name. Its record cap is its own,
  `MAX_PRELOAD_RECORDS` = 8,192 (the live collection held 1,851 records on 2026-12-06, the corpus changeset 1,903 on
  2026-10-23, both over `MAX_CHANGESET_RECORDS`' 1,024), and an attachment's cap is `min(size, MAX_X5U_BYTES)` (the
  largest of the 1,903 is 3,819 bytes).
  - Firefox (`cac25a6`): one poll, `maybeSync` per changed collection, an error in one recorded and the loop going on
    (`services/settings/remote-settings.sys.mjs:531-556`), one server backoff for every collection (lines 506-515);
    intermediates are their own client on the same signer (`RemoteSecuritySettings.sys.mjs:10, 293-305`), enabled by
    default (`modules/libpref/init/all.js:54`, read with default true at `RemoteSecuritySettings.sys.mjs:311`), with
    no Android override in `mobile/android/app/geckoview-prefs.js` or `mobile.js`, and GeckoView initialises them
    (`mobile/shared/chrome/geckoview/geckoview.js:856-859`).
  - upki v1.0.1 (`9821cce`): its mirror job publishes an intermediates set (`upki-mirror/src/bin/intermediates.rs:31-32`
    reads CCADB's `MozillaIntermediateCertsCSVReport`, lines 58-107 write up to 256 PEM files bucketed by the first
    byte of each certificate's SHA-256 and a manifest; `.github/workflows/mirror.yml:38`), but no client code reads it
    (`upki`, `rustls-upki` and `upki-cli` name only presented intermediates), and `README.md:10` lists intermediate
    preloading as a later goal. webpki has no counterpart (below, B123). Chrome: not checked.
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **every preload attachment is verified, from the bundle as
  from a fetch; transport failures fail the sync, content defects drop the record (B119).** While no generation is
  loaded the sync fetches `bundles/security-state--intermediates.zip` once and takes each record's bytes from the entry
  named by its `id`, counting them only when they match the signed size and SHA-256; a missing or mismatched entry, or
  a bundle that fails, is fetched per record. A failed fetch, a mismatch or an over-cap body fails the sync with the
  previous generation live, the blobs written so far kept. A verified body that is not exactly one certificate revokt
  reads (one `CERTIFICATE` block under the x5u body reader, strict DER, the parser, `MAX_CERT_BYTES`) leaves that
  record out of the preload set and is logged once per generation. `derHash` is required as a string, as Mozilla's
  schema requires it and as the field that tells the collection apart, and its value is not read; the older records'
  `subject`, `subjectDN`, `pubKeyHash`, `crlite_enrolled` and `whitelist` are not read. All 1,903 corpus bodies pass the
  x5u reader, three of them with a space after the `BEGIN` line.
  - Firefox: `cacheAll()` fetches `bundles/<bucket>--<collection>.zip` when it has no prior certificate data or no
    records (`RemoteSecuritySettings.sys.mjs:381-389`, `services/settings/Attachments.sys.mjs:197-199`) and caches each
    entry under its `meta.json`; a later `download` takes a cached entry when that `meta.json`'s `last_modified`,
    `size` and `hash` equal the signed record's (`Attachments.sys.mjs:83-91`), without hashing the bytes, which is
    the one place revokt is stricter. A failed download or decode skips the record and leaves it for the next poll
    (`RemoteSecuritySettings.sys.mjs:418-423, 492-534`); the certificate is the text between the first two `-----`
    runs (line 516) and its subject is read from the parsed certificate (line 524), never from the record; `derHash`
    is read only to remove deleted records (lines 469-476, 543). revokt's all-or-nothing install is S9's.
  - upki: no client counterpart; its mirror checks each PEM's SHA-256 against CCADB's (`intermediates.rs:64-71`).
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **no intermediates seed (B120).** The seed archive and the
  data artifact stay `CRLITE` only, so until its first install the dataset has no generation: the `NOT_ENROLLED` split
  does not happen and the §5.2 residual stays as it was. A seed would add about 4 MB (the bundle was 3,986,298 bytes on
  2026-10-23) to every app for an effect that lasts until the first sync.
  - Firefox: desktop packages the records dump only (`services/settings/dumps/security-state/moz.build:10-14`), whose
    records carry no `cert_import_complete`, so no preloaded certificate exists before the first bundle or attachment
    fetch either; Firefox for Android packages neither ("Not packaged on android/ios currently - not crucial data for
    first load", the same file).
  - upki: not applicable (no preload).
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **`LAST_VERIFIED_POLL` is the time of the last verified
  content signature; the dataset sends no `If-None-Match` (B121).** `DataState.sourceTimestampMillis` is the local time
  of the last install or `UNCHANGED` whose changeset verified (`updater.json`'s dataset-level
  `datasetVerifiedPollAtMillis`); a 304 is unsigned and never refreshes it, so every intermediates poll fetches the
  changeset, a `_since` one with no changes verifying over the stored records, which costs one small JSON body and one
  signature check per poll. The rollback floor, `UNCHANGED` and `_since` read the signed `<ts>`. The presets neither
  require the dataset nor put it in the staleness map, so its age is reported and rejects nothing unless configured.
  Residual (§10 residual 17): a replayed older signed changeset keeps the age low until its x5u leaf expires.
  - Firefox: no staleness rule for intermediates; after a successful `maybeSync` it records the server's time as the
    client's `lastCheckTimePref` (`remote-settings.sys.mjs:543-548`). Its changeset request carries `_expected` and
    `_since` only (`RemoteSettingsClient.sys.mjs:1361-1362`).
  - upki: not applicable.
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **the `NOT_ENROLLED` split keys on the preload's SPKI
  hashes, and `ISSUER_UNKNOWN_TO_MOZILLA` moves to `Layer.CRLITE` (B122).** With a preload set, an engine `NOT_ENROLLED`
  for key K fires `NOT_ENROLLED` when K is the `SHA-256(rawSpki)` of a kept preload certificate and
  `ISSUER_UNKNOWN_TO_MOZILLA` otherwise, never both; with none, `NOT_ENROLLED`. The collection holds no roots, so a leaf
  issued directly by a root fires `ISSUER_UNKNOWN_TO_MOZILLA`. The records' `crlite_enrolled` is not used: 1,020 of the
  1,903 corpus records carry it as false and the other 883 omit it (references.md, revision 42), so it says nothing.
  The rule fires only from an L3 answer, as `NOT_ENROLLED` does, so its layer is `CRLITE`, not the `PATH` the 0.2 §4
  sketch gave it. The §8 `NOT_ENROLLED` row's Firefox cell changes from "not compared" to "→ OCSP".
  - Firefox: no split; the filter's `STATE_NOT_ENROLLED` (`cert_storage/src/lib.rs:551-584`) is `Success` with the
    filter not covering the certificate (`NSSCertDBTrustDomain.cpp:701-705`), so revocation falls to OCSP. The CRLite
    producer enrols exactly the distinct SPKIs of the collection's certificates (references.md, revision 42), which is
    why the preload keys stand in for "known to Mozilla".
  - upki: `NotEnrolled` and `NotCovered` both fall to `NotCoveredByRevocationData` (`upki/src/revocation/index.rs:339,
    344-347`), so on the upki engine neither rule fires (§3.2 class collapse).
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **a `PRELOAD` terminal is a last resort after the fallback;
  `ANCHOR` paths and budget exhaustion both drop it (B123).** Preload certificates are candidates after the anchors and
  the presented certificates at every depth, related by raw name, canonical name or SKI as every store certificate is
  (W4), and charged to `MAX_EXPLORED`. A verified preload candidate is continued from; when no anchor is found through
  it the path to it is recorded, the first one only, and the walk goes on. The first `ANCHOR` path ends the walk alone;
  an exhausted budget is `Budget`; a walk left with only a `PRELOAD` path runs decision step 6, whose usable fallback
  path wins, and otherwise reports the `PRELOAD` path (`anchorSha256` null). One preload set per generation is shared
  by every trust manager's index; an install republishes each index under a new snapshot id, so the caches miss and
  no delegate's anchors are read again.
  - Firefox: preloaded intermediates are the last gecko candidates, matched by exact subject bytes
    (`NSSCertDBTrustDomain.cpp:296-319`, `cert_storage/src/lib.rs:716-748`), and share mozilla::pkix's one
    `buildForwardCallBudget` of 200,000 (NSS `8d3f542d` `lib/mozpkix/lib/pkixbuild.cpp:194-200, 392`). A path that
    ends at a preloaded intermediate is no path in Firefox (`ERROR_UNKNOWN_ISSUER`); the `PRELOAD` terminal exists
    because revokt evaluates a chain the platform has already accepted, where the issuer key is what CRLite needs.
  - webpki (0.104.0-alpha.7, upki's pin): candidates are the trust anchors, then the presented intermediates
    (`verify_cert.rs:73-112`); there is no third source. upki: none.
- 2026-12-06 (lead, #506, confirmed by the maintainer 2026-12-06): **the "eMudhra suite" is defined here, as nothing in the
  repository or its history defined it (B124).** The phrase is in the spec since the bootstrap (#2, revision 32) with
  no definition; references.md's "eMudhra: fixture URLs live; CVE-2026-111943" is the only other trace. Proposed: a
  regression suite (`EmudhraSuiteTest`) replaying the October 2026 compromise from recorded public data under
  `DEFAULT` and `STRICT`, through every M2 layer that applies: the six "EM DV TLS CA - G3B" leaves already in the CT
  seed corpus (references.md, revision 44), the OneCRL records Mozilla published for the compromise, the intermediates
  collection as recorded on 2026-10-23, and stand-in CAs named like each listed intermediate that sign fixture leaves
  with fixture keys where no real chain exists; no key recovered from the incident is used. What was checked on
  2026-12-06: the live OneCRL collection (`last_modified` 1796064790298) holds 12 records citing Mozilla bug 2083382,
  six by subject and key for "EM DV/OV/EV TLS CA - G3B" and "- G3C", and six by issuer "emSign Root TLS CA - G3" and
  serial; the corpus intermediates (2026-10-23) hold none of those subjects and no certificate issued by "emSign Root
  TLS CA - G3". Open for the maintainer: the six recorded leaves fail the keyability profile (four at TIME, two at
  EXTENSION, references.md revision 44), so decision step 3 stops before the walk and no L1/L2 layer sees them; whether
  OneCRL should still run on such a leaf is followed up in #513, and the suite records the outcome either way.
  - Firefox and upki: no such suite; Firefox's OneCRL tests (`security/manager/ssl/tests/unit/test_blocklist_onecrl.js`)
    are the nearest, not read.
- 2026-12-06 (lead, #507, confirmed by the maintainer 2026-12-06): **OneCRL is applied as Firefox applies it (B125).** Every
  record is enforced, `enabled` and `details` unread; both forms, issuer and serial or subject and SPKI hash, match by
  exact bytes (the raw issuer Name, the serial's content bytes as encoded, the raw subject Name, SHA-256 of the SPKI
  TLV); every certificate on every path is tested, the leaf, every intermediate and the anchor (onecrl.md §2, §4).
  Firefox at `cac25a6`: `RemoteSecuritySettings.sys.mjs:167-235` enforces each record with no `enabled` read (656 of
  the bundled dump's 1,918 records carry `enabled = false`); `NSSCertDBTrustDomain.cpp:1770-1793` and
  `cert_storage/src/lib.rs:405-440` key the lookup on those raw bytes; `GetCertTrust` (`NSSCertDBTrustDomain.cpp:477-517`)
  runs first for every certificate mozilla::pkix builds through (`pkixcheck.cpp:961-967`), the anchor included, for
  TLS server verification only, which is the only verification revokt does. upki v1.0.1 and webpki: no OneCRL (upki
  checks CRLite for the leaf only). Chrome: no OneCRL; its CRLSet tests every certificate, the root included
  (`revocation_checker.cc:340-381` at `87c0b533`).
- 2026-12-06 (maintainer, #507, amending the lead's proposal): **OneCRL reads its records as Firefox does: a record
  that gives no entry is skipped, and `MAX_CHANGESET_RECORDS` does not bound OneCRL (B126).** Each record gives at most
  one entry, by the first form whose two members are non-empty strings, issuer and serial before subject and key; a
  record with neither form, or whose chosen form does not decode (with no fall back to the other), is skipped, as is a
  `pubKeyHash` that is not 32 bytes, which can never match; the count skipped is logged once per generation at `WARN`.
  A record that is not an object with a string `id` still fails the changeset, since §7.1's merge needs the `id`.
  Firefox: `RemoteSecuritySettings.sys.mjs:207-229` takes issuer and serial, else subject and key, else nothing, and
  `cert_storage/src/lib.rs:388-395` skips an entry whose base64 does not decode. The lead had proposed refusing the
  changeset, since the content signature binds no collection id (§7.1) and a sibling collection served as `onecrl`
  then installs as an empty OneCRL; the maintainer chose Firefox's behaviour, and that case is §10 residual 18, which
  Firefox shares. OneCRL has 1,918 records today, over the 1,024 of `MAX_CHANGESET_RECORDS`, which bounds attachment
  fetches; a OneCRL record has none, so its changeset (1.1 MB) is bounded by `MAX_JSON_BYTES` (4 MiB). upki, webpki,
  Chrome: not applicable.
- 2026-12-06 (lead, #507, confirmed by the maintainer 2026-12-06): **OneCRL rides in the seed as `seedFormat` 2, syncs beside
  CRLite in every sync, and has no staleness (B127).** The seed archive gains `onecrl/records.json`, `onecrl/signature`
  and `onecrl/x5u.pem`, verified as a seed and loaded per dataset, a failure of one part leaving the other; a
  `remoteSettings` source syncs `onecrl` with no opt-out, each dataset installing on its own, the sync's outcome the
  first failing dataset's; `ONECRL` ages from the last verified poll and is in neither preset's `requiredDatasets` nor
  staleness map. Firefox bundles `services/settings/dumps/security-state/onecrl.json` and loads it at init
  (`RemoteSecuritySettings.sys.mjs:262-275`), registers the client with no pref to turn it off (lines 257-261; no
  OneCRL pref in `all.js` or `StaticPrefList.yaml`), and enforces OneCRL whatever its age. upki: no OneCRL. Chrome: not
  applicable (no OneCRL). Without a seed a fresh install would accept a listed intermediate until its first sync, and
  a seed-only configuration would never have OneCRL.
- 2026-12-06 (lead, #507, confirmed by the maintainer 2026-12-06): **the bundled denylist is the union of Chromium's and
  webpki's compiled-in SPKI denylists, reproducible from inputs pinned by commit and checksum, and loaded from the
  classpath with no configuration (B128).** It holds SHA-256 hashes of SPKI TLVs: Chromium's `kSPKIBlockList` (109 at
  `87c0b533`, `net/cert/cert_verify_proc_blocklist.inc`, merged into every CRLSet, the built-in one included,
  `crl_set.cc:350-365, 511-518`) and rustls-webpki 0.103.17's `DISTRUSTED_SPKIS` (8, eMudhra's, all also in Chromium's;
  `src/verify_cert.rs:929-939`); neither verifier lets a local anchor exempt them (`cert_verify_proc_builtin.cc:685-697`;
  webpki `src/end_entity.rs:119`), so `DENYLIST` is not exemptable. Firefox has no compiled-in SPKI list: its eMudhra
  keys arrive through OneCRL (6 subject-and-key-hash records in the bundled dump), and NSS's distrust records are left
  to M4, since a third-party root overrides them (`NSSCertDBTrustDomain.cpp:519-547`). upki v1.0.1's webpki
  (0.104.0-alpha.7) has no list. The §7 table said "reproducible from signed public inputs"; neither a Chromium commit
  nor a crates.io package is signed (the index checksum is a hash), so the row now says "pinned by commit and
  checksum", and the artifact records both. Authenticity is the job's GitHub attestation, which revokt does not check
  at run time; the file can only add hits (availability-only). `start()` reads `/revokt/denylist.json` synchronously
  before the flip; an unreadable file is `SEED_UNREADABLE` with `dataset = DENYLIST` and `start()` continues, since
  no preset requires the dataset.
- 2026-12-06 (lead, #507, confirmed by the maintainer 2026-12-06): **L1 is the denylist, L2 OneCRL and the CRLSet, and a path is
  clean only with no hit of any path-level rule (B129).** The rules fire when no aggregated path is clean, and those
  fired are the ones with a hit on `Verdict.path`, the first hit path; cleanliness ignores the policy, whose outcomes
  and exemptions apply to the rules fired. The earlier per-rule wording ("fires only when every found path carries a
  hit") let a chain with a denylist hit on one path and a OneCRL hit on the only other fire nothing. Precedence:
  `REVOKED`, `DENYLIST`, `ONECRL`, `CRLSET`. `ONECRL` stays exemptable per anchor (the §8 row) where Firefox tests
  OneCRL before it trusts a third-party root (`NSSCertDBTrustDomain.cpp:481-533`); the exemption reads the reported
  path's anchor, so with a denylist hit on path 1 and an exempted OneCRL hit on path 2 the chain is rejected (path 1
  is reported), as Firefox, Chrome and webpki would reject it with no exemption at all. Firefox rejects a chain whose
  every path holds a listed certificate (`pkixbuild.cpp:95-123, 205-210`); Chrome discards each failing path
  (BoringSSL `pki/path_builder.cc:1016-1033`); webpki's `CertDistrusted` is non-fatal and moves on (`src/error.rs:363-381`).
- 2026-12-06 (lead, #507, confirmed by the maintainer 2026-12-06): **the re-walk stops at the first clean `ANCHOR` path and
  skips a leaf hit (B130).** It runs when no found path is clean and the hit is not on the leaf; it walks as step 5
  under fresh budgets with the shared memo, yields every sound path in candidate order, and stops at the first clean
  `ANCHOR`-terminal path, at exhaustion, or at a spent budget, which never demotes the first `Found`. A fallback path
  and a `verifiedPath` are evaluated alone. A leaf hit is on every path, so it fires at once, as mozilla::pkix defers
  an end-entity error and returns it once any chain is built (`pkixbuild.cpp:288-303, 354-358`). Stopping at the first
  clean path is what each reference does: mozilla::pkix returns its first valid chain, BoringSSL's builder returns once
  `valid_path_limit` valid paths are found (`pki/path_builder.cc:1023-1029`; the limit Chrome sets was not checked),
  webpki returns its first anchor that verifies (`src/verify_cert.rs:80-100`); none enumerates past it. upki: not applicable (webpki builds its paths).
- 2026-12-06 (lead, #507, confirmed by the maintainer 2026-12-06): **the M2 rules ship `REJECT` at 0.4, and the one-minor rule
  binds from 1.0 (B131).** §8's row said the M2 rows were "not subject to the one-minor rule" while §11 said "new
  `REJECT` rows ship `ALLOW` for one minor", and the golden fixture's diff accepted a new rule only with `ALLOW`. Now:
  `DENYLIST`, `ONECRL` and `CRLSET` enter at 0.4 with `REJECT` in both presets and `flippedIn` null; before 1.0 the diff
  also accepts a new rule with `REJECT`; the one-minor rule binds rules introduced after a major's x.0, from 1.0;
  `RULE_FLIPPED_THIS_MINOR` never fires for them. 0.x carries no compatibility promise (§11), and Firefox and Chrome
  enforce OneCRL and the CRLSet with no observe period; upki has no such rules.

- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **revokt fetches the CRLSet through the GET form of Google's
  update protocol, `update2/crx?response=redirect`, not the component updater's `update2/json` endpoint (B132).** The update
  check names the component (`hfnkpimlhhgieaddgfemjhofmfblmnib`), the live manifest version and the cohort; a `204` is
  "no update" and a `302`'s single `Location`, under `allowedDomains` and the x5u URL grammar, is read as data and
  fetched as the CRX, so no fetch follows a redirect and no XML or response-signature code is added (crlset.md "The update check").
  `HttpFetcher` is GET-only, and the form gives Chrome's version-aware answer without the 9.6 MB download each poll.
  Integrity rests on the CRX3 proofs (B133) and rollback on the `Sequence` floor (B138); a signed update
  response would authenticate the answer, which neither prevents withholding nor matters to integrity once the CRX is
  verified, so its absence leaves one residual (§10: the CRX binds no cohort). Compared (Appendix A, "#508 sources"):
  - Chrome (Chromium `87c0b533`): the component updater checks at `https://update.googleapis.com/service/update2/json`
    with an `http` fallback, "always signed" responses (`component_updater_url_constants.cc` 9-21; the request
    serialisation and the response check were not read), `configurator_impl.cc` 78-90), every 5 h
    (`configurator_impl.cc` 63-65); the CRLSet component does not require network encryption
    (`crl_set_component_installer.cc` 119-121).
  - agl/crlset-tools (`b7a5ed8`): the same GET form without `response=redirect`, reading the XML `codebase`
    (`crlset.go` 57-75, 94-128). Probed 2026-12-06: the redirect form answers `302` with an `https` `Location`
    (`dl.google.com`, `www.google.com` and `edgedl.me.gvt1.com` over 22 checks) and `204` at the current version, while
    the XML form sometimes names an `http` codebase.
  - Firefox (`cac25a6`) and upki v1.0.1: no CRLSet; Firefox's counterpart transport is Remote Settings (§7.1), and
    upki's source files (`upki/src/revocation/{fetch,index,mod}.rs`, `ffi.rs`, `lib.rs`) hold no CRLSet, CRX or
    blocklist code.
- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **CRX3 is verified as Chromium's `crx_file::Verify` with
  `CRX3_WITH_PUBLISHER_PROOF` and the CRLSet key required, with three stricter bounds (B133).** Every proof must
  verify (RSA PKCS #1 v1.5 or ECDSA, both SHA-256, over the CRX3 signed-data prefix), the CRLSet key
  (`75daf8cb…edb84397`) and Google's publisher key (`61f7f2a6…366367cf`) must be among them, the test publisher key is
  never accepted, a `CrOD` differential CRX and a header holding a ZIP end-of-directory token are refused. revokt adds
  a 64 KiB header cap (production: 1,309 bytes), a cap of 8 proofs (production: 3) and requires `crx_id` to be the
  CRLSet key's id, where Chromium needs only some proof whose key's id is the declared one. Both pins are builder
  values, as `MozillaRemoteSettings.pinnedRootSpkiSha256s` is, so a key rotation needs no revokt release. Compared:
  - Chrome: `crx_verifier.cc` 51-54 (publisher hash), 128-155 (header read, tokens, parse), 164-171 (`crx_id`),
    204-248 (each proof's verifier and the required keys), 91-111 (every verifier must finish), 285-305 (magic and
    version); `unpacker.cc` 81-104 passes the policy's key hash as the required key and accepts only `OK_FULL`;
    `update_client.h` 316-318 makes `CRX3_WITH_PUBLISHER_PROOF` the default; `crl_set_component_installer.cc` 35-41
    and 142-144 give the key hash. Verified 2026-12-06 on both cohorts' CRX files: three proofs, all verifying.
  - Firefox and upki: no CRX; Firefox's counterpart is the content signature under a pinned root (§7.1).
- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **the `crl-set` file is parsed as Chromium's
  `CRLSet::Parse`, stricter where Chromium reads a malformed value as absent (B134).** Stricter: no trailing comma in
  the header JSON (Chromium passes `JSON_ALLOW_TRAILING_COMMAS`) and no duplicate key (§7.1's JSON rules); a
  required `NotAfter` that is an integer (Chromium: optional, and truncates a fraction); a `Sequence` from 0 to
  2^31 − 1 (Chromium casts a negative one to `uint32`, which would outrank every real one); a hash list or
  `LimitedSubjects` of another type than array, object or `null` is refused (Chromium's `FindList` and `FindDict` read
  it as absent, which would drop every block); each hash exactly 32 bytes of padded base64; a parent listed twice
  refused (Chromium's map assignment keeps only the last record's serials). The same as Chromium: the header layout,
  `ContentType`, `Version` 0, the record layout and its 2^25 serial bound, `BlockedInterceptionSPKIs` joining the
  blocked SPKIs, unread `DeltaFrom` and `NumParents`, and the serial comparison (a high-bit first byte never listed,
  leading zeros removed). Production on 2026-12-06 passes every stricter clause (no trailing comma, every hash 32
  bytes, unique parents, integer `NotAfter` and `Sequence`). Compared: Chrome `crl_set.cc` 65-89 (`ReadHeader`), 100-157
  (`ReadCRL`, the bound at 121), 163-232 (the hash lists and map), 241-369 (`Parse`; `Sequence` 267-277, `NotAfter`
  272-274, the records 289-326, the lists 328-348), 396-434 (`CheckSerial`); Firefox: OneCRL records are
  issuer/serial and subject/key-hash pairs compared as stored (`cert_storage/src/lib.rs` 405-441), with no CRLSet
  format; upki: none.
- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **an expired CRLSet keeps firing `CRLSET`; its freshness is
  `Freshness.NOT_AFTER`, and no preset requires the dataset (B135).** It corrects the §8 `STALE` row's Chrome cell,
  "drops an expired CRLSet": Chromium keeps the newest parsed CRLSet whatever its `NotAfter`
  (`cert_verifier_service_factory.cc` 404-414 replaces it only by a higher `Sequence`) and still reports its `REVOKED`
  answers once expired; `IsExpired()` only stops the leaf `GOOD` answer (`revocation_checker.cc` 378-396,
  `crl_set.cc` 442-448), which revokt, with no online fallback, has no use for. So `sourceTimestampMillis` is the
  signed `NotAfter` and `ageMillis` the time past it, which an unsigned `204` can never refresh; a consumer's
  `staleness(CRLSET, Staleness.ofMillis(0, null))` makes `DataState.stale` exactly `IsExpired()`. The presets'
  staleness map does not get `CRLSET`, since §4's growability contract keeps a new `Dataset` out of a preset's map
  within a major (the M2 exception covers rules only). This replaces
  §7.2's "CRLSet from its sequence time" (`SEQUENCE_TIME`): the `Sequence` is a counter, not a time, and the file
  carries no other time. `NotAfter` is required (B134) because without it the dataset has no freshness. Neither preset
  requires `CRLSET`, since the source is off by default and Chromium never refuses a connection for want of a CRLSet:
  it verifies with `CRLSet::BuiltinCRLSet()`, `Sequence` 0 and empty but for the compiled-in lists, until the
  component loads (`cert_verify_proc.cc` 833-834, `crl_set.cc` 511-518). A consumer that requires it gets `NO_DATA`
  as for any dataset, and V `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA`, since there is no CRLSet seed. Firefox applies
  OneCRL with no freshness gate (`cert_storage/src/lib.rs` 405-441), while its CRLite gives no answer after 10 days
  without an update (`is_crlite_fresh`, 464-483, read at 557-559); upki has no blocklist (its `missing_data` and
  stale-data rules, §8, are CRLite's).
- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **known-interception SPKIs fire nothing, and Chromium's
  compiled-in lists are not part of `CRLSET` (B136).** `KnownInterceptionSPKIs` are parsed and checked; in Chrome they
  only set `CERT_STATUS_KNOWN_INTERCEPTION_DETECTED`, or `…_BLOCKED` on a chain already revoked, for the interstitial
  (`cert_verify_proc.cc` 498-515); the blocking ones arrive as `BlockedInterceptionSPKIs`, which join the blocked SPKIs
  (`crl_set.cc` 340-348), as revokt does. `kSPKIBlockList` and `kKnownInterceptionList`
  (`cert_verify_proc_blocklist.inc`, appended by `Parse` at `crl_set.cc` 350-360) ship in Chrome's binary, not in the
  signed component, so `CRLSET` carries only what Google signs; `kSPKIBlockList` is in the bundled denylist
  instead (onecrl.md §3, B128), and `kKnownInterceptionList`, informational in Chrome, is in neither. Firefox's counterpart to a compiled-in block is its built-in OneCRL dump, and upki has none.
- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **the cohort is a required choice, `FULL` or
  `ANDROID_LOW_MEMORY`, in the channel's place, with a new 32 MiB `MAX_CRX_BYTES` (B137).** Probed 2026-12-06: with
  `tag=force_full` the update server answers the "Auto full" cohort (9,632,848 bytes), without it "Auto
  androidlowmem" (38,525 bytes), both `Sequence` 10968 with the same blocked SPKIs and different serials; agl/crlset-tools
  documents the tag (`crlset.go` 59-67). Which cohort a given Chrome receives is decided by the server and was not
  checked. Like the CRLite channel, the cohort names the store's keys (`crlset/<cohort>/`), so a change starts afresh
  rather than flooring one cohort on the other's `Sequence`. `MAX_FILTER_BYTES` (16 MiB) would leave the full CRX
  under two doublings of headroom, so the CRX gets its own cap, raised like the others. Firefox's counterpart is the
  CRLite channel (§7.2); upki has none.
- 2026-12-06 (lead, #508, confirmed by the maintainer 2026-12-06): **the `Sequence` is the CRLSet's watermark, the verified CRX
  is its generation file, and four `SyncFailure` codes join (B138).** A verified CRLSet installs above the floor (the
  higher of the watermark and the live `Sequence`), is `UNCHANGED` at the live one and `ROLLBACK_REFUSED` below, as
  Chromium applies only a higher `Sequence` (`cert_verifier_service_factory.cc` 404-414); with no generation loaded it
  installs, as §7.1 states for Remote Settings, Firefox's rule there. The stored CRX is verified again at every load,
  where Chrome reads the unpacked `crl-set` file back without re-verifying (`crl_set_component_installer.cc` 43-52), so
  everything revokt stores for the dataset stays signed. `UPDATE_CHECK`, `CRX_FETCH`, `CRX_INVALID` and
  `CRLSET_MALFORMED` say where a sync stopped, as the other codes do. upki: none.

- 2026-12-06 (maintainer, #513): **from M2 a leaf outside the keyability profile is walked, so the L1/L2 layers test
  its paths; only its CRLite query is skipped (B139).** Found by #506 (B124): two of the "EM DV TLS CA - G3B" leaves in
  the CT seed corpus are strict DER but fail K8: `2c8fa089…` carries nameConstraints, and `b6d56ade…`'s
  subjectAltName holds only a URI. Both are signed by G3B's key. They were `PARSE_FAILED(PRODUCER_UNKEYABLE)` at
  decision step 3, which stopped before the walk, so the denylist and OneCRL never saw G3B, and `DEFAULT` allowed them.
  G3B's SPKI (`ebed6475…5b5105`) is in `kSPKIBlockList` and so in the bundled denylist (B128), and it is in Firefox's
  bundled OneCRL by subject and key hash.
  - Decided: a strict-DER leaf the parser reads but `producerKeyable` rejects goes on through decision steps 4 to 6, as
    any leaf does: the platform chain, the walk and the fallback. L1 and L2 test every path found (onecrl.md §4), and
    no key is queried for that leaf. The status follows the walk:
    - where any leaf's status would be `FOUND` or `NO_ISSUER`, it is `PARSE_FAILED(PRODUCER_UNKEYABLE)`, which comes
      before `NO_ISSUER`, so `DEFAULT` still allows a gap leaf with no hit and `STRICT` still rejects it, with no
      exemption;
    - where it would be `PATH_BUDGET_EXCEEDED` (the step-3 presented cut, a walk `Budget`, `FALLBACK_LIMIT`) or
      `NOT_DER` (step 6), it is that, as for any leaf.
    - Why the budget rejects: goal 3's exception holds whatever the leaf's keyability. Only a chain carrying more junk
      than an honest chain reaches it, and under an unkeyable leaf such a chain is the one way to hide a listed
      intermediate from L1/L2.
    - An L1/L2 hit fires its evidence rule, which comes before `PARSE_FAILED`, so both leaves are `Rejected(DENYLIST)`
      in both presets.
  - Not a reversal of §10 item 8's declined alternative (core-rationale residual 8). Keyability is still decided at
    parse, `PARSE_FAILED` stays non-exemptable, and no query means no `NOT_ENROLLED`. Before M2 nothing reads the
    paths, so M1 stops at step 3 as before.
  - Not changed: a leaf that is not strict DER, does not parse or is oversize is not walked. The four year-0000/0001
    and two 1950 leaves are `NOT_DER` and reject in both presets (B91 and its 2026-12-06 correction). They report
    `NOT_DER`, not the evidence rule, and `rule(NOT_DER, ALLOW)` passes them unchecked by L1/L2. DIVERGENCES L6
    records this.
  - Firefox (`cac25a6`): `CheckIssuerIndependentProperties` calls `GetCertTrust`, then `ParseValidity`
    (`pkixcheck.cpp:961-976`), and `TimeChoice` rejects a year before 1970 (`pkixder.cpp:463-465`). An end-entity
    error is deferred while issuers are tried (`pkixbuild.cpp:291-303, 344-357`). Each G3B candidate fails OneCRL in
    `GetCertTrust` (`NSSCertDBTrustDomain.cpp:476-513`), so the result is `ERROR_REVOKED_CERTIFICATE` for all eight
    leaves: OneCRL reaches the intermediate whatever is wrong with the leaf.
  - Chrome (`87c0b533`, BoringSSL `3ee9d4fa`): the times parse with no year floor (`pki/parse_values.cc:82-135,
    327-370`), and a URI SAN and a leaf's nameConstraints parse too (`pki/parsed_certificate.cc:185-213`).
    `CheckChainRevocationUsingCRLSet` tests every path certificate's SPKI against a CRLSet carrying `kSPKIBlockList`
    (`cert_verify_proc_builtin.cc:685-697`, `revocation_checker.cc:340-381`), so all eight fail on the blocklist.
  - webpki 0.103.17: the leaf's validity is read before any issuer (`src/verify_cert.rs:66-75, 391-392`; `time.rs:141-145`),
    so the six time-bad leaves fail `BadDerTime`. The two K8 leaves reach G3B and fail `CertDistrusted`
    (`verify_cert.rs:66-71, 929-939`). upki v1.0.1 (webpki 0.104.0-alpha.7) has the same time floor and no distrust
    list, and its CRLite is leaf-only, so it would accept the K8 leaves under an anchor that reaches G3B.
  - Declined:
    - testing every presented certificate when step 3 stops, with no path: stricter than every reference, which fail
      only on certificates of a built path, and it breaks B129's clean-path aggregation;
    - `PARSE_FAILED` rejecting in `DEFAULT` for public anchors: it breaks goal 3 and ADR-0001 and rejects gap shapes
      Firefox and Chrome accept;
    - widening K6 or K8: the year-0 shape is `NOT_DER` anyway, and a wrong widening is a false-`REVOKED` P0 (#57);
    - walking a `NOT_DER` leaf as well: it changes no preset outcome.
  - Platforms: no anchor in the matrix JDKs' cacerts reaches G3B, and OpenJDK master blocks both G3B certificates
    (`blocked.certs.pem`, `22bc7357`, 2026-10-21). AOSP's store has "AAA Certificate Services", G3B's cross-signer.
    Conscrypt blocks G3B's SPKI from Copybara `c549700e` (2026-11-03,
    `constants/src/gen/java/cert_verify_proc_blocklist.inc:427`, `TrustManagerImpl.java:729-731, 777-779`). A device
    with an older Conscrypt is where `DEFAULT` decided these leaves. On that device's plain delegate, an omitted G3B
    still gives `NO_ISSUER(PLATFORM_ONLY)`, which L1/L2 never see; that is #518.

- 2026-12-06 (lead, #520, confirmed by the maintainer 2026-12-30): **the weekly job publishes one seed archive per channel, in
  the newest `seedFormat` both its commit and the oldest supported minor read (B146).** seed-archive.md said `seedFormat`
  must be 1, listed five fixed entries and capped the central directory at 5 + `MAX_CHANGESET_RECORDS` entries, while
  onecrl.md added three entries for `seedFormat` 2; and it said the job "publishes every `seedFormat` the oldest
  supported minor lists" under one resource name, `/revokt/seed-<channel>.zip`, which a 0.3 loader could not read in
  `seedFormat` 2, so the oldest-minor smoke load would fail every run. Now: the loader reads 1 and 2, the fixed entries
  are those of the format `seed.json` names, the central directory holds at most 8 + `MAX_CHANGESET_RECORDS` entries,
  and the job writes `seedFormat` 1 while `revokt.oldestSupportedVersion` is below 0.4.0 and `seedFormat` 2 from then on
  or while no minor is released. One archive name keeps `SeedSource.bundled()` and the data artifact as they are; a
  consumer on 0.4 bundling a seed while 0.3 is still supported gets no OneCRL seed and has OneCRL from its first sync,
  as before #507. Declined: two archives per jar (one per format), which doubles every jar for a transition the
  project, with no release yet, may never have. Chrome serves one `crl-set` `Version` 0 to every client
  (`crl_set.cc`, B134), and Firefox packages its dumps inside each build (`services/settings/dumps/`), so no dump
  crosses versions. upki: not applicable (no bundled data).
- 2026-12-06 (lead, #520): **B131 holds for every rule introduced before 1.0, so `ISSUER_UNKNOWN_TO_MOZILLA` enters at
  0.4 with `REJECT` in `STRICT` (B147).** onecrl.md §5 and the §4 growability text named only `DENYLIST`, `ONECRL` and
  `CRLSET` as exceptions to the one-minor rule, and build-logic's M2 transition set lists those three, while the §8 row
  has `ISSUER_UNKNOWN_TO_MOZILLA` rejecting in `STRICT` from 0.4. Now both texts say that before 1.0 any new rule may
  enter with `REJECT` and `flippedIn` null, and the build's check (#521) follows that rule rather than a list. As B131:
  0.x carries no compatibility promise, and Firefox and Chrome have no observe period for a new check; upki has no such
  rule.
- 2026-12-06 (lead, #520, confirmed by the maintainer 2026-12-30): **the intermediates bundle and the CRX archive are read
  under "The zip the loader reads"; the bundle's central directory may take 128 bytes per allowed entry (B148).**
  Mozilla's `security-state--intermediates.zip` of 2026-12-06 passes every clause (3,702 entries, a 322,074-byte
  central directory, every entry deflated with flags 0, no comment or zip64), and its 1,851 record entries match the
  live records' signed size and SHA-256 (references.md, "#520 sources"); so does each production CRLSet archive.
  Two gaps closed:
  - The bundle's entry cap, 2 × `MAX_PRELOAD_RECORDS` + 1, needs about 1.4 MB of central directory at Mozilla's 87
    bytes per entry, over the 1 MiB the seed rules allow, so past about 6,000 records every install would have fetched
    each attachment on its own. The bundle now takes up to 128 bytes per entry allowed, 2,097,280 bytes at the default
    cap and growing with `maxPreloadRecords`.
  - crlset.md did not say how the CRX's zip is read. It now takes the same rules, offsets counted from the archive's
    first byte (as both production files have them), with no entry cap beyond the 1 MiB central directory.

  For both, every clause binds every central-directory entry and the inflation clause only the entries read, so an
  unread `LICENSE` or `.meta.json` is checked structurally and never inflated. Firefox reads the bundle with
  `nsIZipReader`, which has none of these rules, and skips an entry that fails (`Attachments.sys.mjs:222-282`);
  Chromium unzips the verified CRX with minizip (`unpacker.cc:106-123`), whose rules were not read. revokt's rules are
  stricter, and a bundle that fails them costs only per-record fetches; a CRX that fails is `CRLSET_MALFORMED`. upki:
  no counterpart.
- 2026-12-06 (lead, #520, confirmed by the maintainer 2026-12-30): **the walker fuzzer models the preload and the re-walk from
  0.4 (B149).** §4 said "the §9.1 properties cover the re-walk from 0.4", but P1 and P2 knew no `PRELOAD` terminal and
  no property covered the re-walk. Declined: running the fuzzer with an empty preload in M2, which leaves B123's
  candidate order and the re-walk to fixtures alone, while they are the parts of the walker M2 changes. Added: the world
  mutation `Preload(child, retired)` (attacker mutations never touch the preload, which Mozilla signs); a reference that
  takes preload candidates and gives `refPreloadKeys`; a `listed` OneCRL stub; P1 and P2 for `PRELOAD` terminals and
  re-walk paths; P3 with `ONECRL` and the re-walk's budget as a limit, lifted under an anchor-certified `Recover`
  (§10 residual 15); P5 for the re-walk's budgets; P8 for `Preload`; and P9, the re-walk's completeness against the
  reference's clean paths. S7 and S8 still take the #134-style adversarial review of a walker change. Firefox, Chrome
  and webpki: their fuzzers were not compared.
- 2026-12-06 (lead, #520, confirmed by the maintainer 2026-12-30): **the re-walk yields every `PRELOAD` path it completes, stops
  at the first clean `PRELOAD` path when no `ANCHOR` path exists, and `pathsFound` counts distinct paths (B150).** The
  first walk keeps only the first `PRELOAD` path because it reports one (B123); the re-walk, which yields "every sound
  path ... none skipped" (B130), now says that includes every `PRELOAD` path, each tested, counted and keyed, which only
  matters when no `ANCHOR` path exists, since the aggregation otherwise leaves them out (§4 step 8). A first walk that
  reports a `PRELOAD` path explored every candidate without reaching an anchor, so its re-walk stops at the first clean
  `PRELOAD` path, as it stops at the first clean `ANCHOR` one otherwise; running on would only add L3 keys of paths the
  verdict does not report. `pathsFound` was "first walk plus completed re-walk paths", which counts the first walk's
  path twice where fixture (pl2) expects 2; it is now the number of distinct paths by their certificates' DER, and
  `issuerSpkiSha256s` holds each key once, as step 7 queries each distinct key once. Firefox has no `PRELOAD` terminal
  (a path ending at a preloaded intermediate is `ERROR_UNKNOWN_ISSUER`, B123); mozilla::pkix, BoringSSL and webpki each
  stop at their first valid path (B130). upki: not applicable.
- 2026-12-06 (lead, #520, confirmed by the maintainer 2026-12-30): **a seed's `ONECRL` generation is `LAST_VERIFIED_POLL`, aged
  from its signed `<ts>` until a sync verifies (B151).** onecrl.md gave `ONECRL` only `LAST_VERIFIED_POLL`, store.md
  allowed `seedFormat` only beside `SEED_SIGNED_TIME`, and §7.2 said seeds age from their signed timestamp. A seed load
  is no poll, so its install writes `datasetVerifiedPollAtMillis` as the seed's signed OneCRL `<ts>`, and the first sync
  that verifies the `onecrl` changeset, an `UNCHANGED` included, writes the local time. Declined: `SEED_SIGNED_TIME` for
  the seed's generation, which would keep its age at the seed's `<ts>` through every `UNCHANGED`; OneCRL changes
  rarely, so a consumer who adds `ONECRL` to the staleness map would see `STALE` while every poll verifies the data is
  current. Also declined: the load time, which would show a year-old seed as fresh. The generation file keeps
  `seedFormat` 2 beside `LAST_VERIFIED_POLL`, and `generationId` is `"<ts>"` for every OneCRL generation, as for
  intermediates. Firefox has no OneCRL freshness (`cert_storage/src/lib.rs:405-441`) and takes its dump's timestamp as
  its local one after import (§7.1). Chrome and upki: not applicable.
- 2026-12-06 (lead, #520, confirmed by the maintainer 2026-12-30): **`seedFormat` 2 jars are attested under seed predicate
  version 2, and the denylist under its own predicate, version 1 (B152).** The job refuses a OneCRL `<ts>` older than the
  previous release's (onecrl.md §2), which needs that `<ts>` attested as §7.2 attests the CRLite one, and seed-v1.md
  says a change a reader would notice is version 2. `docs/attestation/seed-v2.md` is version 1 plus
  `onecrl.recordsLastModified` and its checks; a `seedFormat` 1 jar stays under version 1, and a previous release under
  version 1 sets no OneCRL floor. onecrl.md §3 said the denylist is attested but named no predicate;
  `docs/attestation/denylist-v1.md` records the version, format, file hash, the inputs and the entry count, and fails
  rather than attest a file the loader would refuse. No reference attests its data this way: Firefox ships signed
  dumps inside its build, Chromium compiles its blocklist in, and upki has no bundled data.
- 2026-12-06 (lead, #528, confirmed by the maintainer 2026-12-30): **the `PRELOAD` path kept is the first recorded, recorded when
  its search ends, so of nested preload certificates the path to the one nearest the root is kept; a preload candidate
  is one with a preload certificate's bytes, wherever it is yielded (B143).** intermediates.md said "only the first in
  exploration order", which for leaf → I → I2 with both preloaded and no anchor reads either way: leaf → I (I is
  explored first) or leaf → I → I2 (I2's search ends first, and B123 records a path "when no anchor is found through
  it"). The leaf-issuer key is I's in both; the reported path, and so what the L1/L2 layer tests on it (onecrl.md §4),
  differs. Nested preload certificates are the usual shape: in the corpus chain letsencrypt.org → YE2 → ISRG Root X2
  (cross-signed by X1), with both intermediates preloaded and no ISRG root in the snapshot, the longer path holds the
  shorter as a prefix, so a OneCRL-listed cross-certificate above YE2 is tested on the reported path without a re-walk.
  A presented certificate whose bytes are a preload certificate's (yielded at its presented position, §5.1 deferral
  rule) ends a `PRELOAD` path as the preload copy would: the §5.1 invariant names a candidate "found in Mozilla's signed
  preload by Mozilla's bytes", and equal bytes are the same certificate. intermediates.md and test-plan.md (au) now
  state it.
  - Firefox: a path ending at a preloaded intermediate is no path (`ERROR_UNKNOWN_ISSUER`, B123), so it has no rule to
    follow; its `BuildForward` is a depth-first search like revokt's.
  - webpki and upki: no preload (B123).
  - Declined: keeping the path to the first explored preload candidate (leaf → I above), which tests fewer
    certificates of the chain the platform accepted.
- 2026-12-06 (lead, #528, confirmed by the maintainer 2026-12-30): **a `PRELOAD` path through a presented certificate that is not
  strict DER makes the decision `NOT_DER`, as an `ANCHOR` path through it does (B144).** Found by #537's review: when
  the strict walk finds no path, decision step 6's second walk, which does not skip such certificates, can find one that
  ends at a preload certificate. Step 6 said "no strict-DER path, but one through a certificate that is not → `NOT_DER`"
  without saying whether a `PRELOAD` path counts. It counts: finding a path through a certificate that is not strict DER
  is not finding none, and §9.2's rule is about the certificate, not where the path ends. With an empty preload the same
  chain is `NO_ISSUER` (allowed by `DEFAULT`); with the preload it is `NOT_DER` (rejected), so the preload can turn an
  allow into a reject, never the other way. §5.1 step 6, intermediates.md "The walk" and fixture (au) state it.
  - Firefox (`cac25a6`): `BackCert::Init` rejects a certificate that is not DER before it is a candidate
    (`pkixbuild.cpp` 141-146), so such a chain has no path and fails; revokt reports why, as for an `ANCHOR` path.
  - webpki: `Cert::from_der` fails it before the name test (`verify_cert.rs` 112-113), the same.
  - Declined: counting only `ANCHOR` paths in the second walk, which keeps the M1 verdict but reports a chain that has a
    path through a malformed certificate as having none.
- 2026-12-06 (lead, #522, confirmed by the maintainer 2026-12-30): **the source's one backoff and `consecutiveFailures` live in
  every dataset's `updater.json` and are read as the latest and the highest (B156).** §7.1 "Datasets in one sync" gives
  the source one backoff and one failure count, while store.md keeps them in each dataset's per-source entry. A sync
  computes them once from its outcome (the first `FAILED` dataset's code, else the first `SKIPPED` one's; a dataset
  whose `updater.json` read threw counts for nothing, as a lone one writes nothing; a sync whose outcome is `SKIPPED`
  with `ROLLBACK_REFUSED` keeps the count even when another dataset installed, which fails closed against §7.1's "every
  successful poll resets it") and writes the same values into every
  dataset's file; an install still writes its own file at the flip and the loop writes it again only when the source's
  fields differ. The next sync reads the latest `backoffUntilMillis` and the highest count of all the files, so a file a
  crash left behind never shortens a backoff or forgives a failure (fail closed). Declined: one file for the source
  (CRLite's), which would make the other datasets' files depend on it and change the layout. A generation file of a
  dataset with no channel omits `channel`, its segment being `all`. Firefox keeps one server backoff for the whole poll
  (the `services.settings.server.backoff` pref, `remote-settings.sys.mjs`), and every collection syncs in that poll.
  upki and Chrome: not applicable (one dataset).
- 2026-12-06 (lead, #522, confirmed by the maintainer 2026-12-30): **the start task serves each Remote Settings dataset other
  than CRLite from its own pointer, and a read of it that throws holds back that dataset alone (B157).** One generic
  chain runs for every such dataset (the pointer's `live`, then its `previous`), with the dataset's Load steps as its
  handler's callbacks: step 2's record checks on the layout, steps 3 and 4 (building the in-memory set) on the handler,
  so #523 and #529 share it. Each failed candidate counts a store failure. A store read that throws leaves that dataset
  unresolved: every sync re-reads it first and, while it stays unresolved, the dataset is `FAILED` with `STORE_FAILED`,
  fetches and writes nothing and leaves the source's count to the others, while the other datasets sync (§7.1: one
  dataset's failure never stops another's). A `LAST_VERIFIED_POLL` generation served at start ages from
  `datasetVerifiedPollAtMillis`, or from its signed `<ts>` when that is absent, so a lost poll time never makes data look
  fresher (B151); a generation served from `previous` ages from its own signed `<ts>`, since the last verified poll
  verified the `live`. A non-fatal throw of a handler's Load callback is a failed load, falling to the next candidate,
  never an unresolved read. Every dataset's read, CRLite's included, is unresolved until its store step has run, so a
  sync that comes first, or follows a fatal error in that step, re-reads before it decides. The due-time gate reads
  every dataset's success (`s` the earliest) and keeps every trigger due while any dataset's step served no `live` or
  stays unresolved (§5.1). Declined: stopping the whole sync, as CRLite's unresolved read does, which would let one dataset's
  fault stop the others' installs. Firefox loads each collection's local data on its own when its client first syncs
  (`RemoteSettingsClient.sys.mjs`), and a local read that throws fails that collection's sync only. upki and Chrome:
  not applicable.
- 2026-12-06 (lead, #531, confirmed by the maintainer 2026-12-30): **a `crl-set` hash's base64 must leave the last character's
  unused bits zero (B158).** crlset.md asks for "RFC 4648 base64 with padding of exactly 32 bytes"; 32 bytes take 43
  characters and one `=`, the last character carrying four bits of data and two unused. RFC 4648 §3.5 has encoders zero
  them and lets a decoder refuse them when they are not. revokt refuses them, so each hash has one spelling and two
  `LimitedSubjects` keys can never decode to the same subject (Chromium would keep one of them). Chromium's
  `base::Base64Decode` (`third_party/modp_b64/modp_b64.cc` at #508's pin) ignores them, so a file that set them would
  parse there and be `CRLSET_MALFORMED` here; Google's encoder zeroes them, and the low-memory production CRX of
  `Sequence` 10970 (SHA-256 `9ffa6ce4…b41e377`, references.md "#520 sources") verifies, reads and parses under #531's
  code, its 186 blocked and 9 interception hashes included. Firefox and upki have no CRLSet reader.
- 2026-12-07 (lead, #525, confirmed by the maintainer 2026-12-30): **the denylist loader reads `/revokt/denylist.json` as an
  object of exactly its four members, in any order and with any whitespace (B162).** onecrl.md §3 has the job write
  compact JSON with `denylistFormat`, `date`, `inputs` and `spkiSha256` in that order, and the loader ignore a file
  "that is not that JSON", naming the format, date and entry clauses. The loader refuses a file with a member missing
  or another member (as it refuses a duplicate one, under spec §7.1's parser), so an unknown file is never taken for a
  denylist; it does not check member order or whitespace, which the engine's parser does not keep and which change no
  entry, nor what `inputs` holds. A well-formed `spkiSha256` with no entries loads (a generation that hits nothing).
  A stricter byte-for-byte check would lose the whole denylist over a reformatting, and the denylist only adds hits.
  No reference reads such a file: Chromium compiles `kSPKIBlockList` in and webpki compiles `DISTRUSTED_SPKIS` in;
  Chromium's CRLSet header, the nearest JSON it reads, is a parsed dictionary whose unknown keys it ignores
  (`net/cert/crl_set.cc`). Firefox and upki have no bundled SPKI denylist file.
- 2026-12-07 (lead, #526, confirmed by the maintainer 2026-12-30): **the path cache keeps bounded exact L1/L2 keys of the
  step-4 and validated fallback paths (B163).** The platform or PKIX fallback builder may complete a path with
  certificates absent from the presented chain and revokt's anchor snapshot (PKIX fallback contract, §5.1).
  Holding the actual path's detached DER and SPKI hashes, exact issuer and subject Name TLVs and serial INTEGER
  content, in order with unreadable positions retained as gaps, permits a cache hit to test each current generation
  without another platform or fallback call or retaining full DER or a parse. The fallback path is retained even
  when the walk spent its budget. Above `MAX_DEPTH + 1`
  positions or `MAX_PRESENTED_BYTES` total key bytes, only path-cache insertion is skipped, not the live evaluation
  or its verdict-cache rules; no keys are truncated. The live presented-chain exemption contract stays unchanged.
  Firefox `GetRevocationState` requires exact Name and serial bytes and the SPKI hash (`cert_storage/src/lib.rs:405-440`),
  so a hash-only Name comparison is declined. upki's single `VerifiedPath` and our walker use a bounded path; the
  Conscrypt reference has no validated-path cache. The detached-key cache strategy and its retention bound are revokt's,
  not a reference verifier's. An incomplete L1/L2 check reports `ENGINE_ERROR` without erasing independent hits (§5.5).
  *Amended 2026-12-09 by B164, below: with no path cache, nothing outlives the evaluation, so the detached keys,
  their insertion bounds and the retest on a cache hit are dropped. What stands: step 8 tests the paths that
  evaluation found, platform and fallback certificates that were neither presented nor anchors included, from
  that evaluation's own parse, by exact Name and serial bytes and the SPKI hash; an incomplete check reports
  `ENGINE_ERROR` without erasing independent hits.*

- 2026-12-09 (maintainer, B164): **Remove the path and verdict caches entirely.** Supersedes B98; the
  unmerged cache-specific part of B163 is not applicable. For certificate-verification calls, not TLS session reuse,
  the reference designs do not retain revokt-style completed paths or verdicts: see the prior B98/#423 review of
  Firefox (mozilla::pkix `pkixbuild.cpp`), `references.md`'s Conscrypt `TrustManagerImpl` entry and revision 57
  issuer/path comparison, and the #545 review of rustls-webpki 0.103.17 (`end_entity.rs`, lines 103–120;
  `verify_cert.rs`, lines 45–55) and rustls-upki `9821cce` (`rustls-upki/src/lib.rs`, lines 90–134).
  Firefox and Conscrypt were not re-read in that follow-up review. Evaluate every eligible call freshly against one
  generation, policy and anchor snapshot, retaining only the existing VERIFIED-only cross-call signature memo,
  independent acceptance memo and unrelated anchor/seed/engine caches. Emit and count every eligible trust-manager
  and `Revokt.evaluate` evaluation (not `Evaluator.evaluate`), report ordinary timing, and run exemptions and shadow
  policy as prescribed on each evaluation. Remove cache sizes, hit counters, hit detail,
  TTLs, keys and storage; preserve public generation and enforced policy epochs. §2 goal 5 is warm evaluation
  with the signature memo populated (p95 < 1 ms): #493 measured 37–163 µs warm uncached versus 3.5–7.2 µs cached
  on the JVM; physical Android remains unmeasured. Declined: keeping the path or verdict cache as an optional
  optimisation; it adds state and invalidation rules absent from the reference implementations.
- 2026-12-09 (maintainer, B165): **the DER allocation budget is 2·len + 64 KiB and each input is measured on its
  second decode on the same thread.** The JSON budget of revision 48 sets the constant-term precedent: the measured
  steady-state worst excess over 2·len was 14,654 B across 1,872 inputs, while first decodes allocated up to about
  300 KB in class loading. The fixed warm-up cannot cover all error paths; the first decode absorbs their one-off
  class loading and JIT, and the parser keeps no state across calls. The coordinator's filter reading is to measure
  `ClubcardFilters.decode` directly on the in-memory bytes: the fresh input copy in `prepare` is the "one body" of
  store.md's install-time peak rule, not decoder allocation. webpki and mozilla::pkix parse zero-copy and have no
  allocation budget. Declined: 2·len + 16 KiB (too tight), a fixed warm-up over DER error inputs (brittle).
- 2026-12-10 (maintainer, #526, PR #543 review must-fix 1): **`ONECRL` is exemptable by any predicate passed to an
  explicit `exempt()`; `exemptAnchors` never covers it (B166).** `anchorIn` on the reported path's anchor is the
  enterprise-CA example, not a limit, so the code stays as it is and onecrl.md §4 and the §8 table say so. `DENYLIST`
  and `CRLSET` stay not exemptable. Declined: accepting only anchor-dependent exemptions for `ONECRL`, which would
  restrict the general `Exemption` API for one rule. Firefox has no OneCRL exemption, and Chrome and webpki apply their
  denylists whatever the anchor (onecrl.md §4); revokt's explicit exemption is its own.
- 2026-12-10 (maintainer, #518): **an omitted listed intermediate on the Android plain delegate is a documented
  residual, with no new mechanism (B167).** `verifiedChain` returns null and L1/L2 test only found paths; the preload
  collection as recorded on 2026-10-23 holds none of the OneCRL-listed eMudhra intermediates (B124). Android's
  platform trust may accept a chain through eMudhra's "EM DV TLS CA - G3B", cross-signed by the AOSP
  root "AAA Certificate Services", on Conscrypt predating the 2026-11-03 blocklist import (`c549700e`;
  `TrustManagerImpl.java:729-731, 777-779` at `dbd45d1b`). With the intermediate omitted, if the fallback does not
  complete a path and the decision ends `NO_ISSUER(PLATFORM_ONLY)` with no usable path, the `NO_ISSUER` rule allows
  in `DEFAULT` and rejects in `STRICT` for a keyable leaf; updated Conscrypt rejects G3B itself. §10 residual 19
  records it, and §8's enterprise `NO_ISSUER` exemption is unchanged.
  - This qualifies B139's "one way" rationale without changing its budget rule.
  - Firefox builds its own path; if no intermediate is found it returns `ERROR_UNKNOWN_ISSUER`, otherwise
    `GetCertTrust` rejects the listed intermediate on OneCRL. webpki has only the presented intermediates and returns
    `UnknownIssuer` for the missing-issuer case.
  - Chrome completes its own path and applies CRLSet and `kSPKIBlockList` on every path
    (`cert_verify_proc_builtin.cc:685-697` at `87c0b533`); its source of the missing intermediate was not checked.
  - Declined: giving the walker the bundled denylist's certificates as last-resort candidates after the preload,
    which would need a format carrying certificates and break onecrl.md §3's guarantee that the denylist takes no
    part in path building, so the worst a forged denylist does is reject chains. Also declined: matching the leaf's
    issuer Name against OneCRL subject records, which would falsely hit a re-keyed CA keeping its name, the usual
    outcome after an incident.
- 2026-12-10 (lead, #532, confirmed by the maintainer 2026-12-30, B168): **the CRLSet source syncs after Remote Settings in each
  sync step, with its own backoff and failure count, and the step merges the two results.** Remote Settings (or, with
  no Remote Settings source, `sync()`'s seed re-check) runs first, then the CRLSet. Each source keeps its
  `backoffUntilMillis` and `consecutiveFailures` in its own `updater.json` entry, keyed by its `sourceId`, and a source
  under its own backoff is `SKIPPED` with `BACKOFF` alone. The step's `SyncResult` follows §7.1's dataset merge in that
  order (first `FAILED`, else first `SKIPPED`, else `INSTALLED` when either installed, else `UNCHANGED`; `installed`
  holds both). The next sync is the earlier of the two sources' §5.1 times; the due-time gate adds the CRLSet's
  `datasetLastSuccessAtMillis`; `signedSourceFailing` stays the Remote Settings source's. A CRLSet with no Remote
  Settings source polls alone. Chromium's component updater checks every registered component, the CRLSet among them,
  in one batched update check on one timer (`Configurator::NextCheckDelay`, 5 h in Chrome), each component installing
  or failing on its own; Firefox polls every Remote Settings collection in one `monitor/changes` poll; upki has no
  CRLSet. Declined: a separate timer per source, which would add a second schedule to the loader for no protection a
  per-source backoff does not give. *Amended (lead, #557 review, confirmed by the maintainer 2026-12-30):* the merged result keeps
  the selected result's fields (`FAILED`, `SKIPPED` or `INSTALLED`), a null `httpStatus` included, and only an all-`UNCHANGED`
  step takes the last response's status; a `close()` that cancels the loader (its lifecycle signal, which an inline I/O
  executor cannot lose as it loses the interrupt) after the first source starts no CRLSet request, and a CRLSet install
  cancelled before its commit point ends there with nothing more written, a staged CRX kept for the next install or
  prune (the commit point is the last successful check of the signal, immediately before the publish: an install, like
  a request or a staging write, admitted before the signal may finish after it);
  the gate and its unresolved-read hold read only the sources that sync (a channel alone makes CRLite no participant);
  and the CRLSet's unresolved store re-reads back off on their own count, 15 min doubling to 6 h (§5.1), a fatal one
  rethrown by the loader.
- 2026-12-10 (maintainer, #529, B169): **a persisted verified poll belongs to the generation it verified, with no new
  `updater.json` member.** A load uses `datasetVerifiedPollAtMillis` as the age of the pointer's `live` only while the
  source's `lastVerifiedLastModified` equals that generation's signed `<ts>`; otherwise the generation ages from its
  signed `<ts>`, the existing conservative fallback. An `UNCHANGED` writes the poll time only when the served generation
  is the one `current` names as `live`; one served in its place restarts its age in memory only. This fixes two cases
  from the PR #553 review: an install whose flip landed and whose `updater.json` write did not, which read the previous
  generation's poll time, and an `UNCHANGED` of a fallback beside a newer `live`, whose poll time was later read for
  the newer generation. *Amended (lead, 2026-12-10, confirmed by the maintainer 2026-12-30; PR #553 follow-up review):* the poll time is dataset-wide and the cursor
  per-source, so the cursor alone does not prove ownership across a source change or a cursor written without a fresh
  poll. Every verified poll of a `LAST_VERIFIED_POLL` dataset therefore stamps the writing source's
  `lastVerifiedAtMillis` with the poll time in the same write, and a load also requires the configured source's
  `lastVerifiedAtMillis` to equal `datasetVerifiedPollAtMillis`; any other state ages from the signed `<ts>`. The rule is
  in the shared dataset sync, so it covers `ONECRL` too. Firefox stores a collection's
  last-check time in its local database in the same transaction as the records, so the association is implicit there;
  upki has no poll-time freshness. Declined: a new advisory member holding the polled `<ts>` (option A), a persisted
  format change for the same effect.
- 2026-12-10 (lead, #527, confirmed by the maintainer 2026-12-30): **an `Evaluator.evaluate` `verifiedPath` whose leaf is
  outside the keyability profile keeps its path for the L1/L2 layer, and the re-walk yields a `PRELOAD` path only to
  a preload certificate through which it yielded nothing (B170).** §5.1 step 3 [M2] (B139) walks such a leaf through
  decision steps 4 to 6 so that L1/L2 test its paths, but names no rule for the caller's verified path, which had
  stopped at step 3 with no path. That path is now handled as step 4's platform path is: status
  `PARSE_FAILED(PRODUCER_UNKEYABLE)` with its `keyabilityClause`, the path and its anchor reported, no key queried, and
  no re-walk (onecrl.md §4: a verified path is evaluated alone). Testing more certificates can only add rejections, the
  fail-closed direction.
  - The re-walk's nested preload certificates: B143 keeps, in the first walk, the path to the preload certificate
    nearest the root. The re-walk follows it. For leaf → I → P with I and P preloaded and no anchor, it yields
    leaf → I → P and not also leaf → I. Yielding the shorter path would offer a clean `PRELOAD` path that stops below a
    OneCRL-listed P, and when no `ANCHOR` path exists that path would be accepted.
  - Firefox has no verified-path input. mozilla::pkix builds its own path and tests OneCRL on every issuer candidate
    while it defers an end-entity error (`pkixbuild.cpp:291-303, 344-357`; `NSSCertDBTrustDomain.cpp:476-513`).
    webpki also takes no pre-verified chain. It builds from the presented intermediates and checks its distrusted SPKIs
    on every certificate of a candidate path, after the leaf's own validity (`src/verify_cert.rs:66-75`). Chrome
    checks its CRLSet on every path, whatever the leaf (`revocation_checker.cc:340-381`). Those are the lines
    onecrl.md §4 cites; none of the three has revokt's keyability gate, so all three test such a leaf's path.
  - Declined: stopping a verified unkeyable leaf at step 3, which leaves a listed intermediate on a path the caller
    verified untested, the gap B139 closed for the walk.
  - (lead, PR #561 review) The re-walk's trigger is a hit: a first path whose check did not finish (an unavailable
    certificate or a matcher throw) with no hit runs no re-walk, and its `ENGINE_ERROR` stands, with the outcome the
    policy gives it (`DEFAULT` allows it). This is not free: a re-walk would test more paths, and their hits and L3
    keys could change the verdict. The reading keeps onecrl.md §4's trigger, a hit, and reports the unevaluable check
    rather than walking around it; the maintainer may prefer to re-walk there.
  - (lead, PR #561 review) B130's leaf rule holds for a CRLSet serial hit too, though that hit depends on the path's
    parent key: a re-walk could only find a path whose different parent un-blocks the serial, which would weaken a
    rejection. Chrome checks its CRLSet on every path (`revocation_checker.cc:340-381`, as onecrl.md §4 cites); whether
    its builder seeks another parent after a revoked leaf was not checked.
  - (lead, PR #561 review) `ChainSource.MIXED` is set only when the paths found include one from the walk besides the
    platform's (spec §4); a re-walk that finds the platform's path again leaves `PLATFORM`. onecrl.md §4's re-walk
    paragraph, which named `MIXED` for every `PLATFORM` re-walk, now says so too.
- 2026-12-11 (lead, #524, confirmed by the maintainer 2026-12-30): **a seed's two parts load and report on their own, and the
  seed's OneCRL part is bound to its collection no more than a live fetch is (B172).** PR #563 readings:
  - Both parts of one logical seed load (the start task, `sync()`'s re-check, `resetState()`, the job's self-load)
    read one archive, read once: its size and central directory are what every later read of it re-checks. Every
    archive-wide check finishes in that read, before either part loads: the zip, `seed.json`, the fixed entries of its
    `seedFormat` and their caps, every local header (no body inflated but the fixed entries), and, once the `CRLITE`
    part verifies and places, the `attachments/` entries exactly its placed records' filenames. Then verify all, then
    commit: before the first write of either part (an install, an adoption, a heal re-flip, the re-check's attempt
    record), one more pass over the whole archive checks every attachment body against its signed record, every local
    header and the archive's identity, through its end and its close; a load that writes nothing inflates no
    attachment, so a start beside a current stored generation costs no attachment inflation. When the first writer is
    `CRLITE`'s install, that pass stages each verified body as its content-addressed blob, unreferenced (so not live)
    until the install's pointer flips; if it never does, the prune after a later install removes them (a seed-only
    instance whose re-checks stay `UNCHANGED` keeps them until one). The install reads those blobs and never the archive
    again. An adopt that went first and whose generation the engine then refuses is followed by one more staging pass
    for the install. An archive fault in the pass leaves only unreferenced blobs; a blob write that fails stops further
    writes but not the pass, and is `CRLITE`'s store failure unless the source faults too, which wins. Any archive fault
    means neither part writes, reported once, as `SEED_UNREADABLE` for `CRLITE`. Only a part's own signature, payload,
    x5u validity or schema fault, decided by the read, is `SEED_UNREADABLE` for that part's dataset alone (onecrl.md §2).
    Write everything, then activate once: `CRLITE`'s install writes its blobs and generation file and prepares, the
    `ONECRL` part writes between that `prepare` and `activate`, and `CRLITE`'s activation publishes both datasets in one
    snapshot, at `start()` and at `resetState()`, with no OneCRL I/O between `activate` and that publish. The window
    between them, and a handshake that captured the old snapshot before the publish, are any install's (§6.5). When
    `CRLITE` installs nothing (skipped, adopted, `start()`'s synchronous sole-seed path), `ONECRL` loads after it and
    publishes alone. (PR #563 review rounds 1 to 4.)
  - With no fetching source, `ONECRL` is not a pending dataset at `start()`: it enters the snapshot when its seed part
    loads, so a `seedFormat` 1 seed lists no `ONECRL` dataset (fixture (oc5): "no `ONECRL` generation"), and a
    `resetState()` whose seed no longer carries OneCRL drops it. `resetState()` writes everything before its one
    activation: the `ONECRL` store must read first; `close()`'s cancellation (its signal or interrupt), checked by the
    part's store immediately before each write call (every write and delete, as CRLSet's `admit`, #557) and again
    before `activate`, and the part's unresolved read or a fatal error at any stage (never read as an unreadable seed)
    stop `CRLITE`'s activation. Before it, any of these swaps nothing and fails the call. Fatal first: a fatal cause
    from any source (a staging write, the archive's close, either part's verification, an installer, the recovery,
    the coverage getter) is kept in one slot of the logical load the moment it is seen, and no later fault, a close's
    `IOException` included, replaces it. The slot is checked as the cancellation is, before the `ONECRL` part runs,
    by its store before each write, and before `activate`: once a fatal is seen nothing more is written or activated,
    but the post-activation swap and clear. The call then fails with it, never a success, and a fatal staging write
    counts its store failure, as a fatal blob write does, an archive fault after it included. Once `CRLITE` has activated, the reset
    completes whatever follows, cancellation, an interrupt or a throw included: its publish is the swap, and when that
    publish was lost (a fatal coverage getter) the re-run's snapshot is swapped in and, holding no `CRLITE`
    generation, clears the engine after it, as a swap that yields nothing does.
  - The seed `STALE` gate is per dataset (§8): the gate of a seed's `ONECRL` generation opens at once with no fetching source,
    and otherwise once that dataset's `updater.json` records a completed attempt after the install, a failed one
    included.
  - A `CRLITE` generation loaded from a `seedFormat` 2 seed records `seedFormat` 2, the archive's.
  - (lead, PR #563 part-2 review) Until revokt-jsse treated a `seedFormat` 2 seed as a local `ONECRL` source (#567),
    a published format 2 seed could not serve a required `ONECRL` under `ENFORCE`, so the job failed closed: it wrote
    `seedFormat` 1 by default and `seedFormat` 2 only with a build opt-in that no workflow set. #567 removed the opt-in:
    the job writes the `seedFormat` `B146`'s rule names, 2 from 0.4.0 on or while no minor is released (B174). Each
    smoke load checks that the bundled `seed.json` names the format the build wrote.
  - PR #565, the weekly job: a newer OneCRL `<ts>`, or a first OneCRL part after a `seedFormat` 1 release, is
    released even when every channel's CRLite `<ts>` equals the previous release's (§7.2's "nothing new" predates
    OneCRL; onecrl.md §2 now says so); a new seed without OneCRL after a `seedFormat` 2 release fails the run, since
    it would silently drop the OneCRL seed (only `revokt.oldestSupportedVersion` going backwards does that); and
    `seed_predicate.sh` requires `seedFormat` 1 or 2, where it took any integer, failing closed on a format it cannot
    attest.
  - The OneCRL part is verified exactly as a live `onecrl` fetch: one signer name,
    `onecrl.content-signature.mozilla.org`, serves every security-state collection, and the content signature binds
    no collection id (§7.1), so a sibling collection's signed changeset in the `onecrl/` entries installs as whatever
    entries it gives, as on the URL. §10 residual 18 (B126) now says so for the seed. Firefox binds its bundled
    `onecrl.json` dump by the file it ships, as revokt binds the seed by the attested job. Declined: rejecting a part
    whose records all give no entry, which B126 and onecrl.md §2 rule out (Firefox skips such records). upki and
    Chrome: not applicable (no OneCRL).

- 2026-12-11 (maintainer, #566): **after a walk whose only path is `PRELOAD` and whose fallback found none, an `ANCHOR`
  path through a certificate that is not strict DER makes the decision `NOT_DER` (B171).** Found by #564's walker-fuzzer
  soak (P3): with leaf → X → Y → R, X only in the preload and Y or R OneCRL-listed, the chain is `Rejected(ONECRL)`;
  re-encoding Y's unsigned outer `signatureAlgorithm` made the strict walk skip Y and record only leaf → X, which step 6
  reported as `FOUND` with terminal `PRELOAD`. That path is clean, so the verdict was `Accepted`. §5.1 step 6 read
  literally allowed it, since a strict `PRELOAD` path counted as a strict-DER path.
  - Decided: fail closed, narrowly. After such a walk `decide` runs step 6's second walk, which does not skip
    certificates that are not strict DER, and only an `ANCHOR` path it finds (or a fallback path, which always ends at an
    anchor) makes the decision `NOT_DER`; a second walk that spends its budget is `PATH_BUDGET_EXCEEDED`, as after a walk
    `NotFound`. A `PRELOAD` path through such a certificate leaves the strict `PRELOAD` path standing. §5.1 step 6,
    intermediates.md "The walk" and walker fixture (au) state it; a walk `NotFound` keeps B144's rule.
  - Why narrowly: the issue's first reading, the whole `NotFound` check, made a re-encoded copy presented beside an
    honest certificate on a `PRELOAD`-only chain `NOT_DER` (the second walk found the `PRELOAD` path through the copy),
    turning that chain's accept into a reject; the soak found 9 such P3 failures in 4,000 inputs, and none with the
    narrow rule. An `ANCHOR` path is the one a `PRELOAD` path must not hide, since a `PRELOAD` terminal is one of last
    resort.
  - Firefox (`cac25a6`): a path ending at a preloaded intermediate is no path (`ERROR_UNKNOWN_ISSUER`, B123), and
    `BackCert::Init` rejects a certificate that is not DER before it is a candidate (`pkixbuild.cpp` 141-146), so the
    re-encoded chain fails there; only an anchor path matters to it, as here. B144 already made a `PRELOAD` path through
    such a certificate `NOT_DER` when no strict path exists.
  - Declined: the literal reading, under which a re-encoded envelope, which an on-path attacker can produce without a
    key, turns a OneCRL rejection into an allow wherever a preload path exists; and the whole `NotFound` check, for the
    false reject above.
- 2026-12-11 (lead, #525, confirmed by the maintainer 2026-12-30): **the denylist job's "newest release" of rustls-webpki is
  the highest version in the crates.io index that is neither yanked nor a pre-release, and a list it cannot read in
  its exact shape fails the job (B173).** onecrl.md §3 said the job reads "rustls-webpki's newest release on crates.io";
  the index lists pre-releases beside releases (on 2026-12-11, `0.104.0-alpha.9` after `0.103.17`), and 0.104's
  alphas have no `DISTRUSTED_SPKIS` (references.md "M2"). Cargo resolves a requirement to the highest such version
  and never to a pre-release unless asked, and crates.io's `max_stable_version` is the same version, so a project that
  depends on rustls-webpki runs that release's list. A version with build metadata at the top, or two at the same
  number, fails the job rather than pick one. The release
  is `denylist-YYYY.MM.DD`, under the seeds' publishing switch and environment, and its `META-INF/LICENSE-DATA` carries
  each input's licence as read at the version the file names (Chromium's `LICENSE` at the commit, the `.crate`'s
  `LICENSE`), each pinned by the SHA-256 of the text the maintainer approved (build-logic
  `DataArtifacts.DENYLIST_LICENCE_PINS`): a notice that changes in any byte fails the run, naming the input and both
  hashes, until the maintainer reads the new terms and re-pins it, and the jar's verifier checks each section of
  `LICENSE-DATA` against its pin. The sources are read by a strict whitelist, not by guessing what a compiler sees:
  Chromium's `.inc` only as today's whole-line grammar (blank lines, line comments, the two lists with today's
  declaration lines, rows of lowercase `0x` bytes, `};` alone), so a preprocessor line, a raw string, a macro or any
  reshaping fails, and so do any backslash (Clang splices one before a line break, spaces between included) and a list
  declared twice, and the `.inc` with a byte-order mark or a carriage return fails. **webpki's list is pinned, not
  parsed (the maintainer's decision, 2026-12-16):** the repository holds the 8 `DISTRUSTED_SPKIS` entries as their
  SPKI hashes with their file names, pinned to the release they were read from (0.103.17), the SHA-256 of its
  `src/verify_cert.rs` and the SHA-256 of each file the list names (`data/denylist` `WebpkiPin`). Each week the job
  still resolves the newest stable release and verifies the `.crate` against the index checksum, reads it with the
  canonical-path tar reader, and only compares hashes: with `src/verify_cert.rs` and every pinned file unchanged it
  takes the pinned hashes; any difference fails the run, naming the new version and the changed files, so the
  maintainer reviews the upstream diff and re-pins. Parsing Rust cannot be made complete (each review round found
  another construct with a different meaning to rustc: raw strings, splices, cfg and macro tricks, shadowing), while
  drift is rare and a human reviews it. What the pin detects is any change to those nine files; a release that
  leaves them intact but changes elsewhere which list webpki's verifier is given (for example in `src/lib.rs` or
  `src/end_entity.rs`) passes unnoticed, a residual the maintainer accepts because the denylist is availability-only
  and the list's own source is unchanged. A `.crate` holds only regular files, directories and long-name headers, as
  Cargo unpacks it: a link, device or pax member, a directory sharing a file's path, or a file inside a file's path
  fails. A legitimate reshaping of Chromium's file then fails the
  weekly run loudly and the maintainer updates the grammar, the intended trade for an input fetched weekly. A `.crate` member's
  path is its full ustar path and must be canonical (no empty, `.` or `..` segment, no backslash), so two members never
  name one file. A release that
  drops an entry of the previous release's, even one a new entry replaces at the same count, fails the run and names
  the dropped hashes, unless the maintainer names exactly those (`-Prevokt.denylistAllowRemoval`); onecrl.md §3
  releases on any change, and a silent shrink would lift a rejection with no one deciding it. Chromium compiles
  `kSPKIBlockList` into the binary at its own commit, and webpki compiles `DISTRUSTED_SPKIS` into each release; neither
  reads a list at run time, and each removes an entry only in a reviewed change. Firefox and upki have no SPKI
  denylist.

- 2026-12-16 (lead, #567, confirmed by the maintainer 2026-12-30): **a `seedFormat` 2 seed is `ONECRL`'s local data source, known
  from `start()`'s header read, and its sole-seed rule is `CRLITE`'s (B174).** Readings in PR #567:
  - `validate()` cannot know a seed's format before the header is read. Before `start()` reads it, any seed counts as
    `ONECRL`'s local source; `start()` then evaluates `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` for `ONECRL` again, right after
    the header and before any decode, and throws on its `ERROR`. From that read on, only a header naming `seedFormat` 2
    counts, for the life of the instance; a seed that opens no archive or whose header does not read is no `ONECRL`
    source (fail closed: a `CRLITE` seed counts even when unreadable, but nothing says such a seed carries OneCRL). This
    follows the bundled denylist (onecrl.md §3), whose presence is the completed read's outcome for the instance's life.
    Only `ONECRL`'s code is re-checked there, so a denylist that vanished during `start()` still does not throw.
  - Sole seed per dataset: under `ENFORCE` with `NO_DATA` rejecting and `ONECRL` required, a header that does not read
    throws `SEED_UNREADABLE`; with no `ONECRL` `live` passing Load's steps 1 and 2, the part's store step runs inside
    `start()` and throws `SEED_UNREADABLE` when it leaves no `ONECRL` generation (a stored `previous` it serves counts,
    since the rule guards against a silent reject-all). When `CRLITE` decodes there too, the part writes between its
    `prepare` and `activate`, as at the start task; otherwise it publishes alone and `CRLITE`'s part stays the start
    task's, reading the same archive, whose commit gate restages for that later install.
  - `NO_DATA_AT_FLIP`: a fault of the whole archive is reported once, as `CRLITE`'s `SEED_UNREADABLE` (B172), so for
    `ONECRL` that warning counts as its sole local source's; without it a flip to `ENFORCE` beside a seed that faulted
    after its header read would be accepted and reject every handshake.
  - `SEED_PAST_REJECT_THRESHOLD` is per dataset: `ONECRL`'s seed generation against `ONECRL`'s `rejectStaleAfter`,
    measured from the OneCRL part's signed `<ts>`, one diagnostic per dataset with `dataset` set.
  - (PR #580 review) The header read is the `start()` attempt's: a `start()` that throws forgets it (and re-enables the
    `ONECRL` part a failed header disabled), so a retry over a repaired seed reads it again rather than failing on a
    cached "no OneCRL source". The header and the start's load are one read of one archive, so a seed replaced between
    them is the whole archive's `SEED_UNREADABLE`, which `NO_DATA_AT_FLIP` then reads for `ONECRL`. Only such a fault of
    the whole archive (absent, header, structure, identity or the commit gate) counts for `ONECRL`; a `CRLITE` part's own
    fault never does. On the start path, `close()`'s cancellation and the read's fatal slot stop the `ONECRL` part before
    it runs, and once set no write of it is admitted, as `resetState()`'s re-run does.
  - (PR #580 follow-up review) One attempt object holds a `start()`'s seed state (the header's result, the archive the
    load continues from, the decode's read, the sole-seed decisions), published whole through one reference: validation
    reads one attempt, never one attempt's flag beside another's format, and a `start()` that throws drops it whole, so
    a retry through the loader reads the repaired seed, never the failed attempt's read; a generation it published stays.
    On the start path the `ONECRL` part's writes and `CRLITE`'s activation are one commit unit under one cancellation
    boundary: cancellation seen before its first write is admitted stops all of it (outcome (i)); once one is admitted
    the unit finishes and `start()` throws `closed` with the data committed (outcome (ii)), so a `close()` between the
    pointer and `updater.json` can no longer split them. The loader's start task keeps its own cancellation (#579 tracks
    the fatal interleavings). `SEED_PAST_REJECT_THRESHOLD` reads the signed `<ts>` (`signedTimestamp`), never a verified
    poll's time, so a restart after an `UNCHANGED` poll still reports an old OneCRL seed.
  - (PR #580 review round 3) The attempt publishes the header's result as soon as the header passes, before the store
    probes a backend may hold, then a copy with the decode decisions, so a setter meanwhile already reads the header. A
    retry whose seed work is done (`CRLITE` live from the failed attempt, and no `ONECRL` part left to load) reads the
    header afresh but no archive body, so fixture (h)'s retry verifies nothing twice.
  - The seed job writes `seedFormat` 2 by default from 0.4.0 on, or while no minor is released, and the
    `revokt.seedFormat2` opt-in is gone: B172's reason for it is resolved.
  - Firefox (`cac25a6`) bundles the `onecrl` collection and loads it at startup (`RemoteSecuritySettings.sys.mjs:262-275`,
    as onecrl.md §2 cites), so its OneCRL has local data from the first start; the sole-seed rule is how revokt makes a
    required `ONECRL` that would start empty loud. upki-webpki and Chrome: not applicable (no OneCRL).

- 2026-12-18 (lead, #574, confirmed by the maintainer 2026-12-19): **rule (b)'s adoption writes nothing until the engine has
  accepted the adopted generation, at `start()` as at `sync()`'s re-check (B175).** Found in the fourth follow-up review
  of PR #563, pre-existing on `main`. At `start()` the load wrote `updater.json` and flipped `current` before the
  recovery chain served the generation; when the engine refused it, the seed's install restaged the archive, and a late
  read or close fault there left `current` naming the refused generation and `updater.json` raised to its `<ts>`.
  - Of the review's two options (decide the candidate can be served before persisting it, or keep the first gate's
    staging so the fallback needs no source read), the first: the adoption now runs in the install's order on both
    paths, the re-check's code shared, so the store write is one step after `activate` and needs no rollback. The second
    would still leave the refused generation pointed to on any fault after the flip; #575's isolated staging can follow
    on its own.
  - At `start()` a refusal (the engine's, a `prepare` or `activate` that throws, or a records-only handler that returns
    nothing or throws non-fatally) counts one store failure and the scan goes on to the next candidate, then the seed, as
    the chain fell past it before; at the re-check it still fails the load (`ENGINE_FAILED` or `STORE_FAILED`), so the
    next re-check runs rule (b) again. The adopted pointer's `previous` is the candidate rule's, as at the re-check, not
    `{live: <it>}` alone. A sole-seed `start()` that adopts serves the adopted generation and no longer throws
    `SEED_UNREADABLE`.
  - upki (`9821cce`) writes `manifest.json` last, after every file it names is downloaded and hashed
    (`upki/src/revocation/fetch.rs`: downloads, then `index.bin`, then the manifest, then deletes); it loads nothing
    before that write. Firefox (`cac25a6`) has no stored-generation adoption; its cert_storage writes a fetched filter
    and loads it back (CS `lib.rs:513-517`), which revokt's install order already matches. Chrome: not applicable (no
    local CRLite store).
  - (PR #589 review) Moving the serve into the seed load moved four things the recovery chain did with it, kept as the
    chain had them: an adoptee refused at `start()` is tracked for the recovery attempt and is no `previous` of its
    flips or installs nor its chain's fallback, its file kept (the candidate rule checks only Load's steps 1 to 3); a
    fatal error of the serve at `start()` (a store read's, or a OneCRL handler's, directly or as a `StoreReadThrew`'s
    cause) leaves the load and the store step before any fallback, the read unresolved and no first sync run;
    `close()`'s cancellation is read between the adoptee's `prepare` and `activate`, as the sole-seed install reads it
    (§5.1 outcome (i)), and seen there closes the prepared generation and ends the scan with nothing written; the flip
    uses the generation the serve's Load read, so no store read between the publish and the flip can report a
    published adoptee as not activated. A generation the chain itself failed to load stays a possible `previous`, as
    before (`CrliteRuntimeStartTest` "an intact live the engine refuses once falls to the seed").
  - (PR #589 follow-up review) One latch per start attempt: the shared seed read's fatal slot, which already stopped
    `resetState()`. The first fatal error any load of the read meets is noted there (a moved serve's as it leaves the
    load); every later load stops before its first write and before an adoptee's or an install's activation, the
    recovery loops stop before any fallback, the `ONECRL` part runs at most once, and the start task, and `start()`'s
    own decode, deliver that same error before any other part, retry or sync, whatever caught it on the way (an
    install's activation hook included). A re-flip refuses a target that no longer reads through Load's steps 1 and 2
    before either write; the engine still serves it (`activated`), as after any failed flip. The seed load reports a
    `StoreReadThrew`'s own cause, so a fatal one stays fatal at the re-check too.

- 2026-12-19 (lead, #575, confirmed by the maintainer 2026-12-19): **a seed's install writes each verified blob before the archive
  has closed, and a late archive fault leaves it stored (B176).** Found in the fourth follow-up review of PR #563,
  pre-existing on `main`; the issue left open whether to record this as safe or to stage the blobs until the close.
  - Recorded as safe (store.md "A late archive fault"): the commit gate checks a body's signed size and SHA-256 before
    it writes the blob, the blob's name is that hash, every load re-hashes it, and only `current` makes a generation
    live. A fault after the write changes no generation file, `current` or `updater.json`.
  - This corrects B172's "An archive fault in the pass leaves only unreferenced blobs": a blob that was missing or
    malformed may be one a stored generation names, and writing it repairs that generation, which then loads again. It
    was signed and stored before; a newer one still has to pass rule (b)'s checks to be adopted.
  - Not staged until the close: in memory that is up to the archive's 256 MiB cap, against store.md's install peak of one
    body beside the filters; on disk the storage seam has no rename, so it takes a second write of every body or a new
    backend operation, and a staging key family for prune, reset and crash recovery. Moving several blobs into place is
    not atomic either, and an install that fails after the close leaves its blobs anyway.
  - The fix that comes with it: a malformed blob the pass rewrote was counted as a store failure only when the install
    went on, so a late archive fault, or a later blob write that failed, lost the count with the evidence already
    repaired. It is now counted where the pass ends, once, under the same rule as before for a generation the load
    already counted as rejected. A fatal error that ends the pass is #579's.
  - upki (`9821cce`) writes each downloaded filter under its final name and hashes it there, then writes `index.bin` and
    `manifest.json` (`upki/src/revocation/fetch.rs:150-152, 312-320`): a later failure leaves the earlier files, which
    the next run re-hashes and reuses. revokt hashes before it writes. Firefox (`cac25a6`) holds the bodies in memory,
    then cert_storage deletes the old filters and writes the full and each delta straight to its name
    (`RemoteSecuritySettings.sys.mjs` `onObservePollEnd`; `cert_storage/src/lib.rs:485-549`), not atomic across files.
    Neither stages the set. webpki and Chrome: not applicable (no local CRLite store).

- 2026-12-24 (maintainer, #600): **a `PRELOAD` path is `NOT_DER` when, with the certificates that are not strict DER as
  candidates, every path carries an L1/L2 rule beyond those already fired (B177).** Found by the walker fuzzer's P3
  after #597. B171 counts only an `ANCHOR` path through such a certificate, so on a chain whose every path ends at a
  preload certificate re-encoding one below a listed certificate still turned `Rejected(ONECRL)` into `Accepted`.
  - The test is the honest chain's own: the re-encoded certificates' signed parts are what they were, so the paths found
    with them in are the honest chain's. Any path that carries only rules already fired keeps the decision, whatever its
    order, where §4 fires the first path's: firing by order would reject for a copy presented earlier. This keeps B171's reason for its narrow rule:
    a copy beside an honest certificate leaves the honest path, so it rejects nothing. A re-encoding that replaces a
    certificate rejects where the policy allows or exempts the hidden hit's rule, as B171's does.
  - It runs at step 8, where L1 and L2 are, over the candidates step 6's second walk explored. The status is `NOT_DER`,
    not `ONECRL`, since `Verdict.path` never holds a certificate that is not strict DER; the hits are findings.
  - It adds to the decision and takes nothing away: the leaf-issuer keys are still queried and the fired rules stay, so
    under a policy that allows `NOT_DER` re-encoding does not hide `REVOKED`. A rule already fired does not end the
    test, since a policy may allow it while the hidden hit's rule (`DENYLIST`) rejects. (Lead, from the independent
    review.) An unkeyable leaf's `PARSE_FAILED` stays for the same reason, though step 6's `NOT_DER` replaces it.
  - A policy that allows `NOT_DER` accepts the hidden hit, as with B171's. A matcher that throws on the honest path lets
    a copy reject, which fails closed.
  - Not covered: an issuer the parser cannot read, which is dropped and which neither this nor B171 sees.
  - It matters only where the platform trusts the chain through an anchor revokt does not see.
  - Firefox (`cac25a6`): rejects the chain in either form (B171). upki and webpki: no preload set or OneCRL.
  - Declined: documenting it as a residual and lifting P3 for it; and firing on any `PRELOAD` path through such a
    certificate, which B171 declined for its false rejects.

- 2026-12-24 (lead, #576; confirmed by the maintainer, 2026-12-27): **one evaluation uses one immutable `CRLITE` generation, the
  one its single snapshot read holds, for every issuer key (B178).** Before, each key's query reached the engine's live
  generation on its own, so an install or a reset between two queries could mix answers within one verdict, and store.md
  allowed a new answer under the old epoch.
  - The snapshot's `CRLITE` entry holds the prepared generation and its coverage end, as `INTERMEDIATES` holds its
    preload set. The engine keeps `formats`, `name`, `prepare()` and `close()`; publishing the snapshot is an install's
    only commit. Ownership passes from the loader to the engine's `close()` when the published reference holds the
    generation, decided by its identity.
  - Considered and not taken: re-reading the snapshot after the queries and retrying (a second engine pass, and no bound
    under repeated installs), and a read/write lock around an evaluation (an install would wait for every handshake,
    and handshakes for it).
  - Supersedes in part, their other rules kept: B172's "write everything, then activate once" is now write everything,
    then publish once, its post-activation swap and clear are the one swap, and a swap that throws fails the reset;
    B174's commit unit ends at `CRLITE`'s publish, no longer at its activation; B175's adoption order is Load,
    `prepare`, publish, then the store write, and its "before activation" points are before that publish. The admission
    boundary, first-fatal precedence, the durable-write order and the adopt rules are unchanged, and so is B176.
  - A prepared generation with another id than the one asked for fails the install with `ENGINE_FAILED`, as a `prepare`
    that throws does: it is the engine's fault, and nothing was published.
  - An install's result and a reset's end keep the first fatal error met: a later throw of a discard, a swap or the log
    line about it is suppressed in it, and a fatal discard takes over from a failure that was not fatal. What a sync then
    logs about a failed install is not covered (#579). A fatal coverage read of a seed is `INTERNAL_ERROR` at `sync()`,
    never `SEED_UNREADABLE`, nor `STORE_FAILED` when an unresolved store read is retried.
  - Behaviour that changes: a fatal error of the coverage read stops an install before any `ONECRL` write, with the old
    generation served, where it came after activation. The cost is memory: a replaced generation stays until the last
    evaluation that read it ends.
  - upki (`9821cce`) opens its store anew in each revocation check (`rustls-upki/src/lib.rs`), so no check uses
    a generation held from an earlier one. Firefox (`cac25a6`) takes cert_storage's lock per lookup
    (`get_security_state!`), and its OneCRL and
    CRLite lookups are two, so an update can fall between them; revokt is stricter there. webpki and Chrome: not
    applicable (no local CRLite store).

- 2026-12-26 (lead, #579; confirmed by the maintainer, 2026-12-27): **a fatal error stops a start task, a re-check or a reset at
  the first one met, and `close()`'s cancellation does not stop the `ONECRL` part between two writes (B179).** Before, a
  fatal `prepare` in the start recovery counted as a refused generation, so the chain went on to `previous`, the next
  adoption candidate or the seed, decoding again after an `OutOfMemoryError`; and B174's commit unit covered `start()`'s own
  decode only, so on the loader's start task and in a reset the cancellation itself could leave a flipped `ONECRL`
  pointer beside an older `updater.json`.
  - The first fatal error (§5.5) is checked before any further store write, fallback or retry, and is the one delivered;
    a later throw, a log line's or a failed `addSuppressed`'s included, is at most suppressed in it. A failed
    `prepare` is still counted as a store failure.
  - One commit boundary for `start()`'s decode, the start task and the reset: a cancellation seen before the part's first
    write is admitted stops all of it; after that it stops no later write, up to `CRLITE`'s publish or the reset's swap.
    No first sync starts once `close()` has signalled.
  - The unit is not atomic on disk. `close()` also interrupts the loader, and an interrupt fails the next file write
    (`ClosedByInterruptException`). Once a write of the unit fails, the cancellation wins again: nothing more is written,
    `CRLITE` is not published, and a reset keeps its old generations and fails; a start task may still publish the
    `ONECRL` part alone, in the instance that is closing. What is left on disk is some leading part of the unit's
    writes, the last of which may be visible although it was reported failed (a directory fsync that throws after the
    rename). The next start recovers from it by the existing start rules, for each dataset: the pointer's generation
    (store.md "Crash recovery at `start()`"), else the adoption of an unpointed generation newer than the seed (rule
    (b)), else the seed. It may serve a generation whose `updater.json` is absent or older, until a sync writes it: a
    pointed generation not older than the seed is served with nothing written (rule (a)).
  - Considered and not taken: shielding the writes from the interrupt. It adds machinery to a path a restart repairs.
  - Supersedes in part: B174's "the loader's start task keeps its own cancellation", and its claim that a `close()`
    between the pointer and `updater.json` can no longer split them, which a failed write still can.
  - Behaviour that changes: after an `OutOfMemoryError` on the stored `live`, the start attempt ends with no generation
    served, where `previous` could have been; the first sync re-reads the store. A `close()` that lands during a reset's
    `ONECRL` writes lets that reset commit when every one of them lands, where it kept the old generations.
  - Unchanged: a `prepare` that throws in an install is `ENGINE_FAILED`, with the fatal error as its cause, and a sync
    goes on to its other datasets (§6.5).
  - upki, webpki, Firefox and Chrome: no equivalent looked up. The rule is about `VirtualMachineError` on the JVM and
    about revokt's own two-dataset seed commit.

- 2026-12-27 (lead, #622; found by an external review): **with no path, L1 and L2 test every presented certificate
  and the anchors that issued one (B180).** `NO_ISSUER` and `PARSE_FAILED` allow in `DEFAULT`, and L1/L2 tested found paths only, so the holder of a
  listed intermediate's key could issue a sub-CA revokt's issuer rules refuse and the platform accepts (an extKeyUsage
  or name constraint the JDK does not enforce there, a self-issued CA past a `pathLenConstraint`), and every hit was
  lost with the listed certificate in the handshake.
  - The status, reason and `Verdict.path` stay; each hit is a `PathHit` off the reported path, and its rule fires beside
    the status's. No clean-path rule applies.
  - Every presented certificate counts, not only those linked by name: a name comparison that differs from the platform's
    would reopen the hole. Accepted cost: an honest chain revokt cannot build that carries a listed certificate rejects.
  - A CRLSet serial listed under another presented key or an anchor's counts only when that key verifies the
    certificate, or it is the named issuer's and the verifier cannot decide. A serial is unique within its issuer only: the committed CRLSet lists
    `01` to `05` under a public root, so without the check an honest private CA numbered from 1 was rejected, with
    nothing listed. The platform verified the same link by signature, so the check gives an attacker nothing.
  - A listed anchor that was not presented is the same hole one level up, reproduced on the JDK: its hits count when its
    key verifies a presented certificate, one the parser rejects included. Where the verifier cannot decide, it must be
    related to the certificate as a walker's candidate is and its key family must fit, so an unrelated listed anchor in
    the store never rejects a chain whose certificates all read. A name is asked only there, and the canonical form is
    SunJSSE's own.
  - A presented certificate the parser rejects is verified by its envelope (TBS, algorithm, signature). Where that link
    is undecided, or the certificate cannot be split or is over `MAX_CERT_BYTES`, every listed anchor in the store
    counts, since nothing says who issued it. Accepted cost: a store that holds a listed anchor rejects a chain with no
    path that carries such a certificate, whoever issued it.
  - `INVALID` rules a key out only for what every verifier evaluates (PKCS#1 v1.5, the three PSS encodings and ECDSA, with
    SHA-256, SHA-384 or SHA-512). Otherwise it may be a refusal of a signature the platform verifies (SHA-1, another PSS
    salt), which would hide a listed key's own signature, so the link is undecided. The engine classifies this itself;
    `VerifyResult` and a custom verifier's contract stay. Accepted cost: where two CAs share a name and one is listed, it
    counts for what the other signed that way.
  - At most `MAX_EXPLORED` distinct signatures are verified for this per decision; past that a link is undecided.
  - Behind a leaf the parser rejects, a certificate past `MAX_PRESENTED` or `MAX_PRESENTED_BYTES` makes the status
    `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, as for any other leaf, any hits kept.
  - Supersedes B139's declined "testing every presented certificate when step 3 stops", whose reason, the references
    fail only on certificates of a built path, holds only because they also fail without one; and, for presented
    certificates, B167's "L1/L2 test only found paths". B129's clean-path aggregation is untouched wherever a path exists.
  - An `Extension` not tagged SEQUENCE and an `extnValue` not tagged OCTET STRING are strict DER's `SHAPE`, so
    `NOT_DER`: JDK 17, 21, 25 and 27 read them, and webpki and mozilla::pkix refuse them.
  - Firefox, webpki: no equivalent; a chain with no path is `ERROR_UNKNOWN_ISSUER` or `UnknownIssuer`.

- 2026-12-27 (lead, #629; found by an external review): **a path the walker built through a certificate that is out of date is
  never the clean path, and with no path in date the presented certificates are tested too (B181).** The walker does not
  check validity dates and the platform does. A server that presents its real chain, through a listed certificate, and an
  expired certificate, not listed, for the same CA name and key was accepted: the platform took the real chain, and
  revokt's walk or re-walk found the other one clean. Reproduced over the JDK's trust manager and TLS for the denylist,
  OneCRL and the CRLSet, on both walks, with an expired and with a not yet valid certificate.
  - In date: every certificate above the leaf, a preload terminal included and an anchor excepted, is inside its validity
    period, both ends included, at the evaluation's one clock read. The platform's own path, a `verifiedPath` and a
    fallback path are taken as they are.
  - An anchor's dates are not looked at: the JDK's `PKIX` trust manager and Conscrypt do not check them by default.
  - A path out of date is still a path. The walk does not refuse it, so a chain with nothing listed keeps its verdict,
    status, path and key, on a device with a wrong clock too. Considered and not taken: refusing the certificate in the
    walk, as the references do. The chain would end `NO_ISSUER`, which `STRICT` rejects, and lose its CRLite key.
  - The first path being out of date starts the re-walk, as a hit does. A path in date is reported before one that is not.
  - With no aggregated path in date none is the platform's, so a hit on any path found fires, and what was presented is
    tested as with no path (B180). Without that, an expired certificate would hide a listed one that revokt's issuer
    rules refuse, reproduced on the JDK with a `pathLenConstraint`. An undecided link and a certificate that
    cannot be split count as in B180: without that, a listed root's key signed a CA certificate revokt cannot read with
    SHA-1, and the expired one hid it on the JDK. Accepted cost: an honest chain is rejected with no path in date, such a
    certificate presented and a listed anchor in the store, of a fitting key family where the certificate can be split.
  - A hit on the leaf ends the search only at a path in date. Its rule may be exempt or allowed, and past a path out of
    date the platform's own could carry a denylisted CA that nothing tested. The leaf's hits count on every path found.
  - An exemption of an L1 or L2 rule does not see the anchor of a reported path that is not in date, so `anchorIn` does not
    match it. A server could otherwise pick the exempt anchor with an expired certificate it issued. An honest private CA keeps
    its exemption when the platform went around an expired intermediate, since the re-walk then finds and reports the path
    in date. Accepted cost: with the device's clock wrong, `exempt(ONECRL, anchorIn(X))` does not hold for a listed certificate under X. Exemptions of
    other rules, `exemptAnchors` among them, are unchanged.
  - Accepted cost: with every path out of date by the device's clock, a chain is rejected when it carries a listed
    certificate it does not use, or has a clean path beside a listed one.
  - When the re-walk spends its budget with no path in date the status is `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)`, any
    hits kept, as for the first walk. Without it a server could hide a listed certificate that only the preload holds.
    It fails closed, and no honest chain is near it: over the issuer corpus's CAs with real stores and Mozilla's preload, a
    re-walk that never stops explores at most 20 candidates, and 71 of the 256 with nine extra certificates.
  - B177's second look, with the certificates that are not strict DER as candidates, also runs when the reported path is
    not in date, and only a path of the kind the re-walk stops at lets the decision stand. Otherwise the listed parent of
    a re-encoded certificate, held only in the preload, stayed hidden behind the expired one, which a platform that
    remembers or fetches issuers could use.
  - Narrows B129's clean-path aggregation and B180's "every chain with a path is unchanged".
  - Firefox, webpki: both check each certificate's dates while they build, so such a path is never one of theirs. For an
    anchor webpki has no dates to check; mozilla::pkix checks them (DIVERGENCES L8).

- 2026-12-27 (lead, #624, confirmed by the maintainer 2026-12-30): **`sslContext()` resumes no TLS session across a
  change of the data, the policy or the enforcement (B182).** A resumed handshake never calls the trust manager, so a
  leaf revoked after a first connection was accepted for up to 24 h (SunJSSE) or 8 h (Conscrypt), and the server chooses
  whether to offer resumption. §8 and the README claimed otherwise.
  - The façade makes a new provider context, whose session cache is empty, at the first connection after a change. The
    rule compares the published settings object, `generationEpoch` and the preload set the indexes hold; `close()` and
    `OFF` trigger nothing. No lock is held while the provider makes the context.
  - The cost, after a change, is a full handshake for every connection to a host opened before one of them has cached a
    session. A setter call with the same value counts as a change. `generationEpoch` also advances on an unchanged poll
    of the preload, so with it expect one change or more per 6 h poll. TLS 1.3 adds no round trip, TLS 1.2 adds one.
  - Considered and not taken: invalidating the cached sessions (Conscrypt's throw `UnsupportedOperationException`, and
    SunJSSE caches a TLS 1.3 ticket that arrives on an open connection after the sweep); replacing only when an accept
    could become a reject (every new generation can do that, and a wrong comparison of two policies fails open); turning
    resumption off (every connection would pay).
  - `STALE` reached by time alone and a rebuilt anchor snapshot do not end resumption: such a session lasts until the
    next change or its own expiry.
  - Not covered: a consumer's own context over `revokt.trustManager`, a connection being opened at the moment of the
    change, and a persistent session cache attached to Conscrypt's session context. No public API was added for them.
  - Behaviour that changes: the socket factory `sslContext()` hands out is revokt's, no longer the provider's class, so a
    provider call that needs its own factory (`Conscrypt.setUseEngineSocket`, `setNamedGroups`) refuses it. The sockets are
    the provider's.
  - Firefox (`8524747`) clears its session cache and tokens when a verification preference changes, `security.pki.crlite_mode`
    among them (`nsNSSComponent.cpp`); no clear on new CRLite or OneCRL data was found. rustls (`2ca1df7`) partitions a
    resumption store by a hash of the verifier's configuration, and upki's verifier (`0e5a125`) does nothing about
    resumption. revokt matches them on policy and is stricter on data. Chrome: not looked up.

- 2026-12-27 (lead, API review batch A, confirmed by the maintainer 2026-12-30): **`init` on the context `sslContext()` returns throws `KeyManagementException`
  (B183).** The façade forwarded it, so any client could replace revokt's trust manager for every client the memo hands
  the same context.
  - Why that exception: `SSLContext.init` and `SSLContextSpi.engineInit` declare it for an initialisation that fails, so a
    caller already has to handle it. `IllegalStateException` or `UnsupportedOperationException` would be an unchecked throw
    the contract does not name.
  - Every call is refused, one that passes only nulls too: it would set the platform's default trust manager.
  - Accepted cost: a `SecureRandom` can no longer be set on revokt's context.
  - The replacement of #624 no longer keeps a consumer's own managers for later contexts; only a forwarded `init` needed it.
  - upki, webpki, Firefox: not applicable (no JSSE context).

- 2026-12-27 (lead, API review batch A, confirmed by the maintainer 2026-12-30): **every duration of a policy follows `awaitData`'s rule (B184).** Whole
  milliseconds, truncated toward zero; any negative one, an infinite one and one beyond `Long` milliseconds throw
  `IllegalArgumentException`. The sign was read after the conversion, so −1 ns became 0 and passed.
  - The choice is the infinite `kotlin.time.Duration`, which clamped to `Long.MAX_VALUE` ms and passed, while the Java
    overflow threw. Now both throw. For "never", `rejectStaleAfter` takes null, `clearStaleness` removes the entry, and
    the millis forms still take `Long.MAX_VALUE`.
  - upki, webpki, Firefox: no equivalent looked up.

- 2026-12-27 (lead, API review batch A, confirmed by the maintainer 2026-12-30): **`MozillaRemoteSettings.Builder.build()` refuses a dataset no sync reads, an
  empty pin set and a pin that is not 32 bytes (B185).** A `CRLSET` or `DENYLIST` collection counted as a fetching source,
  which silenced the warning about having none, and was never fetched. An empty or wrong-length pin set failed closed at
  every sync, which a test stated on purpose; it now fails where the mistake is made.
  - They throw from `build()`, not from the setter, as the class's other checks do. An empty `allowedDomains` still
    builds and still fails closed.
  - upki, webpki, Firefox: no equivalent looked up.

- 2026-12-27 (lead, API review batch A, confirmed by the maintainer 2026-12-30): **on a `verifiedPath` the exemptions see every certificate revokt read (B186).**
  Only the leaf and its issuer were shown as parsed, so an exemption that looks for a private CA higher up did not match,
  while the testing factories and a presented chain show all of them.
  - A certificate behind an issuer the parser rejects is shown, as in a presented chain. Behind a leaf the parser rejects
    none is, as B180 has it, and on a path that is `NOT_DER` only the leaf is, as before.
  - An exemption can now match where it did not. It only sees certificates of the path the caller says was verified.
  - upki, webpki, Firefox: not applicable (no exemptions over a chain).

- 2026-12-27 (lead, API review batch A, confirmed by the maintainer 2026-12-30): **a configuration with no revocation source warns `NO_REVOCATION_SOURCE` (B187).** With
  no seed, Remote Settings, CRLSet source or bundled denylist, and `requiredDatasets` empty or `NO_DATA` allowed,
  `validate()` returned nothing.
  - A new code, since none fits: `NO_REQUIRED_DATASETS` says a CRLite source is configured, `NO_FETCHING_SOURCE` that a
    dataset has a local one, and `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` that handshakes are rejected. The enum is growable.
  - Not emitted where `NO_DATA` rejects, whose own code covers it. A `WARNING` under every enforcement, never an `ERROR`:
    an application may want the path rules only. A shadow policy gets it too, since it depends on the policy.
  - `FakeRevokt`'s preset gets it: it configures no source, and `setRevoked` is not one. Hiding it there would take a
    special case in production code.
  - It reads the configuration only: a store that already holds data is still used, and the message says so.
  - Remote Settings with an empty `allowedDomains` counts as a source although it can fetch nothing: an empty allowlist is
    a deliberate choice.
  - A denylist alone counts as a source, so an application with no CRLite but the denylist artifact is not warned.
  - upki, webpki, Firefox: no equivalent looked up.

- 2026-12-27 (maintainer, step A of the Merkle Tree Certificate design; details confirmed by the lead, confirmed by the maintainer 2026-12-30): **a Merkle Tree
  Certificate the platform verified is `FOUND` and fires `MTC_UNCHECKED`: allowed in `DEFAULT`, rejected in `STRICT`,
  exemptable (B188).** Until now it was `PARSE_FAILED`, a false reason, and a rejection no exemption could lift.
  - It is an X.509 certificate in the ordinary flow. The plan of a separate credential type is dropped, with its
    `credentialType`, `PathStatus.NOT_APPLICABLE` and the null `ExemptionContext.chain`, which is now non-null.
  - Recognition needs both ends of a path of exactly two certificates that ends at an anchor: the leaf's two algorithm
    fields and the anchor's critical MTC CA extension. The server chooses the first; only the trust store holds the
    second. So a server cannot use the algorithm to skip CRLite under an ordinary anchor.
  - The rule is a non-answer, never "good". The denylist, OneCRL, the CRLSet and the data rules apply as on any path. An
    existing exemption of `NO_SCTS` does not cover it; `exemptAnchors` does.
  - A custom policy built on `DEFAULT` that rejects `PARSE_FAILED` rejected these certificates and now accepts them, until
    it rejects `MTC_UNCHECKED` too. The changelog says so.
  - revokt does not verify the link itself (step B), so only the platform's path or a `verifiedPath` is recognised. A path
    from the walk, the re-walk or the fallback never is, whatever its certificates, and stays `PARSE_FAILED`.
    Android at API 31 and API 37 refused the test certificate on 2026-12-27 (references.md "M5"), so no handshake there
    reaches the rule yet.
  - upki, webpki: no MTC code. `mozilla/crlite`: none, so no filter answers for one. BoringSSL, Chromium and Conscrypt
    treat it as an X.509 certificate with another link check, and choose that check by the CA, as here.

- 2026-12-27 (maintainer, CEL milestone): **an app can say which keys to distrust by a condition written in CEL and
  compiled to a table; the engine holds no such condition of its own (B189).** The parts: `KeyAlgorithm` and its reader,
  `DistrustCondition`, and `revokt-cel` with `RevoktCel.compile` (§4.1).
  - The engine reads a table over 44 inputs and has no CEL dependency; an Android app needs `revokt-cel` in its unit test
    only.
  - webpki has the same lever at a coarser grain: the caller passes the signature algorithms it accepts. Firefox and
    Chrome compile the decision in. None has a policy language.
- 2026-12-27 (lead, CEL milestone; the maintainer accepted the four keys on 2026-12-28): **`dev.cel:cel` 0.15.0, its four signing
  keys each pinned to one version (B190).** 0.16.0 (2026-12-15) is under two weeks old. No signer has a fingerprint its project
  publishes, so CONTRIBUTING §3's check cannot be met literally, as for Conscrypt; the evidence is in
  `docs/dev/deps.md`. What remains: a takeover of a signer's key and of their Maven Central account before that release
  would not be noticed. An update of any of the four needs a new check. It adds about 8.3 MB of jars, Guava, protobuf-java, ANTLR and SnakeYAML among them, to
  `revokt-cel` alone. No reference has the dependency.
- 2026-12-27 (lead, CEL milestone; confirmed by the lead, confirmed by the maintainer 2026-12-30): **how a key is classified (B191).**
  - X.509's `rsa` (`2.5.8.1.1`) is `RSA`, not `UNKNOWN`: JDK 17, 21, 25 and 27 each read such a key as an RSA key, so
    `UNKNOWN` would let a key the platform uses escape a condition on `RSA`.
  - Explicit EC parameters are read by structure only, RFC 3279's `ECParameters`. SEC 1's extra `hash` field makes the
    key unreadable, the stricter side.
  - An OID with an arc over 2^63 is valid, so `UNKNOWN` or `EC_OTHER`, where the verifier's reader has no name for it.
  - webpki matches whole `AlgorithmIdentifier`s and refuses every key it does not list, explicit parameters included.
- 2026-12-27 (lead, CEL milestone; confirmed by the lead, confirmed by the maintainer 2026-12-30): **the limits of a condition (B192).**
  - Equality is by the table as written, not the effective one: two conditions that differ only for `EC_UNNAMED` are not
    equal although they distrust the same keys.
  - A condition whose `toJson()` would be over `parse`'s 16 KiB is refused when it is compiled or parsed, so what
    `toJson()` writes always parses.
  - A list literal of mixed types is refused: CEL types its elements `dyn`, which would let
    `cert.key in [true, "RSA"]` compile.
  - The check of the language reads the parser's tree, before the type checker rewrites names, and the parser keeps
    repeated unary operators and takes no quoted names. By default CEL drops pairs, so `--cert.isIssuer` compiled.
  - An expression over 250 levels deep is refused. CEL's parser has the same limit, but does not count repeated unary
    operators.
  - The text is core §4.1, not a companion file.
- 2026-12-28 (agent, CEL milestone; confirmed by the maintainer 2026-12-30): **where a root comes from (B193).** A root is matched by its
  canonical subject and exact key, against the roots the platform ships: AndroidCAStore's `system:` entries, and the JDK's
  entries marked ` [jdk` in its own `cacerts`. When they cannot all be read, a root that is not among them has an unknown
  origin, and a condition tries both.
  - A Linux distribution's replaced `cacerts` has no such mark, so there every root is unknown. That is the stricter side.
  - Firefox and Chrome ask the same question (`isBuiltInRoot`, `is_issued_by_known_root`) of a root list they compile in.
- 2026-12-28 (agent, CEL milestone; confirmed by the maintainer 2026-12-30): **a policy takes a distrust condition, and a chain
  revokt could not ask it about is rejected (B194).**
  - `POLICY` and `POLICY_UNCHECKED` enter at 0.4 with `REJECT` in both presets, and neither fires without a condition.
  - The condition is asked about paths only, never about a presented certificate on no path: `POLICY_UNCHECKED` already
    rejects a chain with no path.
  - An exemption of `POLICY` sees no anchor when the reported path is not in date, as decided for L1 and L2 (B181).
  - `validate()` reports `CONDITION_ON_PLAIN_DELEGATE` from the live trust managers, so only after one is made over a plain
    delegate. A finding of its own names each distrusted certificate, since `PathHit` names a dataset and a condition has none.
  - mozilla::pkix asks its trust domain about each certificate's key while it builds, and Chrome and webpki discard a path with
    a distrusted key and try the next, as here. They hold no unchecked state: they fail a chain they cannot build.
- 2026-12-28 (agent, CEL milestone; confirmed by the maintainer 2026-12-30): **a shadow with a condition runs the path rules again
  (B195).** Over the enforced verdict's path a shadow would miss every chain its condition moves or rejects, and the count of
  those is the reason to run it. The cost is one more test of the found paths, a re-walk only on a hit, and at most one CRLite query
  per new key. Without a condition on either policy nothing changes. No reference has a shadow policy.
- 2026-12-28 (agent, CEL milestone; confirmed by the maintainer 2026-12-30): **on Android only a path the platform verified answers a
  condition (B196).** Conscrypt answers `verifiedChain` with the path it is given, on the API 31 and API 37 images, so
  the question evaluation.md §9 item 5 asks can be put.
  - It covers the first path too when the platform did not name it: after a failed step 4, with no host, for an anchor leaf or a
    fallback path, and when step 4's path was not strict DER. The distrusted CA can bring the last about: Conscrypt
    reads a certificate with a BOOLEAN of 1, or padding bits set in its key usage. The cost: the CT gap under a `<domain-config>` is `POLICY_UNCHECKED`.
  - The call bound of a handshake grows by two validations per policy with a condition: the first path, and one other. A chain
    whose path the platform named, with no hit, costs none.
  - After a refusal nothing else is asked, and the walk goes on, so a server cannot buy more validations with more paths, and no
    hit or issuer key is missed.
  - A delegate that named a path for the presented chain and gives none for the other one has refused it.
  - Only an aggregated path answers the condition. A refused path, or a preload path beside anchor paths, can still be reported
    for an L1 or L2 hit that the policy allows; `POLICY_UNCHECKED` then fires, on the JVM too for the preload path.
  - It covers L1 and L2 hits under such a policy too: the reported path is one choice for all path rules. Without a condition
    nothing changes.
  - mozilla::pkix, Chrome and webpki build the path they accept, so they have no second verifier to ask.
- 2026-12-28 (lead, CEL milestone; confirmed by the maintainer 2026-12-30): **a root in neither the shipped list nor the snapshot has an unknown
  origin (B197).** Taking it for an added one cleared a condition on shipped roots whenever the platform's path lacked its root, or
  the root was shipped after the snapshot.
  - Accepted cost: a private CA that one `<domain-config>` alone trusts is unknown too, so a condition on shipped roots can reject its
    hosts until the app exempts the anchor.
  - Left: a delegate that leaves out a root whose own key is distrusted hides that key. android.md requires the last element to be the
    anchor, and Conscrypt returns it.
- 2026-12-28 (agent, CEL milestone; replaced by B351, maintainer 2026-12-30): **the shipped roots are read only for a condition (B198).**
  Reading them with every build cost all apps, on the thread that makes the trust manager: a warm build went from 4.3 to 5.1 ms on the
  JDK (118 anchors) and from about 33 to 68 ms on an API 37 emulator.
  A condition set later reads them in the first evaluation that asks, on the handshake's thread.
  - Such a late read cannot tell a root the user added from one the platform dropped since: the JDK's delegate keeps the roots it
    started with, so a rebuild of the snapshot cannot tell either. Then no root is taken for an added one, and an app that sets a
    condition later exempts its private CAs or starts with a condition in the shadow policy.
  - A root that an earlier read named and a later one does not has an unknown origin for the same reason.
  - A read that failed or was not complete counts as no read: a root shipped then and dropped before the next read would look added.
  - The cost: after a late condition or one such read, a private CA the user added has an unknown origin for the rest of the
    instance's life, so a condition on shipped roots distrusts its keys. A condition in the initial policy or shadow policy
    avoids the first case; only an exemption avoids the second.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **the distrust dates are Mozilla's (B199).** The job reads NSS's
  `certdata.txt`, the file Firefox compiles in. Chrome's dates are signed and arrive sooner, but need verified SCTs, assume Chrome's own
  store and constrain roots Mozilla leaves undated. CCADB's report is unsigned and disagrees with NSS.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **a root revokt cannot hold against the dates is `DISTRUST_UNCHECKED`: `DEFAULT`
  allows it, `STRICT` rejects it (B200).** The platform accepted the chain and a dated root is rare, so rejecting would break
  goal 3 for honest chains; `STRICT` already refuses what it cannot evaluate. This differs from `POLICY_UNCHECKED`, which an app opts
  into. With no path nothing new fires. The references build the path they accept, so they hold no such state.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **the SSL.com case without the preload is accepted and documented (B201).** One
  extra certificate in the jar would lift it, but no server is known to need it (core §4.2, §10 residual 23). The design counted this
  one case; Apple IST CA 8 - G1 under GeoTrust is a second of the same kind, treated the same.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **`DISTRUST` rejects in both presets from its first release (B202).** Firefox, Chrome
  and the JDK enforce such dates already, and the data comes only with a jar the app chose. An app that wants to look first runs the
  new jar under `OBSERVE`.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **a dated root that NSS drops holds the dates at the last release's until a person
  records it (B203).** Carrying it over by itself would make the file depend on the previous release, and nobody could rebuild it.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **a root with no `CKA_NSS_SERVER_DISTRUST_AFTER` at all has no date (B204).** The
  design names two forms only, but one root of `certdata.txt` has neither. NSS and Firefox read a missing attribute as no date. A
  renamed attribute is outside the grammar and fails the job.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **the denylist jar's licence data gains MPL-2.0 (B205).** `certdata.txt` is
  MPL-2.0, so its notice joins `META-INF/LICENSE-DATA`, pinned by hash as the others, and the jar's licence string names it. The file itself
  is a test input in `corpus/denylist`, in no published artifact.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **on Android the platform is asked about a path that is to answer the dates, as for
  a condition (B206).** Without it a server could lift a hit with a path the platform refuses.
  - One rule in core §4.2 "Which path counts" says which path is asked about, aggregated and reported, for the dates and a condition. An
    oracle test states it a second time.
  - A path the platform refused still lifts an L1 or L2 hit where no condition is set and no path ends at a root past its date, as it did without
    the dates; it leaves `DISTRUST_UNCHECKED`. Under a condition no refused path is aggregated. So dates that touch no path found change nothing
    but `DISTRUST_UNCHECKED`.
  - The limit stays two questions per policy. A refused first path no longer ends the search, and what is left of the two goes to a path past
    its date. After two refusals such a path is not asked about (core §10 residual 22), nor a second clean one, the preload's for
    example (residual 23).
  - With no aggregated path in date, a path in date past its root's date fires `DISTRUST` though the platform refused it. Otherwise one expired
    certificate would hide a dated root wherever the platform refuses every question.
  - A certificate that is not strict DER cannot hide a dated root behind an expired copy, or behind a path the platform refused when step 4
    named the real one. Both are `NOT_DER`, as such a chain is alone, and not `DISTRUST`, so a policy that allows `NOT_DER` allows it, with the
    hit as a finding, as for L1 and L2. What is left is core §10 residual 22.
  - The cost: with the dates loaded, a chain whose first path the platform did not name takes one more validation, and two when it is refused.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **the last certificate of a path the platform or the caller named is its root only
  when it is an anchor of the snapshot or signs itself (B207).** The design takes the last one for the anchor, but a delegate can
  leave the root out, and a dated root would then go unseen. An exemption by anchor for either rule sees none on a
  path the platform did not accept, or whose last certificate is not known to be the root; such a certificate is no hit either.
  - Only a custom delegate can leave the root out: Conscrypt (read at Android 9, 10, 11 and `main`) adds the anchors to every path it returns,
    and the network security config's trust manager passes that on. revokt asks such a delegate about the path with a dated root, and
    `DISTRUST` fires when it verifies it; when it refuses it, `DISTRUST_UNCHECKED` is left (core §10 residual 22).
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **the shadow keeps the enforced verdict's path under the dates (B208).** evaluation.md §6
  gave it a path of its own whenever the dates are loaded. No policy changes what the dates say, so the path would be the same.
- 2026-12-28 (agent, M4; confirmed by the maintainer 2026-12-30): **the job and its jar (B209).**
  - The jar always holds both files. A failing rule of the dates keeps the previous release's file and turns the run red after the denylist
    has shipped; the first release has nothing to keep, so it fails.
  - NSS's commit comes from git's own ref listing of `github.com/mozilla/nss`, and the files from `raw.githubusercontent.com`: one new host,
    no token and no API rate limit.
  - A correction that repeats what NSS says is not stale while the last release says otherwise. The design's rules 5 and 6 would else
    leave no way to accept a date NSS took back or moved later.
  - A correction names the value it answers and fails once NSS has another, so one left behind cannot undo a date NSS sets again.
  - A run that would hold the last release's dates after a re-pin of NSS's licence fails as a whole. The re-pin is a person's act, and the
    failure names the licence.
  - Predicate version 2 replaces version 1 before any denylist was released.
  - The dates alone are no revocation source, so `NO_REVOCATION_SOURCE` still warns.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **embedded SCTs are ignored when the parse skipped bytes of the leaf's TBS (B220).** The design does
  not name this case. A log or a CA may have read the skipped bytes otherwise, so what was signed is not known, and guessing could only make an SCT
  fail or pass by accident. Firefox refuses such a certificate; certificate-transparency-go drops some of the bytes and refuses others. An SCT
  from the TLS extension is signed over the whole DER and still counts.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the strict list follows Chrome, not Firefox (B221).** As the design's §6.1 has it: a list with one
  wrong length counts for nothing, where Firefox keeps the items before it, and an item with bytes after its signature does not decode, where
  Firefox takes it. Two SCT-list extensions are ignored, where Firefox refuses the certificate. No leaf of the CT sample needs the laxer reading.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **an SCT's time may not pass `now`, and before 1970 every SCT is from the future (B222).** Chrome
  allows 60 seconds more; the design does not. A negative clock compared unsigned would pass every SCT, so the time is held against it signed.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the SCT reading is core §5.6, not a companion (B223).** It is short, and the evaluation (§5) is what will use it. The log list
  has its own companion.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **certificate-transparency-go is the independent reader (B224).** The Go producer oracle already pins v1.3.2, so an `sct` mode there adds
  no dependency. Its answers are recorded, as the producer's are, so `check` needs no Go. A new replay input with an SCT list needs a new recording. The
  vector for an SCT from the TLS extension is its test data (Apache-2.0), since no committed handshake holds one.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the design's four open points take its recommended answers (B210).** docs/design/certificate-transparency.md §13:
  the three CT rules reject in `STRICT` from their first release; an old or missing list rejects there too; the list is not in the seed; `CT`
  can be exempted. The log list's part builds only the third: `CT_LOGS` has no seed. The other three bind the part that adds the rules.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **every Remote Settings source downloads `ct-logs`, with no opt-out (B211).** As for `onecrl`
  and `intermediates`. A mirror that does not serve the collection reports each sync `FAILED` for `CT_LOGS`, and backs off, though its other
  datasets install. An opt-out would let an app hold rules it can never answer.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **one bad record refuses the whole list (B212).** OneCRL skips a bad record, since an entry
  less revokes less. Here a skipped log would turn good SCTs into SCTs of an unknown log, and an unread `admissible` could keep a distrusted log.
  The old list stays usable for up to 70 days.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the loaded list holds only the logs that count (B213).** Every record is checked, then
  logs with `admissible` or `crlite_enrolled` false are dropped, so no reader can forget the test. An SCT from one reads as from an unknown log.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the store segment is `ct-logs` (B214).** Segments were the enum name in lower case; `_` now
  becomes `-`, as in the collection's name. No older dataset's name has a `_`, so no stored path moves.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **a handshake never waits for the log list (B215).** Core §5.1 said the wait is for
  the *required* datasets, but the code waits for every one, and the first sync's OneCRL and intermediates are worth it: the preload can answer
  `NO_ISSUER`. So only `CT_LOGS` is left out, and §5.1 now says what the code does.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **a list with no poll time ages from the load at the latest (B216).** B169 falls back
  to the signed `<ts>`, which may be ahead of the clock and would stretch the 70 days. The bound is for `CT_LOGS` alone.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **two findings of the review are left as they are (B217).** Mozilla's signature over
  another list at the same `<ts>` reads as unchanged, for every dataset, and only the signer can cause it. A P-256 key off the curve, or odd
  parameters of an unsupported key, load, and such a log can verify nothing.
- 2026-12-28 (agent, CEL facts; confirmed by the maintainer 2026-12-30): **one table for every fact, and `cert.spkiSha256` (B230).**
  - The layout is condition-facts.md §4's. It replaces the first one and keeps `conditionFormat` 1 and `facts` 1, since neither was released.
  - `parse` takes members and facts in any order and refuses any other text that is not the smallest table: one set of answers has one
    table, so equality of tables is equality of conditions.
  - A string fact stands only beside a literal. `cert.key == cert.spkiSha256` and a computed list have no use, and the
    check of each literal needs the fact it belongs to.
  - 16,384 combinations are counted before anything is evaluated or allocated. With today's facts the 4 KiB of an expression do not reach it.
- 2026-12-28 (agent, CEL facts; confirmed by the maintainer 2026-12-30): **`restedOnUnknown` is the reported path's answer (B231).** One
  certificate can be distrusted on two paths, under a known root on one and an unknown root on the other, and there is one finding for it.
  It shows the answer that counted; for a certificate not distrusted on `Verdict.path`, the first.
- 2026-12-28 (agent, CEL facts; confirmed by the maintainer 2026-12-30): **a certificate whose key's algorithm cannot be read is a hit of
  `POLICY` (B232)**, with `key` null, where some algorithm would be one. It was `POLICY_UNCHECKED`. Both reject in both presets; `POLICY`
  can be exempted by anchor or host (condition-facts.md §8 point 1).
- 2026-12-28 (agent, CEL facts; confirmed by the maintainer 2026-12-30): **a last certificate that is not known to be the root has missing issuers
  (B233)**, as a preload certificate has (condition-facts.md §8 point 2; it settles what B197 left open for conditions).
  - Known to be the root means what it means for the dates (§4.2): an anchor of the snapshot by name and key, or self-signed.
  - Beyond the note: such a path starts the re-walk, as it does for the dates and as a preload certificate does not. No walk has shown that
    there is no better path, and one the platform verifies is as good as its own. Without it a delegate that leaves the root out would
    have every chain rejected.
  - The cost: a `<domain-config>` that trusts an intermediate gives `POLICY_UNCHECKED` under a condition on issuers, with no exemption.
  - A condition on roots the platform does not ship (`!root.isSystem`) can reject more, a leaf-only one too. A path that ends at a
    certificate with a shipped root's name and key, which the snapshot lacks and which does not sign itself, was under a shipped root and is
    now under an unknown one: `POLICY`, with `restedOnUnknown`.
- 2026-12-28 (agent, CEL facts; confirmed by the maintainer 2026-12-30): **`POLICY_UNCHECKED` looks at both paths when the dates replace the
  reported one (B234)**, the first item of #646. `DistrustOracleTest` found the case with a root whose key cannot be read. Since B232 and
  B233 it takes a certificate on a path that cannot be read at all, so `PolicyUncheckedTest` builds the two paths itself.
- 2026-12-28 (agent, CEL facts review; confirmed by the maintainer 2026-12-30): **a throw after the condition's test is complete does not set
  `POLICY_UNCHECKED` (B235).** The recommended answer of condition-facts.md §8 point 9. §4.1 said it stays set, and the code never did that.
  `ENGINE_ERROR` reports the throw. The other reading would reject in `DEFAULT` on a failing CRLite query, only when a condition is set.
- 2026-12-28 (agent, CEL facts review; confirmed by the maintainer 2026-12-30): **a path the dates put in the report fires the L1 and L2 rules of its
  own hits (B236).** Only its `POLICY` and `DISTRUST` fired, so with `DISTRUST` allowed or exempt a chain whose reported path held a
  denylisted certificate was accepted. The dates came with that (#647); it does not need a condition.
- 2026-12-28 (agent, CEL facts review; confirmed by the maintainer 2026-12-30): **the guide takes a key's hash from revokt's own parser, through
  `revokt-testing` (B237).** `openssl` and the JDK's `PublicKey.getEncoded()` write an RSA key anew, with the NULL its certificate may lack, and
  that hash matches nothing.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **judging SCTs is core §5.7, and CtUnjudged's reasons are the design's four (B240).** The order of the
  lines, the 32 checks per list, the 180 days and the "3 when in doubt" are the design's §6.3 and §6.4 unchanged.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the CT corpus test runs wherever the large corpus is, not only at night (B241).** It takes 9 s, so CI's
  `check` holds each PR to it. The list and the time are the corpus's own, of October 2026. One certificate with an SCT extension fails: a CA's
  test certificate for a `.invalid` name with an empty list, which browsers refuse too.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **a source of the log list makes every build read the platform's shipped roots, in `DEFAULT` too (B242).** They were
  read for a distrust condition only. CT excuses a root only when it is known to be added, so without them every private CA would be judged, and a policy set later
  would find them unread. A verified path consults the anchor snapshot for the same reason.
- 2026-12-28 (team lead, M3; confirmed by the maintainer 2026-12-30): **CT judges the reported path whatever its status, and an added root excuses only a path in date (B243).** The
  design says "a reported path", and names no date. A server chooses which expired certificates it sends, so on such a path the root's origin counts as unknown, and an
  exemption by anchor of a CT rule sees none, as for L1 and L2. The cost: under `STRICT` a private CA whose platform accepts a chain with an expired
  intermediate is rejected when revokt finds no path in date, and only an exemption that does not ask about the anchor, or allowing the rule, lifts it.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the verifier's failures under CT are one finding for each different one (B244).** 64 SCTs with one cause would else give 64
  findings. `VerifierError` gains `where`, as `UnsupportedAlgorithm` has, and it is `PATH` unless given.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the layer runs when all its rules allow (B245).** `DEFAULT` allows them, and the finding and the counters are how
  an app sees what `STRICT` would reject before it switches. It costs the signature checks in each handshake.
- 2026-12-28 (team lead, M3; confirmed by the maintainer 2026-12-30): **the walk's `VERIFIED`-only memo also holds SCT signatures (B246).** Without it each handshake checked them anew, about 0.7 ms for two on a
  Mac, in `DEFAULT` too, which nearly used up goal 5's 1 ms (warm p95 0.82 to 0.97 ms). With it a warm handshake costs about 0.01 ms more than without CT (p95 0.05 to 0.24 ms), and a first contact still about 0.7 ms. The key covers the whole question. The memo grows from 1,024 to 4,096 entries (about 1 MB when full), since a
  leaf brings two or three SCTs beside about one link of its own. SCTs can push out links, and the reverse, at the price of a first contact.
- 2026-12-28 (team lead, M3; confirmed by the maintainer 2026-12-30): **a source of the CT log list starts the search for a path in date (B247).** Only when the first path is out of date,
  and whatever the list's state: a private CA whose server sends its expired and its renewed intermediate must not be rejected by `CT`, `CT_UNVERIFIED` or `CT_LIST_UNUSABLE`. L1/L2 data, a condition
  and the distrust dates start it already. With the list alone a spent budget leaves the first path, where it is `PATH_BUDGET_EXCEEDED` otherwise: no evidence is loaded that expired
  certificates could hide, and `DEFAULT` would reject what it accepts without the list.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **`tlsScts` with an empty array says "asked, and none sent"; every doubt is null (B250).** The design has the three states. A client that did
  not offer the extension, or resumed a session, knows nothing, and an empty array there would turn `CT_UNVERIFIED` into `CT`, a false finding. So the KDoc, trust-managers.md and the guide say when to pass which.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **no binding passes the TLS extension's SCTs, since none can see them (B251).** Read in the JDK's, Ktor's, Conscrypt's and Android's source or byte code
  (references.md "M3: who sees the TLS extension"). revokt does not read Conscrypt's session by reflection, which only a test does. BouncyCastle's own TLS API shows the list, and `revokt-bc` stays a verifier: a binding to it would be a new dependency.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **`toString` of a request shows the list's size, not its bytes (B252).** As certificates are shown by their hash.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the CT device tests run on the emulator matrix as it is (B253).** The design names API 28, 35, 36 and 37, and the matrix has 28, 31, 34 and 36. New images are a
  change to the pinned mirror. revokt uses no CT API of the platform, so the levels should agree; the tests ran by hand on API 31 and 37. On a device a shipped root signs no test certificate, so the judged paths end at
  a CA of a `<domain-config>`, whose origin is unknown and is judged by the same row.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the guide turns CT on with four rules over `DEFAULT`, and does not suggest `STRICT` (B254).** `NO_ISSUER` is among them, as core §8 says. It tells an app that must
  start without Mozilla's server to allow `CT_LIST_UNUSABLE`, and what that costs.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **requiring CT over `DEFAULT` also rejects `PARSE_FAILED` and `ENGINE_ERROR`: six rules, not B254's four (B255).** Without them a leaf revokt cannot read, or an error,
  passes with no CT answer. Over revokt-corpus v8 `ct-seed`'s 39,094 leaves in date with a known issuer, 10 give `PARSE_FAILED`. None has an SCT, so CT refuses them anyway: 8 are intermediate CA certificates and 2 are test certificates for `.invalid` names. No
  leaf that CT accepts is lost. What stays accepted without an answer is a first list still pending, and a Merkle Tree Certificate.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **the guide's `mayConnect` returns what the policy says, not whether CT was met (B256).** A caller that wants proof asks for `CtStatus.MET` too.
- 2026-12-28 (agent, M3; confirmed by the maintainer 2026-12-30): **`tlsScts` does not copy a list over the bound, and `build()` still throws for it (B257).** The builder remembers that the last list was too long.
- 2026-12-29 (agent, CEL values; confirmed by the maintainer 2026-12-30): **a leaf time that is not a whole second from 1970 on, and a lifetime below zero, are unknown, so every value is tried (B260).** A certificate that ends before it starts has no honest lifetime, and taking it as 0
  would pass every limit. Strict DER leaves have such times never and always whole seconds, so only the second case can be met. `RevoktCel` refuses a `timestamp` before 1970 or after 9999, which no certificate revokt reads could have.
- 2026-12-29 (agent, CEL values; confirmed by the maintainer 2026-12-30): **`conditionFormat` and `facts` stay 1 with the four new facts, since nothing is published (B261).** A number or time lists where its ranges start, without the first, which is always 0. An older parser refuses the unknown names.
- 2026-12-29 (agent, CEL values; confirmed by the maintainer 2026-12-30): **the guide's lifetime example also asks that the certificate starts on 2026-03-15 or later (B262).** The Baseline Requirements (§6.3.2) allow 200 days from that day on, and 398 before it, so the bare
  `leaf.lifetimeSeconds >= 17280000` of the design would refuse good certificates issued earlier. They count the validity inclusively, so 200 days are 17,279,999 here. They go by the day of issue, which no
  condition can read: a certificate that starts earlier than it was issued gets through. The example must change when the limit falls to 100 days on 2027-03-15.
- 2026-12-29 (agent, CEL values; confirmed by the maintainer 2026-12-30): **only a fact the expression uses counts towards the 16,384 combinations, and `cert.key` then counts all 11 (B263).** Before, `cert.key` and both bools always counted. `DistrustCondition.compiled`, which only `revokt-cel` may call,
  takes the literals by fact and asks by a map of values, in place of a parameter for each fact.
- 2026-12-29 (agent, CEL host; confirmed by the maintainer 2026-12-30): **a table lists a suffix as `*.corp.example`, and an exception inside it in a group of its own (B270).** The design drops a name that answers as the rest does. For
  `dnsWithin(host.dns, "corp.example") && host.dns != "a.corp.example"` that would lose the exception, so an entry is dropped only if its hosts would be answered the same without it: `[["*.corp.example"],["a.corp.example"]]`. There is still one table for
  each set of answers. `conditionFormat` and `facts` stay 1, since nothing is published.
- 2026-12-29 (agent, CEL host; confirmed by the maintainer 2026-12-30): **an IPv6 address in brackets or with a zone is an address, so it has no name (B271).** The JDK gives a trust manager `[::1]` or `0:0:0:0:0:0:0:1` as the peer's host, by how the socket was made, and
  `getHostAddress` adds a zone. As unknown hosts, a condition on some other host would refuse them.
- 2026-12-29 (agent, CEL host; confirmed by the maintainer 2026-12-30): **a host whose last label is a number is no DNS name, `0x` and hex digits included (B272).** Resolvers read `1.2.3` or `0x7f000001` as an address, as browsers do (WHATWG URL, "ends in a number"). revokt does not guess which: the host is unknown,
  and a literal like it is refused.
- 2026-12-29 (agent, CEL host; confirmed by the maintainer 2026-12-30): **a condition and an exemption share host' and the matching of suffixes, and differ in three things (B273).** No host is any host for a condition and never matches an exemption, the strict side of
  each. For text that is no name and no address a condition tries every host, while `hostIn` and `hostSuffixIn` compare the text as it was listed; they do so for an address too, which a condition cannot name. The helpers are shipped and stay as they are. And a condition's
  literal must already be in the form of host', where the helpers normalise their entries: a compiled condition is text that people compare.
- 2026-12-29 (team lead, CEL host; confirmed by the maintainer 2026-12-30): **the name in `dnsWithin` has at most 250 characters (B274).** No name fits below one of 252, so `dnsWithin` and `==` would be two tables for one meaning, and an unknown host could be refused for a name that cannot
  exist. At 250 there are 1,482 first labels below it, more than 16 KiB can list; at 251 there are 38, which it could.
- 2026-12-29 (agent, CEL exemptions; confirmed by the maintainer 2026-12-30): **`CompiledExemption.parse` reads exactly what `toJson()` writes (B280).** `DistrustCondition.parse` reads its members in any order and with spaces. An exemption accepts what a
  rule refused, so a text that a person edited or cut is refused where that shows. Another table in the right form does not show, since `expression` is not evaluated; the app's test sees it.
- 2026-12-29 (agent, CEL exemptions; confirmed by the maintainer 2026-12-30): **an exemption must refuse a stranger: for a host and a root that are both not listed it lifts nothing, for either value of `path.platformOnly` (B281).** That is the design's check, read as "either value", so
  `path.platformOnly || host.dns == "a.example"` is refused too. It is a check of the table. How wide a named suffix or root is, and `||` between two names, stay the author's; the spec and the guide list them. One that lifts nothing is refused as well, which the design does not say.
- 2026-12-29 (agent, CEL exemptions; confirmed by the maintainer 2026-12-30): **`ExemptionContext` carries whether its root is placed, unseen (B282).** It is an internal function, asked only when a compiled exemption needs the root, since it can verify a signature. It is no property and no part of
  `equals`, and a context that was not told says no. `TestOutputs.exemptionContext` says yes, so that an app can test its exemption.
- 2026-12-29 (agent, CEL exemptions; confirmed by the maintainer 2026-12-30): **a decision after a re-walk keeps whether its reported path's root is placed (B283).** It was lost, and every last certificate then counted as placed. Until now only the paths themselves were asked, before that. A compiled exemption
  would have taken an intermediate for the root.
- 2026-12-29 (agent, CEL exemptions; confirmed by the maintainer 2026-12-30): **in a compiled exemption a host that is no DNS name matches no name, where the shipped helpers compare its text (B284).** B273 leaves the helpers as they are. An IP address is known to be no name, so `root.certSha256 == "<hash>" &&
  !dnsWithin(host.dns, "corp.example")` lifts a rule for one. Any other text is an unknown host, which cannot match by itself: a rule is lifted there only if the root alone is enough.
- 2026-12-29 (agent, CEL exemptions; confirmed by the maintainer 2026-12-30): **`anchorSnapshotId` stays 0 for a verified path when only a compiled exemption asked for the root (B285).** The exemption runs after the decision, and one inside `and` or `or` cannot be seen before. It is a debug value.
- 2026-12-29 (team lead, CEL exemptions; confirmed by the maintainer 2026-12-30): **for a compiled exemption the root of a path out of date is unknown, whatever the rule (B286).** B181 let the exemptions of `NO_SCTS`, `NOT_ENROLLED`, `ISSUER_UNKNOWN_TO_MOZILLA`, `NO_DATA`, `STALE` and
  `MTC_UNCHECKED` see it. An attack review reproduced over TLS what that allows: a public server puts an expired cross-certificate of the exempt root before its real chain, the JDK takes the real one, and the root lifts the rule. `MTC_UNCHECKED` cannot fire
  on such a path, since only the platform or the caller names a Merkle path. The cost: with a wrong clock an exemption by root does not hold, nor where the only path revokt reports is out of date. An honest server that sends its expired intermediate before the renewed one is
  exempt when anything starts the search for a second path (B247), as Mozilla's feed does, and not without; in the other order it always is. `anchorIn` and `exemptAnchors` keep B181 for now (#674).
- 2026-12-29 (team lead, CEL exemptions; confirmed by the maintainer 2026-12-30): **a key under `pkcs-1` (`1.2.840.113549.1.1`) is `RSA` (B287).** JDK 17, 21, 25 and 27 read it as an RSA key, as they do X.509's `rsa`, and of all identifiers the JDK knows it was the only one revokt did not. As `UNKNOWN` a 1024-bit key
  passed `cert.key == "RSA" && cert.rsaBits < 2048`. The lists that say what may verify or be looked up stay at `rsaEncryption`: the verifiers' key table, CRLite's profile, the content-signature floor and the key families, where such a key verifies nothing, is outside the
  profile, is refused, or is of no known family, which rules out no issuer. The strict-DER check of a key's inside stays at `rsaEncryption` and PSS: a loose key under the other two has no length, which a condition takes for any.
- 2026-12-29 (agent, #674; confirmed by the maintainer 2026-12-30): **no exemption sees the anchor of a reported path that is not in date, whatever the rule (B288).** So `anchorIn`, `exemptAnchors` and an app's own `Exemption` do what a compiled one does since B286, and
  `ExemptionContext.path` hides it in one place. Supersedes the last sentence of B181 on exemptions ("Exemptions of other rules, `exemptAnchors` among them, are unchanged") and that of B286. Over TLS on the JDK, under `STRICT` without Mozilla's feed, an expired certificate that the exempt
  root once issued for a public CA let that CA's server through for `NO_SCTS`, `NOT_ENROLLED`, `ISSUER_UNKNOWN_TO_MOZILLA`, `NO_DATA` and `STALE`, with either helper. The cost is B286's and no more: a wrong clock, and an expired intermediate first where nothing starts the search. The date check is by revokt's own clock, so a platform on another clock can still take another path.
  `Verdict.path` keeps the anchor. An app's own exemption that takes a missing anchor for a match now matches there for these rules too, as its KDoc says.
- 2026-12-29 (team lead, shared connections; confirmed by the maintainer 2026-12-30): **`.revokt(...)` always replaces OkHttp's default `hostnameVerifier` with one that asks it, so that no two hosts share a connection (B290).** `RealConnection.isEligible`
  shares only where the verifier is `OkHostnameVerifier` itself, in 4.12.1 and 5.5.1. No option, and not only for a policy that names a host: an exemption can be code, `<domain-config>` depends on the host too, and OkHttp reads the verifier once, while a policy can
  change. The cost is a handshake and a connection for each further host with the same address and certificate. An app's own verifier stays; it already stops the sharing. OkHttp's default set after `.revokt(...)` brings it back. The builder does not show its verifier, so revokt
  reads it from a client it builds and drops. Both fetchers take this verifier for the default, since a client whose TLS was replaced after `.revokt(...)` keeps it and was accepted before. Ktor's, which does not depend on revokt-okhttp, knows it by identity through
  `RevoktHostnameVerifiers` in revokt-jsse, as it knows socket factories.
- 2026-12-29 (builder, private CA guide; confirmed by the maintainer 2026-12-30): **the example asks over OCSP alone and refuses when it gets no answer (B310).** The guide's delegate trusts the private root only, sets `NO_FALLBACK`, so a failed lookup never becomes a CRL
  download, and leaves soft fail to the caller: soft fail also accepts a revoked certificate whenever somebody blocks the lookup. The cost: an app that copies the example as it is cannot connect while the responder is down. The page says so beside the option.
- 2026-12-29 (team lead, #646; confirmed by the maintainer 2026-12-30): **what a delegate must return is documented, not checked (B292).** revokt trusts the path that the platform or the caller names, so a trust manager that returns the
  server's list lets the server choose the root. #646 asked for a check that every link verifies where the last certificate is no anchor of the snapshot. It was built and taken out, for two reasons. It stops only a server that does not
  know of it, since one public root appended to the list passes. And an honest chain under a private root that the snapshot lacks, with a link the verifier does not support, a Merkle Tree Certificate's for one, would get
  `DISTRUST_UNCHECKED` or `POLICY_UNCHECKED`. Checking in full, on paths that end at an anchor too, would cost up to one signature check for each link on every handshake where something asks for the root, for a delegate that breaks
  its contract. The root rule stays: an anchor by name and key, or self-signed. The contract is in trust-managers.md, android.md, §10 residual 20, the guide and the KDoc.
- 2026-12-29 (agent, #675; confirmed by the maintainer 2026-12-30): **a verifier's throw while a named root is worked out is added to the findings when the verdict is made (B293).** The answer is lazy and asked from three places, the last of
  them an exemption, after the other findings are collected. So the decision keeps it, and hands it on when another path is reported. It stands beside any that the walk met, as those stand beside each other. The shadow shares
  the decision, so it shows the finding also when only the enforced policy asked.
- 2026-12-29 (agent, #646; confirmed by the maintainer 2026-12-30): **beside a platform path set aside as not strict DER, only a clean confirmed path spares its dated root (B294).** The spec said so and the code let a confirmed path with a L1, L2 or
  condition hit do it as well. The text is the strict side. In webpki a path with a revoked or distrusted certificate is a failed candidate like any other (`verify_cert.rs`, `build_chain_inner`: every such error goes on to the next
  one), and in mozilla::pkix too (`pkixbuild.cpp`: `CheckRevocation` and `IsChainValid`, which holds the distrust-after dates, both only record an error), so there a listed path never vouches for another. Neither uses a
  certificate that is not strict DER. upki has no such dates. Where every matcher answered, both readings reject under the presets, and differ only where the hit's rule is allowed or
  exempt. Where L1 or L2 could not be asked about the confirmed path in full, `DEFAULT`, which allows `ENGINE_ERROR`, now rejects such a chain for `NOT_DER`. A path past its date vouches only when it is confirmed, held in full and
  `Verdict.path`: `DISTRUST` also fires for one the platform refused, and that kept the platform's own root from being looked at.
- 2026-12-29 (agent, #646; confirmed by the maintainer 2026-12-30): **`DISTRUST_UNCHECKED` stays when `NOT_DER` or `PATH_BUDGET_EXCEEDED` takes the place of a path that fired it (B295).** §4.2 said that it does not fire with no path, while the
  code kept it, as onecrl.md §4 says of every rule already fired. The text changes. Dropping it was tried: under `STRICT` with `NOT_DER` allowed, a chain that ends at a preload certificate is rejected as unchecked, and a listed certificate
  that is not strict DER above it then made the chain accepted (`DistrustUncheckedTest`). A chain with no path from the start still does not fire it.
- 2026-12-29 (agent, #646; confirmed by the maintainer 2026-12-30): **the platform's own dated root adds `NOT_DER` and takes no other fired rule away (B296).** `NOT_DER` replaces the status of the path given up, and three things went with it: the rule of a spent
  budget, the second search of onecrl.md §4 with a budget of its own, and CT, which judges a reported path alone. A policy that allows `NOT_DER`, `DISTRUST` and `DISTRUST_UNCHECKED` accepted what one of them rejected. Now the replaced status's rule
  stays, as `PARSE_FAILED` did, the search runs first, and CT judges the path given up. Keeping `PATH_BUDGET_EXCEEDED` as the status was the other way: it would have allowed the dated root under a policy that allows a spent budget, and changed
  nothing for CT. Both presets reject `NOT_DER`, so none of their verdicts changes.
  The promise is about rules that fire: an exemption still sees the final path, `NOT_DER` with no anchor, so a policy whose own exemption reads the status can accept what it rejected for the path replaced.
- 2026-12-29 (agent, #679; confirmed by the maintainer 2026-12-30): **`Finding` is not sealed, and `DiagnosticCode` holds only what a diagnostic can carry (B300).** Kotlin lets a `when` expression over a sealed class go without `else`, and such a `when` breaks when a
  minor adds a subtype. A `when` statement may still name only some subtypes. webpki marks its `Error` `#[non_exhaustive]` for the same reason (`src/error.rs`). revokt's own check that each finding has a test factory was such a `when`, and is a test now. `CHANNEL_UNSET`, `CIO_ON_ANDROID`,
  `PLATFORM_TRUST_MISMATCH` and `STORAGE_UNSET` are names in the messages of `build()`, which throws, so no `PolicyDiagnostic` held one.
- 2026-12-29 (agent, #679; confirmed by the maintainer 2026-12-30): **the seams declare their checked exceptions, and no `DefaultImpls` class is published (B301).** `HttpFetcher.fetch` and `SeedOpener.open` declare `IOException`, as OkHttp's `Interceptor.intercept`
  and `Call.execute` do, and not `Exception`: a Java fetcher turns an interrupt into an `InterruptedIOException`, as revokt's own fetchers do. The trust manager's checks and `PlatformTrust.verifiedChain` declare `CertificateException`.
  `sslContext()`, `defaultDelegate()` and `build()` declare nothing: a platform that cannot make a TLS context or a trust manager is no case an app handles, so they throw an `IllegalStateException` with the cause, as OkHttp throws an unchecked error there.
  Kotlin's `NO_COMPATIBILITY` mode leaves out the `DefaultImpls` classes, which serve callers compiled by an older compiler, and there are none.
- 2026-12-29 (agent, #679; confirmed by the maintainer 2026-12-30): **`CheckedHttpFetcher` is a public type whose one member is revokt's (B302).** Kotlin infers it for `if (a) OkHttpFetcher(client) else JdkHttpFetcher()`, and with the marker on the type a local variable
  or a list of the two did not compile in an app. A public class cannot hide its supertype, so the other way was to drop the type and put the check on `HttpFetcher` itself, where every app's fetcher would show it. Java sees the member. Hidden with `@JvmSynthetic`, a Java class that
  implements the type compiles without it and fails in `build()` with an `AbstractMethodError`, so it stays visible, and the KDoc says not to implement the type.
- 2026-12-29 (agent, #679; confirmed by the maintainer 2026-12-30): **the test oracle is testing API as a whole, and Java no longer reaches revokt's own constructors and two members of `AnchorSnapshot` (B303).** `SymVerifier`, `ReferenceWalker`, `RecordedFixture` and their helpers follow revokt's walker and will change with it, and testing.md
  now names them: it spoke of the members it describes, and these are not among them. `AnchorSnapshot.createdMillis` and `preloadGenerationId` are read by revokt alone: the first is `internal`, the second,
  which revokt-jsse reads, is `@JvmSynthetic`. A Kotlin `internal` constructor is public in the class file and missing from the API dump, so the constructors of the builders, `SeedSource`, `RevoktTrustManager` and the fetchers that only revokt calls are private. `id` and `sha256` stay, since a path builder can keep what it parsed
  under them, as `PkixPathBuilderFallback` does. The whole type is internal since B306.
- 2026-12-30 (maintainer, #679): **the names of 1.0 (B304).** The maintainer decided: a name says what the thing is or does. `DISTRUST` is a date in Mozilla's store, so it is `DISTRUST_AFTER`; `POLICY`, the policy's own condition, is `DISTRUST_CONDITION`, each with its
  `_UNCHECKED` rule; `Rule.CT` is `CT_NOT_MET`, beside `CT_UNVERIFIED` and `CT_LIST_UNUSABLE`. A verdict has a `rejectingRule` and `firedRules`. `rejectStaleAfter` is `fireStaleAfter`, since the outcome of `STALE` decides what happens then. `resetState` is
  `resetStoredData`, and its KDoc starts with the rollback protection it gives up. `awaitData` is `initialDataWait`; the counters are `dataWaits`, `dataWaitTimeouts`, `dataWaitNanosTotal` and `evaluationsWhilePending`. `RevoktStatus` holds only counters, so it is
  `RevoktCounters` from `counters()`; `TrustManagerStatus` also holds the anchor snapshot's id and age, so `RevoktTrustManager.status()` stays. `SyncFailure` is `SyncStopReason`, since two of its codes end a sync as `SKIPPED`.
  `anchorCertSha256` and `anchorCertIn` say that the hash is of the certificate and not of the key. `RevoktCel.compileDistrustCondition`, `FetchResponse.Builder.addHeader` and `RevoktAndroid.syncOnForeground` follow the same rule. `DiagnosticCode.SEED_PAST_REJECT_THRESHOLD`
  stays: it is given only when `STALE` rejects. No old name is kept beside its new one, and no file or wire format changes.
  The growability gate holds the exact list, old name to new, for the rules, the layer, the dataset and one column. It takes a rename only when the old name is gone and the new one was not there before, and still compares every other cell, the order and the presets.
- 2026-12-30 (maintainer, #679): **`exemptAnchors` and `rejectedUnderEnforce` are removed (B305).** The maintainer decided: `exemptAnchors` exempted eight rules in one call, and which ones depended on the order of the calls and would have grown with each new rule. An app writes one `exempt` for each rule,
  and the exemptions guide shows them. `rejectedUnderEnforce` read as "the connection was blocked", which is untrue for an event of `Revokt.evaluate`. The event has its verdict and its enforcement, and the KDoc says what they mean together.
- 2026-12-30 (maintainer, #679): **the platform trust seam is internal (B306).** The maintainer decided: `PlatformTrust`, `PathBuilderFallback`, `PkixPathBuilderFallback`, `AnchorSnapshot`, `SystemAnchors`, `JvmPlatformTrust`, `AndroidPlatformTrust` and the builder's `platformTrust` are
  `@RevoktInternalApi`, as `revocationEngine` is. An app needs none of them: revokt detects the platform, and an app with other roots passes its own trust manager. `pkixFallback(enabled)` stays public. Making the seam public later breaks nobody.
- 2026-12-29 (agent, #681; confirmed by the maintainer 2026-12-30): **the Android chain cleaner ends the path at a self-signed anchor, whatever its basic constraints say (B322).** B45 adopted OkHttp 5's basic-constraints check as one that only keeps a presented end-entity
  certificate from signing the leaf, and took OkHttp 4.12 to agree wherever the signers are CAs. Neither holds. OkHttp 5 also asks it of the trusted root's own signature, so a root of `pathLenConstraint` 0 over a self-issued key rollover certificate or an
  intermediate, or one without basicConstraints, fails it. The cleaner then finds the same root again and appends it until it throws, and the 3-arg call refuses a chain that the delegate accepted and OkHttp 4.12 cleans. The limit does not bind there: revokt's walker, like webpki, does not apply an anchor's basicConstraints either (W7), and the delegate accepted the presented chain. It did not necessarily accept it by the path returned: the cleaner builds its own, by names and signatures and
  without dates, so with two certificates for one name and key it may return the other one. That is so of every path the cleaner makes, and in OkHttp. A second call to the delegate would not settle it, since a plain delegate may again build another path. So revokt returns the path with the root once. This is the one place where the cleaner is looser than OkHttp 5. The check on presented signers stays,
  so an end entity still signs nothing into the path.
- 2026-12-29 (agent, #681; confirmed by the maintainer 2026-12-30): **a name is charged only for the subtrees of its own form, and the comparison bound stays (B321).** One honest chain spent the 250,000 comparisons: 500 dNSNames, each in one of 500 permitted subtrees, are exactly
  250,000, and the leaf's subject, a directoryName, was charged for each subtree although no dNSName subtree can match it. webpki charges those too (`subject_name/mod.rs`: the charge comes before the forms are compared), so it refuses this chain; mozilla::pkix has no bound. The
  names and the subtrees are now held by form, so a pair of two forms is never visited, and there is no uncharged comparison work; the grouping is linear in the names, and a fallback path's names are grouped only when an issuer has constraints. Skipping such a pair uncharged in the old loop would have let a server make the walk skip without limit. The bound itself
  stays: it is what keeps a server's own names and constraints from costing CPU without limit, and past it no path is known, so allowing would let a server choose to go unchecked. Corrected with it: goal 3, §10 residual 4 and the reason B139 gives, which said that only junk
  reaches a budget. 501 dNSNames under 500 dNSName subtrees still do, in an honest chain. Declined: ending the loop at the first permitted match, which neither reference does and which would let a malformed subtree after it pass.
- 2026-12-29 (agent, #681; confirmed by the maintainer 2026-12-30): **with no path, CRLite is asked about the leaf under each presented key, and only `REVOKED` under a key that signed it counts (B320).** `DEFAULT` allows `NO_ISSUER`, and step 7 had no
  key to ask about there, so the leaf's revocation was not looked up although its issuer was presented. B180 already tests the presented certificates by L1 and L2 on that status, for the same reason. webpki (and upki behind it) and Firefox have no such case: a chain with no path fails
  there, so nothing is left to look up. The signature decides which key is the issuer's, since a filter's answer for a key and a serial that do not belong together says nothing. The filter is asked first because it is cheap and a revocation is rare: a leaf that is not
  revoked costs no verification, and the bound is 7 of each. Accepted: a server that presents its issuer under an encoding of the key that Mozilla did not index can get a false `REVOKED`, since the signature verifies under both. That takes no path, that
  encoding and an arbitrary answer at once, and a found path has the same residual (§10 residual 14). Other answers are not findings, so `STRICT` and a policy that rejects `NOT_ENROLLED` or `NO_SCTS` say what they said. `STRICT` with an exemption for `NO_ISSUER` now rejects a revoked leaf as well, since `REVOKED` is not
  exemptable. Not covered, and stated in §10 residual 15: an issuer that is not presented or that the parser rejects, and a signature the verifier refuses. Declined: trying the snapshot's anchors too, a query for each of about 150 keys for a leaf an anchor issued directly.
- 2026-12-30 (agent, #155; confirmed by the maintainer 2026-12-30): **the 18 composite ML-DSA OIDs are a key family of their own (B330).** RFC 10073 (November 2026) and IANA's registry fix them as `1.3.6.1.5.5.7.6.37` to `.54`, one OID for the key and the signature. §3 already gave composites the rule "key OID equals signature OID",
  but `KeyFamily` had them as unknown, which fits everything. All 18 are mapped, those with a brainpool curve or Ed448 too, since the family says what a key can have made and not what the provider verifies. The order of candidates changes, and one answer: with no path (B180), an RSA or EC anchor on the OneCRL, the CRLSet or the denylist
  no longer counts as the possible issuer of a certificate under a composite signature that the verifier could not decide. Such a key cannot make that signature, as an EC key cannot make an RSA one. OIDs of earlier drafts stay unknown.
- 2026-12-30 (agent, #270; confirmed by the maintainer 2026-12-30): **the settings audit reads the merge settings through GraphQL, and only the bypass list may go unread (B340).** REST gives the seven merge settings only to a token with contents: write, so the audit's token, which has Administration: read,
  got null for each, and the audit reported a difference every week. A wider token would let a weekly job write to the repository in order to read it. GraphQL gives them to any token that can read the repository. So a merge setting that comes back null is now a difference with or without
  `RULESETS_AUDIT_TOKEN`, also when the committed file holds null too.
- 2026-12-30 (agent, #162; confirmed by the maintainer 2026-12-30): **a §9 row whose tests cover only some of its columns is listed "in part" and not counted (B341).** `specStatus` ticked a row as soon as any test carried its id, so a row with the walk alone read as done. Such a test now says `(<id>, part)` in its name.
  That is (aq), (ar) and (as) today: their walk is checked, and their status and reason with the fallback disabled, but not their path fields and verdict. The count goes from 88 to 85 once, as a correction; the ratchet holds from there. Reading the columns from the tests themselves would have needed a table of columns for each row, to be kept by hand.
- 2026-12-30 (agent, #239; confirmed by the maintainer 2026-12-30): **the previous Conscrypt of the matrix is 2.9.0, not 2.8.0 (B350).** §9.2 names the current and the previous minor. Its roll rule, "keep the old until its support ends", would add 2.8.0 as a third, which the
  build does not wire, and Conscrypt states no support period. 2.8.0 stays on the classpath of the Android unit tests, where Robolectric 4.18 brings it. The maintainer approved the key `3EC80CAD1A3D50AFBBEFC136C2B98E64C61147AC` for 2.9.0 and 2.10.0, and tag `v9` of revokt-corpus.
- 2026-12-30 (maintainer): **the 114 entries marked "confirmed by the maintainer 2026-12-30" are confirmed as built.** They carried "for the maintainer to confirm" until then. Eight that an app can notice were put one by one: B182, B200, B211, B255, B288, B290, B292 and B320.
  Six more stay open, since their marks are worded differently and were left out of the count the maintainer was given: B92, B193, B194, B195, B196 and B198.
- 2026-12-30 (maintainer, #703): **every anchor snapshot build reads the platform's shipped roots, whatever the policy and the sources (B351, replaces B198 and widens B242).** An app with Mozilla's feed did already, for CT. One without
  it could set its first condition late, and then no root was known to be added for the rest of the instance's life. Now the answer does not depend on what the app configured, and the lazy read is gone. The cost, for an app with neither: about
  1 ms on the JDK and 35 ms on an API 37 emulator (B198's figures), on the thread that builds the snapshot. After a read that fails, the snapshots built from then on still know no root to be added.
  Left, as with the feed before: a root the platform dropped between the making of the delegate and the first read looks added. Reads now take turns, since two builds at once could miss each other's.
- 2026-12-30 (maintainer, #703): **the last six pending entries are settled.** B92, B193, B194, B195 and B196 are confirmed, and B198 is replaced. For B194 the guide now names the setting that connects when a condition could not be checked, and its risk; both presets still reject.
- 2026-12-31 (agent, #387): **the Baseline Profile names packages, not recorded methods (B352).** A recorded profile needs a new device run after each change, by hand or with a generator module and the macrobenchmark libraries, or it goes stale
  without a sign. Rules such as `dev/revokt/engine/parse/**` stay right as the code changes, and a test fails when a package is renamed or a new one is neither in the profile nor left out by name. R8 renames the rules with the classes. The cost is some compiled code that
  a start does not need. Measured on an emulator, `start()` took 711 ms instead of 819. `androidx.profileinstaller` is 1.4.0, the version the build had already verified, and not 1.4.1.
- 2026-12-31 (agent, #714): **an email address is read once, not capped (B354).** A cap on its length would also bound a comparison, and RFC 5321 has one (64 octets before the `@`), but mozilla::pkix has none, so revokt would refuse a chain Firefox
  accepts. An address is read when its certificate's names are first needed. Where names and subtrees are both long, one check is bounded by the bytes presented and the comparisons it charges, and a walk makes it once however many paths meet it. The
  comparisons are still charged for each path, so the number a walk may spend stays as webpki's and no verdict changes.
- 2026-12-31 (agent, #706): **an engine's `formats` and `name` never change (B353).** The spec said that revokt reads each once per instance. It read `name` twice, and `formats` again at a seed load and a sync, as a review found. Passing the first values through the loader and the
  evaluator would guard against an engine that changes its mind, and the seam is internal: both engines return constants. So the interface now asks for the same answer at every read.
- 2026-12-31 (agent, #705): **a read remembers that a directory is not another store's (B355).** A start over a synced store reads 1,962 blobs and asked three directories for a `.lock` at each: 5,881 questions, about 95 ms of a start of 720 on an emulator. Now it asks 28, in 1 ms. Creating a `.lock` changes its directory's
  modification time, so the answer holds while that time and the file key stay the same. A time under 10 s old is not relied on, since a second change within the file system's clock tick could leave it as it is. Only someone who may write to the store can set the time back, and they can
  rewrite it anyway. The shipped roots are still read beside the delegate's (about 23 ms): B351 needs both, and the platform gives no cheaper way to tell them apart.
- 2026-12-31 (maintainer, #722): **an event says what asked for it, and two traps are documented, not removed (B356).** `RevoktEvent.origin` is `TRUST_MANAGER` or `DIRECT` (`Revokt.evaluate`), so a count of refused connections can leave manual checks out. The counters stay
  one total. `Revokt.evaluate(chain, host)` keeps its name, and the first line of its KDoc says that it does not check the host. `RevoktEvent.toString()` keeps the host and the serial, which help debugging, and its KDoc and the README warn of it.
- 2026-12-31 (agent, #728; the maintainer asked for the binding and approved the keys): **Netty gets a binding of its own, which gRPC over Netty uses too (B357).** Of the clients in the guide, Netty is the one whose plain wiring is unsafe: `SslContextBuilder` takes a trust manager and then resumes
  sessions revokt cannot end, and a `JdkSslContext` over a given `SSLContext` checks no host. The others take `revokt.sslContext()` and check the host themselves, by their documentation. `revokt-netty` is one function that returns a context, since Netty's builder takes no `SSLContext` to put
  into it. It compiles against 4.1 and is tested on 4.1 and 4.2, as OkHttp 4.12 and 5 are (B39). The wrapper is Netty's own `DelegatingSslContext`, which is not a `JdkSslContext`; gRPC asks only for `h2` among its protocols. An engine without a host fails rather than going unchecked. Each call makes a context outside `sslContext`'s memo: with Conscrypt as the default provider, an engine would otherwise resume the session of a server that OkHttp, over the same context, had refused for its host after the handshake (found in review). No separate gRPC
  module: over OkHttp it takes the context's socket factory, and `grpc-netty-shaded` renames Netty's packages, so no adapter for it can share this one. Netty's key is trusted for the exact versions, and gRPC's for the tests' only.
- 2026-12-31 (agent, #730): **`sslContext()` makes a new context at each call, and the memo is gone (B358).** The memo let clients over one delegate resume each other's TLS sessions, which saved a handshake for each host. But a session says nothing of who checked what, and with Conscrypt
  a client that checks the host in the handshake resumed the one OkHttp had left after refusing the host. Declined: separate contexts for sockets and engines, since an app's own engine code can check late too; and a separate context for the bindings at risk alone, since `java.net.http`
  takes `sslContext()` itself. OkHttp makes a context for each client it builds without one, and rustls keeps its resumption store in each client's configuration. The cost: two clients over one delegate each make a full handshake, and an app that calls `sslContext()` for each connection resumes
  nothing; the guide says to keep one. An app can still share a context by hand, which the KDoc, the guide and trust-managers.md warn of. B357's separate context needs no function of its own any more.
