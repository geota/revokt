# Corpora

Two kinds (CONTRIBUTING §3):

- **Committed** under `corpus/`, a few MB at most, listed in `corpus/manifest.sha256`; `verifyCorpusManifest` checks it on
  every `check`. Regenerate the manifest only in a PR that admits entries: `./gradlew writeCorpusManifest` (lands with
  the first corpus entry; until then the manifest is empty).
- **Large**, in the public `revokt-corpus` repository (CT leaves, `x509-limbo`, the D7 and issuer corpora, spec §9.2),
  pinned by tag and by its manifest's SHA-256 in `gradle/corpus-pin.properties` (a protected path): the manifest is
  committed in revokt-corpus and bound here by its hash, which is how §9.2's "committed SHA-256 manifest" holds for it.
  CI's `check` jobs check the tag out into `build/corpus` (cached by the pin); `-Prevokt.corpus=build/corpus` makes
  `verifyCorpusManifest` check the manifest against the pinned hash and every file but the root's `README.md` against
  the manifest, and adds the corpus to the replay, which reads only manifest-listed paths. Its `v*` tags are immutable
  (a ruleset on the repository); a new corpus, or regenerated replay data, arrives under a new tag through a revokt PR
  that updates the pin. Locally: `git clone -c core.autocrlf=false --depth 1 --branch <tag>
  https://github.com/geota/revokt-corpus build/corpus` (`v1` has no `.gitattributes`; from `v2` the repository marks
  every file `-text`).

| Pin | Value |
|---|---|
| `revokt-corpus` tag | `v9` (`gradle/corpus-pin.properties`, with its manifest's SHA-256): `x509-limbo/` at C2SP/x509-limbo@`554528a`; `issuer/`, the issuer corpus's snapshots of 2026-10-25; `ct-seed/`, the CT seed corpus (65 589 log-sample leaves and 71 614 crt.sh leaves, 132 041 of index issuers); `remote-settings/`, the `cert-revocations` changeset of 2026-11-19 and its x5u chain (#113); and `replay/` (their goldens and records, and from `v8` each emulator image's recording of them, `android/<key>/`, #472; `v9` changes only the Conscrypt versions the records name, #239) |

### The large corpus in the replay

With `-Prevokt.corpus=<checkout>` the build passes the checkout to the tests (`ExternalCorpus` in `revokt-engine`'s
jvmTest; the tree but its `.git` is a test input, and the test heap is 4 GB). The replay then covers its inputs too:

- **Inputs**: each distinct certificate of `x509-limbo/limbo.json`'s testcases (trusted, intermediates and peer), named
  `x509-limbo/<sha256>`; one the committed corpus already holds keeps its committed name and goldens.
- **Issuer corpus** (`issuer/`, spec §9.2 revision 42): every distinct certificate of each snapshot, named
  `issuer/<sha256>` (one the replay already holds keeps that name): CCADB's `MozillaAllUnexpiredPEMs` report (the
  producer's source), CCADB's PEM export by `NotBeforeYear` beside its all-records export, Mozilla's `intermediates`
  attachments bundle, the matrix JDKs' `cacerts` and AOSP's `ca-certificates`. `issuer/PROVENANCE` gives each file's URL,
  retrieval time and SHA-256. Each the large corpus holds has an `ISSUER_CORPUS` record naming its snapshots (the committed chain fixtures
  CCADB also lists have none, since a committed record cannot need the large corpus), and it is never a D8-gap entry
  (a v1 root has no basicConstraints). `ProducerSpkiCheckTest` is the producer SPKI check: SPKI agreement with oracle
  4's `ct` path over the issuer corpus, and coverage of each index of the fixture generation (`corpus/clubcard`). An
  index key no snapshot covers needs its certificates fetched from CT by SPKI hash and admitted (none so far).
- **CT seed** (`ct-seed/`, spec §9.2 revision 45): the seed corpus's CT leaves, named `ct-seed/<sha256>`, in two sets of
  16 shards `<0-f>.tsv.gz`. `ct-seed/logs/` is the random log sample of `tools/ct-seed/collect.py` (`sample.json` records
  each log's checkpoint or signed tree head and the tiles and index ranges read) without the CT test traffic that
  `tools/ct-seed/drop-test-issuers.py` drops. `ct-seed/crtsh/` is the top-up of `tools/ct-seed/topup.py`: for each key
  of `ct-seed/index-keys.txt` (the fixture generation's index keys), crt.sh's most recently issued unexpired
  certificates of that issuer that cannot issue certificates, each kept only when its signature verifies under the
  key, with `crtsh.json` recording every key's crt.sh CAs, counts and the ids kept. A leaf is of an index issuer when
  the test JDK verifies it under an index key (`IndexIssuers`). `CtSeedTest` checks the key list against
  `corpus/clubcard`, the top-up against `crtsh.json`, each top-up leaf against §9.2's definition (its kept key by
  issuer name and signature, valid at the start, issued in the 400 days before it, not a CA, v3, at most 120 per key,
  no TBSCertificate twice in the seed) on the test JDK, and that the seed holds at least 100 000 leaves of index
  issuers. A tag before `v5` has one `ct-seed/leaves/` (before `v4`, one
  `leaves.tsv.gz`), which the replay rejects. RecordsTest records the D8 gap over the unexpired leaves of index issuers
  by clause per matrix JDK in `revokt-engine/.../parse/ct-seed-gap.tsv` (the records writer writes it; a stale line
  fails), which `specStatus` shows in `docs/dev/status.md`; the 10^-4 re-decision is the spec's.
- **Goldens and records** for those inputs, and for the bytes an oracle reads for them, are in `replay/` of the corpus:
  `3a/`, `3b/`, `producer/`, `zlint/` (the committed files' formats, gzipped, in 16 shards `<0-f>.tsv.gz` by the
  key's first hex digit so that no file nears GitHub's 50 MB; a tag before `v4` has one `<name>.tsv.gz`) and
  `records.jsonl`. The readers merge them with the committed ones, so D1–D3, D6, D8 and the records run over both.
  `android/<key>/` holds each emulator image's recording of these inputs (#472, "The instrumented tier" below).
- **Recording**: set `REVOKT_CORPUS` to a revokt-corpus working tree for both recorders (below), never
  `-Prevokt.corpus`, which they reject. Each golden goes to the corpus that holds its input, and the records writer
  splits the records by path; the committed files come out unchanged where the committed corpus did not change, and a
  key or record found in both corpora fails the replay. The `.gz` files are written with `gzip -9n`; the recorded ones
  came from macOS's Apple gzip, and another gzip changes their bytes (not their content), so record on macOS or accept
  a new tag. Then regenerate the corpus's manifest (its README, "Manifest"), commit and tag the corpus, and update the
  pin with the new manifest hash in one revokt PR. D8-gap entries no rule justifies get their written justification
  from the corpus's `tools/limbo-gap-justifications/`; the writer keeps it on every later run.
- **Cross-engine suite** (#142, test-plan.md §9.3; nightly `native` job): `revokt-engine-upki`'s `CrossEngineSuiteTest`
  reads `ct-seed/` and `issuer/` under `-Prevokt.corpus` and turns each CT seed leaf of an index issuer into one
  `CrliteQuery` (the index key, revokt's `rawSerial` and §9.2 SCTs), asked of the Kotlin and the upki engine. The issuer
  is the leaf's pairing as `CtSeedTest` makes it (no walk: the corpus holds leaves, not chains).
- **Remote Settings** (`remote-settings/`, #113): `cert-revocations/2026-11-19/changeset.json`, the CRLite changeset as
  served (both channels' records), and `x5u.pem`, the x5u chain its signature names, as served. They are not replay
  inputs. `JsonAllocationTest` holds the changeset to the 4·len + 64 KiB budget beside the intermediates changeset, and
  `RemoteSettingsCorpusTest` checks that the chain validates to the default pin (`MozillaRemoteSettings.DEFAULT`, spec
  Appendix A), and fails once its terminal is replaced.
- **Coverage**: the ubuntu `check` jobs measure the Kover parser gate with the large corpus included; `check-os` (macOS,
  Windows) runs it over the committed replay alone, the measure §9.2's acceptance names.

## Admission

Every entry gets a record (spec §9.2 "Corpus record schema"): `{sha256, path, revokt: {outcome, rawSerial, spkiSha256,
scts[]}, oracles: [{id, version, outcome, fields | unavailable}], class, divergence?, keyability: {parser, clause, zlint}?,
justification, added}`; the spec's schema is authoritative. Goldens for oracles 3a,
3b and 4 are computed by the nightly native job at admission so the PR replay needs no Rust or Go.

## Parser replay records (`revokt-engine/src/jvmTest/resources/dev/revokt/engine/parse/records.jsonl`)

The records of the parser replay corpus (`ProducerCorpus`), one JSON object per line, sorted by path and class. An input
has one record per class it is admitted under. `RecordsTest` recomputes every class from the replay on the test JDK
and requires the committed records to equal it, field for field:

| Class | Admitted for | Depends on a platform oracle |
|---|---|---|
| `D1_DOM` | a platform-accepted input outside the D1 domain: oracle 4 rejects `canon(encoded)` or keys other bytes, or a rule (`[0]`, or bytes that are not strict DER and have no canon) | yes |
| `D2_REENCODE_ALLOW` | a parsed input whose SPKI a platform oracle re-encodes under one of the allow-list's three rules (§9.2 D2: every header minimal; or that and NULL parameters added, revision 41; or explicit EC parameters without their X9.62 seed, #472) | yes |
| `D3_DIVERGENCE` | a parsed input in a 3a divergence class (`3A_HEADER_LAX`, `3A_TBS_LAX`, `DUPLICATE_EXTENSION`), or in a Conscrypt one (`CONSCRYPT_TBS`, `CONSCRYPT_TIME_OFFSET`: Conscrypt drops a `UTCTime` differential, revision 41; `CONSCRYPT_TIME_JULIAN`: Conscrypt reads a pre-1582 time in the Julian calendar, revision 44), or hand-recorded as `FIREFOX_SCT_STRICT` on the D7 cases that mark it | the 3a and Firefox classes no; the Conscrypt ones yes, per Conscrypt version |
| `KEYABILITY_GAP` | an end-entity input in the D1 domain whose read parses outside the keyability profile (the D8 gap), when, on that oracle version, it has no other class | yes |
| `D7_LENIENCY` | an input that carries a case of §9.2's D7 list (`D7Corpus`: each case, its inputs and revokt's required outcome where the spec states one, which `D7Test` asserts); the justification names the cases | no |

- **`revokt`** is revokt's parse of the input bytes `b`; where the bytes read differ, the classes are decided on those.
- **Platform oracles** have one entry per version: oracle 1 per matrix JDK (its feature release), oracle 2 per Conscrypt
  release and per emulator image (its system-image revision; on the large corpus's records where the pinned tag holds
  the image's large-corpus recording; below). Each has `read`, the SHA-256 of the bytes revokt reads where they differ from the input, and, on an
  oracle-dependent record, `holds`: whether the class holds on that oracle version. A record counts on a run where an
  entry of that run's versions holds. Oracles 3a and 3b carry their golden's outcome for the input, and oracle 4 its
  outcome for `canon` of the input, or of the bytes read (`read: …`) where the input has none. The spec's `fields |
  unavailable` are not recorded: the replay fails on any platform getter that throws on the committed corpus, so none is
  unavailable there; they arrive with the secondary corpus (#15), where the 0.1 % rate applies.
- **`keyability`** (`parser`, `clause`, `zlint` as `<errors> <fatals>` or `unparseable`/`panic`) rides on every record of a
  D8-gap input, whatever its class.
- **Justifications**: a rule-based one (the producer's error, the D1-dom rule, the divergence class, the re-encoding rule,
  the zlint errors) is compared too, so a changed reason fails. A record whose rule yields none (a D8-gap entry with no
  zlint error, a release blocker under §9.2) carries one written by hand.
- `ISSUER_CORPUS`: every issuer-corpus certificate, its justification naming its snapshots. `FUZZ_FINDING` records
  arrive with the secondary corpus.
- **D7**: the cases already held for another reason (boundary, variants, envelope, `d3/`, `unsigned/`, `fuzz/`) are named,
  the rest are built on a valid key as `d7/<name>`. A D7 input in the D8 gap keeps its keyability and the gap's rule:
  where that yields none (no zlint error), the record needs a justification written by hand, as any gap entry does.
  The D7 SCT cases where Firefox fails the whole list, or mozilla::pkix rejects the certificate, while revokt extracts
  pairs (§9.2 D3) also get a hand-recorded `D3_DIVERGENCE` record, class `FIREFOX_SCT_STRICT`, which no oracle
  observes.
- The large corpus's records are in its `replay/records.jsonl`. Its D8-gap entries with no zlint verdict (zcrypto cannot
  parse them) or no zlint error carry justifications written per entry from the form that fails the clause; spec
  revision 46 keeps K6, K7 and K8 narrow for the lint-clean ones (#57).

Regenerate with `native/producer-oracle/record-goldens.sh` after `native/revokt-oracle/record-goldens.sh` (with
`REVOKT_CORPUS=<revokt-corpus working tree>` for both when the large corpus's data must change too). It runs the
writer once per JDK in `REVOKT_RECORD_JDKS` (by default the JDKs of `gradle/oracle-matrix.properties`) and once on the
matrix's previous Conscrypt (`jvmTestConscryptPrevious`), merging each run's view: `added` dates and hand-written
justifications are kept, rule-based justifications are recomputed, entries of versions that have left the matrix are
pruned, and a new D8-gap entry with no zlint error gets none, so the replay fails until one is written by hand.

**SCTs.** `producer/sct.tsv` holds certificate-transparency-go's reading of every committed replay input that revokt parses and that has an SCT-list
extension, and of one logged certificate (spec §5.6).
When such an input is added or changed, `SctOracleTest` fails until `sh native/producer-oracle/record-sct-goldens.sh` has run.

### The instrumented tier (#386)

Oracle 2 on each emulator image of `gradle/oracle-matrix.properties` is a **recording**:
`revokt-engine/src/jvmTest/resources/dev/revokt/engine/parse/oracle/android/<key>.tsv` (`28`, `31`, `34`, `36`,
`36-userdebug`). It holds the image's version (its system-image revision, `<tag>/x86_64-<api>_r<n>`, the file under
`sys-img/` without `.zip`), what the device reported beside it (build fingerprint, Conscrypt APEX version,
`CertificateFactory` provider), one line per committed corpus input (`I`: outcome, `getEncoded()` where it differs from
the input, revokt's parse of the bytes read, and the platform view D2 compares where it differs from revokt's,
`PlatformObservation`) and the SHA-256 of each certificate of the device's issuer store (`S`). The test APK carries the
committed corpus (1 842 inputs; about 175 KB deflated), which revokt-engine's `deviceReplayBundle` task writes into the
APK's `replay/` assets with the matrix's images and their recordings. The large corpus is too large for the APK; its
recordings are in revokt-corpus (below).

- On the device, revokt-android's `CertificateFactoryReplayTest` computes the image's recording with the code the JVM
  replay uses (`src/platformView`, compiled by both) and fails until the committed one is equal: a new corpus input, a
  Conscrypt APEX that changes an outcome, or a new image revision. It has no recording mode: nothing switches it from
  comparing to writing, every field but the comments is compared (version, fingerprint, APEX, provider, observations,
  issuer store), a missing recording or a device outside the matrix fails, and a recording reaches the repository only
  by a commit. It also holds the issuer store's read-back to D1 and D2 at zero tolerance on the device.
- On the JVM, `AndroidImageReplayTest` runs every `PlatformReplayTest` check over each recording as oracle 2 at the image's
  version (`RecordedOracle`), and requires a recording for every matrix image; `RecordsTest` records the classes that hold
  on an image under its version, so the records writer must run after a recording changes. Its self-test records the uber
  Conscrypt through the same code and replays it as the live oracle does.
- **Regenerating a recording**: label a PR `run/android`. Where a recording is stale the device test fails and logs the
  one it computed, gzipped and in base64, under the logcat tag `revokt-replay`: a line `<key> sha256 <hex> chunks <n>`,
  then `<key> <i>/<n> <chunk>` per chunk; the failed job uploads its logcat as the `android-<key>` artifact
  (`android-logs/logcat.txt`). Rebuild the file with the script below, which stops unless all `<n>` chunks are there
  and the gzipped bytes hash to `<hex>`. A file cut anyway fails `check`: a recording ends in an `E` line counting its
  `I` and `S` lines. Then re-record the goldens a new read needs (`native/revokt-oracle/record-goldens.sh`, then
  `native/producer-oracle/record-goldens.sh`, which also runs the records writer):

  ```sh
  set -euo pipefail
  key=34 log=logcat.txt out=revokt-engine/src/jvmTest/resources/dev/revokt/engine/parse/oracle/android
  read -r want n <<< "$(grep " revokt-replay: $key sha256 " "$log" | tail -1 | sed 's/.* sha256 \([0-9a-f]*\) chunks \([0-9]*\)$/\1 \2/')"
  grep " revokt-replay: $key [0-9]*/$n " "$log" | sed 's/.* revokt-replay: //' | sort -u -n -t ' ' -k2 > chunks.txt
  [ "$(wc -l < chunks.txt | tr -d ' ')" = "$n" ] || { echo "chunks missing: $(wc -l < chunks.txt) of $n" >&2; exit 1; }
  cut -d ' ' -f3 chunks.txt | tr -d '\n' | base64 -d > "$key.tsv.gz"
  [ "$(shasum -a 256 "$key.tsv.gz" | cut -d ' ' -f1)" = "$want" ] || { echo "SHA-256 mismatch" >&2; exit 1; }
  gunzip -c "$key.tsv.gz" > "$out/$key.tsv.new" && mv "$out/$key.tsv.new" "$out/$key.tsv"
  ```

#### The large corpus on the instrumented tier (#472)

Oracle 2 on each image over the large corpus (177 824 inputs) is a recording in revokt-corpus,
`replay/android/<key>/<0-f>.tsv.gz`, bound by the corpus manifest and pinned with its tag. Each shard is a recording of
its own in the format above: the `@` fields, the `I` lines of the inputs whose SHA-256 starts with its digit in corpus
order, no `S` lines (the issuer store is the committed recording's) and its `E` line.

- **On the device.** The android job checks the pinned tag out (check's cache entry, restored and never saved, D13) and
  runs `./gradlew verifyCorpusManifest :revokt-engine:deviceLargeBundle -Prevokt.corpus=build/corpus`, which writes
  `revokt-engine/build/deviceReplay/large` (about 150 MB): `inputs/<0-f>.tsv.gz` (`<name> TAB <base64 DER>` in corpus
  order), `inputs.tsv` (each shard's line count and the SHA-256 of its uncompressed bytes) and `recordings/<key>/`, the
  pinned recordings. It `adb push`es the directory to `/data/local/tmp/revokt-large`. revokt-android's
  `LargeCorpusReplayTest` streams each shard through the shell (`cat`; an app cannot read `/data/local/tmp`), records
  every input with `PlatformObservation.observe` into the test APK's `files/revokt-large/<key>/`, and fails until the
  pinned recording is equal in every line but the comments. A missing bundle, a shard read short, a crash or a missing
  recording fails; as for the committed corpus there is no recording mode. connectedCheck leaves the APKs installed
  (`-Pandroid.injected.androidTest.leaveApksInstalledAfterRun=true`), and the job reads the shards back with `run-as`
  (the test APK is debuggable) and uploads them, passed or failed, as the `android-large-<key>` artifact, laid out as
  under `replay/` (`android/<key>/<0-f>.tsv.gz`, about 16 MB). Measured on an arm64 API 31 emulator on an Apple
  M-series laptop: the push under a second, the replay 31-35 s.
- **On the JVM.** Under `-Prevokt.corpus` each image's oracle 2 covers the large corpus too (`AndroidImages.large`).
  `AndroidImageReplayTest` requires a large-corpus recording for every matrix image at its revision, from the device its
  committed recording names (fingerprint, APEX, provider), holding the large corpus shard by shard in corpus order, and
  each shard exactly what the device's encoder writes; the replay tests then run over the large corpus on every image,
  and `RecordsTest` gives the large corpus's records an entry per image.
- **Regenerating.** Label a PR `run/android` (or take the nightly's run). Unzip each image's `android-large-<key>`
  artifact into a revokt-corpus working tree's `replay/`, run the golden recorders with `REVOKT_CORPUS` naming that
  tree (a read the corpus has no goldens for needs them, and the records writer adds or changes the image entries of
  `replay/records.jsonl`), regenerate the corpus manifest, commit and tag it, and update `gradle/corpus-pin.properties`
  in one revokt PR. `v8` holds the first recordings (run 47598566775 of #472); a tag without one for a matrix image
  fails `check` under `-Prevokt.corpus` ("every matrix image has its large-corpus recording").

## Clubcard corpus (`corpus/clubcard/`)

The recorded form of the §9 end-to-end oracle for the clubcard port: `(filter, issuer, serial, scts) → status`
goldens produced by `clubcard-crlite 0.6.2` through `native/revokt-oracle`, replayed by
`ClubcardCorpusReplayTest` with zero tolerance. One directory per entry with the filter bytes (`*.filter*`, every
encoding of the same filter), `goldens.tsv` and `record.json`:

```
goldens.tsv   issuer_spki_hash_hex \t serial_hex \t log_id_hex:timestamp[,…] \t Good|Revoked|NotCovered|NotEnrolled
record.json   {entry, filters: [{path, sha256, source}], queries: {generator, seed, count}, oracle: {crate, version,
               tool, commit}, added}
```

| Entry | Filters | Goldens | Source |
|---|---|---|---|
| `synthetic` | `synthetic.v3.filter`, `synthetic.v4.filter` | 2171 | `revokt-oracle build-synthetic`: 5 issuers × 2^12 serials, one inverted block, one empty block, coverage edges |
| `compat-delta` | `20261021-1-compat.filter.delta` (v3, as served), `.v4` (oracle transcode) | 1500 | Mozilla Remote Settings `cert-revocations`, attachment hash in the record |
| `compat-full` | `20261017-1-compat.filter` (v3, as served) | 2048 | same collection; 1.5 MB, the one large committed fixture; the first 48 queries are its 24 exception serials and a one-bit sibling of each |

Regenerating (a maintainer, after an oracle or upstream change; the nightly native job will take this over):

```
cargo build --release --manifest-path native/Cargo.toml -p revokt-oracle
native/target/release/revokt-oracle build-synthetic corpus/clubcard/synthetic
native/target/release/revokt-oracle gen-queries <filter> <count> <seed> queries.tsv
native/target/release/revokt-oracle goldens <filter> queries.tsv corpus/clubcard/<entry>/goldens.tsv
./gradlew writeCorpusManifest
```

Reproducibility. `gen-queries` is deterministic for a seed (coverage is sorted before sampling; it is a `HashMap`
upstream), so `goldens` over a real filter and its recorded seed reproduces the committed file byte for byte.
`build-synthetic` is not: `clubcard`'s builder draws from `thread_rng`, so a rebuild yields a different filter (its
queries are the same). Check the committed synthetic pair by replaying it, never by rebuilding:

```
cut -f1-3 corpus/clubcard/synthetic/goldens.tsv > q.tsv
native/target/release/revokt-oracle goldens corpus/clubcard/synthetic/synthetic.v3.filter q.tsv g.tsv
cmp g.tsv corpus/clubcard/synthetic/goldens.tsv
```

Coverage gaps, stated so they are not mistaken for checks: `compat-delta`, the only real v4 data, has no `Revoked`
golden and no inverted block (982 of its 1030 blocks have `approx_filter_m == 0`); the v4 membership and inverted
paths are covered by `synthetic.v4.filter` and by the structural-equality test, which proves the v4 transcode decodes
to the same filter as the v3 original. A real delta with inverted blocks is a later admission.

The real filters are Mozilla's published data artifacts (not code; `.gitattributes` marks them binary). A new entry is
admitted in its own PR with the record filled in; goldens are never edited by hand.

## CRLSet corpus (`corpus/crlset/`)

`android-low-memory-10970.crx3`: Google's low-memory CRLSet CRX of `Sequence` 10970, fetched 2026-12-07 through the
`response=redirect` update check and kept byte for byte (38,544 bytes; references.md "#531 sources"). Its archive
carries the Chromium BSD-3-Clause `LICENSE`, so `REUSE.toml` annotates the directory BSD-3-Clause. The build passes the
directory to `revokt-engine`'s tests as `-Drevokt.crlsetCorpus`; `Crx3VerifierTest`, `CrlSetArchiveTest` and
`CrlSetParseTest` read it, the counts they check coming from the file itself. A newer CRX replaces it only in its own
PR, with the counts and references.md updated (maintainer approval, #531).

## OneCRL corpus (`corpus/onecrl/`)

`onecrl-cac25a6.json`: Firefox's bundled OneCRL list, `services/settings/dumps/security-state/onecrl.json` at
`cac25a6fa321b0051932359b84c4e2fe3caabdc5`, kept byte for byte (1,064,378 bytes; 1,918 records, `timestamp`
1793208925525; references.md "M2: OneCRL, the denylist and the path layer"). It is MPL-2.0 data, so `REUSE.toml`
annotates the directory MPL-2.0; it is a test input only, read by no main source set and packed into no published
artifact, so it adds nothing MPL to an Apache artifact (spec §3.1). The build passes the directory to `revokt-engine`'s
tests as `-Drevokt.onecrlCorpus`; `OneCrlSyncTest`'s fixture (oc6) re-signs its records with the test signer and
installs them. A newer list replaces it only in its own PR (maintainer approval, 2026-12-09, #523).

## Merkle Tree Certificate corpus (`corpus/mtc/`)

`boringssl-f24cd3cd/`: two files of BoringSSL's `crypto/x509/test/mtc` at `f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3`
(2026-12-25), each kept byte for byte (references.md "M5: Merkle Tree Certificates"):

- `ca_cert.pem` (2,134 bytes): the MTC CA, an unsigned certificate with an ML-DSA-44 cosigner key and the critical
  extension `1.3.6.1.5.5.7.1.38`, valid 2020 to 2030.
- `cert_33_0.pem` (8,491 bytes): a certificate it issued, for `d.example`, after a `CERTIFICATE PROPERTIES` block.

They are Apache-2.0, which `REUSE.toml` annotates as The BoringSSL Authors'; they are test inputs only, read by no main
source set. The build passes the directory to `revokt-engine`'s and `revokt-android`'s tests as `-Drevokt.mtcCorpus` and
to `revokt-android`'s device tests as assets. BoringSSL made them with the IETF working group's demo tool, from a draft before the approved one;
newer files replace them only in their own PR.

## Denylist corpus (`corpus/denylist/`)

The inputs fixture (dl3) records for the denylist job (onecrl.md §3, references.md "M2: OneCRL, the denylist and the
path layer"), each kept byte for byte:

- `chromium-87c0b533/cert_verify_proc_blocklist.inc` and `chromium-87c0b533/LICENSE`: Chromium's files at
  `87c0b533add1213dd5b7bbc6f2f3b1132941c1db` (`chromium/src` `main` on 2026-12-06), read through Gitiles (37,092 and
  1,536 bytes; 109 `kSPKIBlockList` rows). BSD-3-Clause, which `REUSE.toml` annotates.
- `rustls-webpki-0.103.17.crate`: the `.crate` from `static.crates.io` (93,433 bytes), whose SHA-256 is the crates.io
  index's `cksum` `e3a0760a…3fd5`; it holds the 8 `DISTRUSTED_SPKIS` files and its ISC `LICENSE`.
- `nss-b6ab982f/certdata.txt` and `nss-b6ab982f/COPYING`: NSS's root list and licence at
  `b6ab982fbe6e7c7716317371648bab5045c5e0ec` (`mozilla/nss` `master` on 2026-12-27; SHA-256 `7feb7e59…` and `a20c1a32…`), for the
  distrust dates; 166 roots, 7 dated. MPL-2.0, which `REUSE.toml` annotates.
- `nss-b6ab982f/distrust-history.json`: revokt's own `data/denylist/distrust-history.json` as it was for that commit, 26 departed
  roots. The job's file changes when NSS drops a dated root, which the recorded `certdata.txt` still holds, so the tests over the
  recorded inputs read this copy. A newer NSS snapshot comes with the history of its day.

They are test inputs only, read by no main source set. The jar the check path builds from them (`testDenylistJar`)
carries their licences in `META-INF/LICENSE-DATA` exactly as a released jar does, and is never published. The build
passes the directory to `revokt-denylist`'s tests as `-Drevokt.denylistCorpus` and to `writeTestDenylist`; Gitiles' `main`
answer and the sparse index are the test's own (`RecordedInputs`). Newer inputs replace them only in their own PR, with
the counts in test-plan.md (dl3) and "Distrust dates" updated.

`revokt-engine`'s `DistrustOldStoreTest` has five certificates of its own, from revokt-corpus's CCADB export, in
`src/jvmTest/resources/dev/revokt/engine/evaluate/certs/oldstore/`: Entrust G2 (`43df5774…`), SSL.com's RSA root (`85666a56…`),
SSL.com TLS RSA Root CA 2022 as each of them signed it (`aac42585…`, `336cd76b…`) and a CA below it (`ffe93044…`).
