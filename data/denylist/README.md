# data/denylist

The denylist job ([onecrl.md §3](../../docs/spec/onecrl.md#3-the-bundled-denylist)). It builds the `revokt-denylist`
data artifact, the SPKI denylist and Mozilla's distrust dates, through the `data-artifact` convention plugin (build-logic). Nothing compiled here ships: the jar holds
only the two files and their inputs' licences.

Like a seed, the jar is a **GitHub release asset with attestations, not on Maven Central**: release `denylist-YYYY.MM.DD`,
weekly when the entries change. An app bundles the jar itself, and `start()` reads `/revokt/denylist.json` and
`/revokt/distrust.json` from its class path.

**What the build does.** `writeDenylist` reads its inputs, checks each, and writes nothing unless all of it holds:

- Chromium: `main`'s commit from Gitiles, then `net/cert/cert_verify_proc_blocklist.inc` and `LICENSE` at that commit;
  every row of `kSPKIBlockList`, each 32 bytes as it is, never `kKnownInterceptionList`;
- rustls-webpki: the newest version in the crates.io sparse index that is neither yanked nor a pre-release (B173), its
  `.crate`, whose SHA-256 must be the index's `cksum`; its `DISTRUSTED_SPKIS` is pinned in `WebpkiPin` (the 8 SPKI
  hashes, as read at 0.103.17), and the job only checks that `src/verify_cert.rs` and each listed file hash to their
  pins. No Rust is parsed; any difference fails the run, naming the version and the changed files, for the maintainer
  to review the upstream diff and re-pin (the maintainer's decision, 2026-12-16);
- Chromium's list is read by a strict whitelist of today's shape, line by line, with no backslash anywhere (B173);
  anything else fails the job, and the maintainer updates the grammar. `.crate` member paths must be canonical;
- the union, sorted, as compact JSON (`denylistFormat`, `date`, `inputs`, `spkiSha256`), which must load under the
  engine's own loader to exactly that union and date;
- the previous release's file (`-Prevokt.previousDenylistJar`, the release workflow verifies its attestations first)
  must load too and be older; the run releases only when the entries of either file differ, and fails when it drops an entry of the
  previous release's unless `-Prevokt.denylistAllowRemoval=<hex,...>` names exactly the dropped ones (B173);
- each input's licence must be the text pinned by SHA-256 in build-logic (`DataArtifacts.DENYLIST_LICENCE_PINS`); a
  changed notice fails the run with both hashes until the maintainer reviews and re-pins it. A re-pin of NSS's notice needs a run
  whose dates succeed: until a release carries the new notice, a run that would hold the last release's dates fails as a whole, since that
  release has the old one.

**The distrust dates** (onecrl.md §3 "The distrust dates") come from NSS's `certdata.txt` at `master`'s commit and from
[`distrust-history.json`](distrust-history.json). `Nss.kt` reads the first by a strict grammar; `Distrust.kt` has the rules. When one
fails, the jar keeps the previous release's `distrust.json`, `build/denylist/held` holds the reason, and the workflow's last job fails.

What to do then:

- *a date is gone or later than the last release's*: read the NSS commit. A root that left the file: run the script below, and add
  its entry to `departed`. A date that NSS moved or took back on purpose: add a `corrections` entry with the new date, or null, the
  value of NSS's it `answers` and the reason; take the correction out again once a release holds it.
- *a correction answers another value*: NSS changed the date since. Read the commit, then change the entry or take it out.
- *a departed key is in `certdata.txt` again*: take it out of `departed`.
- *a line is not of the grammar*: NSS changed the file's form. Read the change, then extend `Nss.kt`.

```
git clone https://github.com/mozilla/nss <dir>                    # the whole history: the script reads old versions
uv run --no-project python -I tools/distrust_history.py --nss <dir>                       # prints every departed root
uv run --no-project python -I tools/distrust_history.py --nss <dir> --check data/denylist/distrust-history.json
```

When a key is new to the file, look for honest chains it would break (docs/design/distrust.md §5):
`tools/distrust_cross_signs.py`, over CCADB's exports.

The job writes `build/denylist/denylist.json`, `distrust.json`, `LICENSE-DATA`, `predicate.json` (docs/attestation/denylist-v2.md),
`publish` and `held`. `denylistJar` packs the files stored as `/revokt/denylist.json` and `/revokt/distrust.json` with `META-INF/LICENSE-DATA` in
`build/denylist-jar/revokt-denylist-<version>.jar`, and `verifyDenylistJar` checks the jar's layout, that its files and
licences are the job's, and that the predicate names its version and each file's SHA-256.

```
./gradlew :revokt-denylist:verifyDenylistJar -Prevokt.denylistVersion=YYYY.MM.DD   # the run's UTC date; needs the network
```

**The hosts it reaches:**

| Host | What it serves |
|---|---|
| `chromium.googlesource.com` | `chromium/src` through Gitiles |
| `index.crates.io` | the sparse index entry of `rustls-webpki` |
| `static.crates.io` | the `.crate` |
| `github.com` | `mozilla/nss`'s refs, as git reads them |
| `raw.githubusercontent.com` | NSS's `certdata.txt` and `COPYING` |

**Reproducing a file.** Each file names its inputs: the Chromium commit and the `.inc`'s SHA-256, the rustls-webpki
version and its index checksum; the NSS commit, `certdata.txt`'s SHA-256 and that of `distrust-history.json`. Anyone can read those, extract the lists by the rules above, and compare the result
with the released file byte for byte; `DenylistJobTest` and `DistrustJobTest` do that over the inputs in `corpus/denylist` (fixture (dl3)).

**In `check`, with no network:** `writeTestDenylist`, `testDenylistJar` and `verifyTestDenylistJar` run the same job
over the recorded inputs, and the Jazzer targets of the parsers (`ChromiumListFuzzTest`, `CrateArchiveFuzzTest`, `CertDataFuzzTest`, `DistrustHistoryFuzzTest`) replay
their inputs in `src/fuzz/resources`. The nightly fuzz job (`fuzz.yml`) fuzzes them, as it does every
module's targets (#573).

**Verifying a jar before bundling it:**

```
gh attestation verify revokt-denylist-<version>.jar --repo geota/revokt \
  --signer-workflow geota/revokt/.github/workflows/release-seed.yml --source-ref refs/heads/main \
  --predicate-type https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v2.md
```
