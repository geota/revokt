# data/denylist

The denylist job ([onecrl.md §3](../../docs/spec/onecrl.md#3-the-bundled-denylist)). It builds the `revokt-denylist`
data artifact through the `data-artifact` convention plugin (build-logic). Nothing compiled here ships: the jar holds
only the file and its inputs' licences.

Like a seed, the jar is a **GitHub release asset with attestations, not on Maven Central**: release `denylist-YYYY.MM.DD`,
weekly when the entries change. An app bundles the jar itself, and `start()` reads `/revokt/denylist.json` from its class
path.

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
  must load too and be older; the run releases only when the entries differ, and fails when it drops an entry of the
  previous release's unless `-Prevokt.denylistAllowRemoval=<hex,...>` names exactly the dropped ones (B173);
- each input's licence must be the text pinned by SHA-256 in build-logic (`DataArtifacts.DENYLIST_LICENCE_PINS`); a
  changed notice fails the run with both hashes until the maintainer reviews and re-pins it.

It writes `build/denylist/denylist.json`, `LICENSE-DATA`, `predicate.json` (docs/attestation/denylist-v1.md) and
`publish`. `denylistJar` packs the file stored as `/revokt/denylist.json` with `META-INF/LICENSE-DATA` in
`build/denylist-jar/revokt-denylist-<version>.jar`, and `verifyDenylistJar` checks the jar's layout, that its file and
licences are the job's, and that the predicate names its version and the file's SHA-256.

```
./gradlew :revokt-denylist:verifyDenylistJar -Prevokt.denylistVersion=YYYY.MM.DD   # the run's UTC date; needs the network
```

**The hosts it reaches:**

| Host | What it serves |
|---|---|
| `chromium.googlesource.com` | `chromium/src` through Gitiles |
| `index.crates.io` | the sparse index entry of `rustls-webpki` |
| `static.crates.io` | the `.crate` |

**Reproducing a file.** The file names its inputs: the Chromium commit and the `.inc`'s SHA-256, the rustls-webpki
version and its index checksum. Anyone can read those, extract both lists by the rules above, and compare the result
with the released file byte for byte; `DenylistJobTest` does that over the inputs in `corpus/denylist` (fixture (dl3)).

**In `check`, with no network:** `writeTestDenylist`, `testDenylistJar` and `verifyTestDenylistJar` run the same job
over the recorded inputs, and the Jazzer targets of the two parsers (`ChromiumListFuzzTest`, `CrateArchiveFuzzTest`) replay their inputs in `src/fuzz/resources`. The nightly fuzz job (`fuzz.yml`) fuzzes both, as it does every
module's targets (#573).

**Verifying a jar before bundling it:**

```
gh attestation verify revokt-denylist-<version>.jar --repo geota/revokt \
  --signer-workflow geota/revokt/.github/workflows/release-seed.yml --source-ref refs/heads/main \
  --predicate-type https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v1.md
```
