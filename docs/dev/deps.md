# Dependencies

- Versions live only in `gradle/libs.versions.toml`.
- Locking is `STRICT`; every lockfile is committed (`*.lockfile`, `settings-gradle.lockfile`,
  `buildscript-gradle.lockfile`, `build-logic/**/gradle.lockfile`).
- `gradle/verification-metadata.xml` verifies checksums and PGP signatures; `gradle/verification-keyring.keys`
  holds the exported keys so verification is offline.

## Adding or updating a dependency (also how a maintainer completes a Renovate PR)

```
./gradlew resolveAndLockAll --write-locks --write-verification-metadata sha256,pgp --export-keys \
  -Prevokt.purityGate -Prevokt.native -Prevokt.ci --no-configuration-cache
./gradlew resolveAndLockAll --write-verification-metadata sha256 \
  -Prevokt.purityGate -Prevokt.native -Prevokt.ci --no-configuration-cache
```

The first command adds trusted keys, and checksums only for the artifacts it cannot verify by signature. The second
adds a SHA-256 beside every signature: when the `.asc` file cannot be fetched (Maven Central's rate limit), Gradle falls
back to the checksum, and an artifact with neither fails verification (#275). Gradle's writer drops the comment in
`<ignored-keys>` and moves the block; put it back. On macOS the second command also adds a checksum for that host's
`kotlin-native-prebuilt` archive; drop it, as the other hosts' archives are verified by signature only.

Commit the catalog, the lockfiles, `verification-metadata.xml` and `verification-keyring.keys` together. For a new
trusted key, check the fingerprint against the upstream project's published key before committing it; the reviewer
checks it again (CONTRIBUTING §3). Renovate cannot regenerate these files on the hosted plan, so a maintainer runs the
command on the Renovate branch and pushes.

The dependency ingress files are protected paths (CODEOWNERS).

## Expired and expiring keys

Gradle's dependency verification reads no key expiry and no signature time. A key trusted for a whole group stays
trusted for every later version, including one signed after the key expired, or signed by a leaked copy of it. So an
expired key, or one that expires within 90 days, is trusted only for the exact group, name and version of each file it
signed while it was valid, never for a group or a name (#446). A file signed after its key expired is never trusted by
that key: the artifact ignores the key (`<ignored-keys>` inside its `<artifact>`) and is verified by SHA-256 only. The
`<ignored-key>` names the 64-bit key ID the signature's issuer field carries (as the global `<ignored-keys>` do), not
the fingerprint: once the key leaves the keyring, a build that cannot reach the key servers (CI) knows only that ID, and
a fingerprint does not match it. If the owner later extends the key's expiry, the key can go back to wider trust after
the usual check against the owner's published key.

When a dependency update adds or widens a trusted key, check the key's expiry, and each file's signature time against
it. Gradle's exported `verification-keyring.keys` keeps each subkey's binding signature, which carries the subkey's
expiry, but no self-signature of a primary key, so it has no primary-key expiry to read: fetch the key from a key server
into an empty GnuPG home, and read the signature time from `gpg --verify` of the repository's `.asc`:

```
export GNUPGHOME=$(mktemp -d)
curl -s "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x<fingerprint>" | gpg --import
gpg --list-keys <fingerprint>                  # [expires: ...] or [expired: ...] for the primary and each subkey
gpg --status-fd 1 --verify <file>.asc <file>   # VALIDSIG <signing key> <date> <signature timestamp> ...
```

`verifyKeyExpiry` enforces the rule (#468). It runs on `check` and in the nightly, needs no network, and fails when a
key trusted beyond exact versions (a group, a name without a version, or a regex) is expired or expires within 90 days,
the 90th day included. It reads the root build's `gradle/verification-*` files and `consumers/android-consumer`'s own
(#464). A key's expiry is the earlier of its own and its primary key's. A subkey's own expiry comes from its newest
binding signature in `verification-keyring.keys`. A primary key's comes from `gradle/verification-key-expiry.txt`, one
file for both builds: one line per primary key of every such trusted key, `<fingerprint> <yyyy-mm-dd>` or
`<fingerprint> never`. The task also fails when that file misses a primary key that needs a line, or lists one that
needs none. So a dependency update that adds or widens a trusted key adds the primary key's line in the same PR, and
one that pins a key to exact versions removes its line. To write a line, or to review a change to the file, fetch every
listed key and compare, in bash; no output from `diff` means every date matches the key server's newest
self-signature (add the new fingerprint to the list first when adding a line):

```
export GNUPGHOME=$(mktemp -d)
grep -E '^[0-9A-F]{40} ' gradle/verification-key-expiry.txt | sed 's/ *#.*//' > /tmp/ledger.txt
cut -d' ' -f1 /tmp/ledger.txt | while read -r fpr; do
  exp=$(curl -fsS "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$fpr" \
    | gpg --batch --show-keys --with-colons | awk -F: '$1=="pub" { print $7; exit }')
  if [ -z "$exp" ]; then day=never; else day=$(date -u -d "@$exp" +%F 2>/dev/null || date -u -r "$exp" +%F); fi
  printf '%s %s\n' "$fpr" "$day"
done | diff <(tr -s ' ' < /tmp/ledger.txt) -
```

`-Prevokt.keyExpiryToday=<yyyy-mm-dd>` checks as of a later day; it ignores a date before today, so it can look ahead
but never hide an expiry. Keys trusted only for exact versions are not checked: their files are pinned by version, and
the signature times were checked when they were pinned.

Checked on 2026-12-03 (#446) for every key in `verification-metadata.xml`, each fetched from `keyserver.ubuntu.com`
(`10F3C7A0…` from `keys.openpgp.org`), by `gpg --verify` of the repository's `.asc` for every file in each expired or
expiring key's former scope, whose SHA-256s match the ones recorded:

| Key | Expiry | Was trusted for | Now trusts exactly | Signed |
|---|---|---|---|---|
| `4F8FEC6785F611D9A712EA2734918B7D3969D2F5` (Brad Corso) | 2021-07-16 | `com.google.dagger` | `dagger` 2.28.3 | 2020-07-17 |
| `1D0A8B5E77C678A7C724445ABF984B4145EA13F7` (Egor Andreevici) | 2022-06-18 | `com.squareup` | `javapoet` 1.13.0 | 2020-06-18 (`javawriter` 2.5.0 is signed by Jake Wharton's `90EE1978…`, which does not expire) |
| `D477D51812E692011DB11E66A6EA2E2BF22E0543` (Tobias Warneke) | 2022-11-01 | `io.github.java-diff-utils` | `java-diff-utils` and `java-diff-utils-parent` 4.12 | 2022-07-22 |
| `8569C95CADC508B09FE90F3002216ED811210DAA` (Chao Zhang) | 2023-01-17 | `io.github.detekt.sarif4k` | nothing: removed from trust and from the keyring | `sarif4k` and `sarif4k-jvm` 0.5.0 on 2023-09-24 and 0.6.0 on 2024-03-11, all after the expiry (`keyserver.ubuntu.com` holds one self-signature, from 2021-01-17, setting a two-year expiry; `keys.openpgp.org` serves the key with no user ID and no newer self-signature), so these five files ignore the key and are verified by SHA-256 only |
| `4BF79B8259007B566D2FCE82296CD27F60EED12C` (Charles Lee) | 2023-05-23 | `com.google.crypto.tink` | `tink` 1.7.0 | 2022-08-10 |
| `78DF98EF7F95578FD545B9A159A7C2A1BD98C013` (Jason Hunter) | 2023-12-06 | `org.jdom` | `jdom2` 2.0.6.1 | 2021-12-06 |
| `3051D45031E13516A6E8FAFF280D66A55F5316C5` (Brian Campbell) | 2024-05-31 | `org.bitbucket.b_c` | `jose4j` 0.9.6 | 2024-03-06 |
| `EB1B3DE71713C9EC2E87CC26EE92349AD86DE446` (Thomas Ball) | 2025-01-09 | `com.google.j2objc` | `j2objc-annotations` 2.8 | 2023-01-11 (3.1 is signed by `C3259D20…`, valid to 2028-08-12, which keeps its group trust) |
| `0F06FF86BEEAF4E71866EE5232EE5355A6BC6E42` (Google signing subkey) | 2027-01-29 | `androidx.collection`, `androidx.core`, `androidx.test` and its subgroups (and the exact Room and SQLite versions, unchanged) | `collection` and `collection-jvm` 1.5.0, `core-viewtree` 1.0.0, `androidx.test` `monitor` 1.8.0 and `runner` 1.7.0, `espresso-idling-resource` 3.7.0, `androidx.test.services` `storage` 1.6.0 | 2025-02-20 to 2025-07-30 (`collection` 1.4.2 and `core` 1.12.0 are signed by the expired subkeys `A5F483CD…` and `8461EFA0…`, already pinned; `collection` 1.0.0 is unsigned) |

The keys already trusted for exact versions were re-checked, and each of their files predates the key's expiry:
`120D6F34…` (expired 2023-09-11; `snakeyaml-engine` 2.7 signed 2023-08-26), `2E3A1AFF…` (2023-12-08; `annotations` 13.0,
2013-12-17), `C0612048…` (2024-04-02; `contester-breakpoint` 0.2.0, 2022-05-29), `8461EFA0…` (2024-10-25; its files
2023-08-29 to 2023-11-23), `1D85469D…` (2025-08-03; `jcommander` 1.85, 2024-08-18), `A5F483CD…` (2026-02-14; its files
2024-03-28 to 2024-10-22) and `AE9E53FC…` (2026-08-15; the `apache` 17 POM, its only file, 2015-04-24).

Kotlin's signing subkey `6F538074CCEBF35F28AF9B066A0975F8B1127B83`, of primary `2FBA29D08D2E25EE84C132C30729A0AFF8999A87`
(Kotlin Release `<kt-a@jetbrains.com>`; both expire 2027-04-11), was trusted for `org.jetbrains.kotlin` and is now
trusted for the exact name and version of each of the 78 components it signed in this build (#468). Checked on
2026-12-04 by `gpg --verify` of the Maven Central `.asc` of all 154 files that `verification-metadata.xml` records for
the group, whose SHA-256s match the ones recorded: every one is signed by this subkey, between 2021-12-14 and 2026-10-06.
So are the four host archives of `kotlin-native-prebuilt` 2.4.21 (Linux, both macOS, Windows), which have no SHA-256
entry and which the `kotlin-native-prebuilt` 2.4.21 pin covers. The next key trusted beyond exact versions to come
within 90 days of expiry is Google's signing subkey `0E225917414670F4442C250DFD533C07C264648F` (`androidx.databinding`,
`androidx.lifecycle`, `androidx.work`, `com.android` and its subgroups), which expires 2028-01-07: `verifyKeyExpiry`
fails from 2027-10-09.

A Kotlin upgrade therefore adds pins. After the two recipe commands, every file of the new Kotlin version must be
trusted by version: if Gradle's writer trusted `6F538074…` for the whole group again, or for a name without a version,
`verifyKeyExpiry` fails. Replace that scope with one `<trusting group="org.jetbrains.kotlin" name="…" version="…"/>` per
new component, sorted with the others, once `gpg --verify` of each new file's `.asc` (the commands above) gives this
subkey and a signature time before 2027-04-11. Pins for Kotlin versions the build no longer resolves can be removed.
A Kotlin release signed after 2027-04-11 needs the key's extended expiry or a new key. With an extended expiry,
`--export-keys` brings the new binding signature into `verification-keyring.keys`, and the primary key's new date goes
into `gradle/verification-key-expiry.txt`, where its line comes back if the key returns to group-wide trust. A new key
is admitted like any other: checked against JetBrains' published key.

## The seed job's oldest supported release

`revokt.oldestSupportedVersion` in `gradle.properties` (CONTRIBUTING §9) adds a `smokeOldest` source set to
`:revokt-seed` that depends on `dev.revokt:revokt-jsse:<that version>` from Maven Central, and so on its revokt-engine and
revokt-clubcard and their dependencies; `check` compiles it (`compileSmokeOldestSupported`). The PR that sets or bumps it
runs the two commands above with the property set: they lock the `smokeOldest*` configurations and add a SHA-256 for
each `dev.revokt` artifact of that version, and, once the release key exists, the first adds that key as trusted.

Those commands record whatever Maven Central served at that moment, so before committing, check the bytes against the
release itself (`v` is the version; Gradle's cache holds what it downloaded):

```
v=X.Y.Z; scratch=$(mktemp -d)
files=$(find ~/.gradle/caches/modules-2/files-2.1/dev.revokt -path "*/$v/*" -type f)
gh release download "v$v" --repo geota/revokt --dir "$scratch/v$v"         # the release's jars, .asc and bundles
for f in $files; do
  case "$f" in *.jar) gh attestation verify "$f" --repo geota/revokt \
      --signer-workflow geota/revokt/.github/workflows/release.yml --deny-self-hosted-runners ;; esac
  gpg --verify "$scratch/v$v/$(basename "$f").asc" "$f"   # each jar, .pom and .module, by the release key
done
```

- every jar verifies by its attestation, as built by `release.yml`, and every file by its `.asc`, signed by the key
  whose fingerprint `SECURITY.md` and `MAINTAINERS.md` publish (the Central Portal copy of the `.asc` serves when the
  GitHub release attaches only the jars' signatures);
- each SHA-256 the commands wrote equals `sha256sum` of the file checked above;
- the `trusted-key` Gradle wrote for `dev.revokt` is that same fingerprint.

The reviewer repeats the check. Once the release key is trusted for the group, any version it signed verifies, so
verification alone no longer forces a bump commit; STRICT locking does, since a version with no lock state does not
resolve. Until then, a version with no checksum entries fails verification as well. While the property is empty the
source set does not exist and nothing is resolved.

## Keys added after the bootstrap

| Key | Owner (key server uid) | Checked against | Added |
|---|---|---|---|
| `D233B6C6E7EDC0866D486C166054D87C226DFDC2` | Code Intelligence GmbH - Signing `<fuzzing@code-intelligence.com>` (`com.code-intelligence`, Jazzer) | the `.asc` signatures on Maven Central for `jazzer-junit` 0.30.0 carry this key id; uid on `keyserver.ubuntu.com` | 2026-10-22, clubcard port PR |
| `18CD85CBC5C1DB1684C5E59FA8E3B39F19E1CCE7` | Henry Coles `<henry.coles@googlemail.com>` (`org.pitest`: `pitest`, `pitest-entry`, `pitest-junit5-plugin` and their parent POM `pitest-parent` only) | `gpg --verify` of the `.asc` signatures on Maven Central for pitest and pitest-entry 1.30.2, pitest-junit5-plugin 1.2.3 and the pitest-parent 1.30.2 POM (re-checked in the #258 review); uid on `keyserver.ubuntu.com`; the coordinator re-checked it | 2026-11-19, #215 |
| `3EC80CAD1A3D50AFBBEFC136C2B98E64C61147AC` | uid "Norbert Fabritius `<nfabritius@google.com>`" (self-asserted on `keyserver.ubuntu.com`, created 2026-09-23; not on `keys.openpgp.org`) for `org.conscrypt:conscrypt-openjdk-uber` 2.8.0, 2.9.0 and 2.10.0, oracle 2; trusted for those versions only | Conscrypt publishes no project key (its `release/README.md` has each releaser sign with a personal key), so CONTRIBUTING §3's check against an upstream-published key cannot be met literally. The evidence: the Maven Central `.asc` signatures for 2.8.0 carry this key's fingerprint, and the GitHub user `inorick` (Norbert Fabritius), who merges upstream PRs, published the 2.8.0 release on `github.com/google/conscrypt`. The uid's tie to that person is not otherwise verified (`inorick` lists no GPG key; the release commit is GitHub-verified by web-flow, not by this key). 2.9.0 and 2.10.0 (2026-12-30, #239): `gpg --verify` of the Maven Central `.asc` of each jar and `.pom` gives this key, signed 2026-11-04 and 2026-11-23, before its expiry on 2029-09-22; the SHA-256s match the ones recorded, and `inorick` published both releases. 2.8.0 stays because Robolectric 4.18 brings it to the Android unit tests | 2026-10-25, #13; 2.9.0 and 2.10.0 2026-12-30, #239 |
| `F3FF33E96F18AA62DD580F9651FBF517CE6D6B80` | Gradle Inc. `<maven-publishing@gradle.com>`: the signing subkey of primary key `EA96F38569C044AAEF7FCF732887F479B0B9771A`, created 2026-08-14 (`org.gradle.kotlin:gradle-kotlin-dsl-plugins` 6.7.13 only, the `kotlin-dsl` plugin Gradle 9.9.2 applies) | both fingerprints in `KEYS.md` on `github.com/gradle/gradle`, which names the subkey as the one to trust and lists the previous key `1BD97A6A154E7810EE0BC832E2F38302C8075E3D` as revoked (superseded) on 2026-08-08; the same primary key and uid on `keyserver.ubuntu.com`; `gpg --verify` of the `.asc` signatures on the Plugin Portal for the 6.7.13 jar, `.module` and `.pom`, and of `gradle-9.9.2-bin.zip.asc` | 2026-11-26, Gradle 9.9.2 bump |
| `7B121B76A7ED6CE6E60AD51784E913A8E3A748C0` | The Legion of the Bouncy Castle Inc. (Maven Repository Artifact Signer) `<bcmavensync@bouncycastle.org>`, rsa3072, created 2023-06-07, expires 2028-06-05 (`org.bouncycastle:bcprov-jdk18on` 1.87 only, `revokt-bc`'s provider) | `bc_maven_public_key.asc` (`downloads.bouncycastle.org/java/`), the key Bouncy Castle publishes under "Maven Central Signing Key" on `bouncycastle.org/download/bouncy-castle-java/`: same fingerprint; the same key and uid on `keyserver.ubuntu.com`; `gpg --verify` of the Maven Central `.asc` signatures for the 1.87 jar and `.pom` (signed 2026-11-11), whose SHA-256s match the ones recorded | 2026-11-29, #394 |
| `5767F9CDE920750621875079A40E24B5B408DBD5` | Robolectric Developers `<robolectric@googlegroups.com>`, rsa2048, created 2014-11-07 (`org.robolectric:android-all-instrumented` 16-robolectric-13921718-2-i7 only, the SDK 36 jar Robolectric reads offline) | the full fingerprint from two independent sources: `keyserver.ubuntu.com` (this key, uid "Robolectric Developers") and AndroidX's `gradle/verification-metadata.xml` (`android.googlesource.com/platform/frameworks/support`, `androidx-main` at `a35398a`), which trusts this fingerprint for `org.robolectric`; Robolectric's own release instructions in its wiki (`Performing-a-Release.md`, `robolectric.wiki.git` at `237ac7b`) name only the short ID `B408DBD5`, which matches; not on `keys.openpgp.org`; `gpg --verify` of the Maven Central `.asc` signatures for that jar and `.pom` (signed 2026-11-04), whose SHA-256s match the ones recorded | 2026-11-30, #378 |
| `63213B28A8C13E7172220DA4037DB4EF77494A5B` | uid "Sokwhan Huh `<sokwhan@google.com>`" (self-asserted), expires 2030-06-04, for the six `dev.cel` 0.15.0 artifacts `revokt-cel` resolves; trusted for that version only | cel-java publishes no signing key, so CONTRIBUTING §3's check against an upstream-published key cannot be met literally. The evidence: `gpg --verify` of the Maven Central `.asc` signatures for the six jars and POMs (signed 2026-10-27), whose SHA-256s match the ones recorded; and the GitHub user `l46kok` (company Google) published the v0.15.0 release on `github.com/google/cel-java`. The uid's tie to that person is not otherwise verified. `keyserver.ubuntu.com` serves a copy that expired on 2025-01-19; `pgp.mit.edu` serves one whose self-signature of 2025-06-05 (checked with `gpg`) extends it | 2026-12-27, distrust conditions |
| `1DE5E75F1040F8B0DC3A4320F2B5B2B1B9B1180A` | James Ring `<sjr@jdns.org>`, expires 2027-01-08 (`com.google.re2j:re2j` 1.8 only, through `dev.cel`) | none published: re2j's `RELEASING.md` has each releaser sign with their own key. `gpg --verify` of the Maven Central `.asc` signatures for the jar and `.pom` (signed 2025-01-09), whose SHA-256s match the ones recorded; the GitHub user `sjamesr` published the 1.8 release | 2026-12-27, distrust conditions |
| `5719E50EAC5A4B1DD390B72C2A742740E08E7F8D` | Terence Parr `<parrt@antlr.org>`, no expiry (`org.antlr` `antlr4-runtime` and its parent POM `antlr4-master` 4.13.2 only, through `dev.cel`) | none published. `gpg --verify` of the Maven Central `.asc` signatures (signed 2024-08-03), whose SHA-256s match the ones recorded; the GitHub user `parrt` published the 4.13.2 release | 2026-12-27, distrust conditions |
| `B41089A2DA79B0FA5810252872385FF0AF338D52` | Stephen Colebourne (CODE SIGNING KEY), no expiry (`org.threeten:threeten-extra` 1.11.0 only, through `dev.cel`) | the GitHub user `jodastephen`, who maintains threeten-extra, lists the key id `72385FF0AF338D52`; `gpg --verify` of the Maven Central `.asc` signatures for the jar and `.pom` (signed 2026-10-15), whose SHA-256s match the ones recorded | 2026-12-27, distrust conditions |
| `0D35D3F60078655126908E8AF3D1600878E85A3D` | Netty Project Bot `<netty-project-bot@users.noreply.github.com>`, created 2021-02-08, no expiry (`io.netty` 4.1.142.Final and 4.2.22.Final, the modules `revokt-netty` and its gRPC tests resolve, only) | none found on Netty's site or repository; AndroidX's `gradle/verification-metadata.xml` trusts it for `io.netty`. `gpg --verify` of the Maven Central `.asc` signatures of all 42 files, whose SHA-256s match the ones recorded; approved by the maintainer | 2026-12-31, #728 |
| `B02335AA54CCF21E52BBF9ABD9C565AA72BA2FDD` | grpc-java-team-sonatype `<grpc-java-team-sonatype@google.com>`, created 2018-04-27, no expiry (`io.grpc` `grpc-api`, `-context`, `-core`, `-netty`, `-stub`, `-util` 1.86.0 only, in `revokt-netty`'s tests) | none found in grpc-java's repository; AndroidX's metadata trusts it for `io.grpc`. `gpg --verify` of all 12 files, SHA-256s as recorded; approved by the maintainer for tests only | 2026-12-31, #728 |

The key `49CF4E3B2996BE658A57DD39655CCC51B9BD2C38` (Juerg Wullschleger), added 2026-10-25 for `conscrypt-openjdk-uber` 2.7.0 alone (#13), left the
metadata and the keyring with that version on 2026-12-30 (#239).

Scope changes to keys already trusted:

- `5DD80B0DDCCBE005F0A47FD66751E1A6E2001B8D` (uid "lysine.dev `<project-lysine@commonhaus.org>`", ed25519, created
  2026-07-21; already trusted for `com.squareup.okio`) also trusts `com.squareup.okhttp3` `okhttp` and
  `okhttp-jvm` (#364). Checked against OkHttp's `CHANGELOG.md` on `github.com/lysine-dev/okhttp` (5.5.0: "OkHttp
  artifacts are now signed with our new signing key", linking this fingerprint on `keyserver.ubuntu.com`), and by
  `gpg --verify` of the Maven Central `.asc` signatures for the `okhttp` 4.12.1 jar, `.module` and `.pom`, the `okhttp`
  5.5.1 `.module` and `.pom`, and the `okhttp-jvm` 5.5.1 jar and `.module`.
- `7B121B76A7ED6CE6E60AD51784E913A8E3A748C0` (Bouncy Castle, above) also trusts `bc-jdk18on-bom` 1.80.2, the platform
  whose metadata Android lint's classpath still reads, and `bcpkix-jdk18on` and `bcutil-jdk18on` 1.87, the versions B47's constraints resolve on the build and lint classpaths (#378). Checked by `gpg --verify` of the Maven Central `.asc` signatures for each jar and `.pom`, against the key from
  `bc_maven_public_key.asc` on `downloads.bouncycastle.org/java/`.
- `2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB` (uid "Gary David Gregory (Code signing key) `<ggregory@apache.org>`";
  already trusted for `commons-io`, `commons-lang3` 3.18.0 and `commons-text` 1.14.0) also trusts `commons-codec`
  1.17.1, `commons-compress` 1.27.1 and `commons-parent` 69, 71 and 72, from AGP 9.5.3's and
  detekt's classpaths (#378). Checked against the Apache Commons `KEYS` file (`downloads.apache.org/commons/KEYS`), which
  lists this key with the same fingerprint, and by `gpg --verify` of the Maven Central `.asc` signatures for each of those
  jars and `.pom` files.
- `8E3A02905A1AE67E7B0F9ACD3967D4EDA591B991` (the signing subkey, 2020-10-23, expires 2028-09-26, of primary
  `394CB436C56916FC01EEA4A77C30F7B1329DBA87`, uid "Ktor Release `<ktor@jetbrains.com>`"; already in the keyring and
  trusted for `kotlinx-html-jvm` 0.8.1 since the bootstrap) also trusts `io.ktor`, for `ktor-client-core` 3.6.0 and the
  Ktor artifacts it pulls in, and the test-only `ktor-client-mock`, `ktor-client-cio` and `ktor-client-okhttp` 3.6.0
  (#375; the last resolves OkHttp 5.5.0 on the test classpath, under the existing `okhttp`/`okhttp-jvm` trust). We found no fingerprint published by JetBrains or the Ktor project, so it is
  checked against two independent sources, as `5767F9CD…` is: `keyserver.ubuntu.com` (this primary, uid and subkey)
  and AndroidX's `gradle/verification-metadata.xml` (`androidx-main` at `400eebd`), which trusts this fingerprint for
  `io.ktor`; and by `gpg --verify` of the Maven Central `.asc` signatures for the `ktor-client-core` 3.6.0 `.module`,
  the `ktor-client-core-jvm`, `ktor-http-jvm` and `ktor-io-jvm` 3.6.0 jars and the `ktor-client-core-jvm` `.module`, and
  the `ktor-client-mock-jvm`, `ktor-client-cio-jvm`, `ktor-client-okhttp-jvm` and `ktor-network-tls-jvm` jars and the
  `ktor-client-mock`, `ktor-client-cio`, `ktor-client-okhttp` and `ktor-client-okhttp-jvm` `.module`s, whose SHA-256s
  match the ones recorded (and `okhttp-jvm` 5.5.0's jar and `.module` and `okhttp` 5.5.0's `.module` under
  `5DD80B0D…`).
  #376 adds `ktor-client-java` 3.6.0 (`revokt-ktor-java`'s engine, `api` there) under the same `io.ktor` trust, and
  its `kotlinx-coroutines-jdk8` 1.11.0 under the existing `org.jetbrains.kotlinx` trust (`E7DC75FC…3D5839A2262CBBFB`):
  no trust change. `gpg --verify` of the Maven Central `.asc` signatures, with each key as `keyserver.ubuntu.com` serves
  it, printed "Good signature from Ktor Release" for the `ktor-client-java-jvm` jar and `.module` and the
  `ktor-client-java` `.module`, and "Good signature from Kotlin Libraries Release" for the `kotlinx-coroutines-jdk8` jar
  and `.module`; each SHA-256 recorded equals `shasum -a 256` of the file.
  #377 adds `ktor-client-android` 3.6.0 (`revokt-ktor-android`'s engine, `api` there) under the same `io.ktor` trust, and
  makes `ktor-client-cio` `revokt-ktor-cio`'s `api` engine: no trust change. `gpg --verify` of the Maven Central `.asc`
  signatures, with the key as `keyserver.ubuntu.com` serves it, printed "Good signature from Ktor Release" for the
  `ktor-client-android-jvm` jar and `.module` and the `ktor-client-android` `.module`; each SHA-256 recorded equals
  `shasum -a 256` of the file.

Keys added for AGP 9.5.3, Android lint and their dependencies (#378). Each fingerprint is the one AndroidX trusts in
its `gradle/verification-metadata.xml` (`android.googlesource.com/platform/frameworks/support`, `androidx-main` at
`a35398a`), the Apache ones also as listed in an Apache project's `KEYS` file, and each key verified, by `gpg --verify` of
the repository's `.asc`, every file of this build that it signs (the AGP 9.5.3 jar and `.pom` among Google's). Each is
trusted for the groups of the files it was checked against. Unsigned files (`bundletool`, `jetifier-*`, `kxml2`,
`javax.inject`, `oss-parent` 7, the host's aapt2 jars from `dl.google.com`) are verified by SHA-256 only. The key trusted
for `com.google.code.gson` (`C7BE5BCC9FEC15518CFDA882B0F3710FA64900E7`, which AndroidX trusts for `com.google.auto.value`
too) also trusts `com.google.auto.value`, after `gpg --verify` of its three 1.6.2 files.

| Key | Owner (export uid) | Trusted for | Checked against |
|---|---|---|---|
| `04543577D6A9CC626239C50C7ECBD740FF06AEB5` | (no uid in the export) | `com.sun.istack`, `com.sun.xml.bind`, `com.sun.xml.bind.mvn`, `com.sun.xml.fastinfoset`, `org.glassfish.jaxb`, `org.jvnet.staxex` | AndroidX `verification-metadata.xml`; `gpg --verify` of 17 file(s) |
| `0785B3EFF60B1B1BEA94E0BB7C25280EAE63EBE5` | (no uid in the export) | `org.apache.httpcomponents` | Apache HttpComponents and Commons `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 12 file(s) |
| `0CC641C3A62453AB390066C4A41F13C999945293` | (no uid in the export) | `commons-logging` | Apache Commons `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `0E225917414670F4442C250DFD533C07C264648F` | Google Inc. (Linux Packages Signing Authority) `<linux-packages-keymaster@google.com>`: a signing subkey (2025-01-07, expires 2028-01-07) of primary `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796` | `androidx.databinding`, `com.android` and its subgroups | Google's published key `dl.google.com/linux/linux_signing_key.pub`, which carries this subkey; AndroidX `verification-metadata.xml`; the AGP 9.5.3 `.pom` too; `gpg --verify` of 93 file(s) |
| `190D5A957FF22273E601F7A7C92C5FEC70161C62` | (no uid in the export) | `org.apache` | Apache Maven `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `19BEAB2D799C020F17C69126B16698A4ADF4D638` | (no uid in the export) | `org.checkerframework` | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |
| `1A55F091AD28C07F831FA44D7905DE25C78AD456` | Protobuf Release `<protobuf@googlegroups.com>` | `com.google.protobuf` | AndroidX `verification-metadata.xml`; `gpg --verify` of 6 file(s) |
| `1D0A8B5E77C678A7C724445ABF984B4145EA13F7` | Egor Andreevici `<egor@squareup.com>` | `com.squareup` `javapoet` 1.13.0 (expired; #446) | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) (made before the key expired) |
| `3051D45031E13516A6E8FAFF280D66A55F5316C5` | Brian Campbell (key for signing maven artifacts) `<brian.d.campbell@gmail.com>` | `org.bitbucket.b_c` `jose4j` 0.9.6 (expired; #446) | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) (made before the key expired) |
| `31BAE2E51D95E0F8AD9B7BCC40A3C4432BD7308C` | Michael Schierl (Maven Project Release Key) `<schierlm@users.sourceforge.net>` | `com.googlecode.juniversalchardet` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `41CD49B4EF5876F9E9F691DABAC30622339994C4` | (no uid in the export) | `org.jspecify` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `44FBDBBC1A00FE414F1C1873586654072EAD6677` | (no uid in the export) | `org.sonatype.oss` | AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `475F3B8E59E6E63AA78067482C7B12F2A511E325` | (no uid in the export) | `org.slf4j` | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |
| `4BF79B8259007B566D2FCE82296CD27F60EED12C` | Charles Lee `<ckl@google.com>` | `com.google.crypto.tink` `tink` 1.7.0 (expired; #446) | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) (made before the key expired) |
| `4F8FEC6785F611D9A712EA2734918B7D3969D2F5` | Brad Corso `<bcorso@google.com>` | `com.google.dagger` `dagger` 2.28.3 (expired; #446) | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) (made before the key expired) |
| `517B94F8D0A46317A28D8AB30DA8A5EC02D11EAD` | Paul Holser `<pholser@alumni.rice.edu>` | `net.sf.jopt-simple` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `5897253BEA3046AEEA95A067E93671C7272B7B3F` | (no uid in the export) | `org.jdom` | AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `694621A7227D8D5289699830ABE9F3126BB741C1` | Colin Decker `<cgdecker@google.com>` | `com.google.guava`, `com.google.jimfs` | AndroidX `verification-metadata.xml`; `gpg --verify` of 4 file(s) |
| `6DD3B8C64EF75253BEB2C53AD908A43FB7EC07AC` | (no uid in the export) | `com.sun.activation`, `jakarta.activation` | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |
| `6F7E5ACBCD02DB60DFD232E45E1F79A7C298661E` | David P. Baker `<dpb@google.com>` | `com.google.auto` | AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `7440F1F7D27BAC115F953D55EB095DA7D2F6AC0E` | TensorFlow Authors `<tensorflow-sonatype-authors@google.com>` | `org.tensorflow` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `7616EB882DAF57A11477AAF559A252FB1199D873` | Tagir Valeev `<lany@ngs.ru>` | `com.google.code.findbugs` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `78DF98EF7F95578FD545B9A159A7C2A1BD98C013` | Jason Hunter `<jhunter@servlets.com>` | `org.jdom` `jdom2` 2.0.6.1 (expired; #446) | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) (made before the key expired) |
| `7F36E793AE3252E5D9E9B98FEE9E7DC9D92FC896` | Eddie Aftandilian `<eaftan@google.com>` | `com.google.errorprone` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `84789D24DF77A32433CE1F079EB80E92EB2135B1` | Slawomir Jaranowski `<s.jaranowski@gmail.com>` | `org.apache` | Apache Maven `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `90EE19787A7BCF6FD37A1E9180C08B1C29100955` | Jake Wharton `<jakewharton@gmail.com>` | `com.squareup` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `AA70C7C433D501636392EC02153E7A3C2B4E5118` | (no uid in the export) | `org.eclipse.ee4j` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `BCC135FC7ED8214F823D73E97FE9900F412D622E` | (no uid in the export) | `com.google.flatbuffers` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `BDB5FA4FE719D787FB3D3197F6D4A1D411E9D1AE` | Christopher Povirk `<cpovirk@google.com>` | `com.google.guava`, `com.google.j2objc` | AndroidX `verification-metadata.xml`; `gpg --verify` of 11 file(s) |
| `C3259D20DAEC4ACE6D57CC83340B090F727518D8` | Thomas Ball `<tball@google.com>` | `com.google.j2objc` | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `D6F1BC78607808EC8E9F69437A8860944FAD5F62` | Sebastian Bazley (ASF CODE SIGNING KEY) `<sebb@apache.org>` | `org.apache.commons` | Apache Commons `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `EB1B3DE71713C9EC2E87CC26EE92349AD86DE446` | Thomas Ball `<tball@google.com>` | `com.google.j2objc` `j2objc-annotations` 2.8 (expired; #446) | AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) (made before the key expired) |
| `F254B35617DC255D9344BCFA873A8E86B4372146` | (no uid in the export) | `org.apache` | Apache Maven `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `FA77DCFEF2EE6EB2DEBEDD2C012579464D01C06A` | Herve Boutemy `<hboutemy@apache.org>` | `org.apache` | Apache Maven `KEYS` (`downloads.apache.org`); AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `FA7929F83AD44C4590F6CC6815C71C0A4E0B8EDD` | (no uid in the export) | `net.java.dev.jna` | AndroidX `verification-metadata.xml`; `gpg --verify` of 4 file(s) |
| `FC411CD3CB7DCB0ABC9801058118B3BCDB1A5000` | Eclipse Project for JAXB `<jaxb-dev@eclipse.org>` | `jakarta.xml.bind` | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |

## The Android emulator and system images

The emulator matrix (CONTRIBUTING §6) runs the Android Emulator and system images that `gradle/oracle-matrix.properties`
pins by file and SHA-256, under `https://dl.google.com/android/repository/`. They are not Gradle dependencies: Google
signs neither the zips nor its repository XML, and the XML (`repository2-3.xml` for the emulator;
`sys-img/<dir>/sys-img2-3.xml` for the images, `<dir>` being `google_apis_playstore` or `android` for the AOSP `default`
tag) gives only a size and a SHA-1 per archive. So each SHA-256 was recorded by downloading the archive once from that
URL and checking its size and SHA-1 against the XML. Each nightly `android` job downloads its files from Google and
`.github/scripts/android_images.sh` verifies the SHA-256 before anything is unpacked; nothing is put in the Actions cache
(DECISIONS D13, B87).

| Entry | Package (revision) | File | Size, SHA-1 (Google's XML) |
|---|---|---|---|
| `emulator` | `emulator` 37.3.10, stable channel | `emulator-linux_x64-16970787.zip` | 350068887, `5f7314368fc6c05c937f6991bb4106214dc389e7` |
| `28` | `system-images;android-28;google_apis_playstore;x86_64` r8 | `sys-img/google_apis_playstore/x86_64-28_r08.zip` | 1037659724, `a767da996fdea7a1f5632a9206fa5c009d6e580c` |
| `31` | `system-images;android-31;google_apis_playstore;x86_64` r9 | `sys-img/google_apis_playstore/x86_64-31_r09.zip` | 1423631458, `a80de967f445b3cf71803425f4e4b21b36e11d66` |
| `34` | `system-images;android-34;google_apis_playstore;x86_64` r14 | `sys-img/google_apis_playstore/x86_64-34_r14.zip` | 1510752654, `01d32617fd1937e540faf8731d70cf50e35af854` |
| `36` | `system-images;android-36;google_apis_playstore;x86_64` r7 | `sys-img/google_apis_playstore/x86_64-36_r07.zip` | 1924689206, `16fa3c441d29fde6c9eea2f766eecf77032d68b4` |
| `36-userdebug` | `system-images;android-36;default;x86_64` r2 (AOSP) | `sys-img/android/x86_64-36_r02.zip` | 844217077, `829c076e8ff448a336097ae25a355b495ba36e2c` |

Recorded 2026-12-02 (#384). The images' `build.prop` gives `ro.build.type=user` for the Play images and `userdebug` for
the AOSP one, and each nightly job fails unless the booted image reports the type its name implies. To roll one: pick the
revision from the XML, download it, check the size and SHA-1, and record the SHA-256 in the matrix and this table. If
Google stops serving a pinned zip, the nightly fails at the download and the pin is rolled.

## State of signature verification

`verification-metadata.xml` declares the key servers (`keyserver.ubuntu.com`, `keys.openpgp.org`) and trusts
`-sources`/`-javadoc` jars by pattern. At the bootstrap, Gradle could download the signing keys for only a minority of
the components (the rest carry `reason="A key couldn't be downloaded"` and are verified by SHA-256 only); every
component is checksum-verified regardless. Raising PGP coverage (re-running with `--refresh-keys` from a network that
reaches the key servers and checking the JetBrains, JUnit, detekt and Kover fingerprints upstream) is a `kind/chore`
issue on the 0.1 critical path, not a silent gap. The checksums stay beside the signatures, as the fallback when a
signature file cannot be fetched.

Keys added for Robolectric 4.18, JUnit 4 and their dependencies on revokt-android's unit-test classpaths (#379). Each
fingerprint is the one AndroidX trusts in its `gradle/verification-metadata.xml` (`android.googlesource.com/platform/frameworks/support`,
`androidx-main` at `350a9be`), with the key server's uid beside it, and each key verified, by `gpg --verify` of the
Maven Central (or Google Maven) `.asc` against the key fetched from `keyserver.ubuntu.com`, every file of this build
that it signs; each file's SHA-256 matches the one recorded. Sonatype's two keys, which sign only the parent POMs
`oss-parent` 4 and `jvnet-parent` 3, are ignored and those POMs verified by SHA-256, as #215 does for the BOM POMs.

| Key | Owner (key server uid) | Trusted for | Checked against |
|---|---|---|---|
| `0F06FF86BEEAF4E71866EE5232EE5355A6BC6E42` | Google Inc. (Linux Packages Signing Authority) `<linux-packages-keymaster@google.com>`: a signing subkey (2024-01-30, expires 2027-01-29) of primary `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796` | exact versions only since #446 (it expires 2027-01-29): see "Expired and expiring keys" | AndroidX `verification-metadata.xml`; `gpg --verify` of 4 file(s) |
| `2BAB4466B44F54F8F99BBBDD5ED22F661BBF0ACC` | Igor Sereda `<sereda@gmail.com>` | `com.almworks.sqlite4java` 1.0.392 | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `2FC53E6B1F681184F4CCD637F5C81DE10A0B8ECC` | Andrey Somov (SnakeYAML) `<public.somov@gmail.com>` | `org.yaml:snakeyaml` 2.7 | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `4F7E32D440EF90A83011A8FC6425559C47CC79C4` | java_re `<GF_RELEASE_WW@oracle.com>` | `javax.annotation:javax.annotation-api` 1.3.2 | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `638DBA7FF338F537EACB7AC0AE1B9D6007DDFA7C` | Jens Nyman `<jnyman@google.com>` | `com.google.testparameterinjector` 1.25 | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |
| `E52F07877A5805F9AF4AB0ACD46C5610D06E7001` | ICU Release Robot `<icu-robot@unicode.org>` | `com.ibm.icu:icu4j` 79.1 | ICU's `KEYS` (`github.com/unicode-org/icu`, `main`); AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `DBD744ACE7ADE6AA50DD591F66B50994442D2D40` | Square Clippy `<opensource@squareup.com>` | `com.squareup.okio` 3.6.0 (OkHttp 4.12's okio, on the test compile classpath) | AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |

Scope changes to keys already trusted (#379): `5767F9CDE920750621875079A40E24B5B408DBD5` (Robolectric, above) now trusts
the `org.robolectric` group, after `gpg --verify` of the 26 Robolectric 4.18 and `nativeruntime-dist-compat` 1.0.20 files;
`FF6E2C001948C5F2F38B0CC385911F425EC61B51` (JUnit) also trusts `junit:junit` 4.13.2, after `gpg --verify` of its jar and
`.pom`. Robolectric's `bcprov-jdk18on` 1.86 is raised to the catalog's 1.87 by a constraint in revokt-android (B47's
advisories).

Scope changes to keys already trusted (#382, AndroidX Lifecycle 2.11.0, `compileOnly` in revokt-android and on its unit
tests): three signing subkeys of Google's primary `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796`, all in the committed
keyring and listed under that primary in Google's published key `dl.google.com/linux/linux_signing_key.pub`, and each
trusted for `^androidx\..*` in AndroidX's `gradle/verification-metadata.xml` (`androidx-main` at `a1947d1`):
`0E225917414670F4442C250DFD533C07C264648F` (above) also trusts `androidx.lifecycle`;
`0F06FF86BEEAF4E71866EE5232EE5355A6BC6E42` (above) also trusts `androidx.collection` and `androidx.core` (narrowed by #446
to exact versions: see "Expired and expiring keys"); and
`A5F483CD733A4EBAEA378B2AE88979FB9B30ACF2` (2023-02-15, expired 2026-02-14) now trusts exactly `androidx.annotation`
`annotation` and `annotation-jvm` 1.9.1 and `androidx.profileinstaller` `profileinstaller` 1.4.0, the files it signed
on 2024-10-22 and 2024-09-12. #387 adds the `.module` files of `annotation` and `annotation-jvm` 1.8.1, which `profileinstaller` 1.4.0
names: signed 2024-07-11, checked with `gpg --verify` against Google's published key. Gradle's verification reads no key expiry or signature time, so an expired key trusted
for a whole group would pass any later file it, or a leaked copy of it, signed: the version pin is the only limit. Checked by `gpg --verify` of the
`dl.google.com` `.asc` signatures for the 18 jars, AARs and `.module` files of `lifecycle-*` 2.11.0, `annotation` 1.9.1,
`collection` 1.5.0, `core-viewtree` 1.0.0 and `profileinstaller` 1.4.0, each under the subkey named, whose SHA-256s
match the ones recorded. `androidx.arch.core`, `androidx.concurrent`, `androidx.startup` and `androidx.tracing` publish
no signatures and are verified by SHA-256 only. 2.11.1 (2026-11-19) was under two weeks old.

Scope changes to keys already trusted (#383, WorkManager 2.12.0, `api` in revokt-android-work, and `work-testing` 2.12.0
on its unit tests): four signing subkeys of Google's primary `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796`, all in the
committed keyring, each trusted for `^androidx\..*` in AndroidX's `gradle/verification-metadata.xml` (`androidx-main` at
`f473365`). The two current ones are listed under that primary in Google's published key
`dl.google.com/linux/linux_signing_key.pub`: `0E225917414670F4442C250DFD533C07C264648F` (above) also trusts
`androidx.work`, and `0F06FF86BEEAF4E71866EE5232EE5355A6BC6E42` (above) also trusts exactly `room-common`,
`room-common-jvm`, `room-runtime` and `room-runtime-android` 2.7.0 and `sqlite`, `sqlite-android`, `sqlite-framework` and
`sqlite-framework-android` 2.5.0 (WorkManager's database), version-pinned since the key expires on 2027-01-29, when
#446's rule applies to it. The two expired ones are no longer in the
published key and are listed under that primary on `keyserver.ubuntu.com`, so each is trusted for exact versions only
(#446's rule: Gradle's verification reads no key expiry or signature time): `A5F483CD733A4EBAEA378B2AE88979FB9B30ACF2`
(2023-02-15, expired 2026-02-14) also trusts `annotation-experimental` 1.4.1 and `collection` and `collection-jvm`
1.4.2, signed 2024-03-28 and 2024-07-16; and `8461EFA0E74ABAE010DE66994EB27DB2A3B88B8B` (2021-10-26, expired
2024-10-25) trusts `androidx.core` `core` 1.12.0, `lifecycle-common`, `lifecycle-livedata`, `lifecycle-livedata-core`,
`lifecycle-runtime` and `lifecycle-service` 2.6.2, and `tracing` and `tracing-ktx` 1.2.0, signed between 2023-08-29
and 2023-11-23. Checked by `gpg --verify` of the `dl.google.com` `.asc` signatures for the 37 jars, AARs and `.module`
files of those components, each under the subkey named (and the 8 `lifecycle-*` 2.11.0 files the unit tests align to,
under `0E225917…`), whose SHA-256s match the ones recorded. `androidx.annotation` `annotation` and `annotation-jvm`
1.6.0, `androidx.arch.core` `core-runtime` 2.1.0, `androidx.collection` `collection` 1.0.0, `androidx.concurrent`
`concurrent-futures-ktx` 1.1.0, `androidx.interpolator` 1.0.0, `androidx.profileinstaller` 1.3.0 and
`androidx.versionedparcelable` 1.1.1 publish no signatures and are verified by SHA-256 only. Resolved from an empty
Gradle user home.

androidx.test's runner 1.7.0 (#385; the maintainer approved androidx.test as `androidTestImplementation` only on
2026-12-03), with `androidx.test.services` `storage` 1.6.0, `androidx.annotation` `annotation` and `annotation-jvm`
1.7.0 and `androidx.tracing` `tracing` 1.1.0 on the Android modules' instrumented-test classpaths; `monitor` 1.8.0 and
`junit` 4.13.2 were already there. Two signing subkeys of Google's primary `EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796`,
both listed under it in Google's published key `dl.google.com/linux/linux_signing_key.pub` and trusted for
`^androidx\..*` in AndroidX's `gradle/verification-metadata.xml` (`androidx-main` at `100fac9`):
`0F06FF86BEEAF4E71866EE5232EE5355A6BC6E42` (2024-01-30, expires 2027-01-29) signed `runner` 1.7.0 and `storage` 1.6.0
on 2025-07-30, which its existing `androidx.test` trust covers, unchanged here (that trust was narrowed by #446 to exact
versions: see "Expired and expiring keys"); `8461EFA0E74ABAE010DE66994EB27DB2A3B88B8B`
(2021-10-26, expired 2024-10-25) signed `annotation` and `annotation-jvm` 1.7.0 on 2023-08-29, while valid, so it now
also trusts exactly those two at 1.7.0 (#446's rule). Checked by `gpg --verify` of the `dl.google.com` `.asc`
signatures for the 9 AARs, jars, POMs and `.module` files, each under the subkey named, whose SHA-256s match the ones
recorded. `tracing` 1.1.0 publishes no signatures and is verified by SHA-256 only. Resolved from an empty Gradle user
home.

## consumers/android-consumer

The Android floor's fixture (#388) is its own build (DECISIONS D15, B89), with its own Gradle 8.14.8 wrapper, its own
`gradle/verification-metadata.xml` and its own `gradle/verification-keyring.keys`, all three protected paths. Its AGP is
the catalog's `agp-floor`, and Renovate leaves the fixture alone, so its metadata changes only when the floor or the
published artifacts' dependencies change. To regenerate it, at the root `./gradlew publishAllToMavenLocal -Prevokt.ci`,
then in `consumers/android-consumer`, from an empty Gradle user home so every file is downloaded:

```
export GRADLE_USER_HOME=$(mktemp -d)
./gradlew check --write-verification-metadata sha256,pgp --export-keys
./gradlew check --write-verification-metadata sha256
```

then:

- **Pin every key.** Gradle's writer trusts keys by group, or by a regex such as `^com[.]google($|([.].*))`. Rewrite
  each `<trusted-key>` to one `<trusting group name version>` per component it signs in this build, and drop the
  per-file `<pgp>` entries. That is #446's rule for every key, not only expired ones: the fixture's dependencies are
  fixed, so a pin costs nothing and a later file signed by a leaked or expired key fails.
- **Keep `dev.revokt` trusted as an artifact.** It resolves only from `mavenLocal()` (an `exclusiveContent` filter in
  `settings.gradle.kts`), filled by `publishAllToMavenLocal` in the same run, and a snapshot's checksum changes with
  every build.
- **Check the result from a second empty home with `<key-servers enabled="false">`, `--refresh-keys`, and no
  `gradle/verification-keyring.gpg`.** Gradle reads that binary keyring, which `--export-keys` leaves behind and git
  ignores, in preference to the committed `.keys` file, so with it present a key missing from the `.keys` file still
  verifies locally and would fail in CI. A missing key fails the run (`build/reports/dependency-verification` lists the
  files). The run also catches a file Gradle resolved but did not write: `guava-parent` 33.3.1-jre's POM, added by hand
  with the SHA-256 of the file whose signature `gpg --verify` checked. Put the key servers back afterwards.
- **The keyring** holds each trusted key as `keyserver.ubuntu.com` serves it (minimal export; `keys.openpgp.org` for
  `991EFB94DB91127D`), since Gradle's own export drops the user IDs and `gpg` then refuses most keys. A minimal export
  can drop expired subkeys, so check that every `<trusted-key>` id is a key or subkey packet in the file (`gpg
  --list-packets`); Google's primary `7721F63BD38B4796` is the root keyring's copy, which keeps the expired subkeys
  `4EB27DB2A3B88B8B` and `E88979FB9B30ACF2` (`8461EFA0…`, `A5F483CD…`).
- **`settings.gradle.kts` is a protected path too**: its `exclusiveContent` filter is what makes `dev.revokt` resolve
  only from `mavenLocal()`, which the trusted-artifact entry for `dev.revokt` relies on.

Recorded 2026-12-03, with `profileinstaller` 1.4.0 and the `annotation-jvm` 1.8.1 it names added 2026-12-31 (#387; the key and the SHA-256s are the root metadata's): 640 files in 379 components, 65 trusted keys pinned to 346 components (62 primary keys in the keyring). `gpg --verify` of every
signed file's `.asc`, against the key as above, gave a good signature, and each file's SHA-256 matches the recorded one.
53 of the keys are fingerprints the root metadata already trusts, checked when they were added (the tables above);
here each trusts only the versions it signs in this build. The 12 new ones are each in AndroidX's
`gradle/verification-metadata.xml` (`androidx-main` at `bbfe2bc`), trusted there for the group named, the Apache ones
also in an Apache project's `KEYS` (`downloads.apache.org`):

| Key | Owner (key server uid) | Trusted for | Checked against |
|---|---|---|---|
| `0D35D3F60078655126908E8AF3D1600878E85A3D` | Netty Project Bot `<netty-project-bot@users.noreply.github.com>` | `io.netty` `netty-codec-http2`, `netty-codec-socks`, `netty-handler-proxy` 4.1.93.Final and 4.1.110.Final | AndroidX `verification-metadata.xml`; `gpg --verify` of 12 file(s) |
| `47504B76CF89C15C0512D9AFE16AB52D79FD224F` | Google Api Client Libraries (Releases) `<google-api-client-libraries@google.com>` | `com.google.api.grpc` `proto-google-common-protos` 2.17.0 and 2.48.0 | AndroidX `verification-metadata.xml`; `gpg --verify` of 4 file(s) |
| `54A26BFDC7ECDD39BA4C123AC3BAB45F4AF71FAB` | Yang Song `<songya@google.com>` | `io.opencensus` `opencensus-proto` 0.2.0 | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `600EA202B1EC682F4A788E5AAC7A514BC9F9BB70` | Punyashloka Biswal `<punya@google.com>` | `io.opencensus` `opencensus-api` 0.31.0 | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) |
| `696B6199A2A9D8C29CE78CC0D041CAD2E452550F` | Deanna `<deannagarcia@google.com>`, expired 2023-05-25 | `com.google.protobuf` `protobuf-bom`, `protobuf-java-util`, `protobuf-parent` 3.22.3 | AndroidX `verification-metadata.xml`; `gpg --verify` of 4 file(s) (made before the key expired) |
| `6BDACA2C0493CCA133B372D09C4F7E9D98B1CC53` | Benson Margulies `<bimargulies@apache.org>` | `org.apache` `apache` 15 | Apache Commons and Maven `KEYS`; AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `7E22D50A7EBD9D2CD269B2D4056ACA74D46000BF` | Norman Maurer `<norman@apache.org>` | `io.netty` `netty-buffer`, `netty-codec`, `netty-codec-http`, `netty-common`, `netty-handler`, `netty-parent`, `netty-resolver`, `netty-transport`, `netty-transport-native-unix-common` 4.1.93.Final and 4.1.110.Final | AndroidX `verification-metadata.xml`; `gpg --verify` of 34 file(s) |
| `95115197C5227C0887299D000F9FE62F88E938D8` | Brad Corso `<bcorso@google.com>`, expired 2026-11-29 | `com.google.dagger` `dagger` 2.48 | AndroidX `verification-metadata.xml`; `gpg --verify` of 2 file(s) (made before the key expired) |
| `B02335AA54CCF21E52BBF9ABD9C565AA72BA2FDD` | grpc-java-team-sonatype `<grpc-java-team-sonatype@google.com>` | `io.grpc` `grpc-context` 1.27.2; `grpc-api`, `grpc-context`, `grpc-core`, `grpc-netty`, `grpc-protobuf`, `grpc-protobuf-lite`, `grpc-services`, `grpc-stub` 1.57.2; `grpc-api`, `grpc-context`, `grpc-core`, `grpc-inprocess`, `grpc-netty`, `grpc-protobuf`, `grpc-protobuf-lite`, `grpc-stub`, `grpc-util` 1.69.1 | AndroidX `verification-metadata.xml`; `gpg --verify` of 35 file(s) |
| `B6E73D84EA4FCC47166087253FAAD2CD5ECBB314` | Rob Tompkins `<chtompki@apache.org>` | `org.apache.commons` `commons-parent` 52 | Apache Commons `KEYS`; AndroidX `verification-metadata.xml`; `gpg --verify` of 1 file(s) |
| `C6F7D1C804C821F49AF3BFC13AD93C3C677A106E` | Carl Mastrangelo `<carl@carlmastrangelo.com>` | `io.perfmark` `perfmark-api` 0.26.0 and 0.27.0 | AndroidX `verification-metadata.xml`; `gpg --verify` of 4 file(s) |
| `CE8075A251547BEE249BC151A2115AE15F6B8B72` | Stefan Bodewig `<bodewig@apache.org>` | `org.apache.commons` `commons-compress` 1.21, `commons-parent` 42 | Apache Commons and Ant `KEYS`; AndroidX `verification-metadata.xml`; `gpg --verify` of 3 file(s) |

The expired keys among the 53 (`2E3A1AFF…`, `3051D450…`, `4BF79B82…`, `4F8FEC67…`, `8461EFA0…`, `A5F483CD…`,
`EB1B3DE7…`) signed every file they are trusted for here before they expired. Five keys are ignored, their files
verified by SHA-256 only: Sonatype's `0374CF2E8DD1BDFD` (revoked; `jvnet-parent` 1) and `571A5291E827E1C7`
(`jvnet-parent` 3), which the root ignores for the same POMs; Paul King's `6A65176A0FB1CD0B` (`groovy` 3.0.22, on lint's
classpath) and Jesse Wilson's `8671A8DF71296252` (`javapoet` 1.10.0), which `gpg` verifies but Gradle does not load from
the keyring; and Rob Manning's `79752DB6C966F0B8`, which signed `com.google.android` `annotations` 4.1.1.4 in 2012, a
year after it expired. 55 files publish no signature and are verified by SHA-256 only.

Added 2026-12-27 for `revokt-cel`, on the unit test's classpath only (`testImplementation`; `verifyDex` checks that the
app holds none of it): 28 components, 47 files, so 684 files in 405 components, and 71 trusted keys. Each SHA-256 equals
the root metadata's for the same file; the one file the root does not resolve, `junit-bom` 5.14.4's POM, was compared with
Maven Central's. The six new keys are those of `dev.cel`, `re2j`, `antlr4` and `threeten-extra` ("Keys added after the
bootstrap"), and two the root already trusts: `2FC53E6B1F681184F4CCD637F5C81DE10A0B8ECC` (Andrey Somov, `snakeyaml` 2.7)
and `C3259D20DAEC4ACE6D57CC83340B090F727518D8` (Thomas Ball, `j2objc-annotations` 3.1). A sixth key is ignored, Hamcrest's
`A6ADFC93EF34893E` (`hamcrest-core` and `hamcrest-parent` 1.3), as in the root. `guava-parent` 33.7.2-jre's POM was added
by hand, as 33.3.1-jre's was.
