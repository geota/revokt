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

`-Prevokt.native` includes `revokt-engine-upki`, which does not exist until the 0.2 upki issue; until then the command
fails at settings evaluation with it, so drop that flag.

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
| `3EC80CAD1A3D50AFBBEFC136C2B98E64C61147AC` | uid "Norbert Fabritius `<nfabritius@google.com>`" (self-asserted on `keyserver.ubuntu.com`, created 2026-09-23; not on `keys.openpgp.org`) for `org.conscrypt:conscrypt-openjdk-uber` 2.8.0, oracle 2; trusted for that version only | Conscrypt publishes no project key (its `release/README.md` has each releaser sign with a personal key), so CONTRIBUTING §3's check against an upstream-published key cannot be met literally. The evidence: the Maven Central `.asc` signatures for 2.8.0 carry this key's fingerprint, and the GitHub user `inorick` (Norbert Fabritius), who merges upstream PRs, published the 2.8.0 release on `github.com/google/conscrypt`. The uid's tie to that person is not otherwise verified (`inorick` lists no GPG key; the release commit is GitHub-verified by web-flow, not by this key). 2.7.0 is signed by a different key, `49CF4E3B2996BE658A57DD39655CCC51B9BD2C38`, for #13's second part | 2026-10-25, #13 |
| `49CF4E3B2996BE658A57DD39655CCC51B9BD2C38` | uid "Juerg Wullschleger (Key for signing maven artifacts) `<juerg@google.com>`" (self-asserted on `keyserver.ubuntu.com`, created 2026-05-27; `keys.openpgp.org` serves the key without a uid, so the email is unverified there) for `org.conscrypt:conscrypt-openjdk-uber` 2.7.0, the matrix's previous Conscrypt minor; trusted for that version only | As for 2.8.0, upstream publishes no project key. The evidence: the Maven Central `.asc` signatures for 2.7.0 carry this key's fingerprint (signed 2026-08-31), and the GitHub user `juergw` (Jürg Wullschleger), who made 74 of the last 100 upstream commits, published the 2.7.0 release on `github.com/google/conscrypt` that day. The uid's tie to that person is not otherwise verified | 2026-10-25, #13 |
| `F3FF33E96F18AA62DD580F9651FBF517CE6D6B80` | Gradle Inc. `<maven-publishing@gradle.com>`: the signing subkey of primary key `EA96F38569C044AAEF7FCF732887F479B0B9771A`, created 2026-08-14 (`org.gradle.kotlin:gradle-kotlin-dsl-plugins` 6.7.13 only, the `kotlin-dsl` plugin Gradle 9.9.2 applies) | both fingerprints in `KEYS.md` on `github.com/gradle/gradle`, which names the subkey as the one to trust and lists the previous key `1BD97A6A154E7810EE0BC832E2F38302C8075E3D` as revoked (superseded) on 2026-08-08; the same primary key and uid on `keyserver.ubuntu.com`; `gpg --verify` of the `.asc` signatures on the Plugin Portal for the 6.7.13 jar, `.module` and `.pom`, and of `gradle-9.9.2-bin.zip.asc` | 2026-11-26, Gradle 9.9.2 bump |
| `7B121B76A7ED6CE6E60AD51784E913A8E3A748C0` | The Legion of the Bouncy Castle Inc. (Maven Repository Artifact Signer) `<bcmavensync@bouncycastle.org>`, rsa3072, created 2023-06-07, expires 2028-06-05 (`org.bouncycastle:bcprov-jdk18on` 1.87 only, `revokt-bc`'s provider) | `bc_maven_public_key.asc` (`downloads.bouncycastle.org/java/`), the key Bouncy Castle publishes under "Maven Central Signing Key" on `bouncycastle.org/download/bouncy-castle-java/`: same fingerprint; the same key and uid on `keyserver.ubuntu.com`; `gpg --verify` of the Maven Central `.asc` signatures for the 1.87 jar and `.pom` (signed 2026-11-11), whose SHA-256s match the ones recorded | 2026-11-29, #394 |
| `5767F9CDE920750621875079A40E24B5B408DBD5` | Robolectric Developers `<robolectric@googlegroups.com>`, rsa2048, created 2014-11-07 (`org.robolectric:android-all-instrumented` 16-robolectric-13921718-2-i7 only, the SDK 36 jar Robolectric reads offline) | the full fingerprint from two independent sources: `keyserver.ubuntu.com` (this key, uid "Robolectric Developers") and AndroidX's `gradle/verification-metadata.xml` (`android.googlesource.com/platform/frameworks/support`, `androidx-main` at `a35398a`), which trusts this fingerprint for `org.robolectric`; Robolectric's own release instructions in its wiki (`Performing-a-Release.md`, `robolectric.wiki.git` at `237ac7b`) name only the short ID `B408DBD5`, which matches; not on `keys.openpgp.org`; `gpg --verify` of the Maven Central `.asc` signatures for that jar and `.pom` (signed 2026-11-04), whose SHA-256s match the ones recorded | 2026-11-30, #378 |

Scope changes to keys already trusted:

- `5DD80B0DDCCBE005F0A47FD66751E1A6E2001B8D` (uid "lysine.dev `<project-lysine@commonhaus.org>`", ed25519, created
  2026-07-21; already trusted for `com.squareup.okio`) also trusts `com.squareup.okhttp3` `okhttp` and
  `okhttp-jvm` (#364). Checked against OkHttp's `CHANGELOG.md` on `github.com/lysine-dev/okhttp` (5.5.0: "OkHttp
  artifacts are now signed with our new signing key", linking this fingerprint on `keyserver.ubuntu.com`), and by
  `gpg --verify` of the Maven Central `.asc` signatures for the `okhttp` 4.12.1 jar, `.module` and `.pom`, the `okhttp`
  5.5.1 `.module` and `.pom`, and the `okhttp-jvm` 5.5.1 jar and `.module`.
- `7B121B76A7ED6CE6E60AD51784E913A8E3A748C0` (Bouncy Castle, above) also trusts `bc-jdk18on-bom`, `bcprov-jdk18on`,
  `bcpkix-jdk18on` and `bcutil-jdk18on` 1.80.2, whose POMs AGP 9.5.3 and Android lint declare, and `bcpkix-jdk18on` and
  `bcutil-jdk18on` 1.87, the versions B47's constraints resolve on the build and lint classpaths (#378). Checked by `gpg --verify` of the Maven Central `.asc` signatures for each jar and `.pom`, against the key from
  `bc_maven_public_key.asc` on `downloads.bouncycastle.org/java/`.
- `2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB` (uid "Gary David Gregory (Code signing key) `<ggregory@apache.org>`";
  already trusted for `commons-io`, `commons-lang3` 3.18.0 and `commons-text` 1.14.0) also trusts `commons-codec`
  1.17.1, `commons-compress` 1.27.1, `commons-lang3` 3.16.0 and `commons-parent` 69, 71 and 72, from AGP 9.5.3's and
  detekt's classpaths (#378). Checked against the Apache Commons `KEYS` file (`downloads.apache.org/commons/KEYS`), which
  lists this key with the same fingerprint, and by `gpg --verify` of the Maven Central `.asc` signatures for each of those
  jars and `.pom` files.

Keys ignored, with their artifacts verified by SHA-256 only (#378): the Android Gradle plugin, Android lint and their
dependencies are signed by 36 keys (Google's Android key `0E225917414670F4442C250DFD533C07C264648F` for
`com.android.*` and `androidx.databinding`, and individual maintainers' keys for the rest) whose fingerprints no
publisher source that was checked lists: `developer.android.com/build/dependency-verification` names none. Each is an
`<ignored-key>` in `verification-metadata.xml`, so Gradle checks those artifacts against the recorded SHA-256 instead of
failing on an untrusted signature. `com.google.auto.value` 1.6.2, signed by the key trusted for `com.google.code.gson`
(`C7BE5BCC9FEC15518CFDA882B0F3710FA64900E7`), ignores that key for its own artifacts only. The aapt2 binary jars, which AGP
resolves in a detached configuration for the host (`-osx` and `-linux`), carry SHA-256s taken from `dl.google.com`.

## State of signature verification

`verification-metadata.xml` declares the key servers (`keyserver.ubuntu.com`, `keys.openpgp.org`) and trusts
`-sources`/`-javadoc` jars by pattern. At the bootstrap, Gradle could download the signing keys for only a minority of
the components (the rest carry `reason="A key couldn't be downloaded"` and are verified by SHA-256 only); every
component is checksum-verified regardless. Raising PGP coverage (re-running with `--refresh-keys` from a network that
reaches the key servers and checking the JetBrains, JUnit, detekt and Kover fingerprints upstream) is a `kind/chore`
issue on the 0.1 critical path, not a silent gap. The checksums stay beside the signatures, as the fallback when a
signature file cannot be fetched.
