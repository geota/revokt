# consumers/

Consumer builds (spec §3.1 item 4, §9): a Maven project, a Java project, a Kotlin project and an Android app that
depend on the published artifacts through `mavenLocal()`. Run by `./gradlew check -Prevokt.ci` (the `ci-extras` job), after
`publishToMavenLocal`; never part of the plain `check`. They assert that the artifacts resolve (the KMP root and the
`-jvm` artifact, the BOM), that a Java caller sees the `@JvmField` limits and the declared exceptions, and that
`@JvmSynthetic` members stay invisible to Java. From 0.3 the Java consumer also runs a live `Revokt` (`trustManager`,
`trustManager(d)`, `sslContext`, `readyFuture`, `syncBlocking`, `addListener`, `status()`) and checks the §9 `Rule`
model's Java rows; the Kotlin consumer builds one through the `@JvmSynthetic` sugar (`Revokt { }`, the `kotlin.time`
overloads, the `suspend` members) and collects `state`.
Each grows with the API it consumes.

`android-consumer` is the Android floor (spec §3, §11, Appendix A): an app at minSdk 28 built with the catalog's
`agp-floor` (AGP 8.10.0, the first release that builds every Android artifact; DECISIONS B89). No AGP 8.x applies on the
repository's Gradle 9, so it is an independent build with its own Gradle 8.x wrapper and its own
`gradle/verification-metadata.xml` and keyring (DECISIONS D15), in which every trusted key is pinned to the exact
versions it signs here and `dev.revokt` resolves only from `mavenLocal()`. `consumerAndroid` runs its `check`:
`checkAarMetadata`, a debug build that `verifyDex` checks holds a class of each artifact, a minified release build that
R8 links, and lint with `NewApi` fatal. Its verification metadata is regenerated as `docs/dev/deps.md` describes.
