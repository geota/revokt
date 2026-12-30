# consumers/

Consumer builds (spec §3.1 item 4, §9): a Maven project, a Java project, a Kotlin project and an Android app that
depend on the published artifacts through `mavenLocal()`. Run by `./gradlew check -Prevokt.ci` (the `ci-extras` job), after
`publishToMavenLocal`; never part of the plain `check`. They assert that the artifacts resolve (the KMP root and the
`-jvm` artifact, the BOM), that a Java caller sees the `@JvmField` limits and the declared exceptions, and that
`@JvmSynthetic` members stay invisible to Java. From 0.3 the Java consumer also runs a live `Revokt` (`startAsync`,
`trustManager`, `trustManager(d)`, `sslContext`, `readyFuture`, `syncBlocking`, `addListener`, `counters()`) and checks
the §9 `Rule` model's Java rows; the Kotlin consumer builds one through the `@JvmSynthetic` sugar (`Revokt { }`, the
`kotlin.time` overloads, the `suspend` members) and collects `state`.
Each grows with the API it consumes. The Kotlin consumer also compiles the README's JVM quickstarts (OkHttp, Ktor) under
`dev.revokt.consumer.quickstart`, which it never runs: they write under `/var/lib` and fetch from Mozilla.

`android-consumer` is the Android floor (spec §3, §11, Appendix A): an app at minSdk 28 built with the catalog's
`agp-floor` (AGP 8.10.0, the first release that builds every Android artifact; DECISIONS B89). No AGP 8.x applies on the
repository's Gradle 9, so it is an independent build with its own Gradle 8.x wrapper and its own
`gradle/verification-metadata.xml` and keyring (DECISIONS D15), in which every trusted key is pinned to the exact
versions it signs here and `dev.revokt` resolves only from `mavenLocal()`. `consumerAndroid` runs its `check`:
`checkAarMetadata`, a debug build that `verifyDex` checks holds a class of each artifact, a minified release build that
R8 links, lint with `NewApi` fatal, and a unit test that compiles a distrust condition with `revokt-cel`, which
`verifyDex` checks is not in the app. Its verification metadata is regenerated as `docs/dev/deps.md` describes.

`android-minified` is `MinifiedConsumerTest`'s app (#389, test-plan.md): a release build that R8 minifies with the rules
the Android artifacts ship, whose own `proguard-rules.pro` keeps `MinifiedProbe`, the instrumented test's entry point,
and the classes androidx.test's runner takes from the app, nothing of revokt's. The test (`testBuildType = "release"`)
hands the probe every revokt name as a string R8 never sees, runs one handshake through the app's instance, has
WorkManager run `RevoktSyncWorker` by its name and starts an activity so the lifecycle observer calls the provider.
Unlike the four builds above it is a module of the root build, included under `-Prevokt.ci` on project dependencies, so
the nightly emulator job builds it with the Android modules on the repository's AGP and its verification metadata; it
has AndroidX Lifecycle, which `android-consumer` leaves out to link the observer's `-dontwarn` case. Nothing is
published. The nightly runs it on one emulator image. It also compiles the README's Android quickstart
(`dev.revokt.consumer.quickstart`), whose classes the manifest never names, so R8 drops them from the minified build.
`.github/scripts/test_readme_snippets.py` keeps the README's blocks equal to both sets of quickstart sources (#395).
