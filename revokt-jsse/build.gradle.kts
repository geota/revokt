// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

// The JVM facade (spec §3 module table): `Revokt` and the types around it arrive with their issues (#139 and on).
// ADR-0003 keeps it a separate artifact.
plugins {
    id("revokt.jvm-library")
}

dependencies {
    // Spec §3 "Dependency scopes": revokt-engine is api here, its types cross the builder signatures
    // (verifyDependencyScopes asserts it).
    api(project(":revokt-engine"))

    testImplementation(libs.kotlin.test.junit5)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    // The second TLS provider of the resumed-session SAN test (#290 review).
    testImplementation(libs.conscrypt.openjdk.uber)
    // FakeRevokt publishes a revoked set, so a handshake test sees REVOKED without a signed feed (#405). revokt-testing
    // depends on revokt-jsse's main classes; this edge is test-scope only, so no project cycle.
    testImplementation(project(":revokt-testing"))
    testRuntimeOnly(libs.junit.platform.launcher)
}

val largeCorpus: File? = providers.gradleProperty("revokt.corpus").orNull?.let { rootProject.file(it) }

// Conscrypt loads its JNI library; JDK 24+ warn and a later release blocks it without this (JDK 17+), as in revokt-engine.
tasks.withType<Test>().configureEach {
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    // LockChecksExtension (#462), from src/test/resources/META-INF/services: fails a test in which a lock guard failed
    // on the loader, whose executor swallows the throw.
    systemProperty("junit.jupiter.extensions.autodetection.enabled", "true")
    // The STARTING racers (#367) decode a real seed, which the tests build with the engine's SeedJob from data/seed's
    // committed test-signed fixture and the corpus filters it routes to. The trees are inputs; their paths reach the
    // tests without entering the cache key.
    jvmArgumentProviders.add(
        TestSeedFixture(rootProject.file("data/seed/src/test/resources/fixture"), rootProject.file("corpus/clubcard")),
    )
    // The eMudhra suite (intermediates.md "The eMudhra suite"): the committed OneCRL list, production CRLSet and
    // denylist inputs, and with `-Prevokt.corpus=<checkout>` the large corpus's CT seed leaves, CCADB PEMs and
    // intermediates recording, only the files it reads being inputs. Paths reach the tests without entering the cache key.
    jvmArgumentProviders.add(
        EmudhraCorpus(
            rootProject.file("corpus/onecrl"),
            rootProject.file("corpus/crlset"),
            rootProject.file("corpus/denylist"),
        ),
    )
    // GuideExamplesTest, CtGuideExamplesTest, ExemptionGuideTest, PrivateCaGuideTest and HttpClientsGuideTest read the guides' blocks, and compare their Kotlin with the source text it comes from.
    jvmArgumentProviders.add(
        GuideFiles(
            rootDir,
            files(
                rootProject.file("docs/guide/distrusting-keys.md"),
                rootProject.file("docs/guide/certificate-transparency.md"),
                rootProject.file("docs/guide/exemptions.md"),
                rootProject.file("docs/guide/private-ca.md"),
                rootProject.file("docs/guide/http-clients.md"),
                file("src/test/kotlin/dev/revokt/jsse/GuideExamples.kt"),
                file("src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt"),
                file("src/test/kotlin/dev/revokt/jsse/ExemptionGuideExamples.kt"),
                file("src/test/kotlin/dev/revokt/jsse/PrivateCaGuideExamples.kt"),
                rootProject.file("revokt-netty/src/grpcTest/kotlin/dev/revokt/netty/fetch/NettyGuideExamples.kt"),
                rootProject.file("revokt-cel/src/test/kotlin/dev/revokt/cel/GuideConditionsTest.kt"),
            ),
        ),
    )
    largeCorpus?.let {
        jvmArgumentProviders.add(
            LargeCorpus(
                it,
                fileTree(it) {
                    include("ct-seed/logs/*.tsv.gz", "issuer/ccadb-all/pems/*.csv", "issuer/mozilla-intermediates/**")
                },
            ),
        )
    }
}

// The tests that build that seed call the engine's internal SeedJob: friends of revokt-engine's jvm classes as they sit
// on the test compile classpath, as data/seed's job is (DataArtifactPlugin).
tasks.named<KotlinCompile>("compileTestKotlin") {
    friendPaths.from(
        configurations.named("testCompileClasspath").map { c ->
            c.incoming
                .artifactView {
                    componentFilter { it is ProjectComponentIdentifier && it.projectPath == ":revokt-engine" }
                }.files
        },
    )
}

class TestSeedFixture(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val fixture: File,
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val corpus: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> =
        listOf("-Drevokt.seedFixture=${fixture.absolutePath}", "-Drevokt.clubcardCorpus=${corpus.absolutePath}")
}

class EmudhraCorpus(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val onecrl: File,
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val crlset: File,
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val denylist: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> =
        listOf(
            "-Drevokt.onecrlCorpus=${onecrl.absolutePath}",
            "-Drevokt.crlsetCorpus=${crlset.absolutePath}",
            "-Drevokt.denylistCorpus=${denylist.absolutePath}",
        )
}

class GuideFiles(
    @get:Internal val root: File,
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) val files: FileCollection,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.guideRoot=${root.absolutePath}")
}

class LargeCorpus(
    @get:Internal val dir: File,
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE) val files: FileTree,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.corpus=${dir.absolutePath}")
}

animalsniffer {
    // The API-28 check skips only code marked @JdkOnly: JdkHttpFetcher's JDK 9+ calls (setAuthenticator,
    // Authenticator.getDefault), which spec §4 never runs on Android.
    annotation = "dev.revokt.jsse.fetch.JdkOnly"
}
