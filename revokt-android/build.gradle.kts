// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import java.util.zip.ZipFile

// The Android binding (spec §3 module table, §5.2 and docs/spec/android.md): AndroidPlatformTrust (#379); storage, the
// fetcher and the logger (#380), and the lifecycle observer (#382).
plugins {
    id("revokt.android-library")
}

android {
    namespace = "dev.revokt.android"
}

dependencies {
    // Spec §3 "Dependency scopes": revokt-jsse is api in every binding (its types cross the builder signatures).
    api(project(":revokt-jsse"))
    // Spec §3 "Dependency scopes": AndroidX Lifecycle is compileOnly with a Class.forName guard, for the §5.2 lifecycle
    // observer (#382); an app without it registers nothing. The unit tests run with it, and testDebugUnitTestNoLifecycle
    // without it.
    compileOnly(libs.androidx.lifecycle.process)
    testImplementation(libs.androidx.lifecycle.process)

    // Robolectric's JUnit 4 runner for the pure path-building and detection tests (CONTRIBUTING §6), and JUnit 4
    // itself, which Robolectric 4.18 does not bring (DECISIONS B61).
    testImplementation(libs.robolectric)
    testImplementation(libs.junit4)
    // PlainDelegateChainTest's differential row runs OkHttp 4.12's own BasicCertificateChainCleaner (spec android.md).
    testImplementation(libs.okhttp)
    // The §9.1 chain generator, whose worlds the differential row signs with real keys.
    testImplementation(project(":revokt-testing"))
    // KtorCioRefusalTest (spec §5.4 "CIO on Android", #377): the CIO adapter, and Ktor's OkHttp engine as the engine
    // Android accepts. The engine's OkHttp 5 is excluded so the 4.12 above stays PlainDelegateChainTest's; building a
    // client and the fetcher's build() checks touch no OkHttp class.
    testImplementation(project(":revokt-ktor-cio"))
    testImplementation(libs.ktor.client.okhttp) { exclude(group = "com.squareup.okhttp3") }

    constraints {
        // Robolectric 4.18 resolves bcprov-jdk18on 1.86 onto the unit-test classpaths; the catalog's 1.87 is the
        // version with the B47 advisories fixed.
        testImplementation(
            libs.bcprov,
        ) { because("GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; Robolectric 4.18 declares 1.86") }
    }
}

// PlainDelegateChainTest's second differential leg: OkHttp 5's BasicCertificateChainCleaner (B45 follows it, with its
// basic-constraints check), loaded beside the 4.12 test dependency in a class loader of its own. The jar alone: the
// cleaner reads only the JDK and the Kotlin standard library, which the test class path already has.
val okhttp5Cleaner =
    configurations.register("okhttp5Cleaner") {
        description = "OkHttp 5's jar, for PlainDelegateChainTest's OkHttp 5 differential."
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        attributes { attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME)) }
    }

dependencies { add("okhttp5Cleaner", "com.squareup.okhttp3:okhttp-jvm:${libs.versions.okhttp5.get()}") }

/** `-Drevokt.okhttp5Jar=<the jar>`, with the jar as a classpath input of the test task. */
abstract class OkHttp5Jar : CommandLineArgumentProvider {
    @get:Classpath
    abstract val jar: ConfigurableFileCollection

    override fun asArguments(): Iterable<String> = listOf("-Drevokt.okhttp5Jar=${jar.singleFile.absolutePath}")
}

tasks.withType<Test>().configureEach {
    jvmArgumentProviders.add(objects.newInstance<OkHttp5Jar>().apply { jar.from(okhttp5Cleaner) })
    systemProperty("revokt.okhttp5Version", libs.versions.okhttp5.get())
    // RevoktLifecycleObserverTest (#382) syncs from data/seed's committed test-signed fixture, and its STARTING racer
    // decodes a seed built from it with the engine's SeedJob, as revokt-jsse's TestSeed does. The trees are inputs;
    // their paths reach the tests without entering the cache key.
    jvmArgumentProviders.add(
        TestSeedFixture(rootProject.file("data/seed/src/test/resources/fixture"), rootProject.file("corpus/clubcard")),
    )
}

class TestSeedFixture(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val fixture: File,
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val corpus: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> =
        listOf("-Drevokt.seedFixture=${fixture.absolutePath}", "-Drevokt.clubcardCorpus=${corpus.absolutePath}")
}

// The test seed is built by the engine's internal SeedJob: the unit tests are friends of revokt-engine's classes as they
// sit on the test compile classpath, as revokt-jsse's tests are.
tasks
    .withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>()
    .matching {
        it.name.endsWith("UnitTestKotlin")
    }.configureEach {
        friendPaths.from(
            configurations.named("debugUnitTestCompileClasspath").map { c ->
                c.incoming
                    .artifactView {
                        componentFilter { it is ProjectComponentIdentifier && it.projectPath == ":revokt-engine" }
                    }.files
            },
        )
    }

// The default `http` with revokt-okhttp on the class path (spec §4 `http`, AndroidHttpDefaultTest): the debug unit tests
// again, on their own class path plus revokt-okhttp's jar (OkHttp 4.12 is already a test dependency), so the class-name
// lookup finds OkHttpFetcher there and AndroidHttpFetcher on the plain leg. The test reads which leg it is on.
val okhttpBinding =
    configurations.register("okhttpBinding") {
        description = "revokt-okhttp's jar, for AndroidHttpDefaultTest's OkHttp leg."
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        attributes {
            attribute(Usage.USAGE_ATTRIBUTE, objects.named(Usage.JAVA_RUNTIME))
            attribute(Category.CATEGORY_ATTRIBUTE, objects.named(Category.LIBRARY))
            attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, objects.named(LibraryElements.JAR))
        }
    }

dependencies { add("okhttpBinding", project(":revokt-okhttp")) }

val testDebugUnitTestOkHttp =
    tasks.register<Test>("testDebugUnitTestOkHttp") {
        description = "AndroidHttpDefaultTest with revokt-okhttp on the class path (spec §4 `http`)."
        group = "verification"
        val unitTest = tasks.named<Test>("testDebugUnitTest")
        testClassesDirs = files(unitTest.map { it.testClassesDirs })
        classpath = files(unitTest.map { it.classpath }) + files(okhttpBinding)
        filter { includeTestsMatching("dev.revokt.android.AndroidHttpDefaultTest") }
        systemProperty("revokt.okhttpBinding", "true")
        mustRunAfter(unitTest)
    }

// Spec §3's Class.forName guard (RevoktLifecycleAbsentTest, #382): the debug unit tests again without AndroidX
// Lifecycle's classes, so observeLifecycle meets an app that lacks it. The test reads which leg it is on.
val testDebugUnitTestNoLifecycle =
    tasks.register<Test>("testDebugUnitTestNoLifecycle") {
        description = "RevoktLifecycleAbsentTest without AndroidX Lifecycle on the class path (spec §3, §5.2)."
        group = "verification"
        val unitTest = tasks.named<Test>("testDebugUnitTest")
        testClassesDirs = files(unitTest.map { it.testClassesDirs })
        // Drops each jar holding AndroidX Lifecycle's classes (package androidx.lifecycle, its group's only one), read
        // from the jar rather than its path: AGP puts each AAR's classes on the unit-test class path through several
        // transforms whose file names differ.
        classpath =
            files(unitTest.map { it.classpath }).filter { entry ->
                !entry.isFile ||
                    ZipFile(entry).use { zip ->
                        zip.entries().asSequence().none { it.name.startsWith("androidx/lifecycle/") }
                    }
            }
        filter { includeTestsMatching("dev.revokt.android.RevoktLifecycleAbsentTest") }
        systemProperty("revokt.noLifecycle", "true")
        mustRunAfter(unitTest)
    }

tasks.named("check") { dependsOn(testDebugUnitTestOkHttp, testDebugUnitTestNoLifecycle) }
