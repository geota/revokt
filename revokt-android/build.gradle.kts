// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import org.gradle.process.ExecOperations
import java.security.KeyStore
import java.util.zip.ZipFile
import javax.inject.Inject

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
    // Spec §3 "Dependency scopes", §6.4: hands the profile the app's build made from src/main/baseline-prof.txt
    // to ART on installs that did not, such as one from outside Google Play. ART compiles by it later.
    api(libs.androidx.profileinstaller)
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

    // The emulator suite (#385, test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator]): revokt-okhttp and its
    // OkHttp 4.12 for the 3-arg memo leg, the pinner over a plain delegate and the wiring legs whose build() creates
    // OkHttpClient(). The runner comes from the android-library convention.
    androidTestImplementation(project(":revokt-okhttp"))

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
    // BaselineProfileTest reads the shipped rules from the module's directory.
    inputs.file("src/main/baseline-prof.txt").withPathSensitivity(PathSensitivity.RELATIVE).withPropertyName("profile")
    // RevoktLifecycleObserverTest (#382) syncs from data/seed's committed test-signed fixture, and its STARTING racer
    // decodes a seed built from it with the engine's SeedJob, as revokt-jsse's TestSeed does. The trees are inputs;
    // their paths reach the tests without entering the cache key.
    jvmArgumentProviders.add(
        TestSeedFixture(rootProject.file("data/seed/src/test/resources/fixture"), rootProject.file("corpus/clubcard")),
    )
    // MtcRouteTest reads BoringSSL's Merkle Tree CA and certificate.
    jvmArgumentProviders.add(MtcCorpus(rootProject.file("corpus/mtc")))
}

class MtcCorpus(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> = listOf("-Drevokt.mtcCorpus=${dir.absolutePath}")
}

class TestSeedFixture(
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val fixture: File,
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE) val corpus: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): List<String> =
        listOf("-Drevokt.seedFixture=${fixture.absolutePath}", "-Drevokt.clubcardCorpus=${corpus.absolutePath}")
}

// The test seed is built by the engine's internal SeedJob: the unit tests are friends of revokt-engine's classes as they
// sit on the test compile classpath, as revokt-jsse's tests are. The emulator suite is too, for the internal
// AnchorSnapshot builder its PKIX fallback row hands PkixPathBuilderFallback, as revokt-engine's own test does (#385),
// and of revokt-jsse's, for the M2 rows that publish a preload set on an instance's loader as an install does (#533).
fun engineFriend(
    classpath: String,
    projects: Set<String> = setOf(":revokt-engine"),
) = configurations.named(classpath).map { c ->
    c.incoming
        .artifactView {
            componentFilter { it is ProjectComponentIdentifier && it.projectPath in projects }
        }.files
}

tasks
    .withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>()
    .matching {
        it.name.endsWith("UnitTestKotlin")
    }.configureEach {
        friendPaths.from(engineFriend("debugUnitTestCompileClasspath"))
    }

tasks
    .withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>()
    .matching {
        it.name == "compileDebugAndroidTestKotlin"
    }.configureEach {
        friendPaths.from(engineFriend("debugAndroidTestCompileClasspath", setOf(":revokt-engine", ":revokt-jsse")))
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
// Lifecycle's classes, so syncOnForeground meets an app that lacks it. The test reads which leg it is on.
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

// The emulator suite's network security config (src/androidTest/res/xml/revokt_device_nsc.xml) trusts two test CAs: the
// base config's and one host's own <trust-anchors> (AndroidTrustManagerDeviceTest, AndroidFetcherDeviceTest, #385).
// Each is minted at build time by the JDK's keytool, EC P-256, and never committed; the test APK carries each
// certificate (res/raw/<name>.der, which the config names) and its PKCS#8 key (res/raw/<name>_key.der), from which the
// tests sign their leaves on the device.
abstract class DeviceTestPki : DefaultTask() {
    @get:OutputDirectory
    abstract val resDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun mint() {
        val raw = resDir.get().dir("raw").asFile
        raw.deleteRecursively()
        raw.mkdirs()
        val keytool = File(System.getProperty("java.home"), "bin/keytool")
        val password = "revokt"
        for ((name, cn) in CAS) {
            val store = File(temporaryDir, "$name.p12")
            store.delete()
            exec.exec {
                val where = listOf("-keystore", store.absolutePath, "-storepass", password, "-dname", "CN=$cn")
                commandLine(listOf(keytool.absolutePath) + KEYTOOL.split(' ') + where)
            }
            val keys = KeyStore.getInstance("PKCS12")
            store.inputStream().use { keys.load(it, password.toCharArray()) }
            File(raw, "$name.der").writeBytes(keys.getCertificate("ca").encoded)
            File(raw, "${name}_key.der").writeBytes(keys.getKey("ca", password.toCharArray()).encoded)
            store.delete()
        }
    }

    private companion object {
        const val KEYTOOL =
            "-genkeypair -noprompt -storetype PKCS12 -alias ca -keyalg EC -groupname secp256r1 " +
                "-sigalg SHA256withECDSA -ext bc:c -ext ku:c=keyCertSign,cRLSign -startdate -1d -validity 3650"
        val CAS =
            listOf("revokt_device_ca" to "revokt device test CA", "revokt_device_own_ca" to "revokt device own CA")
    }
}

val deviceTestPki =
    tasks.register<DeviceTestPki>("deviceTestPki") {
        description = "Mints the emulator suite's two test CAs into its generated resources (#385)."
        resDir.set(layout.buildDirectory.dir("generated/deviceTestPki/res"))
    }

// CertificateFactoryReplayTest (#386, test-plan.md §9 [emulator], §9.2): the test APK carries revokt-engine's replay
// bundle as its `replay/` assets: the committed corpus (generated there, gzipped), the matrix's emulator images and
// their committed recordings. The configuration holds one project dependency and no module, so it is not locked.
val deviceReplay =
    configurations.register("deviceReplay") {
        description = "revokt-engine's device replay bundle, for the test APK's assets (#386)."
        isCanBeConsumed = false
        isCanBeResolved = true
        isTransitive = false
        resolutionStrategy.deactivateDependencyLocking()
    }

dependencies {
    add("deviceReplay", project(mapOf("path" to ":revokt-engine", "configuration" to "deviceReplayBundle")))
}

/** Copies the replay bundle under `replay/` of a generated assets directory. */
abstract class DeviceReplayAssets : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val bundle: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val assetsDir: DirectoryProperty

    @get:Inject
    abstract val files: FileSystemOperations

    @TaskAction
    fun copy() {
        files.sync {
            from(bundle)
            into(assetsDir.dir("replay"))
        }
    }
}

val deviceReplayAssets =
    tasks.register<DeviceReplayAssets>("deviceReplayAssets") {
        description = "Puts revokt-engine's device replay bundle into the test APK's assets (#386)."
        bundle.from(deviceReplay)
        assetsDir.set(layout.buildDirectory.dir("generated/deviceReplay/assets"))
    }

androidComponents {
    onVariants { variant ->
        variant.deviceTests.values.forEach {
            it.sources.res?.addGeneratedSourceDirectory(
                deviceTestPki,
                DeviceTestPki::resDir,
            )
            it.sources.assets?.addGeneratedSourceDirectory(deviceReplayAssets, DeviceReplayAssets::assetsDir)
            // MtcPlatformDeviceTest reads BoringSSL's Merkle Tree CA and certificate.
            it.sources.assets?.addStaticSourceDirectory("../corpus/mtc")
            // The §9.2 platform view revokt-engine's JVM replay compiles too (JavaFields, PlatformObservation), so an
            // image records what the JVM oracles compare.
            it.sources.kotlin?.addStaticSourceDirectory("../revokt-engine/src/platformView/kotlin")
        }
    }
}
