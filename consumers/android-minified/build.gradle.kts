// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

import org.gradle.process.ExecOperations
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.inject.Inject

// MinifiedConsumerTest's app (#389, test-plan.md `MinifiedConsumerTest`, spec §3 and android.md "Consumer R8 rules"): a
// release build that R8 minifies with the rules the artifacts ship and nothing of revokt's own, which the instrumented
// test runs against (testBuildType = release). Unlike consumers/android-consumer, the AGP floor's link-only build on
// published artifacts and without AndroidX Lifecycle, this app is in the root build on its AGP and project
// dependencies, so the nightly emulator job builds it with the Android modules, and it has lifecycle-process (#385's
// deferred row). Java sources; nothing is published.
plugins {
    id("com.android.application")
}

/**
 * build-logic's AndroidLibraryPlugin LINT_CONSTRAINTS, kept in step by hand: the verification metadata has only these.
 */
val lintConstraints =
    listOf(
        "com.google.guava:guava:33.7.2-jre" to "GHSA-xxph-c9ww-hj94; lint 32.5.3 declares 33.4.0-jre",
        "org.apache.commons:commons-lang3:3.18.0" to "GHSA-j288-q9x7-2f5v; lint 32.5.3 resolves 3.16.0",
        "org.apache.httpcomponents:httpclient:4.5.14" to "GHSA-7r82-7xv7-xcpj; lint 32.5.3 declares 4.5.6",
        "org.bouncycastle:bcprov-jdk18on:1.87" to
            "GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; lint 32.5.3 declares 1.80.2",
        "org.bouncycastle:bcpkix-jdk18on:1.87" to "GHSA-wg6q-6289-32hp; lint 32.5.3 declares 1.80.2",
        "org.bouncycastle:bcutil-jdk18on:1.87" to "keeps bcutil aligned with bcprov and bcpkix",
    )

dependencyLocking {
    lockAllConfigurations()
    lockMode.set(LockMode.STRICT)
}

android {
    namespace = "dev.revokt.consumer.minified"
    compileSdk =
        libs.versions.android.compileSdk
            .get()
            .toInt()

    defaultConfig {
        applicationId = "dev.revokt.consumer.minified"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // The instrumented test runs against the minified build.
    testBuildType = "release"

    buildTypes {
        release {
            isMinifyEnabled = true
            // The app's own rules keep MinifiedProbe, the test's entry point, and the classes androidx.test's runner
            // takes from the app; nothing of revokt's (proguard-rules.pro).
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            testProguardFiles("test-proguard-rules.pro")
            // Installable on the emulator: the debug key signs the release APK and its test APK alike.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    lint {
        abortOnError = true
        fatal += "NewApi"
        checkReleaseBuilds = false
    }
}

dependencies {
    // #385's deferred row: an app with ProcessLifecycleOwner, whose name R8 rewrites in revokt-android's Class.forName
    // guard (spec §3 "Dependency scopes": compileOnly there).
    implementation(libs.androidx.lifecycle.process)
    implementation(project(":revokt-android"))
    implementation(project(":revokt-android-work"))
    // The default `http` with revokt-okhttp present: OkHttpFetcher(OkHttpClient) over OkHttpClient() (spec §4 `http`).
    implementation(project(":revokt-okhttp"))

    // androidx.test is androidTestImplementation only (maintainer, 2026-12-03, #385): the runner, with JUnit 4.
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.junit4)

    constraints {
        // Android lint's tool classpath at the versions the Android modules raise it to (build-logic's
        // AndroidLibraryPlugin LINT_CONSTRAINTS, DECISIONS B47), the ones the verification metadata holds.
        for ((module, reason) in lintConstraints) add("androidLintTool", module) { because(reason) }
    }
}

// The test's TLS server (#389), as revokt-android's deviceTestPki mints the emulator suite's CAs (#385): a CA and a
// leaf for 127.0.0.1 under it, EC P-256, minted at build time by the JDK's keytool and never committed. The app's
// network security config trusts the CA (res/raw/minified_ca.der, in the app); the test APK carries the leaf, its
// PKCS#8 key and the CA, the chain its server presents.
abstract class MinifiedTestPki : DefaultTask() {
    @get:OutputDirectory
    abstract val appResDir: DirectoryProperty

    @get:OutputDirectory
    abstract val testResDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun mint() {
        val appRaw = appResDir.get().dir("raw").asFile
        val testRaw = testResDir.get().dir("raw").asFile
        for (dir in listOf(appRaw, testRaw)) {
            dir.deleteRecursively()
            dir.mkdirs()
        }
        val store = File(temporaryDir, "pki.p12")
        val request = File(temporaryDir, "leaf.csr")
        val issued = File(temporaryDir, "leaf.cer")
        listOf(store, request, issued).forEach { it.delete() }
        val keytool = File(System.getProperty("java.home"), "bin/keytool").absolutePath
        val access =
            listOf("-noprompt", "-storetype", "PKCS12", "-keystore", store.absolutePath, "-storepass", PASSWORD)

        fun run(vararg args: String) = exec.exec { commandLine(listOf(keytool) + args + access) }
        run("-genkeypair", *KEY, "-alias", "ca", "-dname", "CN=revokt minified test CA", "-ext", "bc:c",
            "-ext", "ku:c=keyCertSign,cRLSign", "-startdate", "-1d", "-validity", "3650")
        run("-genkeypair", *KEY, "-alias", "leaf", "-dname", "CN=revokt minified leaf", "-startdate", "-1d",
            "-validity", "30")
        run("-certreq", "-alias", "leaf", "-file", request.absolutePath)
        run("-gencert", "-alias", "ca", "-infile", request.absolutePath, "-outfile", issued.absolutePath, "-rfc",
            "-sigalg", "SHA256withECDSA", "-startdate", "-1d", "-validity", "30", "-ext", "san=ip:127.0.0.1",
            "-ext", "ku:c=digitalSignature", "-ext", "eku=serverAuth")

        val keys = KeyStore.getInstance("PKCS12")
        store.inputStream().use { keys.load(it, PASSWORD.toCharArray()) }
        val ca = keys.getCertificate("ca").encoded
        val leaf = issued.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it).encoded }
        File(appRaw, "minified_ca.der").writeBytes(ca)
        File(testRaw, "minified_test_ca.der").writeBytes(ca)
        File(testRaw, "minified_leaf.der").writeBytes(leaf)
        File(testRaw, "minified_leaf_key.der").writeBytes(keys.getKey("leaf", PASSWORD.toCharArray()).encoded)
        listOf(store, request, issued).forEach { it.delete() }
    }

    private companion object {
        const val PASSWORD = "revokt"
        val KEY = arrayOf("-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA")
    }
}

val minifiedTestPki =
    tasks.register<MinifiedTestPki>("minifiedTestPki") {
        description = "Mints MinifiedConsumerTest's test CA and its 127.0.0.1 leaf (#389)."
        appResDir.set(layout.buildDirectory.dir("generated/minifiedTestPki/app"))
        testResDir.set(layout.buildDirectory.dir("generated/minifiedTestPki/test"))
    }

androidComponents {
    onVariants { variant ->
        variant.sources.res?.addGeneratedSourceDirectory(minifiedTestPki, MinifiedTestPki::appResDir)
        variant.deviceTests.values.forEach {
            it.sources.res?.addGeneratedSourceDirectory(minifiedTestPki, MinifiedTestPki::testResDir)
        }
    }
}
