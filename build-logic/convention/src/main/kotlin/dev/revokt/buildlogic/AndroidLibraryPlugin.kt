// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import com.android.build.api.dsl.LibraryExtension
import io.gitlab.arturbosch.detekt.Detekt
import io.gitlab.arturbosch.detekt.extensions.DetektExtension
import kotlinx.validation.KotlinApiBuildTask
import kotlinx.validation.KotlinApiCompareTask
import org.gradle.api.JavaVersion
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.publish.PublishingExtension
import org.gradle.api.publish.maven.MavenPublication
import org.gradle.api.tasks.ClasspathNormalizer
import org.gradle.api.tasks.Copy
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Sync
import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.dependencies
import org.gradle.kotlin.dsl.named
import org.gradle.kotlin.dsl.register
import org.gradle.kotlin.dsl.withType
import org.gradle.process.CommandLineArgumentProvider
import org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinAndroidProjectExtension
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile
import org.jlleitschuh.gradle.ktlint.KtlintExtension
import java.io.File

/**
 * A published Android library (`revokt-android`, `revokt-android-work`; CONTRIBUTING §3, #378) on AGP 9 with its
 * built-in Kotlin: minSdk 28 (spec §3), compileSdk from the catalog, explicit API, JDK 17 bytecode built on 21, the
 * module's `consumer-rules.pro` shipped in the AAR as its consumer R8 rules, androidx.test's AndroidJUnitRunner for the
 * instrumented tests, lint with `NewApi` fatal on `check`,
 * Robolectric offline over the catalog's cached `android-all` jar, ktlint, detekt, API dumps (the validator's Android
 * support), the POM licence and dependency-scope assertions, dependency locking. One `maven` publication of the
 * release variant with its sources jar. The modules are included only under `-Prevokt.ci`, so `./gradlew check`
 * needs no Android SDK (CONTRIBUTING §6).
 */
class AndroidLibraryPlugin : Plugin<Project> {
    override fun apply(target: Project): Unit = with(target) {
        pluginManager.apply("com.android.library")
        pluginManager.apply("maven-publish")
        pluginManager.apply("org.jlleitschuh.gradle.ktlint")
        pluginManager.apply("io.gitlab.arturbosch.detekt")

        applyDependencyLocking()

        extensions.configure<LibraryExtension> {
            compileSdk = VersionCatalog.androidCompileSdk(project)
            defaultConfig {
                minSdk = Conventions.ANDROID_MIN_SDK
                consumerProguardFiles(CONSUMER_RULES)
                // The emulator matrix's instrumented tests (`connectedCheck`, CONTRIBUTING §6, #384, #385) run on
                // androidx.test's AndroidJUnitRunner, the test APK's one androidx.test dependency (below).
                testInstrumentationRunner = INSTRUMENTATION_RUNNER
            }
            compileOptions {
                sourceCompatibility = JavaVersion.toVersion(Conventions.JDK_RELEASE)
                targetCompatibility = JavaVersion.toVersion(Conventions.JDK_RELEASE)
            }
            lint {
                // CONTRIBUTING §3: lint analyses only a module's own sources, and NewApi is fatal on the Android modules.
                fatal += "NewApi"
                abortOnError = true
                checkReleaseBuilds = true
            }
            publishing {
                singleVariant(PUBLISHED_VARIANT) { withSourcesJar() }
            }
        }

        extensions.configure<KotlinAndroidProjectExtension> {
            explicitApi()
            jvmToolchain(Conventions.JDK_BUILD)
            compilerOptions {
                jvmTarget.set(JvmTarget.fromTarget(Conventions.JDK_RELEASE.toString()))
                // No DefaultImpls class beside an interface with a default method: once published it could never go.
                jvmDefault.set(JvmDefaultMode.NO_COMPATIBILITY)
                allWarningsAsErrors.set(true)
            }
        }

        extensions.configure<KtlintExtension> {
            version.set(VersionCatalog.ktlint(project))
            // The repository's .editorconfig style (ktlint_official), as on the other modules.
            android.set(false)
        }
        extensions.configure<DetektExtension> {
            buildUponDefaultConfig = true
            config.setFrom(rootProject.layout.projectDirectory.file("detekt.yml"))
            baseline = null
        }
        tasks.named("check") {
            dependsOn(tasks.withType<Detekt>().matching { !it.name.startsWith("detektBaseline") && it.name != "detektGenerateConfig" })
        }
        dependencies {
            "detektPlugins"(Conventions.DETEKT_RULES)
            // androidx.test is androidTestImplementation only (maintainer, 2026-12-03, #385): the runner, with JUnit 4.
            "androidTestImplementation"(VersionCatalog.androidxTestRunner(project))
            constraints {
                add("ktlint", "ch.qos.logback:logback-core:1.5.34") { because("GHSA-jhq6-gfmj-v8fx, GHSA-p47f-322f-whfh, GHSA-qqpg-mvqg-649v") }
                add("ktlint", "ch.qos.logback:logback-classic:1.5.34") { because("keeps logback-classic aligned with logback-core") }
                // Android lint's tool classpath at versions with advisories (#378, DECISIONS.md B47); build-logic raises
                // the same ones on the build classpath.
                for ((module, reason) in LINT_CONSTRAINTS) add(ANDROID_LINT_TOOL, module) { because(reason) }
            }
        }

        configureRobolectricOffline()
        configureApiDump()

        extensions.configure<PublishingExtension> {
            publications.register<MavenPublication>("maven") {
                // AGP creates the variant's software component during configuration; afterEvaluate reads it.
                afterEvaluate { from(components.getByName(PUBLISHED_VARIANT)) }
            }
        }
        configurePublishingPom()

        val verifyPomLicenses = tasks.register<VerifyPomLicensesTask>("verifyPomLicenses") {
            description = "Every generated POM declares exactly the module's licence (spec §3.1 item 1)."
            group = "verification"
            expectedLicense.set(Conventions.licenseOf(project.name))
            rootDir.set(rootProject.layout.projectDirectory)
            poms.from(layout.buildDirectory.dir("publications").map { dir -> dir.asFileTree.matching { include("**/pom-default.xml") } })
            dependsOn(tasks.matching { it.name.startsWith("generatePomFileFor") })
        }
        val verifyDependencyScopes = tasks.register<VerifyDependencyScopesTask>("verifyDependencyScopes") {
            description = "Okio and revokt-clubcard never in an api variant; bindings keep their client in their own module (spec §3)."
            group = "verification"
            projectName.set(project.name)
            apiDependencies.set(project.provider { declaredDependencies(project, "api") })
            runtimeDependencies.set(project.provider { declaredDependencies(project, "implementation", "runtimeOnly") })
            constraints.set(project.provider { declaredConstraints(project, "api", "implementation", "runtimeOnly") })
            publicationFilesOf(project, this)
        }
        tasks.named("check") { dependsOn(verifyPomLicenses, verifyDependencyScopes) }
    }

    /**
     * CONTRIBUTING §3 "Toolchain": Robolectric reads its `android-all` jar from a directory, never the network
     * (`robolectric.offline=true`). The jar is a locked, verified dependency of the `robolectricAndroidAll`
     * configuration, synced to `build/robolectric/android-all` under the file name Robolectric looks for. The unit
     * tests run on JUnit 4 (`useJUnit()`), Robolectric's runner, which each module adds as junit:junit; each test
     * class bounds its tests with a JUnit 4 `Timeout` rule of at most 60 s (DECISIONS B61: no junit-vintage-engine).
     */
    private fun Project.configureRobolectricOffline() {
        val androidAll = configurations.register(ROBOLECTRIC_CONFIGURATION) {
            description = "Robolectric's android-all jar for SDK 36, read offline by the unit tests (#378)."
            isCanBeConsumed = false
            isCanBeResolved = true
            isTransitive = false
        }
        dependencies { add(ROBOLECTRIC_CONFIGURATION, VersionCatalog.robolectricAndroidAll(project)) }
        val dir = layout.buildDirectory.dir("robolectric/android-all")
        val sync = tasks.register<Sync>("syncRobolectricAndroidAll") {
            description = "Copies the catalog's android-all jar where robolectric.dependency.dir points."
            from(androidAll)
            into(dir)
        }
        tasks.withType<Test>().configureEach {
            useJUnit()
            dependsOn(sync)
            inputs.files(androidAll).withPropertyName("robolectricAndroidAll").withNormalizer(ClasspathNormalizer::class.java)
            systemProperty("robolectric.offline", "true")
            jvmArgumentProviders.add(RobolectricDependencyDir(dir.get().asFile))
            configureTestLogging(project, this)
            configureLockChecks(project, this)
        }
    }

    /**
     * The API dump (CONTRIBUTING §3, "Generated and committed"): the binary-compatibility validator's own tasks over the
     * release compilation, as its Android support registers them. That support keys on the `kotlin-android` plugin,
     * which AGP 9's built-in Kotlin does not apply, so the convention registers `apiBuild`, `apiCheck` (on `check`) and
     * `apiDump` itself; the root plugin's `nonPublicMarkers` apply, since the tasks read the root extension.
     */
    private fun Project.configureApiDump() {
        // The root plugin's validator creates this configuration in every project; without it (a build with no
        // validator) there is no API dump to check.
        if (configurations.findByName(BCV_RUNTIME) == null) return
        // The validator's runtime classpath (its `bcv-rt-jvm-cp` configuration) lacks kotlin-metadata-jvm without kotlin-android.
        dependencies { add(BCV_RUNTIME, "org.jetbrains.kotlin:kotlin-metadata-jvm:${VersionCatalog.kotlin(project)}") }
        val dumpFile = "${project.name}.api"
        val apiBuild = tasks.register<KotlinApiBuildTask>("apiBuild") {
            description = "Builds the Kotlin API of ${project.name}'s release compilation (the validator's Android support)."
            outputApiFile.set(layout.buildDirectory.file("api/$dumpFile"))
            runtimeClasspath.from(configurations.named("$BCV_RUNTIME-resolver"))
        }
        val apiCheck = tasks.register<KotlinApiCompareTask>("apiCheck") {
            group = "verification"
            description = "Checks ${project.name}'s public API against api/$dumpFile."
            projectApiFile.set(layout.projectDirectory.file("api/$dumpFile"))
            generatedApiFile.set(apiBuild.flatMap { it.outputApiFile })
        }
        val apiDump = tasks.register<Copy>("apiDump") {
            group = "other"
            description = "Writes ${project.name}'s public API to api/$dumpFile."
            from(apiBuild.flatMap { it.outputApiFile })
            into(layout.projectDirectory.dir("api"))
        }
        apiCheck.configure { mustRunAfter(apiDump) }
        tasks.named("check") { dependsOn(apiCheck) }
        // The release variant's Kotlin and Java class directories, once AGP has registered its tasks (its own
        // afterEvaluate, added when it was applied, runs first). The directories are listed even when a compile has
        // no source, so an empty module dumps an empty API.
        afterEvaluate {
            apiBuild.configure {
                inputClassesDirs.from(tasks.named<KotlinCompile>(KOTLIN_COMPILE_RELEASE).flatMap { it.destinationDirectory })
                inputClassesDirs.from(tasks.named<JavaCompile>(JAVA_COMPILE_RELEASE).flatMap { it.destinationDirectory })
            }
        }
    }

    private companion object {
        const val ANDROID_LINT_TOOL = "androidLintTool"
        val LINT_CONSTRAINTS = listOf(
            "com.google.guava:guava:33.7.2-jre" to "GHSA-xxph-c9ww-hj94; lint 32.5.3 declares 33.4.0-jre",
            "org.apache.commons:commons-lang3:3.18.0" to "GHSA-j288-q9x7-2f5v; lint 32.5.3 resolves 3.16.0",
            "org.apache.httpcomponents:httpclient:4.5.14" to "GHSA-7r82-7xv7-xcpj; lint 32.5.3 declares 4.5.6",
            "org.bouncycastle:bcprov-jdk18on:1.87" to "GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; lint 32.5.3 declares 1.80.2",
            "org.bouncycastle:bcpkix-jdk18on:1.87" to "GHSA-wg6q-6289-32hp; lint 32.5.3 declares 1.80.2",
            "org.bouncycastle:bcutil-jdk18on:1.87" to "keeps bcutil aligned with bcprov and bcpkix",
        )
        const val BCV_RUNTIME = "bcv-rt-jvm-cp"
        const val CONSUMER_RULES = "consumer-rules.pro"
        const val PUBLISHED_VARIANT = "release"
        const val KOTLIN_COMPILE_RELEASE = "compileReleaseKotlin"
        const val JAVA_COMPILE_RELEASE = "compileReleaseJavaWithJavac"
        const val ROBOLECTRIC_CONFIGURATION = "robolectricAndroidAll"
        const val INSTRUMENTATION_RUNNER = "androidx.test.runner.AndroidJUnitRunner"
    }
}

/** `-Drobolectric.dependency.dir=<dir>`; the absolute path is not an input, so the test task stays relocatable. */
internal class RobolectricDependencyDir(
    @get:Internal val dir: File,
) : CommandLineArgumentProvider {
    override fun asArguments(): Iterable<String> = listOf("-Drobolectric.dependency.dir=${dir.absolutePath}")
}
