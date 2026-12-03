// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// WorkManager's periodic sync (spec §3 module table, revokt-android-work; #383): RevoktSyncWorker and RevoktWork.
plugins {
    id("revokt.android-library")
}

android {
    namespace = "dev.revokt.android.work"
}

dependencies {
    // Spec §3: revokt-android (Revokt.Provider through revokt-jsse, the §5.2 observer, the logger) and WorkManager, both
    // api: RevoktSyncWorker extends WorkManager's Worker, and install takes revokt-jsse's Revokt.Provider.
    api(project(":revokt-android"))
    api(libs.androidx.work.runtime)

    // RevoktSyncWorkerTest (test-plan.md): Robolectric with WorkManagerTestInitHelper, JUnit 4 as Robolectric's runner
    // (DECISIONS B61), and AndroidX Lifecycle's ProcessLifecycleOwner, which revokt-android takes compileOnly, for the
    // observer install registers and uninstall removes.
    testImplementation(libs.robolectric)
    testImplementation(libs.junit4)
    testImplementation(libs.androidx.work.testing)
    testImplementation(libs.androidx.lifecycle.process)

    constraints {
        // As revokt-android: Robolectric 4.18 resolves bcprov-jdk18on 1.86; the catalog's 1.87 has B47's advisories fixed.
        testImplementation(
            libs.bcprov,
        ) { because("GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26; Robolectric 4.18 declares 1.86") }
    }
}

tasks.withType<Test>().configureEach {
    // The worker rows sync from data/seed's committed test-signed fixture, as revokt-android's observer rows do, and the
    // SEED_CHANNEL_MISMATCH row starts over a seed the engine's SeedJob builds from it. The trees are inputs; their paths
    // reach the tests without entering the cache key.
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
// sit on the test compile classpath, as revokt-android's are.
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
