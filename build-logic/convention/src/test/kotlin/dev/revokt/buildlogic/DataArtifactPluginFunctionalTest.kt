// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.testkit.runner.GradleRunner
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * TestKit (CONTRIBUTING §3; #145): `data-artifact` keeps its network tasks and the floor check's
 * `seedTimestamp<Channel>` out of `check` and publishes nothing to a Maven repository (0.2 seeds are GitHub release
 * assets), and [VerifySeedJarTask] holds the seed jar's layout: the manifest and the licence entry carrying the data
 * licence text, and the stored archive. The oldest-minor smoke load (`smokeLoadOldestSeed<Channel>`) falls back to the
 * same-commit one only while nothing is released, and otherwise resolves the named release from a repository (here a
 * local file repository standing in for Maven Central) under dependency verification, failing when it cannot.
 */
class DataArtifactPluginFunctionalTest {
    private fun runner(
        dir: File,
        vararg args: String,
    ): GradleRunner = GradleRunner.create().withProjectDir(dir).withPluginClasspath().withArguments(*args, "--offline", "--stacktrace")

    private fun withDir(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("revokt-data").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `check runs the fixture chain, never a network task, and nothing publishes`() =
        withDir { dir ->
            File(dir, "settings.gradle.kts").writeText(
                """
                dependencyResolutionManagement { repositories { mavenCentral() } }
                rootProject.name = "probe"
                include(":revokt-engine", ":revokt-seed")
                project(":revokt-seed").projectDir = file("data/seed")
                """.trimIndent(),
            )
            File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
            File(dir, "gradle.properties").writeText("org.gradle.java.installations.auto-download=false\n")
            File(dir, "revokt-engine").mkdirs()
            File(dir, "revokt-engine/build.gradle.kts").writeText("plugins { `java-library` }\ngroup = \"dev.revokt\"\n")
            File(dir, "data/seed").mkdirs()
            File(dir, "data/seed/build.gradle.kts").writeText("plugins { id(\"revokt.data-artifact\") }\n")
            val dry = runner(dir, ":revokt-seed:check", "--dry-run").build().output
            for (task in listOf("writeTestSeed", "writeDataLicense", "testSeedJar", "verifyTestSeedJar", "smokeLoadTestSeed")) {
                assertTrue(":revokt-seed:$task SKIPPED" in dry, "check does not run $task:\n$dry")
            }
            for (
                task in listOf(
                    "writeSeedCompat",
                    "writeSeedDefault",
                    "smokeLoadSeedCompat",
                    "seedJarDefault",
                    "seedTimestampCompat",
                    "seedTimestampDefault",
                    "checkOldestSupportedVersion",
                    "smokeLoadOldestSeedCompat",
                    "smokeLoadOldestSeedDefault",
                )
            ) {
                assertTrue(":revokt-seed:$task " !in dry, "check runs the network task $task:\n$dry")
            }
            val tasks = runner(dir, ":revokt-seed:tasks", "--all").build().output
            assertTrue("publish" !in tasks && "generatePomFile" !in tasks, "the seed project publishes:\n$tasks")
        }

    @Test
    fun `the seed jar holds exactly the manifest, the licence and the stored archive the job wrote`() =
        withDir { dir ->
            val zip = File(dir, "seed.zip").apply { writeBytes(ByteArray(100) { it.toByte() }) }

            fun jar(
                name: String,
                vararg entries: Triple<String, ByteArray, Boolean>,
            ): File =
                File(dir, name).also { f ->
                    ZipOutputStream(f.outputStream()).use { out ->
                        for ((entryName, bytes, stored) in entries) {
                            val e = ZipEntry(entryName)
                            if (stored) {
                                e.method = ZipEntry.STORED
                                e.size = bytes.size.toLong()
                                e.crc = CRC32().apply { update(bytes) }.value
                            }
                            out.putNextEntry(e)
                            out.write(bytes)
                            out.closeEntry()
                        }
                    }
                }

            fun manifest(licence: String?) =
                Triple(
                    "META-INF/MANIFEST.MF",
                    ("Manifest-Version: 1.0\r\n" + (licence?.let { "${DataArtifacts.LICENSE_ATTRIBUTE}: $it\r\n" } ?: "") + "\r\n").toByteArray(),
                    false,
                )
            val good = manifest(DataArtifacts.LICENSE)
            val licence = Triple(DataArtifacts.LICENSE_ENTRY, (DataArtifacts.LICENSE + "\n").toByteArray(), false)
            val resource = Triple("revokt/seed-compat.zip", zip.readBytes(), true)
            assertEquals(emptyList(), VerifySeedJarTask.problems(jar("ok.jar", good, licence, resource), zip, "compat"))

            fun fails(
                jar: File,
                says: String,
                channel: String = "compat",
            ) {
                val found = VerifySeedJarTask.problems(jar, zip, channel)
                assertTrue(found.any { says in it }, "$found")
            }
            fails(jar("deflated.jar", good, licence, resource.copy(third = false)), "is deflated")
            fails(jar("class.jar", good, licence, resource, Triple("dev/revokt/X.class", ByteArray(4), false)), "entries [dev/revokt/X.class]")
            fails(jar("other.jar", good, licence, resource.copy(second = ByteArray(100))), "differs from seed.zip")
            fails(jar("none.jar", good, licence), "no revokt/seed-compat.zip")
            fails(jar("nomanifest.jar", licence, resource), "no META-INF/MANIFEST.MF")
            fails(jar("channel.jar", good, licence, resource), "no revokt/seed-default.zip", channel = "default")
            fails(jar("nolicence.jar", good, resource), "${DataArtifacts.LICENSE_ENTRY} is not the data licence text")
            fails(jar("apache.jar", good, licence.copy(second = "Apache-2.0".toByteArray()), resource), "is not the data licence text")
            fails(jar("unlabelled.jar", manifest(null), licence, resource), "is 'null', not the data licence text")
            fails(jar("mislabelled.jar", manifest("Apache-2.0"), licence, resource), "is 'Apache-2.0', not the data licence text")
        }

    /**
     * A build with `revokt.oldestSupportedVersion=[oldest]` (none when null): `:revokt-jsse` is a local project with
     * the released module's coordinates, so a resolution that picked it would show; the repository holds
     * `dev.revokt:revokt-jsse:0.2.0` unless [published] is false, and the verification metadata lists its SHA-256s,
     * the jar's wrong when [jarChecksumRight] is false.
     */
    private fun oldestBuild(
        dir: File,
        oldest: String?,
        published: Boolean = true,
        jarChecksumRight: Boolean = true,
    ) {
        File(dir, "settings.gradle.kts").writeText(
            """
            dependencyResolutionManagement { repositories { maven { url = uri("repo") } } }
            rootProject.name = "probe"
            include(":revokt-engine", ":revokt-jsse", ":revokt-seed")
            project(":revokt-seed").projectDir = file("data/seed")
            """.trimIndent(),
        )
        File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
        File(dir, "gradle.properties").writeText(
            "org.gradle.java.installations.auto-download=false\nkotlin.stdlib.default.dependency=false\n" +
                (oldest?.let { "${OldestSupported.PROPERTY}=$it\n" } ?: ""),
        )
        for (name in listOf("revokt-engine", "revokt-jsse")) {
            File(dir, "$name/build.gradle.kts").apply { parentFile.mkdirs() }.writeText(
                "plugins { `java-library` }\ngroup = \"dev.revokt\"\nversion = \"0.3.0-SNAPSHOT\"\n",
            )
        }
        File(dir, "data/seed/build.gradle.kts").apply { parentFile.mkdirs() }.writeText(
            """
            plugins { id("revokt.data-artifact") }
            // What the oldest-minor smoke load runs on, resolved after the guard.
            tasks.register("oldestClasspath") {
                dependsOn("checkOldestSupportedVersion")
                val classpath = tasks.named("smokeLoadOldestSeedCompat").map { (it as JavaExec).classpath }
                doLast { classpath.get().files.forEach { println("classpath: " + it.invariantSeparatorsPath) } }
            }
            // The arguments each job entry runs with, the network one and the check path's.
            tasks.register("writeArgs") {
                val jobs = listOf("writeSeedCompat", "writeTestSeed").map { name -> tasks.named(name).map { name to it as JavaExec } }
                doLast {
                    for (job in jobs) {
                        val (name, exec) = job.get()
                        println("args " + name + ": " + exec.argumentProviders.flatMap { it.asArguments() }.joinToString(" "))
                    }
                }
            }
            """.trimIndent(),
        )
        File(dir, "data/seed/gradle.lockfile").writeText("dev.revokt:revokt-jsse:0.2.0=smokeOldestRuntimeClasspath\nempty=\n")
        val release = File(dir, "repo/dev/revokt/revokt-jsse/0.2.0").apply { mkdirs() }
        val pom =
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <modelVersion>4.0.0</modelVersion>
              <groupId>dev.revokt</groupId>
              <artifactId>revokt-jsse</artifactId>
              <version>0.2.0</version>
            </project>
            """.trimIndent().toByteArray()
        val jar =
            ByteArrayOutputStream().also { bytes ->
                ZipOutputStream(bytes).use { out ->
                    out.putNextEntry(ZipEntry("dev/revokt/jsse/Released.class"))
                    out.write(ByteArray(8))
                    out.closeEntry()
                }
            }.toByteArray()
        if (published) {
            File(release, "revokt-jsse-0.2.0.pom").writeBytes(pom)
            File(release, "revokt-jsse-0.2.0.jar").writeBytes(jar)
        }
        fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val jarSha = if (jarChecksumRight) sha256(jar) else sha256(jar + 0)
        File(dir, "gradle/verification-metadata.xml").apply { parentFile.mkdirs() }.writeText(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
               <configuration>
                  <verify-metadata>true</verify-metadata>
                  <verify-signatures>false</verify-signatures>
               </configuration>
               <components>
                  <component group="dev.revokt" name="revokt-jsse" version="0.2.0">
                     <artifact name="revokt-jsse-0.2.0.jar"><sha256 value="$jarSha" origin="test"/></artifact>
                     <artifact name="revokt-jsse-0.2.0.pom"><sha256 value="${sha256(pom)}" origin="test"/></artifact>
                  </component>
               </components>
            </verification-metadata>
            """.trimIndent(),
        )
    }

    private fun newest(version: String) = "-P${OldestSupported.NEWEST_RELEASE_PROPERTY}=$version"

    @Test
    fun `with nothing released or named, the oldest-minor smoke load is the same-commit one`() =
        withDir { dir ->
            oldestBuild(dir, oldest = null)
            val checked = runner(dir, ":revokt-seed:checkOldestSupportedVersion", newest("")).build().output
            assertTrue("the oldest supported one is this commit's" in checked, checked)
            val dry = runner(dir, ":revokt-seed:smokeLoadOldestSeedCompat", newest(""), "--dry-run").build().output
            assertTrue(":revokt-seed:smokeLoadSeedCompat SKIPPED" in dry, "no fallback to the same-commit load:\n$dry")
            assertTrue(":revokt-seed:checkOldestSupportedVersion SKIPPED" in dry, dry)
            val tasks = runner(dir, ":revokt-seed:tasks", "--all").build().output
            assertFalse("SmokeOldestKotlin" in tasks || "smokeOldestClasses" in tasks, "a smokeOldest source set exists with nothing named:\n$tasks")
            // check compiles the smoke sources against this commit, the oldest supported minor while none is released.
            val check = runner(dir, ":revokt-seed:check", "--dry-run").build().output
            assertTrue(":revokt-seed:compileSmokeOldestSupported SKIPPED" in check && ":revokt-seed:compileSmokeKotlin SKIPPED" in check, check)
            // An empty value is unset too.
            File(dir, "gradle.properties").appendText("${OldestSupported.PROPERTY}=\n")
            runner(dir, ":revokt-seed:checkOldestSupportedVersion", newest("")).build()
        }

    /** release-seed.yml's smoke loads, in its order: the same-commit ones first. */
    private val workflowTasks =
        arrayOf(
            ":revokt-seed:smokeLoadSeedCompat",
            ":revokt-seed:smokeLoadSeedDefault",
            ":revokt-seed:smokeLoadOldestSeedCompat",
            ":revokt-seed:smokeLoadOldestSeedDefault",
        )

    /** The workflow's run with [newestRelease], which must fail on the guard before any network write or compile. */
    private fun failsBeforeFetching(
        dir: File,
        newestRelease: String,
        says: String,
    ) {
        // --write-locks: the fixture's lockfile holds no state for the smoke configurations this run resolves.
        val failed = runner(dir, *workflowTasks, newest(newestRelease), "-Prevokt.seedVersion=2026.11.28", "--write-locks").buildAndFail().output
        assertTrue(says in failed, failed)
        for (task in listOf("writeSeedCompat", "writeSeedDefault", "compileSmokeOldestKotlin")) {
            assertFalse("Task :revokt-seed:$task" in failed, "$task ran before the guard:\n$failed")
        }
    }

    @Test
    fun `(oc5) the job writes seedFormat 1 below 0_4_0, else 2`() {
        for ((oldest, format) in listOf("0.3.0" to "1", "0.3.7" to "1", "0.4.0" to "2", "1.0.0" to "2", null to "2")) {
            withDir { dir ->
                oldestBuild(dir, oldest = oldest)
                val out = runner(dir, ":revokt-seed:writeArgs", "-Prevokt.seedVersion=2026.12.10").build().output
                for (job in listOf("writeSeedCompat", "writeTestSeed")) {
                    val args = out.lines().single { it.startsWith("args $job: ") }
                    assertTrue(" --format $format " in args, "$oldest: $args")
                }
            }
        }
    }

    @Test
    fun `a release that gradle_properties does not name fails before anything is fetched`() =
        withDir { dir ->
            oldestBuild(dir, oldest = null)
            failsBeforeFetching(dir, "0.2.0", "v0.2.0 is released, but ${OldestSupported.PROPERTY} in gradle.properties is empty")
            val unpassed = runner(dir, ":revokt-seed:checkOldestSupportedVersion").buildAndFail().output
            assertTrue("needs -P${OldestSupported.NEWEST_RELEASE_PROPERTY}" in unpassed, unpassed)
        }

    @Test
    fun `a named release of a minor no longer supported fails before anything is fetched or compiled`() =
        withDir { dir ->
            oldestBuild(dir, oldest = "0.2.0")
            failsBeforeFetching(dir, "0.3.0", "only the latest 0.x minor is supported")
            // The compile waits for the guard even when it is asked for first.
            val first = runner(dir, ":revokt-seed:compileSmokeOldestKotlin", ":revokt-seed:checkOldestSupportedVersion", newest("0.3.0")).buildAndFail().output
            assertTrue("only the latest 0.x minor is supported" in first, first)
            assertFalse("Task :revokt-seed:compileSmokeOldestKotlin" in first, "the compile ran before the guard:\n$first")
        }

    @Test
    fun `a named release is compiled and run against, from the repository, never the local project`() =
        withDir { dir ->
            oldestBuild(dir, oldest = "0.2.0")
            val dry = runner(dir, ":revokt-seed:smokeLoadOldestSeedCompat", newest("0.2.1"), "--dry-run").build().output
            for (task in listOf("checkOldestSupportedVersion", "compileSmokeOldestKotlin", "verifySeedJarCompat", "smokeLoadOldestSeedCompat")) {
                assertTrue(":revokt-seed:$task SKIPPED" in dry, "$task is not in the graph:\n$dry")
            }
            assertFalse(":revokt-seed:smokeLoadSeedCompat " in dry, "a named release fell back to the same-commit load:\n$dry")
            val out = runner(dir, ":revokt-seed:oldestClasspath", newest("0.2.1")).build().output
            val classpath = out.lines().filter { it.startsWith("classpath: ") }.map { it.removePrefix("classpath: ") }
            assertTrue(classpath.any { it.endsWith("/revokt-jsse-0.2.0.jar") }, "the release is not on the class path:\n$out")
            assertTrue(classpath.any { it.endsWith("/build/seed/revokt-seed-compat-unset.jar") }, "the seed jar is not on the class path:\n$out")
            assertFalse(classpath.any { "/revokt-jsse/build/" in it || "/revokt-engine/build/" in it }, "a local project is on the class path:\n$out")
            // check compiles the smoke sources against the release, without the guard (it has no tag), and lints them
            // only as the smoke source set.
            val check = runner(dir, ":revokt-seed:check", "--dry-run").build().output
            for (task in listOf("compileSmokeOldestKotlin", "compileSmokeOldestSupported")) {
                assertTrue(":revokt-seed:$task SKIPPED" in check, "check does not compile against the release:\n$check")
            }
            assertFalse("checkOldestSupportedVersion" in check || "detektSmokeOldest" in check, "check runs the guard or lints twice:\n$check")
        }

    @Test
    fun `a named release that does not resolve or verify fails, never falls back`() {
        withDir { dir ->
            oldestBuild(dir, oldest = "0.2.0", published = false)
            val out = runner(dir, ":revokt-seed:oldestClasspath", newest("0.2.0")).buildAndFail().output
            assertTrue("Could not find dev.revokt:revokt-jsse:0.2.0" in out, out)
        }
        withDir { dir ->
            oldestBuild(dir, oldest = "0.2.0", jarChecksumRight = false)
            val out = runner(dir, ":revokt-seed:oldestClasspath", newest("0.2.0")).buildAndFail().output
            assertTrue("Dependency verification failed" in out && "revokt-jsse-0.2.0.jar" in out, out)
        }
    }

    @Test
    fun `a named release must agree with the newest tag`() {
        withDir { dir ->
            oldestBuild(dir, oldest = "0.2.0")
            val stale = runner(dir, ":revokt-seed:oldestClasspath", newest("0.3.0")).buildAndFail().output
            assertTrue("only the latest 0.x minor is supported" in stale, stale)
            assertFalse("classpath: " in stale, "the release resolved before the guard:\n$stale")
            val untagged = runner(dir, ":revokt-seed:oldestClasspath", newest("")).buildAndFail().output
            assertTrue("no vX.Y.Z tag exists" in untagged, untagged)
        }
        withDir { dir ->
            oldestBuild(dir, oldest = "0.2")
            val out = runner(dir, ":revokt-seed:tasks").buildAndFail().output
            assertTrue("${OldestSupported.PROPERTY}='0.2' in gradle.properties is not an X.Y.Z version" in out, out)
        }
    }

    @Test
    fun `the denylist project's check runs the recorded-input chain, never the network job, and nothing publishes`() =
        withDir { dir ->
            File(dir, "settings.gradle.kts").writeText(
                """
                dependencyResolutionManagement { repositories { mavenCentral() } }
                rootProject.name = "probe"
                include(":revokt-engine", ":revokt-denylist")
                project(":revokt-denylist").projectDir = file("data/denylist")
                """.trimIndent(),
            )
            File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
            File(dir, "gradle.properties").writeText("org.gradle.java.installations.auto-download=false\n")
            File(dir, "corpus/denylist").mkdirs()
            File(dir, "revokt-engine").mkdirs()
            File(dir, "revokt-engine/build.gradle.kts").writeText("plugins { `java-library` }\ngroup = \"dev.revokt\"\n")
            File(dir, "data/denylist").mkdirs()
            File(dir, "data/denylist/build.gradle.kts").writeText("plugins { id(\"revokt.data-artifact\") }\n")
            val dry = runner(dir, ":revokt-denylist:check", "--dry-run").build().output
            for (task in listOf("writeTestDenylist", "testDenylistJar", "verifyTestDenylistJar", "test")) {
                assertTrue(":revokt-denylist:$task SKIPPED" in dry, "check does not run $task:\n$dry")
            }
            for (task in listOf("writeDenylist", "denylistJar", "verifyDenylistJar", "writeSeedCompat", "smokeLoadTestSeed")) {
                assertTrue(":revokt-denylist:$task " !in dry, "check runs $task:\n$dry")
            }
            val tasks = runner(dir, ":revokt-denylist:tasks", "--all").build().output
            assertTrue("publish" !in tasks && "generatePomFile" !in tasks, "the denylist project publishes:\n$tasks")
            assertTrue("seedJar" !in tasks && "smokeLoad" !in tasks, "the denylist project has the seed's tasks:\n$tasks")
        }

    @Test
    fun `the denylist project's fuzz drivers run on its test runtime classpath, compiled tests included`() =
        withDir { dir ->
            File(dir, "settings.gradle.kts").writeText(
                """
                dependencyResolutionManagement { repositories { mavenCentral() } }
                rootProject.name = "probe"
                include(":revokt-engine", ":revokt-denylist")
                project(":revokt-denylist").projectDir = file("data/denylist")
                """.trimIndent(),
            )
            File(dir, "detekt.yml").writeText("build:\n  maxIssues: 0\n")
            // No stdlib: the offline probe resolves the test runtime classpath, which then holds only the build's own outputs.
            File(dir, "gradle.properties").writeText("org.gradle.java.installations.auto-download=false\nkotlin.stdlib.default.dependency=false\n")
            File(dir, "corpus/denylist").mkdirs()
            File(dir, "revokt-engine").mkdirs()
            File(dir, "revokt-engine/build.gradle.kts").writeText("plugins { `java-library` }\ngroup = \"dev.revokt\"\n")
            File(dir, "data/denylist").mkdirs()
            // The probe prints, for each driver, whether its classpath is exactly the test source set's runtime classpath
            // and holds the compiled test classes (the fuzz class's), and the mark fuzzTargets reads.
            File(dir, "data/denylist/build.gradle.kts").writeText(
                """
                plugins { id("revokt.data-artifact") }
                val testSet = sourceSets["test"]
                val runtime = testSet.runtimeClasspath
                val testClasses = layout.buildDirectory.dir("classes/kotlin/test").get().asFile
                val drivers = listOf("fuzzMinimize", "fuzzMerge", "fuzzReplay").map { n -> n to tasks.named<JavaExec>(n).map { it.classpath } }
                val mark = extra["revokt.fuzzDrivers"]
                tasks.register("probeFuzzDrivers") {
                    doLast {
                        val want = runtime.files
                        for ((n, cp) in drivers) {
                            val files = cp.get().files
                            println("probe ${'$'}n same=${'$'}{files == want} tests=${'$'}{testClasses in files}")
                        }
                        println("probe mark=${'$'}mark")
                    }
                }
                """.trimIndent(),
            )
            // --write-locks: the probe has no lockfile for the test runtime classpath it resolves.
            val out = runner(dir, ":revokt-denylist:probeFuzzDrivers", "--write-locks").build().output
            for (driver in listOf("fuzzMinimize", "fuzzMerge", "fuzzReplay")) {
                assertTrue("probe $driver same=true tests=true" in out, "$driver does not run on the test runtime classpath:\n$out")
            }
            assertTrue("probe mark=JVM" in out, "the denylist project is not marked as registering the JVM drivers:\n$out")
        }

    @Test
    fun `the denylist jar holds exactly the manifest, the licences and the stored files the job wrote`() =
        withDir { dir ->
            val version = "2026.12.06"
            val commit = "a".repeat(40)
            val inputs =
                """[{"name":"chromium","commit":"$commit","sha256":"${"b".repeat(64)}"},""" +
                    """{"name":"rustls-webpki","version":"1.0.0","cksum":"${"e".repeat(64)}"}]"""
            val file = """{"denylistFormat":1,"date":"$version","inputs":$inputs,"spkiSha256":["${"c".repeat(64)}"]}""".toByteArray()
            val nssCommit = "f".repeat(40)
            val datesInputs =
                """[{"name":"nss","commit":"$nssCommit","sha256":"${"1".repeat(64)}"},{"name":"history","sha256":"${"2".repeat(64)}"}]"""
            val dates =
                """{"distrustFormat":1,"date":"$version","inputs":$datesInputs,"anchors":[{"spkiSha256":"${"c".repeat(64)}","distrustAfter":1}]}""".toByteArray()
            val mpl = "This Source Code Form is subject to the terms of the Mozilla Public\nLicense, v. 2.0."
            val bsd = "// Redistribution and use in source and binary forms, with or without\n// modification, are permitted"
            val isc = "Permission to use, copy, modify, and/or distribute this software for any\npurpose"
            val chromiumHeading = "chromium $commit, net/cert/cert_verify_proc_blocklist.inc (kSPKIBlockList), under BSD-3-Clause, LICENSE"
            val licence =
                (
                    "revokt-denylist $version holds SHA-256 hashes of the SubjectPublicKeyInfos these inputs list,\n" +
                        "and the dates NSS gives some of them, each under its licence below.\n\n$chromiumHeading (${bsd.length} bytes):\n\n$bsd" +
                        "\nrustls-webpki 1.0.0, src/verify_cert.rs (DISTRUSTED_SPKIS), under ISC, LICENSE (${isc.length} bytes):\n\n$isc" +
                        "\nnss $nssCommit, lib/ckfw/builtins/certdata.txt (CKA_NSS_SERVER_DISTRUST_AFTER), under MPL-2.0, COPYING (${mpl.length} bytes):\n\n$mpl"
                ).toByteArray()
            val pins = mapOf("chromium" to sha256(bsd.toByteArray()), "rustls-webpki" to sha256(isc.toByteArray()), "nss" to sha256(mpl.toByteArray()))
            val written = File(dir, "out").apply { mkdirs() }

            fun outputs(
                predicateVersion: String = version,
                sha: String = sha256(file),
                name: String = DataArtifacts.DENYLIST_RESOURCE,
                format: String = "1",
                predicateInputs: String = inputs,
                entries: String = "1",
                extra: String = "",
                licenceText: ByteArray = licence,
                datesFile: ByteArray = dates,
                distrust: String =
                    """{"distrustFormat":1,"date":"$version","file":{"name":"revokt/distrust.json","sha256":"${sha256(datesFile)}"},""" +
                        """"inputs":$datesInputs,"entries":1}""",
            ) {
                File(written, DataArtifacts.DISTRUST_FILE).writeBytes(datesFile)
                File(written, DataArtifacts.DENYLIST_FILE).writeBytes(file)
                File(written, DataArtifacts.DENYLIST_LICENSE_FILE).writeBytes(licenceText)
                File(written, DataArtifacts.DENYLIST_PREDICATE_FILE).writeText(
                    """{"version":"$predicateVersion","denylistFormat":$format,"file":{"name":"$name","sha256":"$sha"},""" +
                        """"inputs":$predicateInputs,"entries":$entries,"distrust":$distrust$extra}""",
                )
            }

            fun jar(
                name: String,
                vararg entries: Triple<String, ByteArray, Boolean>,
            ): File =
                File(dir, name).also { f ->
                    ZipOutputStream(f.outputStream()).use { out ->
                        for ((entryName, bytes, stored) in entries) {
                            val e = ZipEntry(entryName)
                            if (stored) {
                                e.method = ZipEntry.STORED
                                e.size = bytes.size.toLong()
                                e.crc = CRC32().apply { update(bytes) }.value
                            }
                            out.putNextEntry(e)
                            out.write(bytes)
                            out.closeEntry()
                        }
                    }
                }

            fun manifest(value: String?) =
                Triple(
                    "META-INF/MANIFEST.MF",
                    ("Manifest-Version: 1.0\r\n" + (value?.let { "${DataArtifacts.LICENSE_ATTRIBUTE}: $it\r\n" } ?: "") + "\r\n").toByteArray(),
                    false,
                )
            val good = manifest(DataArtifacts.DENYLIST_LICENSE)
            val licences = Triple(DataArtifacts.LICENSE_ENTRY, licence, false)
            val resource = Triple(DataArtifacts.DENYLIST_RESOURCE, file, true)
            val second = Triple(DataArtifacts.DISTRUST_RESOURCE, dates, true)
            outputs()
            assertEquals(emptyList(), VerifyDenylistJarTask.problems(jar("ok.jar", good, licences, resource, second), written, version, pins))

            fun fails(
                jar: File,
                says: String,
                v: String = version,
            ) {
                val found = VerifyDenylistJarTask.problems(jar, written, v, pins)
                assertTrue(found.any { says in it }, "$found")
            }
            fails(jar("deflated.jar", good, licences, resource.copy(third = false), second), "is deflated")
            fails(jar("class.jar", good, licences, resource, second, Triple("dev/revokt/X.class", ByteArray(4), false)), "entries [dev/revokt/X.class]")
            fails(jar("seed.jar", good, licences, resource, second, Triple("revokt/seed-compat.zip", ByteArray(4), true)), "entries [revokt/seed-compat.zip]")
            fails(jar("other.jar", good, licences, resource.copy(second = file + ' '.code.toByte()), second), "differs from the file the job wrote")
            fails(jar("none.jar", good, licences, second), "no revokt/denylist.json")
            fails(jar("nodates.jar", good, licences, resource), "no revokt/distrust.json")
            fails(jar("nomanifest.jar", licences, resource, second), "no META-INF/MANIFEST.MF")
            fails(jar("nolicence.jar", good, resource, second), "is not the inputs' licences the job wrote")
            fails(jar("seedlicence.jar", good, licences.copy(second = DataArtifacts.LICENSE.toByteArray()), resource, second), "is not the inputs' licences")
            fails(jar("mislabelled.jar", manifest(DataArtifacts.LICENSE), licences, resource, second), "not '${DataArtifacts.DENYLIST_LICENSE}'")
            fails(jar("date.jar", good, licences, resource, second), "date is '2026.12.06', not the version 2026.12.13", v = "2026.12.13")
            outputs(predicateVersion = "2026.12.13")
            fails(jar("pv.jar", good, licences, resource, second), "the predicate's version is '2026.12.13'")
            outputs(sha = "0".repeat(64))
            fails(jar("psha.jar", good, licences, resource, second), "the predicate's file is not")
            outputs(name = "revokt/seed-compat.zip")
            fails(jar("pname.jar", good, licences, resource, second), "the predicate's file is not")
            // Every predicate field against the jar's own file, each mismatch alone.
            outputs(format = "2")
            fails(jar("pformat.jar", good, licences, resource, second), "the predicate's denylistFormat is not the file's")
            outputs(predicateInputs = "[]")
            fails(jar("pinputs.jar", good, licences, resource, second), "the predicate's inputs are not the file's")
            outputs(predicateInputs = inputs.replace("b".repeat(64), "d".repeat(64)))
            fails(jar("pinputs2.jar", good, licences, resource, second), "the predicate's inputs are not the file's")
            outputs(entries = "2")
            fails(jar("pentries.jar", good, licences, resource, second), "the predicate's entries is not the file's entry count")
            outputs(extra = ""","note":"x"""")
            fails(jar("pextra.jar", good, licences, resource, second), "the predicate's fields are")
            // An exact integer, compared unnarrowed, from strict JSON: a fraction, a value that narrows to the count, and a
            // duplicate member all fail.
            outputs(entries = "1.0")
            fails(jar("pfraction.jar", good, licences, resource, second), "no predicate the job wrote that is strict JSON")
            outputs(entries = "4294967297")
            fails(jar("poverflow.jar", good, licences, resource, second), "the predicate's entries is not the file's entry count")
            outputs(extra = ""","entries":1""")
            fails(jar("pdup.jar", good, licences, resource, second), "no predicate the job wrote that is strict JSON")
            val dup = file.decodeToString().replace("{\"denylistFormat\":1,", "{\"denylistFormat\":1,\"denylistFormat\":1,").toByteArray()
            outputs()
            File(written, DataArtifacts.DENYLIST_FILE).writeBytes(dup)
            fails(jar("fdup.jar", good, licences, resource.copy(second = dup), second), "is not strict JSON")
            // Each input's licence on its own, against its pin: a section that lost a clause fails even when the bytes
            // are the job's, and so do a missing section and text after the last.
            for ((name, cut) in listOf("chromium" to "modification, ", "rustls-webpki" to "for any", "nss" to "Public")) {
                val section = mapOf("chromium" to bsd, "rustls-webpki" to isc, "nss" to mpl).getValue(name)
                val partial = licence.decodeToString().replace(section, section.replace(cut, "")).replace("(${section.length} bytes)", "(${section.length - cut.length} bytes)").toByteArray()
                outputs(licenceText = partial)
                fails(jar("plicence-$name.jar", good, licences.copy(second = partial), resource, second), "$name's licence is not the pinned one")
            }
            val one = licence.decodeToString().substringBefore("\nrustls-webpki").toByteArray()
            outputs(licenceText = one)
            fails(jar("plicence-one.jar", good, licences.copy(second = one), resource, second), "rustls-webpki's heading is not the one")
            // The headings are the job's, exactly: another licence named, a length past the entry or too long to read.
            for ((n, bad) in listOf(
                licence.decodeToString().replace("under BSD-3-Clause", "under Apache-2.0") to "chromium's heading is not the one",
                licence.decodeToString().replace("(${bsd.length} bytes)", "(999999999 bytes)") to "chromium's section runs past the entry",
                licence.decodeToString().replace("(${bsd.length} bytes)", "(2147483647 bytes)") to "chromium's heading is not the one",
                licence.decodeToString().replace("rustls-webpki 1.0.0,", "rustls-webpki 1.0.1,") to "rustls-webpki's heading is not the one",
                licence.decodeToString().replace("revokt-denylist $version", "revokt-denylist 2026.12.07") to "does not start with the preamble",
            ).withIndex()) {
                val (text, says) = bad
                outputs(licenceText = text.toByteArray())
                fails(jar("plicence-head-$n.jar", good, licences.copy(second = text.toByteArray()), resource, second), says)
            }
            val two = licence.decodeToString().substringBefore("\nnss ").toByteArray()
            outputs(licenceText = two)
            fails(jar("plicence-two.jar", good, licences.copy(second = two), resource, second), "nss's heading is not the one")
            // The distrust dates: stored, the job's bytes, no later than the version, and each of the predicate's fields theirs.
            // A run that keeps the last release's file packs one with an earlier date.
            outputs()
            fails(jar("ddeflated.jar", good, licences, resource, second.copy(third = false)), "revokt/distrust.json is deflated")
            fails(jar("dother.jar", good, licences, resource, second.copy(second = dates + ' '.code.toByte())), "revokt/distrust.json differs")

            fun redated(date: String) = dates.decodeToString().replace(version, date).toByteArray()

            fun distrust(
                format: String = "1",
                date: String = version,
                file: ByteArray = dates,
                name: String = "revokt/distrust.json",
                inputs: String = datesInputs,
                entries: String = "1",
            ) = """{"distrustFormat":$format,"date":"$date","file":{"name":"$name","sha256":"${sha256(file)}"},"inputs":$inputs,"entries":$entries}"""
            val kept = redated("2026.11.29")
            outputs(datesFile = kept, distrust = distrust(date = "2026.11.29", file = kept))
            val held = jar("held.jar", good, licences, resource, second.copy(second = kept))
            assertEquals(emptyList(), VerifyDenylistJarTask.problems(held, written, version, pins))
            val later = redated("2026.12.07")
            outputs(datesFile = later, distrust = distrust(date = "2026.12.07", file = later))
            fails(jar("dlater.jar", good, licences, resource, second.copy(second = later)), "'2026.12.07', after the version")
            for ((n, bad) in listOf(
                distrust(format = "2") to "distrustFormat is not the file's",
                distrust(date = "2026.12.05") to "distrust date is not the file's",
                distrust(file = kept) to "the predicate's distrust file is not",
                distrust(name = "revokt/denylist.json") to "the predicate's distrust file is not",
                distrust(inputs = "[]") to "the predicate's distrust inputs are not the file's",
                distrust(entries = "2") to "the predicate's distrust entries is not",
                "{}" to "the predicate's distrust fields are",
            ).withIndex()) {
                val (fields, says) = bad
                outputs(distrust = fields)
                fails(jar("dpredicate-$n.jar", good, licences, resource, second), says)
            }
            val after = licence + "x".toByteArray()
            outputs(licenceText = after)
            fails(jar("plicence-after.jar", good, licences.copy(second = after), resource, second), "text after the last licence")
            outputs()
            File(written, DataArtifacts.DENYLIST_PREDICATE_FILE).delete()
            fails(jar("nopredicate.jar", good, licences, resource, second), "no predicate the job wrote")
        }

    @Test
    fun `writeDenylist refuses a blank or relative previous jar and a blank allowed removal, and omits what is unset`() {
        val out = File("/tmp/out")
        val history = File("/tmp/history.json")
        val pins = listOf("--licence-pins", DataArtifacts.licencePins(), "--history", history.absolutePath)
        assertEquals(listOf("--version", "2026.12.06", "--out", out.absolutePath) + pins, DenylistArtifact.jobArgs("2026.12.06", null, null, out, history))
        assertEquals(
            listOf("--version", "2026.12.06", "--out", out.absolutePath) + pins + listOf("--previous", "/a/prev.jar", "--allow-removal", "ab"),
            DenylistArtifact.jobArgs("2026.12.06", "/a/prev.jar", "ab", out, history),
        )
        for ((previous, allow) in listOf("" to null, " " to null, "prev.jar" to null, "/a/prev.jar" to "")) {
            val e = runCatching { DenylistArtifact.jobArgs("2026.12.06", previous, allow, out, history) }.exceptionOrNull()
            assertTrue(e is org.gradle.api.GradleException, "previous '$previous', allow '$allow' was accepted")
        }
        assertTrue(runCatching { DenylistArtifact.jobArgs(null, null, null, out, history) }.isFailure)
    }

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
