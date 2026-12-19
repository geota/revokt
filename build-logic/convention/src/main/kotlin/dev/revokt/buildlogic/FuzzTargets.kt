// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import kotlinx.kover.gradle.plugin.dsl.KoverProjectExtension
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.MapProperty
import org.gradle.api.provider.Provider
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.JavaExec
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.TaskAction
import org.gradle.api.tasks.TaskProvider
import org.gradle.api.tasks.testing.Test
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.gradle.jvm.toolchain.JavaLauncher
import org.gradle.jvm.toolchain.JavaToolchainService
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.getByType
import org.gradle.kotlin.dsl.named
import org.gradle.kotlin.dsl.register
import org.gradle.kotlin.dsl.withType
import org.gradle.process.CommandLineArgumentProvider
import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension
import org.jetbrains.kotlin.gradle.targets.jvm.KotlinJvmTarget
import java.io.File
import java.time.Duration

/**
 * One Jazzer `@FuzzTest` method (spec §9.1) and the libFuzzer flags its source names: `-max_len=<cap + 1>` (null when it
 * names none) and `-timeout=<s>` where it overrides the harness's 10 s. [module] is the module's directory under the
 * root, [project] its Gradle path (`data/denylist` is `:revokt-denylist`), and [task] the test task that runs the
 * target's `@FuzzTest`: `jvmTest` in a Kotlin Multiplatform module, `test` in a plain-JVM one (#573). [oracle] marks a
 * target of the jvmOracle compilation (DECISIONS B112), which calls the `revokt-oracle` cdylib in process: fuzz.yml
 * builds it with the native toolchain and runs the target's `jvmOracleTest`, and its drivers, under `-Prevokt.native`
 * (#100, DECISIONS B115).
 */
internal data class FuzzTarget(
    val module: String,
    val project: String,
    val task: String,
    val className: String,
    val method: String,
    val source: String,
    val maxLen: Long?,
    val timeout: Int,
    val oracle: Boolean = false,
) {
    /** `Class.method`: the matrix entry, the dispatch input and the artifact suffix. */
    val name: String get() = "${className.substringAfterLast('.')}.$method"
}

/**
 * The fuzz drivers a module registers (`fuzzMinimize`, `fuzzMerge`, `fuzzReplay`): [KMP] through `revokt.kmp-library`
 * ([registerFuzzDrivers]), [JVM] through `revokt.jvm-library` and `revokt.data-artifact` ([registerJvmFuzzDrivers]).
 * The registration marks the module, and `fuzzTargets` reads the mark, so discovery and the drivers share one criterion.
 */
internal enum class FuzzDrivers { KMP, JVM }

/** The extra property holding a module's [FuzzDrivers] name. */
internal const val FUZZ_DRIVERS_PROPERTY = "revokt.fuzzDrivers"

/** Marks this module as registering [drivers]. */
internal fun Project.markFuzzDrivers(drivers: FuzzDrivers) = extensions.extraProperties.set(FUZZ_DRIVERS_PROPERTY, drivers.name)

/**
 * A source directory whose `@FuzzTest` methods are targets ([dir], under a module's directory), the test task that runs
 * them, whether they are oracle targets, and the drivers its module must register.
 */
internal data class FuzzSources(val dir: String, val task: String, val oracle: Boolean, val drivers: FuzzDrivers)

/** The discovery behind fuzz.yml's matrix (#115) and the nightly tier's (#119). */
internal object FuzzTargets {
    /** Spec §9.1 harness: `-timeout=10` unless the target says otherwise. */
    const val DEFAULT_TIMEOUT = 10

    /**
     * Spec §9.1 harness: `-rss_limit_mb=2560` (#321), ClusterFuzz's libFuzzer default (`DEFAULT_RSS_LIMIT_MB`, OSS-Fuzz's
     * 2.5 GB per-input limit), which Jazzer targets run under; fuzz.yml passes the same.
     */
    const val RSS_LIMIT_MB = 2560

    private val packageLine = Regex("""^package\s+([A-Za-z0-9_.]+)""")
    private val classLine = Regex("""^(?:(?:public|internal|open|abstract|final)\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)""")
    private val annotation = Regex("""^\s*@FuzzTest\b""")
    private val function = Regex("""\bfun\s+(`[^`]*`|[A-Za-z_][A-Za-z0-9_]*)\s*\(""")
    private val plainName = Regex("""[A-Za-z0-9_.]+""")
    // The whole declared value, up to the space, backtick, comma or parenthesis that ends it in prose, so `-timeout=-1`
    // or `-max_len=1.5` is read as written and refused rather than as the default or `1` (#587).
    private val maxLenFlag = Regex("""-max_len=([^\s`,)]*)""")
    private val timeoutFlag = Regex("""-timeout=([^\s`,)]*)""")
    private val decimal = Regex("[1-9][0-9]*")

    /** The flags' bounds, which fuzz.yml checks again before they reach the JVM's options. */
    internal const val MAX_TIMEOUT = 3600
    internal const val MAX_MAX_LEN = Int.MAX_VALUE.toLong()

    /**
     * The source sets whose `@FuzzTest` methods are targets: a Kotlin Multiplatform module's jvm tests and oracle tests
     * (B112, #100), and a plain-JVM module's tests (#573).
     */
    internal val SOURCES =
        listOf(
            FuzzSources("src/jvmTest/kotlin", "jvmTest", oracle = false, drivers = FuzzDrivers.KMP),
            FuzzSources("src/jvmOracle/kotlin", "jvmOracleTest", oracle = true, drivers = FuzzDrivers.KMP),
            FuzzSources("src/test/kotlin", "test", oracle = false, drivers = FuzzDrivers.JVM),
        )

    /**
     * The targets in one Kotlin source: each method annotated `@FuzzTest` (at the start of a line, so a KDoc mention is
     * not one) of the top-level class declared above it. The flags are read from the whole file, comments included, as
     * the targets state them in their KDoc, and only from a file that has a target: an ordinary test file is never
     * checked. A target's `Class.method` must be plain (`[A-Za-z0-9_.]`, no backticked name): it is a Gradle test filter,
     * a workflow input and an artifact name. Each flag's value is everything up to the space, backtick, comma or `)`
     * after it, and must be a decimal integer without a sign or leading zero (as fuzz.yml checks it): `-timeout` 1 to
     * [MAX_TIMEOUT] and `-max_len` 1 to [MAX_MAX_LEN].
     */
    fun read(module: String, project: String, task: String, source: String, text: String, oracle: Boolean = false): List<FuzzTarget> {
        val lines = text.lines()
        val pkg = lines.firstNotNullOfOrNull { packageLine.find(it)?.groupValues?.get(1) }
        val maxLen by lazy { single(source, "-max_len", maxLenFlag, text)?.let { bounded(source, "-max_len", it, MAX_MAX_LEN) } }
        val timeout by lazy { single(source, "-timeout", timeoutFlag, text)?.let { bounded(source, "-timeout", it, MAX_TIMEOUT.toLong()).toInt() } ?: DEFAULT_TIMEOUT }
        val out = ArrayList<FuzzTarget>()
        var cls: String? = null
        var pending = false
        for (line in lines) {
            classLine.find(line)?.let { cls = it.groupValues[1] }
            val annotated = annotation.containsMatchIn(line)
            if (annotated) pending = true
            if (!pending) continue
            // The annotation's own line may hold the function too; otherwise the next `fun` is the target.
            val fn = function.find(if (annotated) line.substringAfter("@FuzzTest") else line) ?: continue
            val owner = cls ?: throw GradleException("fuzzTargets: $source has a @FuzzTest method outside a top-level class; declare it in one.")
            val target =
                FuzzTarget(module, project, task, listOfNotNull(pkg, owner).joinToString("."), fn.groupValues[1], source, maxLen, timeout, oracle)
            if (!plainName.matches(target.name)) {
                throw GradleException("fuzzTargets: $source has the target ${target.name}; give it a plain name ([A-Za-z0-9_.], no backticks).")
            }
            out += target
            pending = false
        }
        return out
    }

    /**
     * Every target under [sources] (files inside one of [SOURCES]' directories of a module of [rootDir]), sorted by name.
     * [projects] maps each module's directory under the root to its Gradle path, and [drivers] to the [FuzzDrivers] name
     * the module registers, if any. A file without a target is skipped whatever its module (an Android module's unit
     * tests, say). A target in a directory no module owns, or in a module without the drivers its source set needs
     * (`src/test/kotlin` needs [FuzzDrivers.JVM], `src/jvmTest/kotlin` and `src/jvmOracle/kotlin` [FuzzDrivers.KMP]),
     * fails rather than giving a matrix entry whose task does not run it or whose finding cannot be replayed.
     */
    fun scan(rootDir: File, sources: Iterable<File>, projects: Map<String, String>, drivers: Map<String, String>): List<FuzzTarget> {
        val root = rootDir.canonicalFile
        val targets = sources.asSequence()
            .filter { it.isFile && it.name.endsWith(".kt") }
            .flatMap { file ->
                val source = file.canonicalFile.relativeTo(root).invariantSeparatorsPath
                val (module, set) =
                    SOURCES.firstNotNullOfOrNull { set ->
                        source.substringBefore("/${set.dir}/", missingDelimiterValue = "").takeIf { it.isNotEmpty() }?.let { it to set }
                    } ?: throw GradleException("fuzzTargets: $source is not under <module>/${SOURCES.joinToString(" or <module>/") { it.dir }}.")
                val found = read(module, projects[module].orEmpty(), set.task, source, file.readText(), set.oracle)
                if (found.isNotEmpty()) {
                    val project = projects[module] ?: throw GradleException("fuzzTargets: $source has a target but is not in a module's directory ($module is none).")
                    val has = drivers[module]
                    if (has != set.drivers.name) {
                        val plugins = if (set.drivers == FuzzDrivers.JVM) "revokt.jvm-library or revokt.data-artifact" else "revokt.kmp-library"
                        throw GradleException(
                            "fuzzTargets: $source has a target, but $project registers ${has?.let { "the $it fuzz drivers" } ?: "no fuzz drivers"}; " +
                                "a target in ${set.dir} needs a module on $plugins, which register its ${set.task} run's drivers.",
                        )
                    }
                }
                found
            }
            .sortedBy { it.name }
            .toList()
        val clashes = targets.groupBy { it.name }.filterValues { it.size > 1 }
        if (clashes.isNotEmpty()) {
            throw GradleException(
                "fuzzTargets: targets share a Class.method name ${clashes.keys}: rename one, as the name keys the matrix and its artifacts.",
            )
        }
        return targets
    }

    /** The matrix for `fromJSON`: one object per target. */
    fun json(targets: List<FuzzTarget>): String =
        targets.joinToString(",\n", "[\n", "\n]\n") { t ->
            listOf(
                "name" to quote(t.name),
                "project" to quote(t.project),
                "module" to quote(t.module),
                "task" to quote(t.task),
                "class" to quote(t.className),
                "method" to quote(t.method),
                "source" to quote(t.source),
                "maxLen" to (t.maxLen?.toString() ?: "null"),
                "timeout" to t.timeout.toString(),
                "oracle" to t.oracle.toString(),
            ).joinToString(", ", "  {", "}") { (k, v) -> "\"$k\": $v" }
        }

    private fun bounded(source: String, flag: String, value: String, max: Long): Long {
        // Digits first: toLongOrNull alone takes a sign and any Unicode digit.
        val n = value.takeIf { decimal.matches(it) }?.toLongOrNull()
        if (n == null || n !in 1..max) throw GradleException("fuzzTargets: $source names $flag=$value: give a whole number, 1 to $max.")
        return n
    }

    private fun single(source: String, flag: String, pattern: Regex, text: String): String? {
        val values = pattern.findAll(text).map { it.groupValues[1] }.toSet()
        if (values.size > 1) throw GradleException("fuzzTargets: $source names $flag ${values.sorted()}: one value per file (split the targets).")
        return values.singleOrNull()
    }

    private fun quote(s: String): String = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
}

/**
 * Writes [FuzzTargets.json] for every `@FuzzTest` method in the modules' target sources ([FuzzTargets.SOURCES]) and lists
 * them.
 */
abstract class FuzzTargetsTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Internal
    abstract val rootDir: DirectoryProperty

    /** Each module's directory under the root, to its Gradle path. */
    @get:Input
    abstract val projects: MapProperty<String, String>

    /** Each module's directory under the root, to the [FuzzDrivers] it registers (none: not in the map). */
    @get:Input
    abstract val drivers: MapProperty<String, String>

    @get:OutputFile
    abstract val output: RegularFileProperty

    @TaskAction
    fun write() {
        val targets = FuzzTargets.scan(rootDir.get().asFile, sources.files, projects.get(), drivers.get())
        for (t in targets) {
            logger.lifecycle("${t.name} (${t.project}:${t.task}, -max_len=${t.maxLen ?: "unset"}, -timeout=${t.timeout}${if (t.oracle) ", oracle" else ""})")
            if (t.maxLen == null) logger.warn("fuzzTargets: ${t.source} names no -max_len; spec §9.1 runs each target at its cap + 1.")
        }
        output.get().asFile.apply { parentFile.mkdirs() }.writeText(FuzzTargets.json(targets))
    }
}

internal fun Project.registerFuzzTargets(): TaskProvider<FuzzTargetsTask> =
    tasks.register<FuzzTargetsTask>("fuzzTargets") {
        description = "Lists every Jazzer @FuzzTest method with its §9.1 flags into build/fuzz/targets.json (fuzz.yml's matrix)."
        group = "revokt"
        rootDir.set(layout.projectDirectory)
        val root = projectDir.canonicalFile
        val modules = subprojects.toList()
        val dirOf = { p: Project -> p.projectDir.canonicalFile.relativeTo(root).invariantSeparatorsPath }
        sources.from(
            modules.flatMap { p ->
                FuzzTargets.SOURCES.map { p.layout.projectDirectory.dir(it.dir).asFileTree.matching { include("**/*.kt") } }
            },
        )
        projects.set(modules.associate { dirOf(it) to it.path })
        // Read once every module is configured: the convention plugins mark the modules as they register the drivers.
        drivers.set(
            providers.provider {
                modules.mapNotNull { p -> p.extensions.extraProperties.properties[FUZZ_DRIVERS_PROPERTY]?.let { dirOf(p) to it.toString() } }.toMap()
            },
        )
        output.set(layout.buildDirectory.file("fuzz/targets.json"))
    }

/**
 * `fuzzMinimize` (fuzz.yml, #115): libFuzzer's `-minimize_crash=1` over one crash, timeout or oom input (it treats any
 * non-zero exit as the crash), so a finding fits a draft advisory. It runs Jazzer's standalone driver, which
 * re-launches the JVM for each minimisation step, on the target's static `fuzzerTestOneInput` with the jvmTest
 * classpath, in the §9.1 harness JVM (`-Xmx256m`, `-rss_limit_mb=2560`, and jvmTest's system properties and JVM
 * arguments) on the tests' JDK; under `-Prevokt.native`, with the jvmOracle compilation's classpath and settings too
 * (`runLike`), for an oracle target; in a plain-JVM module, with the test source set's classpath and the `test` task's
 * settings ([registerJvmFuzzDrivers], #573). Properties:
 * `revokt.fuzzClass`, `revokt.fuzzInput`, `revokt.fuzzOutput` (libFuzzer rewrites it with each smaller crashing input),
 * `revokt.fuzzTimeout` (the target's `-timeout`, default 10), `revokt.fuzzSeconds` (each step's search, default 10) and
 * `revokt.fuzzBudget` (the whole task, default 300 s: libFuzzer's loop has no bound of its own, so the task times out
 * and the output holds the smallest input found so far). Jazzer's re-launched JVMs outlive a timeout; fuzz.yml kills
 * them before it encrypts the output.
 *
 * `fuzzMerge` (fuzz.yml's weekly prune, #265): libFuzzer's `-merge=1` of one target's corpus into a fresh directory,
 * which keeps the smallest set of units that covers the corpus's features; units are named by their SHA-1, as the
 * corpus's own are. The same driver, classpath and harness JVM, with `revokt.fuzzClass`, `revokt.fuzzCorpus` (the
 * corpus directory), `revokt.fuzzMerged` (the fresh output directory, created empty if absent), `revokt.fuzzTimeout`,
 * `revokt.fuzzMaxLen` (the target's `-max_len`, unset for libFuzzer's default) and `revokt.fuzzBudget` (default
 * 1800 s). A unit that crashes or times out is left out by libFuzzer; fuzz.yml keeps a target's corpus unchanged then.
 *
 * `fuzzReplay` (fuzz.yml's reproduce step, #321): runs one input once, alone, through the same driver, classpath and
 * harness JVM, and fails if the target fails on it. fuzz.yml files an advisory only for an input that fails again
 * here while the empty input passes. Gradle never treats it as up to date. Properties: `revokt.fuzzClass`,
 * `revokt.fuzzInput`, `revokt.fuzzTimeout`, `revokt.fuzzMaxLen` (unset for libFuzzer's default) and `revokt.fuzzBudget`
 * (default 300 s).
 *
 * All three take `revokt.fuzzReproducers`: the directory Jazzer writes its Java reproducer to (`--reproducer_path`,
 * default `build/fuzz/reproducers`). A reproducer is named `Crash_<sha1>.java`, after the input's hash, and holds the
 * input, so it never lands in the module directory; fuzz.yml points it into `$RUNNER_TEMP/fuzz-out`, which nothing
 * uploads.
 */
internal fun Project.registerFuzzDrivers() {
    markFuzzDrivers(FuzzDrivers.KMP)
    val launcher = fuzzLauncher()
    // Only for a module with a `jvm` target, selected lazily: a KMP module without one gets no task.
    extensions.getByType<KotlinMultiplatformExtension>().targets.withType<KotlinJvmTarget>().matching { it.name == "jvm" }.configureEach {
        val target = this
        registerFuzzDriverTasks(launcher) { runLike(target) }
    }
}

/**
 * The same three drivers in a plain-JVM module (#573; the Kotlin JVM plugin, `revokt.jvm-library` and
 * `revokt.data-artifact`), whose targets sit in `src/test/kotlin` and run in its `test` task: the test source set's
 * runtime classpath, and `test`'s system properties and JVM arguments. A fuzzing run (`JAZZER_FUZZ` set; fuzz.yml) also
 * gives `test` the §9.1 harness's `-Xmx256m` and the tests' JDK (`revokt.testJdk`), as a Kotlin Multiplatform module's
 * jvmTest has them: the data-artifact modules' tests otherwise run on the build's JDK, and spec §9.1 fuzzes on one
 * pinned JDK of at least 22.
 */
internal fun Project.registerJvmFuzzDrivers() {
    markFuzzDrivers(FuzzDrivers.JVM)
    val launcher = fuzzLauncher()
    registerFuzzDriverTasks(launcher) {
        classpath = project.extensions.getByType<SourceSetContainer>().getByName("test").runtimeClasspath
        likeTest(project.tasks.named<Test>("test").get())
    }
    if (jazzerFuzzing()) {
        tasks.named<Test>("test") {
            maxHeapSize = "256m"
            javaLauncher.set(launcher)
        }
    }
}

/** The tests' JDK: `revokt.testJdk`, or the build's. */
private fun Project.fuzzLauncher(): Provider<JavaLauncher> {
    val testJdk = providers.gradleProperty("revokt.testJdk").map { it.toInt() }.orElse(Conventions.JDK_BUILD)
    return extensions.getByType<JavaToolchainService>().launcherFor { languageVersion.set(testJdk.map { JavaLanguageVersion.of(it) }) }
}

/** `fuzzMinimize`, `fuzzMerge` and `fuzzReplay`, each run like the target's test task by [runAs]. */
private fun Project.registerFuzzDriverTasks(launcher: Provider<JavaLauncher>, runAs: JavaExec.() -> Unit) {
    val property = { name: String -> providers.gradleProperty("revokt.$name") }
    registerFuzzMinimizeTask(runAs, property, launcher)
    registerFuzzMergeTask(runAs, property, launcher)
    registerFuzzReplayTask(runAs, property, launcher)
}

/** `JAZZER_FUZZ` set as Jazzer reads it (`1`, `true` or `yes`): a fuzzing run, fuzz.yml's. */
private fun Project.jazzerFuzzing(): Boolean = providers.environmentVariable("JAZZER_FUZZ").orNull?.lowercase() in setOf("1", "true", "yes")

/**
 * The target's classes and JVM, as its `@FuzzTest` gets them: the jvm tests' compilation and jvmTest's JVM. Under
 * `-Prevokt.native`, in a module with the jvmOracle compilation (revokt-engine, DECISIONS B112), that compilation
 * instead, whose classpath holds the jvm tests' as well, with jvmOracleTest's JVM settings on top of jvmTest's (the
 * oracle library's path) and the tasks jvmOracleTest depends on (the cargo build of the library), so one driver runs a
 * target of either source set (#100, DECISIONS B115). The compilations and tests are read when this task is
 * configured, after the module's build script has created and configured them.
 */
private fun JavaExec.runLike(target: KotlinJvmTarget) {
    val oracle = target.compilations.findByName("oracle")
    val compilation = oracle ?: target.compilations.getByName("test")
    classpath = project.files(compilation.output.allOutputs, compilation.runtimeDependencyFiles ?: project.files())
    likeTest(project.tasks.named<Test>("jvmTest").get())
    if (oracle != null) {
        val oracleTest = project.tasks.named<Test>("jvmOracleTest").get()
        likeTest(oracleTest)
        dependsOn(oracleTest.dependsOn)
    }
}

/**
 * [test]'s system properties, JVM arguments and argument providers (for jvmTest the clubcard corpus path and the
 * native access flag), so the standalone driver runs a target in the JVM its `@FuzzTest` gets (#321: without the
 * corpus path `StoreModelFuzzTest` failed on every input, the empty one too). The heap stays the harness's `-Xmx256m`,
 * and Kover's coverage agent stays out: it is not part of the harness, and its report, an output, would let Gradle skip
 * the task as up to date.
 */
private fun JavaExec.likeTest(test: Test) {
    systemProperties(test.systemProperties)
    jvmArgs(test.jvmArgs.orEmpty())
    jvmArgumentProviders.addAll(test.jvmArgumentProviders.filterNot { it.javaClass.name.startsWith("kotlinx.kover.") })
}

/** `--reproducer_path=<revokt.fuzzReproducers, or build/fuzz/reproducers>`, the directory created before the run. */
private fun JavaExec.reproducerPath(property: (String) -> Provider<String>): Provider<String> {
    val fallback = project.layout.buildDirectory.dir("fuzz/reproducers").map { it.asFile.path }
    val dir = property("fuzzReproducers").orElse(fallback)
    doFirst { File(dir.get()).mkdirs() }
    return dir.map { "--reproducer_path=$it" }
}

private fun Project.registerFuzzMinimizeTask(
    runAs: JavaExec.() -> Unit,
    property: (String) -> Provider<String>,
    launcher: Provider<JavaLauncher>,
) {
    tasks.register<JavaExec>("fuzzMinimize") {
        description = "Minimises one Jazzer finding input with libFuzzer's -minimize_crash=1 (fuzz.yml, #115)."
        group = "revokt"
        mainClass.set("com.code_intelligence.jazzer.Jazzer")
        maxHeapSize = "256m"
        javaLauncher.set(launcher)
        runAs()
        val cls = property("fuzzClass")
        val input = property("fuzzInput")
        val output = property("fuzzOutput")
        val reproducers = reproducerPath(property)
        val perInput = property("fuzzTimeout").orElse(FuzzTargets.DEFAULT_TIMEOUT.toString())
        val seconds = property("fuzzSeconds").orElse("10")
        timeout.set(property("fuzzBudget").orElse("300").map { Duration.ofSeconds(it.toLong()) })
        argumentProviders.add(
            CommandLineArgumentProvider {
                listOf(
                    "--target_class=${cls.get()}",
                    "--instrumentation_includes=dev.revokt.**",
                    reproducers.get(),
                    "-minimize_crash=1",
                    "-max_total_time=${seconds.get()}",
                    "-timeout=${perInput.get()}",
                    "-rss_limit_mb=${FuzzTargets.RSS_LIMIT_MB}",
                    "-exact_artifact_path=${output.get()}",
                    input.get(),
                )
            },
        )
    }
}

private fun Project.registerFuzzMergeTask(
    runAs: JavaExec.() -> Unit,
    property: (String) -> Provider<String>,
    launcher: Provider<JavaLauncher>,
) {
    tasks.register<JavaExec>("fuzzMerge") {
        description = "Merges one Jazzer target's corpus into a fresh directory with libFuzzer's -merge=1 (fuzz.yml, #265)."
        group = "revokt"
        mainClass.set("com.code_intelligence.jazzer.Jazzer")
        maxHeapSize = "256m"
        javaLauncher.set(launcher)
        runAs()
        val cls = property("fuzzClass")
        val corpus = property("fuzzCorpus")
        val merged = property("fuzzMerged")
        val reproducers = reproducerPath(property)
        val perInput = property("fuzzTimeout").orElse(FuzzTargets.DEFAULT_TIMEOUT.toString())
        val maxLen = property("fuzzMaxLen")
        timeout.set(property("fuzzBudget").orElse("1800").map { Duration.ofSeconds(it.toLong()) })
        doFirst { File(merged.get()).mkdirs() }
        argumentProviders.add(
            CommandLineArgumentProvider {
                listOfNotNull(
                    "--target_class=${cls.get()}",
                    "--instrumentation_includes=dev.revokt.**",
                    reproducers.get(),
                    "-merge=1",
                    "-timeout=${perInput.get()}",
                    "-rss_limit_mb=${FuzzTargets.RSS_LIMIT_MB}",
                    maxLen.orNull?.let { "-max_len=$it" },
                    merged.get(),
                    corpus.get(),
                )
            },
        )
    }
}

private fun Project.registerFuzzReplayTask(
    runAs: JavaExec.() -> Unit,
    property: (String) -> Provider<String>,
    launcher: Provider<JavaLauncher>,
) {
    tasks.register<JavaExec>("fuzzReplay") {
        description = "Replays one Jazzer input alone and fails if the target fails on it (fuzz.yml, #321)."
        group = "revokt"
        mainClass.set("com.code_intelligence.jazzer.Jazzer")
        maxHeapSize = "256m"
        javaLauncher.set(launcher)
        runAs()
        val cls = property("fuzzClass")
        val input = property("fuzzInput")
        val reproducers = reproducerPath(property)
        val perInput = property("fuzzTimeout").orElse(FuzzTargets.DEFAULT_TIMEOUT.toString())
        val maxLen = property("fuzzMaxLen")
        timeout.set(property("fuzzBudget").orElse("300").map { Duration.ofSeconds(it.toLong()) })
        // Each replay is a fresh run of its input: never up to date, never from the cache, whatever outputs jvmTest's
        // argument providers come to declare.
        doNotTrackState("each fuzzReplay is a fresh run of its input")
        argumentProviders.add(
            CommandLineArgumentProvider {
                // A file (not a directory) as the only input: libFuzzer runs it once, saves no artifact, and exits
                // non-zero if it fails.
                listOfNotNull(
                    "--target_class=${cls.get()}",
                    "--instrumentation_includes=dev.revokt.**",
                    reproducers.get(),
                    "-timeout=${perInput.get()}",
                    "-rss_limit_mb=${FuzzTargets.RSS_LIMIT_MB}",
                    maxLen.orNull?.let { "-max_len=$it" },
                    input.get(),
                )
            },
        )
    }
}

/**
 * A fuzzing run (`JAZZER_FUZZ` set, as Jazzer reads it; fuzz.yml) gets no Kover coverage agent (#321): coverage is not
 * part of the §9.1 harness, and its agent adds to the JVM's footprint under `-rss_limit_mb`. OSS-Fuzz, too, keeps its
 * coverage builds apart from its fuzzing builds. The PR tier's replay of the committed inputs (`JAZZER_FUZZ` unset)
 * keeps its coverage.
 */
internal fun Project.disableKoverWhileFuzzing() {
    if (jazzerFuzzing()) {
        extensions.configure<KoverProjectExtension> { currentProject { instrumentation { disabledForAll.set(true) } } }
    }
}
