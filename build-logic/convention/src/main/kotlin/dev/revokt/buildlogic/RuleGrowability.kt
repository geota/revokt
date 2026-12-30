// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

/** The `Rule` growability golden fixture, relative to the root project (spec §4 "Growability contract", #72). */
const val RULE_FIXTURE = "revokt-engine/src/jvmTest/resources/dev/revokt/engine/policy/rule-growability.tsv"

/**
 * Spec §4 "Growability contract": the golden fixture's diff against its version at the merge base may only add a rule
 * with `ALLOW` in both presets (before 1.0, `ALLOW` or `REJECT` in each, B131) in the minor that introduces it, at the
 * end of its class group; make a preset's one-minor `ALLOW → REJECT` flip, setting that preset's `flippedIn`; turn
 * `exemptable` from false to true; and add a dataset's rows outside the staleness map. Existing rules keep their
 * relative order, which is the precedence. Anything else fails, naming the row and field and saying what to do (#73).
 * The renames of B304, before 1.0, are the one exception ([RuleGrowability.problems] applies the exact list).
 * The contract holds within a major: when the base's `revokt.version` has a lower major than the current one, the
 * fixture is not compared.
 */
abstract class VerifyRuleGrowabilityTask : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val fixture: RegularFileProperty

    /** The fixture's text at the base; absent when the base could not be read or has no fixture. */
    @get:Input
    @get:Optional
    abstract val baseFixture: Property<String>

    /** Where the base came from, for the messages. */
    @get:Input
    abstract val baseRef: Property<String>

    /** True when the base was given explicitly (CI): a base commit that cannot be read then fails instead of skipping. */
    @get:Input
    abstract val required: Property<Boolean>

    /** Whether the base commit exists locally; with no fixture at an existing base, the fixture is being introduced. */
    @get:Input
    abstract val baseCommitExists: Property<Boolean>

    /** The project version (`revokt.version` in gradle.properties); its `major.minor` is the current minor. */
    @get:Input
    abstract val projectVersion: Property<String>

    /** `revokt.version` in the base's gradle.properties; absent for a base from before it lived there. */
    @get:Input
    @get:Optional
    abstract val baseVersion: Property<String>

    @TaskAction
    fun verify() {
        val outcome =
            RuleGrowability.decide(
                base = baseFixture.orNull,
                head = fixture.get().asFile.readText(),
                currentMinor = RuleGrowability.minorOf(projectVersion.get()),
                baseMinor = baseVersion.orNull?.let(RuleGrowability::minorOf),
                baseRef = baseRef.get(),
                required = required.get(),
                baseCommitExists = baseCommitExists.get(),
            )
        when (outcome) {
            is RuleGrowability.Outcome.Pass -> outcome.note?.let { logger.lifecycle("verifyRuleGrowability: $it") }
            is RuleGrowability.Outcome.Fail -> throw GradleException("verifyRuleGrowability: ${outcome.message}")
        }
    }
}

/** The fixture's parse and the contract's rules, kept free of Gradle so they can be tested directly. */
object RuleGrowability {
    private const val NONE = "-"

    /** The 0.x minor from which `check` enforces the contract (#211). */
    private const val ENFORCED_FROM_MINOR = 3
    private val PRESETS = listOf("DEFAULT", "STRICT")
    private val SECTIONS = listOf("rules", "presets", "datasets")
    private val FROZEN = listOf("class", "layer", "emptyPath", "basicReason", "introducedIn")

    /**
     * The renames before 1.0 (B304), old name to new, by section and column. Exact and closed: any other rename is a
     * removal. A base that has the new names already matches none of them.
     */
    private val RENAMED =
        mapOf(
            "rules" to
                mapOf(
                    "rule" to
                        mapOf(
                            "POLICY" to "DISTRUST_CONDITION",
                            "POLICY_UNCHECKED" to "DISTRUST_CONDITION_UNCHECKED",
                            "DISTRUST" to "DISTRUST_AFTER",
                            "DISTRUST_UNCHECKED" to "DISTRUST_AFTER_UNCHECKED",
                            "CT" to "CT_NOT_MET",
                        ),
                    "layer" to mapOf("DISTRUST" to "DISTRUST_AFTER"),
                ),
            "datasets" to mapOf("dataset" to mapOf("DISTRUST" to "DISTRUST_AFTER")),
        )

    /** The one column that B304 renamed, by section, under the rules of [RENAMED]. */
    private val RENAMED_COLUMNS = mapOf("datasets" to mapOf("rejectStaleAfterMillis" to "fireStaleAfterMillis"))

    /** What the task does with a comparison: pass (with a note to log, if any) or fail with a message. */
    sealed interface Outcome {
        data class Pass(val note: String?) : Outcome

        data class Fail(val message: String) : Outcome
    }

    /** The task's whole decision, including the cases with no base to compare against. */
    fun decide(
        base: String?,
        head: String,
        currentMinor: String,
        baseRef: String,
        required: Boolean,
        baseCommitExists: Boolean,
        baseMinor: String? = null,
    ): Outcome {
        if (base == null) {
            if (required && !baseCommitExists) {
                return Outcome.Fail(
                    "the base commit $baseRef is not in this clone; fetch it first (git fetch --depth=1 origin $baseRef), " +
                        "as ci.yml's ci-extras job does.",
                )
            }
            val why = if (baseCommitExists) "the fixture does not exist there yet, so it is being introduced" else "no base commit"
            return Outcome.Pass("no base fixture at $baseRef ($why); nothing to compare.")
        }
        if (baseMinor != null && major(baseMinor) != null && major(currentMinor) != null && major(baseMinor)!! < major(currentMinor)!!) {
            return Outcome.Pass("the base is on $baseMinor and this is $currentMinor: the contract starts afresh with each major.")
        }
        val found = problems(base, head, currentMinor)
        if (found.isEmpty()) return Outcome.Pass(null)
        return Outcome.Fail(
            "$RULE_FIXTURE changed against $baseRef in ways the growability contract (spec §4) forbids:\n" +
                found.joinToString("\n") { "  - $it" },
        )
    }

    /**
     * Whether the root `check` enforces the contract at [version]: from 0.3 on (#211). Until then nothing is released,
     * so the contract protects no one; `./gradlew verifyRuleGrowability` still runs it on demand. A version that does
     * not parse enforces it.
     */
    fun enforcedAt(version: String): Boolean {
        val minor = minorOf(version)
        val major = major(minor) ?: return true
        val number = minorNumber(minor) ?: return true
        return major >= 1 || number >= ENFORCED_FROM_MINOR
    }

    /** `major.minor` of a version such as `0.1.0-SNAPSHOT` or `0.2-SNAPSHOT`. */
    fun minorOf(version: String): String =
        version.substringBefore("-").split(".").take(2).let { if (it.size == 2) it.joinToString(".") else "${it[0]}.0" }

    private fun major(minor: String): Int? = minor.substringBefore(".").toIntOrNull()

    private fun minorNumber(minor: String): Int? = minor.substringAfter(".", "").toIntOrNull()

    private fun isMinor(value: String?): Boolean = value != null && major(value) != null && minorNumber(value) != null

    /** The minor before [minor], or null at a major's first minor, where no rule of the major was introduced earlier. */
    private fun previous(minor: String): String? {
        val m = minorNumber(minor) ?: return null
        return if (m == 0) null else "${major(minor)}.${m - 1}"
    }

    private class Section(val header: List<String>, val rows: List<Map<String, String>>)

    private class Malformed(message: String) : Exception(message)

    private fun parse(text: String, which: String): Map<String, Section> {
        val lines = text.lines().filter { it.isNotBlank() && !it.startsWith("#") }
        val sections = linkedMapOf<String, Section>()
        var i = 0
        while (i < lines.size) {
            if (!lines[i].startsWith("[") || i + 1 >= lines.size) throw Malformed("the $which fixture has no section header before '${lines[i]}'")
            val name = lines[i].removeSurrounding("[", "]")
            if (name in sections) throw Malformed("the $which fixture has the [$name] section twice")
            val header = lines[i + 1].split("\t")
            val rows = mutableListOf<Map<String, String>>()
            i += 2
            while (i < lines.size && !lines[i].startsWith("[")) {
                val cells = lines[i].split("\t")
                if (cells.size != header.size) {
                    throw Malformed("the $which fixture's [$name] row '${lines[i]}' has ${cells.size} cells and the header ${header.size}; remove stray tabs")
                }
                rows += header.zip(cells).toMap()
                i++
            }
            sections[name] = Section(header, rows)
        }
        return sections
    }

    /**
     * [base] with the names of [RENAMED] and [RENAMED_COLUMNS] that [head] renamed: the old name is gone from the head's column and the new
     * one is not in the base's. Only the names change, so every other cell, and the order, is compared as before.
     */
    private fun renamed(base: Map<String, Section>, head: Map<String, Section>): Map<String, Section> =
        base.mapValues { (name, section) ->
            val header = head[name]?.header.orEmpty()
            val headers = RENAMED_COLUMNS[name].orEmpty().filter { (old, new) -> old !in header && new in header && new !in section.header }
            val cells =
                RENAMED[name].orEmpty().mapValues { (column, names) ->
                    val was = section.rows.map { it[column] }.toSet()
                    val now = head[name]?.rows.orEmpty().map { it[column] }.toSet()
                    names.filter { (old, new) -> old !in now && new in now && new !in was }
                }
            Section(
                section.header.map { headers[it] ?: it },
                section.rows.map { row -> row.entries.associate { (column, cell) -> (headers[column] ?: column) to (cells[column]?.get(cell) ?: cell) } },
            )
        }

    /** Every way [head] departs from [base] beyond what the contract permits; empty when the diff is allowed. */
    fun problems(base: String, head: String, currentMinor: String): List<String> {
        val (b, h) =
            try {
                parse(head, "head").let { renamed(parse(base, "base"), it) to it }
            } catch (e: Malformed) {
                return listOf("${e.message}")
            }
        val out = mutableListOf<String>()
        (h.keys - SECTIONS.toSet()).forEach { out += "the head fixture has an unknown section [$it]; the fixture has [rules], [presets] and [datasets]" }
        for (name in SECTIONS) {
            if (name !in h) {
                out += "the [$name] section is missing from the head fixture; restore it"
                continue
            }
            val was = b[name]?.header ?: continue
            val now = h.getValue(name).header
            if (was != now) {
                val added = now - was.toSet()
                val removed = was - now.toSet()
                out +=
                    "the [$name] columns changed (added $added, removed $removed${if (added.isEmpty() && removed.isEmpty()) ", reordered" else ""}); " +
                    "the columns are frozen within a major: restore $was"
            }
        }
        if (out.isNotEmpty()) return out
        if (!isMinor(currentMinor)) out += "the current minor '$currentMinor' is not major.minor: fix revokt.version in gradle.properties"
        for (row in h.getValue("rules").rows) {
            if (row["rule"].isNullOrBlank()) out += "[rules] has a row with no rule name; name it"
            if (!isMinor(row["introducedIn"])) out += "rule ${row["rule"]}: introducedIn '${row["introducedIn"]}' is not a minor such as 0.1; fix it"
        }
        if (out.isNotEmpty()) return out
        b["rules"]?.let { rules(it, h.getValue("rules"), currentMinor, out) }
        b["presets"]?.let { keyed("presets", it, h.getValue("presets"), listOf("preset"), out) { _ -> "a preset is never added within a major" } }
        b["datasets"]?.let {
            keyed("datasets", it, h.getValue("datasets"), listOf("preset", "dataset"), out) { row ->
                if (row["staleAfterMillis"] == NONE && row["fireStaleAfterMillis"] == NONE) null
                else "a new dataset joins no preset's staleness map within a major: set both staleness columns to $NONE"
            }
        }
        return out
    }

    private fun rules(b: Section, h: Section, currentMinor: String, out: MutableList<String>) {
        duplicates("rules", h.rows.map { it.getValue("rule") }, out)
        val baseRules = b.rows.associateBy { it.getValue("rule") }
        val headRules = h.rows.associateBy { it.getValue("rule") }
        for ((name, was) in baseRules) {
            val now = headRules[name]
            if (now == null) {
                out += "rule $name was removed: a rule stays within a major (spec §4); restore its row"
                continue
            }
            for (col in FROZEN) {
                if (was[col] != now[col]) out += "rule $name: $col changed from ${was[col]} to ${now[col]}; it is frozen within a major: restore ${was[col]}"
            }
            if (was["exemptable"] != now["exemptable"] && !(was["exemptable"] == "false" && now["exemptable"] == "true")) {
                out += "rule $name: exemptable changed from ${was["exemptable"]} to ${now["exemptable"]}; only false to true is permitted: restore ${was["exemptable"]}"
            }
            for (preset in PRESETS) flip(name, preset, was, now, currentMinor, out)
        }
        val order = h.rows.map { it.getValue("rule") }
        for ((index, name) in order.withIndex()) {
            val row = headRules.getValue(name)
            if (name in baseRules) continue
            newRule(name, row, currentMinor, out)
            // A new rule goes at the end of its class group: no existing rule of its class may follow it.
            val after = order.drop(index + 1).filter { it in baseRules && baseRules.getValue(it)["class"] == row["class"] }
            if (after.isNotEmpty()) out += "new rule $name: placed before ${after.first()} of its class ${row["class"]}; append it after the last ${row["class"]} rule"
        }
        val kept = order.filter { it in baseRules }.distinct()   // a duplicated row is reported once, above
        val was = b.rows.map { it.getValue("rule") }.filter { it in headRules }
        if (kept != was) {
            val moved = kept.zip(was).firstOrNull { (k, w) -> k != w }
            val where = moved?.let { (k, w) -> "$k now stands where $w stood; " }.orEmpty()
            out += "the rules were reordered: ${where}existing rules keep their order (the precedence): restore $was"
        }
    }

    private fun newRule(name: String, row: Map<String, String>, currentMinor: String, out: MutableList<String>) {
        if (row["introducedIn"] != currentMinor) {
            out += "new rule $name: introducedIn is ${row["introducedIn"]}; a rule is added with the current minor: set it to $currentMinor"
        }
        // Before 1.0 a new rule may enter with REJECT in any preset, with no ALLOW minor (B131, onecrl.md §5): the
        // one-minor rule binds the rules introduced after a major's x.0, from 1.0 on.
        val preRelease = major(currentMinor) == 0
        for (preset in PRESETS) {
            if (row[preset] !in setOf("ALLOW", "REJECT")) {
                out += "new rule $name: $preset is ${row[preset]}; an outcome is ALLOW or REJECT"
            } else if (row[preset] == "REJECT" && !preRelease) {
                out += "new rule $name: $preset is REJECT; from 1.0 a new rule ships ALLOW in every preset for one minor: set it to ALLOW"
            }
            if (row["flippedIn.$preset"] != NONE) out += "new rule $name: flippedIn.$preset is ${row["flippedIn.$preset"]}; a new rule has not flipped: set it to $NONE"
        }
    }

    private fun flip(name: String, preset: String, was: Map<String, String>, now: Map<String, String>, currentMinor: String, out: MutableList<String>) {
        val flippedIn = "flippedIn.$preset"
        val (bo, ho, bf, hf) = listOf(was[preset], now[preset], was[flippedIn], now[flippedIn])
        when {
            bo == ho && bf == hf -> {}
            bo == ho -> out += "rule $name: $flippedIn changed from $bf to $hf without a flip: restore $bf"
            bo == "ALLOW" && ho == "REJECT" -> {
                val previous = previous(currentMinor)
                if (bf != NONE) {
                    out += "rule $name: $preset flipped ALLOW to REJECT again; it already flipped in $bf, and a rule flips at most once per preset"
                } else if (was["introducedIn"] != previous) {
                    out += "rule $name: $preset flipped ALLOW to REJECT, but it was introduced in ${was["introducedIn"]}; the flip comes in the minor " +
                        "after its introduction (${previous ?: "never at a major's first minor"}): keep ALLOW"
                } else if (hf != currentMinor) {
                    out += "rule $name: $preset flipped ALLOW to REJECT, so $flippedIn must record it: set it to $currentMinor (it is $hf)"
                }
            }
            else -> out += "rule $name: $preset changed from $bo to $ho; the only permitted change to a preset's outcome is the one-minor ALLOW to REJECT flip: restore $bo"
        }
    }

    private fun duplicates(section: String, ids: List<String>, out: MutableList<String>) {
        ids.groupingBy { it }.eachCount().filterValues { it > 1 }.keys.forEach { out += "[$section] has the row $it more than once; keep one" }
    }

    /** A section whose rows are frozen once present; [whyNotAddable] says why a new row may not be added, or null if it may. */
    private fun keyed(section: String, b: Section, h: Section, key: List<String>, out: MutableList<String>, whyNotAddable: (Map<String, String>) -> String?) {
        fun id(row: Map<String, String>) = key.joinToString("/") { row.getValue(it) }
        duplicates(section, h.rows.map(::id), out)
        val baseRows = b.rows.associateBy(::id)
        val headRows = h.rows.associateBy(::id)
        for ((id, was) in baseRows) {
            val now = headRows[id]
            if (now == null) {
                out += "[$section] row $id was removed; rows are frozen within a major: restore it"
            } else {
                for ((col, value) in was) if (now[col] != value) out += "[$section] row $id: $col changed from $value to ${now[col]}; it is frozen within a major: restore $value"
            }
        }
        for ((id, row) in headRows) {
            if (id in baseRows) continue
            whyNotAddable(row)?.let { out += "[$section] row $id was added: $it" }
        }
    }
}
