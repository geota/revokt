// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

import dev.revokt.RevoktLimits
import dev.revokt.engine.distrust.DistrustFile
import dev.revokt.engine.distrust.DistrustMalformedException
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonNull
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import java.util.SortedMap
import java.util.TreeMap

/**
 * `data/denylist/distrust-history.json` (onecrl.md §3 "The distrust dates"), which people keep: [departed], the dated
 * roots NSS no longer holds, and [corrections], the maintainer's word on a key.
 */
internal class DistrustHistory private constructor(
    val departed: Map<String, Long>,
    val corrections: Map<String, Correction>,
) {
    /** The date a key gets, null for none, while the job reads [answers] for it, null for no date: another value needs another look. */
    class Correction(
        val after: Long?,
        val answers: Long?,
    )

    companion object {
        private val LISTS = setOf("departed", "corrections")
        private const val ANSWERS = "answers"
        private val ENTRY = setOf("spkiSha256", "distrustAfter", "nssCommit", "reason")
        private val REASON = Regex("""[\x20-\x7e]{1,200}""")

        /** [bytes] as the history, or the job fails: exact members, keys ascending, so none is in a list twice. */
        fun parse(bytes: ByteArray): DistrustHistory {
            val root =
                try {
                    Json.parse(bytes, RevoktLimits.MAX_JSON_BYTES) as? JsonObject
                } catch (e: JsonParseException) {
                    fail("the distrust history is not JSON: ${e.message}", e)
                }
            if (root == null ||
                root.keys.toSet() != LISTS
            ) {
                fail("the distrust history's members are not exactly $LISTS")
            }
            val departed =
                list(root["departed"], "departed", ENTRY) { e, at ->
                    date(e, "distrustAfter", at) ?: fail("a departed root has no date")
                }
            val corrections =
                list(root["corrections"], "corrections", ENTRY + ANSWERS) { e, at ->
                    Correction(date(e, "distrustAfter", at), date(e, ANSWERS, at))
                }
            return DistrustHistory(departed, corrections)
        }

        private fun <T> list(
            value: JsonValue?,
            name: String,
            members: Set<String>,
            read: (JsonObject, String) -> T,
        ): Map<String, T> {
            val entries = value as? JsonArray ?: fail("the distrust history's $name is not an array")
            val out = LinkedHashMap<String, T>()
            var last = ""
            for (i in 0 until entries.size) {
                val e = entries[i] as? JsonObject
                if (e == null || e.keys.toSet() != members) fail("the members of $name[$i] are not exactly $members")
                val key = (e["spkiSha256"] as? JsonString)?.value.orEmpty()
                val commit = (e["nssCommit"] as? JsonString)?.value.orEmpty()
                val reason = (e["reason"] as? JsonString)?.value.orEmpty()
                if (!isLowerHex(key, 64)) fail("$name[$i]'s spkiSha256 is not 64 lowercase hex")
                if (key <= last) fail("$name[$i]'s spkiSha256 is not above the one before it")
                if (!isLowerHex(commit, 40)) fail("$name[$i]'s nssCommit is not 40 lowercase hex")
                if (!REASON.matches(reason)) fail("$name[$i]'s reason is not one line of ASCII")
                out[key] = read(e, "$name[$i]")
                last = key
            }
            return out
        }

        private fun date(
            entry: JsonObject,
            member: String,
            at: String,
        ): Long? {
            val value = entry[member]
            val seconds = (value as? JsonInteger)?.toLongOrNull()
            if (value != JsonNull && (seconds == null || seconds !in 1..DistrustFile.MAX_SECONDS)) {
                fail("$at's $member is not a date or null")
            }
            return seconds
        }
    }
}

/** The inputs a `distrust.json` names, in the order of its `inputs` member. */
internal data class DistrustInputs(
    val nssCommit: String,
    val certdataSha256: String,
    val historySha256: String,
) {
    fun json(): String =
        """[{"name":"${Nss.NAME}","commit":"$nssCommit","sha256":"$certdataSha256"},""" +
            """{"name":"${Distrust.HISTORY}","sha256":"$historySha256"}]"""

    companion object {
        private val MEMBER =
            Regex(
                ""","inputs":\[\{"name":"nss","commit":"([0-9a-f]{40})","sha256":"([0-9a-f]{64})"},""" +
                    """\{"name":"history","sha256":"([0-9a-f]{64})"}],"anchors":""",
            )

        /** The inputs a file this job wrote names. */
        fun of(file: ByteArray): DistrustInputs {
            val found = MEMBER.findAll(String(file, Charsets.ISO_8859_1)).singleOrNull()
            val (commit, certdata, history) =
                found?.destructured ?: fail("the previous release's ${Distrust.RESOURCE} does not name its inputs")
            return DistrustInputs(commit, certdata, history)
        }
    }
}

/**
 * One run's `/revokt/distrust.json`: [file], and [copying], NSS's licence at the commit its [inputs] name. [held] is why
 * the last release's file stands in for a new one, null when this run made it.
 */
internal class DistrustOutput(
    val file: ByteArray,
    val inputs: DistrustInputs,
    val copying: ByteArray,
    val entries: Int,
    val date: String,
    val publish: Boolean,
    val held: String?,
)

/**
 * The distrust half of the weekly job (onecrl.md §3 "The distrust dates"): the server distrust dates of NSS's
 * `certdata.txt` and of [history], as `/revokt/distrust.json`. A failure of its rules does not stop the denylist: the last
 * release's file stands ([DistrustOutput.held]) and the run says so. With no last release it fails the run.
 */
internal class Distrust(
    private val fetch: Fetch,
    private val licencePins: Map<String, String>,
    private val history: () -> ByteArray,
    private val log: (String) -> Unit,
) {
    fun build(
        version: String,
        previous: PreviousRelease?,
    ): DistrustOutput {
        // The last release's file must itself load, or there is nothing to compare with or to keep.
        val last = previous?.let { load(it.distrust, "the previous release's ${RESOURCE.substringAfter('/')}") }
        if (last != null &&
            last.date >= version
        ) {
            fail("the previous distrust dates' ${last.date} is not before $version")
        }
        return try {
            fresh(version, last)
        } catch (e: DenylistJobException) {
            if (previous == null || last == null) throw e
            log("the distrust dates are held at ${last.date}: ${e.message}")
            val inputs = DistrustInputs.of(previous.distrust)
            val copying = previous.nssLicence(inputs.nssCommit)
            DenylistJob.checkLicence(copying, Nss.NAME, "the previous release's NSS licence", licencePins)
            DistrustOutput(previous.distrust, inputs, copying, last.anchors.size, last.date, false, e.message)
        }
    }

    private fun fresh(
        version: String,
        last: DistrustFile?,
    ): DistrustOutput {
        val commit = Nss.commit(fetch.get(Nss.REFS_URL, DenylistJob.MAX_TEXT))
        val certdata = fetch.get(Nss.fileUrl(commit, Nss.CERTDATA), DenylistJob.MAX_TEXT)
        val copying = fetch.get(Nss.fileUrl(commit, Nss.COPYING), DenylistJob.MAX_TEXT)
        DenylistJob.checkLicence(copying, Nss.NAME, "NSS's COPYING at $commit", licencePins)
        val history = history()
        val kept = DistrustHistory.parse(history)
        val roots = Nss.roots(certdata)
        val dates = dates(roots, kept, last)
        log("nss $commit: ${roots.size} roots, ${roots.count { it.after != null }} dated; ${dates.size} dates in all")
        val inputs = DistrustInputs(commit, sha256(certdata).hex(), sha256(history).hex())
        val file = fileBytes(version, inputs, dates)
        val loaded = load(file, "the file")
        val same =
            loaded.date == version && loaded.anchors.entries.associate { it.key.hex() to it.value / 1_000 } == dates
        if (!same) fail("the file loads to other dates than the job's")
        if (last != null) compare(last, dates, kept)
        val publish = last == null || last.anchors != loaded.anchors
        return DistrustOutput(file, inputs, copying, dates.size, version, publish, held = null)
    }

    companion object {
        const val RESOURCE = "revokt/distrust.json"
        const val HISTORY = "history"

        /**
         * The date of each key: NSS's, then the departed roots', then the corrections. The lists never go stale: a
         * departed root NSS holds again, and a correction that changes nothing, fail the job. One that says what NSS says
         * changes something while the [last] release says otherwise: it lets NSS's own looser date through ([compare]). A
         * correction answers one value of NSS's or the departed list's, and fails the job once that is another one.
         */
        fun dates(
            roots: List<Nss.Root>,
            history: DistrustHistory,
            last: DistrustFile? = null,
        ): SortedMap<String, Long> {
            val out = TreeMap<String, Long>()
            for ((key, same) in roots.groupBy { it.spkiSha256 }) {
                val dates = same.mapNotNull { it.after }.toSet()
                val undated = same.any { it.after == null && it.serverTrust }
                if (dates.size > 1 || (dates.isNotEmpty() && undated)) {
                    fail("NSS's certificates of the root $key do not agree on its date")
                }
                dates.singleOrNull()?.let { out[key] = it }
            }
            val held = roots.map { it.spkiSha256 }.toSet()
            for ((key, after) in history.departed) {
                if (key in
                    held
                ) {
                    fail("the departed root $key is in NSS's certdata.txt again: remove it from the history")
                }
                out[key] = after
            }
            correct(out, history, last)
            return out
        }

        /** Applies the corrections of [history] to [out]. */
        private fun correct(
            out: TreeMap<String, Long>,
            history: DistrustHistory,
            last: DistrustFile?,
        ) {
            val released = last?.anchors?.entries?.associate { it.key.hex() to it.value / 1_000 }
            for ((key, correction) in history.corrections) {
                val after = correction.after
                if (out[key] != correction.answers) {
                    fail(
                        "the correction of $key answers ${correction.answers}, and the date is ${out[key]} now: review it",
                    )
                }
                val agreed = released == null || released[key] == after
                if (out[key] == after &&
                    agreed
                ) {
                    fail("the correction of $key changes nothing: remove it from the history")
                }
                if (after == null) out.remove(key) else out[key] = after
            }
        }

        /** A key of the last release that is gone, or whose date is later, needs a correction that names it. */
        fun compare(
            last: DistrustFile,
            dates: Map<String, Long>,
            history: DistrustHistory,
        ) {
            val loosened =
                last.anchors.filter { (key, millis) ->
                    val now = dates[key.hex()]
                    key.hex() !in history.corrections && (now == null || now * 1_000 > millis)
                }
            if (loosened.isNotEmpty()) {
                fail(
                    "the dates of ${loosened.keys.map {
                        it.hex()
                    }.sorted()} are gone or later than the last release's: " +
                        "record each root in the history's departed list with its date, or correct it there",
                )
            }
        }

        /** onecrl.md §3: compact JSON with `distrustFormat`, `date`, `inputs` and `anchors`, in that order. */
        fun fileBytes(
            version: String,
            inputs: DistrustInputs,
            dates: SortedMap<String, Long>,
        ): ByteArray {
            val anchors =
                dates.entries.joinToString(",") { (key, after) -> """{"spkiSha256":"$key","distrustAfter":$after}""" }
            return (
                """{"distrustFormat":${DistrustFile.FORMAT},"date":"$version","inputs":${inputs.json()},""" +
                    """"anchors":[$anchors]}"""
            ).encodeToByteArray()
        }

        private fun load(
            file: ByteArray,
            what: String,
        ): DistrustFile =
            try {
                DistrustFile.parse(file, RevoktLimits.MAX_JSON_BYTES)
            } catch (e: DistrustMalformedException) {
                fail("$what would not load: ${e.message}", e)
            }
    }
}
