// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.distrust

import dev.revokt.RevoktLimits
import dev.revokt.engine.denylist.BundledMalformedException
import dev.revokt.engine.denylist.DenylistFile
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import okio.ByteString
import okio.ByteString.Companion.decodeHex

/** A `/revokt/distrust.json` that is not the file onecrl.md §3 describes: the loader ignores it (`SEED_UNREADABLE`). */
internal class DistrustMalformedException(
    message: String,
    cause: Throwable? = null,
) : BundledMalformedException(message, cause)

/**
 * The bundled distrust dates (spec §4.2, onecrl.md §3): for each root Mozilla trusts only for certificates issued up to
 * a date, that date.
 *
 * [date] is the file's own `date`, `YYYY.MM.DD`, the generation's id, and [dateMillis] that date at 00:00 UTC. [anchors]
 * maps the SHA-256 of a root's SubjectPublicKeyInfo TLV to the last instant it is trusted for, in epoch milliseconds. The
 * file's `inputs` are not read. The instance is immutable and does no I/O, as the handshake path needs.
 */
internal class DistrustFile private constructor(
    val date: String,
    val dateMillis: Long,
    val anchors: Map<ByteString, Long>,
) {
    override fun toString(): String = "DistrustFile(date=$date, anchors=${anchors.size})"

    companion object {
        /** The only `distrustFormat` this reader loads. */
        const val FORMAT: Int = 1

        /** The end of the year 9999, in seconds: the last time a certificate can name, so milliseconds never overflow. */
        const val MAX_SECONDS: Long = 253_402_300_799

        private val MEMBERS = setOf("distrustFormat", "date", "inputs", "anchors")
        private val ENTRY = setOf("spkiSha256", "distrustAfter")
        private const val HASH_HEX = 64
        private const val MILLIS = 1_000L

        /**
         * [bytes] as the distrust dates, or [DistrustMalformedException] naming the first clause it breaks (never the
         * file's contents): over [maxBytes], not JSON under spec §7.1's parser, not an object of exactly the four members,
         * a `distrustFormat` other than the integer 1, a `date` that is not a calendar `YYYY.MM.DD`, or `anchors` that is
         * not a non-empty array of objects of exactly `spkiSha256`, 64 lowercase hex in strictly ascending order, and
         * `distrustAfter`, an integer from 1 to [MAX_SECONDS].
         */
        fun parse(
            bytes: ByteArray,
            maxBytes: Long = RevoktLimits.MAX_JSON_BYTES,
        ): DistrustFile {
            if (bytes.size > maxBytes) malformed("the file is over MAX_JSON_BYTES")
            val root =
                try {
                    Json.parse(bytes, maxBytes)
                } catch (e: JsonParseException) {
                    malformed("the file is not JSON: ${e.message}", e)
                }
            if (root !is JsonObject) malformed("the file is not a JSON object")
            if (root.keys.toSet() != MEMBERS) malformed("the file's members are not exactly $MEMBERS")
            val format = root["distrustFormat"]
            if (format !is JsonInteger || format.toLongOrNull() != FORMAT.toLong()) {
                malformed("distrustFormat is not $FORMAT")
            }
            val date = (root["date"] as? JsonString)?.value ?: malformed("date is not a string")
            val dateMillis = DenylistFile.calendarDateMillis(date) ?: malformed("date is not a YYYY.MM.DD date")
            return DistrustFile(date, dateMillis, anchors(root["anchors"]))
        }

        private fun anchors(value: JsonValue?): Map<ByteString, Long> {
            val entries = value as? JsonArray ?: malformed("anchors is not an array")
            if (entries.size == 0) malformed("anchors is empty")
            val dates = LinkedHashMap<ByteString, Long>(entries.size * 2)
            var previous = ""
            for (i in 0 until entries.size) {
                val entry = entries[i] as? JsonObject ?: malformed("anchors[$i] is not an object")
                if (entry.keys.toSet() != ENTRY) malformed("the members of anchors[$i] are not exactly $ENTRY")
                val hex = (entry["spkiSha256"] as? JsonString)?.value
                if (hex == null || hex.length != HASH_HEX || !hex.all { it in '0'..'9' || it in 'a'..'f' }) {
                    malformed("the spkiSha256 of anchors[$i] is not 64 lowercase hex")
                }
                // Lowercase hex of equal length orders as its bytes do.
                if (hex <= previous) malformed("the spkiSha256 of anchors[$i] is not above the one before it")
                previous = hex
                val seconds = (entry["distrustAfter"] as? JsonInteger)?.toLongOrNull()
                if (seconds == null || seconds !in 1..MAX_SECONDS) {
                    malformed("the distrustAfter of anchors[$i] is not an integer from 1 to $MAX_SECONDS")
                }
                dates[hex.decodeHex()] = seconds * MILLIS
            }
            return dates
        }

        private fun malformed(
            message: String,
            cause: Throwable? = null,
        ): Nothing = throw DistrustMalformedException(message, cause)
    }
}
