// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.RevoktLimits
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import dev.revokt.engine.parse.DerTime
import dev.revokt.engine.walker.PathMatchCertificate
import okio.ByteString
import okio.ByteString.Companion.decodeHex

/** A bundled file that is not the one onecrl.md §3 describes; [message] names the clause it breaks, never its contents. */
internal open class BundledMalformedException(
    override val message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/** A `/revokt/denylist.json` that is not the file onecrl.md §3 describes: the loader ignores it (`SEED_UNREADABLE`). */
internal class DenylistMalformedException(
    message: String,
    cause: Throwable? = null,
) : BundledMalformedException(message, cause)

/**
 * The bundled SPKI denylist (onecrl.md §3 "The artifact", "Loading") and its per-certificate hit function ("A denylist
 * hit"), the [PathEvidence] the L1/L2 layer consults for the `DENYLIST` generation.
 *
 * [date] is the file's `date`, `YYYY.MM.DD`, the generation's id; [dateMillis] that date at 00:00 UTC, its
 * `sourceTimestampMillis`. [spkiSha256] holds every entry, each the SHA-256 of a SubjectPublicKeyInfo TLV. The file's
 * `inputs` are not read (onecrl.md §3: they are for rebuilding the file, not for loading it). The instance is immutable
 * and does no I/O, as the handshake path needs.
 */
internal class DenylistFile private constructor(
    val date: String,
    val dateMillis: Long,
    val spkiSha256: Set<ByteString>,
) : PathEvidence {
    /** Whether [spkiSha256Value], the SHA-256 of a certificate's SPKI TLV, is listed. */
    operator fun contains(spkiSha256Value: ByteString): Boolean = spkiSha256Value in spkiSha256

    /**
     * onecrl.md §3 "A denylist hit": `path[index]` hits when `SHA-256(rawSpki)` is listed. The denylist has no record
     * ids, so a hit is one null.
     */
    override fun hits(
        path: List<PathMatchCertificate?>,
        index: Int,
    ): List<String?> = if (requireNotNull(path[index]).spkiHash in spkiSha256) HIT else emptyList()

    override fun toString(): String = "DenylistFile(date=$date, entries=${spkiSha256.size})"

    companion object {
        /** The only `denylistFormat` this reader loads. */
        const val FORMAT: Int = 1

        /** The file's members (onecrl.md §3 "The artifact"); a file with any other member is not that file (B162). */
        private val MEMBERS = setOf("denylistFormat", "date", "inputs", "spkiSha256")

        private const val HASH_HEX = 64

        private val HIT: List<String?> = listOf(null)

        /**
         * [bytes] as a denylist, or [DenylistMalformedException] naming the first clause it breaks (never the file's
         * contents): over [maxBytes], not JSON under spec §7.1's parser, not an object of exactly the four members, a
         * `denylistFormat` other than the integer 1, a `date` that is not a calendar `YYYY.MM.DD`, or a `spkiSha256` that
         * is not an array of 64-character lowercase hex strings in strictly ascending order.
         */
        fun parse(
            bytes: ByteArray,
            maxBytes: Long = RevoktLimits.MAX_JSON_BYTES,
        ): DenylistFile {
            if (bytes.size > maxBytes) malformed("the file is over MAX_JSON_BYTES")
            val root =
                try {
                    Json.parse(bytes, maxBytes)
                } catch (e: JsonParseException) {
                    malformed("the file is not JSON: ${e.message}", e)
                }
            if (root !is JsonObject) malformed("the file is not a JSON object")
            if (root.keys.toSet() != MEMBERS) malformed("the file's members are not exactly $MEMBERS")
            val format = root["denylistFormat"]
            if (format !is JsonInteger || format.toLongOrNull() != FORMAT.toLong()) {
                malformed("denylistFormat is not $FORMAT")
            }
            val date = (root["date"] as? JsonString)?.value ?: malformed("date is not a string")
            val dateMillis = calendarDateMillis(date) ?: malformed("date is not a YYYY.MM.DD date")
            return DenylistFile(date, dateMillis, entries(root["spkiSha256"]))
        }

        /** `spkiSha256`: an array of 64-character lowercase hex strings, strictly ascending. */
        private fun entries(value: JsonValue?): Set<ByteString> {
            val entries = value as? JsonArray ?: malformed("spkiSha256 is not an array")
            val hashes = LinkedHashSet<ByteString>(entries.size * 2)
            var previous: String? = null
            for (i in 0 until entries.size) {
                val hex = (entries[i] as? JsonString)?.value
                if (hex == null || !isLowerHash(hex)) malformed("spkiSha256[$i] is not 64 lowercase hex")
                // Lowercase hex of equal length orders as its bytes do.
                if (previous != null && hex <= previous) malformed("spkiSha256[$i] is not above the entry before it")
                previous = hex
                hashes += hex.decodeHex()
            }
            return hashes
        }

        private fun malformed(
            message: String,
            cause: Throwable? = null,
        ): Nothing = throw DenylistMalformedException(message, cause)

        private fun isLowerHash(s: String): Boolean = s.length == HASH_HEX && s.all { it in '0'..'9' || it in 'a'..'f' }

        /** `YYYY.MM.DD` of a proleptic Gregorian calendar date as epoch milliseconds at 00:00 UTC; null otherwise. */
        internal fun calendarDateMillis(s: String): Long? {
            if (s.length != DATE_LENGTH || s[YEAR_END] != '.' || s[MONTH_END] != '.') return null
            val year = digits(s, 0, YEAR_END) ?: return null
            val month = digits(s, YEAR_END + 1, MONTH_END) ?: return null
            val day = digits(s, MONTH_END + 1, DATE_LENGTH) ?: return null
            if (month !in 1..MONTHS || day !in 1..daysIn(year, month)) return null
            return DerTime.daysFromCivil(year.toLong(), month, day) * MILLIS_PER_DAY
        }

        private const val DATE_LENGTH = 10
        private const val YEAR_END = 4
        private const val MONTH_END = 7
        private const val MONTHS = 12
        private const val MILLIS_PER_DAY = 86_400_000L

        private fun digits(
            s: String,
            from: Int,
            to: Int,
        ): Int? {
            var v = 0
            for (i in from until to) {
                val c = s[i]
                if (c !in '0'..'9') return null
                v = v * 10 + (c - '0')
            }
            return v
        }

        private fun daysIn(
            year: Int,
            month: Int,
        ): Int =
            when (month) {
                2 -> if (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)) 29 else 28
                4, 6, 9, 11 -> 30
                else -> 31
            }
    }
}
