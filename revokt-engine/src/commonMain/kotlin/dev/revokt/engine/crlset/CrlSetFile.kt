// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonNull
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import dev.revokt.engine.walker.Cert
import okio.ByteString
import okio.ByteString.Companion.toByteString

/** A CRX archive, manifest or `crl-set` file that breaks a clause of crlset.md: `CRLSET_MALFORMED`. */
internal class CrlSetMalformedException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * A parsed `crl-set` file (crlset.md "The `crl-set` file") and its per-certificate hit function (crlset.md "A CRLSet hit
 * on one certificate"), the [PathEvidence] the L1/L2 layer consults for a loaded CRLSet generation.
 *
 * [blockedSpkis] holds `BlockedSPKIs` and `BlockedInterceptionSPKIs`, [knownInterceptionSpkis] `KnownInterceptionSPKIs`
 * and `BlockedInterceptionSPKIs` (Chromium adds the latter to both lists), [limitedSubjects] each subject hash's allowed
 * SPKI hashes. The known-interception list is parsed and kept but fires no rule (crlset.md "Not taken from Chrome").
 *
 * The serials stay in the file's own bytes: each parent keeps the offsets of its serials' length bytes, sorted by length
 * and then bytes, and a lookup is a binary search, so memory is the file and four bytes per serial (the full cohort
 * holds about 514,000). The instance is immutable and does no I/O, as the handshake path needs.
 */
internal class CrlSetFile private constructor(
    val sequence: Long,
    val notAfterSeconds: Long,
    val blockedSpkis: Set<ByteString>,
    val knownInterceptionSpkis: Set<ByteString>,
    val limitedSubjects: Map<ByteString, Set<ByteString>>,
    private val data: ByteArray,
    private val parents: Map<ByteString, IntArray>,
) : PathEvidence {
    /** The number of records, each a distinct parent. */
    val parentCount: Int get() = parents.size

    /** The number of serials over every record. */
    val serialCount: Int get() = parents.values.sumOf { it.size }

    /**
     * Whether [serial], a certificate's serial INTEGER content as encoded, is listed under the parent whose SPKI SHA-256
     * is [parentSpkiSha256], as Chromium's `CheckSerial` compares: a serial whose first byte has its high bit set is
     * never listed, and leading `00` bytes are removed down to one byte; then byte for byte.
     */
    fun isListed(
        parentSpkiSha256: ByteString,
        serial: ByteArray,
    ): Boolean {
        val offsets = parents[parentSpkiSha256] ?: return false
        if (serial.isNotEmpty() && serial[0] < 0) return false
        var start = 0
        while (start < serial.size - 1 && serial[start] == ZERO) start++
        var low = 0
        var high = offsets.size - 1
        while (low <= high) {
            val mid = (low + high) ushr 1
            val c = compare(offsets[mid], serial, start)
            when {
                c < 0 -> low = mid + 1
                c > 0 -> high = mid - 1
                else -> return true
            }
        }
        return false
    }

    /**
     * crlset.md's three clauses for `path[index]`, each record id at most once: `"BlockedSPKIs"` when its SPKI hash is
     * blocked, `"LimitedSubjects"` when its subject hash is limited to SPKIs that lack its own, and `"serials"` when it
     * is not the terminal (the path's last certificate) and its serial is listed under the next certificate's SPKI hash.
     */
    override fun hits(
        path: List<Cert>,
        index: Int,
    ): List<String?> {
        val cert = path[index]
        val out = ArrayList<String?>(3)
        if (cert.spkiHash in blockedSpkis) out += BLOCKED_SPKIS
        if (limitedSubjects.isNotEmpty()) {
            val allowed = limitedSubjects[cert.subjectRaw.toByteString().sha256()]
            if (allowed != null && cert.spkiHash !in allowed) out += LIMITED_SUBJECTS
        }
        if (index + 1 < path.size && isListed(path[index + 1].spkiHash, cert.serial)) out += SERIALS
        return out
    }

    override fun toString(): String = "CrlSetFile(Sequence $sequence, $parentCount parents, $serialCount serials)"

    /** The listed serial at [offset] (its length byte) against `serial[start, end)`: by length, then unsigned bytes. */
    private fun compare(
        offset: Int,
        serial: ByteArray,
        start: Int,
    ): Int = compareSerials(data, offset, serial, start)

    companion object {
        const val BLOCKED_SPKIS: String = "BlockedSPKIs"
        const val LIMITED_SUBJECTS: String = "LimitedSubjects"
        const val SERIALS: String = "serials"

        /** Chromium's bound on one record's serials (`ReadCRL`, 32 × 1024 × 1024). */
        const val MAX_SERIALS_PER_RECORD: Long = 1L shl 25

        /** `Sequence`'s bound, 2^31 − 1 (Chromium casts a negative `int` to `uint32`). */
        const val MAX_SEQUENCE: Long = Int.MAX_VALUE.toLong()

        /** `NotAfter`'s bound, 2^53 − 1 seconds (the largest integer a double holds exactly). */
        const val MAX_NOT_AFTER: Long = (1L shl 53) - 1

        private const val ZERO: Byte = 0
        private const val HASH_BYTES = 32
        private const val BASE64_HASH_CHARS = 44

        /** The `crl-set` file [bytes], or [CrlSetMalformedException] at the first clause it breaks. */
        fun parse(bytes: ByteArray): CrlSetFile {
            if (bytes.size < 2) malformed("${bytes.size} bytes holds no header length")
            val headerLength = (bytes[0].toInt() and 0xFF) or ((bytes[1].toInt() and 0xFF) shl 8)
            if (bytes.size - 2 < headerLength) malformed("a $headerLength-byte header past the file's end")
            val header =
                try {
                    Json.parse(bytes.copyOfRange(2, 2 + headerLength))
                } catch (e: JsonParseException) {
                    throw CrlSetMalformedException("the header is not JSON: ${e.message}", e)
                } as? JsonObject ?: malformed("the header is not a JSON object")
            if (header["ContentType"] != JsonString("CRLSet")) malformed("ContentType is not \"CRLSet\"")
            if (integer(header, "Version", 0) != 0L) malformed("Version is not 0")
            val sequence = integer(header, "Sequence", MAX_SEQUENCE)
            val notAfter = integer(header, "NotAfter", MAX_NOT_AFTER)
            val blocked = hashList(header, "BlockedSPKIs")
            val known = hashList(header, "KnownInterceptionSPKIs")
            val blockedInterception = hashList(header, "BlockedInterceptionSPKIs")
            val limited = limitedSubjects(header)
            val parents = records(bytes, 2 + headerLength)
            return CrlSetFile(
                sequence,
                notAfter,
                blocked + blockedInterception,
                known + blockedInterception,
                limited,
                bytes,
                parents,
            )
        }

        /** [key] of [header]: present, an integer from 0 to [max]. */
        private fun integer(
            header: JsonObject,
            key: String,
            max: Long,
        ): Long {
            val value = (header[key] as? JsonInteger)?.takeIf { !it.negative }?.toLongOrNull()
            if (value == null || value > max) malformed("$key is not an integer from 0 to $max")
            return value
        }

        /** [key] of [header]: absent, `null` or an array of hashes (empty for the first two). */
        private fun hashList(
            header: JsonObject,
            key: String,
        ): Set<ByteString> =
            when (val value = header[key]) {
                null, JsonNull -> emptySet()
                else -> hashes(value, key)
            }

        /** An array of hashes, [what] naming it for the message. */
        private fun hashes(
            value: JsonValue,
            what: String,
        ): Set<ByteString> {
            val array = value as? JsonArray ?: malformed("$what is not an array")
            val out = LinkedHashSet<ByteString>(array.size)
            for (item in array.items) out += hash((item as? JsonString)?.value, what)
            return out
        }

        /** `LimitedSubjects`: absent, `null` or an object of subject hash to an array of SPKI hashes. */
        private fun limitedSubjects(header: JsonObject): Map<ByteString, Set<ByteString>> {
            val value = header["LimitedSubjects"]
            if (value == null || value == JsonNull) return emptyMap()
            val obj = value as? JsonObject ?: malformed("LimitedSubjects is not an object")
            val out = LinkedHashMap<ByteString, Set<ByteString>>(obj.size)
            for (i in 0 until obj.size) {
                val subject = hash(obj.keyAt(i), "a LimitedSubjects key")
                out[subject] = hashes(obj.valueAt(i), "LimitedSubjects' value")
            }
            return out
        }

        /**
         * [text] as a SHA-256: RFC 4648 base64 with padding of exactly 32 bytes, so 43 characters of the standard
         * alphabet and one `=`. The unused low bits of the last character must be zero (RFC 4648 §3.5 lets a decoder
         * refuse them), so one hash has one spelling and two keys never alias.
         */
        private fun hash(
            text: String?,
            what: String,
        ): ByteString {
            val bad = { malformed("$what holds a value that is not the padded base64 of 32 bytes") }
            if (text == null || text.length != BASE64_HASH_CHARS || text[BASE64_HASH_CHARS - 1] != '=') bad()
            val out = ByteArray(HASH_BYTES)
            var bits = 0
            var count = 0
            var o = 0
            for (i in 0 until BASE64_HASH_CHARS - 1) {
                val v = base64(text[i])
                if (v < 0) bad()
                bits = (bits shl 6) or v
                count += 6
                if (count >= 8) {
                    count -= 8
                    out[o++] = (bits shr count).toByte()
                }
            }
            if (bits and ((1 shl count) - 1) != 0) bad()
            return out.toByteString()
        }

        private fun base64(c: Char): Int =
            when (c) {
                in 'A'..'Z' -> c - 'A'
                in 'a'..'z' -> c - 'a' + 26
                in '0'..'9' -> c - '0' + 52
                '+' -> 62
                '/' -> 63
                else -> -1
            }

        /**
         * The records of [bytes] from [start] to the end: a 32-byte parent, a little-endian `uint32` count of at most
         * [MAX_SERIALS_PER_RECORD], and that many serials, each a length byte and its bytes. Each parent's serial
         * offsets, sorted; a record that does not fit, or a parent given twice, is malformed.
         */
        private fun records(
            bytes: ByteArray,
            start: Int,
        ): Map<ByteString, IntArray> {
            val out = HashMap<ByteString, IntArray>()
            var pos = start
            while (pos < bytes.size) {
                if (bytes.size - pos < HASH_BYTES + 4) malformed("a record cut inside its parent or count at $pos")
                val parent = bytes.toByteString(pos, HASH_BYTES)
                pos += HASH_BYTES
                val count =
                    (bytes[pos].toLong() and 0xFF) or ((bytes[pos + 1].toLong() and 0xFF) shl 8) or
                        ((bytes[pos + 2].toLong() and 0xFF) shl 16) or ((bytes[pos + 3].toLong() and 0xFF) shl 24)
                pos += 4
                if (count > MAX_SERIALS_PER_RECORD) malformed("a record of $count serials")
                // Each serial takes at least its length byte, so a count past the bytes left cannot fit.
                if (count > bytes.size - pos) malformed("a record of $count serials cut by the file's end")
                val offsets = IntArray(count.toInt())
                for (i in offsets.indices) {
                    if (pos == bytes.size) malformed("a record cut before serial $i")
                    val length = bytes[pos].toInt() and 0xFF
                    if (bytes.size - pos - 1 < length) malformed("a record cut inside serial $i")
                    offsets[i] = pos
                    pos += 1 + length
                }
                if (out.put(parent, sort(bytes, offsets)) != null) malformed("the parent ${parent.hex()} appears twice")
            }
            return out
        }

        /** [offsets] sorted by the serials they point at ([compareSerials]). */
        private fun sort(
            bytes: ByteArray,
            offsets: IntArray,
        ): IntArray {
            val boxed = offsets.toTypedArray()
            boxed.sortWith { a, b -> compareSerials(bytes, a, bytes, b + 1, bytes[b].toInt() and 0xFF) }
            return boxed.toIntArray()
        }

        /** The serial at [offset] of [data] (its length byte) against `serial[start, end)`: by length, then unsigned bytes. */
        private fun compareSerials(
            data: ByteArray,
            offset: Int,
            serial: ByteArray,
            start: Int,
            length: Int = serial.size - start,
        ): Int {
            val listed = data[offset].toInt() and 0xFF
            if (listed != length) return listed.compareTo(length)
            for (i in 0 until length) {
                val a = data[offset + 1 + i].toInt() and 0xFF
                val b = serial[start + i].toInt() and 0xFF
                if (a != b) return a.compareTo(b)
            }
            return 0
        }

        private fun malformed(message: String): Nothing = throw CrlSetMalformedException(message)
    }
}
