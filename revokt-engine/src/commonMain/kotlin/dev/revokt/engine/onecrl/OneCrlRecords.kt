// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.onecrl

import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The `onecrl` collection's records read as Firefox reads them (onecrl.md §2 "The records"; Firefox at `cac25a6`,
 * `RemoteSecuritySettings.sys.mjs:207-229` and `cert_storage/src/lib.rs:388-395`, 999-1003).
 *
 * Each record must be an object with a string `id`, which §7.1's merge needs; anything else rejects the whole set
 * ([Read.Rejected], `SCHEMA_REJECTED`). Each record then gives at most one entry, by the first of two forms whose two
 * members are both non-empty strings: `issuerName` and `serialNumber`, else `subject` and `pubKeyHash`. Each member is
 * RFC 4648 §4 base64 with padding ([decode]). A record with neither form is skipped, and so is one whose chosen form has
 * a member that does not decode (no fall back to the other form) or whose `pubKeyHash` is not 32 bytes, which can never
 * equal a SHA-256. A skipped record is no error: it is counted ([Read.Entries.skipped]) for the caller's one `WARN` line
 * per generation. No other member is read: `enabled`, `details` and `schema` included.
 */
internal object OneCrlRecords {
    /** The length of a SHA-256, the only length a `pubKeyHash` can match. */
    const val SHA256_BYTES: Int = 32

    /** What [read] made of the records. */
    sealed interface Read {
        /** The records give [set]; [skipped] records gave no entry. */
        class Entries(
            val set: OneCrlSet,
            val skipped: Int,
        ) : Read {
            override fun toString(): String = "Entries($set, skipped=$skipped)"
        }

        /** A record is not an object with a string `id` ([detail] names it): `SCHEMA_REJECTED`. */
        class Rejected(
            val detail: String,
        ) : Read {
            override fun toString(): String = "Rejected($detail)"
        }
    }

    /** The entries of [records], the verified records of one `onecrl` changeset or generation, in any order. */
    fun read(records: List<JsonValue>): Read {
        val issuerSerial = HashMap<Pair<ByteString, ByteString>, MutableList<String>>()
        val subjectKey = HashMap<Pair<ByteString, ByteString>, MutableList<String>>()
        var skipped = 0
        for ((i, record) in records.withIndex()) {
            val obj = record as? JsonObject ?: return Read.Rejected("record $i is not an object")
            val id = (obj["id"] as? JsonString)?.value ?: return Read.Rejected("record $i has no string id")
            when (val entry = entry(obj)) {
                null -> skipped++
                is Entry.IssuerSerial -> issuerSerial.getOrPut(entry.issuer to entry.serial, ::ArrayList) += id
                is Entry.SubjectKey -> subjectKey.getOrPut(entry.subject to entry.keyHash, ::ArrayList) += id
            }
        }
        return Read.Entries(OneCrlSet(issuerSerial, subjectKey), skipped)
    }

    /** One record's entry: the bytes its chosen form decodes to. */
    private sealed interface Entry {
        class IssuerSerial(
            val issuer: ByteString,
            val serial: ByteString,
        ) : Entry

        class SubjectKey(
            val subject: ByteString,
            val keyHash: ByteString,
        ) : Entry
    }

    /**
     * [record]'s entry, or null when it gives none: the first form whose two members are non-empty strings is chosen,
     * and a member of it that does not decode, or a `pubKeyHash` that is not 32 bytes, skips the record.
     */
    private fun entry(record: JsonObject): Entry? {
        val issuer = nonEmpty(record, "issuerName")
        val serial = nonEmpty(record, "serialNumber")
        if (issuer != null && serial != null) {
            return Entry.IssuerSerial(decode(issuer) ?: return null, decode(serial) ?: return null)
        }
        val subject = nonEmpty(record, "subject") ?: return null
        val keyHash = nonEmpty(record, "pubKeyHash") ?: return null
        val hash = decode(keyHash)?.takeIf { it.size == SHA256_BYTES } ?: return null
        return Entry.SubjectKey(decode(subject) ?: return null, hash)
    }

    /** [record]'s [key] when it is a non-empty string, as JavaScript's truthiness reads a string member. */
    private fun nonEmpty(
        record: JsonObject,
        key: String,
    ): String? = (record[key] as? JsonString)?.value?.takeIf { it.isNotEmpty() }

    /**
     * [text] as RFC 4648 §4 base64 with padding, or null when it is not, as the `base64` crate's `BASE64_STANDARD`
     * decodes (0.22, which `cert_storage` uses): only the standard alphabet, a length that is a multiple of 4, padding
     * only at the end and exactly as long as the encoding needs (at most two `=`), and zero unused bits in the last
     * character, so each byte string has one spelling. No whitespace.
     */
    fun decode(text: String): ByteString? {
        if (text.isEmpty() || text.length % 4 != 0) return null
        val padding =
            when {
                text.endsWith("==") -> 2
                text.endsWith("=") -> 1
                else -> 0
            }
        val symbols = text.length - padding
        val out = ByteArray(symbols * 6 / 8)
        var bits = 0
        var count = 0
        var o = 0
        for (i in 0 until symbols) {
            val v = value(text[i])
            if (v < 0) return null
            bits = (bits shl 6) or v
            count += 6
            if (count >= 8) {
                count -= 8
                out[o++] = (bits shr count).toByte()
            }
            bits = bits and 0xFF
        }
        // Nonzero unused bits would be a second spelling of the same bytes.
        if (bits and ((1 shl count) - 1) != 0) return null
        return out.toByteString()
    }

    private fun value(c: Char): Int =
        when (c) {
            in 'A'..'Z' -> c - 'A'
            in 'a'..'z' -> c - 'a' + 26
            in '0'..'9' -> c - '0' + 52
            '+' -> 62
            '/' -> 63
            else -> -1
        }
}
