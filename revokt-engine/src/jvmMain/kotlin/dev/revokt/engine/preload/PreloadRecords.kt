// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import dev.revokt.engine.fetch.countOf
import dev.revokt.engine.fetch.stringOf
import dev.revokt.engine.json.JsonObject
import okio.ByteString
import okio.ByteString.Companion.decodeHex

/**
 * One schema-checked `intermediates` record (spec §7.4 "Records"): its `id`, which names its entry in the bundle, and
 * its signed `attachment`: the SHA-256 its blob is stored under, its size and its `location` relative to the attachment
 * base.
 */
internal class PreloadRecord(
    val id: String,
    val sha256: ByteString,
    val size: Long,
    val location: String,
) {
    override fun toString(): String = "PreloadRecord($id, ${sha256.hex()}, $size bytes, $location)"
}

/**
 * The intermediates collection schema (spec §7.4 "Records"), checked over every record of a verified changeset before
 * any state change, and by Load's step 2 over a stored generation's: `id` is a string, `derHash` is a string, and
 * `attachment` is an object whose `hash` is 64 lowercase hex digits, whose `size` is an integer of at least 0 and whose
 * `location` is a string. Nothing else is read: not `derHash`'s value, `attachment.filename`, `attachment.mimetype`, or
 * the older records' `subject`, `subjectDN`, `pubKeyHash`, `crlite_enrolled` and `whitelist`. A CRLite record has no
 * `derHash` and a OneCRL record no `attachment`, so either fails it, and a changeset served on the wrong collection's
 * URL advances nothing.
 */
internal object PreloadSchema {
    private const val SHA256_HEX = 64

    /** What [check] made of one record set. */
    sealed interface Check {
        /** Every record passed: [records], in the order given. */
        class Passed(
            val records: List<PreloadRecord>,
        ) : Check

        /**
         * The record at [index] fails the schema (`SCHEMA_REJECTED`), or with [index] null the set holds more records
         * than the cap (`TOO_MANY_RECORDS`).
         */
        class Rejected(
            val index: Int?,
            val detail: String,
        ) : Check
    }

    /** Checks [records] whole, then the cap: more than [maxRecords] is a rejection, before any body is fetched. */
    fun check(
        records: List<JsonObject>,
        maxRecords: Int,
    ): Check {
        val read = ArrayList<PreloadRecord>(minOf(records.size, maxRecords))
        for ((i, json) in records.withIndex()) {
            val what = problem(json)
            if (what != null) return Check.Rejected(i, "record $i (${stringOf(json["id"]) ?: "no id"}): $what")
            read += record(json)
        }
        if (read.size > maxRecords) return Check.Rejected(null, "${read.size} records, cap $maxRecords")
        return Check.Passed(read)
    }

    /** What is wrong with [json] under the schema, or null when it passes. */
    private fun problem(json: JsonObject): String? {
        val a = json["attachment"] as? JsonObject
        return when {
            stringOf(json["id"]) == null -> "id is not a string"
            stringOf(json["derHash"]) == null -> "derHash is not a string"
            a == null -> "attachment is not an object"
            stringOf(a["hash"])?.let(::isSha256Hex) != true -> "attachment.hash is not 64 lowercase hex digits"
            countOf(a["size"]) == null -> "attachment.size is not an integer ≥ 0"
            stringOf(a["location"]) == null -> "attachment.location is not a string"
            else -> null
        }
    }

    /** [json], which passed [problem], as a record. */
    private fun record(json: JsonObject): PreloadRecord {
        val a = json["attachment"] as JsonObject
        return PreloadRecord(
            id = checkNotNull(stringOf(json["id"])),
            sha256 = checkNotNull(stringOf(a["hash"])).decodeHex(),
            size = checkNotNull(countOf(a["size"])),
            location = checkNotNull(stringOf(a["location"])),
        )
    }

    private fun isSha256Hex(hash: String): Boolean =
        hash.length == SHA256_HEX && hash.all { it in '0'..'9' || it in 'a'..'f' }
}
