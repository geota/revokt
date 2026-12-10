// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.onecrl

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.RevoktLimits
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import java.util.Base64

/**
 * Spec §9.1 target "OneCRL records" (onecrl.md §2 "The records"): any bytes that parse as a JSON array go to
 * [OneCrlRecords.read], which rejects them exactly when an item is not an object with a string `id`, and otherwise
 * gives a set whose entries and skipped records add up to the items. Then the input is read as base64 text: whatever
 * [OneCrlRecords.decode] accepts is the one spelling `BASE64_STANDARD` writes of the bytes it gives, and the input's
 * own bytes, written so, decode back to themselves. With `JAZZER_FUZZ` unset JUnit replays
 * `OneCrlRecordsFuzzTestInputs/`; the nightly job runs it with `-max_len=4194305`, `RevoktLimits.MAX_JSON_BYTES` + 1,
 * the changeset's cap.
 */
class OneCrlRecordsFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val items =
                try {
                    (Json.parse(data, RevoktLimits.MAX_JSON_BYTES) as? JsonArray)?.items
                } catch (_: JsonParseException) {
                    null
                }
            if (items != null) {
                val wellFormed = items.all { it is JsonObject && it["id"] is JsonString }
                when (val read = OneCrlRecords.read(items)) {
                    is OneCrlRecords.Read.Rejected -> {
                        check(!wellFormed) { "rejected well-formed records: $read" }
                    }

                    is OneCrlRecords.Read.Entries -> {
                        check(wellFormed) { "read records that are not objects with string ids" }
                        check(read.set.size + read.skipped == items.size) { "$read over ${items.size} records" }
                    }
                }
            }
            val text = data.decodeToString()
            OneCrlRecords.decode(text)?.let { decoded ->
                check(Base64.getEncoder().encodeToString(decoded.toByteArray()) == text) { "a second spelling: $text" }
            }
            if (data.isNotEmpty()) {
                val written = Base64.getEncoder().encodeToString(data)
                check(OneCrlRecords.decode(written)?.toByteArray()?.contentEquals(data) == true) { written }
            }
        }
    }
}
