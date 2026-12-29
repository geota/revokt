// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.RevoktLimits
import dev.revokt.engine.ct.CtLogFixtures.b64
import dev.revokt.engine.ct.CtLogFixtures.json
import dev.revokt.engine.ct.CtLogFixtures.members
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonBoolean
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.InvalidKeySpecException
import java.security.spec.X509EncodedKeySpec

/**
 * Spec §9.1 target "log list" (ct-logs.md "Records"): the input as a JSON array of records, then as the bytes of one
 * log's key whose record is otherwise right, both through [CtLogRecords.read]. A list it gives holds only logs that
 * count, each under the hash of its key, and one marked P-256 is a P-256 key to the JDK too, unless its point is off the curve.
 * With `JAZZER_FUZZ` unset JUnit replays `CtLogRecordsFuzzTestInputs/`; the nightly job runs it with
 * `-max_len=4194305`, `RevoktLimits.MAX_JSON_BYTES` + 1, the changeset's cap.
 */
class CtLogRecordsFuzzTest {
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
            if (items != null) check(items.filterIsInstance<JsonObject>())
            if (data.size <= MAX_KEY) {
                check(listOf(Json.parse(json("a", members(data)).encodeToByteArray()) as JsonObject))
            }
        }

        private fun check(records: List<JsonObject>) {
            val list = (CtLogRecords.read(records) as? CtLogRecords.Read.Logs)?.list ?: return
            val counting =
                records.count {
                    it["admissible"] == JsonBoolean.TRUE && it["crlite_enrolled"] == JsonBoolean.TRUE
                }
            check(records.isNotEmpty() && list.logs.size == counting) { "${list.logs.size} logs of $counting" }
            val keys = records.mapTo(HashSet()) { (it["key"] as JsonString).value }
            for ((id, log) in list.logs) {
                check(log.spki.sha256() == id) { "a log under another id" }
                check(b64(log.spki.toByteArray()) in keys) { "a new key" }
                if (log.p256) checkP256(log.spki.toByteArray())
            }
        }

        private fun checkP256(spki: ByteArray) {
            check(spki.size == P256_SPKI) { "a P-256 key of ${spki.size} bytes" }
            val key =
                try {
                    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
                } catch (_: InvalidKeySpecException) {
                    return // The point is off the curve.
                }
            check((key as ECPublicKey).params.order.bitLength() == P256_BITS) { "not P-256" }
        }

        private const val MAX_KEY = 1 shl 16
        private const val P256_SPKI = 91
        private const val P256_BITS = 256
    }
}
