// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import dev.revokt.KeyAlgorithm
import dev.revokt.engine.json.JsonBoolean
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.engine.parse.KeyAlgorithmReader
import dev.revokt.engine.parse.StrictDer
import okio.ByteString
import okio.ByteString.Companion.decodeHex

/**
 * The `ct-logs` collection's records (ct-logs.md "Records"), read whole or not at all: one record that breaks a rule, a
 * `logID` that appears twice, or no record rejects the set (`SCHEMA_REJECTED`). Fields read: `id`, `key`, `logID`, `operator`,
 * `admissible`, `crlite_enrolled` and `tiled`, of which only `tiled` may be absent (`false`: Mozilla's schema does not
 * require it).
 */
internal object CtLogRecords {
    /**
     * An uncompressed P-256 SubjectPublicKeyInfo up to its point's coordinates: `id-ecPublicKey` with `prime256v1`, then
     * the BIT STRING's header, its unused-bits octet and the `04` of an uncompressed point.
     */
    private val P256_PREFIX = "3059301306072a8648ce3d020106082a8648ce3d03010703420004".decodeHex()

    /** What [read] made of the records. */
    sealed interface Read {
        class Logs(
            val list: CtLogList,
        ) : Read {
            override fun toString(): String = "Logs($list)"
        }

        /** The records are refused; [detail] names the record and the rule. */
        class Rejected(
            val detail: String,
        ) : Read {
            override fun toString(): String = "Rejected($detail)"
        }
    }

    private class Refused(
        val detail: String,
    ) : Exception(detail)

    /** The logs that count of [records], the verified records of one `ct-logs` changeset or generation, in any order. */
    fun read(records: List<JsonObject>): Read {
        if (records.isEmpty()) return Read.Rejected("no records")
        val seen = HashSet<ByteString>()
        val logs = LinkedHashMap<ByteString, CtLog>()
        for ((i, record) in records.withIndex()) {
            try {
                // As in OneCRL: only a record left out of the signed payload, a tombstone, can have none (§7.1).
                string(record, "id")
                val spki = base64(record, "key")
                val id = base64(record, "logID")
                val p256 = p256(spki)
                if (id != spki.sha256()) throw Refused("logID is not the SHA-256 of key")
                if (!seen.add(id)) throw Refused("logID appears twice")
                val log = CtLog(spki, string(record, "operator"), tiled(record), p256)
                val admissible = boolean(record, "admissible")
                val enrolled = boolean(record, "crlite_enrolled")
                if (admissible && enrolled) logs[id] = log
            } catch (e: Refused) {
                return Read.Rejected("record $i: ${e.detail}")
            }
        }
        return Read.Logs(CtLogList(logs))
    }

    /** Whether [spki] is a P-256 key in its 91-byte form; [Refused] for bytes that are no key, or P-256 in another form. */
    private fun p256(spki: ByteString): Boolean {
        val der = spki.toByteArray()
        val algorithm = KeyAlgorithmReader.read(der)
        if (algorithm == null || StrictDer.encodingViolation(der) != null) {
            throw Refused("key is not one SubjectPublicKeyInfo in strict DER")
        }
        if (algorithm != KeyAlgorithm.EC_P256) return false
        // The prefix holds both lengths and the DER check allows no byte after them, so a key it starts is 91 bytes.
        if (!spki.startsWith(P256_PREFIX)) {
            throw Refused("key names P-256 and is not its 91-byte uncompressed form")
        }
        return true
    }

    private fun string(
        record: JsonObject,
        name: String,
    ): String = (record[name] as? JsonString)?.value ?: throw Refused("$name is not a string")

    /** [name] as standard base64 with padding, each byte string in its one spelling ([OneCrlRecords.decode]). */
    private fun base64(
        record: JsonObject,
        name: String,
    ): ByteString = OneCrlRecords.decode(string(record, name)) ?: throw Refused("$name is not base64")

    private fun boolean(
        record: JsonObject,
        name: String,
    ): Boolean = (record[name] as? JsonBoolean)?.value ?: throw Refused("$name is not a boolean")

    private fun tiled(record: JsonObject): Boolean = record["tiled"] != null && boolean(record, "tiled")
}
