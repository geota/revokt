// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.json

import dev.revokt.engine.parse.producer.ExternalCorpus
import okio.ByteString.Companion.toByteString
import java.io.File
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Spec §9 "canonical JSON against `canonical_json`" (#92): revokt's parser and canonical serialiser against the
 * goldens `canonical_json` 0.7.0 recorded (native/revokt-oracle/record-canonical-json.sh), byte for byte. Where the
 * oracle accepts, revokt produces the same bytes; where it rejects, revokt rejects. The comparison and its three
 * declared differences (a duplicated key, a non-integer number canonical_json accepts, and one both refuse as out of
 * range) are [CanonicalJsonDifferential]'s, which #100's fuzz target makes in process on every fuzz input.
 */
class CanonicalJsonOracleTest {
    private fun resource(name: String): ByteArray =
        checkNotNull(
            javaClass.getResourceAsStream("/dev/revokt/engine/json/$name"),
        ) { "missing $name" }.use { it.readBytes() }

    private fun rows(name: String): List<List<String>> =
        resource(name)
            .decodeToString()
            .lines()
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { it.split("\t") }

    private val b64 = Base64.getDecoder()

    private class Golden(
        val name: String,
        val input: ByteArray,
        val canonical: ByteArray?,
        /** The oracle's error text, for a row it rejected. */
        val error: String?,
    )

    private val goldens =
        rows("canonical-json.tsv").map { f ->
            check(f.size == 4 && (f[2] == "OK" || f[2] == "ERR")) { "bad golden row ${f.firstOrNull()}" }
            Golden(f[0], b64.decode(f[1]), if (f[2] == "OK") b64.decode(f[3]) else null, f[3].takeIf { f[2] == "ERR" })
        }

    @Test
    fun `revokt agrees with canonical_json on every recorded input`() {
        val agreements =
            goldens.groupBy(
                { g ->
                    try {
                        CanonicalJsonDifferential.compare(
                            g.input,
                            CanonicalJsonDifferential.OracleAnswer(g.canonical, g.error),
                        )
                    } catch (e: CanonicalJsonDifferential.Difference) {
                        throw AssertionError("${g.name}: ${e.message}", e)
                    }
                },
                { it.name },
            )
        val declared = agreements[CanonicalJsonDifferential.Agreement.DUPLICATE_KEY].orEmpty()
        val refused = agreements[CanonicalJsonDifferential.Agreement.NON_INTEGER].orEmpty()
        val outOfRange = agreements[CanonicalJsonDifferential.Agreement.NON_INTEGER_OUT_OF_RANGE].orEmpty()
        assertEquals(listOf("duplicate-same", "duplicate-escaped", "duplicate-nested", "duplicate-surrogate"), declared)
        assertTrue(refused.count { it.startsWith("number-") } > 3000, "the generated non-integer numbers are refused")
        assertEquals(60, outOfRange.size, "$outOfRange")
        assertTrue(
            listOf("reject-overflow", "reject-neg-overflow", "reject-overflow-huge-exp").all { it in outOfRange },
        )
        assertTrue(goldens.count { it.name.startsWith("number-") } > 4000)
    }

    @Test
    fun `the goldens were recorded from the committed inputs`() {
        val curated =
            rows("canonical-json-inputs.tsv").map { (name, form, data) ->
                name to if (form == "text") data.encodeToByteArray() else b64.decode(data)
            }
        val recorded = goldens.associateBy { it.name }
        for ((name, input) in curated) {
            assertContentEquals(input, recorded[name]?.input, "$name changed since canonical-json.tsv was recorded")
        }
        assertEquals(goldens.size, recorded.size, "a name is recorded twice")
    }

    /**
     * The payload Remote Settings signs (spec §7.1), without its `Content-Signature:\0` prefix: the changeset's
     * records without tombstones, sorted by id, under `data`, and its `timestamp` as a string under `last_modified`.
     */
    private fun payload(changeset: JsonObject): JsonObject {
        val changes = (changeset["changes"] as JsonArray).items.map { it as JsonObject }
        val data =
            changes
                .filter { it["deleted"] != JsonBoolean.TRUE }
                .sortedWith { a, b -> JsonObject.compareCodePoints(id(a), id(b)) }
        val timestamp = checkNotNull((changeset["timestamp"] as JsonInteger).toLongOrNull())
        return JsonObject.of("data" to JsonArray(data), "last_modified" to JsonString(timestamp.toString()))
    }

    private fun id(record: JsonObject): String = (record["id"] as JsonString).value

    private fun checkChangeset(
        file: String,
        bytes: ByteArray,
        refused: Boolean = false,
    ) {
        val recorded = rows("remote-settings.tsv").filter { it[0] == file }
        assertEquals(listOf("document", "payload"), recorded.map { it[2] }, file)
        assertEquals(recorded[0][1], bytes.toByteString().sha256().hex(), "$file changed since it was recorded")
        val tree = Json.parse(bytes) as JsonObject
        for ((form, value) in listOf("document" to tree, "payload" to payload(tree))) {
            if (refused) {
                assertFailsWith<NonIntegerNumberException>("$file $form") { CanonicalJson.write(value) }
                continue
            }
            val canonical = CanonicalJson.write(value)
            val row = recorded.single { it[2] == form }
            assertEquals(
                row[3] to row[4].toInt(),
                canonical.toByteString().sha256().hex() to canonical.size,
                "$file $form",
            )
        }
    }

    @Test
    fun `the synthetic CRLite changeset's document and payload hold non-integer numbers, which revokt refuses`() {
        checkChangeset("crlite-changeset.json", resource("crlite-changeset.json"), refused = true)
    }

    @Test
    fun `the recorded Remote Settings changeset of the large corpus is canonical_json's`() {
        val dir = ExternalCorpus.dir ?: return println("canonical JSON: no large corpus on this run (-Prevokt.corpus)")
        val file = "issuer/mozilla-intermediates/changeset.json"
        checkChangeset(file, File(dir, file).readBytes())
    }

    /**
     * Mozilla's own signature over the corpus changeset verifies against `Content-Signature:\0` plus revokt's canonical
     * payload (spec §7.1): the bytes revokt builds are the bytes Mozilla signed. It proves the bytes, not the chain:
     * the key is `metadata.signature.public_key`, which is unsigned metadata, not a key from the validated x5u chain.
     */
    @Test
    fun `Mozilla's signature over the corpus changeset verifies over revokt's payload`() {
        val dir =
            ExternalCorpus.dir ?: return println("content signature: no large corpus on this run (-Prevokt.corpus)")
        val tree = Json.parse(File(dir, "issuer/mozilla-intermediates/changeset.json").readBytes()) as JsonObject
        val signature = (tree["metadata"] as JsonObject)["signature"] as JsonObject
        val key =
            KeyFactory
                .getInstance("EC")
                .generatePublic(
                    X509EncodedKeySpec(Base64.getDecoder().decode((signature["public_key"] as JsonString).value)),
                )
        val verifier = Signature.getInstance("SHA384withECDSAinP1363Format")
        verifier.initVerify(key)
        verifier.update("Content-Signature:\u0000".encodeToByteArray() + CanonicalJson.write(payload(tree)))
        assertTrue(verifier.verify(Base64.getUrlDecoder().decode((signature["signature"] as JsonString).value)))
    }
}
