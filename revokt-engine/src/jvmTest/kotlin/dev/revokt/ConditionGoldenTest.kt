// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.parse.KeyAlgorithmReader
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/**
 * Spec §4.1 "The compiled form": a condition an app holds keeps its answers in every later release. `golden.txt` has the
 * JSON each release wrote, and its answer for the fixed [KEYS]. A release adds lines and changes none.
 */
class ConditionGoldenTest {
    private class Case(
        val json: String,
        val answers: Map<String, String>,
    )

    private val cases: List<Case> =
        assertNotNull(javaClass.getResource("/dev/revokt/condition/golden.txt"))
            .readText()
            .trim()
            .split("\n\n")
            .map { it.lines().filterNot { line -> line.startsWith("#") } }
            .filter { it.isNotEmpty() }
            .map { lines ->
                Case(lines[0], lines.drop(1).associate { it.substringBefore(' ') to it.substringAfter(' ') })
            }

    /** The answers for one key: as the leaf, then as an issuer, each under a shipped, an added and an unknown root. The
     * keys have no RSA modulus, the leaf is [LEAF] and a known root's key is [ROOT], and the host is [HOST]. */
    private fun answers(
        condition: DistrustCondition,
        spki: ByteArray,
    ): String {
        val key = assertNotNull(KeyAlgorithmReader.read(spki))
        val hash = spki.toByteString().sha256()
        return listOf(false, true).joinToString(" ") { isIssuer ->
            listOf(true, false, null).joinToString("") {
                val root = RootFacts(it, ROOT.takeIf { _ -> it != null })
                if (condition.distrusts(KeyFacts(key, hash) { null }, isIssuer, LEAF, root, HOST) ==
                    Answer.NONE
                ) {
                    "-"
                } else {
                    "x"
                }
            }
        }
    }

    @Test
    fun `the JSON of every release loads, is written back the same, and gives the same answers`() {
        assertEquals(9, cases.size)
        for (case in cases) {
            val condition = DistrustCondition.parse(case.json)
            assertEquals(case.json, condition.toJson())
            assertEquals(case.answers, KEYS.mapValues { (_, spki) -> answers(condition, spki) }, case.json)
        }
    }

    @Test
    fun `a name a newer facts version gives a key leaves facts 1's answer for it, and is refused in facts 1`() {
        // Test-only: what a facts version 2 could name. Under version 1 the one is EC_OTHER and the other UNKNOWN.
        val newer = mapOf("brainpoolP256r1" to KeyAlgorithm.EC_OTHER, "ML-DSA-next" to KeyAlgorithm.UNKNOWN)
        for ((key, facts1) in newer) {
            assertEquals(facts1, KeyAlgorithmReader.read(KEYS.getValue(key)), key)
            for (facts in 1..2) {
                val json =
                    """{"conditionFormat":1,"facts":$facts,"expression":"e",""" +
                        """"axes":{"cert.key":[["$key"]]},"distrusts":"8"}"""
                assertFailsWith<IllegalArgumentException>("$key, facts $facts") { DistrustCondition.parse(json) }
            }
        }
    }

    private companion object {
        const val EC = "1.2.840.10045.2.1"

        /** Valid from 2027-01-01T00:00:00Z for 200 days and a second, as RFC 5280 counts. */
        val LEAF = LeafFacts(1_798_761_600_000, 1_798_761_600_000 + 17_280_000_000)
        const val HOST = "api.example.com"
        val ROOT = "0a".repeat(32).decodeHex()

        fun spki(
            oid: String,
            parameters: ByteArray = ByteArray(0),
        ): ByteArray = TestDer.seq(TestDer.seq(TestDer.oid(oid), parameters), TestDer.bytes(0x03, 0x02, 0x00, 0x04))

        /** The names are the file's. */
        val KEYS: Map<String, ByteArray> =
            linkedMapOf(
                "RSA" to spki("1.2.840.113549.1.1.1", TestDer.bytes(0x05, 0x00)),
                "P-256" to spki(EC, TestDer.oid("1.2.840.10045.3.1.7")),
                "P-384" to spki(EC, TestDer.oid("1.3.132.0.34")),
                "P-521" to spki(EC, TestDer.oid("1.3.132.0.35")),
                "brainpoolP256r1" to spki(EC, TestDer.oid("1.3.36.3.3.2.8.1.1.7")),
                "EC-no-curve" to spki(EC),
                "Ed25519" to spki("1.3.101.112"),
                "Ed448" to spki("1.3.101.113"),
                "ML-DSA-65" to spki("2.16.840.1.101.3.4.3.18"),
                "SLH-DSA-SHA2-128s" to spki("2.16.840.1.101.3.4.3.20"),
                "ML-DSA-next" to spki("2.16.840.1.101.3.4.3.99"),
                "DSA" to spki("1.2.840.10040.4.1"),
            )
    }
}
