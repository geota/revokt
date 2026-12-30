// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.BOOLS
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureOids
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/** Spec §4.1 "The facts": the root's key, the leaf's times and the RSA length, on paths. */
class ConditionValuesTest {
    private val cw = ConditionWorld()
    private val a = cw.root("A")
    private val b = cw.root("B")
    private val i = cw.ca("I", a)
    private val iB = cw.cross(i, b)

    /** A leaf of [i] from 2027-01-01T00:00:00Z for a year. */
    private val leaf = cw.valid("270101000000Z", "280101000000Z") { cw.leaf(i) }

    private fun evaluated(
        condition: DistrustCondition,
        vararg presented: FixtureCert,
        anchors: List<FixtureCert> = listOf(a, b),
        preload: List<FixtureCert> = emptyList(),
    ): Verdict =
        cw
            .run(presented.toList(), anchors, RevoktPolicy.DEFAULT.distrusting(condition), preload = preload)
            .evaluate()
            .verdict

    private fun accepted(
        v: Verdict,
        at: String = "",
    ) = assertEquals(emptySet(), assertIs<Verdict.Accepted>(v, at).firedRules, at)

    private fun rejected(
        v: Verdict,
        vararg rules: Rule = arrayOf(Rule.DISTRUST_CONDITION),
        at: String = "",
    ) = assertEquals(rules.toSet(), assertIs<Verdict.Rejected>(v, at).firedRules, at)

    /** `!cert.isIssuer && leaf.lifetimeSeconds >= [seconds]`. */
    private fun longLived(seconds: Long): DistrustCondition =
        DistrustCondition.compiled("long", BOOLS + mapOf("leaf.lifetimeSeconds" to setOf(seconds))) {
            it["cert.isIssuer"] == false && it.getValue("leaf.lifetimeSeconds") as Long >= seconds
        }

    private fun shorterThan(
        bits: Long,
        issuersOnly: Boolean = false,
    ): DistrustCondition =
        DistrustCondition.compiled("short", BOOLS + mapOf("cert.key" to setOf("RSA"), "cert.rsaBits" to setOf(bits))) {
            it["cert.key"] == "RSA" && (it.getValue("cert.rsaBits") as Long) < bits &&
                (!issuersOnly || it["cert.isIssuer"] == true)
        }

    @Test
    fun `a root is distrusted for leaves from a second on, by its key, and no other root is`() {
        rejected(evaluated(Conditions.dated(a, START - 1), leaf, i))
        rejected(evaluated(Conditions.dated(a, START), leaf, i))
        accepted(evaluated(Conditions.dated(a, START + 1), leaf, i))
        accepted(evaluated(Conditions.dated(b, START), leaf, i))
        // The intermediate's key is no root's.
        accepted(evaluated(Conditions.dated(i, START), leaf, i))
        // Another certificate of the root's key is the same root.
        val again = cw.root("A", a.key)
        assertEquals(false, again.bytesHash == a.bytesHash)
        rejected(evaluated(Conditions.dated(a, START), leaf, i, anchors = listOf(again)))
        // One finding, on the leaf, and nothing unknown in it.
        val hit = distrusted(leaf, isIssuer = false, key = KeyAlgorithm.ED25519)
        assertEquals(listOf(hit), distrusted(evaluated(Conditions.dated(a, START), leaf, i)))
    }

    @Test
    fun `another root lifts a leaf that one root's key distrusts`() {
        val policy = RevoktPolicy.DEFAULT.distrusting(Conditions.dated(a, START))
        for (presented in listOf(listOf(leaf, i, iB), listOf(leaf, iB, i))) {
            val e = cw.run(presented, listOf(a, b), policy).evaluate()
            accepted(e.verdict)
            assertEquals(listOf(leaf, iB, b).map { it.bytesHash }, e.detail().reportedPathSha256s)
        }
        // A leaf that no root lifts ends the search.
        val e = cw.run(listOf(leaf, i, iB), listOf(a, b), RevoktPolicy.DEFAULT.distrusting(longLived(1))).evaluate()
        rejected(e.verdict)
        assertNull(e.detail().rewalkEnd)
        assertEquals(
            RewalkEnd.COMPLETE,
            cw
                .run(listOf(leaf, i), listOf(a, b), policy)
                .evaluate()
                .detail()
                .rewalkEnd,
        )
    }

    @Test
    fun `a lifetime is the end minus the start`() {
        val month = cw.valid("270101000000Z", "270201000000Z") { cw.leaf(i) }
        val seconds = 31 * 86_400L
        rejected(evaluated(longLived(seconds - 1), month, i))
        rejected(evaluated(longLived(seconds), month, i))
        accepted(evaluated(longLived(seconds + 1), month, i))
        assertEquals(seconds * 1_000, of(month).let { checkNotNull(it.notAfter) - checkNotNull(it.notBefore) })
    }

    @Test
    fun `a leaf that is its own root has its key, and times that cross into GeneralizedTime`() {
        val last = 2_524_607_999L // 2049-12-31T23:59:59Z
        val own = cw.valid("491231235959Z", "20500101000000Z") { cw.root("Own") }
        val other = cw.root("Other")

        fun hits(condition: DistrustCondition): List<Boolean> {
            val path = FoundPath(listOf(of(own)), TerminalKind.ANCHOR)
            return ask(condition, cw.origins(listOf(own, other)), path).hits.values.toList()
        }
        assertEquals(listOf(false), hits(longLived(1)))
        assertEquals(emptyList(), hits(longLived(2)))
        assertEquals(listOf(false), hits(Conditions.dated(own, last)))
        assertEquals(emptyList(), hits(Conditions.dated(own, last + 1)))
        assertEquals(emptyList(), hits(Conditions.dated(other, last)))
    }

    @Test
    fun `a root that is missing or not placed is tried as every key`() {
        val rested = distrusted(leaf, isIssuer = false, key = KeyAlgorithm.ED25519, restedOnUnknown = true)
        // Above a preload certificate. Only the leaf can be a hit, so the path was tested in full.
        for (named in listOf(a, b)) {
            val v = evaluated(Conditions.dated(named, START), leaf, anchors = listOf(cw.root("C")), preload = listOf(i))
            rejected(v)
            assertEquals(listOf(rested), distrusted(v))
        }
        val later = Conditions.dated(a, START + 1)
        accepted(evaluated(later, leaf, anchors = listOf(cw.root("D")), preload = listOf(i)))
        // A last certificate that is not known to be the root.
        for (placed in listOf(true, false)) {
            val path = FoundPath(listOf(leaf, iB, b).map(::of), TerminalKind.ANCHOR) { placed }
            val tester = PathTester(PathRules(emptyMap(), Conditions.dated(a, START), cw.origins(listOf(a, b))))
            assertEquals(placed, tester.add(path))
            assertEquals(!placed, tester.worthSearching)
            assertEquals(if (placed) emptySet() else setOf(Rule.DISTRUST_CONDITION), tester.result().rules)
            assertEquals(
                if (placed) emptyList() else listOf(true),
                tester.result().distrusted.map { it.restedOnUnknown },
            )
        }
    }

    @Test
    fun `what is known of the leaf and the root holds for a certificate that is not`() {
        // `cert.isIssuer`, and the root and the time of dated(): an issuer that cannot be read is open only where they match.
        fun issuers(
            root: FixtureCert,
            second: Long,
        ) = DistrustCondition.compiled(
            "issuers",
            BOOLS + mapOf("root.spkiSha256" to setOf(root.keyHash.hex()), "leaf.notBefore" to setOf(second)),
        ) {
            it["cert.isIssuer"] == true && it["root.spkiSha256"] == root.keyHash.hex() &&
                it.getValue("leaf.notBefore") as Long >= second
        }

        fun complete(condition: DistrustCondition): Boolean {
            val path = FoundPath(listOf(of(leaf), null, of(a)), TerminalKind.ANCHOR)
            return ask(condition, cw.origins(listOf(a, b)), path).complete
        }
        assertEquals(false, complete(issuers(a, START)))
        assertEquals(true, complete(issuers(a, START + 1)))
        assertEquals(true, complete(issuers(b, START)))
        // A leaf that was not read has any time.
        val headless = FoundPath(listOf(null, of(i), of(a)), TerminalKind.ANCHOR)
        val answer = ask(issuers(a, START), cw.origins(listOf(a, b)), headless)
        assertEquals(listOf(true, true), answer.hits.values.toList())
        assertEquals(false, ask(longLived(1), cw.origins(listOf(a, b)), headless).leafAlways, "no leaf ends the search")
        // With the root unknown the leaf's time still holds.
        val open = { second: Long, named: FixtureCert ->
            val path = FoundPath(listOf(leaf, iB, b).map(::of), TerminalKind.ANCHOR) { false }
            ask(issuers(named, second), cw.origins(listOf(a, b)), path)
        }
        assertEquals(
            listOf(false, false, true),
            listOf(open(START, a), open(START, b), open(START + 1, a)).map { it.complete },
        )
    }

    @Test
    fun `a time of the leaf that cannot be read and a lifetime below zero are tried as every value`() {
        val start = START * 1_000

        fun answer(
            condition: DistrustCondition,
            from: Long?,
            to: Long?,
        ): List<Boolean> {
            val path = FoundPath(listOf(Times(of(leaf), from, to), of(i), of(a)), TerminalKind.ANCHOR)
            return ask(condition, cw.origins(listOf(a)), path).hits.values.toList()
        }
        val dated = Conditions.dated(a, START)
        assertEquals(listOf(false), answer(dated, start, null))
        assertEquals(emptyList(), answer(dated, start - 1_000, null))
        assertEquals(listOf(true), answer(dated, null, start))
        assertEquals(emptyList(), answer(Conditions.dated(b, START), null, start), "the root is known")
        val long = longLived(60)
        assertEquals(emptyList(), answer(long, start, start + 59_000))
        assertEquals(listOf(false), answer(long, start, start + 60_000))
        for ((from, to) in listOf(null to start, start to null, start to start - 1_000)) {
            assertEquals(listOf(true), answer(long, from, to), "$from $to")
        }
    }

    /** A leaf of [i] with [key] in an RSA key's `SubjectPublicKeyInfo`. */
    private fun rsaLeaf(
        key: ByteArray,
        oid: String = FixtureOids.RSA_KEY,
    ): FixtureCert {
        val algorithm = TestDer.seq(TestDer.oid(oid), TestDer.bytes(0x05, 0x00))
        val spki = TestDer.seq(algorithm, TestDer.tlv(0x03, byteArrayOf(0) + key))
        return cw.w.endEntity("rsa", cw.w.name("leaf.example"), i.subject, spki, i.key)
    }

    /** An `RSAPublicKey` whose modulus has [bits] significant bits. */
    private fun rsaKey(
        bits: Int,
        exponent: ByteArray = TestDer.bytes(1, 0, 1),
    ): ByteArray {
        val top = ByteArray((bits + 7) / 8) { 0x55 }.also { it[0] = (1 shl (bits - 1) % 8).toByte() }
        val modulus = if (top[0] < 0) byteArrayOf(0) + top else top
        return TestDer.seq(TestDer.tlv(0x02, modulus), TestDer.tlv(0x02, exponent))
    }

    @Test
    fun `an RSA key is distrusted by its length, one that cannot be read as any, and no other key`() {
        for ((bits, short) in listOf(2_047 to true, 2_048 to false, 2_049 to false)) {
            val rsa = rsaLeaf(rsaKey(bits))
            val v = evaluated(shorterThan(2_048), rsa, i)
            if (short) rejected(v, at = "$bits") else accepted(v, "$bits")
            val hit = distrusted(rsa, isIssuer = false, key = KeyAlgorithm.RSA)
            assertEquals(if (short) listOf(hit) else emptyList(), distrusted(v))
        }
        accepted(evaluated(shorterThan(2_048), leaf, i), "no RSA key on the path")
    }

    @Test
    fun `an RSA key that cannot be read, under each identifier, is tried as every length`() {
        val padded = rsaKey(4_096, exponent = TestDer.bytes(0, 3))
        // Strict DER looks into the keys of the first two, and refuses such a leaf before any rule.
        for (oid in listOf(FixtureOids.RSA_KEY, "1.2.840.113549.1.1.10", X500_RSA)) {
            for ((key, hits) in listOf(rsaKey(4_096) to emptyList(), padded to listOf(true))) {
                val path = FoundPath(listOf(of(rsaLeaf(key, oid)), of(i), of(a)), TerminalKind.ANCHOR)
                assertEquals(hits, ask(shorterThan(2_048), cw.origins(listOf(a)), path).hits.values.toList(), oid)
                val issuersOnly = ask(shorterThan(2_048, issuersOnly = true), cw.origins(listOf(a)), path)
                assertEquals(emptyList(), issuersOnly.hits.values.toList(), oid)
            }
        }
        val unread = rsaLeaf(padded, X500_RSA)
        val v = evaluated(shorterThan(2_048), unread, i)
        // CRLite's profile has no such identifier: PARSE_FAILED, which DEFAULT allows.
        rejected(v, Rule.DISTRUST_CONDITION, Rule.PARSE_FAILED)
        val hit = distrusted(unread, isIssuer = false, key = KeyAlgorithm.RSA, restedOnUnknown = true)
        assertEquals(listOf(hit), distrusted(v))
        val good = evaluated(shorterThan(2_048), rsaLeaf(rsaKey(4_096), X500_RSA), i)
        assertEquals(setOf(Rule.PARSE_FAILED), assertIs<Verdict.Accepted>(good).firedRules)
    }

    private fun of(c: FixtureCert): PathMatchCertificate = MatchKeys.of(WalkerCerts.parse(c.der))

    /** [cert] with another validity. */
    private class Times(
        cert: PathMatchCertificate,
        override val notBefore: Long?,
        override val notAfter: Long?,
    ) : PathMatchCertificate by cert

    private companion object {
        /** 2027-01-01T00:00:00Z. */
        const val START = 1_798_761_600L

        /** X.500's own `rsa`. */
        const val X500_RSA = "2.5.8.1.1"
    }
}
