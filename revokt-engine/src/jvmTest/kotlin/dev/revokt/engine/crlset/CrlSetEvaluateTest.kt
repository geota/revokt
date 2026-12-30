// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Staleness
import dev.revokt.TerminalKind
import dev.revokt.engine.crlset.TestCrlSet.Companion.b64
import dev.revokt.engine.crlset.TestCrlSet.Companion.list
import dev.revokt.engine.crlset.TestCrlSet.Companion.sha256
import dev.revokt.engine.evaluate.FoundPath
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.evaluate.pathLayer
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.WalkerCerts
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * crlset.md "A CRLSet hit on one certificate", the pure part of `CrlSetEvaluateTest` (test-plan "M2 CRLSet rows"): the
 * hit function over one found path, one case per clause; then the layer part (#532): the CRLSet through the L1/L2
 * path aggregation (onecrl.md §4), its `PathHit`s, expiry's age and staleness, and `NO_DATA` for a required `CRLSET`.
 */
class CrlSetEvaluateTest {
    private val leafKey = WalkerCerts.rsaKey()
    private val intermediateKey = WalkerCerts.rsaKey()
    private val rootKey = WalkerCerts.ecKey()

    private fun cert(
        subject: String,
        issuer: String,
        spki: ByteArray,
        serial: ByteArray,
    ): Cert =
        WalkerCerts.cert(
            TestCert(
                serial = TestDer.tlv(0x02, serial),
                issuer = TestCert.name(issuer),
                subject = TestCert.name(subject),
                spki = spki,
            ).der,
        )

    private fun path(
        leafSerial: ByteArray = byteArrayOf(0x11),
        intermediateSerial: ByteArray = byteArrayOf(0x22),
        rootSerial: ByteArray = byteArrayOf(0x33),
    ): List<Cert> =
        listOf(
            cert("leaf.example", "Intermediate", leafKey.spki, leafSerial),
            cert("Intermediate", "Root", intermediateKey.spki, intermediateSerial),
            cert("Root", "Root", rootKey.spki, rootSerial),
        )

    private fun hits(
        file: TestCrlSet,
        path: List<Cert>,
    ): List<List<String?>> {
        val parsed = CrlSetFile.parse(file.bytes())
        return path.indices.map { parsed.hits(path, it) }
    }

    @Test
    fun `a blocked SPKI is a hit on the leaf, an intermediate and the anchor`() {
        val p = path()
        for ((i, key) in listOf(leafKey, intermediateKey, rootKey).withIndex()) {
            val expected = List(3) { if (it == i) listOf<String?>("BlockedSPKIs") else emptyList() }
            assertEquals(expected, hits(TestCrlSet().set("BlockedSPKIs", list(sha256(key.spki))), p), "certificate $i")
            // BlockedInterceptionSPKIs block as BlockedSPKIs do, under the same record id.
            assertEquals(expected, hits(TestCrlSet().set("BlockedInterceptionSPKIs", list(sha256(key.spki))), p))
        }
        // The hash is over the SPKI TLV, not its key bits or the certificate.
        val other =
            TestCrlSet().set(
                "BlockedSPKIs",
                list(sha256(leafKey.spki.copyOfRange(2, leafKey.spki.size)), sha256(p[0].der)),
            )
        assertEquals(List(3) { emptyList<String?>() }, hits(other, p))
    }

    @Test
    fun `a known-interception SPKI is no hit`() {
        val p = path()
        val file =
            TestCrlSet().set(
                "KnownInterceptionSPKIs",
                list(
                    *listOf(leafKey, intermediateKey, rootKey)
                        .map {
                            sha256(it.spki)
                        }.toTypedArray(),
                ),
            )
        assertEquals(List(3) { emptyList<String?>() }, hits(file, p))
    }

    @Test
    fun `a limited subject is a hit unless its own key is listed`() {
        val p = path()
        val subject = sha256(TestCert.name("Intermediate"))
        val allowed = TestCrlSet().set("LimitedSubjects", "{\"${b64(subject)}\":${list(sha256(intermediateKey.spki))}}")
        assertEquals(List(3) { emptyList<String?>() }, hits(allowed, p))
        val other = TestCrlSet().set("LimitedSubjects", "{\"${b64(subject)}\":${list(sha256(leafKey.spki))}}")
        assertEquals(listOf(emptyList(), listOf<String?>("LimitedSubjects"), emptyList()), hits(other, p))
        val none = TestCrlSet().set("LimitedSubjects", "{\"${b64(subject)}\":[]}")
        assertEquals(listOf(emptyList(), listOf<String?>("LimitedSubjects"), emptyList()), hits(none, p))
        // The anchor too, whatever its TerminalKind.
        val root = TestCrlSet().set("LimitedSubjects", "{\"${b64(sha256(TestCert.name("Root")))}\":[]}")
        assertEquals(listOf(emptyList(), emptyList(), listOf<String?>("LimitedSubjects")), hits(root, p))
    }

    @Test
    fun `a serial is a hit under the next certificate's SPKI hash only`() {
        val p = path()
        val underIssuer = TestCrlSet().record(sha256(intermediateKey.spki), byteArrayOf(0x11))
        assertEquals(listOf(listOf<String?>("serials"), emptyList(), emptyList()), hits(underIssuer, p))
        val intermediate = TestCrlSet().record(sha256(rootKey.spki), byteArrayOf(0x22))
        assertEquals(listOf(emptyList(), listOf<String?>("serials"), emptyList()), hits(intermediate, p))
        val otherParent =
            TestCrlSet()
                .record(
                    sha256(rootKey.spki),
                    byteArrayOf(0x11),
                ).record(sha256(leafKey.spki), byteArrayOf(0x11))
        assertEquals(List(3) { emptyList<String?>() }, hits(otherParent, p))
        // The anchor's serial is never looked up, even under its own key.
        val anchor = TestCrlSet().record(sha256(rootKey.spki), byteArrayOf(0x33))
        assertEquals(List(3) { emptyList<String?>() }, hits(anchor, p))
    }

    @Test
    fun `an unavailable issuer does not hide a SPKI hit or make the next readable certificate the issuer`() {
        val p = path()
        val listed =
            TestCrlSet()
                .set("BlockedSPKIs", list(sha256(leafKey.spki)))
                .record(sha256(rootKey.spki), byteArrayOf(0x11))
        val parsed = CrlSetFile.parse(listed.bytes())
        assertEquals(listOf<String?>("BlockedSPKIs"), parsed.hits(listOf(p[0], null, p[2]), 0))
    }

    @Test
    fun `serials compare as Chromium's CheckSerial does`() {
        val parent = sha256(intermediateKey.spki)
        val listed = TestCrlSet().record(parent, byteArrayOf(0x80.toByte(), 0x01), byteArrayOf(0x00))
        assertEquals(
            listOf<String?>("serials"),
            hits(listed, path(leafSerial = byteArrayOf(0x00, 0x80.toByte(), 0x01)))[0],
        )
        assertEquals(emptyList(), hits(listed, path(leafSerial = byteArrayOf(0x80.toByte(), 0x01)))[0])
        assertEquals(listOf<String?>("serials"), hits(listed, path(leafSerial = byteArrayOf(0x00)))[0])
        assertEquals(listOf<String?>("serials"), hits(listed, path(leafSerial = byteArrayOf(0x00, 0x00)))[0])
    }

    @Test
    fun `every clause that holds is one record id, each once`() {
        val p = path()
        val subject = sha256(TestCert.name("leaf.example"))
        val all =
            TestCrlSet()
                .set("BlockedSPKIs", list(sha256(leafKey.spki)))
                .set("BlockedInterceptionSPKIs", list(sha256(leafKey.spki)))
                .set("LimitedSubjects", "{\"${b64(subject)}\":[]}")
                .record(sha256(intermediateKey.spki), byteArrayOf(0x11), byteArrayOf(0x11))
        assertEquals(listOf<String?>("BlockedSPKIs", "LimitedSubjects", "serials"), hits(all, p)[0])
        // A one-certificate path: its only certificate is the terminal.
        assertEquals(listOf<String?>("BlockedSPKIs", "LimitedSubjects"), hits(all, p.subList(0, 1))[0])
    }

    // The layer part (#532): the CRLSet as the L1/L2 layer tests it.

    private fun evidence(file: TestCrlSet): CrlSetGeneration =
        CrlSetGeneration("0".repeat(64), "1", CrlSetFile.parse(file.bytes()))

    private fun found(certs: List<Cert>): FoundPath = FoundPath(certs, TerminalKind.ANCHOR)

    @Test
    fun `each hit's PathHit carries its recordId, and a blocked root SPKI fires CRLSET on the terminal`() {
        val p = path()
        val file =
            TestCrlSet()
                .set("BlockedSPKIs", list(sha256(rootKey.spki)))
                .record(sha256(intermediateKey.spki), byteArrayOf(0x11))
        val result = pathLayer(listOf(found(p)), mapOf(Dataset.CRLSET to evidence(file)))
        assertEquals(setOf(Rule.CRLSET), result.rules)
        assertEquals(
            listOf(p[0] to CrlSetFile.SERIALS, p[2] to CrlSetFile.BLOCKED_SPKIS),
            result.hits.map { h -> p.first { it.bytesHash.toByteArray().contentEquals(h.certSha256) } to h.recordId },
        )
        assertTrue(result.hits.all { it.rule == Rule.CRLSET && it.dataset == Dataset.CRLSET && it.onReportedPath })
    }

    @Test
    fun `a hit on one path and a clean second path do not fire CRLSET`() {
        val p = path()
        val otherRoot = WalkerCerts.ecKey()
        val clean =
            listOf(
                p[0],
                cert("Intermediate", "Root B", WalkerCerts.rsaKey().spki, byteArrayOf(0x44)),
                cert("Root B", "Root B", otherRoot.spki, byteArrayOf(0x55)),
            )
        val file = TestCrlSet().set("BlockedSPKIs", list(sha256(intermediateKey.spki)))
        val result = pathLayer(listOf(found(p), found(clean)), mapOf(Dataset.CRLSET to evidence(file)))
        assertEquals(emptySet(), result.rules)
        assertEquals(1, result.hits.size, "the hit is still reported, off the reported path")
        assertEquals(1, result.reported, "the clean path is reported")
    }

    @Test
    fun `a key absent from the file is no CRLSET hit, though the denylist may list it`() {
        // A key of Chromium's compiled-in kSPKIBlockList is the denylist's (onecrl.md §3), never part of CRLSET.
        val p = path()
        val denylist =
            PathEvidence { path, i ->
                if (requireNotNull(path[i]).spkiHash ==
                    okio.ByteString.of(*sha256(leafKey.spki))
                ) {
                    listOf(null)
                } else {
                    emptyList()
                }
            }
        val result =
            pathLayer(listOf(found(p)), mapOf(Dataset.CRLSET to evidence(TestCrlSet()), Dataset.DENYLIST to denylist))
        assertEquals(setOf(Rule.DENYLIST), result.rules)
        assertTrue(result.hits.none { it.rule == Rule.CRLSET })
    }

    @Test
    fun `an expired CRLSet still fires CRLSET, its age past NotAfter, stale only under a CRLSET entry`() {
        val now = CrlSetFixture.NOW
        val blocked = listOf(sha256(leafKey.spki))
        val expired =
            CrlSetFixture().apply {
                serve(CrlSetFixture.crx(100, notAfterSeconds = now / 1_000 - 1, blocked = blocked))
            }
        expired.sync(now - 10_000)
        val snapshot = expired.snapshot.snapshot
        val layer = pathLayer(listOf(found(path())), snapshot.pathEvidence)
        assertEquals(setOf(Rule.CRLSET), layer.rules, "expiry ends only Chromium's leaf GOOD answer")
        for (preset in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val state = assertNotNull(dataStates(snapshot, preset.form, now)[Dataset.CRLSET])
            assertEquals(1_000L, state.ageMillis)
            assertEquals(Freshness.NOT_AFTER, state.freshness)
            assertFalse(state.stale, "the presets' staleness map does not hold CRLSET")
            assertEquals(emptySet(), state.firedRules)
        }
        val chromium =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .staleness(Dataset.CRLSET, Staleness.ofMillis(0, null))
                .build()
        assertTrue(assertNotNull(dataStates(snapshot, chromium.form, now)[Dataset.CRLSET]).stale)
        val rejecting =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .staleness(Dataset.CRLSET, Staleness.ofMillis(0, 500))
                .build()
        assertEquals(
            setOf(Rule.STALE),
            assertNotNull(dataStates(snapshot, rejecting.form, now)[Dataset.CRLSET]).firedRules,
        )
        // One expiring a second after now: age 0, not stale under the same entry.
        val fresh = CrlSetFixture().apply { serve(CrlSetFixture.crx(100, notAfterSeconds = now / 1_000 + 1)) }
        fresh.sync(now - 10_000)
        val state = assertNotNull(dataStates(fresh.snapshot.snapshot, chromium.form, now)[Dataset.CRLSET])
        assertEquals(0L, state.ageMillis)
        assertFalse(state.stale)
    }

    @Test
    fun `a required CRLSET with no generation is NO_DATA once not pending`() {
        val required =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(setOf(Dataset.CRLSET))
                .build()

        fun state(pending: Boolean): Finding.DataState {
            val empty = DatasetGeneration(null, null, false, null, null, pending, false)
            val snapshot = GenerationSnapshot(1, mapOf(Dataset.CRLSET to empty))
            return assertNotNull(dataStates(snapshot, required.form, CrlSetFixture.NOW)[Dataset.CRLSET])
        }
        assertEquals(emptySet(), state(pending = true).firedRules)
        assertEquals(setOf(Rule.NO_DATA), state(pending = false).firedRules)
        // Not required: no CRLSET entry at all without a generation.
        val unrequired = GenerationSnapshot(1, emptyMap())
        assertNull(dataStates(unrequired, RevoktPolicy.DEFAULT.form, CrlSetFixture.NOW)[Dataset.CRLSET])
    }
}
