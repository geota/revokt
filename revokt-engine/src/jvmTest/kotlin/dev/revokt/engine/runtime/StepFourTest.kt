// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.runtime

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.EvaluatorRig
import dev.revokt.FakeX509Certificate
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.PathKey
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/**
 * Decision step 4 on the handshake path (spec §5.1 decision step 4, flow step 2's `pathKey`, `android.md` "Verified
 * chain"): with a platform call ([PlatformChain], which the Android binding's trust managers pass), the platform's
 * verified chain at host' is the path, `source = PLATFORM`; a throw takes the null-host retry; a null, or a retry that
 * fails too, goes on to step 5. The path-cache key carries host' exactly when step 4 can run, so a `PLATFORM` result is
 * never served for another host (#369's note on #379). The trust-manager wiring is `PlainDelegateChainTest`'s
 * (revokt-android, Robolectric).
 */
@Timeout(60)
class StepFourTest {
    private val counters = StatusCounters()
    private val listeners = Listeners(counters)
    private val h = Honest()
    private val honest =
        h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
    private val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NOT_REVOKED))
    private val handshakes = rig.handshakes(counters, listeners)
    private val time = TestTimeSource()
    private val caches = TrustManagerCaches(256, 1_024, time)
    private val presented: Array<X509Certificate> = certificates(h.leaf.der, h.intermediate.der)
    private val verifiedPath: List<X509Certificate> = certificates(h.leaf.der, h.intermediate.der, h.root.der).toList()

    /** Every host the platform was asked at, in order; null is the null-host retry. */
    private val asked = ArrayList<String?>()

    private fun certificates(vararg ders: ByteArray): Array<X509Certificate> =
        ders.map { der -> FakeX509Certificate({ der }) }.toTypedArray()

    private fun platform(answer: (String?) -> List<X509Certificate?>?): PlatformChain =
        PlatformChain { host ->
            asked += host
            answer(host)
        }

    private fun handshake(
        host: String? = "peer.example",
        platform: PlatformChain? = platform { verifiedPath },
        chain: Array<X509Certificate> = presented,
    ): Verdict =
        handshakes.evaluate(chain, host, rig.indexed!!, Enforcement.ENFORCE, caches = caches, platform = platform)

    private fun hex(bytes: ByteArray?): String? = bytes?.toByteString()?.hex()

    @Test
    fun `the platform's verified chain at host' is the path, PLATFORM, keyed by its second certificate, no walk`() {
        val verdict = handshake(host = "Peer.Example.")
        assertEquals(listOf<String?>("peer.example"), asked, "the platform is asked at host', once")
        assertEquals(PathStatus.FOUND, verdict.path.status)
        assertEquals(ChainSource.PLATFORM, verdict.path.source)
        assertEquals(listOf(h.intermediate.keyHashHex), verdict.path.issuerSpkiSha256s.map(::hex))
        assertEquals(h.root.bytesHashHex, hex(verdict.path.anchorSha256))
        assertEquals(0, rig.verifications, "step 4 found the path: no walk")
        assertTrue(verdict is Verdict.Accepted)
    }

    @Test
    fun `L1-L2 reads the platform's completed path on a miss and after a generation change`() {
        val expected = h.path.map { WalkerCerts.cert(it.der) }
        val seen = ArrayList<ByteString>()
        val evidence =
            PathEvidence { path, i ->
                val keys = requireNotNull(path[i])
                val cert = expected[i]
                assertEquals(cert.bytesHash, keys.bytesHash)
                assertEquals(cert.spkiHash, keys.spkiHash)
                assertContentEquals(cert.subjectRaw, keys.subjectRaw)
                assertContentEquals(cert.issuerRaw, keys.issuerRaw)
                assertContentEquals(cert.serial, keys.serial)
                seen += keys.bytesHash
                emptyList()
            }

        fun publish() {
            val old = rig.generation
            rig.generation =
                GenerationSnapshot(
                    old.generationEpoch + 1,
                    old.datasets + (Dataset.ONECRL to generation().copy(pathEvidence = evidence)),
                    old.coverageEndMillis,
                )
        }
        // The platform completes an ordinary certificate chain from its own certificate store.
        val leaf = certificates(h.leaf.der)
        publish()
        repeat(2) {
            assertIs<Verdict.Accepted>(handshake(chain = leaf))
            assertEquals(h.path.map { it.der.toByteString().sha256() }, seen)
            seen.clear()
            publish()
        }
        assertEquals(listOf<String?>("peer.example"), asked, "a path cache hit never asks the platform again")
        assertEquals(1, caches.pathCacheHits)
    }

    @Test
    fun `a one-certificate verified chain is keyed by the leaf, as step 2`() {
        val verdict = handshake(platform = platform { certificates(h.leaf.der).toList() })
        assertEquals(ChainSource.PLATFORM, verdict.path.source)
        assertEquals(listOf(h.leaf.keyHashHex), verdict.path.issuerSpkiSha256s.map(::hex))
    }

    @Test
    fun `a throw at host' takes the null-host retry, whose chain is the path`() {
        val verdict = handshake(platform = platform { host -> if (host != null) error("the CT gap") else verifiedPath })
        assertEquals(listOf("peer.example", null), asked)
        assertEquals(ChainSource.PLATFORM, verdict.path.source)
        assertEquals(0, rig.verifications)
    }

    @Test
    fun `when the retry throws too, step 5 walks the presented chain`() {
        val verdict = handshake(platform = platform { error("no path") })
        assertEquals(listOf("peer.example", null), asked)
        assertEquals(PathStatus.FOUND, verdict.path.status)
        assertEquals(ChainSource.RECONSTRUCTED, verdict.path.source)
        assertTrue(rig.verifications > 0, "the walker ran")
    }

    @Test
    fun `a null is no verified chain for this delegate - no retry, and step 5 walks`() {
        val verdict = handshake(platform = platform { null })
        assertEquals(listOf<String?>("peer.example"), asked, "nothing failed, so no null-host retry")
        assertEquals(ChainSource.RECONSTRUCTED, verdict.path.source)
        assertTrue(rig.verifications > 0)
    }

    /** [path] at host' is unusable: the null-host retry runs, and with no usable retry step 5 walks. */
    private fun assertCountsAsAThrow(path: List<X509Certificate?>) {
        val verdict = handshake(platform = platform { path })
        assertEquals(listOf("peer.example", null), asked, "$path: retried, as after a throw")
        assertEquals(ChainSource.RECONSTRUCTED, verdict.path.source, "$path: never the platform path")
    }

    @Test
    fun `a verified chain that does not start with the presented leaf counts as a throw`() {
        assertCountsAsAThrow(certificates(h.intermediate.der, h.root.der).toList())
    }

    @Test
    fun `an empty verified chain counts as a throw`() {
        assertCountsAsAThrow(emptyList())
    }

    @Test
    fun `a verified chain holding a null counts as a throw`() {
        assertCountsAsAThrow(listOf(verifiedPath[0], null, verifiedPath[2]))
    }

    @Test
    fun `after an unusable chain at host' the retry's usable chain is the path`() {
        val retried = handshake(platform = platform { host -> if (host != null) emptyList() else verifiedPath })
        assertEquals(ChainSource.PLATFORM, retried.path.source)
    }

    @Test
    fun `a verified chain whose second certificate does not parse has no key - ENGINE_ERROR, never clean`() {
        // Strict-DER TLVs that are not a Certificate (a SEQUENCE holding a NULL): STRUCTURE, not NOT_DER.
        val structure = FakeX509Certificate({ byteArrayOf(0x30, 0x02, 0x05, 0x00) })
        val verdict = handshake(platform = platform { listOf(verifiedPath[0], structure) })
        assertEquals(ChainSource.PLATFORM, verdict.path.source)
        assertTrue(verdict.path.issuerSpkiSha256s.isEmpty())
        assertTrue(Rule.ENGINE_ERROR in verdict.rules, "${verdict.rules}")
    }

    @Test
    fun `strict DER a verified chain holding a certificate that is not strict DER is not used - the walk decides`() {
        // Four zero octets: universal tag 0, not DER. The walk then finds the presented chain's path.
        val notDer = FakeX509Certificate({ ByteArray(4) })
        val walked = handshake(platform = platform { listOf(verifiedPath[0], notDer, verifiedPath[2]) })
        assertEquals(PathStatus.FOUND, walked.path.status)
        assertEquals(ChainSource.RECONSTRUCTED, walked.path.source)
        // With the leaf alone presented the walk finds nothing, and the platform's path that remains is not strict
        // DER: NOT_DER, rejected under DEFAULT.
        val only =
            handshake(
                platform = platform { listOf(verifiedPath[0], notDer, verifiedPath[2]) },
                chain = certificates(h.leaf.der),
            )
        assertEquals(PathStatus.NOT_DER, only.path.status)
        assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(only).rule)
    }

    @Test
    fun `with no host step 4 does not run`() {
        val verdict = handshake(host = null)
        assertTrue(asked.isEmpty(), "step 4 needs host'")
        assertEquals(ChainSource.RECONSTRUCTED, verdict.path.source)
    }

    @Test
    fun `without a platform call (the JVM) step 4 does not run`() {
        val verdict = handshake(platform = null)
        assertEquals(ChainSource.RECONSTRUCTED, verdict.path.source)
    }

    @Test
    fun `with step 4 the path-cache key carries host', so a PLATFORM path is never served for another host`() {
        handshake(host = "a.example")
        handshake(host = "b.example")
        assertEquals(listOf<String?>("a.example", "b.example"), asked, "each host asks the platform")
        assertEquals(0, caches.pathCacheHits, "the second host misses the path cache")
        assertNotNull(caches.paths[PathKey(chainHash(), WalkerHarness.SNAPSHOT_ID, host = "a.example")])
        assertNotNull(caches.paths[PathKey(chainHash(), WalkerHarness.SNAPSHOT_ID, host = "b.example")])
        assertNull(caches.paths[PathKey(chainHash(), WalkerHarness.SNAPSHOT_ID, host = null)])
        // The same host again once its verdict expired (60 s) is a path-cache hit (10 min).
        time += 61.seconds
        handshake(host = "a.example")
        assertEquals(1, caches.pathCacheHits)
        assertEquals(2, asked.size, "a path-cache hit asks the platform nothing")
    }

    @Test
    fun `without step 4 the path-cache key carries no host, and a second host hits`() {
        handshake(host = "a.example", platform = null)
        handshake(host = "b.example", platform = null)
        assertEquals(1, caches.pathCacheHits)
        assertNotNull(caches.paths[PathKey(chainHash(), WalkerHarness.SNAPSHOT_ID, host = null)])
    }

    @Test
    fun `with step 4 but no host the path-cache key carries no host`() {
        handshake(host = null)
        assertNotNull(caches.paths[PathKey(chainHash(), WalkerHarness.SNAPSHOT_ID, host = null)])
    }

    private fun chainHash(): okio.ByteString {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        for (der in listOf(h.leaf.der, h.intermediate.der)) {
            digest.update(
                java.nio.ByteBuffer
                    .allocate(Int.SIZE_BYTES)
                    .putInt(der.size)
                    .array(),
            )
            digest.update(der)
        }
        return digest.digest().toByteString()
    }
}
