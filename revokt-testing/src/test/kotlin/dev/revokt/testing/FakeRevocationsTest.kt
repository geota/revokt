// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.testing

import dev.revokt.CrliteChannel
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.CrliteSct
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.GenerationFiles
import dev.revokt.MozillaRemoteSettings
import dev.revokt.Outcome
import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.runtime.TestDataEngine
import dev.revokt.engine.store.StorageBackend
import dev.revokt.jsse.Revokt
import dev.revokt.verify.JcaSignatureVerifier
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `FakeRevokt.setRevoked`, the test data source (spec testing.md, test-plan.md `FakeRevocationsTest`): as
 * [FakeRevoktTest], the leaves carrying no SCT extension unless the test says otherwise.
 */
@Timeout(60)
class FakeRevocationsTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterEach
    fun closeAll() {
        opened.asReversed().forEach { it.close() }
    }

    private val delegate = FakePki.delegate()

    private fun started(
        enforcement: Enforcement = Enforcement.ENFORCE,
        configure: Revokt.Builder.() -> Unit = {},
    ): Revokt =
        FakeRevokt
            .builder()
            .enforcement(enforcement)
            .apply(configure)
            .build()
            .also {
                opened += it
                it.start()
            }

    private fun server(leaf: FakePki.Leaf): LoopbackServer = LoopbackServer(leaf).also { opened += it }

    /** One handshake to a server presenting [leaf], and the verdict revokt computed for it, from its event. */
    private fun verdictOf(
        revokt: Revokt,
        events: Events,
        leaf: FakePki.Leaf,
    ): Verdict {
        val before = events.all.size
        val failure = server(leaf).handshake(revokt.trustManager(delegate))
        val event = events.all.drop(before).single()
        revoktCause(failure)?.let { assertEquals<Verdict?>(it.verdict, event.verdict) } ?: assertNull(failure)
        return event.verdict
    }

    /** A `Revokt` with the default Kotlin engine and no data source, under `OBSERVE` so it starts with `NO_DATA`. */
    private fun kotlinEngine(): Revokt =
        Revokt
            .builder()
            .seed(SeedSource.none())
            .enforcement(Enforcement.OBSERVE)
            .build()
            .also { opened += it }

    private fun Revokt.listen(): Events = Events().also { addListener(it) { task -> task.run() } }

    @Test
    fun `a revoked leaf is Rejected(REVOKED), thrown under ENFORCE and one event under OBSERVE`() {
        val leaf = FakePki.leaf()
        val enforced = started()
        FakeRevokt.setRevoked(enforced, listOf(leaf.revoked))
        val failure = assertNotNull(server(leaf).handshake(enforced.trustManager(delegate)))
        val rejected = assertNotNull(revoktCause(failure)?.verdict)
        assertEquals(Rule.REVOKED, rejected.rejectingRule)
        assertEquals(CrliteQueryResult.REVOKED, rejected.crlite?.result)

        val observed = started(Enforcement.OBSERVE)
        val events = observed.listen()
        FakeRevokt.setRevoked(observed, listOf(leaf.revoked))
        assertNull(server(leaf).handshake(observed.trustManager(delegate)))
        val verdict = assertIs<Verdict.Rejected>(events.all.single().verdict)
        assertEquals(Rule.REVOKED, verdict.rejectingRule)
        assertEquals(CrliteQueryResult.REVOKED, verdict.crlite?.result)
    }

    @Test
    fun `another serial is NO_SCTS without SCTs and NOT_REVOKED with them, the revoked leaf with SCTs REVOKED`() {
        val revoked = FakePki.leaf()
        val revokedWithScts = FakePki.leaf(sct = true)
        val revokt = started()
        val events = revokt.listen()
        FakeRevokt.setRevoked(revokt, listOf(revoked.revoked, revokedWithScts.revoked))

        val plain = assertIs<Verdict.Accepted>(verdictOf(revokt, events, FakePki.leaf()))
        assertEquals(setOf(Rule.NO_SCTS), plain.firedRules)
        assertEquals(CrliteQueryResult.NO_SCTS, plain.crlite?.result)

        val withScts = assertIs<Verdict.Accepted>(verdictOf(revokt, events, FakePki.leaf(sct = true)))
        assertEquals(emptySet(), withScts.firedRules)
        assertEquals(CrliteQueryResult.NOT_REVOKED, withScts.crlite?.result)

        val rejected = assertIs<Verdict.Rejected>(verdictOf(revokt, events, revokedWithScts))
        assertEquals(Rule.REVOKED, rejected.rejectingRule)
        assertEquals(CrliteQueryResult.REVOKED, rejected.crlite?.result)
    }

    @Test
    fun `a second call without the leaf is Accepted on the next evaluation, fake 1 then fake 2`() {
        val leaf = FakePki.leaf()
        val revokt = started()
        val events = revokt.listen()
        FakeRevokt.setRevoked(revokt, listOf(leaf.revoked))
        val first = assertIs<Verdict.Rejected>(verdictOf(revokt, events, leaf))
        assertEquals("fake/1", first.dataStates.getValue(Dataset.CRLITE).generationId)
        FakeRevokt.setRevoked(revokt, emptyList())
        val second = assertIs<Verdict.Accepted>(verdictOf(revokt, events, leaf))
        assertEquals("fake/2", second.dataStates.getValue(Dataset.CRLITE).generationId)
        assertEquals(
            "fake/2",
            revokt.state.value.dataStates
                .getValue(Dataset.CRLITE)
                .generationId,
        )
    }

    @Test
    fun `an evaluation under way when the set is replaced finishes on the set it read`() {
        val leaf = FakePki.leaf()
        lateinit var revokt: Revokt
        val replace = AtomicBoolean(false)
        val jca = JcaSignatureVerifier()
        // The walk verifies signatures after the evaluation read its snapshot and before it queries.
        val replacing =
            object : SignatureVerifier by jca {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult {
                    if (replace.getAndSet(false)) FakeRevokt.setRevoked(revokt, emptyList())
                    return jca.verify(sigAlg, spki, message, signature)
                }
            }
        revokt = started { signatureVerifier(replacing) }
        val events = revokt.listen()
        FakeRevokt.setRevoked(revokt, listOf(leaf.revoked))
        replace.set(true)
        val during = assertIs<Verdict.Rejected>(verdictOf(revokt, events, leaf))
        assertFalse(replace.get(), "the set was replaced during the walk")
        assertEquals(CrliteQueryResult.REVOKED, during.crlite?.result)
        assertEquals("fake/1", during.dataStates.getValue(Dataset.CRLITE).generationId)
        val after = assertIs<Verdict.Accepted>(verdictOf(revokt, events, leaf))
        assertEquals("fake/2", after.dataStates.getValue(Dataset.CRLITE).generationId)
    }

    @Test
    fun `a replaced generation keeps answering its revoked set until the instance closes`() {
        val leaf = FakePki.leaf()
        val revokt = started()
        FakeRevokt.setRevoked(revokt, listOf(leaf.revoked))
        lateinit var first: PreparedGeneration
        revokt.publishTestGeneration { engine ->
            (engine as FakeEngine).replace(listOf(leaf.revoked)).also { first = it }
        }
        FakeRevokt.setRevoked(revokt, emptyList())
        val listed = query(leaf.revoked, scts = false)
        assertEquals("fake/2", first.generationId)
        assertEquals(CrliteQueryResult.REVOKED, first.query(listed), "publishing the next one ends nothing")
        assertIs<Verdict.Accepted>(verdictOf(revokt, revokt.listen(), leaf), "a new evaluation reads fake/3")
        revokt.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, first.query(listed))
    }

    @Test
    fun `an empty collection is fake 1 and revokes nothing`() {
        val leaf = FakePki.leaf()
        val revokt = started()
        val events = revokt.listen()
        FakeRevokt.setRevoked(revokt, emptyList())
        val verdict = assertIs<Verdict.Accepted>(verdictOf(revokt, events, leaf))
        assertEquals("fake/1", verdict.dataStates.getValue(Dataset.CRLITE).generationId)
        assertEquals(CrliteQueryResult.NO_SCTS, verdict.crlite?.result)
    }

    @Test
    fun `duplicates collapse, and a later change to the caller's collection changes nothing`() {
        val leaf = FakePki.leaf()
        val revokt = started()
        val events = revokt.listen()
        val list = mutableListOf(leaf.revoked, leaf.revoked)
        FakeRevokt.setRevoked(revokt, list)
        list.clear()
        assertIs<Verdict.Rejected>(verdictOf(revokt, events, leaf))
    }

    @Test
    fun `the published data state is fake data at the clock's reading, and STALE follows the policy's staleness`() {
        val clock = MovableClock()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .rule(Rule.STALE, Outcome.REJECT)
                .rejectStaleAfter(Dataset.CRLITE, Duration.ofDays(3))
                .build()
        val revokt =
            started {
                clock(clock)
                policy(policy)
            }
        val events = revokt.listen()
        val at = clock.millis
        FakeRevokt.setRevoked(revokt, emptyList())
        val state =
            revokt.state.value.dataStates
                .getValue(Dataset.CRLITE)
        assertFalse(state.fromSeed)
        assertFalse(state.pending)
        assertEquals(Freshness.RECORD_LAST_MODIFIED, state.freshness)
        assertEquals(at, state.sourceTimestampMillis)
        clock.millis = at + Duration.ofDays(4).toMillis()
        val verdict = assertIs<Verdict.Rejected>(verdictOf(revokt, events, FakePki.leaf()))
        assertEquals(Rule.STALE, verdict.rejectingRule)
    }

    @Test
    fun `a call writes no store key, records no sync and emits no event`() {
        val plain = started()
        val events = plain.listen()
        FakeRevokt.setRevoked(plain, listOf(FakePki.leaf().revoked))
        assertNull(plain.state.value.lastSync)
        assertEquals(emptyList(), events.all)

        // A channel, a seed and a fetching source, so the store has its layout and an updater.json with the rollback
        // floor: the seed does not load (an empty archive) and every fetch fails, so nothing installs before the call.
        val backend = RecordingBackend()
        val fetching =
            started(Enforcement.OBSERVE) {
                storage(RevoktStorage.of(backend))
                channel(CrliteChannel.DEFAULT)
                seed(SeedSource.of { ByteArray(0).inputStream() })
                remoteSettings(MozillaRemoteSettings.DEFAULT)
                http { throw IOException("no network in this test") }
            }
        fetching.syncBlocking()
        val names = backend.names()
        val files = names.associateWith { checkNotNull(backend.read(it)).toList() }
        val changes = backend.changes.get()
        val lastSync = fetching.state.value.lastSync
        FakeRevokt.setRevoked(fetching, listOf(FakePki.leaf().revoked))
        assertTrue("updater.json" in names.map { it.substringAfterLast('/') }, "$names")
        assertEquals(files, backend.names().associateWith { checkNotNull(backend.read(it)).toList() })
        assertEquals(changes, backend.changes.get())
        assertEquals(lastSync, fetching.state.value.lastSync)
        assertEquals(
            "fake/1",
            fetching.state.value.dataStates
                .getValue(Dataset.CRLITE)
                .generationId,
        )
    }

    @Test
    fun `an instance whose engine is not the preset's is refused with IllegalArgumentException`() {
        val revokt = kotlinEngine()
        assertFailsWith<IllegalArgumentException> { FakeRevokt.setRevoked(revokt, emptyList()) }
        revokt.start()
        assertFailsWith<IllegalArgumentException> { FakeRevokt.setRevoked(revokt, emptyList()) }
    }

    @Test
    fun `the runtime hook on an instance with the Kotlin engine throws IllegalArgumentException, installing nothing`() {
        val revokt = kotlinEngine()
        revokt.start()
        var called = false
        assertFailsWith<IllegalArgumentException> {
            revokt.publishTestGeneration {
                called = true
                FakeEngine().replace(emptyList())
            }
        }
        assertFalse(called)
        assertNull(
            revokt.state.value.dataStates
                .getValue(Dataset.CRLITE)
                .generationId,
        )
    }

    @Test
    fun `the runtime hook refuses a test-data engine that reads a filter format`() {
        val revokt =
            FakeRevokt
                .builder()
                .revocationEngine(ReadingTestEngine())
                .build()
                .also { opened += it }
        var called = false
        val install: (TestDataEngine) -> PreparedGeneration = {
            called = true
            FakeEngine().replace(emptyList())
        }
        // Before any lifecycle check: IllegalArgumentException in CREATED too, not IllegalStateException.
        assertFailsWith<IllegalArgumentException> { revokt.publishTestGeneration(install) }
        revokt.start()
        assertFailsWith<IllegalArgumentException> { revokt.publishTestGeneration(install) }
        assertFalse(called)
        assertEquals(emptyMap(), revokt.state.value.dataStates)
    }

    @Test
    fun `a revoked leaf whose serial content starts with a sign byte is Rejected(REVOKED)`() {
        // 0x80 has its high bit set, so DER keeps the leading 00: the pair must carry it as revokt's parser reads it.
        val leaf = FakePki.leaf(serial = byteArrayOf(0, 0x80.toByte(), 0x2a))
        val revokt = started()
        FakeRevokt.setRevoked(revokt, listOf(leaf.revoked))
        val failure = assertNotNull(server(leaf).handshake(revokt.trustManager(delegate)))
        val rejected = assertNotNull(revoktCause(failure)?.verdict)
        assertEquals(Rule.REVOKED, rejected.rejectingRule)
        assertEquals(CrliteQueryResult.REVOKED, rejected.crlite?.result)
        // Without the sign byte it is another serial, so the same leaf is not revoked.
        val other = started()
        FakeRevokt.setRevoked(
            other,
            listOf(RevokedSerial.of(leaf.revoked.issuerSpkiSha256, byteArrayOf(0x80.toByte(), 0x2a))),
        )
        assertNull(server(leaf).handshake(other.trustManager(delegate)))
    }

    @Test
    fun `in CREATED and after close() setRevoked throws IllegalStateException`() {
        val revokt = FakeRevokt.builder().build().also { opened += it }
        assertFailsWith<IllegalStateException> { FakeRevokt.setRevoked(revokt, emptyList()) }
        revokt.start()
        revokt.close()
        assertFailsWith<IllegalStateException> { FakeRevokt.setRevoked(revokt, emptyList()) }
    }

    @Test
    fun `the engine answers in the order testing md gives`() {
        val leaf = FakePki.leaf()
        val listed = query(leaf.revoked, scts = false)
        val listedWithScts = query(leaf.revoked, scts = true)
        val other = FakePki.leaf().revoked
        val engine = FakeEngine()
        val first = engine.replace(listOf(leaf.revoked))
        assertEquals("fake/1", first.generationId)
        assertNull(first.coverageEndMillis)
        assertEquals(CrliteQueryResult.REVOKED, first.query(listed), "a listed pair, whatever the SCTs")
        assertEquals(CrliteQueryResult.REVOKED, first.query(listedWithScts))
        assertEquals(CrliteQueryResult.NO_SCTS, first.query(query(other, scts = false)))
        assertEquals(CrliteQueryResult.NOT_REVOKED, first.query(query(other, scts = true)))
        val second = engine.replace(emptyList())
        assertEquals("fake/2", second.generationId)
        assertEquals(CrliteQueryResult.NO_SCTS, second.query(listed))
        assertEquals(CrliteQueryResult.REVOKED, first.query(listed), "a replaced generation keeps its own set")
        second.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, second.query(listed), "discarded")
        assertEquals(CrliteQueryResult.REVOKED, first.query(listed), "discarding one leaves the other")
        engine.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, first.query(listed), "after close()")
        engine.close()
    }

    @Test
    fun `RevokedSerial checks its sizes, reads both certificates and copies its arrays`() {
        assertFailsWith<IllegalArgumentException> { RevokedSerial.of(ByteArray(31), byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { RevokedSerial.of(ByteArray(32), ByteArray(0)) }
        val zeroLed = byteArrayOf(0, 0x80.toByte(), 1)
        for (serial in listOf(FakePki.nextSerial(), zeroLed)) {
            val leaf = FakePki.leaf(serial = serial)
            assertContentEquals(serial, leaf.certificate.serialNumber.toByteArray())
            val spki = FakePki.ca.certificate.publicKey.encoded
            assertEquals(RevokedSerial.of(sha256(spki), serial), RevokedSerial.of(leaf.certificate, leaf.issuer))
        }
        val hash = ByteArray(32) { it.toByte() }
        val value = RevokedSerial.of(hash, byteArrayOf(5))
        hash[0] = 9
        value.issuerSpkiSha256[1] = 9
        value.serial[0] = 9
        assertContentEquals(ByteArray(32) { it.toByte() }, value.issuerSpkiSha256)
        assertContentEquals(byteArrayOf(5), value.serial)
        assertTrue(value == RevokedSerial.of(ByteArray(32) { it.toByte() }, byteArrayOf(5)))
        assertFalse(value == RevokedSerial.of(ByteArray(32) { it.toByte() }, byteArrayOf(0, 5)))
    }

    /** A test-data engine that reads V3, which the hook must refuse: its data could then be a seed's or a sync's. */
    private class ReadingTestEngine : TestDataEngine {
        override val formats: Set<FilterFormat> get() = setOf(FilterFormat.V3)

        override fun prepare(generation: GenerationFiles): PreparedGeneration = error("not used")

        override fun close() = Unit
    }

    /** A store backend in memory that counts writes and deletes, so a test sees that nothing changed. */
    private class RecordingBackend : StorageBackend {
        private val files = ConcurrentHashMap<String, ByteArray>()

        /** Writes and deletes so far. */
        val changes = AtomicInteger()

        override fun read(
            name: String,
            maxBytes: Long,
        ): ByteArray? = files[name]?.copyOf()

        override fun write(
            name: String,
            bytes: ByteArray,
        ) {
            changes.incrementAndGet()
            files[name] = bytes.copyOf()
        }

        override fun delete(name: String) {
            changes.incrementAndGet()
            files.remove(name)
        }

        override fun names(): Set<String> = files.keys.toSet()

        override fun lock(): AutoCloseable = AutoCloseable {}
    }

    private companion object {
        /**
         * The engine's query for [pair], with one SCT when [scts]. The seam's builders are internal to revokt-engine,
         * and revokt-testing has no SCT builder (testing.md), so they are reached by reflection: their members are
         * public in the bytecode, and the built values are revokt's own.
         */
        fun query(
            pair: RevokedSerial,
            scts: Boolean,
        ): CrliteQuery {
            val builder = Class.forName("dev.revokt.CrliteQuery\$Builder").getConstructor().newInstance()
            builder.javaClass.getMethod("issuerSpkiHash", ByteArray::class.java).invoke(builder, pair.issuerSpkiSha256)
            builder.javaClass.getMethod("serial", ByteArray::class.java).invoke(builder, pair.serial)
            if (scts) builder.javaClass.getMethod("sct", CrliteSct::class.java).invoke(builder, sct())
            return builder.javaClass.getMethod("build").invoke(builder) as CrliteQuery
        }

        private fun sct(): CrliteSct {
            val builder = Class.forName("dev.revokt.CrliteSct\$Builder").getConstructor().newInstance()
            builder.javaClass.getMethod("logId", ByteArray::class.java).invoke(builder, ByteArray(32) { 7 })
            builder.javaClass.getMethod("timestampMillis", Long::class.javaPrimitiveType).invoke(builder, 1L)
            return builder.javaClass.getMethod("build").invoke(builder) as CrliteSct
        }
    }
}
