// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.testing

import dev.revokt.CrliteChannel
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.FilterFormat
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktInternalApi
import dev.revokt.SeedSource
import dev.revokt.Severity
import dev.revokt.Verdict
import dev.revokt.WarningCode
import dev.revokt.jsse.Revokt
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayOutputStream
import java.security.cert.CertificateException
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `FakeRevokt.builder()`, the preset (spec testing.md "The preset", test-plan.md `FakeRevoktTest`): SunJSSE over a
 * loopback `SSLServerSocket`, certificates minted by [FakePki] and checked by the default `JcaSignatureVerifier`.
 */
@Timeout(60)
class FakeRevoktTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterEach
    fun closeAll() {
        opened.asReversed().forEach { it.close() }
    }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun server(leaf: FakePki.Leaf): LoopbackServer = LoopbackServer(leaf).also { opened += it }

    @Test
    fun `two builder() calls give distinct builders, each with its own in-memory store and engine`() {
        val first = FakeRevokt.builder()
        val second = FakeRevokt.builder()
        assertNotSame(first, second)
        // One engine joins one Revokt only, and one store serves one started instance at a time (spec §3.2, §4): both
        // build and start, so neither the engine nor the store is shared.
        val a = first.open()
        val b = second.open()
        a.start()
        b.start()
        assertTrue("engine=fake" in a.toString(), "$a")
        assertTrue("engine=fake" in b.toString(), "$b")
        val engine = FakeEngine()
        assertEquals("fake", engine.name)
        assertEquals(emptySet<FilterFormat>(), engine.formats)
        assertNull(engine.coverageEndMillis)
    }

    @Test
    fun `the preset validates clean, starts with no channel and is ready once started`() {
        val revokt = FakeRevokt.builder().open()
        assertEquals(emptyList(), revokt.validate(Enforcement.ENFORCE))
        revokt.start()
        assertTrue(revokt.state.value.ready)
        assertEquals(emptyMap(), revokt.state.value.dataStates, "no CRLite source, so no dataset")
        assertTrue("channel=null" in revokt.toString(), "$revokt")
    }

    @Test
    fun `a second build() of one builder throws`() {
        val builder = FakeRevokt.builder()
        builder.open()
        assertFailsWith<IllegalArgumentException> { builder.build() }
    }

    @Test
    fun `a chain the delegate accepts is Accepted under ENFORCE with no rule fired`() {
        val revokt = FakeRevokt.builder().open()
        val events = Events()
        revokt.addListener(events) { it.run() }
        revokt.start()
        val manager = revokt.trustManager(FakePki.delegate())
        val server = server(FakePki.leaf())
        assertNull(server.handshake(manager))
        val verdict = assertIs<Verdict.Accepted>(events.all.single().verdict)
        assertEquals(emptySet(), verdict.rules)
        assertEquals(CrliteQueryResult.NO_DATA, verdict.crlite?.result, "no generation, so the engine is not asked")
    }

    @Test
    fun `a chain the delegate rejects fails with the delegate's CertificateException and no verdict`() {
        val revokt = FakeRevokt.builder().open()
        val events = Events()
        revokt.addListener(events) { it.run() }
        revokt.start()
        val manager = revokt.trustManager(FakePki.delegate())
        val server = server(FakePki.leaf(by = FakePki.stranger))
        val failure = assertNotNull(server.handshake(manager))
        assertNull(revoktCause(failure))
        assertTrue(generateSequence<Throwable>(failure) { it.cause }.any { it is CertificateException }, "$failure")
        assertEquals(emptyList(), events.all)
        assertEquals(0, revokt.status().evaluations)
    }

    @Test
    fun `a seed added to the preset is SEED_UNREADABLE, the engine listing no format, and installs nothing`() {
        fun withSeed(enforcement: Enforcement): Revokt =
            FakeRevokt
                .builder()
                .enforcement(enforcement)
                .channel(CrliteChannel.DEFAULT)
                .seed(SeedSource.of { seedArchive(CrliteChannel.DEFAULT, "V3").inputStream() })
                .open()
        // The preset keeps DEFAULT's NO_DATA = REJECT, so under ENFORCE the seed is the sole local source, and start()
        // throws (spec §4 S bullet).
        val enforced = withSeed(Enforcement.ENFORCE)
        val thrown = assertFailsWith<IllegalStateException> { enforced.start() }
        assertTrue("SEED_UNREADABLE" in thrown.message.orEmpty(), thrown.message)
        val observed = withSeed(Enforcement.OBSERVE)
        observed.start()
        val state = observed.state.value
        val warning = state.warnings.single { it.code == WarningCode.SEED_UNREADABLE }
        // The archive's header is well formed and its filter format is V3: what stops it is the engine's empty list.
        assertTrue("filterFormat" in warning.message, warning.message)
        assertNull(state.dataStates.getValue(Dataset.CRLITE).generationId)
    }

    @Test
    fun `remoteSettings added to the preset is a FORMAT_UNSUPPORTED error under ENFORCE`() {
        val revokt =
            FakeRevokt
                .builder()
                .channel(CrliteChannel.DEFAULT)
                .remoteSettings(MozillaRemoteSettings.DEFAULT)
                .open()
        val diagnostic = revokt.validate(Enforcement.ENFORCE).single { it.code == DiagnosticCode.FORMAT_UNSUPPORTED }
        assertEquals(Severity.ERROR, diagnostic.severity)
    }

    private companion object {
        /**
         * A seed archive whose `seed.json` passes every header check but the engine's format list (spec §6.5): seed
         * format 1, engine floor 1, `CRLITE`, [filterFormat], [channel]. The other fixed entries are empty, since the
         * load stops at the header. Stored entries, so no data descriptor.
         */
        fun seedArchive(
            channel: CrliteChannel,
            filterFormat: String,
        ): ByteArray {
            val header =
                """{"seedFormat":1,"channel":"${channel.name}","dataset":"CRLITE","filterFormat":"$filterFormat",""" +
                    """"recordsLastModified":1700000000000,"engineFloor":1}"""
            val out = ByteArrayOutputStream()
            ZipOutputStream(out).use { zip ->
                for ((name, bytes) in listOf(
                    "seed.json" to header.encodeToByteArray(),
                    "records.json" to ByteArray(0),
                    "signature" to ByteArray(0),
                    "x5u.pem" to ByteArray(0),
                    "index.bin" to ByteArray(0),
                )) {
                    val entry = ZipEntry(name)
                    entry.method = ZipEntry.STORED
                    entry.size = bytes.size.toLong()
                    entry.compressedSize = bytes.size.toLong()
                    entry.crc = CRC32().apply { update(bytes) }.value
                    zip.putNextEntry(entry)
                    zip.write(bytes)
                    zip.closeEntry()
                }
            }
            return out.toByteArray()
        }
    }
}
