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
    }

    @Test
    fun `the preset validates with no source as its one warning, starts with no channel and is ready once started`() {
        val revokt = FakeRevokt.builder().open()
        val diagnostics = revokt.validate(Enforcement.ENFORCE).map { it.code to it.severity }
        assertEquals(listOf(DiagnosticCode.NO_REVOCATION_SOURCE to Severity.WARNING), diagnostics)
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
        assertEquals(emptySet(), verdict.firedRules)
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
        assertEquals(0, revokt.counters().evaluations)
    }

    @Test
    fun `a seed added to the preset is SEED_UNREADABLE, the engine listing no format, and installs nothing`() {
        // The preset keeps DEFAULT's NO_DATA = REJECT but requires no dataset, so the seed is never the sole local
        // source of a required dataset and start() succeeds with a warning under every enforcement, ENFORCE included
        // (spec §4 S bullet): a dataset that is not required never produces NO_DATA.
        // The archive is read more than once (spec §6.5: each read checks it is the first pass's), so every open
        // returns the same bytes (#500).
        val archive = seedArchive(CrliteChannel.DEFAULT, "V3")
        for (enforcement in listOf(Enforcement.ENFORCE, Enforcement.OBSERVE)) {
            val revokt =
                FakeRevokt
                    .builder()
                    .enforcement(enforcement)
                    .channel(CrliteChannel.DEFAULT)
                    .seed(SeedSource.of { archive.inputStream() })
                    .open()
            revokt.start()
            val state = revokt.state.value
            val warning = state.warnings.single { it.code == WarningCode.SEED_UNREADABLE }
            // The archive's header is well formed and its filter format is V3: the engine's empty list stops it.
            assertTrue("filterFormat" in warning.message, "$enforcement: ${warning.message}")
            assertNull(state.dataStates.getValue(Dataset.CRLITE).generationId, "$enforcement")
        }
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
        /** The seed archive's entry time, the header's `recordsLastModified`. */
        const val ENTRY_TIME_MILLIS = 1_700_000_000_000L

        /**
         * A seed archive whose `seed.json` passes every header check but the engine's format list (spec §6.5): seed
         * format 1, engine floor 1, `CRLITE`, [filterFormat], [channel]. The other fixed entries are empty, since the
         * load stops at the header. Stored entries, so no data descriptor, each with a fixed time: an entry without one
         * takes the clock's, so two calls could differ (#500).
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
                    entry.time = ENTRY_TIME_MILLIS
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
