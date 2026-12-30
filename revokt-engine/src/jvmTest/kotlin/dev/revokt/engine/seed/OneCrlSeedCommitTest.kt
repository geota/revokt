// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.RevoktLifecycle
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.seedArchiveUnreadable
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.DatasetSync
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * onecrl.md §2's write everything, then publish once (B172, B178): the commit gate passes the archive whole before
 * either part writes, staging `CRLITE`'s verified attachments as unreferenced blobs that its install reads (the archive
 * is never read again), and the `ONECRL` part writes between `CRLITE`'s `prepare` and its publish, so that one publish
 * carries both datasets, at `start()` and at `resetStoredData()`.
 */
internal class OneCrlSeedCommitTest : OneCrlSeedFixture() {
    /** A runtime over [scripted] started at [now], with its opens reset to 0. */
    private fun started(
        scripted: Scripted,
        verifier: SignatureVerifier = this.verifier,
    ): CrliteRuntime {
        val runtime = runtime(scripted.source, verifier = verifier)
        start(runtime)
        scripted.opens = 0
        return runtime
    }

    /** The newer seed a reset re-runs: both parts an hour on. */
    private fun newer(): ByteArray = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes()

    /** The offset of the second `attachments/` local header in [bytes]: a cut there delivers one attachment whole. */
    private fun secondAttachment(bytes: ByteArray): Int {
        val name = "attachments/".toByteArray()
        val headers =
            (0 until bytes.size - 30 - name.size).filter { i ->
                bytes[i] == 0x50.toByte() &&
                    bytes[i + 1] == 0x4b.toByte() &&
                    bytes[i + 2] == 3.toByte() &&
                    bytes[i + 3] == 4.toByte() &&
                    name.indices.all { bytes[i + 30 + it] == name[it] }
            }
        assertTrue(headers.size >= 2, "the seed carries two attachments")
        return headers[1]
    }

    /** [bytes] up to the second attachment, then a fault: one attachment delivered before the source fails. */
    private fun cutAfterFirst(bytes: ByteArray): InputStream {
        val cut = secondAttachment(bytes)
        return object : InputStream() {
            var pos = 0

            override fun read(): Int {
                if (pos >= cut) throw IOException("the disk went away after one attachment")
                return bytes[pos++].toInt() and 0xff
            }
        }
    }

    /** [bytes] whole, then a close that throws. */
    private fun closeThrows(bytes: ByteArray): InputStream =
        object : ByteArrayInputStream(bytes) {
            override fun close(): Unit = throw IOException("the close failed")
        }

    /** The `CRLITE` generation handshakes query. */
    private fun CrliteRuntime.handle(): CrliteHandle? = snapshot.snapshot.crlite

    private fun CrliteRuntime.seedUnreadable(): List<Dataset?> =
        state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now)
            .warnings
            .filter { it.code == WarningCode.SEED_UNREADABLE }
            .map { it.dataset }

    @Test
    fun `a start whose archive fails after delivering one attachment writes neither part, one blob unreferenced`() {
        // A start opens the seed twice for start()'s header check, once more for the read, which continues from the
        // header's archive (#567), and once for the gate.
        val bytes = seed2().bytes()
        val scripted = Scripted(bytes)
        scripted.fault = 3 to { cutAfterFirst(it) }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertEquals(4, scripted.opens, "the gate's pass was reached, and no other pass followed")
        assertEquals(1, store.blobNames().size, "the one attachment delivered is staged, unreferenced")
        assertEquals(emptySet(), store.generationNames(), "no CRLite generation file")
        assertEquals(emptySet(), oneCrlStore.generationNames(), "no OneCRL generation file")
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(listOf(Dataset.CRLITE), runtime.seedUnreadable(), "reported once, as the seed's")
    }

    @Test
    fun `a reset over an archive that fails after one attachment writes neither part, one blob unreferenced`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        scripted.bytes = newer()
        // The reset's read takes 3 opens, the commit gate the 4th.
        scripted.fault = 3 to { cutAfterFirst(it) }
        runtime.reset { now + hour }
        assertEquals(4, scripted.opens, "the gate's pass was reached, and no other pass followed")
        assertEquals(1, store.blobNames().size, "the one attachment delivered is staged, unreferenced")
        assertEquals(emptySet(), store.generationNames())
        assertEquals(emptySet(), oneCrlStore.generationNames())
        // A seed that does not load is a re-run that resolved with no generation: the empty snapshot (spec §4
        // resetStoredData()), never a part of the faulted archive.
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
    }

    @Test
    fun `a close that throws after the gate read the archive whole is the archive's fault - neither part writes`() {
        val scripted = Scripted(seed2().bytes())
        scripted.fault = 3 to { closeThrows(it) }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertEquals(4, scripted.opens)
        assertEquals(emptySet(), store.generationNames())
        assertEquals(emptySet(), oneCrlStore.generationNames())
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(listOf(Dataset.CRLITE), runtime.seedUnreadable())
        assertTrue(runtime.seedArchiveUnreadable(), "the commit gate's fault is the whole archive's (#567)")
    }

    @Test
    fun `a malformed blob the CRLite install repairs is CRLite's one store failure, never OneCRL's too`() {
        val scripted = Scripted(seed2().bytes())
        storage.inner.write("crlite/compat/blobs/${full.hash}", byteArrayOf(1))
        val runtime = runtime(scripted.source)
        start(runtime)
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId, "both parts installed from one read")
        assertEquals(1L, runtime.counters.snapshot(trustManagerCount = 0).storeFailures)
    }

    @Test
    fun `a blob write that fails is the store's - the archive passed whole, so OneCRL installs`() {
        val scripted = Scripted(seed2().bytes())
        storage.failWrite = { if (it.startsWith("crlite/compat/blobs/")) IOException("full") else null }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertEquals(4, scripted.opens, "the install read no archive")
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(emptyList(), runtime.seedUnreadable(), "no archive fault")
        assertFalse(runtime.seedArchiveUnreadable())
    }

    @Test
    fun `a blob write that fails beside a close that throws - the source's fault wins and neither part writes`() {
        val scripted = Scripted(seed2().bytes())
        scripted.fault = 3 to { closeThrows(it) }
        storage.failWrite = { if (it.startsWith("crlite/compat/blobs/")) IOException("full") else null }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertEquals(4, scripted.opens, "the pass went on to its close after the store failed")
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(emptySet(), oneCrlStore.generationNames())
        assertEquals(listOf(Dataset.CRLITE), runtime.seedUnreadable())
    }

    @Test
    fun `a start beside current stored generations skips the seed and never inflates an attachment`() {
        // An install into an empty store: the header (2), the read from its archive (1) and the commit gate's pass (1), which stages
        // the attachments its install reads. Beside the seed's own stored generations nothing is written, so no gate.
        val scripted = Scripted(seed2().bytes())
        start(runtime(scripted.source))
        assertEquals(4, scripted.opens, "an install: the header, the read and the commit gate")
        val before = contents()
        reset(keepStore = true)
        scripted.opens = 0
        val again = runtime(scripted.source)
        start(again)
        assertEquals(3, scripted.opens, "skipped: the header and the read alone, no commit gate")
        assertNotNull(again.dataset(Dataset.CRLITE)?.generationId)
        assertNotNull(again.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(before, contents(), "nothing written")
    }

    @Test
    fun `a handshake during a blocked OneCRL write sees the old generation, at start and at a reset`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = runtime(scripted.source)
        val seen = ArrayList<CrliteHandle?>()
        val atFlip = ArrayList<String?>()
        // The OneCRL generation write, paused: what a handshake reads then. CRLite's pointer flip follows its publish:
        // what that publish carried.
        storage.failWrite = {
            if (it.startsWith("onecrl/all/generations/")) {
                seen += runtime.handle()
                assertEquals(1, store.generationNames().size, "CRLite's generation file is written before")
            }
            if (it == pointerKey) atFlip += runtime.dataset(Dataset.ONECRL)?.generationId
            null
        }
        start(runtime)
        assertEquals(listOf<CrliteHandle?>(null), seen, "none published")
        assertEquals(listOf<String?>("$oneTs"), atFlip, "CRLite's publish carried OneCRL")
        val first = assertNotNull(runtime.handle())
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId, "one publish carried both")
        seen.clear()
        atFlip.clear()
        scripted.bytes = newer()
        runtime.reset { now + hour }
        assertEquals(listOf<CrliteHandle?>(first), seen, "the old generation under the old snapshot")
        assertEquals(listOf<String?>("${oneTs + hour}"), atFlip, "the reset's publish carried OneCRL")
        assertEquals("${ts + hour}/${delta.id}", runtime.handle()?.generationId)
        assertEquals("${oneTs + hour}", runtime.dataset(Dataset.ONECRL)?.generationId)
    }

    @Test
    fun `close() during the reset's first OneCRL write lets the unit finish - both new generations, one swap`() {
        // By its interrupt and by its signal alone. The write was admitted before either, so OneCRL's other writes and
        // CRLite's publish follow, as at start() (B179).
        val latches: List<Pair<String, (CrliteRuntime) -> Unit>> =
            listOf("interrupt" to { _ -> Thread.currentThread().interrupt() }, "cancelSyncs" to { it.cancelSyncs() })
        for ((name, latch) in latches) {
            storage.inner.names().forEach(storage.inner::delete)
            val scripted = Scripted(seed2().bytes())
            val runtime = started(scripted)
            val epoch = runtime.snapshot.snapshot.generationEpoch
            scripted.bytes = newer()
            storage.failWrite = {
                if (it.startsWith("onecrl/all/generations/")) latch(runtime)
                null
            }
            try {
                assertNull(runtime.reset { now + hour }.failure, name)
                assertEquals(name == "interrupt", Thread.currentThread().isInterrupted, "$name: an interrupt is kept")
                assertEquals("${ts + hour}/${delta.id}", runtime.handle()?.generationId, name)
                assertEquals("${oneTs + hour}", runtime.dataset(Dataset.ONECRL)?.generationId, name)
                assertEquals(epoch + 1, runtime.snapshot.snapshot.generationEpoch, name)
            } finally {
                Thread.interrupted()
                storage.failWrite = { null }
            }
        }
    }

    /**
     * A reset whose OneCRL write of [key] throws an [IOException], close() signalled by the test before the throw, or
     * ([late]) once the part's load ended with it, no thread interrupted: the old snapshot stays and the candidate is
     * closed. The source's sync never succeeds; it is there for its chain, whose load hook runs before the publish check.
     */
    private fun assertFailedWriteUnderClose(
        key: String,
        late: Boolean,
    ) {
        val name = "$key late=$late"
        storage.inner.names().forEach(storage.inner::delete)
        val scripted = Scripted(seed2().bytes())
        val built = ArrayList<DatasetSync>()
        val server = Server().also { it.overrides[monitor] = { response(503) } }
        val runtime = runtime(scripted.source, server, built = built)
        start(runtime)
        val engine = runtime.engine as TestEngine
        val before = runtime.snapshot.snapshot
        scripted.bytes = newer()
        val chain = built.single { it.dataset == Dataset.ONECRL }.chain
        val keep = chain.onSeedLoad
        val events = ArrayList<String>()
        val signal = {
            events += "signal"
            runtime.cancelSyncs()
        }
        storage.failWrite = {
            if (it == key) {
                if (!late) signal()
                events += "throw"
                IOException("disk full")
            } else {
                null
            }
        }
        chain.onSeedLoad = {
            keep(it)
            if (late) signal()
        }
        try {
            assertIs<IllegalStateException>(runtime.reset { now + hour }.failure, name)
            assertEquals(if (late) listOf("throw", "signal") else listOf("signal", "throw"), events, name)
            assertSame(before, runtime.snapshot.snapshot, "$name: both old generations stay")
            assertEquals(listOf("${ts + hour}/${delta.id}"), engine.closed, "$name: only the candidate is discarded")
            assertIs<StoreRead.Absent>(store.pointer(), "$name: CRLite's pointer is not written")
        } finally {
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a OneCRL write that fails with close() already signalled keeps the reset's old generations`() {
        for (key in listOf("onecrl/all/current", "onecrl/all/updater.json")) assertFailedWriteUnderClose(key, false)
    }

    @Test
    fun `close() signalled after a OneCRL write failed and before the publish keeps the reset's old generations`() {
        for (key in listOf("onecrl/all/current", "onecrl/all/updater.json")) assertFailedWriteUnderClose(key, true)
    }

    @Test
    fun `a OneCRL read unresolved after CRLite's prepare stops the publish - both old generations stay`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        // The reset's probe reads the OneCRL pointer; the part's own read, between CRLite's prepare and publish,
        // throws.
        var reads = 0
        storage.failRead = { if (it == "onecrl/all/current" && reads++ > 0) IOException("disk") else null }
        try {
            runtime.reset { now + hour }
            assertTrue(reads > 1, "the part's read ran")
            assertSame(held, runtime.handle(), "never published")
            assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
            assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
        } finally {
            storage.failRead = { null }
        }
    }

    @Test
    fun `an interrupt set by CRLite's prepare stops the reset before OneCRL writes - both old generations stay`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val engine = runtime.engine as TestEngine
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        engine.onPrepare = { Thread.currentThread().interrupt() }
        try {
            runtime.reset { now + hour }
            assertTrue(Thread.currentThread().isInterrupted, "the interrupt is kept")
            assertEquals(emptySet(), oneCrlStore.generationNames(), "no OneCRL write once the cancel is visible")
            assertSame(held, runtime.handle(), "never published")
            assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
            assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `close()'s signal without an interrupt stops the reset before OneCRL writes - both old generations stay`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        runtime.cancelSyncs()
        val end = runtime.reset { now + hour }
        assertFalse(Thread.currentThread().isInterrupted)
        assertNotNull(end.failure, "the reset fails")
        assertEquals(emptySet(), oneCrlStore.generationNames(), "no OneCRL write")
        assertSame(held, runtime.handle(), "never published")
        assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
        assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
    }

    @Test
    fun `a fatal error in OneCRL's pointer write stops CRLite's publish and fails the reset`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        storage.failWrite = { if (it == "onecrl/all/current") OutOfMemoryError("injected") else null }
        try {
            val end = runtime.reset { now + hour }
            assertIs<OutOfMemoryError>(end.fatal, "the reset fails with the fatal error")
            assertSame(held, runtime.handle(), "never published")
            assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
            assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
        } finally {
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a fatal coverage getter in a reset keeps both old generations, writes no OneCRL and fails the call`() {
        // The getter alone, beside close()'s latched signal, and beside the thread's interrupt flag. It runs before the
        // one publish, so nothing it does can part the datasets (#576).
        val latches: List<Pair<String, (CrliteRuntime) -> Unit>> =
            listOf(
                "alone" to { _ -> },
                "cancelSyncs" to { it.cancelSyncs() },
                "interrupt" to { _ -> Thread.currentThread().interrupt() },
            )
        for ((name, latch) in latches) {
            storage.inner.names().forEach(storage.inner::delete)
            val scripted = Scripted(seed2().bytes())
            val runtime = started(scripted)
            val engine = runtime.engine as TestEngine
            val before = runtime.snapshot.snapshot
            scripted.bytes = newer()
            var ran = 0
            engine.coverageEnd = {
                ran++
                latch(runtime)
                throw OutOfMemoryError("injected")
            }
            try {
                val end = runtime.reset { now + hour }
                assertEquals(1, ran, "$name: the getter ran")
                assertIs<OutOfMemoryError>(end.fatal, "$name: the fatal error reaches the caller")
                assertSame(before, runtime.snapshot.snapshot, "$name: both old generations stay")
                assertEquals(listOf("${ts + hour}/${delta.id}"), engine.closed, "$name: the candidate is discarded")
                assertEquals(emptySet(), oneCrlStore.generationNames(), "$name: no OneCRL write")
                assertIs<StoreRead.Absent>(store.pointer(), "$name: no flip")
            } finally {
                Thread.interrupted()
            }
        }
    }

    /** A verifier that throws a fatal error on the OneCRL part's content signature once [armed]. */
    private class OneCrlFatal(
        private val inner: SignatureVerifier,
    ) : SignatureVerifier by inner {
        var armed = false
        var fire: () -> Unit = {}

        override fun verify(
            sigAlg: ByteArray,
            spki: ByteArray,
            message: ByteArray,
            signature: ByteArray,
        ): VerifyResult {
            if (armed && "issuerName" in message.decodeToString()) {
                fire()
                throw OutOfMemoryError("injected: OneCRL verification")
            }
            return inner.verify(sigAlg, spki, message, signature)
        }
    }

    /**
     * A reset with a fatal error injected at one source ([name]): [arm] installs it, calling `fire` the moment it
     * throws. Fatal first: it reaches the caller, no OneCRL write follows it, and both old
     * generations stay published; a staging write's counts its store failure.
     */
    private class FatalSource(
        val name: String,
        val countsStore: Boolean = false,
        val arm: OneCrlSeedCommitTest.(Scripted, TestEngine, OneCrlFatal, () -> Unit) -> Unit,
    )

    private fun oom(
        fire: () -> Unit,
        where: String,
    ): Nothing {
        fire()
        throw OutOfMemoryError("injected: $where")
    }

    @Test
    fun `fatal first - a fatal error at each source fails the reset with it, and no OneCRL write follows it`() {
        val blob: (String) -> Boolean = { it.startsWith("crlite/compat/blobs/") }
        val sources =
            listOf(
                FatalSource("a CRLite staging write", countsStore = true) { _, _, _, fire ->
                    writeFault = { if (blob(it)) oom(fire, "staging") else null }
                },
                FatalSource("a staging write beside a close that throws", countsStore = true) { scripted, _, _, fire ->
                    writeFault = { if (blob(it)) oom(fire, "staging") else null }
                    // The reset's read takes 3 opens; the commit gate's pass, the 4th, then fails at its close.
                    scripted.fault = 3 to { closeThrows(it) }
                },
                FatalSource("the archive's close") { scripted, _, _, fire ->
                    scripted.fault = 3 to { bytes ->
                        object : ByteArrayInputStream(bytes) {
                            override fun close(): Unit = oom(fire, "close")
                        }
                    }
                },
                FatalSource("the OneCRL part's verification") { _, _, verifier, fire ->
                    verifier.fire = fire
                    verifier.armed = true
                },
                FatalSource("CRLite's generation write") { _, _, _, fire ->
                    writeFault = { if (it.startsWith("crlite/compat/generations/")) oom(fire, "generation") else null }
                },
                FatalSource("CRLite's prepare") { _, engine, _, fire ->
                    engine.onPrepare = { oom(fire, "prepare") }
                },
                FatalSource("the coverage getter") { _, engine, _, fire ->
                    engine.coverageEnd = { oom(fire, "coverage") }
                },
            )
        for (source in sources) {
            storage.inner.names().forEach(storage.inner::delete)
            val verifier = OneCrlFatal(this.verifier)
            val scripted = Scripted(seed2().bytes())
            val runtime = started(scripted, verifier)
            val engine = runtime.engine as TestEngine
            val held = runtime.handle()
            val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
            val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
            val failures = runtime.counters.storeFailureCount
            scripted.bytes = newer()
            var fired = false
            val after = ArrayList<String>()
            writeFault = { null }
            source.arm(this, scripted, engine, verifier) { fired = true }
            storage.failWrite = { key ->
                if (fired && key.startsWith("onecrl/")) after += key
                writeFault(key)
            }
            try {
                val end = runtime.reset { now + hour }
                assertTrue(fired, "${source.name}: the fault fired")
                assertIs<OutOfMemoryError>(end.fatal, "${source.name}: the fatal error reaches the caller")
                assertEquals(end.fatal, end.failure, "${source.name}: never a success")
                assertEquals(emptyList(), after, "${source.name}: no OneCRL write after it")
                assertSame(held, runtime.handle(), "${source.name}: never published")
                assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId, source.name)
                assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId, source.name)
                if (source.countsStore) {
                    assertTrue(runtime.counters.storeFailureCount > failures, "${source.name}: a store failure")
                }
            } finally {
                storage.failWrite = { null }
                writeFault = { null }
                verifier.armed = false
            }
        }
    }

    /** The store write fault a [FatalSource] arms, beside the test's own write tracking. */
    private var writeFault: (String) -> Throwable? = { null }

    @Test
    fun `a cancellation latched by OneCRL's generation-key read writes no generation file`() {
        assertNoOneCrlWriteAfter(read = { it.startsWith("onecrl/all/generations/") })
    }

    @Test
    fun `a cancellation latched by OneCRL's pointer write never parts it from its updater_json`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        scripted.bytes = newer()
        storage.failWrite = {
            if (it == "onecrl/all/current") runtime.cancelSyncs()
            null
        }
        try {
            assertNull(runtime.reset { now + hour }.failure, "the admitted unit finished")
            assertIs<StoreRead.Found<*>>(oneCrlStore.pointer())
            assertIs<StoreRead.Found<*>>(oneCrlStore.updater(now + hour), "updater.json with the pointer")
            assertEquals("${oneTs + hour}", runtime.dataset(Dataset.ONECRL)?.generationId)
            assertEquals("${ts + hour}/${delta.id}", runtime.handle()?.generationId)
        } finally {
            storage.failWrite = { null }
        }
    }

    /**
     * A reset in which close() latches during the first OneCRL store [read] that matches (the call itself
     * returns normally): no OneCRL write follows it, CRLite never publishes, the reset fails and both old generations
     * stay published.
     */
    private fun assertNoOneCrlWriteAfter(read: (String) -> Boolean) {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        var latched = false
        val after = ArrayList<String>()
        storage.failRead = {
            if (!latched && read(it)) {
                latched = true
                runtime.cancelSyncs()
            }
            null
        }
        storage.failWrite = {
            if (latched && it.startsWith("onecrl/")) after += it
            null
        }
        try {
            val end = runtime.reset { now + hour }
            assertTrue(latched, "the latch ran")
            assertNotNull(end.failure, "the reset fails")
            assertEquals(emptyList(), after, "no OneCRL write after the cancellation")
            assertSame(held, runtime.handle(), "never published")
            assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
            assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
        } finally {
            storage.failRead = { null }
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a fatal error in OneCRL's generation write stops CRLite's publish and fails the reset`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        storage.failWrite = { if (it.startsWith("onecrl/all/generations/")) OutOfMemoryError("injected") else null }
        try {
            val end = runtime.reset { now + hour }
            assertIs<OutOfMemoryError>(end.fatal, "the reset fails with the fatal error")
            assertSame(held, runtime.handle(), "never published")
            assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
            assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
        } finally {
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a cancellation latched during OneCRL's store read stops its writes - both old generations stay`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val held = runtime.handle()
        val crlite = runtime.dataset(Dataset.CRLITE)?.generationId
        val oneCrl = runtime.dataset(Dataset.ONECRL)?.generationId
        scripted.bytes = newer()
        // The reset's probe reads the OneCRL pointer first; close() latches during the part's own read of it, after
        // CRLite's prepare, and the read returns normally.
        var reads = 0
        val writes = ArrayList<String>()
        storage.failRead = {
            if (it == "onecrl/all/current" && reads++ == 1) runtime.cancelSyncs()
            null
        }
        storage.failWrite = {
            if (it.startsWith("onecrl/")) writes += it
            null
        }
        try {
            val end = runtime.reset { now + hour }
            assertTrue(reads > 1, "the part's read ran")
            assertNotNull(end.failure, "the reset fails")
            assertEquals(emptyList(), writes, "no OneCRL write after the cancellation")
            assertSame(held, runtime.handle(), "never published")
            assertEquals(crlite, runtime.dataset(Dataset.CRLITE)?.generationId)
            assertEquals(oneCrl, runtime.dataset(Dataset.ONECRL)?.generationId)
        } finally {
            storage.failRead = { null }
            storage.failWrite = { null }
        }
    }

    @Test
    fun `an archive fault is reported once across the re-check's store re-read and its load`() {
        val scripted = Scripted(seed2().bytes())
        storage.failRead = { if (it == pointerKey) IOException("disk") else null }
        val runtime = runtime(scripted.source)
        start(runtime)
        storage.failRead = { null }
        scripted.opens = 0
        // The re-check's read takes 3 opens; the commit gate, the store re-read's install, the 4th.
        scripted.fault = 3 to { cutAfterFirst(it) }
        recording.messages.clear()
        runtime.syncStep(now + hour)
        assertEquals(4, scripted.opens, "the gate's pass was reached once")
        val reports = recording.messages.count { it.second.contains("the seed is unreadable") }
        assertEquals(1, reports, "one report")
    }

    @Test
    fun `an interrupt after CRLite's reset install published completes the swap, never splits it`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        scripted.bytes = newer()
        // The pointer write after the publish is interrupted.
        storage.failWrite = { if (it == pointerKey) InterruptedException("interrupted") else null }
        try {
            runtime.reset { now + hour }
            assertTrue(Thread.currentThread().isInterrupted, "the interrupt is kept")
            assertEquals("${ts + hour}/${delta.id}", runtime.handle()?.generationId, "the new generation is served")
            assertEquals("${oneTs + hour}", runtime.dataset(Dataset.ONECRL)?.generationId, "with OneCRL's")
        } finally {
            Thread.interrupted()
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a sync's re-reads share one seed read, and an intermediates-only retry reads no seed`() {
        // CRLite and OneCRL both unresolved at start: the sync re-reads both from one read (3 opens) and one commit
        // gate (1), whose staged blobs CRLite's install reads.
        val server = Server()
        serveOneCrl(server, OneCrlPart())
        val scripted = Scripted(seed2().bytes())
        storage.failRead = { if (it == pointerKey || it == "onecrl/all/current") IOException("disk") else null }
        val both = runtime(scripted.source, server)
        start(both)
        storage.failRead = { null }
        scripted.opens = 0
        both.syncStep(now + hour)
        assertEquals(4, scripted.opens, "one shared read")
        // Only intermediates unresolved: the retry opens no archive.
        storage.inner.names().forEach(storage.inner::delete)
        val preloadOnly = Scripted(seed2().bytes())
        storage.failRead = { if (it == "intermediates/all/current") IOException("disk") else null }
        val runtime = runtime(preloadOnly.source, server, intermediates = true)
        start(runtime)
        storage.failRead = { null }
        preloadOnly.opens = 0
        runtime.syncStep(now + hour)
        assertEquals(0, preloadOnly.opens, "an intermediates retry reads no seed")
    }
}
