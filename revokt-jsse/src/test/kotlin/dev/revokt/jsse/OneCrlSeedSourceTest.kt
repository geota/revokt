// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.PolicyDiagnostic
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.SeedSource
import dev.revokt.Severity
import dev.revokt.WarningCode
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A `seedFormat` 2 seed as the local source of `ONECRL` (#567; spec §4 V `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA`,
 * `NO_DATA_AT_FLIP` and the S bullet, onecrl.md §2): before `start()` reads the seed's header any seed counts, after it
 * only one whose header names `seedFormat` 2, and `start()` checks the code again once the header is read; with
 * `ONECRL` required under `ENFORCE` and `NO_DATA` rejecting, the seed's `ONECRL` part loads inside `start()`, which
 * throws `SEED_UNREADABLE` when it leaves no `ONECRL` generation.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class OneCrlSeedSourceTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
    }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun Revokt.awaitState(predicate: (RevoktState) -> Boolean): RevoktState =
        runBlocking { withTimeout(10_000) { state.first(predicate) } }

    /** `DEFAULT` with [required] its required datasets: `NO_DATA` rejects. */
    private fun requiring(vararg required: Dataset): RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(required.toSet())
            .build()

    private fun List<PolicyDiagnostic>.noLocalOneCrl(): List<PolicyDiagnostic> =
        filter { it.code == DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA && it.dataset == Dataset.ONECRL }

    private fun seed(bytes: () -> ByteArray?): SeedSource = ScriptedSeed(bytes).source

    @Test
    fun `before start() any seed counts as ONECRL's local source, and no seed does not`() {
        val seeded = bare().seed(seed { headerSeed() }).policy(requiring(Dataset.ONECRL)).open()
        assertEquals(
            emptyList(),
            seeded.validate(Enforcement.ENFORCE).noLocalOneCrl(),
            "start() decides, once it has read the header",
        )
        val none = bare().policy(requiring(Dataset.ONECRL)).open()
        assertEquals(listOf(Severity.ERROR), none.validate(Enforcement.ENFORCE).noLocalOneCrl().map { it.severity })
    }

    @Test
    fun `a required ONECRL beside a seedFormat 1 seed fails start() under ENFORCE once the header is read`() {
        val revokt =
            bare()
                .seed(
                    seed {
                        headerSeed()
                    },
                ).policy(requiring(Dataset.ONECRL))
                .enforcement(Enforcement.ENFORCE)
                .open()
        val e = assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue("${DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA}" in e.message.orEmpty(), e.message)
        assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        // The failed start() forgot its header read: before the next one, any seed counts again (#580 review).
        assertEquals(emptyList(), revokt.validate(Enforcement.ENFORCE).noLocalOneCrl())
    }

    @Test
    fun `under OBSERVE it is a WARNING on state, and the flip to ENFORCE is refused`() {
        val revokt =
            bare()
                .seed(
                    seed {
                        headerSeed()
                    },
                ).policy(requiring(Dataset.ONECRL))
                .enforcement(Enforcement.OBSERVE)
                .open()
        revokt.start()
        val started = revokt.awaitState { s -> s.lifecycle == RevoktLifecycle.STARTED }
        assertEquals(listOf(Severity.WARNING), started.diagnostics.noLocalOneCrl().map { it.severity })
        val e = assertFailsWith<IllegalStateException> { revokt.enforcement = Enforcement.ENFORCE }
        assertTrue("${DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA}" in e.message.orEmpty(), e.message)
        assertEquals(Enforcement.OBSERVE, revokt.enforcement)
    }

    @Test
    fun `a seedFormat 2 seed serves a required ONECRL under ENFORCE, loaded inside start()`() {
        for (required in listOf(setOf(Dataset.ONECRL), setOf(Dataset.CRLITE, Dataset.ONECRL))) {
            val revokt =
                TestSeed
                    .soleSeed(ScriptedSeed({ TestSeed.bytes2 }), CountingEngine())
                    .policy(requiring(*required.toTypedArray()))
                    .open()
            revokt.start()
            val state = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
            val oneCrl = assertNotNull(state.dataStates[Dataset.ONECRL], "$required")
            assertTrue(oneCrl.fromSeed, "$required: $oneCrl")
            assertEquals(2, oneCrl.seedFormat)
            assertEquals(emptyList(), revokt.validate(Enforcement.ENFORCE).noLocalOneCrl(), "$required")
            assertTrue(state.warnings.none { it.code == WarningCode.SEED_UNREADABLE }, "$required: ${state.warnings}")
        }
    }

    @Test
    fun `a start() that failed at the seed's header retries with the repaired seed on the same instance`() {
        val bytes =
            java.util.concurrent.atomic
                .AtomicReference<ByteArray?>(null)
        val revokt =
            TestSeed
                .soleSeed(ScriptedSeed({ bytes.get() }), CountingEngine())
                .policy(requiring(Dataset.ONECRL))
                .open()
        val attempts =
            listOf(
                Triple("an absent seed", null, "${WarningCode.SEED_UNREADABLE}"),
                Triple("an unreadable header", ByteArray(3), "${WarningCode.SEED_UNREADABLE}"),
                Triple("a seedFormat 1 header", TestSeed.bytes, "${DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA}"),
            )
        for ((what, seed, code) in attempts) {
            bytes.set(seed)
            val e = assertFailsWith<IllegalStateException>(what) { revokt.start() }
            assertTrue(code in e.message.orEmpty(), "$what: ${e.message}")
            assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        }
        bytes.set(TestSeed.bytes2)
        revokt.start()
        val state = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        assertTrue(assertNotNull(state.dataStates[Dataset.ONECRL]).fromSeed, "${state.dataStates}")
    }

    @Test
    fun `a seed replaced between the header and the load is unreadable, and the flip to ENFORCE is refused`() {
        // start() reads a seedFormat 2 header; the loader would open a valid seedFormat 1 seed in its place.
        val onLoader = { Thread.currentThread().name.startsWith("revokt-loader-") }
        val revokt =
            TestSeed
                .soleSeed(ScriptedSeed({ if (onLoader()) TestSeed.bytes else TestSeed.bytes2 }), CountingEngine())
                .policy(requiring(Dataset.ONECRL))
                .enforcement(Enforcement.OBSERVE)
                .open()
        revokt.start()
        val state =
            revokt.awaitState { s ->
                s.lifecycle == RevoktLifecycle.STARTED &&
                    s.dataStates.values.none { it.pending }
            }
        assertEquals(null, state.dataStates[Dataset.ONECRL]?.generationId)
        assertEquals(
            null,
            state.dataStates[Dataset.CRLITE]?.generationId,
            "the load is the header's archive or nothing",
        )
        val flip = revokt.validate(Enforcement.ENFORCE)
        assertEquals(
            listOf(Dataset.ONECRL),
            flip
                .filter {
                    it.code == DiagnosticCode.NO_DATA_AT_FLIP && it.severity == Severity.ERROR
                }.map { it.dataset },
        )
        assertFailsWith<IllegalStateException> { revokt.enforcement = Enforcement.ENFORCE }
        assertEquals(Enforcement.OBSERVE, revokt.enforcement)
    }

    @Test
    fun `CRLite's SEED_UNREADABLE counts for ONECRL's NO_DATA_AT_FLIP only after a fault of the whole archive`() {
        fun seedUnreadable(dataset: Dataset) =
            dev.revokt.RevoktWarning
                .Builder()
                .code(WarningCode.SEED_UNREADABLE)
                .dataset(dataset)
                .message("x")
                .build()
        val crlite = seedUnreadable(Dataset.CRLITE)
        assertTrue(crlite.unreadableSourceOf(Dataset.ONECRL, archiveFault = true))
        assertTrue(!crlite.unreadableSourceOf(Dataset.ONECRL, archiveFault = false), "a CRLite part's own fault")
        assertTrue(crlite.unreadableSourceOf(Dataset.CRLITE, archiveFault = false))
        assertTrue(seedUnreadable(Dataset.ONECRL).unreadableSourceOf(Dataset.ONECRL, archiveFault = false))
        assertTrue(!seedUnreadable(Dataset.ONECRL).unreadableSourceOf(Dataset.CRLITE, archiveFault = true))
    }

    @Test
    fun `start() fails again while the ONECRL part does not load, and starts once it is repaired`() {
        // A start() that threw is retried on the same instance: each attempt decodes the part again (fail closed).
        val bytes =
            java.util.concurrent.atomic
                .AtomicReference(headerSeed(seedFormat = 2))
        val revokt =
            TestSeed
                .soleSeed(ScriptedSeed({ bytes.get() }), CountingEngine())
                .policy(requiring(Dataset.ONECRL))
                .open()
        repeat(2) { attempt ->
            val e = assertFailsWith<IllegalStateException>("attempt $attempt") { revokt.start() }
            assertTrue("${WarningCode.SEED_UNREADABLE}" in e.message.orEmpty(), e.message)
            assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        }
        bytes.set(TestSeed.bytes2)
        revokt.start()
        val state = revokt.awaitState { s -> s.dataStates.values.none { it.pending } }
        assertTrue(assertNotNull(state.dataStates[Dataset.ONECRL]).fromSeed, "${state.dataStates}")
    }

    @Test
    fun `a seedFormat 2 seed whose ONECRL part does not load fails start() with SEED_UNREADABLE`() {
        // Only ONECRL is required, so CRLite's part stays the loader's: the throw is the ONECRL part's own decode.
        val revokt =
            bare()
                .seed(seed { headerSeed(seedFormat = 2) })
                .policy(requiring(Dataset.ONECRL))
                .enforcement(Enforcement.ENFORCE)
                .open()
        val e = assertFailsWith<IllegalStateException> { revokt.start() }
        assertTrue("${WarningCode.SEED_UNREADABLE}" in e.message.orEmpty(), e.message)
        assertTrue("ONECRL" in e.message.orEmpty(), e.message)
        assertEquals(RevoktLifecycle.CREATED, revokt.lifecycleNow)
        // An unreadable seed fails at the header, as CRLite's sole seed does.
        val unreadable =
            bare()
                .seed(seed { ByteArray(3) })
                .policy(requiring(Dataset.ONECRL))
                .enforcement(Enforcement.ENFORCE)
                .open()
        val header = assertFailsWith<IllegalStateException> { unreadable.start() }
        assertTrue("${WarningCode.SEED_UNREADABLE}" in header.message.orEmpty(), header.message)
    }

    /** A map store whose reads of `onecrl/all/current` throw: an independent OneCRL store read failure. */
    private class OneCrlReadFails : dev.revokt.engine.store.StorageBackend {
        private val files = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()

        override fun read(
            name: String,
            maxBytes: Long,
        ): ByteArray? {
            if (name == "onecrl/all/current") throw java.io.IOException("the disk refused $name")
            return files[name]?.copyOf()
        }

        override fun write(
            name: String,
            bytes: ByteArray,
        ) {
            files[name] = bytes.copyOf()
        }

        override fun delete(name: String) {
            files.remove(name)
        }

        override fun names(): Set<String> = files.keys.toSet()

        override fun lock(): AutoCloseable = AutoCloseable { }
    }

    /** [TestSeed.bytes2] with one byte of `index.bin` changed: a fault of the CRLite part alone (its index mismatch). */
    private fun crliteIndexFault(): ByteArray {
        val entries = ArrayList<Pair<String, ByteArray>>()
        java.util.zip.ZipInputStream(java.io.ByteArrayInputStream(TestSeed.bytes2)).use { input ->
            generateSequence { input.nextEntry }.forEach { entries += it.name to input.readBytes() }
        }
        val index = entries.single { it.first == "index.bin" }.second
        index[index.size - 1] = (index[index.size - 1] + 1).toByte()
        val out = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(out).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(java.util.zip.ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    @Test
    fun `beside a OneCRL store read failure, only a fault of the whole seed raises ONECRL's NO_DATA_AT_FLIP`() {
        // The same empty, settled ONECRL (its store read fails, so no generation) beside two seed faults reported as
        // CRLITE's: the CRLite part's own index mismatch, then a seed replaced between the header and the load.
        val onLoader = { Thread.currentThread().name.startsWith("revokt-loader-") }
        val partFault = crliteIndexFault()
        val cases =
            listOf<Pair<String, () -> ByteArray>>(
                "a CRLite part's own fault" to { partFault },
                "a fault of the whole archive" to { if (onLoader()) TestSeed.bytes else TestSeed.bytes2 },
            )
        for ((what, bytes) in cases) {
            val revokt =
                TestSeed
                    .soleSeed(ScriptedSeed(bytes), CountingEngine())
                    .policy(requiring(Dataset.ONECRL))
                    .enforcement(Enforcement.OBSERVE)
                    .storage(dev.revokt.RevoktStorage.of(OneCrlReadFails()))
                    .open()
            revokt.start()
            val state =
                revokt.awaitState { s ->
                    s.lifecycle == RevoktLifecycle.STARTED &&
                        s.dataStates.values.none { it.pending }
                }
            assertEquals(null, state.dataStates[Dataset.ONECRL]?.generationId, what)
            assertEquals(
                listOf(Dataset.CRLITE),
                state.warnings.filter { it.code == WarningCode.SEED_UNREADABLE }.map { it.dataset },
                what,
            )
            val flip = revokt.validate(Enforcement.ENFORCE).filter { it.code == DiagnosticCode.NO_DATA_AT_FLIP }
            if (what == "a CRLite part's own fault") {
                assertEquals(emptyList(), flip, what)
                revokt.enforcement = Enforcement.ENFORCE
                assertEquals(Enforcement.ENFORCE, revokt.enforcement, "the setter accepts: no unreadable OneCRL source")
            } else {
                assertEquals(listOf(Dataset.ONECRL to Severity.ERROR), flip.map { it.dataset to it.severity }, what)
                assertFailsWith<IllegalStateException>(what) { revokt.enforcement = Enforcement.ENFORCE }
                assertEquals(Enforcement.OBSERVE, revokt.enforcement)
            }
        }
    }

    @Test
    fun `a seed fault reported as CRLite's counts as ONECRL's unreadable source for NO_DATA_AT_FLIP`() {
        // The header reads as seedFormat 2 on start()'s thread, then the source opens no readable archive on the loader:
        // the whole seed is SEED_UNREADABLE, reported once, as CRLITE's (onecrl.md §2), and ONECRL has no generation.
        val onLoader = { Thread.currentThread().name.startsWith("revokt-loader-") }
        val revokt =
            bare()
                .seed(seed { if (onLoader()) ByteArray(3) else headerSeed(seedFormat = 2) })
                .policy(requiring(Dataset.ONECRL))
                .enforcement(Enforcement.OBSERVE)
                .open()
        revokt.start()
        val state =
            revokt.awaitState { s ->
                s.lifecycle == RevoktLifecycle.STARTED &&
                    s.dataStates.values.none { it.pending }
            }
        assertEquals(null, state.dataStates[Dataset.ONECRL]?.generationId)
        assertEquals(
            listOf(Dataset.CRLITE),
            state.warnings
                .filter {
                    it.code == WarningCode.SEED_UNREADABLE
                }.map { it.dataset },
        )
        val flip = revokt.validate(Enforcement.ENFORCE)
        assertEquals(emptyList(), flip.noLocalOneCrl(), "the header named seedFormat 2")
        assertEquals(
            listOf(Dataset.ONECRL),
            flip
                .filter {
                    it.code == DiagnosticCode.NO_DATA_AT_FLIP && it.severity == Severity.ERROR
                }.map { it.dataset },
        )
    }
}
