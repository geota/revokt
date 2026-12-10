// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.Rule
import dev.revokt.Severity
import dev.revokt.Verdict
import dev.revokt.WarningCode
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneOffset
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §3 "Loading" through `start()` (`DenylistLoadTest`'s fixtures (dl1) and (dl2); the parser's clauses are
 * revokt-engine's `DenylistLoadTest`): `/revokt/denylist.json`, served here by the thread context class loader, is the
 * `DENYLIST` generation when `start()` returns, kept for the instance's life; absent, nothing is reported; a bad file
 * is the sticky `SEED_UNREADABLE` with `dataset = DENYLIST` and `start()` returns. The hashes are made up.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class DenylistStartTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
    }

    private val noneRequired: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private fun started(): Revokt =
        bare()
            .enforcement(Enforcement.OBSERVE)
            .policy(noneRequired)
            .revocationEngine(StubEngine())
            .build()
            .also {
                opened += it
                it.start()
            }

    private fun denylist(
        format: String = "1",
        date: String = "2026.12.07",
        entries: List<String> = listOf("01".repeat(32), "fe".repeat(32)),
    ): String =
        """{"denylistFormat":$format,"date":"$date","inputs":[],""" +
            """"spkiSha256":${entries.joinToString(",", "[", "]") { "\"$it\"" }}}"""

    private fun RevoktState.denylistWarnings() =
        warnings.filter { it.code == WarningCode.SEED_UNREADABLE && it.dataset == Dataset.DENYLIST }

    @Test
    fun `data-path (dl1) a denylist on the class path is the DENYLIST generation when start returns`() {
        val revokt = withDenylist(denylist().encodeToByteArray()) { started() }
        val state = revokt.state.value
        assertEquals(RevoktLifecycle.STARTED, state.lifecycle)
        val data = assertNotNull(state.dataStates[Dataset.DENYLIST])
        assertEquals("2026.12.07", data.generationId)
        assertEquals(Freshness.ARTIFACT_DATE, data.freshness)
        assertFalse(data.pending)
        assertFalse(data.fromSeed)
        assertNull(data.seedFormat)
        val midnight =
            LocalDate
                .of(2026, 12, 7)
                .atStartOfDay(ZoneOffset.UTC)
                .toInstant()
                .toEpochMilli()
        assertEquals(midnight, data.sourceTimestampMillis)
        assertEquals(emptySet(), data.rules, "the denylist fires no data rule")
        assertEquals(emptyList(), state.denylistWarnings())
    }

    @Test
    fun `data-path (dl1) absent from the class path, DENYLIST has no generation and no warning`() {
        val state = started().state.value
        assertNull(state.dataStates[Dataset.DENYLIST])
        assertEquals(emptyList(), state.warnings)
    }

    @Test
    fun `data-path (dl2) each bad file is a sticky SEED_UNREADABLE for DENYLIST, no generation, start returning`() {
        val bad =
            mapOf(
                "a denylistFormat of 2" to denylist(format = "2"),
                "a date of 2026.02.30" to denylist(date = "2026.02.30"),
                "an upper-case entry" to denylist(entries = listOf("AB".repeat(32))),
                "two equal entries" to denylist(entries = listOf("01".repeat(32), "01".repeat(32))),
                "a file over MAX_JSON_BYTES" to denylist().padEnd((4 shl 20) + 1, ' '),
            )
        for ((case, text) in bad) {
            val revokt = withDenylist(text.encodeToByteArray()) { started() }
            val state = revokt.state.value
            assertEquals(RevoktLifecycle.STARTED, state.lifecycle, case)
            assertNull(state.dataStates[Dataset.DENYLIST], case)
            assertEquals(1, state.denylistWarnings().size, case)
            // Sticky: still there after a resetState(), which re-runs the start task but not the denylist read.
            revokt.resetStateBlocking()
            assertEquals(
                1,
                revokt.state.value
                    .denylistWarnings()
                    .size,
                case,
            )
            assertNull(revokt.state.value.dataStates[Dataset.DENYLIST], case)
        }
    }

    @Test
    fun `the generation is kept for the instance's life, a resetState that yields nothing included`() {
        val revokt = withDenylist(denylist().encodeToByteArray()) { started() }
        val before = revokt.state.value.dataStates[Dataset.DENYLIST]
        revokt.resetStateBlocking()
        val after = assertNotNull(revokt.state.value.dataStates[Dataset.DENYLIST])
        assertEquals(before?.generationId, after.generationId)
        assertEquals(before?.sourceTimestampMillis, after.sourceTimestampMillis)
    }

    private fun required(): Revokt =
        bare()
            .enforcement(Enforcement.OBSERVE)
            .policy(noneRequired.newBuilder().requiredDatasets(setOf(Dataset.DENYLIST)).build())
            .revocationEngine(StubEngine())
            .build()
            .also { opened += it }

    @Test
    fun `validation recognizes a required bundled denylist before and after start`() {
        val instance = required()
        val missing = DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA
        assertTrue(instance.validate(Enforcement.ENFORCE).any { it.code == missing && it.dataset == Dataset.DENYLIST })
        withDenylist(denylist().encodeToByteArray()) {
            assertEquals(
                listOf(DiagnosticCode.NO_FETCHING_SOURCE),
                instance.validate(Enforcement.ENFORCE).filter { it.dataset == Dataset.DENYLIST }.map { it.code },
            )
            instance.enforcement = Enforcement.ENFORCE
            instance.start()
        }
        assertTrue(instance.state.value.ready)
        assertFalse(Rule.NO_DATA in assertNotNull(instance.state.value.dataStates[Dataset.DENYLIST]).rules)
        assertEquals(
            listOf(DiagnosticCode.NO_FETCHING_SOURCE),
            instance.validate(Enforcement.ENFORCE).filter { it.dataset == Dataset.DENYLIST }.map { it.code },
        )
    }

    @Test
    fun `validation distinguishes an unreadable required denylist from one absent at start`() {
        val instance =
            withDenylist(denylist(format = "2").encodeToByteArray()) {
                required().also { it.start() }
            }
        assertEquals(
            1,
            instance.state.value
                .denylistWarnings()
                .size,
        )
        assertFalse(instance.state.value.ready)
        assertMissingRequired(instance)
        assertEquals(
            listOf(DiagnosticCode.NO_DATA_AT_FLIP),
            instance.validate(Enforcement.ENFORCE).filter { it.severity == Severity.ERROR }.map { it.code },
        )
    }

    @Test
    fun `one presence observation per validation pass and diagnostics follow the completed absent read`() {
        for (enforcement in listOf(Enforcement.OBSERVE, Enforcement.ENFORCE)) {
            val instance = required()
            withDenylist(denylist().encodeToByteArray()) {
                instance.enforcement = enforcement
                val thread = Thread.currentThread()
                val present = thread.contextClassLoader
                var lookups = 0
                thread.contextClassLoader =
                    object : ClassLoader(null) {
                        override fun findResource(name: String) =
                            if (name == RESOURCE && lookups++ == 0) present.getResource(name) else null
                    }
                instance.start()
                assertEquals(2, lookups, "one validation lookup, one load")
                assertEquals(RevoktLifecycle.STARTED, instance.state.value.lifecycle)
                assertTrue(
                    instance.state.value
                        .denylistWarnings()
                        .isEmpty(),
                )
                val diagnostics = instance.validate(enforcement).filter { it.dataset == Dataset.DENYLIST }
                assertEquals(listOf(DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA), diagnostics.map { it.code })
                assertEquals(
                    diagnostics.filter { it.severity == Severity.WARNING },
                    instance.state.value.diagnostics
                        .filter { it.dataset == Dataset.DENYLIST },
                )
                assertEquals(2, lookups, "the completed outcome is retained")
                assertMissingRequired(instance)
            }
        }
    }

    @Test
    fun `an absent required denylist fires NO_DATA and is not pending`() {
        val instance = required().also { it.start() }
        assertMissingRequired(instance)
        assertTrue(
            instance.state.value
                .denylistWarnings()
                .isEmpty(),
        )
    }

    private fun assertMissingRequired(instance: Revokt) {
        val data = assertNotNull(instance.state.value.dataStates[Dataset.DENYLIST])
        assertNull(data.generationId)
        assertFalse(data.pending)
        assertEquals(setOf(Rule.NO_DATA), data.rules)
    }

    @Test
    fun `a bundled denylist rejects a leaf and a listed anchor and a fresh instance reads its own file`() {
        val leaf = TestPki.loopback.certificate
        val anchor = TestPki.ca
        val chain = listOf(leaf, anchor)
        for (listed in chain) {
            val digest = MessageDigest.getInstance("SHA-256")
            val hash = digest.digest(listed.publicKey.encoded).joinToString("") { "%02x".format(it) }
            val instance =
                withDenylist(denylist(entries = listOf(hash)).encodeToByteArray()) {
                    bare()
                        .enforcement(Enforcement.ENFORCE)
                        .policy(noneRequired)
                        .revocationEngine(StubEngine())
                        .also { it.platformTrust = PerDelegateTrust() }
                        .build()
                        .also {
                            opened += it
                            it.start()
                        }
                }
            val expected =
                Finding.PathHit
                    .Builder()
                    .rule(Rule.DENYLIST)
                    .dataset(Dataset.DENYLIST)
                    .certSha256(digest.digest(listed.encoded))
                    .onReportedPath(true)
                    .recordId(null)
                    .build()
            val verdict = assertIs<Verdict.Rejected>(instance.evaluate(chain))
            assertEquals(Rule.DENYLIST, verdict.rule)
            assertEquals(listOf(expected), verdict.findings.filterIsInstance<Finding.PathHit>())
            instance.resetStateBlocking()
            val after = assertIs<Verdict.Rejected>(instance.evaluate(chain))
            assertEquals(listOf(expected), after.findings.filterIsInstance<Finding.PathHit>())
            instance.close()
        }
    }

    /** Runs [block] with a thread context class loader serving [bytes] as `/revokt/denylist.json` from a temp file. */
    private fun <T> withDenylist(
        bytes: ByteArray,
        block: () -> T,
    ): T {
        val dir = Files.createTempDirectory("revokt-525-denylist")
        val thread = Thread.currentThread()
        val previous = thread.contextClassLoader
        try {
            val file = dir.resolve(RESOURCE)
            Files.createDirectories(file.parent)
            Files.write(file, bytes)
            thread.contextClassLoader = FileLoader(dir)
            return block()
        } finally {
            thread.contextClassLoader = previous
            dir.toFile().deleteRecursively()
        }
    }

    private class FileLoader(
        private val dir: Path,
    ) : ClassLoader(null) {
        // A file URL, never a network one.
        override fun findResource(name: String) =
            dir
                .resolve(name)
                .takeIf { name == RESOURCE }
                ?.toUri()
                ?.toURL()
    }

    private companion object {
        const val RESOURCE = "revokt/denylist.json"
    }
}
