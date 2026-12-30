// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Freshness
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.WarningCode
import org.junit.jupiter.api.Timeout
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * onecrl.md §3 "The distrust dates" through `start()`: `/revokt/distrust.json` and `/revokt/denylist.json` are read each
 * on its own, so a bad one is the sticky `SEED_UNREADABLE` of its dataset and leaves the other served.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class DistrustStartTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
    }

    private val hash = "01".repeat(32)
    private val denylist = """{"denylistFormat":1,"date":"2026.12.07","inputs":[],"spkiSha256":["$hash"]}"""
    private val distrust =
        """{"distrustFormat":1,"date":"2026.12.28","inputs":[],""" +
            """"anchors":[{"spkiSha256":"$hash","distrustAfter":1732924800}]}"""

    private fun started(files: Map<String, String>): Revokt =
        withFiles(files) {
            bare()
                .enforcement(Enforcement.OBSERVE)
                .policy(
                    RevoktPolicy.DEFAULT
                        .newBuilder()
                        .requiredDatasets(emptySet())
                        .build(),
                ).revocationEngine(StubEngine())
                .build()
                .also {
                    opened += it
                    it.start()
                }
        }

    private fun Revokt.unreadable(): List<Dataset?> =
        state.value.warnings
            .filter { it.code == WarningCode.SEED_UNREADABLE }
            .map { it.dataset }

    private fun Revokt.id(dataset: Dataset): String? = state.value.dataStates[dataset]?.generationId

    @Test
    fun `both files are generations when start returns, and a resetStoredData keeps them`() {
        val revokt = started(mapOf(DENYLIST to denylist, DISTRUST to distrust))
        val data = assertNotNull(revokt.state.value.dataStates[Dataset.DISTRUST_AFTER])
        assertEquals("2026.12.28", data.generationId)
        assertEquals(Freshness.ARTIFACT_DATE, data.freshness)
        assertEquals(1_798_416_000_000, data.sourceTimestampMillis)
        assertEquals(emptySet(), data.firedRules, "the dates fire no data rule")
        assertEquals("2026.12.07", revokt.id(Dataset.DENYLIST))
        assertEquals(emptyList(), revokt.unreadable())
        revokt.resetStoredDataBlocking()
        assertEquals("2026.12.28", revokt.id(Dataset.DISTRUST_AFTER))
        assertEquals("2026.12.07", revokt.id(Dataset.DENYLIST))
    }

    @Test
    fun `each bad file is its own warning, and the other loads`() {
        val badDates = started(mapOf(DENYLIST to denylist, DISTRUST to distrust.replace("1732924800", "0")))
        assertEquals(RevoktLifecycle.STARTED, badDates.state.value.lifecycle)
        assertEquals(listOf<Dataset?>(Dataset.DISTRUST_AFTER), badDates.unreadable())
        assertNull(badDates.id(Dataset.DISTRUST_AFTER))
        assertEquals("2026.12.07", badDates.id(Dataset.DENYLIST))
        badDates.resetStoredDataBlocking()
        assertEquals(listOf<Dataset?>(Dataset.DISTRUST_AFTER), badDates.unreadable(), "sticky")

        val badList = started(mapOf(DENYLIST to denylist.replace(hash, "x"), DISTRUST to distrust))
        assertEquals(listOf<Dataset?>(Dataset.DENYLIST), badList.unreadable())
        assertNull(badList.id(Dataset.DENYLIST))
        assertEquals("2026.12.28", badList.id(Dataset.DISTRUST_AFTER))
    }

    @Test
    fun `an absent file is neither a generation nor a warning, as in a jar of the denylist alone`() {
        val revokt = started(mapOf(DENYLIST to denylist))
        assertNull(revokt.state.value.dataStates[Dataset.DISTRUST_AFTER])
        assertEquals("2026.12.07", revokt.id(Dataset.DENYLIST))
        assertEquals(emptyList(), revokt.unreadable())
    }

    /** Runs [block] with a thread context class loader serving [files] by resource name, as a bundled jar does. */
    private fun <T> withFiles(
        files: Map<String, String>,
        block: () -> T,
    ): T {
        val dir = Files.createTempDirectory("revokt-m4-distrust")
        val thread = Thread.currentThread()
        val previous = thread.contextClassLoader
        try {
            for ((name, text) in files) {
                val file = dir.resolve(name)
                Files.createDirectories(file.parent)
                Files.write(file, text.encodeToByteArray())
            }
            thread.contextClassLoader = FileLoader(dir, files.keys)
            return block()
        } finally {
            thread.contextClassLoader = previous
            dir.toFile().deleteRecursively()
        }
    }

    private class FileLoader(
        private val dir: Path,
        private val names: Set<String>,
    ) : ClassLoader(null) {
        // A file URL, never a network one.
        override fun findResource(name: String) =
            dir
                .resolve(name)
                .takeIf { name in names }
                ?.toUri()
                ?.toURL()
    }

    private companion object {
        const val DENYLIST = "revokt/denylist.json"
        const val DISTRUST = "revokt/distrust.json"
    }
}
