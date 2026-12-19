// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.SeedSource
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.GenerationLoad
import dev.revokt.engine.update.UpdateFixtures
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import dev.revokt.engine.update.load
import okio.ByteString.Companion.toByteString
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A seed archive that faults after the commit gate wrote its blobs (store.md "A late archive fault", #575, B176): the
 * blobs stay, each the bytes its name promises, nothing else in the store changes, and a blob the pass repaired is
 * counted exactly once over the whole load.
 */
internal class SeedLateFaultTest : SeedFixture() {
    /** The faults of one pass over the archive, each after its last attachment was given out. */
    private val lateFaults: Map<String, (ByteArray) -> InputStream> =
        mapOf(
            "a read fault" to { bytes ->
                object : InputStream() {
                    private var at = 0

                    override fun read(): Int =
                        if (at < bytes.size - 1) {
                            bytes[at++].toInt() and 0xff
                        } else {
                            throw IOException("the disk went away")
                        }
                }
            },
            "a close fault" to { bytes ->
                object : ByteArrayInputStream(bytes) {
                    override fun close(): Unit = throw IOException("the close failed")
                }
            },
        )

    /** [bytes], read whole [clean] times and then, when [fault] is given, through it. */
    private fun source(
        bytes: ByteArray,
        clean: Int = GATE,
        fault: ((ByteArray) -> InputStream)? = null,
    ): SeedSource {
        var opens = 0
        return SeedSource.of { if (opens++ < clean || fault == null) ByteArrayInputStream(bytes) else fault(bytes) }
    }

    private fun blob(rec: Rec): String = "$root/blobs/${rec.hash}"

    /** The keys whose bytes differ from [before]'s, each now a blob that hashes to its name. */
    private fun changedBlobs(before: Map<String, List<Byte>>): Set<String> {
        val after = contents()
        val changed = (before.keys + after.keys).filterTo(HashSet()) { before[it] != after[it] }
        for (key in changed) {
            assertTrue(key.startsWith("$root/blobs/"), "$key is no blob")
            val bytes = checkNotNull(after[key]) { "$key was deleted" }.toByteArray()
            assertEquals(key.substringAfterLast('/'), bytes.toByteString().sha256().hex(), "matches its name")
        }
        return changed
    }

    private val damages: Map<String, (String) -> Unit> =
        mapOf(
            "missing" to { storage.inner.delete(it) },
            "malformed" to { storage.inner.write(it, byteArrayOf(1, 2, 3)) },
        )

    @Test
    fun `data-path (f) a late archive fault changes nothing but the damaged blob, a repair counted once`() {
        for ((what, fault) in lateFaults) {
            for ((damage, apply) in damages) {
                val case = "$what, $damage"
                reset()
                val older = installedAt(ts - hour)
                apply(blob(delta))
                reset(keepStore = true)
                assertFalse(store.load(older) is GenerationLoad.Loaded, case)
                val before = contents()
                val bytes = Seed().bytes()
                val first = assertIs<SeedLoad.Unreadable>(loader(source(bytes, fault = fault)).load(ts + hour), case)
                assertEquals(setOf(blob(delta)), changedBlobs(before), case)
                assertEquals(if (damage == "malformed") 1 else 0, first.storeFailures, case)
                assertNull(live().generationId, "$case: nothing is made live")
                // The older signed generation the pointer still names loads again.
                assertIs<GenerationLoad.Loaded>(store.load(older), case)
                // The same archive, faulting again, writes nothing and finds no fault left to count.
                val repaired = contents()
                storage.failWrite = { error("$case: wrote $it") }
                val again = assertIs<SeedLoad.Unreadable>(loader(source(bytes, fault = fault)).load(ts + hour), case)
                storage.failWrite = { null }
                assertEquals(0, again.storeFailures, case)
                assertEquals(repaired, contents(), case)
            }
        }
    }

    @Test
    fun `data-path (f) a late archive fault beside intact blobs leaves the store as read, every key and byte`() {
        for ((what, fault) in lateFaults) {
            reset()
            installedAt(ts - hour)
            reset(keepStore = true)
            val before = contents()
            val load = loader(source(Seed().bytes(), fault = fault)).load(ts + hour)
            assertEquals(0, assertIs<SeedLoad.Unreadable>(load, what).storeFailures, what)
            assertEquals(before, contents(), what)
        }
    }

    @Test
    fun `data-path (f) a late archive fault over an empty store leaves only blobs, which a good read reuses`() {
        for ((what, fault) in lateFaults) {
            reset()
            val bytes = Seed().bytes()
            val load = loader(source(bytes, fault = fault)).load(ts + hour)
            assertEquals(0, assertIs<SeedLoad.Unreadable>(load, what).storeFailures, what)
            assertEquals(setOf(blob(full), blob(delta)), changedBlobs(emptyMap()), what)
            assertNothingInstalled()
            storage.failWrite = { if ("/blobs/" in it) IOException("$what: rewrote $it") else null }
            installed(loader(source(bytes)).load(ts + hour))
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a rejected generation's blob a late archive fault leaves repaired is counted once, with that generation`() {
        for ((what, fault) in lateFaults) {
            reset()
            val newer = installedAt(ts + hour)
            storage.inner.write(blob(delta), byteArrayOf(1))
            storage.inner.delete(pointerKey)
            reset(keepStore = true)
            val before = contents()
            val bytes = Seed().bytes()
            val load = loader(source(bytes, fault = fault)).load(ts + hour)
            assertEquals(1, assertIs<SeedLoad.Unreadable>(load, what).storeFailures, "$what: the rejected candidate")
            assertEquals(setOf(blob(delta)), changedBlobs(before), what)
            assertNull(live().generationId, "$what: repaired, never made live by the repair")
            assertIs<StoreRead.Absent>(store.pointer(), what)
            // It loads again, so a later load may adopt it, under rule (b)'s own checks.
            assertEquals(newer, assertIs<SeedLoad.Adopted>(loader(source(bytes)).load(ts + hour)).name, what)
        }
    }

    @Test
    fun `data-path (f) after a refused adoptee the restaging pass counts a repair once, faulting or not`() {
        val d2 =
            Rec(
                "d2",
                true,
                delta.effectiveTimestamp + 1,
                "d2.filter.delta",
                UpdateFixtures.v4(listOf(UpdateFixtures.log(2) to (1L to 2L))),
                parent = full.id,
            )
        for ((what, fault) in lateFaults + ("no fault" to null)) {
            for ((damage, apply) in damages) {
                val case = "$what, $damage"
                reset()
                // The adoptee does not name the delta, so it re-verifies beside the damaged blob; the engine refuses.
                val adoptee = installed(load(Seed(records = listOf(full, d2), ts = ts + hour))).name
                storage.inner.write(blob(delta), byteArrayOf())
                apply(blob(delta))
                storage.inner.delete(pointerKey)
                reset(keepStore = true)
                val before = contents()
                val engine = TestEngine()
                engine.onPrepare = { check(it.generationId != "${ts + hour}/${d2.id}") { "refused" } }
                // The adoption's pass stages nothing and is clean; the install's, one open later, stages.
                val load = loader(source(Seed().bytes(), GATE + 1, fault), engine).load(ts + hour)
                val failures = 1 + (if (damage == "malformed") 1 else 0)
                if (fault == null) {
                    assertEquals(failures, installed(load).storeFailures, case)
                } else {
                    assertEquals(failures, assertIs<SeedLoad.Unreadable>(load, case).storeFailures, case)
                    assertEquals(setOf(blob(delta)), changedBlobs(before), case)
                    assertNull(live().generationId, case)
                }
                assertEquals("${ts + hour}/${d2.id}", engine.prepared.first(), "$case: the adoptee was tried")
                assertIs<StoreRead.Found<*>>(store.readGeneration(adoptee), "$case: kept")
            }
        }
    }

    @Test
    fun `a repair before a blob write that fails is counted beside that failure, late archive fault or not`() {
        for ((what, fault) in lateFaults + ("no fault" to null)) {
            reset()
            storage.inner.write(blob(full), byteArrayOf(1))
            storage.failWrite = { if (it == blob(delta)) IOException("full") else null }
            val load = loader(source(Seed().bytes(), fault = fault)).load(ts + hour)
            storage.failWrite = { null }
            if (fault == null) {
                assertEquals(2, failed(load, "full").storeFailures, what)
            } else {
                assertEquals(2, assertIs<SeedLoad.Unreadable>(load, what).storeFailures, what)
            }
            assertEquals(full.body.toList(), contents()[blob(full)], "$what: the repair stays")
        }
    }

    private companion object {
        /** The opens before the commit gate's pass: the header's two and the whole read's. */
        const val GATE = 3
    }
}
