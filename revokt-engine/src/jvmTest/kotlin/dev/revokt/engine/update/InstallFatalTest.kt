// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.SyncStopReason
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

/** The first fatal error of an install or a stored serve is the one delivered, whatever its discard throws (#576). */
internal class InstallFatalTest : InstallFixture() {
    private fun raise(t: Throwable): Nothing = throw t

    @Test
    fun `a fatal error of the discard is the install's failure, unless an earlier one is`() {
        installed(install(pending()))
        val published = snapshot.snapshot
        val discard = OutOfMemoryError("discard")
        val hook = IllegalStateException("hook")
        val fatalHook = OutOfMemoryError("hook")
        for ((thrown, expected) in listOf(hook to discard, fatalHook to fatalHook)) {
            engine.onDiscard = { raise(discard) }
            snapshot.beforePublish = { _, _ -> raise(thrown) }
            val f = failed(install(pending(TS + 1)))
            assertEquals(SyncStopReason.INTERNAL_ERROR, f.stopReason)
            assertSame(expected, f.cause)
            assertEquals(listOf(if (expected === thrown) discard else thrown), expected.suppressed.toList())
            assertEquals(false, f.served)
            assertSame(published, snapshot.snapshot)
        }
        snapshot.beforePublish = null
        val refused = TestEngine().apply { id = { "another" } }
        refused.onDiscard = { raise(discard) }
        val f = failed(install(pending(TS + 1), refused, store, snapshot, publication, null, logger))
        assertEquals(SyncStopReason.INTERNAL_ERROR to discard, f.stopReason to f.cause, "not ENGINE_FAILED")
        // A throw of the discard that is not fatal is logged, and the first failure stays.
        engine.onDiscard = { error("discard") }
        snapshot.beforePublish = { _, _ -> raise(hook) }
        assertSame(hook, failed(install(pending(TS + 1))).cause)
    }

    @Test
    fun `a fatal discard of a stored serve's candidate propagates, or is suppressed in an earlier fatal error`() {
        val name = installed(install(pending())).name
        val discard = OutOfMemoryError("discard")
        val e = TestEngine().apply { onDiscard = { raise(discard) } }

        fun serve() = assertFailsWith<OutOfMemoryError> { serveStored(name, e, store, snapshot, false, now, logger) }
        snapshot.beforePublish = { _, _ -> error("hook") }
        assertSame(discard, serve())
        val fatalHook = OutOfMemoryError("hook")
        snapshot.beforePublish = { _, _ -> raise(fatalHook) }
        assertSame(fatalHook, serve())
        assertEquals(listOf<Throwable>(discard), fatalHook.suppressed.toList())
        snapshot.beforePublish = null
        e.id = { "another" }
        assertSame(discard, serve())
    }
}
