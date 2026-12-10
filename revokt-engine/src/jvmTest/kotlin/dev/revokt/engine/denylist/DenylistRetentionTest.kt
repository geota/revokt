// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.denylist

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.RevoktPolicy
import dev.revokt.SyncOutcome
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame

/** onecrl.md §3: CRLite generation publication never replaces the bundled matcher. */
internal class DenylistRetentionTest : SeedFixture() {
    @Test
    fun `seed install, sync and stored recovery retain the exact denylist matcher`() {
        var artifact: ByteArray? = Seed().bytes()

        fun runtime() =
            CrliteRuntime(
                seed = Counted { artifact }.source,
                channel = CrliteChannel.COMPAT,
                crlite = true,
                fetchingSource = false,
                engine = TestEngine(),
                verifier = verifier,
                policy = RevoktPolicy.DEFAULT,
                pinnedRootSpkis = pinned,
                storage = storage,
                logger = logger,
            )
        val first = runtime()
        val file = DenylistFile.parse(TestDenylist.json().encodeToByteArray())
        first.denylist.start { DenylistLoad.Loaded(file) }
        val now = ts + 2 * hour
        first.startTask(first.startSeed(false, now)) { now }
        assertNotNull(
            first.snapshot.snapshot.datasets[Dataset.CRLITE]
                ?.generationId,
        )
        assertSame(file, first.snapshot.snapshot.pathEvidence[Dataset.DENYLIST])

        artifact = Seed(ts = ts + hour).bytes()
        assertEquals(SyncOutcome.INSTALLED, first.syncStep(now + hour).result.outcome)
        val installed =
            assertNotNull(
                first.snapshot.snapshot.datasets[Dataset.CRLITE]
                    ?.generationId,
            )
        assertSame(file, first.snapshot.snapshot.pathEvidence[Dataset.DENYLIST])
        first.clear()
        first.closeEngine()
        assertNull(first.snapshot.snapshot.pathEvidence[Dataset.DENYLIST])

        // The second instance reads a different artifact and recovers the stored CRLite generation without a seed.
        artifact = null
        val second = runtime()
        val other = DenylistFile.parse(TestDenylist.json(date = "2026.12.08").encodeToByteArray())
        second.denylist.start { DenylistLoad.Loaded(other) }
        second.startTask(second.startSeed(false, now)) { now }
        assertEquals(
            installed,
            second.snapshot.snapshot.datasets[Dataset.CRLITE]
                ?.generationId,
        )
        assertSame(other, second.snapshot.snapshot.pathEvidence[Dataset.DENYLIST])
        assertNotSame(file, other)
        second.clear()
        second.closeEngine()
    }
}
