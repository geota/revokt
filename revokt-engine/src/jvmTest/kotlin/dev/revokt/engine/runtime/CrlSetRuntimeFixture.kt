// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)
// The tests set the dispatcher under test explicitly; that is the injection.
@file:Suppress("InjectDispatcher")

package dev.revokt.engine.runtime

import dev.revokt.ChromeCrlSet
import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.FetchResponse
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.engine.crlset.CrlSetClient
import dev.revokt.engine.crlset.CrlSetFixture
import dev.revokt.engine.crlset.CrlSetStore
import dev.revokt.engine.crlset.CrlSetSync
import dev.revokt.engine.crlset.CrxArchive
import dev.revokt.engine.fetch.ScriptedFetcher
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.PollSchedule
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import dev.revokt.engine.verify.crx.TestCrx
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.Dispatchers
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A runtime with the CRLSet source over a scripted fetcher (crlset.md, B168), for `CrliteRuntimeCrlSetTest` and
 * `CrliteRuntimeCrlSetCancelTest`: the test-key CRLSet source, its update check and CRX, the request order of both sources
 * and the runtime builder.
 */
internal open class CrlSetRuntimeFixture : SeedFixture() {
    protected val crlSetSource =
        ChromeCrlSet.FULL
            .newBuilder()
            .crlSetKeySha256(TestCrx.crlSetPin)
            .publisherKeySha256(TestCrx.publisherPin)
            .build()

    /** The CRLSet's update check answer; the CRX at [CrlSetFixture.CRX_URL] is [crx]. */
    protected var check: () -> FetchResponse = { response(302, ByteArray(0), "Location" to CrlSetFixture.CRX_URL) }
    protected var crx: ByteArray = CrlSetFixture.crx(100)

    /** Every request either source made, in order, tagged by source. */
    protected val order = java.util.concurrent.ConcurrentLinkedQueue<String>()

    /** Runs before each CRLSet request, on the fetch thread. */
    protected var onCrlRequest: () -> Unit = {}

    protected val crlFetcher =
        ScriptedFetcher { request ->
            order += "crlset"
            onCrlRequest()
            if (request.url == CrlSetFixture.CRX_URL) response(200, crx) else check()
        }

    protected fun crlSet(): (
        dev.revokt.engine.update.SnapshotRef,
        dev.revokt.engine.store.StorageBackend,
        () -> Boolean,
    ) -> CrlSetSync =
        { ref, backend, cancelled ->
            CrlSetSync(
                CrlSetClient(crlSetSource, crlFetcher, Dispatchers.Default, closed = cancelled),
                CrlSetStore(backend, crlSetSource, JcaSignatureVerifier(), CrxArchive.MAX_CRX_BYTES),
                ref,
                logger,
                cancelled,
            )
        }

    protected fun runtime(
        seed: SeedSource?,
        server: Server?,
        channel: CrliteChannel? = CrliteChannel.COMPAT.takeIf { seed != null || server != null },
        random: Random = Random(7),
    ): CrliteRuntime {
        val rsFetcher =
            server?.let { s ->
                dev.revokt.HttpFetcher { request ->
                    order += "rs"
                    s.fetcher.fetch(request)
                }
            }
        return CrliteRuntime(
            seed = seed,
            channel = channel,
            crlite = seed != null || server != null,
            fetchingSource = server != null,
            engine = TestEngine(),
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = rsFetcher?.let { client(it, source) },
            random = random,
            crlSet = crlSet(),
        )
    }

    protected val jitter = PollSchedule.jitterMillis(Random(7))

    protected fun crlSetUpdater() =
        (
            CrlSetStore(
                storage,
                crlSetSource,
                JcaSignatureVerifier(),
                CrxArchive.MAX_CRX_BYTES,
            ).updater(ts) as StoreRead.Found
        ).value.record

    protected val minute = 60_000L

    protected fun crlSetStore() = CrlSetStore(storage, crlSetSource, JcaSignatureVerifier(), CrxArchive.MAX_CRX_BYTES)
}
