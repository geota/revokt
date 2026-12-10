// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.Dataset
import dev.revokt.FetchResponse
import dev.revokt.RevoktLogger
import dev.revokt.engine.fetch.ScriptedFetcher
import dev.revokt.engine.fetch.response
import dev.revokt.engine.runtime.emptySnapshot
import dev.revokt.engine.store.InMemoryStorage
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.update.SyncRun
import dev.revokt.engine.verify.crx.TestCrx
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

/**
 * A CRLSet source over a scripted fetcher and a store (test-plan "M2 CRLSet rows"): CRX files signed by the test keys
 * standing in for the two pins through `ChromeCrlSet.Builder`. The update check answers [check], by default a `302` to
 * [CRX_URL], which serves [crx]; every request is recorded.
 */
internal class CrlSetFixture(
    val storage: StorageBackend = InMemoryStorage(),
    cohort: ChromeCrlSet = ChromeCrlSet.FULL,
    val snapshot: SnapshotRef =
        SnapshotRef(emptySnapshot(crlite = false, pending = false, epoch = 0, listOf(Dataset.CRLSET))),
    io: CoroutineDispatcher = Dispatchers.Default,
) {
    val source: ChromeCrlSet =
        cohort
            .newBuilder()
            .crlSetKeySha256(TestCrx.crlSetPin)
            .publisherKeySha256(TestCrx.publisherPin)
            .build()

    /** The update check's answer. */
    var check: () -> FetchResponse = { response(302, ByteArray(0), "Location" to CRX_URL) }

    /** What each CRX URL serves. */
    val crxs: MutableMap<String, () -> FetchResponse> = linkedMapOf()

    /** Serves [bytes] at [url] with a `200`. */
    fun serve(
        bytes: ByteArray,
        url: String = CRX_URL,
    ) {
        crxs[url] = { response(200, bytes) }
    }

    val fetcher =
        ScriptedFetcher { request ->
            if (request.url.startsWith(source.updateUrl + "?")) {
                check()
            } else {
                crxs[request.url]?.invoke()
                    ?: response(404)
            }
        }

    val logged = mutableListOf<String>()
    private val logger = RevoktLogger { _, message, _ -> logged += message }

    val store = CrlSetStore(storage, source, JcaSignatureVerifier(), CrxArchive.MAX_CRX_BYTES)
    val sync = CrlSetSync(CrlSetClient(source, fetcher, io), store, snapshot, logger)

    fun sync(now: Long = NOW): SyncRun = sync.syncOnce(now)

    /** The published `CRLSET` generation's path evidence, or null. */
    fun live(): CrlSetGeneration? = snapshot.snapshot.datasets[Dataset.CRLSET]?.pathEvidence as? CrlSetGeneration

    fun updater(): UpdaterRecord? = (store.updater(NOW) as? StoreRead.Found)?.value?.record

    /** The update-check requests made so far. */
    fun checks(): List<String> = fetcher.requests.map { it.url }.filter { it.startsWith(source.updateUrl + "?") }

    companion object {
        const val NOW: Long = 1_800_000_000_000L
        const val CRX_URL: String = "https://dl.google.com/release2/chrome_component/crl-set.crx3"

        /**
         * A CRLSet CRX of [sequence], its manifest [version], `NotAfter` [notAfterSeconds] and [blocked] SPKI hashes,
         * signed by the test keys.
         */
        fun crx(
            sequence: Long,
            version: String = "$sequence",
            notAfterSeconds: Long = NOW / 1_000 + 86_400,
            blocked: List<ByteArray> = emptyList(),
        ): ByteArray {
            val file =
                TestCrlSet()
                    .set("Sequence", "$sequence")
                    .set("NotAfter", "$notAfterSeconds")
                    .set("BlockedSPKIs", TestCrlSet.list(*blocked.toTypedArray()))
                    .bytes()
            return TestCrx(TestCrlSet.archive(file, TestCrlSet.manifest(version)).bytes()).bytes()
        }

        fun sha256Hex(bytes: ByteArray): String =
            okio.ByteString
                .of(*bytes)
                .sha256()
                .hex()
    }
}
