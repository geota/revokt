// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.Freshness
import dev.revokt.RevoktLogger
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.fetch.response
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.GenerationFileJson
import dev.revokt.engine.store.SourceRecord
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import dev.revokt.verify.JcaFixtures
import okio.ByteString.Companion.toByteString
import java.io.IOException
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The scripted source of [MultiDatasetSyncTest] and [DatasetStartTest] (spec §7.1 "Datasets in one sync"): CRLite's
 * collection as [CrliteSyncFixture] serves it, and `onecrl` and `intermediates` ([Collection]), which [RecordsSync], a
 * test-only dataset, stores as generation files under `<dataset>/all/`; their own handlers are #523 and #529.
 */
internal open class MultiDatasetFixture : CrliteSyncFixture() {
    protected val oneCrlStore = StoreLayout(storage, Dataset.ONECRL, null)
    protected val preloadStore = StoreLayout(storage, Dataset.INTERMEDIATES, null)
    protected val sources =
        source
            .newBuilder()
            .collection(Dataset.ONECRL, "onecrl")
            .collection(Dataset.INTERMEDIATES, "intermediates")
            .build()

    /**
     * A collection of the source besides CRLite: its records at [ts], signed by the fixture's leaf, served at
     * `<collection>/changeset`; `_since` a cursor serves the records modified after it, and `If-None-Match` at [ts] a 304.
     */
    protected inner class Collection(
        val name: String,
        var ts: Long,
        var records: List<String>,
    ) {
        /** Answers the next changeset request of this collection, whatever it asks, when set. */
        var answer: ((FetchRequest) -> FetchResponse)? = null

        val url: String get() = "$base/buckets/security-state/collections/$name/changeset?_expected=$ts"

        fun serve(server: Server) {
            server.prefixed[url] = ::changeset
        }

        fun changeset(request: FetchRequest): FetchResponse {
            answer?.let { return it(request) }
            val since = request.url.substringAfter("&_since=", "").toLongOrNull()
            if (since != null && request.headers["If-None-Match"] == "\"$ts\"") return response(304)
            val changes =
                if (since == null) records else records.filter { lastModified(it) > since }
            return ok(
                """{"changes":[${changes.joinToString(",")}],"timestamp":$ts,"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"${sign(records, ts)}","mode":"p384ecdsa"}]}}""",
            )
        }
    }

    protected fun lastModified(record: String): Long =
        checkNotNull((json(record)["last_modified"] as JsonInteger).toLongOrNull())

    protected fun record(
        id: String,
        lastModified: Long,
    ): String = """{"id":"$id","last_modified":$lastModified}"""

    protected fun sign(
        records: List<String>,
        ts: Long,
    ): String {
        val payload = checkNotNull(ContentSignature.recordsJson(records.map(::json), ts))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            JcaFixtures.sign(
                "SHA384withECDSAinP1363Format",
                leafKey.private,
                "Content-Signature:\u0000".encodeToByteArray() + payload,
            ),
        )
    }

    protected val oneCrl = Collection("onecrl", ts, listOf(record("o1", ts)))
    protected val preload = Collection("intermediates", ts, listOf(record("i1", ts)))

    /** The scripted server with `monitor/changes` listing the three collections, each at its own `<ts>`. */
    protected fun server(listing: () -> String = ::listing): Server {
        val server = Server()
        server.overrides[monitor] = { ok(listing()) }
        return server
    }

    protected fun listing(): String =
        listed(
            "cert-revocations" to ts,
            "onecrl" to oneCrl.ts,
            "intermediates" to preload.ts,
        )

    protected fun listed(vararg collections: Pair<String, Long>): String =
        collections.joinToString(",", """{"changes":[""", """],"timestamp":$ts}""") { (name, at) ->
            """{"id":"$name","bucket":"security-state","collection":"$name","last_modified":$at}"""
        }

    protected fun record(store: StoreLayout): UpdaterRecord =
        (store.updater(ts + hour) as? StoreRead.Found)?.value?.record ?: UpdaterRecord()

    protected fun entry(store: StoreLayout): SourceRecord = record(store).sources.getValue(source.sourceId)

    protected fun generation(dataset: Dataset): DatasetGeneration = snapshot.snapshot.datasets.getValue(dataset)

    protected fun SyncResult.summary(): List<Any?> = listOf(outcome, failure, dataset, installed.keys)

    /**
     * A dataset whose records carry no attachment, as `ONECRL` and `INTERMEDIATES` do in this test: its generation is
     * the verified records alone, `"<ts>"` its id; a record with `"reject": true` fails the schema.
     */
    protected inner class RecordsSync(
        client: RemoteSettingsClient,
        store: StoreLayout,
        override val freshness: Freshness,
        snapshot: SnapshotRef = this@MultiDatasetFixture.snapshot,
        logger: RevoktLogger = this@MultiDatasetFixture.logger,
    ) : DatasetSync(client, store, snapshot, logger) {
        /** The path layer tests nothing in these tests: an L1/L2 dataset carries evidence that hits nothing. */
        override fun evidence(stored: StoredGeneration): PathEvidence? =
            PathEvidence { _, _ -> emptyList() }.takeIf { dataset in PATH_LAYER_RULES }

        /** `INTERMEDIATES` is published with a preload set: an empty one here, as its records carry no attachment. */
        override fun preload(stored: StoredGeneration): PreloadSet? =
            PreloadSet.build(stored.generationId, emptyList(), 0).takeIf { dataset == Dataset.INTERMEDIATES }

        override fun attempt(
            now: Long,
            loaded: LoadedUpdater,
            shared: SourceSync,
        ): Attempt = RecordsAttempt(now, loaded, shared)

        private inner class RecordsAttempt(
            now: Long,
            loaded: LoadedUpdater,
            shared: SourceSync,
        ) : Attempt(now, loaded, shared) {
            override fun checked(verified: ChangesetVerification.Verified): SyncResult {
                check(verified.records.none { it["boom"] != null }) { "boom" }
                if (verified.records.any { it["reject"] != null }) {
                    return end(
                        Ended(SyncFailure.SCHEMA_REJECTED, "rejected"),
                    )
                }
                val install =
                    when (val decision = decide(verified.timestamp)) {
                        is Decision.End -> return decision.result
                        is Decision.Install -> decision
                    }
                val ts = verified.timestamp
                val file =
                    GenerationFile(
                        dataset = dataset,
                        channel = null,
                        freshness = freshness,
                        seedFormat = null,
                        signature = checkNotNull(verified.entry.signature?.let(RawSignature::decode)).toByteString(),
                        signerLeafSha256 =
                            verified.path.links[0]
                                .der
                                .toByteString()
                                .sha256(),
                        records = checkNotNull(ContentSignature.payloadRecords(verified.records)),
                        lastModified = ts,
                    )
                val before = snapshot.servedFile(dataset)
                return installed(ts, install.noneLoaded, install.repair) { publication, updated ->
                    val name = store.putGeneration(GenerationFileJson.write(file))
                    val stored = (store.stored(name) as StoreRead.Found).value
                    val published = checkNotNull(serve(stored, updated))
                    val current = snapshot.snapshot
                    snapshot.publish(
                        GenerationSnapshot(
                            current.generationEpoch + 1,
                            current.datasets + (dataset to published),
                            null,
                        ),
                    )
                    reflip(stored, store, snapshot, publication, updated, before)
                }
            }
        }
    }
}
