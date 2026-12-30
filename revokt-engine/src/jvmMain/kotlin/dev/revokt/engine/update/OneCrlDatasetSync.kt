// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import dev.revokt.safeLog
import okio.ByteString.Companion.toByteString

/**
 * The OneCRL dataset of a Remote Settings source (onecrl.md §2), the second dataset of every sync, after `CRLITE` (§7.1
 * "Datasets in one sync"). [DatasetSync] holds the steps every dataset shares (the changeset, `_since`, verification
 * with its x5u chain, the rollback guard on this dataset's own watermark, backoff and feed-failure accounting); these
 * are OneCRL's:
 * 4. The schema ([OneCrlRecords.read]): a record that is not an object with a string `id` is `SCHEMA_REJECTED`; any
 *    other record gives at most one entry or is skipped, and the changeset installs with the entries it gives.
 *    `MAX_CHANGESET_RECORDS` bounds attachment fetches and does not apply: the changeset is bounded by `MAX_JSON_BYTES`
 *    alone.
 * 5. The rollback guard ([DatasetSync.Attempt.decide]).
 * 6. [installRecords]: the generation file alone under `onecrl/all/` (no blobs, no `index.bin`), its id `"<ts>"`,
 *    published with its [dev.revokt.engine.onecrl.OneCrlSet] as the `ONECRL` [PathEvidence].
 *
 * Its generations are `LAST_VERIFIED_POLL` (onecrl.md §1): no `If-None-Match`, and every install or verified
 * `UNCHANGED` restarts the age. [store] is [layout]'s, whose Load step 2 is the same schema.
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
internal class OneCrlDatasetSync(
    client: RemoteSettingsClient,
    store: StoreLayout,
    snapshot: SnapshotRef,
    logger: RevoktLogger,
) : DatasetSync(client, store, snapshot, logger) {
    init {
        require(store.dataset == Dataset.ONECRL) { "the OneCRL updater syncs ONECRL, not ${store.dataset}" }
    }

    override val freshness: Freshness get() = Freshness.LAST_VERIFIED_POLL

    /**
     * The `ONECRL` [PathEvidence] over [stored]'s verified records, or null when the schema rejects them (so the file
     * does not load). The records that give no entry are counted and logged here, once for each generation built.
     */
    override fun evidence(stored: StoredGeneration): PathEvidence? = evidence(stored, store, logger)

    override fun attempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ): Attempt = OneCrlAttempt(now, loaded, shared)

    private inner class OneCrlAttempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ) : Attempt(now, loaded, shared) {
        override fun checked(verified: ChangesetVerification.Verified): SyncResult {
            val read = OneCrlRecords.read(verified.records)
            if (read is OneCrlRecords.Read.Rejected) return end(Ended(SyncStopReason.SCHEMA_REJECTED, read.detail))
            val install =
                when (val decision = decide(verified.timestamp)) {
                    is Decision.End -> return decision.result
                    is Decision.Install -> decision
                }
            val file = file(verified)
            return installed(file.lastModified, install.noneLoaded, install.repair) { publication, updated ->
                installRecords(file, store, snapshot, publication, updated, logger) { serve(it, updated) }
            }
        }

        /** The generation file of the [verified] changeset: its records and `<ts>`, the signature and its leaf's hash. */
        private fun file(verified: ChangesetVerification.Verified): GenerationFile =
            GenerationFile(
                dataset = Dataset.ONECRL,
                channel = null,
                freshness = Freshness.LAST_VERIFIED_POLL,
                seedFormat = null,
                signature =
                    checkNotNull(verified.entry.signature?.let(RawSignature::decode)) { "a verified signature" }
                        .toByteString(),
                signerLeafSha256 =
                    verified.path.links[0]
                        .der
                        .toByteString()
                        .sha256(),
                records = checkNotNull(ContentSignature.payloadRecords(verified.records)) { "verified records" },
                lastModified = verified.timestamp,
            )
    }

    companion object {
        /**
         * The `ONECRL` [PathEvidence] over [stored]'s verified records in [store], or null when the schema rejects them
         * (so the file does not load). The records that give no entry are counted and logged, once for each generation
         * built.
         */
        fun evidence(
            stored: StoredGeneration,
            store: StoreLayout,
            logger: RevoktLogger,
        ): PathEvidence? =
            when (val read = OneCrlRecords.read(stored.file.records)) {
                is OneCrlRecords.Read.Rejected -> {
                    null
                }

                is OneCrlRecords.Read.Entries -> {
                    if (read.skipped > 0) {
                        val records = stored.file.records.size
                        logger.safeLog(
                            LogLevel.WARN,
                            "${store.root}: ${read.skipped} of $records records of ${stored.generationId} give no " +
                                "entry and are skipped (onecrl.md §2)",
                        )
                    }
                    read.set
                }
            }

        /**
         * The `ONECRL` dataset a seed alone supplies, with no fetching source (onecrl.md §2): its chain over [store]
         * ([layout]), each generation published with its evidence, aged from its signed `<ts>`, since no source polls,
         * and its seed `STALE` gate open (§8: with no fetching source the gate is open at once).
         */
        fun seedOnlyChain(
            store: StoreLayout,
            snapshot: SnapshotRef,
            logger: RevoktLogger,
        ): DatasetChain =
            DatasetChain(store, snapshot, logger) { stored, updater, live ->
                evidence(stored, store, logger)?.let {
                    recordsGeneration(stored, updater, live, null, it, null, fetchingSource = false)
                }
            }

        /**
         * The OneCRL dataset of the source [client] serves, over [storage]: its layout ([layout]) under the client's caps.
         * Every source has a `onecrl` collection (onecrl.md §2: a default one, with no opt-out).
         */
        fun of(
            client: RemoteSettingsClient,
            storage: StorageBackend,
            snapshot: SnapshotRef,
            logger: RevoktLogger,
        ): OneCrlDatasetSync {
            val layout = layout(storage, client.limits.maxJsonBytes, client.limits.maxChangesetRecords)
            return OneCrlDatasetSync(client.forDataset(Dataset.ONECRL), layout, snapshot, logger)
        }

        /** `onecrl/all/` over [storage], whose Load step 2 is the OneCRL schema (store.md). */
        fun layout(
            storage: StorageBackend,
            maxJsonBytes: Long,
            maxChangesetRecords: Int,
        ): StoreLayout =
            StoreLayout(
                storage,
                Dataset.ONECRL,
                null,
                maxJsonBytes,
                maxChangesetRecords,
                places = { OneCrlRecords.read(it.records) is OneCrlRecords.Read.Entries },
            )
    }
}
