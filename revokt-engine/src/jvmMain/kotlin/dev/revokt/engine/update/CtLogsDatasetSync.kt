// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktLogger
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.engine.ct.CtLogList
import dev.revokt.engine.ct.CtLogRecords
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import okio.ByteString.Companion.toByteString

/**
 * The Certificate Transparency log list of a Remote Settings source (ct-logs.md), the last dataset of every sync (§7.1
 * "Datasets in one sync"). [DatasetSync] holds the steps every dataset shares; these are the list's:
 * 4. The schema ([CtLogRecords.read]): a record that breaks it, a log id twice or no record is `SCHEMA_REJECTED`.
 *    `MAX_CHANGESET_RECORDS` bounds attachment fetches and does not apply, as for OneCRL.
 * 5. The rollback guard ([DatasetSync.Attempt.decide]).
 * 6. [installRecords]: the generation file alone under `ct-logs/all/`, its id `"<ts>"`, published with its [CtLogList].
 *
 * Its generations are `LAST_VERIFIED_POLL`: every install or verified `UNCHANGED` of this collection restarts the age.
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
internal class CtLogsDatasetSync(
    client: RemoteSettingsClient,
    store: StoreLayout,
    snapshot: SnapshotRef,
    logger: RevoktLogger,
) : DatasetSync(client, store, snapshot, logger) {
    init {
        require(store.dataset == Dataset.CT_LOGS) { "the log list updater syncs CT_LOGS, not ${store.dataset}" }
    }

    override val freshness: Freshness get() = Freshness.LAST_VERIFIED_POLL

    /** The clock at this dataset's last store step or sync: what a generation read by it is loaded at. */
    private var loadedAtMillis = Long.MIN_VALUE

    /** A signed `<ts>` ahead of the clock would keep the list usable past 70 days, so the load's time bounds it. */
    override val latestFallbackMillis: Long get() = loadedAtMillis

    override fun recover(
        nowMillis: Long,
        read: SeedRead?,
    ): Int {
        loadedAtMillis = nowMillis
        return super.recover(nowMillis, read)
    }

    override fun ctLogs(stored: StoredGeneration): CtLogList? = logs(stored.file.records)

    override fun attempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ): Attempt {
        loadedAtMillis = now
        return CtLogsAttempt(now, loaded, shared)
    }

    private inner class CtLogsAttempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ) : Attempt(now, loaded, shared) {
        override fun checked(verified: ChangesetVerification.Verified): SyncResult {
            val read = CtLogRecords.read(verified.records)
            if (read is CtLogRecords.Read.Rejected) return end(Ended(SyncStopReason.SCHEMA_REJECTED, read.detail))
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
                dataset = Dataset.CT_LOGS,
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
        private fun logs(records: List<JsonObject>): CtLogList? =
            (CtLogRecords.read(records) as? CtLogRecords.Read.Logs)?.list

        /** The log list of the source [client] serves, over [storage]: its layout ([layout]) under the client's caps. */
        fun of(
            client: RemoteSettingsClient,
            storage: StorageBackend,
            snapshot: SnapshotRef,
            logger: RevoktLogger,
        ): CtLogsDatasetSync {
            val layout = layout(storage, client.limits.maxJsonBytes)
            return CtLogsDatasetSync(client.forDataset(Dataset.CT_LOGS), layout, snapshot, logger)
        }

        /** `ct-logs/all/` over [storage], whose Load step 2 is the records' schema, over a file from no seed (store.md). */
        fun layout(
            storage: StorageBackend,
            maxJsonBytes: Long,
        ): StoreLayout =
            StoreLayout(
                storage,
                Dataset.CT_LOGS,
                null,
                maxJsonBytes,
                places = { it.freshness == Freshness.LAST_VERIFIED_POLL && logs(it.records) != null },
            )
    }
}
