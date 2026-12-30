// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 resolves types with a Kotlin 2.0 compiler that cannot read the 2.4 stdlib's metadata, so it reports the code
// after an inline lambda's non-local return or `Nothing` call as unreachable; kotlinc's own unreachable-code check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.canonicalSubject
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.preload.PreloadBundle
import dev.revokt.engine.preload.PreloadRecord
import dev.revokt.engine.preload.PreloadSchema
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.store.BlobWrite
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.SignedBlob
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import dev.revokt.safeLog
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The intermediates dataset of a Remote Settings source (spec §7.4, intermediates.md), the third dataset of every sync,
 * after `CRLITE` and `ONECRL` (§7.1 "Datasets in one sync"). [DatasetSync] holds the steps every dataset shares (the
 * changeset, `_since`, verification with its x5u chain, the rollback guard on this dataset's own watermark, backoff and
 * feed-failure accounting); these are the intermediates':
 * 4. The schema ([PreloadSchema]): a record that fails it is `SCHEMA_REJECTED`, and more than the configured
 *    `MAX_PRELOAD_RECORDS` is `TOO_MANY_RECORDS`; `MAX_CHANGESET_RECORDS` does not apply.
 * 5. The rollback guard ([DatasetSync.Attempt.decide]).
 * 6. The cap before any body: a record declaring a `size` over `MAX_X5U_BYTES` (as configured) is
 *    `ATTACHMENT_OVER_CAP`.
 * 7. The attachments, one blob per record under its signed `attachment.hash`: a stored blob that re-hashes is reused;
 *    while no generation is loaded the bundle is read first ([PreloadBundle]), and every record whose blob is still
 *    missing is fetched from `<attachment base><location>`, checked against its signed size and SHA-256 and written,
 *    one at a time. A failed fetch or a mismatch fails the sync, and the blobs already written are reused next time.
 * 8. [installRecords]: the generation file under `intermediates/all/`, its id `"<ts>"`, loaded back through Load's steps
 *    2 to 4 ([preload]: every blob re-read and re-hashed, then the [PreloadSet] built), published with that set.
 *
 * Its generations are `LAST_VERIFIED_POLL` (intermediates.md "Freshness"): no `If-None-Match`, and every install or
 * verified `UNCHANGED` restarts the age. [store] is [layout]'s, whose Load step 2 is the same schema under the same cap.
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
internal class IntermediatesDatasetSync(
    client: RemoteSettingsClient,
    store: StoreLayout,
    snapshot: SnapshotRef,
    logger: RevoktLogger,
    private val canonicaliser: (ByteArray) -> String? = ::canonicalSubject,
) : DatasetSync(client, store, snapshot, logger) {
    init {
        require(store.dataset == Dataset.INTERMEDIATES && store.channel == null) {
            "the intermediates updater syncs intermediates/all"
        }
    }

    override val freshness: Freshness get() = Freshness.LAST_VERIFIED_POLL

    /**
     * Load's steps 3 and 4 over [stored] (intermediates.md "The generation"): each record's blob read, re-hashed and
     * measured against its signed size, and added to the [PreloadSet] one at a time, so only the kept certificates are
     * held, never the bodies, then its candidates under [canonicaliser], the binding's, as every anchor snapshot's index
     * reads its own (spec §7.4 "The preload set"); null, a failed load, when a blob is missing, does not re-hash or is of
     * another size, and then nothing built so far is published; a throw building the set is a failed load too. The records left out are counted and logged here, once for each
     * generation built. A blob read goes through [storeRead]: one that throws leaves a start-time read unresolved and
     * fails an install's load-back with `STORE_FAILED`.
     */
    override fun preload(stored: StoredGeneration): PreloadSet? {
        val builder = PreloadSet.Builder(stored.generationId, client.limits.maxX5uBytes, canonicaliser)
        for (blob in stored.blobs) builder.add(storeRead { store.readBlob(blob) } ?: return null)
        val set = builder.build()
        if (set.leftOut > 0) {
            logger.safeLog(
                LogLevel.WARN,
                "${store.root}: ${set.leftOut} of ${stored.blobs.size} records of ${stored.generationId} give no " +
                    "certificate and are left out (intermediates.md \"The preload set\")",
            )
        }
        return set
    }

    override fun attempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ): Attempt = IntermediatesAttempt(now, loaded, shared)

    private inner class IntermediatesAttempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ) : Attempt(now, loaded, shared) {
        override fun checked(verified: ChangesetVerification.Verified): SyncResult {
            val records =
                when (val check = PreloadSchema.check(verified.records, client.limits.maxPreloadRecords)) {
                    is PreloadSchema.Check.Passed -> check.records
                    is PreloadSchema.Check.Rejected -> return rejected(check)
                }
            val count = records.size.toLong()
            gates.nearCap(count, RevoktLimits.MAX_PRELOAD_RECORDS.toLong(), "records") { "$count records" }
            val install =
                when (val decision = decide(verified.timestamp)) {
                    is Decision.End -> return decision.result
                    is Decision.Install -> decision
                }
            cap(records)?.let { return it }
            // The reads that decide prune and the previous candidates precede the first write (store.md).
            val before = stored { store.readPointer() }
            installing = true
            Bodies(records).store(bundle = install.noneLoaded)?.let { return it }
            val file = file(verified)
            return installed(file.lastModified, install.noneLoaded, install.repair) { publication, updated ->
                installRecords(file, store, snapshot, publication, updated, logger, before) { serve(it, updated) }
            }
        }

        private fun rejected(check: PreloadSchema.Check.Rejected): SyncResult {
            val stopReason =
                if (check.index ==
                    null
                ) {
                    SyncStopReason.TOO_MANY_RECORDS
                } else {
                    SyncStopReason.SCHEMA_REJECTED
                }
            return end(Ended(stopReason, "$dataset: ${check.detail}"))
        }

        /**
         * The cap over [records] before any body is fetched (spec §7.4 "Records"): one declaring more than
         * `MAX_X5U_BYTES`, as configured, is `ATTACHMENT_OVER_CAP`, or null; each above half of `MAX_X5U_BYTES` is a
         * `CAP_NEAR_LIMIT` warning (§4).
         */
        private fun cap(records: List<PreloadRecord>): SyncResult? {
            val max = client.limits.maxX5uBytes
            records.firstOrNull { it.size > max }?.let { over ->
                return end(
                    Ended(SyncStopReason.ATTACHMENT_OVER_CAP, "${over.id}: ${over.size} bytes declared, cap $max"),
                )
            }
            for (r in records) {
                gates.nearCap(r.size, RevoktLimits.MAX_X5U_BYTES, r.id) { "${r.id}: ${r.size} bytes" }
            }
            return null
        }

        /** The generation file of the [verified] changeset: its records and `<ts>`, the signature and its leaf's hash. */
        private fun file(verified: ChangesetVerification.Verified): GenerationFile =
            GenerationFile(
                dataset = Dataset.INTERMEDIATES,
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

        /**
         * The attachments of [records] (spec §7.4 "Attachments"), each stored as its blob before the install, one at a
         * time, as it arrives: none stays here.
         */
        private inner class Bodies(
            private val records: List<PreloadRecord>,
        ) {
            /**
             * The (SHA-256, size) pairs this sync has seen stored, re-hashing and of that size, so none is read twice; a
             * record counts as stored only when both its signed hash and its signed size are here.
             */
            private val matched = HashSet<Pair<ByteString, Long>>()

            private val PreloadRecord.signed: Pair<ByteString, Long> get() = sha256 to size

            /**
             * Stores every record's blob: the bundle first when [bundle] (no generation loaded), then a fetch for each
             * still missing. The failure that ends the sync, or null.
             */
            fun store(bundle: Boolean): SyncResult? {
                for (r in records) {
                    if (r.signed !in matched && stored { store.readBlob(SignedBlob(r.sha256, r.size)) } != null) {
                        matched += r.signed
                    }
                }
                if (bundle) fromBundle(records.filter { it.signed !in matched })
                for (r in records) {
                    if (r.signed in matched) continue
                    val base = ok(sharedBase()) { return it }
                    val fetched =
                        client.fetchSigned(
                            r.id,
                            r.sha256,
                            r.size,
                            r.location,
                            base,
                            client.limits.maxX5uBytes,
                        )
                    put(ok(fetched) { return it }.toByteArray())
                }
                return null
            }

            /**
             * Spec §7.4 "The bundle": fetched from the sync's attachment base and read for [missing]'s entries, each
             * stored when it matches its record. A base or a bundle that fails to fetch or to read is logged and leaves
             * every record to its own fetch; a store failure while writing an entry propagates (`STORE_FAILED`).
             */
            private fun fromBundle(missing: List<PreloadRecord>) {
                // The base response's backoff counts whatever the bundle then supplies (§7.1: every response's).
                val baseResult = sharedBase()
                backoff(baseResult.backoffMillis)
                val base = (baseResult as? ClientResult.Ok)?.value
                val fetched = base?.let { client.fetchBundle(it) }
                backoff(fetched?.backoffMillis)
                val bytes = (fetched as? ClientResult.Ok)?.value
                if (bytes == null) {
                    val why = (fetched as? ClientResult.Failed)?.detail ?: "no attachment base"
                    logger.safeLog(
                        LogLevel.WARN,
                        "${source.sourceId} ${store.root}: the bundle: $why; fetching per record",
                    )
                    return
                }
                gates.nearCap(fetched, "the bundle", RevoktLimits.MAX_FILTER_BYTES)
                val limits = PreloadBundle.limits(client.limits.maxPreloadRecords, client.limits.maxFilterBytes)
                try {
                    PreloadBundle.read(bytes, missing, limits) { r, data -> if (r.signed !in matched) put(data) }
                } catch (e: PreloadBundle.BundleUnreadable) {
                    logger.safeLog(LogLevel.WARN, "${source.sourceId} ${store.root}: ${e.message}; fetching per record")
                }
            }

            /**
             * Writes [bytes], whose SHA-256 is a record's signed hash, as its blob; a rewrite of one that did not re-hash
             * counts a store failure, unless the served generation's failed load already counted it.
             */
            private fun put(bytes: ByteArray) {
                val sha256 = bytes.toByteString().sha256()
                val write = stored { store.putBlob(bytes) }
                if (write == BlobWrite.REWRITTEN && sha256.hex() !in reads.countedBlobs) storeFailures++
                matched += sha256 to bytes.size.toLong()
            }
        }
    }

    companion object {
        /**
         * The intermediates dataset of the source [client] serves, over [storage], or null when the source has no
         * `intermediates` collection: its layout ([layout]) under the client's caps.
         */
        fun of(
            client: RemoteSettingsClient,
            storage: StorageBackend,
            snapshot: SnapshotRef,
            logger: RevoktLogger,
            canonicaliser: (ByteArray) -> String? = ::canonicalSubject,
        ): IntermediatesDatasetSync? {
            client.source.collection(Dataset.INTERMEDIATES) ?: return null
            val layout = layout(storage, client.limits.maxJsonBytes, client.limits.maxPreloadRecords)
            return IntermediatesDatasetSync(
                client.forDataset(Dataset.INTERMEDIATES),
                layout,
                snapshot,
                logger,
                canonicaliser,
            )
        }

        /**
         * `intermediates/all/` over [storage]: Load's step 2 is the intermediates schema under [maxPreloadRecords]
         * (intermediates.md "The generation") over a file that is `LAST_VERIFIED_POLL` and from no seed, and a generation
         * names one blob per record, its signed hash and size.
         */
        fun layout(
            storage: StorageBackend,
            maxJsonBytes: Long,
            maxPreloadRecords: Int,
        ): StoreLayout {
            fun records(file: GenerationFile): List<PreloadRecord>? =
                (PreloadSchema.check(file.records, maxPreloadRecords) as? PreloadSchema.Check.Passed)?.records
            return StoreLayout(
                storage,
                Dataset.INTERMEDIATES,
                null,
                maxJsonBytes,
                places = {
                    it.freshness == Freshness.LAST_VERIFIED_POLL && it.seedFormat == null && records(
                        it,
                    ) != null
                },
                blobsOf = { file -> checkNotNull(records(file)).map { SignedBlob(it.sha256, it.size) } },
            )
        }
    }
}
