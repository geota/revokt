// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 resolves types with a Kotlin 2.0 compiler that cannot read the 2.4 stdlib's metadata, so it reports the code
// after an inline lambda's non-local return or `Nothing` call as unreachable; kotlinc's own unreachable-code check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.engine.update

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.SyncFailure
import dev.revokt.SyncResult
import dev.revokt.clubcard.RevoktInternalApi
import dev.revokt.clubcard.api.ClubcardFilters
import dev.revokt.clubcard.api.ClubcardFormatException
import dev.revokt.clubcard.port.Encoding
import dev.revokt.engine.fetch.ChangesetVerification
import dev.revokt.engine.fetch.CrliteRecord
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.store.BlobState
import dev.revokt.engine.store.BlobWrite
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.verify.ContentSignature
import dev.revokt.engine.verify.RawSignature
import okio.ByteString.Companion.toByteString

/**
 * The CRLite dataset of a Remote Settings source (spec §11's 0.2 row: "CRLite updater and the updater record over
 * `RevoktStorage.inMemory()`"), the first dataset of every sync (§7.1 "Datasets in one sync"): one generation per sync,
 * from the cursor when the store holds one (#141) and the whole collection otherwise (#137), its filters prepared and
 * prepared by [engine] and published. [DatasetSync] holds the steps every dataset shares; these are CRLite's steps 4 to
 * 9:
 * 4. The schema check and the channel filter ([RemoteSettingsClient.checkRecords]): `SCHEMA_REJECTED`.
 * 5. The generation's records and names ([placeFilters]): not exactly one full, or two attachments that map to one
 *    name, is `INDEX_INCONSISTENT` before any body is fetched.
 * 6. The rollback guard before any body ([DatasetSync.Attempt.decide]).
 * 7. The cap before any body: a signed record over `MAX_FILTER_BYTES` is `ATTACHMENT_OVER_CAP`, and nothing is
 *    fetched. There is no per-sync total, as neither Firefox nor upki has one (the maintainer's decision on #137;
 *    `MAX_SYNC_BYTES` is dropped).
 * 8. Each body, one at a time, full or delta: reused without a fetch when its blob is stored and re-hashes (§6.5,
 *    #201), as Firefox and upki reuse a filter on disk whose hash matches; otherwise fetched, checked against its
 *    signed size and hash and written as its blob (a stored blob that did not re-hash is rewritten,
 *    `storeFailures++`).
 * 9. [buildIndex], then [install] in §6.5's order.
 */
@OptIn(dev.revokt.RevoktInternalApi::class)
internal class CrliteDatasetSync(
    client: RemoteSettingsClient,
    store: StoreLayout,
    private val engine: RevocationEngine,
    snapshot: SnapshotRef,
    logger: RevoktLogger,
) : DatasetSync(client, store, snapshot, logger) {
    init {
        require(store.dataset == Dataset.CRLITE) { "the CRLite updater syncs CRLITE, not ${store.dataset}" }
    }

    override val freshness: Freshness get() = Freshness.RECORD_LAST_MODIFIED

    override fun attempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ): Attempt = CrliteAttempt(now, loaded, shared)

    @OptIn(RevoktInternalApi::class)
    private inner class CrliteAttempt(
        now: Long,
        loaded: LoadedUpdater,
        shared: SourceSync,
    ) : Attempt(now, loaded, shared) {
        private val channel: CrliteChannel = store.crliteChannel

        override fun checked(verified: ChangesetVerification.Verified): SyncResult {
            val crlite = ok(client.checkRecords(verified.records, channel)) { return it }
            val count = crlite.size.toLong()
            gates.nearCap(
                count,
                RevoktLimits.MAX_CHANGESET_RECORDS.toLong(),
                "records",
            ) { "$channel holds $count records" }
            return generation(verified, crlite)
        }

        /** Steps 5 and 6, over the [verified] changeset's schema-checked records of the channel, [crlite]. */
        private fun generation(
            verified: ChangesetVerification.Verified,
            crlite: List<CrliteRecord>,
        ): SyncResult {
            val records = crlite.map { it.toFilterRecord() }
            val placed =
                when (val placement = placeFilters(records, channel)) {
                    is Placement.Placed -> placement.filters
                    is IndexBuild.Refused -> return refused(placement)
                }
            val install =
                when (val decision = decide(verified.timestamp)) {
                    is Decision.End -> return decision.result
                    is Decision.Install -> decision
                }
            return fetched(verified, crlite, records, placed, install.noneLoaded, install.repair)
        }

        /**
         * Steps 7 to 9 for the [placed] filters of [records] (the channel's [crlite] records); [noneLoaded] when no
         * generation was live at the decision, so the install sets the watermark to `<ts>` (§7.1); [repair] for the
         * heal-install of the served generation (spec §6.5), which stays `UNCHANGED` and is never pruned after.
         */
        private fun fetched(
            verified: ChangesetVerification.Verified,
            crlite: List<CrliteRecord>,
            records: List<FilterRecord>,
            placed: List<PlacedFilter>,
            noneLoaded: Boolean,
            repair: Boolean,
        ): SyncResult {
            val byId = crlite.associateBy { it.id }
            val attachments = placed.map { byId.getValue(it.record.id) }
            cap(attachments)?.let { return it }
            installing = true
            val bodies = Bodies()
            for (r in attachments) bodies.fetch(r)?.let { return it }
            val built =
                when (val build = buildIndex(records, channel) { bodies.bytes(byId.getValue(it.id)) }) {
                    is IndexBuild.Built -> build
                    is IndexBuild.Refused -> return refused(build)
                }
            bodies.unlisted(placed)?.let { filter ->
                val detail = "${filter.record.id} is in an encoding the engine does not list (${engine.formats})"
                return end(Ended(SyncFailure.FORMAT_UNSUPPORTED, detail))
            }
            val pending = pending(verified, built, bodies.format(placed))
            return installed(pending.file.lastModified, noneLoaded, repair) { publication, updated ->
                install(pending, engine, store, snapshot, publication, updated, logger)
            }
        }

        /**
         * The generation to install: its generation file (spec §6.5), the verified payload's records and `<ts>` with the
         * signature that verified them and its leaf's SHA-256, and [built]'s index and placed filters. Its id,
         * `"<ts>/<last placed record id>"` (spec §4 `DataState.generationId`), is derived from them.
         */
        private fun pending(
            verified: ChangesetVerification.Verified,
            built: IndexBuild.Built,
            format: FilterFormat,
        ): PendingGeneration {
            val raw = checkNotNull(verified.entry.signature?.let(RawSignature::decode)) { "a verified signature" }
            val records = checkNotNull(ContentSignature.payloadRecords(verified.records)) { "verified records" }
            val file =
                GenerationFile(
                    dataset = Dataset.CRLITE,
                    channel = channel,
                    freshness = Freshness.RECORD_LAST_MODIFIED,
                    seedFormat = null,
                    signature = raw.toByteString(),
                    signerLeafSha256 =
                        verified.path.links[0]
                            .der
                            .toByteString()
                            .sha256(),
                    records = records,
                    lastModified = verified.timestamp,
                )
            return PendingGeneration(file, built.filters, built.index, format)
        }

        /**
         * Spec §5.1's cap over [attachments], every placed record's, before any body is fetched: a signed record
         * declaring more than `MAX_FILTER_BYTES` is `ATTACHMENT_OVER_CAP`, or null. Otherwise each declared size above
         * half of `MAX_FILTER_BYTES` is a `CAP_NEAR_LIMIT` warning (§4: "the signed size notwithstanding"), a reused
         * full's included.
         */
        private fun cap(attachments: List<CrliteRecord>): SyncResult? {
            val max = client.limits.maxFilterBytes
            attachments.firstOrNull { it.attachment.size > max }?.let { over ->
                val detail = "${over.id}: ${over.attachment.size} bytes declared, cap $max"
                return end(Ended(SyncFailure.ATTACHMENT_OVER_CAP, detail))
            }
            for (r in attachments) {
                gates.nearCap(
                    r.attachment.size,
                    RevoktLimits.MAX_FILTER_BYTES,
                    r.id,
                ) { "${r.id}: ${r.attachment.size} bytes" }
            }
            return null
        }

        /**
         * The bodies of one generation, fetched one at a time and each written as its blob as it arrives (§6.5: "write …,
         * drop the body"); none stays here. A body whose blob is stored and re-hashes is not fetched.
         */
        private inner class Bodies {
            private val encodings = HashMap<String, Encoding?>()

            /**
             * [r]'s blob: kept without a fetch when it is stored and re-hashes (#201: every stored filter is re-hashed
             * before it is reused), else fetched and written, a rewrite of one that did not re-hash counting a store
             * failure. The failure that ends the sync, or null.
             */
            fun fetch(r: CrliteRecord): SyncResult? {
                if (stored { store.blob(r.attachment.sha256) } == BlobState.MATCH) return null
                val bytes = attachment(r) { return it }
                val write = stored { store.putBlob(bytes) }
                if (write == BlobWrite.REWRITTEN && r.attachment.sha256.hex() !in reads.countedBlobs) storeFailures++
                return null
            }

            /** [r]'s body for [buildIndex], which reads each once, from its blob, re-hashed. Its encoding is noted. */
            fun bytes(r: CrliteRecord): ByteArray {
                val bytes =
                    stored { checkNotNull(store.readBlob(r.attachment.sha256)) { "the blob of ${r.id} is gone" } }
                encodings[r.id] = encoding(bytes)
                return bytes
            }

            /**
             * The first of [placed] whose encoding [engine] does not list (spec §3.2 `FORMAT_UNSUPPORTED`; the lead's
             * decision on #137: the check covers every placed filter, a full or a delta), or null. Called after
             * [buildIndex] decoded every placed filter, so each encoding is known.
             */
            fun unlisted(placed: List<PlacedFilter>): PlacedFilter? =
                placed.firstOrNull {
                    checkNotNull(encodings[it.record.id]) { "decoded" }.toFilterFormat() !in engine.formats
                }

            /**
             * The generation's format: the full's encoding. A delta may be in another one the engine lists, and each is
             * read as served (the maintainer's decision on #137, as Firefox's `cert_storage` and upki read each filter).
             * Called after [buildIndex] decoded every placed filter.
             */
            fun format(placed: List<PlacedFilter>): FilterFormat =
                checkNotNull(encodings[placed.first { it.full }.record.id]) { "decoded" }.toFilterFormat()

            private fun encoding(bytes: ByteArray): Encoding? =
                try {
                    ClubcardFilters.encodingOf(bytes)
                } catch (ignored: ClubcardFormatException) {
                    null // buildIndex decodes every placed filter and refuses this one (FILTER_UNREADABLE).
                }
        }
    }
}
