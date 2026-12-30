// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.fetch

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.SyncStopReason
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonNull
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonValue
import dev.revokt.engine.verify.ContentSignature
import kotlinx.coroutines.CoroutineDispatcher
import okio.ByteString

/**
 * The caps and the deadline one client fetches under (spec §5.1 limits). Caps are overridable upward only, as the
 * builder's `limits { }` is (§4: a lower value throws).
 */
internal data class FetchLimits(
    val maxJsonBytes: Long = RevoktLimits.MAX_JSON_BYTES,
    val maxX5uBytes: Long = RevoktLimits.MAX_X5U_BYTES,
    val maxFilterBytes: Long = RevoktLimits.MAX_FILTER_BYTES,
    val maxChangesetRecords: Int = RevoktLimits.MAX_CHANGESET_RECORDS,
    val fetchTimeoutMillis: Long = RevoktLimits.FETCH_TIMEOUT,
    val maxPreloadRecords: Int = RevoktLimits.MAX_PRELOAD_RECORDS,
) {
    init {
        require(maxJsonBytes >= RevoktLimits.MAX_JSON_BYTES) { "maxJsonBytes below MAX_JSON_BYTES: $maxJsonBytes" }
        require(maxX5uBytes >= RevoktLimits.MAX_X5U_BYTES) { "maxX5uBytes below MAX_X5U_BYTES: $maxX5uBytes" }
        require(
            maxFilterBytes >= RevoktLimits.MAX_FILTER_BYTES,
        ) { "maxFilterBytes below MAX_FILTER_BYTES: $maxFilterBytes" }
        require(maxChangesetRecords >= RevoktLimits.MAX_CHANGESET_RECORDS) {
            "maxChangesetRecords below MAX_CHANGESET_RECORDS: $maxChangesetRecords"
        }
        require(fetchTimeoutMillis > 0) { "fetchTimeoutMillis must be positive, got $fetchTimeoutMillis" }
        require(maxPreloadRecords >= RevoktLimits.MAX_PRELOAD_RECORDS) {
            "maxPreloadRecords below MAX_PRELOAD_RECORDS: $maxPreloadRecords"
        }
    }
}

/**
 * One collection's changeset as served (spec §7.1), nothing in it verified yet. [timestamp] is the envelope's
 * `timestamp`, the `<ts>` the content-signature payload is built with (`"last_modified": "<ts>"`, as Firefox builds it
 * and as Mozilla's signature over the corpus changeset verifies, #163): it is the signed `<ts>` once, and only once,
 * the signature verifies over it. No other timestamp of the envelope (`metadata.last_modified`, a record's
 * `last_modified`) is read. [signatures] is `metadata.signatures`, one element per array element in array order (null
 * for a JSON `null`, which Firefox's destructuring throws on), and empty when it is absent or not an array;
 * `metadata.signature` is not read (spec §7.1, revision 56, #191). [ChangesetVerifier] verifies it.
 */
internal class Changeset(
    val timestamp: Long,
    val changes: List<JsonObject>,
    val signatures: List<SignatureEntry?>,
) {
    override fun toString(): String = "Changeset(timestamp=$timestamp, ${changes.size} changes, signatures=$signatures)"
}

/** `monitor/changes` as served (spec §7.1): its `changes`, unverified, which [RemoteSettingsClient.expected] reads. */
internal class ChangesListing(
    val changes: List<JsonValue>,
) {
    override fun toString(): String = "ChangesListing(${changes.size} changes)"
}

/**
 * One `metadata.signatures[]` element's three fields as served (spec §7.1), each null when absent or not a string; an
 * element that is neither an object nor `null` has all three null, as Firefox's destructuring reads it. [modeGiven] is
 * whether `mode` is present and not JSON `null`, whatever its type. Unsigned: [x5u] and [mode] say how to verify
 * [signature], and only a verified one is trusted.
 */
internal class SignatureEntry(
    val signature: String?,
    val x5u: String?,
    val mode: String?,
    val modeGiven: Boolean = mode != null,
) {
    /**
     * Whether the entry may be tried for its `mode`: absent or `null` (Firefox's `mode && mode !== "p384ecdsa"`), or the
     * string `p384ecdsa`. Any other value, a non-string or `""` included, is a mode revokt cannot verify.
     */
    val modeSupported: Boolean get() = !modeGiven || mode == ContentSignature.MODE

    override fun toString(): String = "SignatureEntry(x5u=$x5u, mode=$mode)"
}

/**
 * The Remote Settings client of spec §7.1 for one [dataset] of one [source], over the §3 fetch seam. Call-driven: the
 * schedule (#147), verification (#137), the reset-and-retry and deltas (#141) and the backoff persistence (#131) are
 * its callers'. Only `monitor/changes` and the collection's `changeset` are requested, plus the x5u chain and the
 * attachments.
 *
 * Every request carries `User-Agent` ([MozillaRemoteSettings.userAgent]); a conditional changeset fetch also carries
 * `If-None-Match` as the quoted `_since`, synthesised, never an echoed ETag; no request carries `Accept-Encoding` (the
 * fetcher decodes gzip itself, §3). Every fetch runs on [io] under [FetchLimits.fetchTimeoutMillis] ([fetchWithin]), and
 * its body is re-checked against the request's cap before anything reads it. A 304 is [ClientResult.Unchanged] only
 * for the conditional changeset fetch; any other status but 200 is `FAILED` with the status, so a 3xx is never followed
 * and a 401 or 407 never answered. Every result is a [ClientResult], never a throw: a fetcher's throwable is `FAILED`
 * with it as the cause (§3), and only a fault in revokt's own code here propagates, to the loader's catch (§6.5).
 *
 * URLs join a base and a path with exactly one `/` ([joinUrl]), for [MozillaRemoteSettings.baseUrl] and for the
 * attachment base ([attachmentBase]) with `attachment.location` alike (#177).
 */
internal class RemoteSettingsClient(
    val source: MozillaRemoteSettings,
    private val dataset: Dataset,
    private val fetcher: HttpFetcher,
    private val io: CoroutineDispatcher,
    val limits: FetchLimits = FetchLimits(),
) {
    private val collection: String =
        requireNotNull(source.collection(dataset)) { "${source.sourceId} has no collection for $dataset" }

    /**
     * The collection's timestamp as `monitor/changes` lists it, the `_expected` for [fetchChangeset]: [pollListing], then
     * [expected] for this client's collection.
     */
    fun pollChanges(): ClientResult<Long> =
        when (val listing = pollListing()) {
            is ClientResult.Ok -> expected(listing)
            is ClientResult.Failed -> listing
            is ClientResult.Unchanged -> error("monitor/changes is never conditional")
        }

    /**
     * `monitor/changes`, read once per sync for every dataset of the source (spec §7.1 "Datasets in one sync"). The
     * request carries `_expected=0` (mandatory, §7.1; this poll has no expectation of its own). A body that is not a
     * changeset envelope is `CHANGESET_MALFORMED`; each dataset reads its own collection from it with [expected].
     */
    fun pollListing(): ClientResult<ChangesListing> {
        val url = joinUrl(source.baseUrl, "buckets/monitor/collections/changes/changeset?_expected=0")
        val body =
            when (val exchange = exchange(SyncStopReason.CHANGESET_FETCH, url, limits.maxJsonBytes, cursor = null)) {
                is Exchange.Ended -> return exchange.result
                is Exchange.Body -> exchange
            }
        val changes =
            envelope(body.bytes)?.let { it["changes"] as? JsonArray }
                ?: return malformed(body, "monitor/changes is not a changeset")
        return ClientResult.Ok(ChangesListing(changes.items), body.status, body.backoffMillis, body.size)
    }

    /**
     * This client's collection's timestamp in [listing], `monitor/changes` as [pollListing] read it. The listed
     * `last_modified` must be an integer from 0 to `Long.MAX_VALUE`, so only an integer ever enters the changeset's query
     * string; a body that lists the collection other than once is `CHANGESET_MALFORMED`, for this dataset alone (§7.1).
     */
    fun expected(listing: ClientResult.Ok<ChangesListing>): ClientResult<Long> {
        fun malformed(detail: String): ClientResult.Failed =
            ClientResult.Failed(
                SyncStopReason.CHANGESET_MALFORMED,
                detail,
                listing.httpStatus,
                null,
                listing.backoffMillis,
            )
        val listed =
            listing.value.changes.filter {
                it is JsonObject && stringOf(it["bucket"]) == source.bucket && stringOf(it["collection"]) == collection
            }
        if (listed.size !=
            1
        ) {
            return malformed("monitor/changes lists ${source.bucket}/$collection ${listed.size} times")
        }
        val expected =
            countOf((listed.single() as JsonObject)["last_modified"])
                ?: return malformed("last_modified is not an integer ≥ 0")
        return ClientResult.Ok(expected, listing.httpStatus, listing.backoffMillis, listing.bodyBytes)
    }

    /** This client's source and settings for [other], another dataset of the source (spec §7.1 "Datasets in one sync"). */
    fun forDataset(other: Dataset): RemoteSettingsClient = RemoteSettingsClient(source, other, fetcher, io, limits)

    /**
     * The collection's changeset at [expected] (`_expected`, mandatory), the whole collection when [since] is null, else
     * the changes after [since], the served generation's `<ts>` (`_since=<since>`, bare, as Firefox's
     * `RemoteSettingsClient` sends it at `cac25a6fa321b0051932359b84c4e2fe3caabdc5`), with `If-None-Match: "<since>"`,
     * quoted, as §3 says, when [ifNoneMatch] (a 304 is then [ClientResult.Unchanged]; without it a 304 is `FAILED`).
     * The body is parsed with the engine's JSON tree under `MAX_JSON_BYTES`; its `changes` are objects and its
     * `timestamp` an integer from 0 to `Long.MAX_VALUE`, else `CHANGESET_MALFORMED`. Nothing in it is trusted until
     * [ChangesetVerifier] verifies it.
     */
    fun fetchChangeset(
        expected: Long,
        since: Long?,
        ifNoneMatch: Boolean = since != null,
    ): ClientResult<Changeset> {
        require(since != null || !ifNoneMatch) { "If-None-Match is the quoted _since" }
        if (expected < 0 || (since != null && since < 0)) {
            return ClientResult.Failed(
                SyncStopReason.CHANGESET_FETCH,
                "_expected $expected, _since $since: not integers ≥ 0",
            )
        }
        val query = "?_expected=$expected" + (since?.let { "&_since=$it" } ?: "")
        val url = joinUrl(source.baseUrl, "buckets/${source.bucket}/collections/$collection/changeset$query")
        val etag = since.takeIf { ifNoneMatch }
        val body =
            when (val exchange = exchange(SyncStopReason.CHANGESET_FETCH, url, limits.maxJsonBytes, cursor = etag)) {
                is Exchange.Ended -> return exchange.result
                is Exchange.Body -> exchange
            }
        val root =
            envelope(body.bytes)
                ?: return malformed(body, "the body is not a JSON object")
        val changes =
            (root["changes"] as? JsonArray)?.items?.map {
                it as? JsonObject
                    ?: return malformed(body, "a change is not an object")
            }
                ?: return malformed(body, "changes is not an array")
        val timestamp = countOf(root["timestamp"]) ?: return malformed(body, "timestamp is not an integer ≥ 0")
        val signatures =
            ((root["metadata"] as? JsonObject)?.get("signatures") as? JsonArray)?.items.orEmpty().map(::signatureEntry)
        return ClientResult.Ok(Changeset(timestamp, changes, signatures), body.status, body.backoffMillis, body.size)
    }

    /**
     * The x5u chain's bytes from [url], the changeset's unsigned `x5u` (spec §7.1): [X5uUrl]'s rules first, the
     * rewrite included, and nothing is fetched when one fails (`X5U_URL`); then the fetch, capped at `MAX_X5U_BYTES`
     * (`X5U_FETCH`).
     */
    fun fetchX5u(url: String): ClientResult<ByteString> {
        val checked = X5uUrl.check(url, source.allowedDomains, source.x5uHostRewrites)
        val allowed =
            checked.url
                ?: return ClientResult.Failed(
                    SyncStopReason.X5U_URL,
                    "${checked.failure}: ${checked.detail}",
                )
        return when (val exchange = exchange(SyncStopReason.X5U_FETCH, allowed, limits.maxX5uBytes, cursor = null)) {
            is Exchange.Ended -> exchange.result
            is Exchange.Body -> ClientResult.Ok(exchange.bytes, exchange.status, exchange.backoffMillis, exchange.size)
        }
    }

    /**
     * Schema-checks [records], the verified and merged set (tombstones removed), for this client's collection
     * ([CrliteSchema]), then keeps [channel]'s. A failing record is `SCHEMA_REJECTED` (§7.1),
     * a §6.3 filename failure included (the issue's reading: 2690 puts the filename "under §6.3's rule" in the schema);
     * more than `MAX_CHANGESET_RECORDS` kept records is `TOO_MANY_RECORDS`, before any body fetch. Fetches nothing.
     */
    fun checkRecords(
        records: List<JsonObject>,
        channel: CrliteChannel,
    ): ClientResult<List<CrliteRecord>> =
        when (val check = CrliteSchema.check(records, channel, limits.maxChangesetRecords)) {
            is RecordCheck.Passed -> {
                ClientResult.Ok(check.records, null, null)
            }

            is RecordCheck.Rejected -> {
                if (check.index == null) {
                    ClientResult.Failed(SyncStopReason.TOO_MANY_RECORDS, check.detail)
                } else {
                    ClientResult.Failed(SyncStopReason.SCHEMA_REJECTED, "$dataset: ${check.detail}")
                }
            }
        }

    /**
     * The base every attachment `location` is joined to (spec §7.1): [MozillaRemoteSettings.attachmentBaseUrl] when set,
     * with no fetch; else the server root's `capabilities.attachments.base_url`, fetched from `<baseUrl>/` under
     * `MAX_JSON_BYTES` and checked by [AttachmentBase], its host under [MozillaRemoteSettings.allowedDomains]. Anything
     * else, a failed fetch of the root included, is `ATTACHMENT_BASE`, with no fallback. The caller reads it
     * once per sync, before the first attachment it fetches, and keeps nothing after the sync.
     */
    fun attachmentBase(): ClientResult<String> {
        source.attachmentBaseUrl?.let { return ClientResult.Ok(it, null, null) }
        val url = joinUrl(source.baseUrl, "")
        val body =
            when (val exchange = exchange(SyncStopReason.ATTACHMENT_BASE, url, limits.maxJsonBytes, cursor = null)) {
                is Exchange.Ended -> return exchange.result
                is Exchange.Body -> exchange
            }

        fun refused(detail: String): ClientResult.Failed = body.failed(SyncStopReason.ATTACHMENT_BASE, "$url: $detail")
        val capabilities = envelope(body.bytes)?.get("capabilities") as? JsonObject
        val served =
            stringOf((capabilities?.get("attachments") as? JsonObject)?.get("base_url"))
                ?: return refused("no string capabilities.attachments.base_url")
        val base = AttachmentBase.check(served, source.allowedDomains) { return refused("base_url \"$served\": $it") }
        return ClientResult.Ok(base, body.status, body.backoffMillis, body.size)
    }

    /**
     * [record]'s attachment from [base] ([attachmentBase]) + its relative `location`, capped at `min(attachment.size,
     * MAX_FILTER_BYTES)` (spec §5.1). A declared size above `MAX_FILTER_BYTES` is `ATTACHMENT_OVER_CAP` before any
     * fetch (#137); a failed fetch is `ATTACHMENT_FETCH`; the body's size and SHA-256 must equal the signed record's,
     * else `ATTACHMENT_MISMATCH`.
     * [record] comes from [checkRecords] over a changeset whose signature verified: its size and hash are only as
     * trustworthy as that.
     */
    fun fetchAttachment(
        record: CrliteRecord,
        base: String,
    ): ClientResult<ByteString> {
        val a = record.attachment
        return fetchSigned(record.id, a.sha256, a.size, a.location, base, limits.maxFilterBytes)
    }

    /**
     * The signed attachment of the record [id] (its signed [sha256] and [size]) from [base] + its relative [location],
     * capped at `min(size, cap)`: a declared [size] above [cap] is `ATTACHMENT_OVER_CAP` before any fetch, a failed
     * fetch `ATTACHMENT_FETCH`, and a body whose size or SHA-256 is not the signed one `ATTACHMENT_MISMATCH`. CRLite's
     * cap is `MAX_FILTER_BYTES`, an intermediates record's `MAX_X5U_BYTES` (spec §7.4 "Attachments").
     */
    @Suppress("LongParameterList") // The signed record's three attachment fields, the base and the cap.
    fun fetchSigned(
        id: String,
        sha256: ByteString,
        size: Long,
        location: String,
        base: String,
        cap: Long,
    ): ClientResult<ByteString> {
        if (size > cap) {
            return ClientResult.Failed(SyncStopReason.ATTACHMENT_OVER_CAP, "$id: $size bytes declared, cap $cap")
        }
        val url = joinUrl(base, location)
        val body =
            when (val exchange = exchange(SyncStopReason.ATTACHMENT_FETCH, url, size, cursor = null)) {
                is Exchange.Ended -> return exchange.result
                is Exchange.Body -> exchange
            }
        if (body.bytes.size.toLong() != size) {
            return body.failed(SyncStopReason.ATTACHMENT_MISMATCH, "$id: ${body.bytes.size} bytes, signed size $size")
        }
        if (body.bytes.sha256() != sha256) {
            return body.failed(SyncStopReason.ATTACHMENT_MISMATCH, "$id: SHA-256 differs from the signed hash")
        }
        return ClientResult.Ok(body.bytes, body.status, body.backoffMillis, body.size)
    }

    /**
     * The collection's attachment bundle, `<base>bundles/<bucket>--<collection>.zip` (spec §7.4 "The bundle",
     * Firefox's `Attachments.cacheAll`), joined to [base] with exactly one `/`: an unsigned body capped at
     * `MAX_FILTER_BYTES`. A failure is `ATTACHMENT_FETCH`, which the caller never ends a sync with: each entry counts only
     * when it matches a signed record.
     */
    fun fetchBundle(base: String): ClientResult<ByteString> {
        val url = joinUrl(base, "bundles/${source.bucket}--$collection.zip")
        return when (
            val exchange =
                exchange(
                    SyncStopReason.ATTACHMENT_FETCH,
                    url,
                    limits.maxFilterBytes,
                    cursor = null,
                )
        ) {
            is Exchange.Ended -> exchange.result
            is Exchange.Body -> ClientResult.Ok(exchange.bytes, exchange.status, exchange.backoffMillis, exchange.size)
        }
    }

    private sealed class Exchange {
        /** A 200 whose body is within the request's cap. */
        class Body(
            val bytes: ByteString,
            val status: Int,
            val backoffMillis: Long?,
        ) : Exchange() {
            val size: Long get() = bytes.size.toLong()

            fun failed(
                stopReason: SyncStopReason,
                detail: String,
            ): ClientResult.Failed = ClientResult.Failed(stopReason, detail, status, null, backoffMillis)
        }

        class Ended(
            val result: ClientResult<Nothing>,
        ) : Exchange()
    }

    /**
     * One request to [url] under [maxBodyBytes]; [cursor] makes it conditional. Header values are checked before the
     * fetch: a CR or LF is `FAILED`, never sanitised (#177). Every failure of the exchange itself is [fetch], the code
     * of the fetch it is (spec §3: a 401 or 407 is the code of the fetch it interrupted).
     */
    private fun exchange(
        fetch: SyncStopReason,
        url: String,
        maxBodyBytes: Long,
        cursor: Long?,
    ): Exchange {
        val request =
            FetchRequest
                .Builder()
                .url(url)
                .header("User-Agent", source.userAgent)
                .apply { if (cursor != null) header("If-None-Match", "\"$cursor\"") }
                .maxBodyBytes(maxBodyBytes)
                .timeoutMillis(limits.fetchTimeoutMillis)
                .build()
        for ((name, value) in request.headers) {
            if ('\r' in value || '\n' in value) {
                return end(ClientResult.Failed(fetch, "$name holds a CR or LF"))
            }
        }
        val response: FetchResponse =
            when (val timed = fetchWithin(io, request.timeoutMillis) { fetcher.fetch(request) }) {
                is Timed.Done -> {
                    timed.response
                        ?: return end(
                            ClientResult.Failed(fetch, "the fetcher returned null"),
                        )
                }

                is Timed.Threw -> {
                    return end(
                        ClientResult.Failed(
                            fetch,
                            "the fetcher threw",
                            cause = timed.cause,
                        ),
                    )
                }

                Timed.TimedOut -> {
                    return end(
                        ClientResult.Failed(
                            fetch,
                            "no response within ${request.timeoutMillis} ms",
                        ),
                    )
                }
            }
        val status = response.status
        val backoff = Backoff.read(response)
        if (status == ClientResult.NOT_MODIFIED && cursor != null) return end(ClientResult.Unchanged(backoff))
        if (status != ClientResult.OK) {
            return end(ClientResult.Failed(fetch, "status $status", status, null, backoff))
        }
        val bytes = response.bodyBytes
        if (bytes.size > maxBodyBytes) {
            return end(
                ClientResult.Failed(
                    fetch,
                    "${bytes.size} bytes, cap $maxBodyBytes",
                    status,
                    null,
                    backoff,
                ),
            )
        }
        return Exchange.Body(bytes, status, backoff)
    }

    private fun end(result: ClientResult<Nothing>): Exchange = Exchange.Ended(result)

    /** [bytes] as a JSON object under `MAX_JSON_BYTES`, or null when it is not one. */
    private fun envelope(bytes: ByteString): JsonObject? =
        try {
            Json.parse(bytes.toByteArray(), limits.maxJsonBytes) as? JsonObject
        } catch (ignored: JsonParseException) {
            null
        }

    /**
     * The changeset or `monitor/changes` body is not the envelope: `CHANGESET_MALFORMED`, with the response's status.
     */
    private fun malformed(
        body: Exchange.Body,
        detail: String,
    ): ClientResult.Failed = body.failed(SyncStopReason.CHANGESET_MALFORMED, detail)

    /** One `metadata.signatures[]` element ([SignatureEntry]): null for a JSON `null`. */
    private fun signatureEntry(element: JsonValue): SignatureEntry? {
        if (element == JsonNull) return null
        val fields = element as? JsonObject ?: JsonObject.EMPTY
        val mode = fields["mode"]
        return SignatureEntry(
            stringOf(fields["signature"]),
            stringOf(fields["x5u"]),
            stringOf(mode),
            mode != null && mode != JsonNull,
        )
    }
}

/**
 * [base] and [path] with exactly one `/` between them, whatever slashes either brings (#177: one rule for `baseUrl` and
 * for the attachment base with `attachment.location`).
 */
internal fun joinUrl(
    base: String,
    path: String,
): String = base.trimEnd('/') + "/" + path.trimStart('/')
