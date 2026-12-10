// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.RevoktLimits
import dev.revokt.SyncFailure
import dev.revokt.engine.fetch.Backoff
import dev.revokt.engine.fetch.ClientResult
import dev.revokt.engine.fetch.Timed
import dev.revokt.engine.fetch.X5uUrl
import dev.revokt.engine.fetch.fetchWithin
import kotlinx.coroutines.CoroutineDispatcher
import okio.ByteString
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * The two requests of one CRLSet sync (crlset.md "The update check"), over [source]'s values, through [fetcher] on [io]:
 * the update check ([updateCheck]), whose answer is read as data, and the CRX it names ([fetchCrx]). Both carry
 * `User-Agent` and no `Accept-Encoding` (the fetcher decodes gzip itself, spec §3), run under [fetchTimeoutMillis]
 * ([fetchWithin]), and carry the server's `Backoff` or `Retry-After` on their result, as the Remote Settings client's
 * do (§7.1). The fetcher follows no redirect (§3 `HttpFetcher`), so a `302` reaches here. Every result is a
 * [ClientResult], never a throw: a fetcher's throwable is `FAILED` with it as the cause.
 *
 * [maxCrxBytes] is the configured `MAX_CRX_BYTES`, the CRX fetch's `maxBodyBytes`; [maxCheckBytes] caps the update
 * check's body, which is never read.
 */
internal class CrlSetClient(
    val source: ChromeCrlSet,
    private val fetcher: HttpFetcher,
    private val io: CoroutineDispatcher,
    private val maxCrxBytes: Long = RevoktLimits.MAX_CRX_BYTES,
    private val maxCheckBytes: Long = RevoktLimits.MAX_JSON_BYTES,
    private val fetchTimeoutMillis: Long = RevoktLimits.FETCH_TIMEOUT,
) {
    init {
        require(maxCrxBytes >= RevoktLimits.MAX_CRX_BYTES) { "maxCrxBytes below MAX_CRX_BYTES: $maxCrxBytes" }
    }

    /**
     * The update check's URL: `<updateUrl>?response=redirect&x=<x>`, then `&tag=force_full` for the full cohort, where
     * `<x>` is `id=<app id>&v=<version>&uc&acceptformat=crx3` form-encoded and [version] is the live generation's
     * manifest `version`, empty when none is loaded (null).
     */
    fun updateCheckUrl(version: String?): String {
        val x = "id=${source.appId}&v=${version.orEmpty()}&uc&acceptformat=crx3"
        val tag =
            source.cohort.tag
                ?.let { "&tag=$it" }
                .orEmpty()
        return source.updateUrl + "?response=redirect&x=" + URLEncoder.encode(x, StandardCharsets.UTF_8) + tag
    }

    /**
     * The update check for [version] (null: no generation loaded): the CRX's URL from a `302`'s one `Location`, read by
     * the x5u URL grammar with no query and a host [ChromeCrlSet.allowedDomains] allows; null for a `204` beside a live
     * version ("no update"). A `204` to a check that sent an empty version, a `Location` that is missing, doubled or
     * refused, any other status and a failed fetch are `FAILED` with `UPDATE_CHECK`.
     */
    fun updateCheck(version: String?): ClientResult<String?> {
        val failure = SyncFailure.UPDATE_CHECK
        val response =
            when (val exchange = exchange(failure, updateCheckUrl(version), maxCheckBytes)) {
                is Exchange.Ended -> return exchange.result
                is Exchange.Answered -> exchange.response
            }
        val status = response.status
        val backoff = Backoff.read(response)

        fun failed(detail: String) = ClientResult.Failed(failure, detail, status, null, backoff)
        return when (status) {
            NO_CONTENT -> {
                if (version.isNullOrEmpty()) {
                    failed("204 to a check with no live version")
                } else {
                    ClientResult.Ok(null, status, backoff)
                }
            }

            FOUND -> {
                val locations = response.headerValues("Location")
                if (locations.size != 1) return failed("${locations.size} Location headers, not one")
                val location = locations[0]
                if ('?' in location || '#' in location) return failed("the Location has a query or fragment")
                val checked = X5uUrl.check(location, source.allowedDomains, emptyMap())
                val url = checked.url ?: return failed("the Location is refused: ${checked.failure}: ${checked.detail}")
                ClientResult.Ok(url, status, backoff)
            }

            else -> {
                failed("status $status")
            }
        }
    }

    /**
     * The CRX at [url], an [updateCheck] answer, under [maxCrxBytes]: a status other than 200, a failed fetch or a body
     * over the cap is `FAILED` with `CRX_FETCH`.
     */
    fun fetchCrx(url: String): ClientResult<ByteString> {
        val failure = SyncFailure.CRX_FETCH
        val response =
            when (val exchange = exchange(failure, url, maxCrxBytes)) {
                is Exchange.Ended -> return exchange.result
                is Exchange.Answered -> exchange.response
            }
        val status = response.status
        val backoff = Backoff.read(response)
        if (status != OK) return ClientResult.Failed(failure, "status $status", status, null, backoff)
        val bytes = response.bodyBytes
        return ClientResult.Ok(bytes, status, backoff, bytes.size.toLong())
    }

    private sealed class Exchange {
        /** A response whose body is within the request's cap. */
        class Answered(
            val response: FetchResponse,
        ) : Exchange()

        class Ended(
            val result: ClientResult.Failed,
        ) : Exchange()
    }

    /**
     * One request to [url] under [maxBodyBytes]. A header value holding a CR or LF, a throw, a null response, a timeout
     * and a body over the cap are `FAILED` with [failure], the code of the fetch it is.
     */
    private fun exchange(
        failure: SyncFailure,
        url: String,
        maxBodyBytes: Long,
    ): Exchange {
        val request =
            FetchRequest
                .Builder()
                .url(url)
                .header("User-Agent", source.userAgent)
                .maxBodyBytes(maxBodyBytes)
                .timeoutMillis(fetchTimeoutMillis)
                .build()
        for ((name, value) in request.headers) {
            if ('\r' in value || '\n' in value) return ended(failure, "$name holds a CR or LF")
        }
        val response =
            when (val timed = fetchWithin(io, request.timeoutMillis) { fetcher.fetch(request) }) {
                is Timed.Done -> timed.response ?: return ended(failure, "the fetcher returned null")

                is Timed.Threw -> return Exchange.Ended(
                    ClientResult.Failed(failure, "the fetcher threw", cause = timed.cause),
                )

                Timed.TimedOut -> return ended(failure, "no response within ${request.timeoutMillis} ms")
            }
        val size = response.bodyBytes.size
        if (size > maxBodyBytes) {
            val backoff = Backoff.read(response)
            val detail = "$size bytes, cap $maxBodyBytes"
            return Exchange.Ended(ClientResult.Failed(failure, detail, response.status, null, backoff))
        }
        return Exchange.Answered(response)
    }

    private fun ended(
        failure: SyncFailure,
        detail: String,
    ): Exchange = Exchange.Ended(ClientResult.Failed(failure, detail))

    private companion object {
        const val OK = 200
        const val NO_CONTENT = 204
        const val FOUND = 302
    }
}
