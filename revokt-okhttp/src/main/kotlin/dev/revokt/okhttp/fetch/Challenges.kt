// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import dev.revokt.FetchResponse
import okhttp3.Authenticator
import okhttp3.Headers
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import okhttp3.Route
import java.net.HttpURLConnection.HTTP_PROXY_AUTH
import java.net.HttpURLConnection.HTTP_UNAUTHORIZED
import java.net.ProtocolException

/**
 * A 401 or 407 the OkHttp fetcher returns as its status, unanswered (spec §3 `HttpFetcher`: a 401 or 407 is `FAILED`,
 * and no fetcher answers a challenge). A `ProtocolException`, so OkHttp never retries the request on it.
 */
internal class ChallengeRefused(
    val status: Int,
    val headers: Headers,
) : ProtocolException("HTTP $status: the fetcher answers no challenge") {
    /** The response the fetcher returns: the status and headers, and no body. */
    fun toFetchResponse(): FetchResponse {
        val builder = FetchResponse.Builder().status(status)
        for (i in 0 until headers.size) builder.addHeader(headers.name(i), headers.value(i))
        return builder.build()
    }
}

/**
 * The fetcher's last network interceptor: a 401 or 407 from the server never reaches OkHttp's follow-up step. There a
 * 401 would go to the authenticator, which an interceptor of the base client can replace per call on OkHttp 5; a 407
 * would go to the base client's proxy authenticator, whose answer then reaches the origin through the tunnel, or, with
 * no proxy, fail with a `ProtocolException` that has no status. Neither is answered: the response is closed and
 * [ChallengeRefused] carries its status and headers up.
 */
internal object RefuseChallenges : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val response = chain.proceed(chain.request())
        if (response.code != HTTP_UNAUTHORIZED && response.code != HTTP_PROXY_AUTH) return response
        response.close()
        throw ChallengeRefused(response.code, response.headers)
    }
}

/**
 * The base client's proxy authenticator, inherited (spec §4 `http`: proxy-authenticated fleets set one), with one
 * change: when it gives up on a proxy's 407 to the `CONNECT`, the fetch returns that 407 as its status, where OkHttp
 * would throw an `IOException` that has none. OkHttp also asks before each `CONNECT`, with a synthetic 407 whose
 * challenge is `OkHttp-Preemptive`; no answer there only means no preemptive credentials, and the tunnel goes on.
 */
internal class RefusedTunnelAsStatus(
    private val delegate: Authenticator,
) : Authenticator {
    override fun authenticate(
        route: Route?,
        response: Response,
    ): Request? {
        val answer = delegate.authenticate(route, response)
        if (answer != null || response.header("Proxy-Authenticate") == PREEMPTIVE) return answer
        throw ChallengeRefused(response.code, response.headers)
    }
}

private const val PREEMPTIVE = "OkHttp-Preemptive"
