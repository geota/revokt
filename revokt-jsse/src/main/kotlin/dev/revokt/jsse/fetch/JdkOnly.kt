// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

/**
 * Marks code that calls JDK 9+ networking API missing from Android (`HttpURLConnection.setAuthenticator`,
 * `Authenticator.getDefault()`), or an overload Android's class does not declare, which the animal-sniffer API-28 check
 * (CONTRIBUTING §3) then skips. The JDK fetcher carries it, since spec §4 never uses `JdkHttpFetcher` on Android, where
 * `AndroidHttpFetcher` or the OkHttp fetcher is the default, and so does the server-side `createSocket` of revokt's
 * socket factory, which nothing on Android can call.
 */
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
internal annotation class JdkOnly
