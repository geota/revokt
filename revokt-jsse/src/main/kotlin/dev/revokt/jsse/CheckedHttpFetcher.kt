// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi

/**
 * A binding's [HttpFetcher] over a client the consumer configures, whose configuration `Revokt.Builder.build()` checks
 * (spec §4 R): a client the spec refuses fails the build, not a later fetch. `build()` calls [requireBuildable] once,
 * after its own checks and before it creates anything, and lets the `IllegalArgumentException` through.
 *
 * `JdkHttpFetcher`, `OkHttpFetcher` and `KtorHttpFetcher` implement it. The type is public because Kotlin infers it:
 * `if (a) OkHttpFetcher(client) else JdkHttpFetcher()` has this type. Do not implement it: a transport of your own
 * implements [HttpFetcher].
 */
public interface CheckedHttpFetcher : HttpFetcher {
    /**
     * Throws `IllegalArgumentException`, naming the rule and never a URL, when this fetcher breaks a spec §4 R rule. Java
     * can see it, but only revokt calls it.
     */
    @RevoktInternalApi
    public fun requireBuildable()
}
