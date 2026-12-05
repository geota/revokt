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
 * `@RevoktInternalApi`: the bindings' fetchers (`OkHttpFetcher`) and `JdkHttpFetcher` implement it; a consumer's own
 * fetcher has nothing for revokt to check.
 */
@RevoktInternalApi
public interface CheckedHttpFetcher : HttpFetcher {
    /** Throws `IllegalArgumentException`, naming the rule and never a URL, when this fetcher breaks a spec §4 R rule. */
    public fun requireBuildable()
}
