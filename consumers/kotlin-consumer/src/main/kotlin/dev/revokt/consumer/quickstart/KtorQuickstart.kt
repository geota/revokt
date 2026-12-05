// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The README's Ktor pointer (#395), compiled against the published artifacts and never run. The region is the README's
// block, line for line; .github/scripts/test_readme_snippets.py fails when they differ.
package dev.revokt.consumer.quickstart

import dev.revokt.jsse.Revokt
import dev.revokt.ktor.okhttp.revokt
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp

/** The Ktor client over a started [revokt]. */
fun ktorClient(revokt: Revokt): HttpClient {
    // region ktor
    val client =
        HttpClient(OkHttp) {
            // ... your own engine { } blocks first ...
            revokt(revokt) // last, as with OkHttp
        }
    // endregion ktor
    return client
}
