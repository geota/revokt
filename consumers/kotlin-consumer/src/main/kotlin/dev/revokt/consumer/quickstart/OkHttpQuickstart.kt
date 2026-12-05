// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The README's "OkHttp on the JVM" quickstart (#395), compiled against the published artifacts and never run: it
// writes under /var/lib and fetches from Mozilla. The region is the README's block, line for line;
// .github/scripts/test_readme_snippets.py fails when they differ.
package dev.revokt.consumer.quickstart

// region okhttp-jvm
import dev.revokt.CrliteChannel
import dev.revokt.JvmStorage
import dev.revokt.MozillaRemoteSettings
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import dev.revokt.okhttp.revoktTrustManager
import okhttp3.OkHttpClient
import okhttp3.Request
import java.nio.file.Path

fun main() {
    // One instance per store directory, for the life of the process.
    val revokt =
        Revokt {
            channel = CrliteChannel.DEFAULT // every revocation reason; COMPAT is the smaller channel
            storage = JvmStorage.directory(Path.of("/var/lib/myapp/revokt-default"))
            sources {
                remoteSettings(MozillaRemoteSettings.DEFAULT) // Mozilla's signed feed
                seed(SeedSource.bundled()) // the default: the seed jar, for the first start
            }
        }
    revokt.start()

    val client =
        OkHttpClient
            .Builder()
            // ... your own settings first ...
            .revokt(revokt) // last: a later sslSocketFactory(...) would replace revokt
            .build()
    checkNotNull(client.revoktTrustManager()) { "something replaced revokt's TLS" }

    client.newCall(Request.Builder().url("https://example.com/").build()).execute().use { println(it.code) }

    revokt.close() // at shutdown, after the clients are done
}
// endregion okhttp-jvm
