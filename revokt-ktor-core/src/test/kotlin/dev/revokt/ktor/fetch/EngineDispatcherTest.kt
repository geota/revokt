// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.fetch

import dev.revokt.ktor.KtorHttpFetcher
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import org.junit.jupiter.api.Timeout
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertSame

/**
 * The body is read on the fetch's own thread (spec §3 `HttpFetcher`: the fetch honours its thread's interruption),
 * whichever dispatcher Ktor runs `HttpStatement.execute`'s block on. `testEngineDispatcher` runs this class under
 * `io.ktor.client.statement.useEngineDispatcher=true`, which moves that block to the engine's dispatcher; `test` runs
 * it under Ktor 3's default.
 */
@Timeout(60)
class EngineDispatcherTest {
    @Test
    fun `the body is read on the thread that called fetch`() {
        if (System.getProperty("revokt.engineDispatcherLeg") == "true") {
            assertEquals("true", System.getProperty("io.ktor.client.statement.useEngineDispatcher"))
        }
        val reader = AtomicReference<Thread>()
        val recording: (java.io.InputStream, Boolean, Long) -> ByteArray = { raw, gzip, max ->
            reader.set(Thread.currentThread())
            readBody(raw, gzip, max)
        }
        val plain = "read here".encodeToByteArray()
        val handlers =
            mapOf(
                "/id" to respond(200, plain),
                "/gz" to respond(200, gzip(plain), "Content-Encoding" to "gzip"),
            )
        HttpClient(CIO) { engine { https { trustManager = TestPki.recordingTrustManager() } } }.use { client ->
            val fetcher = KtorHttpFetcher.over(client, { false }, recording)
            LoopbackHttps(handlers = handlers).use { server ->
                for (path in listOf("/id", "/gz")) {
                    reader.set(null)
                    assertContentEquals(plain, fetcher.fetch(request(server.url(path))).body)
                    assertSame(Thread.currentThread(), reader.get(), "$path was read on ${reader.get()}")
                }
            }
        }
    }
}
