// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.okhttp

import okhttp3.OkHttp
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * The adapter's tests run on the OkHttp the engine brings (#376): the build passes the `okhttp-jvm` version the
 * published runtime classpath resolves, and the OkHttp on this classpath must be it, not mockwebserver's newer one.
 */
@Timeout(60)
class OkHttpVersionTest {
    @Test
    fun `the tests run on the engine's OkHttp`() {
        val engine =
            assertNotNull(System.getProperty("revokt.engineOkhttpVersion"), "the build sets the engine's version")
        assertEquals(engine, OkHttp.VERSION)
    }
}
