// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.netty.fetch

import io.netty.util.Version
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The Netty on the test runtime classpath is the one the task names (`revokt.nettyVersion`: the catalog's `netty` for
 * `test`, `netty42` for `testNetty42`), so a leg cannot silently run on the other Netty.
 */
class NettyVersionTest {
    @Test
    fun `the runtime Netty is the leg's`() {
        val expected =
            checkNotNull(System.getProperty("revokt.nettyVersion")) { "the test task sets revokt.nettyVersion" }
        assertEquals(expected, Version.identify().getValue("netty-handler").artifactVersion())
    }
}
