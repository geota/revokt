// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The OkHttp on the test runtime classpath is the one the task names (`revokt.okhttpVersion`: the catalog's `okhttp`
 * for `test`, `okhttp5` for `testOkHttp5`), so a leg cannot silently run on the other OkHttp (D9).
 */
class OkHttpVersionTest {
    @Test
    fun `the runtime OkHttp is the leg's`() {
        val expected =
            checkNotNull(System.getProperty("revokt.okhttpVersion")) { "the test task sets revokt.okhttpVersion" }
        // Read reflectively: OkHttp.VERSION is a constant on 4.x, which the compiler inlines from the 4.12 jar, and a
        // property of the object on 5.x.
        val type = Class.forName("okhttp3.OkHttp")
        val runtime =
            if (type.fields.any { it.name == "VERSION" }) {
                type.getField("VERSION").get(null)
            } else {
                type.getMethod("getVERSION").invoke(type.getField("INSTANCE").get(null))
            }
        assertEquals(expected, runtime)
    }
}
