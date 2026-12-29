// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.RevoktInternalApi
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLSession
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The verifiers revokt sets are known by identity (spec §4 `http`; ktor.md "The hostname verifier R"). */
class RevoktHostnameVerifiersTest {
    /** Equal to every other one. */
    private class Equal : HostnameVerifier {
        override fun verify(
            hostname: String?,
            session: SSLSession?,
        ): Boolean = true

        override fun equals(other: Any?): Boolean = other is Equal

        override fun hashCode(): Int = 1
    }

    @Test
    fun `a recorded verifier is revokt's, and an equal one is not`() {
        val recorded = Equal()
        assertFalse(RevoktHostnameVerifiers.isRevokts(recorded))
        RevoktHostnameVerifiers.record(recorded)
        assertTrue(RevoktHostnameVerifiers.isRevokts(recorded))
        assertFalse(RevoktHostnameVerifiers.isRevokts(Equal()))
    }
}
