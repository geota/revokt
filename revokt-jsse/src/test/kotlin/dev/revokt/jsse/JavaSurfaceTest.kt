// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.RevoktInternalApi
import java.io.IOException
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals

/** The checked exceptions a Java caller of revokt-jsse can catch (spec §4 "Public type rule"). */
class JavaSurfaceTest {
    private fun checked(
        type: Class<*>,
        method: String,
    ): List<List<Class<*>>> =
        type.declaredMethods
            .filter { it.name == method && !it.isSynthetic }
            .map { it.exceptionTypes.toList() }

    @Test
    fun `every check of the trust manager declares CertificateException`() {
        val type = RevoktTrustManager::class.java
        val expected = listOf<Class<*>>(CertificateException::class.java)
        assertEquals(List(4) { expected }, checked(type, "checkServerTrusted"))
        assertEquals(List(3) { expected }, checked(type, "checkClientTrusted"))
    }

    @Test
    fun `the JVM's fetcher and platform trust declare what their interfaces do`() {
        assertEquals(listOf(listOf<Class<*>>(IOException::class.java)), checked(JdkHttpFetcher::class.java, "fetch"))
        val chain = listOf(listOf<Class<*>>(CertificateException::class.java))
        assertEquals(chain, checked(JvmPlatformTrust::class.java, "verifiedChain"))
        assertEquals(chain, checked(JvmPlatformTrust::class.java, "cleanedChain"))
    }

    /** An `internal` constructor is public in the class file, and the API dump leaves it out. */
    @Test
    fun `what revokt alone makes has no constructor Java can call`() {
        val types =
            listOf(
                Revokt.Builder::class,
                Revokt.Sources::class,
                Revokt.Limits::class,
                RevoktTrustManager::class,
            )
        for (type in types) {
            assertEquals(emptyList(), type.java.constructors.filterNot { it.isSynthetic }, type.java.name)
        }
        val fetcher = JdkHttpFetcher::class.java.constructors.filterNot { it.isSynthetic }
        assertEquals(listOf(0), fetcher.map { it.parameterCount })
    }
}
