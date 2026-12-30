// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.RevoktInternalApi
import java.security.KeyManagementException
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLContextSpi
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * A JDK that cannot make a trust manager or a TLS context (spec §4 "Public type rule"): no app handles that case, and no
 * method declares it, so what the JDK throws, a checked exception, is the cause of an [IllegalStateException].
 */
class NoPlatformTlsTest {
    /** Runs [block] with a default `TrustManagerFactory` algorithm that no provider has. */
    private fun withoutTrustManagerFactory(block: () -> Unit) {
        val before = Security.getProperty(ALGORITHM)
        Security.setProperty(ALGORITHM, "absent")
        try {
            block()
        } finally {
            Security.setProperty(ALGORITHM, before)
        }
    }

    /** Runs [block] with a first provider whose `TLS` context refuses `init`. */
    private fun withFailingContext(block: () -> Unit) {
        val provider = FailingProvider()
        Security.insertProviderAt(provider, 1)
        try {
            block()
        } finally {
            Security.removeProvider(provider.name)
        }
    }

    @Test
    fun `defaultDelegate and build throw IllegalStateException with the JDK's exception as the cause`() =
        withoutTrustManagerFactory {
            val delegate = assertFailsWith<IllegalStateException> { JvmPlatformTrust().defaultDelegate() }
            assertIs<NoSuchAlgorithmException>(delegate.cause)
            val build = assertFailsWith<IllegalStateException> { bare().build() }
            assertIs<NoSuchAlgorithmException>(build.cause)
        }

    @Test
    fun `sslContext throws IllegalStateException with the JDK's exception as the cause, and works once the JDK does`() {
        bare().build().use { revokt ->
            withFailingContext {
                val thrown = assertFailsWith<IllegalStateException> { revokt.sslContext() }
                assertIs<KeyManagementException>(thrown.cause)
            }
            assertNotNull(revokt.sslContext().socketFactory)
        }
    }

    private class FailingProvider : Provider("Failing", "1", "a test's") {
        init {
            putService(
                object : Service(this, "SSLContext", "TLS", FailingSpi::class.java.name, null, null) {
                    override fun newInstance(constructorParameter: Any?): Any = FailingSpi()
                },
            )
        }
    }

    private class FailingSpi : SSLContextSpi() {
        override fun engineInit(
            km: Array<KeyManager>?,
            tm: Array<TrustManager>?,
            sr: SecureRandom?,
        ): Unit = throw KeyManagementException("refused")

        override fun engineGetSocketFactory(): SSLSocketFactory = SSLContext.getDefault().socketFactory

        override fun engineGetServerSocketFactory(): SSLServerSocketFactory = error("unused")

        override fun engineCreateSSLEngine(): SSLEngine = error("unused")

        override fun engineCreateSSLEngine(
            host: String?,
            port: Int,
        ): SSLEngine = error("unused")

        override fun engineGetServerSessionContext(): SSLSessionContext? = null

        override fun engineGetClientSessionContext(): SSLSessionContext? = null
    }

    private companion object {
        const val ALGORITHM = "ssl.TrustManagerFactory.algorithm"
    }
}
