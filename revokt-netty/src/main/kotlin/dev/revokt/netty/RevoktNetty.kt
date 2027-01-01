// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// Spec §4: the binding functions are top-level; Java calls RevoktNetty.sslContext(revokt, …) (spec §3 module table).
@file:JvmName("RevoktNetty")
@file:OptIn(RevoktInternalApi::class)

package dev.revokt.netty

import dev.revokt.RevoktInternalApi
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.separateSslContext
import io.netty.handler.ssl.ApplicationProtocolConfig
import io.netty.handler.ssl.ApplicationProtocolConfig.Protocol
import io.netty.handler.ssl.ApplicationProtocolConfig.SelectedListenerFailureBehavior
import io.netty.handler.ssl.ApplicationProtocolConfig.SelectorFailureBehavior
import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.DelegatingSslContext
import io.netty.handler.ssl.IdentityCipherSuiteFilter
import io.netty.handler.ssl.JdkSslContext
import io.netty.handler.ssl.SslContext
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509TrustManager

/**
 * A Netty `SslContext` for clients whose handshakes revokt judges (spec §4): its only trust
 * manager is `revokt.trustManager(delegate)`. Java: `RevoktNetty.sslContext(revokt)`, and the same with the further
 * arguments.
 *
 * ```kotlin
 * val ssl = revokt.nettySslContext()
 * // in the ChannelInitializer, with the host and port you connect to:
 * channel.pipeline().addLast(ssl.newHandler(channel.alloc(), host, port))
 * ```
 *
 * gRPC over Netty needs HTTP/2:
 * `NettyChannelBuilder.forTarget(…).sslContext(revokt.nettySslContext(applicationProtocols = listOf("h2")))`.
 * `grpc-netty-shaded` has its own copy of Netty under another package name and cannot take this context.
 *
 * - **It does not start revokt.** Before `revokt.start()` and after `revokt.close()`, revokt does not evaluate a
 *   handshake that passes the platform's checks, and nothing fails to show it: `revokt.counters().unevaluated` counts it.
 * - **One for each client.** Every call makes a new context with TLS sessions of its own. Make one and keep it: a new
 *   one for each connection resumes nothing.
 * - **The host.** Every engine asks for a certificate for its peer host (`endpointIdentificationAlgorithm` `HTTPS`),
 *   which Netty does not do for an `SSLContext` it is given. So pass the host to `newHandler` or `newEngine`: a handshake
 *   on an engine made without one fails. The delegate does the check, as the platform's default one does. An explicit
 *   delegate that drops the `SSLEngine`, calling another trust manager's 2-argument `checkServerTrusted`, drops the host
 *   check with it, and nothing after the handshake makes up for that.
 * - **The delegate.** A null [delegate] is `revokt.trustManager`, the single instance over the platform's default
 *   delegate, which counts once toward `maxTrustManagers`; an explicit one is `revokt.trustManager(delegate)`, a further
 *   instance. A delegate `revokt.trustManager(delegate)` refuses throws as it does there.
 * - **Resumed sessions.** They do not outlive a change of what revokt decides with, as with `revokt.sslContext()`. Do not
 *   give `revokt.trustManager` to Netty's `SslContextBuilder` instead: a resumed session skips it.
 * - **No wait for data.** Netty handshakes on an `SSLEngine`, whose `checkServerTrusted` overload never waits for the
 *   first data (spec §5.1 overload table): until it is installed, a handshake allows what `NO_DATA` would reject. Wait for
 *   `revokt.awaitReady()` before the first connection.
 * - **The event loop.** As with any trust manager, the check runs on the event loop unless `newHandler` gets an executor.
 *
 * [keyManagers] are for client authentication, as in `revokt.sslContext`. [applicationProtocols] are offered through
 * ALPN in this order of preference; with none, ALPN is off. A server that picks none of them is accepted, and
 * `SslHandler.applicationProtocol()` is then null.
 */
@JvmName("sslContext")
@JvmOverloads
public fun Revokt.nettySslContext(
    delegate: X509TrustManager? = null,
    keyManagers: Array<KeyManager>? = null,
    applicationProtocols: List<String> = emptyList(),
): SslContext {
    // The two behaviours are the only ones Netty's JDK provider has for a client that does not fail without a match.
    val alpn =
        if (applicationProtocols.isEmpty()) {
            ApplicationProtocolConfig.DISABLED
        } else {
            ApplicationProtocolConfig(
                Protocol.ALPN,
                SelectorFailureBehavior.NO_ADVERTISE,
                SelectedListenerFailureBehavior.ACCEPT,
                applicationProtocols,
            )
        }
    val context =
        JdkSslContext(
            separateSslContext(delegate, keyManagers),
            true, // isClient
            null, // ciphers: Netty's default list
            IdentityCipherSuiteFilter.INSTANCE,
            alpn,
            ClientAuth.NONE,
            null, // protocols: Netty's default list
            false, // startTls
        )
    return HostCheckingSslContext(context)
}

/** [context], with the host check on for every engine, which a `JdkSslContext` over a given `SSLContext` leaves off. */
private class HostCheckingSslContext(
    context: SslContext,
) : DelegatingSslContext(context) {
    override fun initEngine(engine: SSLEngine) {
        engine.sslParameters = engine.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
    }
}
