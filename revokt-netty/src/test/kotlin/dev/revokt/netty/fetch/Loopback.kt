// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.netty.fetch

import io.netty.bootstrap.Bootstrap
import io.netty.bootstrap.ServerBootstrap
import io.netty.buffer.ByteBuf
import io.netty.buffer.Unpooled
import io.netty.channel.Channel
import io.netty.channel.ChannelFutureListener
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelInitializer
import io.netty.channel.EventLoopGroup
import io.netty.channel.SimpleChannelInboundHandler
import io.netty.channel.nio.NioEventLoopGroup
import io.netty.channel.socket.nio.NioServerSocketChannel
import io.netty.channel.socket.nio.NioSocketChannel
import io.netty.handler.codec.DecoderException
import io.netty.handler.ssl.ApplicationProtocolConfig
import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.IdentityCipherSuiteFilter
import io.netty.handler.ssl.JdkSslContext
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslHandler
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

/** ALPN with [protocols], or none. */
internal fun alpn(protocols: List<String>): ApplicationProtocolConfig =
    if (protocols.isEmpty()) {
        ApplicationProtocolConfig.DISABLED
    } else {
        ApplicationProtocolConfig(
            ApplicationProtocolConfig.Protocol.ALPN,
            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
            protocols,
        )
    }

/** What [Loopback.connect] saw of a connection the server answered: the protocol ALPN picked, and the engine's settings. */
internal class Answer(
    val protocol: String?,
    val parameters: SSLParameters,
)

/**
 * A Netty TLS server on `127.0.0.1` that answers each connection's first bytes with one byte and closes, and a client for
 * it. [requests] counts the connections whose bytes reached the server over TLS. [protocols] are the server's, for ALPN, and
 * [tlsVersion] the only version it speaks.
 */
internal class Loopback(
    tls: SSLContext = TestPki.serverContext(TestPki.loopback),
    protocols: List<String> = emptyList(),
    clientAuth: ClientAuth = ClientAuth.NONE,
    tlsVersion: String? = null,
) : AutoCloseable {
    val requests = AtomicInteger()

    @Suppress("DEPRECATION") // 4.2 has another one; this is the one both lines have.
    private val loops: EventLoopGroup = NioEventLoopGroup(2)

    private val server: Channel

    init {
        val context =
            JdkSslContext(
                tls,
                false,
                null,
                IdentityCipherSuiteFilter.INSTANCE,
                alpn(protocols),
                clientAuth,
                tlsVersion?.let { arrayOf(it) },
                false,
            )
        server =
            ServerBootstrap()
                .group(loops)
                .channel(NioServerSocketChannel::class.java)
                .childHandler(
                    initializer { channel ->
                        channel.pipeline().addLast(context.newHandler(channel.alloc()), Answering(requests))
                    },
                ).bind("127.0.0.1", 0)
                .sync()
                .channel()
    }

    val port: Int get() = (server.localAddress() as InetSocketAddress).port

    /**
     * Connects to the server with a handler [client] makes for [host], or for no host when it is null, and sends one
     * byte. Returns once the server answered and closed, or throws what ended the connection.
     */
    fun connect(
        client: SslContext,
        host: String? = "127.0.0.1",
    ): Answer {
        val answer = CompletableFuture<Answer>()
        val channel =
            Bootstrap()
                .group(loops)
                .channel(NioSocketChannel::class.java)
                .handler(
                    initializer { channel ->
                        val tls =
                            if (host == null) {
                                client.newHandler(channel.alloc())
                            } else {
                                client.newHandler(channel.alloc(), host, port)
                            }
                        channel.pipeline().addLast(tls, Asking(tls, answer))
                    },
                ).connect("127.0.0.1", port)
                .sync()
                .channel()
        try {
            return answer.get(30, TimeUnit.SECONDS)
        } catch (
            @Suppress("SwallowedException") e: ExecutionException, // only wraps what ended the connection
        ) {
            throw checkNotNull(e.cause)
        } finally {
            channel.close().sync()
        }
    }

    override fun close() {
        loops.shutdownGracefully(0, 5, TimeUnit.SECONDS).sync()
    }

    private class Answering(
        private val requests: AtomicInteger,
    ) : SimpleChannelInboundHandler<ByteBuf>() {
        override fun channelRead0(
            context: ChannelHandlerContext,
            message: ByteBuf,
        ) {
            requests.incrementAndGet()
            context.writeAndFlush(Unpooled.wrappedBuffer(byteArrayOf(1))).addListener(ChannelFutureListener.CLOSE)
        }

        // A client that refuses the handshake: the test sees it on its own side.
        @Deprecated("Netty deprecates it in ChannelHandler only")
        override fun exceptionCaught(
            context: ChannelHandlerContext,
            cause: Throwable,
        ) {
            context.close()
        }
    }

    private class Asking(
        private val tls: SslHandler,
        private val answer: CompletableFuture<Answer>,
    ) : SimpleChannelInboundHandler<ByteBuf>() {
        private var answered = false

        override fun channelActive(context: ChannelHandlerContext) {
            context.writeAndFlush(Unpooled.wrappedBuffer(byteArrayOf(1)))
        }

        override fun channelRead0(
            context: ChannelHandlerContext,
            message: ByteBuf,
        ) {
            answered = true
        }

        override fun channelInactive(context: ChannelHandlerContext) {
            if (answered) {
                answer.complete(Answer(tls.applicationProtocol(), tls.engine().sslParameters))
            } else {
                answer.completeExceptionally(IOException("closed without an answer"))
            }
        }

        @Deprecated("Netty deprecates it in ChannelHandler only")
        override fun exceptionCaught(
            context: ChannelHandlerContext,
            cause: Throwable,
        ) {
            // SslHandler is a decoder, so Netty wraps what its handshake threw.
            answer.completeExceptionally(if (cause is DecoderException) cause.cause else cause)
            context.close()
        }
    }

    private fun initializer(block: (Channel) -> Unit) =
        object : ChannelInitializer<Channel>() {
            override fun initChannel(channel: Channel): Unit = block(channel)
        }
}
