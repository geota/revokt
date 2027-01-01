// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.netty.fetch

import dev.revokt.Rule
import dev.revokt.jsse.Revokt
import dev.revokt.netty.nettySslContext
import io.grpc.CallOptions
import io.grpc.ManagedChannel
import io.grpc.MethodDescriptor
import io.grpc.Server
import io.grpc.ServerServiceDefinition
import io.grpc.Status
import io.grpc.StatusRuntimeException
import io.grpc.netty.NettyChannelBuilder
import io.grpc.netty.NettyServerBuilder
import io.grpc.stub.ClientCalls
import io.grpc.stub.ServerCalls
import io.netty.bootstrap.Bootstrap
import io.netty.channel.MultiThreadIoEventLoopGroup
import io.netty.channel.nio.NioIoHandler
import io.netty.channel.socket.nio.NioSocketChannel
import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.IdentityCipherSuiteFilter
import io.netty.handler.ssl.JdkSslContext
import io.netty.handler.ssl.SslHandler
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.InputStream
import java.net.InetSocketAddress
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** gRPC over Netty through [nettySslContext] (test-plan.md `GrpcNettyTest`), over a loopback gRPC server. */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
internal class GrpcNettyTest {
    private val closers = ArrayList<() -> Unit>()

    @AfterTest
    fun closeAll(): Unit = closers.asReversed().forEach { it() }

    private val calls = AtomicInteger()

    private val echo: MethodDescriptor<String, String> =
        MethodDescriptor
            .newBuilder(Text, Text)
            .setType(MethodDescriptor.MethodType.UNARY)
            .setFullMethodName("revokt.test/Echo")
            .build()

    private fun server(leaf: TestPki.Leaf): Server {
        val service =
            ServerServiceDefinition
                .builder("revokt.test")
                .addMethod(
                    echo,
                    ServerCalls.asyncUnaryCall { request, response ->
                        calls.incrementAndGet()
                        response.onNext(request)
                        response.onCompleted()
                    },
                ).build()
        val tls =
            JdkSslContext(
                TestPki.serverContext(leaf),
                false,
                null,
                IdentityCipherSuiteFilter.INSTANCE,
                alpn(listOf("h2")),
                ClientAuth.NONE,
                null,
                false,
            )
        return NettyServerBuilder
            .forAddress(InetSocketAddress("127.0.0.1", 0))
            .sslContext(tls)
            .addService(service)
            .build()
            .start()
            .also { closers += { it.shutdownNow().awaitTermination(5, TimeUnit.SECONDS) } }
    }

    private fun channel(
        server: Server,
        revokt: Revokt,
    ): ManagedChannel {
        closers += revokt::close
        revokt.start()
        return NettyChannelBuilder
            .forAddress("127.0.0.1", server.port)
            .sslContext(revokt.nettySslContext(TestPki.recordingTrustManager(), applicationProtocols = listOf("h2")))
            .build()
            .also { closers += { it.shutdownNow().awaitTermination(5, TimeUnit.SECONDS) } }
    }

    private fun ManagedChannel.echo(text: String): String =
        ClientCalls.blockingUnaryCall(this, echo, CallOptions.DEFAULT.withDeadlineAfter(30, TimeUnit.SECONDS), text)

    @Test
    fun `a call over an accepted certificate succeeds`() {
        assertEquals("hello", channel(server(TestPki.loopback), instance()).echo("hello"))
        assertEquals(1, calls.get())
    }

    @Test
    fun `a call over a rejected certificate fails, and never reaches the server`() {
        val channel = channel(server(TestPki.loopback), rejecting())
        val thrown = assertFailsWith<StatusRuntimeException> { channel.echo("hello") }
        assertEquals(Status.Code.UNAVAILABLE, thrown.status.code)
        assertEquals(Rule.NO_ISSUER, revoktCause(thrown)?.verdict?.rejectingRule, "$thrown")
        assertEquals(0, calls.get())
    }

    @Test
    fun `a call to a server whose certificate is for another host fails`() {
        val channel = channel(server(TestPki.wrongHost), instance())
        val thrown = assertFailsWith<StatusRuntimeException> { channel.echo("hello") }
        assertEquals(Status.Code.UNAVAILABLE, thrown.status.code)
        // The JDK's host check, not revokt.
        val causes = generateSequence<Throwable>(thrown) { it.cause }.map { it.message.orEmpty() }.toList()
        assertTrue(causes.any { "No subject alternative names" in it }, "$causes")
        assertEquals(0, calls.get())
    }

    @Test
    fun `a call with an authority of its own goes over the channel's connection, judged for the channel's host`() {
        val channel = channel(server(TestPki.bothLoopbacks), instance(refusingHost("localhost")))
        val options = CallOptions.DEFAULT.withDeadlineAfter(30, TimeUnit.SECONDS).withAuthority("localhost")
        assertEquals("hello", ClientCalls.blockingUnaryCall(channel, echo, options, "hello"))
    }

    @Test
    fun `the guide's two examples connect over the platform's trust`(
        @TempDir dir: File,
    ) {
        val revokt = withTestCaAsPlatformTrust(dir) { instance().also { it.trustManager } }
        closers += revokt::close
        revokt.start()
        val server = server(TestPki.loopback)
        val channel = grpcChannel(revokt, "127.0.0.1:${server.port}")
        closers += { channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS) }
        assertEquals("hello", channel.echo("hello"))

        val loops = MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory())
        closers += { loops.shutdownGracefully(0, 5, TimeUnit.SECONDS).sync() }
        val plain =
            Bootstrap()
                .group(loops)
                .channel(NioSocketChannel::class.java)
                .handler(tlsFor(revokt, "127.0.0.1", server.port))
                .connect("127.0.0.1", server.port)
                .sync()
                .channel()
        plain
            .pipeline()
            .get(SslHandler::class.java)
            .handshakeFuture()
            .sync()
        assertEquals(2L, revokt.counters().evaluations)
    }

    private object Text : MethodDescriptor.Marshaller<String> {
        override fun stream(value: String): InputStream = value.encodeToByteArray().inputStream()

        override fun parse(stream: InputStream): String = stream.readBytes().decodeToString()
    }
}
