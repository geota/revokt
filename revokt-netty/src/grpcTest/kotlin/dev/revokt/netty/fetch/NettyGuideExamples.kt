// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.netty.fetch

import dev.revokt.jsse.Revokt
import dev.revokt.netty.nettySslContext
import io.grpc.ManagedChannel
import io.grpc.netty.NettyChannelBuilder
import io.netty.channel.ChannelInitializer
import io.netty.channel.socket.SocketChannel

// The Netty and gRPC Kotlin of docs/guide/http-clients.md: revokt-jsse's HttpClientsGuideTest compares each region with
// the guide's block, and GrpcNettyTest runs it.

// region netty
fun tlsFor(
    revokt: Revokt,
    host: String,
    port: Int,
): ChannelInitializer<SocketChannel> {
    val ssl = revokt.nettySslContext() // once for a client, not for each connection
    return object : ChannelInitializer<SocketChannel>() {
        override fun initChannel(channel: SocketChannel) {
            channel.pipeline().addLast(ssl.newHandler(channel.alloc(), host, port))
        }
    }
}
// endregion netty

// region grpc
fun grpcChannel(
    revokt: Revokt,
    target: String,
): ManagedChannel =
    NettyChannelBuilder
        .forTarget(target)
        .sslContext(revokt.nettySslContext(applicationProtocols = listOf("h2")))
        .build()
// endregion grpc
