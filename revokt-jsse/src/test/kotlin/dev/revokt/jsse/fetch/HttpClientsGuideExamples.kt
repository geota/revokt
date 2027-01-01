// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import dev.revokt.jsse.Revokt
import java.net.URI
import java.net.http.HttpClient
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

// The Kotlin of docs/guide/http-clients.md: HttpClientsGuideTest compares each region with the guide's block, and runs it.

// region jdk
fun jdkClient(revokt: Revokt): HttpClient = HttpClient.newBuilder().sslContext(revokt.sslContext()).build()
// endregion jdk

// region url
fun open(
    url: URI,
    factory: SSLSocketFactory, // revokt.sslContext().socketFactory, made once
): HttpsURLConnection {
    val connection = url.toURL().openConnection() as HttpsURLConnection
    connection.sslSocketFactory = factory // before it connects
    return connection
}
// endregion url
