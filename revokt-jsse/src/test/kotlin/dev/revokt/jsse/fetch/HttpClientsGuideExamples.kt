// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse.fetch

import dev.revokt.jsse.Revokt
import java.net.URI
import java.net.http.HttpClient
import javax.net.ssl.HttpsURLConnection

// The Kotlin of docs/guide/http-clients.md: HttpClientsGuideTest compares each region with the guide's block, and runs it.

// region jdk
fun jdkClient(revokt: Revokt): HttpClient = HttpClient.newBuilder().sslContext(revokt.sslContext()).build()
// endregion jdk

// region url
fun open(
    url: URI,
    revokt: Revokt,
): HttpsURLConnection {
    val connection = url.toURL().openConnection() as HttpsURLConnection
    connection.sslSocketFactory = revokt.sslContext().socketFactory // before it connects
    return connection
}
// endregion url
