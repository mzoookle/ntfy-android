package io.heckel.ntfy.sso

import okhttp3.HttpUrl
import java.io.InputStream
import java.net.URLDecoder

internal object Protocol {
    fun sameOrigin(server: HttpUrl, url: HttpUrl) =
        url.isHttps && url.host == server.host && url.port == server.port

    fun validTopic(name: String) = Regex("[A-Za-z0-9_-]{1,64}").matches(name)

    // Bound the entire request, including headers. Never log the request target.
    fun callback(input: InputStream, path: String, port: Int): String? {
        val data = input.buffered()
        val request = StringBuilder()
        while (request.length < 24576) {
            val ch = data.read()
            if (ch < 0) return null
            request.append(ch.toChar())
            if (ch != 10 || !request.endsWith("\r\n\r\n")) continue
            val lines = request.toString().split("\r\n")
            val parts = lines.first().split(" ")
            if (parts.size != 3 || parts[0] != "GET" || !parts[1].startsWith("$path?")) return null
            val hosts = lines.filter { it.startsWith("Host:", true) }
            if (hosts.singleOrNull()?.substringAfter(':')?.trim() != "localhost:$port") return null
            val entry = parts[1].substringAfter('?').split('&')
                .singleOrNull { it.startsWith("pomerium_jwt=") } ?: return null
            val value = try {
                URLDecoder.decode(entry.substringAfter('='), "UTF-8")
            } catch (_: IllegalArgumentException) { return null }
            return value.takeIf { it.isNotEmpty() && it.all { ch -> ch.code in 33..126 } }
        }
        return null
    }
}
