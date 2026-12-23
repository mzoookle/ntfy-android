package io.heckel.ntfy.sso

import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.*
import org.junit.Test

class ProtocolTest {
    private fun parse(query: String, path: String = "/login/random", host: String = "localhost:5342") =
        Protocol.callback("GET $path?$query HTTP/1.1\r\nHost: $host\r\n\r\n".byteInputStream(), "/login/random", 5342)

    @Test fun callback() {
        assertEquals("opaque+value=", parse("pomerium_jwt=opaque%2Bvalue%3D"))
        assertNull(parse("pomerium_jwt=x", "/login/other"))
        assertNull(parse("pomerium_jwt=x", host = "localhost:1234"))
        assertNull(parse("pomerium_jwt=x&pomerium_jwt=y"))
        assertNull(parse("pomerium_jwt=x%0d%0a"))
        assertNull(parse("pomerium_jwt=" + "x".repeat(26000)))
        assertNull(parse("pomerium_jwt=%GG"))
    }

    @Test fun scope() {
        val server = "https://ntfy.example.net".toHttpUrl()
        fun ok(url: String) = Protocol.sameOrigin(server, url.toHttpUrl())
        assertTrue(ok("https://ntfy.example.net:443/alerts/ws"))
        assertFalse(ok("http://ntfy.example.net"))
        assertFalse(ok("https://ntfy.example.net.evil.invalid"))
        assertFalse(ok("https://ntfy.example.net:8443"))
    }

    @Test fun topics() {
        assertTrue(listOf("announcements", "alerts", "comments-requests").all(Protocol::validTopic))
        assertFalse(Protocol.validTopic("../v1/account"))
        assertFalse(Protocol.validTopic("a,b"))
    }
}
