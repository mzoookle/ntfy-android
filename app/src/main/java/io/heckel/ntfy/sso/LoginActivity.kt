package io.heckel.ntfy.sso

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.browser.customtabs.CustomTabsIntent
import androidx.lifecycle.lifecycleScope
import io.heckel.ntfy.ui.MainActivity
import io.heckel.ntfy.util.needsLocalNetworkPermission
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.UUID

class LoginActivity : AppCompatActivity() {
    private lateinit var status: TextView
    private lateinit var signIn: Button
    @Volatile private var listener: ServerSocket? = null
    private var ready = false
    private var visible = false
    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        begin()
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (!Session.enabled) { finish(); return }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
        }
        layout.addView(TextView(this).apply { text = "ntfy"; textSize = 36f })
        status = TextView(this).apply {
            text = Session.origin
            gravity = Gravity.CENTER
            setPadding(0, 32, 0, 48)
        }
        layout.addView(status)
        signIn = Button(this).apply {
            text = "Sign in with Keycloak"
            setOnClickListener {
                if (needsLocalNetworkPermission(this@LoginActivity)) {
                    permission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
                } else begin()
            }
        }
        layout.addView(signIn)
        layout.addView(Button(this).apply {
            text = "Cancel sign-in"
            setOnClickListener { listener?.close() }
        })
        layout.addView(Button(this).apply {
            text = "Reset local account"
            setOnClickListener { Session.confirmReset(this@LoginActivity) }
        })
        setContentView(layout)
    }

    private fun begin() {
        if (!signIn.isEnabled) return
        signIn.isEnabled = false
        status.text = "Complete sign-in in your browser, then close the tab."
        lifecycleScope.launch {
            try {
                val value = browserLogin()
                status.text = "Checking your ntfy account…"
                Session.account(applicationContext, value, true)
                ready = true
                openIfVisible()
            } catch (_: Session.DifferentUser) {
                status.text = "Another account owns this app data. Reset the local account before switching."
            } catch (_: Session.Denied) {
                status.text = "Access denied. Check the Pomerium route and ntfy account."
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                status.text = "Sign-in interrupted or server unavailable. Check the network and try again."
            } finally {
                signIn.isEnabled = !ready
            }
        }
    }

    override fun onResume() {
        super.onResume()
        visible = true
        openIfVisible()
    }

    private fun openIfVisible() {
        if (ready && visible && !isFinishing) {
            ready = false
            startActivity(Intent(this, MainActivity::class.java))
            finish()
        }
    }

    override fun onPause() {
        visible = false
        super.onPause()
    }

    override fun onDestroy() {
        listener?.close()
        super.onDestroy()
    }

    private suspend fun browserLogin(): String = withContext(Dispatchers.IO) {
        val path = "/login/" + UUID.randomUUID()
        val deadline = SystemClock.elapsedRealtime() + 180_000
        ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { socket ->
            listener = socket
            socket.soTimeout = 1000
            val callback = "http://localhost:${socket.localPort}$path"
            val endpoint = Session.origin + "/.pomerium/api/v1/login?pomerium_redirect_uri=" + Uri.encode(callback)
            val request = Request.Builder().url(endpoint).build()
            val url = OkHttpClient.Builder().followRedirects(false).build()
                .newCall(request).execute().use { response ->
                    check(response.isSuccessful)
                    Uri.parse(response.body.string().trim())
                }
            check(url.scheme == "https" && !url.host.isNullOrBlank() && url.userInfo == null)
            withContext(Dispatchers.Main) {
                CustomTabsIntent.Builder().build().launchUrl(this@LoginActivity, url)
            }
            while (SystemClock.elapsedRealtime() < deadline) {
                ensureActive()
                val client = try { socket.accept() } catch (_: SocketTimeoutException) { continue }
                try {
                    client.use { peer ->
                        peer.soTimeout = 2000
                        val token = Protocol.callback(peer.getInputStream(), path, socket.localPort) ?: return@use
                        val body = "<!doctype html><meta name=viewport content='width=device-width'><title>ntfy</title>" +
                            "<script>history.replaceState(null,'','/')</script><p>Close this tab to return to ntfy.</p>"
                        val response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\n" +
                            "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n$body"
                        peer.getOutputStream().write(response.toByteArray())
                        return@withContext token
                    }
                } catch (_: java.io.IOException) {
                    // Browsers sometimes open an unused speculative connection.
                }
            }
            throw SocketTimeoutException()
        }
    }
}
