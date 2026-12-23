package io.heckel.ntfy.sso

import android.app.Activity
import android.app.ActivityManager
import android.app.Application.ActivityLifecycleCallbacks
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import io.heckel.ntfy.BuildConfig
import io.heckel.ntfy.db.Repository
import io.heckel.ntfy.db.Subscription
import io.heckel.ntfy.service.SubscriberServiceManager
import io.heckel.ntfy.util.randomSubscriptionId
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class LoginGate : ActivityLifecycleCallbacks {
    override fun onActivityResumed(activity: Activity) {
        if (activity !is LoginActivity && !activity.isFinishing) Session.requireLogin(activity)
    }
    override fun onActivityCreated(a: Activity, state: Bundle?) {}
    override fun onActivityStarted(a: Activity) {}
    override fun onActivityPaused(a: Activity) {}
    override fun onActivityStopped(a: Activity) {}
    override fun onActivitySaveInstanceState(a: Activity, out: Bundle) {}
    override fun onActivityDestroyed(a: Activity) {}
}

internal object Session {
    val enabled = BuildConfig.SSO_ORIGIN.isNotEmpty()
    private val server by lazy { BuildConfig.SSO_ORIGIN.toHttpUrl() }
    val origin get() = server.toString().removeSuffix("/")
    fun accepts(url: String) = !enabled || url == origin

    private const val ALIAS = "ntfy.pomerium.v1"
    private fun prefs(c: Context) = c.getSharedPreferences(ALIAS, Context.MODE_PRIVATE)
    private val sync = Mutex()
    private val http by lazy {
        OkHttpClient.Builder().followRedirects(false).followSslRedirects(false).build()
    }
    private var cached: String? = null

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return generator.generateKey()
    }

    @Synchronized private fun token(c: Context): String? {
        cached?.let { return it }
        val data = prefs(c).getString("session", null) ?: return null
        return try {
            val bytes = Base64.decode(data, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
            cipher.updateAAD(origin.toByteArray())
            String(cipher.doFinal(bytes, 12, bytes.size - 12), Charsets.UTF_8).also { cached = it }
        } catch (_: Exception) { null }
    }

    @Synchronized private fun save(c: Context, value: String, username: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(origin.toByteArray())
        check(cipher.iv.size == 12)
        val data = cipher.iv + cipher.doFinal(value.toByteArray())
        check(prefs(c).edit().putString("session", Base64.encodeToString(data, Base64.NO_WRAP))
            .putString("user", username).putString("origin", origin).commit())
        cached = value
    }

    @Synchronized private fun expire(c: Context, value: String) {
        if (cached != value) return
        cached = null
        prefs(c).edit().remove("session").apply()
    }

    fun requireLogin(a: Activity): Boolean {
        if (!enabled || token(a) != null) return false
        a.window.decorView.visibility = View.INVISIBLE
        a.startActivity(Intent(a, LoginActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        a.finish()
        return true
    }

    fun confirmReset(a: Activity) {
        val user = prefs(a).getString("user", null) ?: "this device"
        AlertDialog.Builder(a).setTitle("Sign out of $user?")
            .setMessage("Clear ALL local app data, including messages, subscriptions and settings? Your browser will stay signed in.")
            .setNegativeButton("Cancel", null).setPositiveButton("Clear app data") { _, _ ->
                (a.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager).clearApplicationUserData()
            }.show()
    }

    fun configure(builder: OkHttpClient.Builder, context: Context) {
        builder.addInterceptor { chain ->
            val req = chain.request()
            val url = req.url
            if (!Protocol.sameOrigin(server, url)) {
                return@addInterceptor chain.proceed(req)
            }
            val value = token(context) ?: throw IOException("Sign in to ntfy")
            val result = chain.proceed(req.newBuilder()
                .header("Authorization", "Pomerium $value").build())
            if (result.code == 401 || (result.isRedirect && result.header("Location")?.contains("/.pomerium/") == true)) {
                expire(context, value)
            }
            result
        }
        // Don't carry a session through a redirect, including WebSocket handshakes.
        builder.followRedirects(false).followSslRedirects(false)
    }

    class DifferentUser : Exception()
    class Denied : Exception()

    suspend fun refresh(activity: Activity) {
        val value = token(activity) ?: return
        try {
            account(activity.applicationContext, value, false)
        } catch (_: Denied) {
            requireLogin(activity)
        } catch (_: DifferentUser) {
            requireLogin(activity)
        } catch (_: IOException) {
            // Offline startup keeps the previous session and subscriptions.
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Toast.makeText(activity, "Could not sync ntfy subscriptions", Toast.LENGTH_LONG).show()
        }
    }

    suspend fun account(c: Context, value: String, login: Boolean) = withContext(Dispatchers.IO) {
        sync.withLock {
            if (!login && token(c) != value) throw Denied()
            val request = Request.Builder().url("$origin/v1/account")
                .header("Authorization", "Pomerium $value").header("Cache-Control", "no-store").build()
            val json = http.newCall(request).execute().use { response ->
                if (response.isRedirect || response.code == 401 || response.code == 403) {
                    expire(c, value)
                    throw Denied()
                }
                if (!response.isSuccessful) throw IOException("Account unavailable")
                JSONObject(response.body.string())
            }
            val name = json.optString("username")
            if (name.isBlank() || json.optString("role") !in listOf("admin", "user")) {
                expire(c, value)
                throw Denied()
            }
            // Never reuse another user's local message history.
            if (prefs(c).getString("user", name) != name || prefs(c).getString("origin", origin) != origin) {
                expire(c, value)
                throw DifferentUser()
            }
            if (login) save(c, value, name)
            val repo = Repository.getInstance(c)
            var changed = false
            val topics = json.optJSONArray("auto_subscribe")
            if (BuildConfig.AUTO_TOPICS && topics != null) {
                for (i in 0 until topics.length()) {
                    val topic = topics.getString(i)
                    if (!Protocol.validTopic(topic)) continue
                    if (repo.getSubscription(origin, topic) != null) continue
                    repo.addSubscription(Subscription(
                        id = randomSubscriptionId(), baseUrl = origin, topic = topic, instant = true,
                        dedicatedChannels = false, mutedUntil = 0,
                        minPriority = Repository.MIN_PRIORITY_USE_GLOBAL,
                        autoDelete = Repository.AUTO_DELETE_USE_GLOBAL,
                        insistent = Repository.INSISTENT_MAX_PRIORITY_USE_GLOBAL,
                        lastNotificationId = null, icon = null, upAppId = null, upConnectorToken = null,
                        displayName = null, totalCount = 0, newCount = 0,
                        lastActive = System.currentTimeMillis() / 1000
                    ))
                    changed = true
                }
            }
            if (login) repo.incrementConnectionForceReconnectVersion(origin)
            if (changed || login) SubscriberServiceManager(c).refresh()
        }
    }
}
