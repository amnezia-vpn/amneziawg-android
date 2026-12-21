package org.amnezia.awg.util

import android.content.Context
import org.json.JSONObject
import java.io.BufferedReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL

object FasonAccount {
    private const val PREFS = "fason_account"
    private const val KEY_SERVER = "server_url"
    private const val KEY_TOKEN = "token"
    private const val KEY_USERNAME = "username"

    private const val DEFAULT_SERVER = "http://157.22.205.217:32766"

    fun getServerUrl(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_SERVER, DEFAULT_SERVER)
            ?: DEFAULT_SERVER

    fun getToken(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_TOKEN, null)

    fun getUsername(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_USERNAME, null)

    fun save(context: Context, serverUrl: String, token: String?, username: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_SERVER, serverUrl.trim().trimEnd('/'))
            .putString(KEY_TOKEN, token)
            .putString(KEY_USERNAME, username)
            .apply()
    }

    fun clearToken(context: Context) {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        p.edit().remove(KEY_TOKEN).remove(KEY_USERNAME).apply()
    }

    data class LoginResult(val token: String, val username: String, val role: String)
    data class VpnKeyResult(val config: String, val name: String, val address: String, val publicKey: String)

    fun login(context: Context, serverUrl: String, username: String, password: String): LoginResult {
        val base = serverUrl.trim().trimEnd('/')
        val body = JSONObject().put("username", username).put("password", password).toString()
        val root = postJson("/api/auth/login", body, null)
        val token = root.optString("token", "")
        val user = root.optJSONObject("user")
        if (token.isEmpty() || user == null) throw IllegalStateException(root.optString("error", "Login failed"))
        val role = user.optString("role", "user")
        val uname = user.optString("username", username)
        save(context, base, token, uname)
        return LoginResult(token, uname, role)
    }

    fun fetchVpnKey(context: Context): VpnKeyResult {
        val base = getServerUrl(context)
        val token = getToken(context) ?: throw IllegalStateException("Сначала войдите в аккаунт")
        val root = getJson("/api/subscription/vpn-key", token)
        val data = root.optJSONObject("data") ?: throw IllegalStateException(root.optString("error", "No data"))
        val peer = data.optJSONObject("peer")
        val config = data.optString("config", "")
        if (config.isEmpty()) throw IllegalStateException("Сервер не вернул VPN-конфиг")
        return VpnKeyResult(
            config = config,
            name = peer?.optString("name", "FasonVPN") ?: "FasonVPN",
            address = peer?.optString("address", "") ?: "",
            publicKey = peer?.optString("publicKey", "") ?: ""
        )
    }

    fun fetchEntitlements(context: Context): JSONObject {
        val base = getServerUrl(context)
        val token = getToken(context) ?: throw IllegalStateException("Сначала войдите в аккаунт")
        val root = getJson("/api/subscription/entitlements", token)
        return root.optJSONObject("data") ?: JSONObject()
    }

    private fun postJson(url: String, body: String, token: String?): JSONObject {
        val conn = (URL(url).openConnection() as HttpURLConnection)
        conn.requestMethod = "POST"
        conn.connectTimeout = 15000
        conn.readTimeout = 20000
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setRequestProperty("Accept", "application/json")
        if (!token.isNullOrEmpty()) conn.setRequestProperty("Authorization", "Bearer ")
        OutputStreamWriter(conn.outputStream).use { it.write(body) }
        return readResponse(conn)
    }

    private fun getJson(url: String, token: String?): JSONObject {
        val conn = (URL(url).openConnection() as HttpURLConnection)
        conn.requestMethod = "GET"
        conn.connectTimeout = 15000
        conn.readTimeout = 20000
        conn.setRequestProperty("Accept", "application/json")
        if (!token.isNullOrEmpty()) conn.setRequestProperty("Authorization", "Bearer ")
        return readResponse(conn)
    }

    private fun readResponse(conn: HttpURLConnection): JSONObject {
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader()?.use(BufferedReader::readText).orEmpty()
        val json = runCatching { JSONObject(text) }.getOrElse { JSONObject().put("error", text.take(500)) }
        if (code !in 200..299) {
            val msg = json.optString("error", json.optString("message", "HTTP "))
            throw IllegalStateException(msg)
        }
        return json
    }
}
