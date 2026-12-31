package com.tessera.core.auth

import android.content.Context
import com.tessera.core.storage.AndroidKeystoreAes
import org.json.JSONObject
import java.util.Base64

data class StoredTokens(
    val accessToken: String,
    val refreshToken: String,
    val expiresAtEpochSeconds: Long,
)

interface AuthTokenStore {
    fun save(tokens: StoredTokens)
    fun load(): StoredTokens?
    fun clear()
}

/**
 * Access/refresh tokens are encrypted under a hardware-backed Keystore AES key
 * and written only as authenticated ciphertext. No token is ever logged or
 * placed in a plaintext SharedPreferences entry.
 */
class EncryptedAuthTokenStore(context: Context) : AuthTokenStore {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val aes = AndroidKeystoreAes(context, KEY_ALIAS)

    @Synchronized
    override fun save(tokens: StoredTokens) {
        val json = JSONObject()
            .put("access", tokens.accessToken)
            .put("refresh", tokens.refreshToken)
            .put("expires", tokens.expiresAtEpochSeconds)
            .toString()
        val ciphertext = aes.encrypt(json.toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString(TOKEN_PREF, Base64.getEncoder().encodeToString(ciphertext))
            .commit()
    }

    @Synchronized
    override fun load(): StoredTokens? {
        val stored = prefs.getString(TOKEN_PREF, null) ?: return null
        val plaintext = try {
            aes.decrypt(Base64.getDecoder().decode(stored))
        } catch (error: Exception) {
            throw TokenStoreException("Unable to decrypt auth tokens", error)
        }
        val json = JSONObject(String(plaintext, Charsets.UTF_8))
        return StoredTokens(
            accessToken = json.getString("access"),
            refreshToken = json.getString("refresh"),
            expiresAtEpochSeconds = json.getLong("expires"),
        )
    }

    @Synchronized
    override fun clear() {
        prefs.edit().remove(TOKEN_PREF).commit()
        aes.deleteKey()
    }

    companion object {
        private const val PREFS_NAME = "tessera.auth"
        private const val TOKEN_PREF = "tokens_v1"
        private const val KEY_ALIAS = "tessera.auth.tokens.v1"
    }
}

class TokenStoreException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

fun interface AccessTokenProvider {
    suspend fun accessToken(): String
}

/**
 * A provider that can rotate an access token at the transport layer. Relay
 * clients use it after a 401 so an expiring access token does not force the
 * UI to rebuild the client; refresh reuse detection remains server-side.
 */
interface RefreshingAccessTokenProvider : AccessTokenProvider {
    suspend fun refreshAccessToken()
}

/**
 * Minimal provider that returns the stored access token. It intentionally does
 * not silently refresh; the auth/UI layer must exchange the refresh token and
 * persist the rotated pair before this provider can continue.
 */
class StoredAccessTokenProvider(
    private val tokenStore: AuthTokenStore,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
) : AccessTokenProvider {
    override suspend fun accessToken(): String {
        val tokens = tokenStore.load() ?: throw TokenStoreException("No stored auth token")
        if (tokens.expiresAtEpochSeconds <= clock() + 30) {
            throw TokenStoreException("Stored access token is expired; refresh required")
        }
        return tokens.accessToken
    }
}
