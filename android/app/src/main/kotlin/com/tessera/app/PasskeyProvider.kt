package com.tessera.app

import android.app.Activity
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import org.json.JSONObject
import java.nio.ByteBuffer
import java.util.Base64
import java.util.UUID

class PasskeyException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

interface PasskeyProvider {
    suspend fun create(optionsJson: String): String
    suspend fun get(optionsJson: String): String
}

/**
 * The only passkey implementation in production. It delegates the WebAuthn
 * ceremony to Android Credential Manager; it does not create a software key,
 * does not sign WebAuthn responses itself, and never sees the private key.
 */
class CredentialManagerPasskeyProvider(
    private val activity: Activity,
) : PasskeyProvider {
    private val manager = CredentialManager.create(activity)

    override suspend fun create(optionsJson: String): String {
        try {
            val request = CreatePublicKeyCredentialRequest(optionsJson)
            val response = manager.createCredential(activity, request)
            val publicKeyResponse = response as? CreatePublicKeyCredentialResponse
                ?: throw PasskeyException("Credential Manager returned an unexpected creation response")
            return publicKeyResponse.registrationResponseJson
        } catch (error: CreateCredentialException) {
            throw PasskeyException("Passkey creation failed", error)
        } catch (error: PasskeyException) {
            throw error
        } catch (error: Exception) {
            throw PasskeyException("Passkey creation failed", error)
        }
    }

    override suspend fun get(optionsJson: String): String {
        try {
            val request = GetCredentialRequest(
                listOf(GetPublicKeyCredentialOption(optionsJson)),
            )
            val response = manager.getCredential(activity, request)
            val credential = response.credential as? PublicKeyCredential
                ?: throw PasskeyException("Credential Manager returned a non-passkey credential")
            return credential.authenticationResponseJson
        } catch (error: GetCredentialException) {
            throw PasskeyException("Passkey assertion failed", error)
        } catch (error: PasskeyException) {
            throw error
        } catch (error: Exception) {
            throw PasskeyException("Passkey assertion failed", error)
        }
    }
}

/**
 * Parsers for the only account identifiers the app derives from WebAuthn JSON:
 * registration options `user.id` and assertion `response.userHandle`. Both are
 * base64url encodings of the server's 16-byte account UUID.
 */
object WebAuthnJson {
    fun accountIdFromRegistrationOptions(optionsJson: String): String {
        val user = JSONObject(optionsJson).optJSONObject("user")
            ?: throw PasskeyException("Registration options contain no user")
        return uuidFromBase64Url(user.optString("id"))
    }

    fun accountIdFromAssertion(assertionJson: String): String {
        val response = JSONObject(assertionJson).optJSONObject("response")
            ?: throw PasskeyException("Assertion contains no response")
        return uuidFromBase64Url(response.optString("userHandle"))
    }

    private fun uuidFromBase64Url(encoded: String): String {
        if (encoded.isEmpty()) throw PasskeyException("WebAuthn user handle is missing")
        val bytes = try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (error: IllegalArgumentException) {
            throw PasskeyException("WebAuthn user handle is not base64url", error)
        }
        if (bytes.size != 16) {
            throw PasskeyException("WebAuthn user handle is not a 16-byte UUID")
        }
        val buffer = ByteBuffer.wrap(bytes)
        return UUID(buffer.long, buffer.long).toString()
    }
}
