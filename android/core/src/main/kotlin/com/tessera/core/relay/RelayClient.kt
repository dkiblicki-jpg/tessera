package com.tessera.core.relay

import com.tessera.core.auth.AccessTokenProvider
import com.tessera.core.auth.DpopProofFactory
import com.tessera.core.auth.RefreshingAccessTokenProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.ConnectionSpec
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import okhttp3.CertificatePinner
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONObject
import java.time.Instant
import java.util.Base64
import java.util.UUID

data class RelayAccepted(
    val envelopeId: String,
    val createdAt: Instant,
    val expiresAt: Instant,
)

data class RelayEnvelope(
    val id: String,
    val ciphertext: ByteArray,
    val size: Int,
    val createdAt: Instant,
    val expiresAt: Instant,
)

/**
 * Transport port for chat orchestration. Production is [RelayClient];
 * ChatTransport tests replace only this seam.
 */
interface EnvelopeTransport {
    suspend fun uploadEnvelope(
        id: String,
        recipientRoutingId: String,
        ciphertext: ByteArray,
        ttlSeconds: Int,
    ): RelayAccepted

    suspend fun pullEnvelopes(limit: Int): List<RelayEnvelope>

    suspend fun ackEnvelope(id: String)
}

class RelayHttpException(val statusCode: Int) : Exception("relay HTTP $statusCode")

class RelayProtocolException(message: String) : Exception(message)

/**
 * Relay client bound to one device. Every request obtains a short-lived
 * access token from [tokenProvider] and a fresh DPoP proof for that token and
 * exact request. No logging interceptor is installed; ciphertext and envelope
 * ids are never logged by this class.
 */
class RelayClient(
    baseUrl: HttpUrl,
    private val httpClient: OkHttpClient,
    private val tokenProvider: AccessTokenProvider,
    private val dpopProofFactory: DpopProofFactory,
) : EnvelopeTransport {
    private val baseUrl: HttpUrl = baseUrl

    init {
        require(baseUrl.isHttps) { "relay base URL must use HTTPS" }
    }

    override suspend fun uploadEnvelope(
        id: String,
        recipientRoutingId: String,
        ciphertext: ByteArray,
        ttlSeconds: Int,
    ): RelayAccepted {
        require(isUuid(id)) { "envelope id must be a UUID" }
        require(recipientRoutingId.isNotEmpty()) { "routing id is required" }
        require(ttlSeconds in 60..MAX_TTL_SECONDS) { "ttl out of range" }
        val url = envelopesUrl()
        val body = JSONObject()
            .put("id", id)
            .put("recipient_routing_id", recipientRoutingId)
            .put("ciphertext", Base64.getUrlEncoder().withoutPadding().encodeToString(ciphertext))
            .put("ttl_seconds", ttlSeconds)
            .toString()
            .toRequestBody(JSON_MEDIA_TYPE)

        val json = executeJson("POST", url, body) { builder ->
            builder.header("Idempotency-Key", id)
        }
        return try {
            RelayAccepted(
                envelopeId = json.getString("envelope_id"),
                createdAt = Instant.parse(json.getString("created_at")),
                expiresAt = Instant.parse(json.getString("expires_at")),
            )
        } catch (error: Exception) {
            throw RelayProtocolException("invalid upload response")
        }
    }

    suspend fun uploadEnvelope(
        id: String,
        recipientRoutingId: String,
        ciphertext: ByteArray,
    ): RelayAccepted = uploadEnvelope(id, recipientRoutingId, ciphertext, MAX_TTL_SECONDS)

    suspend fun pullEnvelopes(): List<RelayEnvelope> = pullEnvelopes(50)

    override suspend fun pullEnvelopes(limit: Int): List<RelayEnvelope> {
        require(limit in 1..100) { "limit out of range" }
        val url = envelopesUrl().newBuilder()
            .addQueryParameter("limit", limit.toString())
            .build()
        val json = executeJson("GET", url, null)
        return try {
            val items = json.getJSONArray("items")
            (0 until items.length()).map { index ->
                val item = items.getJSONObject(index)
                RelayEnvelope(
                    id = item.getString("id"),
                    ciphertext = Base64.getUrlDecoder().decode(item.getString("ciphertext")),
                    size = item.getInt("size"),
                    createdAt = Instant.parse(item.getString("created_at")),
                    expiresAt = Instant.parse(item.getString("expires_at")),
                )
            }
        } catch (error: Exception) {
            throw RelayProtocolException("invalid pull response")
        }
    }

    override suspend fun ackEnvelope(id: String) {
        require(isUuid(id)) { "envelope id must be a UUID" }
        val url = envelopesUrl().newBuilder()
            .addPathSegment(id)
            .addPathSegment("ack")
            .build()
        executeAuthorized("POST", url, EMPTY_BODY, accept = { it == 204 })
    }

    private suspend fun authorizedRequest(
        method: String,
        url: HttpUrl,
        body: okhttp3.RequestBody?,
    ): Request.Builder {
        val accessToken = tokenProvider.accessToken()
        val proof = dpopProofFactory.create(method, url, accessToken)
        val builder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("User-Agent", "Tessera-Android-Core/0.1")
            .header("Authorization", "DPoP $accessToken")
            .header("DPoP", proof)
        return when {
            body != null -> builder.method(method, body)
            method == "GET" -> builder.get()
            else -> builder.method(method, null)
        }
    }

    private suspend fun executeJson(
        method: String,
        url: HttpUrl,
        body: okhttp3.RequestBody?,
        decorate: (Request.Builder) -> Request.Builder = { it },
    ): JSONObject {
        val raw = executeAuthorized(method, url, body, decorate)
        return try {
            JSONObject(raw)
        } catch (error: Exception) {
            throw RelayProtocolException("invalid JSON response")
        }
    }

    /**
     * Executes one logical relay operation. A 401 is retried exactly once
     * after the token provider rotates the access token; DPoP is rebuilt for
     * the new token and exact URL. Other errors are never retried. The
     * underlying envelope body is unchanged and idempotency is preserved by
     * the caller-supplied Idempotency-Key where applicable.
     */
    private suspend fun executeAuthorized(
        method: String,
        url: HttpUrl,
        body: okhttp3.RequestBody?,
        decorate: (Request.Builder) -> Request.Builder = { it },
        accept: (Int) -> Boolean = { it in 200..299 },
    ): String {
        suspend fun attempt(): Pair<Int, String> {
            val request = decorate(authorizedRequest(method, url, body)).build()
            return withContext(Dispatchers.IO) {
                httpClient.newCall(request).execute().use { response ->
                    response.code to (response.body?.string().orEmpty())
                }
            }
        }
        var result = attempt()
        if (result.first == 401 && tokenProvider is RefreshingAccessTokenProvider) {
            tokenProvider.refreshAccessToken()
            result = attempt()
        }
        if (!accept(result.first)) throw RelayHttpException(result.first)
        return result.second
    }

    private fun envelopesUrl(): HttpUrl =
        baseUrl.newBuilder().addPathSegments("v1/relay/envelopes").build()

    companion object {
        const val MAX_TTL_SECONDS = 7 * 24 * 60 * 60
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val EMPTY_BODY = ByteArray(0).toRequestBody(null)

        internal fun isUuid(value: String): Boolean =
            value.matches(
                Regex(
                    "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                    RegexOption.IGNORE_CASE,
                ),
            )
    }
}

/**
 * Production transport factory. TLS 1.3 is the only allowed protocol; two
 * SPKI pins (current + backup) are mandatory; redirects, retries across
 * schemes and HTTP are disabled; pinning failures are fatal.
 */
object RelayClientFactory {
    fun create(
        baseUrl: String,
        pins: List<String>,
        tokenProvider: AccessTokenProvider,
        dpopProofFactory: DpopProofFactory,
    ): RelayClient {
        val url = validatedUrl(baseUrl, pins)
        return RelayClient(url, createHttpClient(url, pins), tokenProvider, dpopProofFactory)
    }

    internal fun validatedUrl(baseUrl: String, pins: List<String>): HttpUrl {
        require(pins.size == 2) { "exactly two SPKI pins are required (active + backup)" }
        require(pins.all { it.startsWith("sha256/") }) {
            "pins must be OkHttp sha256/ SPKI pins"
        }
        val url = baseUrl.toHttpUrlOrNull() ?: error("invalid relay base URL")
        require(url.isHttps) { "relay base URL must use HTTPS" }
        require(url.query == null && url.fragment == null) {
            "relay base URL must not contain a query or fragment"
        }
        return url
    }

    internal fun createHttpClient(url: HttpUrl, pins: List<String>): OkHttpClient {
        val tls13 = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build()
        val pinner = CertificatePinner.Builder()
            .add(url.host, *pins.toTypedArray())
            .build()
        return OkHttpClient.Builder()
            .connectionSpecs(listOf(tls13))
            .certificatePinner(pinner)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .cache(null)
            .build()
    }
}

/** Standard library UUID helper; envelope ids are generated client-side. */
fun newEnvelopeId(): String = UUID.randomUUID().toString()
