package com.tessera.core.relay

import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jwt.SignedJWT
import com.tessera.core.auth.AccessTokenProvider
import com.tessera.core.auth.DpopProofFactory
import com.tessera.core.auth.RefreshingAccessTokenProvider
import com.tessera.core.auth.TestDpopKey
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.TlsVersion
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.UUID

class RelayClientTest {
    private lateinit var server: MockWebServer
    private lateinit var key: TestDpopKey
    private lateinit var relay: RelayClient
    private lateinit var baseUrl: okhttp3.HttpUrl
    private lateinit var httpClient: OkHttpClient
    private val token = "test-access-token"
    private val fixedClock = Clock.fixed(Instant.ofEpochSecond(1_900_000_000), ZoneOffset.UTC)

    @Before
    fun setUp() {
        key = TestDpopKey()
        server = MockWebServer()
        val certificate = HeldCertificate.Builder()
            .addSubjectAlternativeName("localhost")
            .commonName("localhost")
            .build()
        val serverCertificates = HandshakeCertificates.Builder()
            .heldCertificate(certificate)
            .build()
        server.useHttps(serverCertificates.sslSocketFactory(), false)
        server.start()

        val clientCertificates = HandshakeCertificates.Builder()
            .addTrustedCertificate(certificate.certificate)
            .build()
        val backupPin = CertificatePinner.pin(
            HeldCertificate.Builder().commonName("backup").build().certificate,
        )
        val pinner = CertificatePinner.Builder()
            .add("localhost", CertificatePinner.pin(certificate.certificate), backupPin)
            .build()
        httpClient = OkHttpClient.Builder()
            .sslSocketFactory(
                clientCertificates.sslSocketFactory(),
                clientCertificates.trustManager,
            )
            .connectionSpecs(
                listOf(
                    ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
                        .tlsVersions(TlsVersion.TLS_1_3)
                        .build(),
                ),
            )
            .certificatePinner(pinner)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()

        baseUrl = "https://localhost:${server.port}/".toHttpUrl()
        relay = RelayClient(
            baseUrl = baseUrl,
            httpClient = httpClient,
            tokenProvider = AccessTokenProvider { token },
            dpopProofFactory = DpopProofFactory(key, fixedClock),
        )
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun uploadSendsOpaqueEnvelopeWithDpopAndIdempotencyKey() = runBlocking {
        val id = UUID.randomUUID().toString()
        val ciphertext = ByteArray(37) { (it * 3).toByte() }
        val routing = "AAAAAAAAAAAAAAAAAAAAAA"
        server.enqueue(
            MockResponse().setResponseCode(201).setBody(
                """
                {"envelope_id":"$id","created_at":"2026-01-01T00:00:00Z",
                 "expires_at":"2026-01-02T00:00:00Z"}
                """.trimIndent(),
            ),
        )

        val accepted = relay.uploadEnvelope(id, routing, ciphertext, 3600)
        assertEquals(id, accepted.envelopeId)
        assertEquals(Instant.parse("2026-01-02T00:00:00Z"), accepted.expiresAt)

        val request = server.takeRequest()
        assertEquals("POST", request.method)
        assertEquals("/v1/relay/envelopes", request.path)
        assertEquals(id, request.getHeader("Idempotency-Key"))
        assertTrue(request.getHeader("Authorization")!!.startsWith("DPoP "))
        val proof = request.getHeader("DPoP")!!
        val jwt = SignedJWT.parse(proof)
        assertTrue(jwt.verify(ECDSAVerifier(key.publicJwk)))
        assertEquals("dpop+jwt", jwt.header.type.type)
        assertEquals("ES256", jwt.header.algorithm.name)
        assertEquals("POST", jwt.jwtClaimsSet.getStringClaim("htm"))
        assertEquals("https://localhost:${server.port}/v1/relay/envelopes",
            jwt.jwtClaimsSet.getStringClaim("htu"))
        assertEquals(
            DpopProofFactory.accessTokenHash(token),
            jwt.jwtClaimsSet.getStringClaim("ath"),
        )
        assertTrue(jwt.jwtClaimsSet.getJWTID().isNotBlank())

        val rawBody = request.body.readUtf8()
        val body = JSONObject(rawBody)
        assertEquals(id, body.getString("id"))
        assertEquals(routing, body.getString("recipient_routing_id"))
        assertEquals(3600, body.getInt("ttl_seconds"))
        assertEquals(
            Base64.getUrlEncoder().withoutPadding().encodeToString(ciphertext),
            body.getString("ciphertext"),
        )
        assertFalse(rawBody.contains("hello"))
    }

    @Test
    fun pullParsesOpaqueEnvelopesAndAckReturns204() = runBlocking {
        val id = UUID.randomUUID().toString()
        val ciphertext = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("ciphertext".toByteArray())
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """
                {"items":[{"id":"$id","ciphertext":"$ciphertext","size":10,
                  "created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-02T00:00:00Z"}]}
                """.trimIndent(),
            ),
        )
        val items = relay.pullEnvelopes(limit = 25)
        assertEquals(1, items.size)
        assertEquals(id, items.single().id)
        assertEquals("ciphertext", String(items.single().ciphertext))
        val pullRequest = server.takeRequest()
        assertEquals("GET", pullRequest.method)
        assertEquals("/v1/relay/envelopes?limit=25", pullRequest.path)

        server.enqueue(MockResponse().setResponseCode(204))
        relay.ackEnvelope(id)
        val ackRequest = server.takeRequest()
        assertEquals("POST", ackRequest.method)
        assertEquals("/v1/relay/envelopes/$id/ack", ackRequest.path)
    }

    @Test
    fun unauthorizedRotatesTokenAndRetriesOnceWithFreshDpop() = runBlocking {
        var current = "access-old"
        var refreshes = 0
        val provider = object : RefreshingAccessTokenProvider {
            override suspend fun accessToken(): String = current

            override suspend fun refreshAccessToken() {
                refreshes += 1
                current = "access-new"
            }
        }
        val refreshingRelay = RelayClient(
            baseUrl = baseUrl,
            httpClient = httpClient,
            tokenProvider = provider,
            dpopProofFactory = DpopProofFactory(key, fixedClock),
        )
        server.enqueue(MockResponse().setResponseCode(401).setBody("""{"error":"unauthorized"}"""))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"items":[]}"""))

        assertTrue(refreshingRelay.pullEnvelopes().isEmpty())
        assertEquals(1, refreshes)
        val first = server.takeRequest()
        val retry = server.takeRequest()
        assertEquals("DPoP access-old", first.getHeader("Authorization"))
        assertEquals("DPoP access-new", retry.getHeader("Authorization"))
        assertEquals(
            DpopProofFactory.accessTokenHash("access-old"),
            SignedJWT.parse(first.getHeader("DPoP")).jwtClaimsSet.getStringClaim("ath"),
        )
        assertEquals(
            DpopProofFactory.accessTokenHash("access-new"),
            SignedJWT.parse(retry.getHeader("DPoP")).jwtClaimsSet.getStringClaim("ath"),
        )
    }

    @Test
    fun wakeWebSocketSendsDpopAndCallsBackOnWake() = runBlocking {
        val woke = CompletableDeferred<Unit>()
        server.enqueue(
            MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    webSocket.send("""{"type":"connected"}""")
                    webSocket.send("""{"type":"wake"}""")
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    webSocket.close(code, reason)
                }
            }),
        )
        val wake = RelayWakeClient(
            baseUrl = baseUrl,
            httpClient = httpClient,
            tokenProvider = AccessTokenProvider { token },
            dpopProofFactory = DpopProofFactory(key, fixedClock),
            onWake = { woke.complete(Unit) },
        )

        val job = wake.start(this)
        val wokeOk = kotlinx.coroutines.withTimeoutOrNull(5_000) { woke.await() }
        assertTrue("woke=$wokeOk requests=${server.requestCount}", wokeOk != null)

        val request = server.takeRequest()
        assertEquals("/v1/relay/ws", request.path)
        assertEquals("DPoP $token", request.getHeader("Authorization"))
        val proof = requireNotNull(request.getHeader("DPoP"))
        val jwt = SignedJWT.parse(proof)
        assertEquals("GET", jwt.jwtClaimsSet.getStringClaim("htm"))
        assertEquals(
            baseUrl.newBuilder().addPathSegments("v1/relay/ws").build().toString(),
            jwt.jwtClaimsSet.getStringClaim("htu"),
        )
        assertEquals(
            DpopProofFactory.accessTokenHash(token),
            jwt.jwtClaimsSet.getStringClaim("ath"),
        )
        wake.stop()
        job.cancel()
    }

    @Test
    fun plainHttpBaseUrlIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            RelayClient(
                baseUrl = "http://localhost:8080/".toHttpUrl(),
                httpClient = OkHttpClient(),
                tokenProvider = AccessTokenProvider { token },
                dpopProofFactory = DpopProofFactory(key, fixedClock),
            )
        }
    }

    @Test
    fun pinningFailureIsHardFail() {
        val wrongPin = "sha256/" + Base64.getEncoder().encodeToString(
            ByteArray(32).also { SecureRandom().nextBytes(it) },
        )
        val backupPin = CertificatePinner.pin(
            HeldCertificate.Builder().commonName("backup").build().certificate,
        )
        val badClient = OkHttpClient.Builder()
            .certificatePinner(
                CertificatePinner.Builder()
                    .add("localhost", wrongPin, backupPin)
                    .build(),
            )
            .build()
        val badRelay = RelayClient(
            baseUrl = "https://localhost:${server.port}/".toHttpUrl(),
            httpClient = badClient,
            tokenProvider = AccessTokenProvider { token },
            dpopProofFactory = DpopProofFactory(key, fixedClock),
        )
        assertThrows(Exception::class.java) {
            runBlocking { badRelay.pullEnvelopes() }
        }
    }

    @Test
    fun factoryRequiresExactlyTwoPinsAndHttps() {
        val factoryToken = AccessTokenProvider { token }
        assertThrows(IllegalArgumentException::class.java) {
            RelayClientFactory.create(
                "http://localhost:8080",
                listOf("sha256/a", "sha256/b"),
                factoryToken,
                DpopProofFactory(key, fixedClock),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            RelayClientFactory.create(
                "https://localhost:8443",
                listOf("sha256/a"),
                factoryToken,
                DpopProofFactory(key, fixedClock),
            )
        }
    }
}
