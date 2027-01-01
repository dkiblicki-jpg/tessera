package com.tessera.core.auth

import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jwt.SignedJWT
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

class TesseraAuthClientTest {
    private lateinit var server: MockWebServer
    private lateinit var key: TestDpopKey
    private lateinit var store: InMemoryAuthTokenStore
    private lateinit var client: TesseraAuthClient
    private val fixedClock = Clock.fixed(
        Instant.ofEpochSecond(1_900_000_000),
        ZoneOffset.UTC,
    )

    @Before
    fun setUp() {
        key = TestDpopKey()
        store = InMemoryAuthTokenStore()
        server = MockWebServer()
        server.start()
        val baseUrl = server.url("/").newBuilder().host("localhost").build()
        client = TesseraAuthClient(
            baseUrl = baseUrl,
            httpClient = OkHttpClient.Builder().cache(null).build(),
            dpopProofFactory = DpopProofFactory(key, fixedClock),
            tokenStore = store,
            clock = fixedClock,
        )
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun redeemInviteReturnsRegistrationTicket() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody("""{"ticket":"ticket-invite"}"""),
        )
        val ticket = client.redeemInvite("invite-code-12345678901234567890")
        assertEquals("ticket-invite", ticket)
        val request = server.takeRequest()
        assertEquals("POST", request.method)
        assertEquals("/v1/registration/invite", request.path)
        assertEquals(
            "invite-code-12345678901234567890",
            JSONObject(request.body.readUtf8()).getString("code"),
        )
        assertNull(request.getHeader("Authorization"))
    }

    @Test
    fun completeRegistrationSendsDeviceShapeAndStoresTokens() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(201).setBody(tokens("access-1", "refresh-1")),
        )
        val tokens = client.completeRegistration("ticket-1", device())
        assertEquals("access-1", tokens.accessToken)
        assertEquals("refresh-1", tokens.refreshToken)
        assertEquals("active", tokens.deviceStatus)
        assertEquals("access-1", store.load()?.accessToken)
        assertEquals("refresh-1", store.load()?.refreshToken)
        assertEquals(fixedClock.instant().epochSecond + 600, tokens.expiresAtEpochSeconds)

        val request = server.takeRequest()
        assertEquals("POST", request.method)
        assertEquals("/v1/registration/complete", request.path)
        val body = JSONObject(request.body.readUtf8())
        assertEquals("ticket-1", body.getString("ticket"))
        assertTrue(body.getBoolean("recovery_confirmed"))
        val device = body.getJSONObject("device")
        assertEquals("Tessera test device", device.getString("name"))
        assertEquals("android", device.getString("platform"))
        assertFalse(device.getJSONObject("dpopJwk").has("d"))
        assertEquals(1, device.getJSONArray("oneTimePreKeys").length())
        // Registration is not a DPoP-authenticated endpoint.
        assertNull(request.getHeader("Authorization"))
    }

    @Test
    fun completeRegistrationIncludesAttestationToken() = runBlocking {
        var capturedChallenge = "unset"
        val attesting = TesseraAuthClient(
            baseUrl = server.url("/").newBuilder().host("localhost").build(),
            httpClient = OkHttpClient.Builder().cache(null).build(),
            dpopProofFactory = DpopProofFactory(key, fixedClock),
            tokenStore = store,
            clock = fixedClock,
            attestationProvider = AttestationProvider { challenge ->
                capturedChallenge = challenge
                "play-integrity-token"
            },
        )
        server.enqueue(
            MockResponse().setResponseCode(201).setBody(tokens("access-1", "refresh-1")),
        )

        attesting.completeRegistration("ticket-1", device())

        val body = JSONObject(server.takeRequest().body.readUtf8())
        assertEquals(
            "play-integrity-token",
            body.getJSONObject("device").getString("attestationToken"),
        )
        assertEquals("ticket-1", capturedChallenge)
    }

    @Test
    fun authenticatedRequestHasDpopAuthorizationAndAthBoundToAccessToken() = runBlocking {
        store.save(StoredTokens("access-1", "refresh-1", fixedClock.instant().epochSecond + 600))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"items":[]}"""))

        assertTrue(client.listDevices().isEmpty())

        val request = server.takeRequest()
        assertEquals("GET", request.method)
        assertEquals("/v1/devices", request.path)
        assertEquals("DPoP access-1", request.getHeader("Authorization"))
        val proof = requireNotNull(request.getHeader("DPoP"))
        val jwt = SignedJWT.parse(proof)
        assertTrue(jwt.verify(ECDSAVerifier(key.publicJwk)))
        val claims = jwt.jwtClaimsSet
        assertEquals("GET", claims.getStringClaim("htm"))
        assertEquals("http://localhost:${server.port}/v1/devices", claims.getStringClaim("htu"))
        assertEquals(
            DpopProofFactory.accessTokenHash("access-1"),
            claims.getStringClaim("ath"),
        )
    }

    @Test
    fun listDevicesParsesSignalDeviceIdForSelfSync() = runBlocking {
        store.save(StoredTokens("access-1", "refresh-1", fixedClock.instant().epochSecond + 600))
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                JSONObject()
                    .put(
                        "items",
                        JSONArray().put(
                            JSONObject()
                                .put("id", "11111111-1111-4111-8111-111111111111")
                                .put("routing_id", "AAAAAAAAAAAAAAAAAAAAAA")
                                .put("signal_device_id", 3)
                                .put("platform", "android")
                                .put("status", "active")
                                .put("current", false),
                        ),
                    )
                    .toString(),
            ),
        )

        val devices = client.listDevices()

        assertEquals(1, devices.size)
        assertEquals(3, devices.single().signalDeviceId)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAA", devices.single().routingId)
    }

    @Test
    fun refreshProofHasNoAuthorizationAndNoAthClaim() = runBlocking {
        store.save(StoredTokens("access-old", "refresh-1", fixedClock.instant().epochSecond - 1))
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(tokens("access-new", "refresh-new")),
        )

        val refreshed = client.refresh()

        assertEquals("access-new", refreshed.accessToken)
        assertEquals("refresh-new", store.load()?.refreshToken)
        val request = server.takeRequest()
        assertEquals("/v1/auth/token/refresh", request.path)
        assertNull(request.getHeader("Authorization"))
        val proof = requireNotNull(request.getHeader("DPoP"))
        val jwt = SignedJWT.parse(proof)
        assertTrue(jwt.verify(ECDSAVerifier(key.publicJwk)))
        assertEquals("POST", jwt.jwtClaimsSet.getStringClaim("htm"))
        assertEquals(
            "http://localhost:${server.port}/v1/auth/token/refresh",
            jwt.jwtClaimsSet.getStringClaim("htu"),
        )
        assertNull(jwt.jwtClaimsSet.getClaim("ath"))
        val body = JSONObject(request.body.readUtf8())
        assertEquals("refresh-1", body.getString("refresh_token"))
    }

    @Test
    fun unauthorizedTriggersOneRefreshAndRetryWithRotatedToken() = runBlocking {
        store.save(StoredTokens("access-1", "refresh-1", fixedClock.instant().epochSecond + 600))
        server.enqueue(
            MockResponse().setResponseCode(401).setBody("""{"error":"unauthorized"}"""),
        )
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(tokens("access-2", "refresh-2")),
        )
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"items":[]}"""))

        assertTrue(client.listDevices().isEmpty())

        val first = server.takeRequest()
        assertEquals("DPoP access-1", first.getHeader("Authorization"))
        val refresh = server.takeRequest()
        assertEquals("/v1/auth/token/refresh", refresh.path)
        assertNull(refresh.getHeader("Authorization"))
        assertNull(SignedJWT.parse(refresh.getHeader("DPoP")).jwtClaimsSet.getClaim("ath"))
        val retry = server.takeRequest()
        assertEquals("/v1/devices", retry.path)
        assertEquals("DPoP access-2", retry.getHeader("Authorization"))
        assertEquals("refresh-2", store.load()?.refreshToken)
    }

    @Test
    fun maps429AndRetryAfterWithoutLeakingTokens() {
        store.save(StoredTokens("secret-access", "secret-refresh", fixedClock.instant().epochSecond + 600))
        server.enqueue(
            MockResponse()
                .setResponseCode(429)
                .setHeader("Retry-After", "7")
                .setBody("""{"error":"rate_limited"}"""),
        )

        val failure = runCatching {
            runBlocking { client.startSms("+14155550123") }
        }.exceptionOrNull()

        assertTrue(failure is AuthApiException)
        val api = failure as AuthApiException
        assertEquals(429, api.code)
        assertEquals("rate_limited", api.error)
        assertEquals(7L, api.retryAfterSeconds)
        assertFalse(api.message.orEmpty().contains("secret-access"))
        assertFalse(api.message.orEmpty().contains("secret-refresh"))
    }

    @Test
    fun mapsConflictAndNotFound() {
        server.enqueue(
            MockResponse().setResponseCode(409).setBody("""{"error":"conflict"}"""),
        )
        val conflict = runCatching {
            runBlocking { client.confirmTotp("ticket", "123456") }
        }.exceptionOrNull()
        assertTrue(conflict is AuthApiException)
        val conflictApi = conflict as AuthApiException
        assertEquals(409, conflictApi.code)
        assertEquals("conflict", conflictApi.error)

        store.save(StoredTokens("access-1", "refresh-1", fixedClock.instant().epochSecond + 600))
        server.enqueue(
            MockResponse().setResponseCode(404).setBody("""{"error":"not_found"}"""),
        )
        val notFound = runCatching {
            runBlocking { client.revokeDevice("device-id", "step-up") }
        }.exceptionOrNull()
        assertTrue(notFound is AuthApiException)
        val notFoundApi = notFound as AuthApiException
        assertEquals(404, notFoundApi.code)
        assertEquals("not_found", notFoundApi.error)
    }

    @Test
    fun prekeyBundleAndManualResolveParsePublicMaterial() = runBlocking {
        store.save(StoredTokens("access-1", "refresh-1", fixedClock.instant().epochSecond + 600))
        val deviceUuid = "11111111-1111-4111-8111-111111111111"
        val routingId = "AAAAAAAAAAAAAAAAAAAAAA"
        val secondDevice = "22222222-2222-4222-8222-222222222222"
        val secondRouting = "BBBBBBBBBBBBBBBBBBBBBB"
        val bundleJson = """
            {"device_id":2,"registration_id":1234,"identity_key":"identity",
             "signed_prekey":{"id":1,"public_key":"signed","signature":"signed-sig"},
             "kyber_prekey":{"id":2,"public_key":"kyber","signature":"kyber-sig"},
             "one_time_prekey":{"id":3,"public_key":"otk"}}
        """.trimIndent()
        server.enqueue(MockResponse().setResponseCode(200).setBody(bundleJson))
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                JSONObject(bundleJson)
                    .put("account_id", "account-1")
                    .put("device_uuid", deviceUuid)
                    .put("routing_id", routingId)
                    .put(
                        "devices",
                        JSONArray()
                            .put(
                                JSONObject()
                                    .put("device_uuid", deviceUuid)
                                    .put("routing_id", routingId)
                                    .put("signal_device_id", 2),
                            )
                            .put(
                                JSONObject()
                                    .put("device_uuid", secondDevice)
                                    .put("routing_id", secondRouting)
                                    .put("signal_device_id", 3),
                            ),
                    )
                    .toString(),
            ),
        )
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                JSONObject()
                    .put("account_id", "account-1")
                    .put("device_uuid", deviceUuid)
                    .put("routing_id", routingId)
                    .put("signal_device_id", 2)
                    .put("identity_key", "identity")
                    .toString(),
            ),
        )

        val bundle = client.getPreKeyBundle(deviceUuid)
        assertEquals(2, bundle.deviceId)
        assertEquals("signed", bundle.signedPreKey.publicKey)
        assertEquals("signed-sig", bundle.signedPreKey.signature)
        assertEquals("otk", bundle.oneTimePreKey?.publicKey)
        val resolved = client.resolvePreKeyBundle(routingId)
        assertEquals("account-1", resolved.accountId)
        assertEquals(deviceUuid, resolved.deviceUuid)
        assertEquals(routingId, resolved.routingId)
        assertEquals("identity", resolved.bundle.identityKey)
        assertEquals("kyber-sig", resolved.bundle.kyberPreKey.signature)
        assertEquals(2, resolved.devices.size)
        assertEquals(secondDevice, resolved.devices[1].deviceUuid)
        assertEquals(secondRouting, resolved.devices[1].routingId)
        assertEquals(3, resolved.devices[1].signalDeviceId)
        val identity = client.getDeviceIdentity(deviceUuid)
        assertEquals("account-1", identity.accountId)
        assertEquals(2, identity.signalDeviceId)
        assertEquals("identity", identity.identityKey)

        val first = server.takeRequest()
        assertEquals("/v1/devices/$deviceUuid/bundle", first.path)
        val second = server.takeRequest()
        assertEquals("/v1/devices/resolve?routing_id=$routingId", second.path)
        val third = server.takeRequest()
        assertEquals("/v1/devices/$deviceUuid/identity", third.path)
        assertEquals("DPoP access-1", first.getHeader("Authorization"))
        assertEquals("DPoP access-1", second.getHeader("Authorization"))
    }

    @Test
    fun uploadPreKeysSendsOnlyPublicExtras() = runBlocking {
        store.save(StoredTokens("access-1", "refresh-1", fixedClock.instant().epochSecond + 600))
        val deviceUuid = "11111111-1111-4111-8111-111111111111"
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"accepted":3}"""))

        assertEquals(
            3,
            client.uploadPreKeys(
                deviceUuid,
                signedPreKeys = listOf(DevicePreKey(1, "signed", "sig")),
                kyberPreKeys = listOf(DevicePreKey(2, "kyber", "ksig")),
                oneTimePreKeys = listOf(DevicePreKey(3, "otk")),
            ),
        )

        val request = server.takeRequest()
        assertEquals("/v1/devices/$deviceUuid/keys", request.path)
        val rawBody = request.body.readUtf8()
        val body = JSONObject(rawBody)
        assertEquals("signed", body.getJSONArray("signed_prekeys").getJSONObject(0).getString("publicKey"))
        assertEquals("ksig", body.getJSONArray("kyber_prekeys").getJSONObject(0).getString("signature"))
        assertFalse(body.getJSONArray("one_time_prekeys").getJSONObject(0).has("signature"))
        assertFalse(rawBody.contains("private"))
    }

    @Test
    fun loginResultCarriesSuggestedSignalDeviceId() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"ticket":"login-ticket","suggested_signal_device_id":7}""",
            ),
        )

        val result = client.completePasskeyLogin("flow-1", "{}")

        assertEquals("login-ticket", result.ticket)
        assertEquals(7, result.suggestedSignalDeviceId)
        val request = server.takeRequest()
        assertEquals("/v1/auth/webauthn/login/verify", request.path)
        assertEquals("flow-1", JSONObject(request.body.readUtf8()).getString("flow_id"))
    }

    @Test
    fun lostTotpSmsFallbackIsUnauthenticatedAndReturnsRecoveryTicket() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"challenge_id":"11111111-1111-4111-8111-111111111111","expires_in":300}""",
            ),
        )
        val start = client.startRecoverySms("login-ticket", "+14155550100")
        assertEquals("11111111-1111-4111-8111-111111111111", start.challengeId)
        assertEquals(300L, start.expiresIn)
        val startRequest = server.takeRequest()
        assertEquals("/v1/auth/recovery/sms/start", startRequest.path)
        assertNull(startRequest.getHeader("Authorization"))
        assertNull(startRequest.getHeader("DPoP"))
        val startBody = JSONObject(startRequest.body.readUtf8())
        assertEquals("login-ticket", startBody.getString("ticket"))
        assertEquals("+14155550100", startBody.getString("phone"))

        server.enqueue(
            MockResponse().setResponseCode(200).setBody("""{"ticket":"totp-recovery"}"""),
        )
        assertEquals(
            "totp-recovery",
            client.verifyRecoverySms(
                "login-ticket",
                "+14155550100",
                "11111111-1111-4111-8111-111111111111",
                "123456",
            ),
        )
        val verifyRequest = server.takeRequest()
        assertEquals("/v1/auth/recovery/sms/verify", verifyRequest.path)
        assertNull(verifyRequest.getHeader("Authorization"))
        val verifyBody = JSONObject(verifyRequest.body.readUtf8())
        assertEquals("11111111-1111-4111-8111-111111111111", verifyBody.getString("challenge_id"))
        assertEquals("123456", verifyBody.getString("code"))
    }

    @Test
    fun lostPasskeySmsFallbackIsUnauthenticatedAndRequiresTotpStart() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"challenge_id":"11111111-1111-4111-8111-111111111111","expires_in":300}""",
            ),
        )
        val start = client.startRecoveryPasskeySms("+14155550100", "123456")
        assertEquals("11111111-1111-4111-8111-111111111111", start.challengeId)
        val startRequest = server.takeRequest()
        assertEquals("/v1/auth/recovery/passkey/sms/start", startRequest.path)
        assertNull(startRequest.getHeader("Authorization"))
        val startBody = JSONObject(startRequest.body.readUtf8())
        assertEquals("+14155550100", startBody.getString("phone"))
        assertEquals("123456", startBody.getString("totp_code"))

        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"ticket":"passkey-recovery"}"""))
        assertEquals(
            "passkey-recovery",
            client.verifyRecoveryPasskeySms(
                "+14155550100",
                "11111111-1111-4111-8111-111111111111",
                "654321",
            ),
        )
        val verifyRequest = server.takeRequest()
        assertEquals("/v1/auth/recovery/passkey/sms/verify", verifyRequest.path)
        assertNull(verifyRequest.getHeader("Authorization"))
        val verifyBody = JSONObject(verifyRequest.body.readUtf8())
        assertEquals("+14155550100", verifyBody.getString("phone"))
        assertEquals("654321", verifyBody.getString("code"))
    }

    @Test
    fun lostFactorRecoveryRequestsAreUnauthenticatedAndReturnTickets() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody("""{"ticket":"recovery-passkey"}"""),
        )
        assertEquals(
            "recovery-passkey",
            client.recoverPasskeyWithTotp("+14155550100", "123456", "recovery-code"),
        )
        val passkeyRequest = server.takeRequest()
        assertEquals("/v1/auth/recovery/passkey", passkeyRequest.path)
        assertNull(passkeyRequest.getHeader("Authorization"))
        assertNull(passkeyRequest.getHeader("DPoP"))
        val passkeyBody = JSONObject(passkeyRequest.body.readUtf8())
        assertEquals("+14155550100", passkeyBody.getString("phone"))
        assertEquals("123456", passkeyBody.getString("totp_code"))

        server.enqueue(
            MockResponse().setResponseCode(200).setBody("""{"ticket":"recovery-totp"}"""),
        )
        assertEquals(
            "recovery-totp",
            client.recoverTotpWithPasskey("login-ticket", "recovery-code"),
        )
        val totpRequest = server.takeRequest()
        assertEquals("/v1/auth/recovery/totp", totpRequest.path)
        assertNull(totpRequest.getHeader("Authorization"))
        assertNull(totpRequest.getHeader("DPoP"))
        val totpBody = JSONObject(totpRequest.body.readUtf8())
        assertEquals("login-ticket", totpBody.getString("ticket"))
    }

    @Test
    fun readsTheLocalAccountAddress() = runBlocking {
        store.save(
            StoredTokens(
                "access-1",
                "refresh-1",
                fixedClock.instant().epochSecond + 600,
            ),
        )
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"address":"alice@org.example","localpart":"alice","domain":"org.example"}""",
            ),
        )
        val address = client.getOwnAddress()
        assertEquals("alice@org.example", address.address)
        assertEquals("alice", address.localpart)
        assertEquals("org.example", address.domain)
        val request = server.takeRequest()
        assertEquals("/v1/account/address", request.path)
        assertEquals("DPoP access-1", request.getHeader("Authorization"))
    }

    @Test
    fun resolvesRemoteDeviceIdentityWithoutPrekeys() = runBlocking {
        store.save(
            StoredTokens(
                "access-1",
                "refresh-1",
                fixedClock.instant().epochSecond + 600,
            ),
        )
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"account_id":"11111111-1111-4111-8111-111111111111","device_uuid":"22222222-2222-4222-8222-222222222222","routing_id":"AAAAAAAAAAAAAAAAAAAAAA","signal_device_id":4,"identity_key":"remote-identity"}""",
            ),
        )
        val identity = client.getRemoteDeviceIdentity(
            "bob@partner.example",
            "22222222-2222-4222-8222-222222222222",
        )
        assertEquals("remote-identity", identity.identityKey)
        assertEquals(4, identity.signalDeviceId)
        val request = server.takeRequest()
        assertEquals(
            "/v1/federation/identity?address=bob%40partner.example&device=22222222-2222-4222-8222-222222222222",
            request.path,
        )
        assertEquals("DPoP access-1", request.getHeader("Authorization"))
    }

    @Test
    fun resolvesRemotePreKeysThroughTheHomeServer() = runBlocking {
        store.save(
            StoredTokens(
                "access-1",
                "refresh-1",
                fixedClock.instant().epochSecond + 600,
            ),
        )
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{
                  "address":"bob@partner.example",
                  "domain":"partner.example",
                  "localpart":"bob",
                  "account_id":"11111111-1111-4111-8111-111111111111",
                  "devices":[{
                    "device_uuid":"22222222-2222-4222-8222-222222222222",
                    "routing_id":"AAAAAAAAAAAAAAAAAAAAAA",
                    "bundle":{
                      "device_id":7,
                      "registration_id":1234,
                      "identity_key":"identity",
                      "signed_prekey":{"id":1,"public_key":"signed","signature":"sig"},
                      "kyber_prekey":{"id":2,"public_key":"kyber","signature":"sig2"},
                      "one_time_prekey":null
                    }
                  }]
                }""",
            ),
        )
        val result = client.resolveRemotePreKeys("bob@partner.example")
        assertEquals("bob@partner.example", result.address)
        assertEquals("partner.example", result.domain)
        assertEquals("bob", result.localpart)
        assertEquals(7, result.devices.single().bundle.deviceId)
        val request = server.takeRequest()
        assertEquals("/v1/federation/prekeys?address=bob%40partner.example", request.path)
        assertEquals("DPoP access-1", request.getHeader("Authorization"))
        assertTrue(request.getHeader("DPoP")?.isNotBlank() == true)
    }

    @Test
    fun sendsRemoteEnvelopeThroughTheHomeServer() = runBlocking {
        store.save(
            StoredTokens(
                "access-1",
                "refresh-1",
                fixedClock.instant().epochSecond + 600,
            ),
        )
        server.enqueue(
            MockResponse().setResponseCode(201).setBody(
                """{"envelope_id":"11111111-1111-4111-8111-111111111111","created_at":"2027-01-01T00:00:00Z","expires_at":"2027-01-01T00:01:00Z"}""",
            ),
        )
        val ack = client.sendRemoteEnvelope(
            address = "bob@partner.example",
            envelopeId = "11111111-1111-4111-8111-111111111111",
            recipientRoutingId = "AAAAAAAAAAAAAAAAAAAAAA",
            ciphertext = byteArrayOf(1, 2, 3),
            ttlSeconds = 600,
        )
        assertEquals("11111111-1111-4111-8111-111111111111", ack.envelopeId)
        val request = server.takeRequest()
        assertEquals("/v1/federation/envelopes", request.path)
        assertEquals("DPoP access-1", request.getHeader("Authorization"))
        assertTrue(request.getHeader("DPoP")?.isNotBlank() == true)
        val body = JSONObject(request.body.readUtf8())
        assertEquals("bob@partner.example", body.getString("recipient_address"))
        assertEquals("AQID", body.getString("ciphertext"))
        assertEquals(600, body.getLong("ttl_seconds"))
    }

    private fun tokens(access: String, refresh: String): String =
        JSONObject()
            .put("access_token", access)
            .put("refresh_token", refresh)
            .put("expires_in", 600)
            .put("token_type", "DPoP")
            .put("device_status", "active")
            .toString()

    private fun device(): DeviceRegistrationInput =
        DeviceRegistrationInput(
            name = "Tessera test device",
            platform = "android",
            dpopJwk = JSONObject(
                """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""",
            ),
            identityKey = "identity",
            registrationId = 1234,
            signedPreKey = DevicePreKey(1, "signed", "signature"),
            kyberPreKey = DevicePreKey(2, "kyber", "signature"),
            oneTimePreKeys = listOf(DevicePreKey(3, "otk")),
        )
}
