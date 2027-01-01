package com.tessera.core.chat

import com.tessera.core.auth.DeviceIdentityView
import com.tessera.core.auth.DevicePreKey
import com.tessera.core.auth.PreKeyBundleView
import com.tessera.core.auth.PreKeyDirectory
import com.tessera.core.auth.OwnDevice
import com.tessera.core.auth.PublicPreKey
import com.tessera.core.auth.ResolvedDevice
import com.tessera.core.auth.ResolvedPreKeyBundle
import com.tessera.core.auth.RemoteEnvelopeAck
import com.tessera.core.auth.RemoteFederationTransport
import com.tessera.core.auth.RemotePreKeyDevice
import com.tessera.core.auth.RemotePreKeySet
import com.tessera.core.relay.EnvelopeTransport
import com.tessera.core.relay.RelayAccepted
import com.tessera.core.relay.RelayEnvelope
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalAttachmentCopy
import com.tessera.core.retention.LocalChunk
import com.tessera.core.retention.LocalMessage
import com.tessera.core.signal.InMemorySignalStoreBackend
import com.tessera.core.signal.SignalSessionManager
import com.tessera.core.signal.TesseraSignalProtocolStore
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.signal.libsignal.protocol.SignalProtocolAddress
import java.time.Instant
import java.util.Base64
import java.util.UUID

class ChatTransportTest {
    private val aliceAccount = "11111111-1111-4111-8111-111111111111"
    private val bobAccount = "22222222-2222-4222-8222-222222222222"
    private val aliceDevice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    private val alice2Device = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    private val bobDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    private val bob2Device = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    private val aliceRouting = "AAAAAAAAAAAAAAAAAAAAAA"
    private val alice2Routing = "DDDDDDDDDDDDDDDDDDDDDD"
    private val bobRouting = "BBBBBBBBBBBBBBBBBBBBBB"
    private val bob2Routing = "CCCCCCCCCCCCCCCCCCCCCC"
    private val now = 1_700_000_000_000L
    private val encoder = Base64.getUrlEncoder().withoutPadding()

    private class Fixture(
        val alice: ChatTransport,
        val alice2: ChatTransport,
        val bob: ChatTransport,
        val bob2: ChatTransport,
        val relay: FakeRelay,
    )

    private fun fixture(
        aliceNewId: () -> String = { "envelope-alice-1" },
        bobNewId: () -> String = { "envelope-bob-1" },
        bob2NewId: () -> String = { "envelope-bob2-1" },
        ownDevices: List<OwnDevice> = emptyList(),
        bobBlocked: (String) -> Boolean = { false },
        remote: RemoteFederationTransport? = null,
        localAddress: String? = null,
    ): Fixture {
        val aliceSessions = sessions(aliceAccount, 1)
        val alice2Sessions = sessions(aliceAccount, 2)
        val alice2Bundle = serverBundle(alice2Sessions)
        val bobSessions = sessions(bobAccount, 2)
        val bob2Sessions = sessions(bobAccount, 3)
        val bobBundle = serverBundle(bobSessions)
        val bob2Bundle = serverBundle(bob2Sessions)
        val directory = FakeDirectory(
            identities = mapOf(
                aliceDevice to DeviceIdentityView(
                    accountId = aliceAccount,
                    deviceUuid = aliceDevice,
                    routingId = aliceRouting,
                    signalDeviceId = 1,
                    identityKey = identityKey(aliceSessions),
                ),
                alice2Device to DeviceIdentityView(
                    accountId = aliceAccount,
                    deviceUuid = alice2Device,
                    routingId = alice2Routing,
                    signalDeviceId = 2,
                    identityKey = identityKey(alice2Sessions),
                ),
                bobDevice to DeviceIdentityView(
                    accountId = bobAccount,
                    deviceUuid = bobDevice,
                    routingId = bobRouting,
                    signalDeviceId = 2,
                    identityKey = identityKey(bobSessions),
                ),
                bob2Device to DeviceIdentityView(
                    accountId = bobAccount,
                    deviceUuid = bob2Device,
                    routingId = bob2Routing,
                    signalDeviceId = 3,
                    identityKey = identityKey(bob2Sessions),
                ),
            ),
            bundles = mapOf(
                alice2Device to alice2Bundle,
                bobDevice to bobBundle,
                bob2Device to bob2Bundle,
            ),
            resolved = ResolvedPreKeyBundle(
                accountId = bobAccount,
                deviceUuid = bobDevice,
                routingId = bobRouting,
                bundle = bobBundle,
                devices = listOf(
                    ResolvedDevice(bobDevice, bobRouting, 2),
                    ResolvedDevice(bob2Device, bob2Routing, 3),
                ),
            ),
        )
        val relay = FakeRelay()
        val alice = ChatTransport(
            directory = directory,
            relay = relay.transport(aliceRouting),
            history = FakeHistory(),
            sessions = aliceSessions,
            localAccountId = aliceAccount,
            localDeviceId = 1,
            localDeviceUuid = aliceDevice,
            localRoutingId = aliceRouting,
            ownDevices = { ownDevices },
            clock = { now },
            newId = aliceNewId,
            remote = remote,
            localAddress = localAddress,
        )
        val alice2 = ChatTransport(
            directory = directory,
            relay = relay.transport(alice2Routing),
            history = FakeHistory(),
            sessions = alice2Sessions,
            localAccountId = aliceAccount,
            localDeviceId = 2,
            localDeviceUuid = alice2Device,
            localRoutingId = alice2Routing,
            clock = { now },
            newId = { "envelope-alice2-1" },
        )
        val bob = ChatTransport(
            directory = directory,
            relay = relay.transport(bobRouting),
            history = FakeHistory(),
            sessions = bobSessions,
            localAccountId = bobAccount,
            localDeviceId = 2,
            localDeviceUuid = bobDevice,
            localRoutingId = bobRouting,
            isBlocked = bobBlocked,
            clock = { now },
            newId = bobNewId,
        )
        val bob2 = ChatTransport(
            directory = directory,
            relay = relay.transport(bob2Routing),
            history = FakeHistory(),
            sessions = bob2Sessions,
            localAccountId = bobAccount,
            localDeviceId = 3,
            localDeviceUuid = bob2Device,
            localRoutingId = bob2Routing,
            clock = { now },
            newId = bob2NewId,
        )
        return Fixture(alice, alice2, bob, bob2, relay)
    }

    @Test
    fun resolvesRemoteContactDevicesAndKeepsRemoteAddress() = runBlocking {
        val bundle = PreKeyBundleView(
            deviceId = 2,
            registrationId = 1234,
            identityKey = "remote-identity",
            signedPreKey = PublicPreKey(1, "signed", "sig"),
            kyberPreKey = PublicPreKey(2, "kyber", "sig2"),
            oneTimePreKey = null,
        )
        val remote = object : RemoteFederationTransport {
            override suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet =
                RemotePreKeySet(
                    address = address,
                    domain = "org-b.example",
                    localpart = "bob",
                    accountId = bobAccount,
                    devices = listOf(
                        RemotePreKeyDevice(bobDevice, bobRouting, bundle),
                        RemotePreKeyDevice(bob2Device, bob2Routing, bundle.copy(deviceId = 3)),
                    ),
                )

            override suspend fun sendRemoteEnvelope(
                address: String,
                envelopeId: String,
                recipientRoutingId: String,
                ciphertext: ByteArray,
                ttlSeconds: Long,
            ): RemoteEnvelopeAck = error("unused")

            override suspend fun getRemoteDeviceIdentity(
                address: String,
                deviceUuid: String,
            ): DeviceIdentityView = error("unused")
        }
        val fixture = fixture(remote = remote, localAddress = "alice@org-a.example")
        val peer = fixture.alice.resolveRemoteContact("bob@org-b.example")
        assertEquals("bob@org-b.example", peer.remoteAddress)
        assertEquals("bob@org-b.example", peer.signalAccountId)
        assertEquals("bob@org-b.example", peer.accountId)
        assertEquals(1, peer.otherDevices.size)
        assertEquals(3, peer.otherDevices.single().signalDeviceId)
    }

    @Test
    fun remoteSendUsesFederationAndCarriesSenderAddress() = runBlocking {
        val bobBundle = serverBundle(sessions(bobAccount, 2))
        var capturedAddress = ""
        var capturedRouting = ""
        var capturedPayload: ByteArray? = null
        var capturedEnvelope = ""
        val remote = object : RemoteFederationTransport {
            override suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet =
                error("bundle was already resolved")

            override suspend fun sendRemoteEnvelope(
                address: String,
                envelopeId: String,
                recipientRoutingId: String,
                ciphertext: ByteArray,
                ttlSeconds: Long,
            ): RemoteEnvelopeAck {
                capturedAddress = address
                capturedEnvelope = envelopeId
                capturedRouting = recipientRoutingId
                capturedPayload = ciphertext
                return RemoteEnvelopeAck(envelopeId, "created", "expires")
            }

            override suspend fun getRemoteDeviceIdentity(
                address: String,
                deviceUuid: String,
            ): DeviceIdentityView = error("unused")
        }
        val fixture = fixture(remote = remote, localAddress = "alice@org-a.example")
        val peer = ChatPeer(
            accountId = bobAccount,
            deviceUuid = bobDevice,
            signalDeviceId = 2,
            routingId = bobRouting,
            preKeyBundle = bobBundle,
            remoteAddress = "bob@org-b.example",
        )
        fixture.alice.sendMessage(peer, "remote hello")
        assertEquals("bob@org-b.example", capturedAddress)
        assertEquals(bobRouting, capturedRouting)
        assertEquals("envelope-alice-1", capturedEnvelope)
        val frame = EnvelopeCodec.decode(requireNotNull(capturedPayload))
        assertEquals("alice@org-a.example", frame.senderAddress)
        assertEquals(aliceAccount, frame.senderAccountId)
    }

    @Test
    fun remoteAttachmentIsSentThroughFederation() = runBlocking {
        val bobBundle = serverBundle(sessions(bobAccount, 2))
        var sends = 0
        var capturedPayload: ByteArray? = null
        val remote = object : RemoteFederationTransport {
            override suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet =
                error("not used")

            override suspend fun sendRemoteEnvelope(
                address: String,
                envelopeId: String,
                recipientRoutingId: String,
                ciphertext: ByteArray,
                ttlSeconds: Long,
            ): RemoteEnvelopeAck {
                sends += 1
                capturedPayload = ciphertext
                return RemoteEnvelopeAck(envelopeId, "created", "expires")
            }

            override suspend fun getRemoteDeviceIdentity(
                address: String,
                deviceUuid: String,
            ): DeviceIdentityView = error("not used")
        }
        val fixture = fixture(
            remote = remote,
            localAddress = "alice@org-a.example",
            aliceNewId = { UUID.randomUUID().toString() },
        )
        val peer = ChatPeer(
            accountId = "bob@org-b.example",
            deviceUuid = bobDevice,
            signalDeviceId = 2,
            routingId = bobRouting,
            preKeyBundle = bobBundle,
            remoteAddress = "bob@org-b.example",
        )
        fixture.alice.sendAttachment(
            peer,
            fileName = "note.txt",
            mimeType = "text/plain",
            plaintext = "remote attachment".toByteArray(),
        )
        assertEquals(1, sends)
        val frame = EnvelopeCodec.decode(requireNotNull(capturedPayload))
        assertEquals("alice@org-a.example", frame.senderAddress)
    }

    @Test
    fun remoteMessageIsDeliveredAndAuthenticatedAcrossTransports() = runBlocking {
        val relay = FakeRelay()
        val bobRelay = relay.transport(bobRouting)
        val aliceRelay = relay.transport(aliceRouting)
        val aliceSessions = sessions(aliceAccount, 1)
        val bobSessions = sessions(bobAccount, 2)
        val aliceIdentity = DeviceIdentityView(
            accountId = aliceAccount,
            deviceUuid = aliceDevice,
            routingId = aliceRouting,
            signalDeviceId = 1,
            identityKey = identityKey(aliceSessions),
        )
        val bobIdentity = DeviceIdentityView(
            accountId = bobAccount,
            deviceUuid = bobDevice,
            routingId = bobRouting,
            signalDeviceId = 2,
            identityKey = identityKey(bobSessions),
        )
        val bobBundle = serverBundle(bobSessions)
        val dummyResolved = ResolvedPreKeyBundle(
            accountId = bobAccount,
            deviceUuid = bobDevice,
            routingId = bobRouting,
            bundle = bobBundle,
        )
        val emptyDirectory = FakeDirectory(
            identities = emptyMap(),
            bundles = emptyMap(),
            resolved = dummyResolved,
        )
        val aliceRemote = object : RemoteFederationTransport {
            override suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet =
                RemotePreKeySet(
                    address = address,
                    domain = "org-b.example",
                    localpart = "bob",
                    accountId = bobAccount,
                    devices = listOf(
                        RemotePreKeyDevice(bobDevice, bobRouting, bobBundle),
                    ),
                )

            override suspend fun sendRemoteEnvelope(
                address: String,
                envelopeId: String,
                recipientRoutingId: String,
                ciphertext: ByteArray,
                ttlSeconds: Long,
            ): RemoteEnvelopeAck {
                bobRelay.uploadEnvelope(
                    id = envelopeId,
                    recipientRoutingId = recipientRoutingId,
                    ciphertext = ciphertext,
                    ttlSeconds = ttlSeconds.toInt(),
                )
                return RemoteEnvelopeAck(envelopeId, "created", "expires")
            }

            override suspend fun getRemoteDeviceIdentity(
                address: String,
                deviceUuid: String,
            ): DeviceIdentityView = bobIdentity
        }
        val bobRemote = object : RemoteFederationTransport {
            override suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet =
                error("unused")

            override suspend fun sendRemoteEnvelope(
                address: String,
                envelopeId: String,
                recipientRoutingId: String,
                ciphertext: ByteArray,
                ttlSeconds: Long,
            ): RemoteEnvelopeAck {
                aliceRelay.uploadEnvelope(
                    id = envelopeId,
                    recipientRoutingId = recipientRoutingId,
                    ciphertext = ciphertext,
                    ttlSeconds = ttlSeconds.toInt(),
                )
                return RemoteEnvelopeAck(envelopeId, "created", "expires")
            }

            override suspend fun getRemoteDeviceIdentity(
                address: String,
                deviceUuid: String,
            ): DeviceIdentityView = aliceIdentity
        }
        val aliceHistory = FakeHistory()
        val bobHistory = FakeHistory()
        val alice = ChatTransport(
            directory = emptyDirectory,
            relay = aliceRelay,
            history = aliceHistory,
            sessions = aliceSessions,
            localAccountId = aliceAccount,
            localDeviceId = 1,
            localDeviceUuid = aliceDevice,
            localRoutingId = aliceRouting,
            clock = { now },
            newId = { UUID.randomUUID().toString() },
            remote = aliceRemote,
            localAddress = "alice@org-a.example",
        )
        val bob = ChatTransport(
            directory = emptyDirectory,
            relay = bobRelay,
            history = bobHistory,
            sessions = bobSessions,
            localAccountId = bobAccount,
            localDeviceId = 2,
            localDeviceUuid = bobDevice,
            localRoutingId = bobRouting,
            clock = { now },
            newId = { UUID.randomUUID().toString() },
            remote = bobRemote,
            localAddress = "bob@org-b.example",
        )
        val peer = ChatPeer(
            accountId = "bob@org-b.example",
            deviceUuid = bobDevice,
            signalDeviceId = 2,
            routingId = bobRouting,
            preKeyBundle = bobBundle,
            remoteAddress = "bob@org-b.example",
        )
        val messageId = alice.sendMessage(peer, "remote hello")
        val result = bob.receive()
        assertEquals(1, result.messages.size)
        assertEquals("remote hello", result.messages.single().body)
        assertEquals("alice@org-a.example", result.messages.single().peer.remoteAddress)
        assertEquals("alice@org-a.example", result.messages.single().peer.accountId)
        val aliceSafety = requireNotNull(alice.safetyNumber(peer))
        val bobSafety = requireNotNull(
            bob.safetyNumber(result.messages.single().peer),
        )
        assertTrue(aliceSafety.matches(bobSafety))

        alice.sendAttachment(
            peer,
            fileName = "remote.txt",
            mimeType = "text/plain",
            plaintext = "remote attachment".toByteArray(),
        )
        val attachmentResult = bob.receive()
        assertEquals(1, attachmentResult.messages.size)
        assertEquals("[Attachment] remote.txt", attachmentResult.messages.single().body)
        assertEquals(
            "alice@org-a.example",
            attachmentResult.messages.single().peer.remoteAddress,
        )

        bob.sendReceipt(result.messages.single().peer, messageId, "delivered")
        val receiptResult = alice.receive()
        assertTrue(receiptResult.failures.toString(), receiptResult.failures.isEmpty())
        assertEquals(
            "delivered",
            aliceHistory.getMessage(messageId)?.status,
        )
    }

    @Test
    fun blockedSenderIsAckedAndDroppedBeforeDecryption() = runBlocking {
        val fixture = fixture(bobBlocked = { it == aliceAccount })
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)

        fixture.alice.sendMessage(bobPeer, "blocked message")
        val result = fixture.bob.receive()

        assertTrue(result.messages.isEmpty())
        assertTrue(result.peers.isEmpty())
        assertTrue(fixture.bob.loadMessages(aliceAccount).isEmpty())
        assertTrue(fixture.relay.queued(bobRouting).isEmpty())
    }

    @Test
    fun messageSyncsToOwnOtherDeviceAsOutgoingConversationCopy() = runBlocking {
        val fixture = fixture(
            aliceNewId = { UUID.randomUUID().toString() },
            ownDevices = listOf(OwnDevice(alice2Device, alice2Routing, 2)),
        )
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)
        fixture.alice.sendMessage(bobPeer, "from device A")
        val bobResult = fixture.bob.receive()
        val alice2Result = fixture.alice2.receive()

        assertEquals(1, bobResult.messages.size)
        assertTrue(alice2Result.messages.isEmpty())
        assertEquals(1, alice2Result.peers.size)
        assertEquals(bobAccount, alice2Result.peers.single().accountId)
        val synced = fixture.alice2.loadMessages(bobAccount).single()
        assertEquals("from device A", synced.body)
        assertEquals("outgoing", synced.direction)
        assertEquals("sent", synced.status)
    }

    @Test
    fun messageFansOutToAllActiveRecipientDevices() = runBlocking {
        var nextAliceId = 0
        val fixture = fixture(
            aliceNewId = { "envelope-alice-${++nextAliceId}" },
        )
        val bobPeer = ChatPeer(
            accountId = bobAccount,
            deviceUuid = bobDevice,
            signalDeviceId = 2,
            routingId = bobRouting,
            otherDevices = listOf(
                ChatPeer(
                    accountId = bobAccount,
                    deviceUuid = bob2Device,
                    signalDeviceId = 3,
                    routingId = bob2Routing,
                ),
            ),
        )

        val id = fixture.alice.sendMessage(bobPeer, "fan out")
        assertEquals("envelope-alice-1", id)
        assertEquals(1, fixture.relay.queued(bobRouting).size)
        assertEquals(1, fixture.relay.queued(bob2Routing).size)
        assertEquals("fan out", fixture.bob.receive().messages.single().body)
        val bob2Result = fixture.bob2.receive()
        assertTrue(bob2Result.failures.toString(), bob2Result.failures.isEmpty())
        assertEquals("fan out", bob2Result.messages.single().body)
    }

    @Test
    fun deliveryAndReadReceiptsUpdateSenderMessageStatus() = runBlocking {
        val fixture = fixture(aliceNewId = { UUID.randomUUID().toString() })
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)
        val alicePeer = ChatPeer(aliceAccount, aliceDevice, 1, aliceRouting)
        val messageId = fixture.alice.sendMessage(bobPeer, "receipt me")
        assertEquals("sent", fixture.alice.loadMessages(bobAccount).single().status)

        fixture.bob.receive()
        fixture.bob.sendReceipt(alicePeer, messageId, "delivered")
        fixture.alice.receive()
        assertEquals("delivered", fixture.alice.loadMessages(bobAccount).single().status)

        fixture.bob.sendReceipt(alicePeer, messageId, "read")
        fixture.alice.receive()
        assertEquals("read", fixture.alice.loadMessages(bobAccount).single().status)
    }

    @Test
    fun attachmentSyncsToOwnOtherDeviceAsOutgoingCopy() = runBlocking {
        val fixture = fixture(
            aliceNewId = { UUID.randomUUID().toString() },
            ownDevices = listOf(OwnDevice(alice2Device, alice2Routing, 2)),
        )
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)
        val plaintext = ByteArray(300_000) { (it % 251).toByte() }

        val messageId = fixture.alice.sendAttachment(
            bobPeer,
            "sync.bin",
            "application/octet-stream",
            plaintext,
        )
        val bobResult = fixture.bob.receive()
        val alice2Result = fixture.alice2.receive()

        assertEquals(1, bobResult.messages.size)
        assertTrue(alice2Result.messages.isEmpty())
        assertEquals(1, alice2Result.peers.size)
        assertEquals(bobAccount, alice2Result.peers.single().accountId)
        val synced = fixture.alice2.loadMessages(bobAccount).single()
        assertEquals("outgoing", synced.direction)
        assertEquals("sent", synced.status)
        assertArrayEquals(plaintext, fixture.alice2.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.bob.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.alice.decryptAttachment(messageId))
    }

    @Test
    fun retryAttachmentReuploadsEveryRecipientAndSelfCopy() = runBlocking {
        val fixture = fixture(
            aliceNewId = { UUID.randomUUID().toString() },
            bobNewId = { UUID.randomUUID().toString() },
            bob2NewId = { UUID.randomUUID().toString() },
            ownDevices = listOf(OwnDevice(alice2Device, alice2Routing, 2)),
        )
        val bobPeer = ChatPeer(
            accountId = bobAccount,
            deviceUuid = bobDevice,
            signalDeviceId = 2,
            routingId = bobRouting,
            otherDevices = listOf(
                ChatPeer(bobAccount, bob2Device, 3, bob2Routing),
            ),
        )
        val plaintext = ByteArray(300_000) { (it % 251).toByte() }
        val messageId = fixture.alice.sendAttachment(
            bobPeer,
            "retry-all.bin",
            "application/octet-stream",
            plaintext,
        )
        val before = mapOf(
            bobRouting to fixture.relay.queued(bobRouting).size,
            bob2Routing to fixture.relay.queued(bob2Routing).size,
            alice2Routing to fixture.relay.queued(alice2Routing).size,
        )

        fixture.alice.retryAttachment(bobPeer, messageId)

        assertEquals(before[bobRouting]!! * 2, fixture.relay.queued(bobRouting).size)
        assertEquals(before[bob2Routing]!! * 2, fixture.relay.queued(bob2Routing).size)
        assertEquals(before[alice2Routing]!! * 2, fixture.relay.queued(alice2Routing).size)
        val bobResult = fixture.bob.receive()
        val bob2Result = fixture.bob2.receive()
        val alice2Result = fixture.alice2.receive()
        assertEquals(1, bobResult.messages.size)
        assertEquals(1, bob2Result.messages.size)
        assertTrue(alice2Result.messages.isEmpty())
        assertArrayEquals(plaintext, fixture.bob.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.bob2.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.alice2.decryptAttachment(messageId))
    }

    @Test
    fun attachmentFansOutWithIndependentKeysPerRecipientDevice() = runBlocking {
        val fixture = fixture(
            aliceNewId = { UUID.randomUUID().toString() },
            bobNewId = { UUID.randomUUID().toString() },
            bob2NewId = { UUID.randomUUID().toString() },
        )
        val bobPeer = ChatPeer(
            accountId = bobAccount,
            deviceUuid = bobDevice,
            signalDeviceId = 2,
            routingId = bobRouting,
            otherDevices = listOf(
                ChatPeer(
                    accountId = bobAccount,
                    deviceUuid = bob2Device,
                    signalDeviceId = 3,
                    routingId = bob2Routing,
                ),
            ),
        )
        val plaintext = ByteArray(300_000) { (it % 251).toByte() }

        val messageId = fixture.alice.sendAttachment(
            bobPeer,
            "multi.bin",
            "application/octet-stream",
            plaintext,
        )
        val bobResult = fixture.bob.receive()
        val bob2Result = fixture.bob2.receive()

        assertTrue(bobResult.failures.isEmpty())
        assertTrue(bob2Result.failures.isEmpty())
        assertEquals(1, bobResult.messages.size)
        assertEquals(1, bob2Result.messages.size)
        assertArrayEquals(plaintext, fixture.bob.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.bob2.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.alice.decryptAttachment(messageId))
        assertEquals(
            1,
            fixture.alice.loadMessages(bobAccount).count { it.id == messageId },
        )
        assertEquals(
            fixture.bob.attachmentForMessage(messageId)?.chunkCount,
            fixture.bob2.attachmentForMessage(messageId)?.chunkCount,
        )
    }

    @Test
    fun attachmentChunksRoundTripThroughSignalAndLocalHistory() = runBlocking {
        val fixture = fixture(
            aliceNewId = { UUID.randomUUID().toString() },
            bobNewId = { UUID.randomUUID().toString() },
        )
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)
        val plaintext = ByteArray(600_000) { (it % 251).toByte() }

        val messageId = fixture.alice.sendAttachment(
            bobPeer,
            "file.bin",
            "application/octet-stream",
            plaintext,
        )
        val received = fixture.bob.receive(limit = 50)

        assertTrue(received.failures.isEmpty())
        assertEquals(1, received.messages.size)
        val message = received.messages.single()
        assertEquals(messageId, message.id)
        assertEquals("[Attachment] file.bin", message.body)
        assertFalse(message.duplicate)
        assertArrayEquals(plaintext, fixture.bob.decryptAttachment(messageId))
        assertArrayEquals(plaintext, fixture.alice.decryptAttachment(messageId))
        val attachment = fixture.bob.attachmentForMessage(messageId)
        assertTrue(attachment != null)
        assertEquals(3, attachment!!.chunkCount)
        assertEquals(3, fixture.bob.attachmentChunks(attachment.fileId).size)
    }

    @Test
    fun retryAttachmentReuploadsChunksWithoutCreatingDuplicateMessages() = runBlocking {
        val fixture = fixture(
            aliceNewId = { UUID.randomUUID().toString() },
            bobNewId = { UUID.randomUUID().toString() },
        )
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)
        val plaintext = ByteArray(300_000) { (it % 239).toByte() }
        val messageId = fixture.alice.sendAttachment(
            bobPeer,
            "retry.bin",
            "application/octet-stream",
            plaintext,
        )
        fixture.alice.retryAttachment(bobPeer, messageId)
        val received = fixture.bob.receive(limit = 50)

        assertTrue(received.failures.isEmpty())
        assertEquals(1, received.messages.size)
        assertArrayEquals(plaintext, fixture.bob.decryptAttachment(messageId))
        assertEquals(
            2,
            fixture.bob.attachmentChunks(
                fixture.bob.attachmentForMessage(messageId)!!.fileId,
            ).size,
        )
    }

    @Test
    fun sendReceiveAndReplyUseSignalAndTheOpaqueRelay() = runBlocking {
        val fixture = fixture()
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)

        val id = fixture.alice.sendMessage(bobPeer, "hello Bob")
        assertEquals("envelope-alice-1", id)
        assertEquals(1, fixture.relay.queued(bobRouting).size)

        val received = fixture.bob.receive()
        assertTrue(received.failures.isEmpty())
        val message = received.messages.single()
        assertEquals("hello Bob", message.body)
        assertEquals(aliceAccount, message.peer.accountId)
        assertFalse(message.duplicate)

        val alicePeer = ChatPeer(aliceAccount, aliceDevice, 1, aliceRouting)
        val replyId = fixture.bob.sendMessage(alicePeer, "hello Alice")
        assertEquals("envelope-bob-1", replyId)
        val reply = fixture.alice.receive()
        assertTrue(reply.failures.isEmpty())
        assertEquals("hello Alice", reply.messages.single().body)
        assertTrue(fixture.relay.queued(bobRouting).isEmpty())
    }

    @Test
    fun safetyNumbersMatchAndCanBeMarkedVerified() = runBlocking {
        val fixture = fixture()
        val bobPeer = ChatPeer(bobAccount, bobDevice, 2, bobRouting)
        val alicePeer = ChatPeer(aliceAccount, aliceDevice, 1, aliceRouting)

        fixture.alice.sendMessage(bobPeer, "hello")
        fixture.bob.receive()

        val aliceView = requireNotNull(fixture.alice.safetyNumber(bobPeer))
        val bobView = requireNotNull(fixture.bob.safetyNumber(alicePeer))
        assertEquals(aliceView.displayText, bobView.displayText)
        assertTrue(aliceView.matches(bobView))
        assertFalse(fixture.alice.isIdentityVerified(bobPeer))
        fixture.alice.markIdentityVerified(bobPeer)
        assertTrue(fixture.alice.isIdentityVerified(bobPeer))
    }

    @Test
    fun resolveContactUsesManualPairingResult() = runBlocking {
        val fixture = fixture()

        val peer = fixture.alice.resolveContact(bobRouting)

        assertEquals(bobAccount, peer.accountId)
        assertEquals(bobDevice, peer.deviceUuid)
        assertEquals(2, peer.signalDeviceId)
        assertEquals(bobRouting, peer.routingId)
        assertTrue(peer.preKeyBundle != null)
    }

    @Test
    fun forgedSenderHeaderIsRejectedAndNotAcked() = runBlocking {
        val fixture = fixture()
        fixture.alice.sendMessage(
            ChatPeer(bobAccount, bobDevice, 2, bobRouting),
            "forged header",
        )
        val original = fixture.relay.envelope(bobRouting, "envelope-alice-1")
        val frame = EnvelopeCodec.decode(original.ciphertext)
        fixture.relay.replace(
            bobRouting,
            "envelope-alice-1",
            EnvelopeCodec.encode(frame.copy(senderAccountId = bobAccount)),
        )

        val result = fixture.bob.receive()

        assertTrue(result.messages.isEmpty())
        assertEquals(1, result.failures.size)
        assertEquals("SenderIdentityMismatchException", result.failures.single().kind)
        assertEquals(1, fixture.relay.queued(bobRouting).size)
    }

    private fun sessions(accountId: String, deviceId: Int): SignalSessionManager {
        val store = TesseraSignalProtocolStore(InMemorySignalStoreBackend())
        return SignalSessionManager(
            store = store,
            localAddress = SignalProtocolAddress(accountId, deviceId),
            clock = { now },
        )
    }

    private fun identityKey(sessions: SignalSessionManager): String =
        encoder.encodeToString(sessions.store.getIdentityKeyPair().publicKey.serialize())

    private fun serverBundle(sessions: SignalSessionManager): PreKeyBundleView {
        val bundle = sessions.createPreKeyBundle()
        val oneTime = requireNotNull(bundle.preKey)
        return PreKeyBundleView(
            deviceId = bundle.deviceId,
            registrationId = bundle.registrationId,
            identityKey = encoder.encodeToString(bundle.identityKey.serialize()),
            signedPreKey = PublicPreKey(
                bundle.signedPreKeyId,
                encoder.encodeToString(bundle.signedPreKey.serialize()),
                encoder.encodeToString(bundle.signedPreKeySignature),
            ),
            kyberPreKey = PublicPreKey(
                bundle.kyberPreKeyId,
                encoder.encodeToString(bundle.kyberPreKey.serialize()),
                encoder.encodeToString(bundle.kyberPreKeySignature),
            ),
            oneTimePreKey = PublicPreKey(
                bundle.preKeyId,
                encoder.encodeToString(oneTime.serialize()),
            ),
        )
    }
}

private class FakeDirectory(
    private val identities: Map<String, DeviceIdentityView>,
    private val bundles: Map<String, PreKeyBundleView>,
    private val resolved: ResolvedPreKeyBundle,
) : PreKeyDirectory {
    override suspend fun getDeviceIdentity(deviceUuid: String): DeviceIdentityView =
        identities[deviceUuid] ?: error("unknown device")

    override suspend fun getPreKeyBundle(deviceUuid: String): PreKeyBundleView =
        bundles[deviceUuid] ?: error("unknown bundle")

    override suspend fun resolvePreKeyBundle(routingId: String): ResolvedPreKeyBundle = resolved

    override suspend fun uploadPreKeys(
        deviceUuid: String,
        signedPreKeys: List<DevicePreKey>,
        kyberPreKeys: List<DevicePreKey>,
        oneTimePreKeys: List<DevicePreKey>,
    ): Int = 0
}

private class FakeRelay {
    private data class Entry(
        val recipient: String,
        val envelope: RelayEnvelope,
    )

    private val entries = mutableListOf<Entry>()
    private var sequence = 0L

    fun transport(ownerRoutingId: String): EnvelopeTransport = object : EnvelopeTransport {
        override suspend fun uploadEnvelope(
            id: String,
            recipientRoutingId: String,
            ciphertext: ByteArray,
            ttlSeconds: Int,
        ): RelayAccepted {
            val createdAt = Instant.ofEpochMilli(1_700_000_000_000)
            val expiresAt = createdAt.plusSeconds(ttlSeconds.toLong())
            entries += Entry(
                recipient = recipientRoutingId,
                envelope = RelayEnvelope(
                    id = id,
                    ciphertext = ciphertext.copyOf(),
                    size = ciphertext.size,
                    createdAt = createdAt,
                    expiresAt = expiresAt,
                ),
            )
            return RelayAccepted(id, createdAt, expiresAt)
        }

        override suspend fun pullEnvelopes(limit: Int): List<RelayEnvelope> =
            entries.filter { it.recipient == ownerRoutingId }.take(limit).map { it.envelope }

        override suspend fun ackEnvelope(id: String) {
            entries.removeAll { it.envelope.id == id }
        }
    }

    fun queued(recipient: String): List<RelayEnvelope> =
        entries.filter { it.recipient == recipient }.map { it.envelope }

    fun envelope(recipient: String, id: String): RelayEnvelope =
        entries.first { it.recipient == recipient && it.envelope.id == id }.envelope

    fun replace(recipient: String, id: String, ciphertext: ByteArray) {
        val index = entries.indexOfFirst { it.recipient == recipient && it.envelope.id == id }
        check(index >= 0)
        val old = entries[index].envelope
        entries[index] = entries[index].copy(
            envelope = old.copy(ciphertext = ciphertext, size = ciphertext.size),
        )
        sequence += 1
    }
}

private class FakeHistory : ChatHistory {
    private val messages = LinkedHashMap<String, LocalMessage>()
    private val attachments = LinkedHashMap<String, LocalAttachment>()
    private val copies = LinkedHashMap<String, LinkedHashMap<String, LocalAttachmentCopy>>()
    private val chunks = LinkedHashMap<String, LinkedHashMap<Int, LocalChunk>>()

    override fun insertMessage(
        id: String,
        conversationId: String,
        direction: String,
        body: String,
        sentAt: Long,
        receivedAt: Long,
        status: String,
    ): Long {
        if (messages.containsKey(id)) return -1
        messages[id] = LocalMessage(
            id = id,
            conversationId = conversationId,
            direction = direction,
            body = body,
            sentAt = sentAt,
            receivedAt = receivedAt,
            expiresAt = receivedAt + 7L * 24L * 60L * 60L * 1000L,
            notificationId = null,
            status = status,
        )
        return messages.size.toLong()
    }

    override fun loadMessages(conversationId: String, now: Long): List<LocalMessage> =
        messages.values.filter { it.conversationId == conversationId && it.expiresAt > now }

    override fun getMessage(id: String): LocalMessage? = messages[id]

    override fun listConversations(now: Long): List<ConversationSummary> =
        messages.values
            .filter { it.expiresAt > now }
            .groupBy { it.conversationId }
            .map { (conversationId, rows) ->
                val last = rows.maxByOrNull { it.sentAt }!!
                ConversationSummary(
                    conversationId = conversationId,
                    lastBody = last.body,
                    lastSentAt = last.sentAt,
                    lastDirection = last.direction,
                )
            }

    override fun updateMessageStatus(id: String, status: String) {
        val current = messages[id] ?: return
        messages[id] = current.copy(status = status)
    }

    override fun insertAttachmentCopy(copy: LocalAttachmentCopy) {
        copies.getOrPut(copy.messageId) { LinkedHashMap() }
            .putIfAbsent(copy.deviceUuid, copy)
    }

    override fun attachmentCopies(messageId: String): List<LocalAttachmentCopy> =
        copies[messageId]?.values?.sortedBy { it.deviceUuid }.orEmpty()

    override fun insertAttachment(
        id: String,
        messageId: String,
        fileId: ByteArray,
        chunkCount: Int,
        plaintextSize: Long,
        expiresAt: Long,
        fileName: String?,
        mimeType: String?,
        fileKey: ByteArray?,
        ownerDevice: String?,
        sha256: ByteArray?,
    ) {
        attachments.putIfAbsent(
            id,
            LocalAttachment(
                id = id,
                messageId = messageId,
                fileId = fileId,
                chunkCount = chunkCount,
                plaintextSize = plaintextSize,
                fileName = fileName,
                mimeType = mimeType,
                fileKey = fileKey,
                ownerDevice = ownerDevice,
                sha256 = sha256,
            ),
        )
    }

    override fun insertChunk(
        fileId: ByteArray,
        index: Int,
        ciphertext: ByteArray,
        expiresAt: Long,
    ) {
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(fileId)
        chunks.getOrPut(key) { LinkedHashMap() }.putIfAbsent(index, LocalChunk(index, ciphertext))
    }

    override fun attachmentForMessage(messageId: String): LocalAttachment? =
        attachments.values.firstOrNull { it.messageId == messageId }

    override fun chunks(fileId: ByteArray): List<LocalChunk> {
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(fileId)
        return chunks[key]?.values?.sortedBy { it.index }.orEmpty()
    }
}
