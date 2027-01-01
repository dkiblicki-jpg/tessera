package com.tessera.core.auth

data class OwnAddress(
    val address: String,
    val localpart: String,
    val domain: String,
)

data class RemotePreKeyDevice(
    val deviceUuid: String,
    val routingId: String,
    val bundle: PreKeyBundleView,
)

data class RemotePreKeySet(
    val address: String,
    val domain: String,
    val localpart: String,
    val accountId: String,
    val devices: List<RemotePreKeyDevice>,
)

data class RemoteEnvelopeAck(
    val envelopeId: String,
    val createdAt: String,
    val expiresAt: String,
)
