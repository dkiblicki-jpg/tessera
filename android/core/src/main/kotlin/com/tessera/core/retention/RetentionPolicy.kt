package com.tessera.core.retention

import java.util.concurrent.TimeUnit

object RetentionPolicy {
    /** Absolute ceiling for local message history and attachments. */
    const val TTL_MILLIS: Long = 7L * 24L * 60L * 60L * 1000L

    fun expiresAt(createdAtMillis: Long): Long =
        Math.addExact(createdAtMillis, TTL_MILLIS)

    fun isExpired(expiresAtMillis: Long, nowMillis: Long): Boolean =
        expiresAtMillis <= nowMillis

    fun ttlDays(): Long = TimeUnit.MILLISECONDS.toDays(TTL_MILLIS)
}

data class PurgeResult(
    val deletedMessages: Int = 0,
    val deletedAttachments: Int = 0,
    val deletedChunks: Int = 0,
    val deletedThumbnails: Int = 0,
    val notificationIds: List<Long> = emptyList(),
)
