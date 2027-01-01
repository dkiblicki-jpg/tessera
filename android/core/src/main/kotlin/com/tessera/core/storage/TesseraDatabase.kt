package com.tessera.core.storage

import android.content.Context
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteDatabase.CursorFactory
import net.zetetic.database.sqlcipher.SQLiteOpenHelper

/**
 * SQLCipher-backed local store. The passphrase is the hardware-wrapped 256-bit
 * DEK; SQLCipher itself derives the page key with its verified KDF. We never
 * derive a key from a user password.
 *
 * The database is a single encrypted file; plaintext message history, session
 * records, prekeys and encrypted attachment chunks are stored inside it. The
 * production factory refuses to open without a hardware-backed Keystore key.
 */
class TesseraDatabase private constructor(
    context: Context,
    private val databaseName: String,
    dek: ByteArray,
) {
    private val databaseFile = context.applicationContext.getDatabasePath(databaseName)

    private val helper: SQLiteOpenHelper = object : SQLiteOpenHelper(
        context.applicationContext,
        databaseName,
        dek,
        null as CursorFactory?,
        SCHEMA_VERSION,
        0,
        null,
        null,
        false,
    ) {
        override fun onConfigure(db: SQLiteDatabase) {
            // sqlcipher-android throws if a PRAGMA that returns a row-set is
            // sent through execSQL ("Queries can be performed using query or
            // rawQuery methods only"). Execute these pragmas through rawQuery.
            db.rawQuery("PRAGMA foreign_keys=ON", null).use { it.moveToFirst() }
            db.rawQuery("PRAGMA secure_delete=ON", null).use { it.moveToFirst() }
            try {
                db.rawQuery("PRAGMA cipher_memory_security=ON", null).use {
                    it.moveToFirst()
                }
            } catch (_: Exception) {
                // The SQLCipher build may not expose this option; fail-open for
                // this defense-in-depth pragma only. Encryption is still on.
            }
        }

        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE local_identity (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    identity_key_pair BLOB NOT NULL,
                    registration_id INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE identities (
                    address TEXT PRIMARY KEY,
                    identity_key BLOB NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE key_changes (
                    address TEXT PRIMARY KEY,
                    old_key BLOB NOT NULL,
                    new_key BLOB NOT NULL,
                    detected_at INTEGER NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0
                )
                """.trimIndent(),
            )
            db.execSQL(
                "CREATE TABLE prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL)",
            )
            db.execSQL(
                "CREATE TABLE signed_prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL)",
            )
            db.execSQL(
                """
                CREATE TABLE kyber_prekeys (
                    id INTEGER PRIMARY KEY,
                    record BLOB NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                )
                """.trimIndent(),
            )
            db.execSQL(
                "CREATE TABLE sessions (address TEXT PRIMARY KEY, record BLOB NOT NULL)",
            )
            db.execSQL(
                """
                CREATE TABLE sender_keys (
                    address TEXT NOT NULL,
                    distribution_id TEXT NOT NULL,
                    record BLOB NOT NULL,
                    PRIMARY KEY (address, distribution_id)
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE local_messages (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    body TEXT NOT NULL,
                    sent_at INTEGER NOT NULL,
                    received_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    notification_id INTEGER,
                    status TEXT NOT NULL DEFAULT 'received'
                )
                """.trimIndent(),
            )
            db.execSQL(
                "CREATE INDEX local_messages_expiry ON local_messages(expires_at)",
            )
            db.execSQL(
                """
                CREATE TABLE local_contacts (
                    account_id TEXT PRIMARY KEY,
                    routing_id TEXT NOT NULL,
                    device_uuid TEXT NOT NULL,
                    signal_device_id INTEGER NOT NULL,
                    display_name TEXT,
                    other_devices TEXT,
                    remote_address TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE local_blocks (
                    account_id TEXT PRIMARY KEY,
                    blocked_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE local_attachments (
                    id TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL,
                    file_id BLOB NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    plaintext_size INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    file_name TEXT,
                    mime_type TEXT,
                    file_key BLOB,
                    owner_device TEXT,
                    sha256 BLOB,
                    FOREIGN KEY(message_id) REFERENCES local_messages(id) ON DELETE CASCADE
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE local_chunks (
                    file_id BLOB NOT NULL,
                    idx INTEGER NOT NULL,
                    ciphertext BLOB NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (file_id, idx)
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE local_attachment_copies (
                    message_id TEXT NOT NULL,
                    target_account_id TEXT NOT NULL,
                    device_uuid TEXT NOT NULL,
                    routing_id TEXT NOT NULL,
                    signal_device_id INTEGER NOT NULL,
                    sync INTEGER NOT NULL,
                    file_id BLOB NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    plaintext_size INTEGER NOT NULL,
                    file_name TEXT,
                    mime_type TEXT,
                    file_key BLOB NOT NULL,
                    sha256 BLOB NOT NULL,
                    expires_at INTEGER NOT NULL,
                    target_remote_address TEXT,
                    PRIMARY KEY (message_id, device_uuid),
                    FOREIGN KEY(message_id) REFERENCES local_messages(id) ON DELETE CASCADE
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE local_thumbnails (
                    file_id BLOB PRIMARY KEY,
                    ciphertext BLOB NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE pending_notifications (
                    notification_id INTEGER PRIMARY KEY,
                    expires_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
        }

        override fun onOpen(db: SQLiteDatabase) {
            db.rawQuery("PRAGMA secure_delete=ON", null).use { it.moveToFirst() }
            db.rawQuery("PRAGMA foreign_keys=ON", null).use { it.moveToFirst() }
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            // Data-preserving migrations only. Never drop identity/session or
            // local history to satisfy a schema change.
            if (oldVersion < 2 && newVersion >= 2) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS local_contacts (
                        account_id TEXT PRIMARY KEY,
                        routing_id TEXT NOT NULL,
                        device_uuid TEXT NOT NULL,
                        signal_device_id INTEGER NOT NULL,
                        display_name TEXT,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
            }
            if (oldVersion < 3 && newVersion >= 3) {
                db.execSQL("ALTER TABLE local_attachments ADD COLUMN file_key BLOB")
                db.execSQL("ALTER TABLE local_attachments ADD COLUMN owner_device TEXT")
                db.execSQL("ALTER TABLE local_attachments ADD COLUMN sha256 BLOB")
            }
            if (oldVersion < 4 && newVersion >= 4) {
                db.execSQL("ALTER TABLE local_contacts ADD COLUMN other_devices TEXT")
            }
            if (oldVersion < 5 && newVersion >= 5) {
                db.execSQL(
                    """
                    CREATE TABLE local_attachment_copies (
                        message_id TEXT NOT NULL,
                        target_account_id TEXT NOT NULL,
                        device_uuid TEXT NOT NULL,
                        routing_id TEXT NOT NULL,
                        signal_device_id INTEGER NOT NULL,
                        sync INTEGER NOT NULL,
                        file_id BLOB NOT NULL,
                        chunk_count INTEGER NOT NULL,
                        plaintext_size INTEGER NOT NULL,
                        file_name TEXT,
                        mime_type TEXT,
                        file_key BLOB NOT NULL,
                        sha256 BLOB NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY (message_id, device_uuid),
                        FOREIGN KEY(message_id) REFERENCES local_messages(id) ON DELETE CASCADE
                    )
                    """.trimIndent(),
                )
            }
            if (oldVersion < 6 && newVersion >= 6) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS local_blocks (
                        account_id TEXT PRIMARY KEY,
                        blocked_at INTEGER NOT NULL
                    )
                    """.trimIndent(),
                )
            }
            if (oldVersion < 7 && newVersion >= 7) {
                db.execSQL("ALTER TABLE local_contacts ADD COLUMN remote_address TEXT")
            }
            if (oldVersion < 8 && newVersion >= 8) {
                db.execSQL(
                    "ALTER TABLE local_attachment_copies ADD COLUMN target_remote_address TEXT",
                )
            }
            if (oldVersion > 8) {
                throw IllegalStateException(
                    "Unsupported Tessera DB schema upgrade $oldVersion -> $newVersion",
                )
            }
        }

        override fun onDowngrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            throw IllegalStateException(
                "Unsupported Tessera DB schema downgrade $oldVersion -> $newVersion",
            )
        }
    }

    val writable: SQLiteDatabase by lazy {
        helper.writableDatabase
    }

    init {
        helper.setWriteAheadLoggingEnabled(true)
    }

    @Synchronized
    fun close() {
        helper.close()
    }

    @Synchronized
    fun vacuum() {
        check(!writable.inTransaction()) { "VACUUM cannot run inside a transaction" }
        writable.execSQL("VACUUM")
    }

    @Synchronized
    fun deleteAll() {
        // Caller must have closed all DB access. Delete WAL/SHM as well.
        close()
        SQLiteDatabase.deleteDatabase(databaseFile)
    }

    companion object {
        init {
            // sqlcipher-android 4.x does not call loadLibs() itself. Load the
            // native codec before any database operation; failure is fatal
            // rather than silently falling back to plaintext SQLite.
            System.loadLibrary("sqlcipher")
        }

        const val SCHEMA_VERSION: Int = 8
        const val DEFAULT_NAME: String = "tessera.db"

        /** Production entry point: requires the hardware-wrapped Keystore DEK. */
        fun openProduction(context: Context): TesseraDatabase {
            val dek = HardwareKeyVault(context.applicationContext).getOrCreateDek()
            return TesseraDatabase(context.applicationContext, DEFAULT_NAME, dek)
        }

        /**
         * Testing/advanced entry point. It accepts an already generated random
         * DEK; it does not generate keys from a password and must not be used
         * with a hardcoded/test key in production builds.
         */
        internal fun openWithDek(
            context: Context,
            dek: ByteArray,
            name: String = DEFAULT_NAME,
        ): TesseraDatabase {
            require(dek.size == 32) { "DEK must be 256 bits" }
            return TesseraDatabase(context.applicationContext, name, dek)
        }
    }
}
