package com.tessera.core.auth

/** Test-only token store; production uses EncryptedAuthTokenStore. */
class InMemoryAuthTokenStore : AuthTokenStore {
    private var tokens: StoredTokens? = null

    @Synchronized
    override fun save(tokens: StoredTokens) {
        this.tokens = tokens
    }

    @Synchronized
    override fun load(): StoredTokens? = tokens

    @Synchronized
    override fun clear() {
        tokens = null
    }
}
