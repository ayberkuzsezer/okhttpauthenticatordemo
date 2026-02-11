package com.example.authenticatordemo

import java.util.concurrent.atomic.AtomicBoolean

/**
 * In-memory token storage abstraction.
 *
 * In a real application this would be backed by a persistent storage
 * mechanism such as EncryptedSharedPreferences or DataStore.
 *
 * @Volatile ensures cross-thread visibility of token values.
 */
class TokenStorage {

    @Volatile
    var accessToken: String = ""

    @Volatile
    var refreshToken: String = "valid_refresh_token"

    private val _isLoggedOut = AtomicBoolean(false)
    val isLoggedOut: Boolean get() = _isLoggedOut.get()

    /**
     * Logs the user out and clears all tokens.
     * In a real app this would navigate to the login screen.
     */
    fun logout() {
        _isLoggedOut.set(true)
        accessToken = ""
        refreshToken = ""
    }

    /** Resets state between test scenarios. */
    fun reset(
        initialAccessToken: String = "expired",
        initialRefreshToken: String = "valid_refresh_token"
    ) {
        accessToken = initialAccessToken
        refreshToken = initialRefreshToken
        _isLoggedOut.set(false)
    }
}
