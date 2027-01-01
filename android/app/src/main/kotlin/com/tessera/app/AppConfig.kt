package com.tessera.app

import android.content.Context
import com.tessera.core.auth.AndroidKeystoreDpopKey
import com.tessera.core.auth.AttestationProvider
import com.tessera.core.auth.AuthTokenStore
import com.tessera.core.auth.DpopProofFactory
import com.tessera.core.auth.EncryptedAuthTokenStore
import com.tessera.core.auth.EncryptedRecoveryRequestStore
import com.tessera.core.auth.RecoveryRequestStore
import com.tessera.core.auth.TesseraAuthClient
import com.tessera.core.auth.TesseraAuthClientFactory
import com.tessera.core.storage.HardwareKeyUnavailableException
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

class AppConfigException(message: String) : IllegalStateException(message)

data class AuthConfig(
    val baseUrl: String,
    val pins: List<String>,
    val playIntegrityCloudProjectNumber: Long = 0,
    val orgName: String = "",
)

object AppConfig {
    fun fromBuildConfig(): AuthConfig {
        val baseUrl = BuildConfig.AUTH_BASE_URL.trim()
        val pins = BuildConfig.AUTH_TLS_PINS
            .split(',')
            .map(String::trim)
            .filter(String::isNotEmpty)
        if (baseUrl.isEmpty()) {
            throw AppConfigException("AUTH_BASE_URL is not configured")
        }
        val url = baseUrl.toHttpUrlOrNull()
            ?: throw AppConfigException("AUTH_BASE_URL is not a valid URL")
        if (!url.isHttps) {
            throw AppConfigException("AUTH_BASE_URL must use HTTPS")
        }
        if (url.query != null || url.fragment != null) {
            throw AppConfigException("AUTH_BASE_URL must not contain a query or fragment")
        }
        if (pins.size != 2) {
            throw AppConfigException("AUTH_TLS_PINS must contain exactly two sha256/ SPKI pins")
        }
        if (pins.any { !it.startsWith("sha256/") }) {
            throw AppConfigException("AUTH_TLS_PINS must contain OkHttp sha256/ SPKI pins")
        }
        val cloudProject = BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.trim()
        val cloudProjectNumber = if (cloudProject.isEmpty()) {
            0L
        } else {
            cloudProject.toLongOrNull()
                ?: throw AppConfigException(
                    "PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER must be a positive number",
                )
        }
        if (cloudProjectNumber < 0) {
            throw AppConfigException(
                "PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER must be a positive number",
            )
        }
        return AuthConfig(
            baseUrl = baseUrl,
            pins = pins,
            playIntegrityCloudProjectNumber = cloudProjectNumber,
            orgName = url.host,
        )
    }

    fun fromServerConfig(config: ServerConfig): AuthConfig {
        val normalized = ServerConfigValidator.normalize(
            config.baseUrl,
            config.pins,
            config.orgName,
        )
        return AuthConfig(
            baseUrl = normalized.baseUrl,
            pins = normalized.pins,
            playIntegrityCloudProjectNumber = 0,
            orgName = normalized.orgName,
        )
    }
}

class AppDependencies private constructor(
    val config: AuthConfig,
    val auth: AuthGateway,
    val authClient: TesseraAuthClient,
    val credentials: AuthTokenStore,
    val devices: DeviceProvisioner,
    val preferences: SessionPreferences,
    val recoveryStore: RecoveryRequestStore,
    val push: PushRegistrar,
) {
    companion object {
        /**
         * Builds the production graph. Missing configuration and missing
         * hardware-backed Keystore are fatal; no network client or local DB is
         * created in that case.
         */
        fun create(context: Context, config: AuthConfig): AppDependencies {
            val appContext = context.applicationContext
            val dpopKey = try {
                AndroidKeystoreDpopKey.getOrCreate(appContext)
            } catch (error: HardwareKeyUnavailableException) {
                throw error
            }
            val credentials = EncryptedAuthTokenStore(appContext)
            val authClient = TesseraAuthClientFactory.create(
                baseUrl = config.baseUrl,
                pins = config.pins,
                dpopProofFactory = DpopProofFactory(dpopKey),
                tokenStore = credentials,
                attestationProvider = if (config.playIntegrityCloudProjectNumber > 0) {
                    PlayIntegrityAttestation(
                        appContext,
                        config.playIntegrityCloudProjectNumber,
                    )
                } else {
                    AttestationProvider { _ -> null }
                },
            )
            val devices = AndroidDeviceProvisioner(appContext)
            val preferences = SharedPreferencesSessionStore(appContext)
            val recoveryStore = EncryptedRecoveryRequestStore(appContext)
            return AppDependencies(
                config = config,
                auth = RealAuthGateway(authClient),
                authClient = authClient,
                credentials = credentials,
                devices = devices,
                preferences = preferences,
                recoveryStore = recoveryStore,
                push = FirebasePushRegistrar(
                    context = appContext,
                    authClient = authClient,
                    credentials = credentials,
                    preferences = preferences,
                ),
            )
        }
    }
}
