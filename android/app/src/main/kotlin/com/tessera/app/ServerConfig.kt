package com.tessera.app

import android.content.Context
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

data class ServerConfig(
    val baseUrl: String,
    val pins: List<String>,
    val orgName: String,
)

object ServerConfigValidator {
    fun normalize(baseUrl: String, pins: List<String>, orgName: String): ServerConfig {
        val url = baseUrl.trim()
        val parsed = url.toHttpUrlOrNull()
            ?: throw AppConfigException("Server URL is not valid")
        if (!parsed.isHttps) throw AppConfigException("Server URL must use HTTPS")
        if (parsed.query != null || parsed.fragment != null) {
            throw AppConfigException("Server URL must not contain query or fragment")
        }
        val cleanedPins = pins.map(String::trim).filter(String::isNotEmpty)
        if (cleanedPins.size != 2 || cleanedPins.any { !it.startsWith("sha256/") }) {
            throw AppConfigException("Enter exactly two sha256/ SPKI pins")
        }
        val cleanedOrg = orgName.trim().ifEmpty { parsed.host }
        if (cleanedOrg.length > 80) {
            throw AppConfigException("Organization name is too long")
        }
        return ServerConfig(
            baseUrl = parsed.toString().trimEnd('/'),
            pins = cleanedPins,
            orgName = cleanedOrg,
        )
    }
}

class ServerConfigStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(
        "tessera_server",
        Context.MODE_PRIVATE,
    )

    fun load(): ServerConfig? {
        val baseUrl = prefs.getString("base_url", null) ?: return null
        val pin1 = prefs.getString("pin1", null) ?: return null
        val pin2 = prefs.getString("pin2", null) ?: return null
        return runCatching {
            ServerConfigValidator.normalize(
                baseUrl,
                listOf(pin1, pin2),
                prefs.getString("org_name", "") ?: "",
            )
        }.getOrNull()
    }

    fun save(config: ServerConfig): ServerConfig {
        val normalized = ServerConfigValidator.normalize(
            config.baseUrl,
            config.pins,
            config.orgName,
        )
        prefs.edit()
            .putString("base_url", normalized.baseUrl)
            .putString("pin1", normalized.pins[0])
            .putString("pin2", normalized.pins[1])
            .putString("org_name", normalized.orgName)
            .apply()
        return normalized
    }
}
