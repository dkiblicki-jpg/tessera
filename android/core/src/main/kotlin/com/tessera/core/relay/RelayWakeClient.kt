package com.tessera.core.relay

import com.tessera.core.auth.AccessTokenProvider
import com.tessera.core.auth.DpopProofFactory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject

/**
 * Best-effort DPoP WebSocket wake consumer. It never carries content: the
 * server sends only {"type":"connected"} and {"type":"wake"}. The callback is
 * fired on an OkHttp thread; callers must marshal to their own dispatcher.
 *
 * The socket lifetime is bounded by the server to the access-token expiry; the
 * client reconnects with a fresh token/DPoP proof after close/failure. Pull
 * remains the delivery guarantee.
 */
class RelayWakeClient(
    private val baseUrl: HttpUrl,
    private val httpClient: OkHttpClient,
    private val tokenProvider: AccessTokenProvider,
    private val dpopProofFactory: DpopProofFactory,
    private val onWake: () -> Unit,
    private val onError: (Throwable) -> Unit = {},
) {
    @Volatile
    private var stopped = false

    @Volatile
    private var socket: WebSocket? = null

    private var job: Job? = null

    fun start(scope: CoroutineScope): Job {
        job?.let { if (it.isActive) return it }
        stopped = false
        return scope.launch { runLoop() }.also { job = it }
    }

    fun stop() {
        stopped = true
        job?.cancel()
        job = null
        socket?.close(1000, "stop")
        socket = null
    }

    private suspend fun runLoop() {
        var backoffMs = 1_000L
        while (currentCoroutineContext().isActive && !stopped) {
            val attempt = runCatching {
                val token = tokenProvider.accessToken()
                val httpsUrl = baseUrl.newBuilder()
                    .addPathSegments("v1/relay/ws")
                    .build()
                val proof = dpopProofFactory.create("GET", httpsUrl, token)
                // OkHttp accepts http/https here and performs the WebSocket
                // upgrade itself; HttpUrl rejects ws/wss schemes.
                val request = Request.Builder()
                    .url(httpsUrl)
                    .header("Authorization", "DPoP $token")
                    .header("DPoP", proof)
                    .build()
                awaitSocket(request)
            }
            attempt.exceptionOrNull()
                ?.takeIf { it !is CancellationException }
                ?.let(onError)
            if (attempt.isSuccess) {
                backoffMs = 1_000L
            } else {
                backoffMs = minOf(backoffMs * 2, 60_000L)
            }
            if (stopped) break
            delay(backoffMs)
        }
    }

    private suspend fun awaitSocket(request: Request): Boolean {
        val closed = CompletableDeferred<Unit>()
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                socket = webSocket
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val type = runCatching { JSONObject(text).optString("type") }.getOrNull()
                if (type == "wake") {
                    runCatching { onWake() }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(code, reason)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                socket = null
                closed.complete(Unit)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                socket = null
                closed.complete(Unit)
            }
        }
        httpClient.newWebSocket(request, listener)
        closed.await()
        return true
    }
}

object RelayWakeClientFactory {
    fun create(
        baseUrl: String,
        pins: List<String>,
        tokenProvider: AccessTokenProvider,
        dpopProofFactory: DpopProofFactory,
        onWake: () -> Unit,
    ): RelayWakeClient {
        val url = RelayClientFactory.validatedUrl(baseUrl, pins)
        return RelayWakeClient(
            baseUrl = url,
            httpClient = RelayClientFactory.createHttpClient(url, pins),
            tokenProvider = tokenProvider,
            dpopProofFactory = dpopProofFactory,
            onWake = onWake,
        )
    }
}
