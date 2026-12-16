package tech.schober.vinylcast.sendspin.net

import android.util.Log
import org.java_websocket.WebSocket
import org.java_websocket.drafts.Draft
import org.java_websocket.exceptions.InvalidDataException
import org.java_websocket.framing.CloseFrame
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.handshake.ServerHandshakeBuilder
import org.java_websocket.server.WebSocketServer
import tech.schober.vinylcast.sendspin.protocol.Protocol
import java.net.InetSocketAddress
import java.nio.ByteBuffer

/**
 * The WebSocket endpoint servers connect to when Vinyl Cast acts as a Sendspin client
 * (server-initiated connections, advertised as `_sendspin._tcp`).
 */
class SourceEndpoint(
    port: Int,
    private val handler: Handler,
) : WebSocketServer(InetSocketAddress(port)) {

    interface Handler {
        fun onOpen(id: String, transport: WebSocketTransport)
        fun onText(id: String, text: String)
        fun onBinary(id: String, bytes: ByteArray, receivedMicros: Long)
        fun onClose(id: String)
    }

    init {
        isReuseAddr = true
        connectionLostTimeout = 20
        isTcpNoDelay = true
    }

    private fun id(conn: WebSocket) = "src:" + conn.remoteSocketAddress.toString()

    /** Spec 6.1: reject upgrades that carry an `Origin` header (browsers) or ask for another path. */
    override fun onWebsocketHandshakeReceivedAsServer(
        conn: WebSocket,
        draft: Draft,
        request: ClientHandshake,
    ): ServerHandshakeBuilder {
        if (request.hasFieldValue("Origin")) throw InvalidDataException(CloseFrame.POLICY_VALIDATION, "Origin not allowed")
        if (request.resourceDescriptor.substringBefore('?') != Protocol.DEFAULT_PATH) {
            throw InvalidDataException(CloseFrame.POLICY_VALIDATION, "unknown path")
        }
        return super.onWebsocketHandshakeReceivedAsServer(conn, draft, request)
    }

    override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {
        val addr = conn.remoteSocketAddress?.address?.hostAddress ?: "?"
        handler.onOpen(id(conn), WebSocketTransport(conn, addr))
    }

    override fun onMessage(conn: WebSocket, message: String) = handler.onText(id(conn), message)

    override fun onMessage(conn: WebSocket, message: ByteBuffer) {
        val received = System.nanoTime() / 1000
        val b = ByteArray(message.remaining()); message.get(b)
        handler.onBinary(id(conn), b, received)
    }

    override fun onClose(conn: WebSocket, code: Int, reason: String?, remote: Boolean) = handler.onClose(id(conn))

    override fun onError(conn: WebSocket?, ex: Exception) {
        Log.w(TAG, "source endpoint error", ex)
    }

    override fun onStart() {
        Log.i(TAG, "live input listening on ${address.port}")
    }

    companion object { private const val TAG = "SourceEndpoint" }
}
