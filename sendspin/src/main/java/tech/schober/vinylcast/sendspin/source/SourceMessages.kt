package tech.schober.vinylcast.sendspin.source

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import tech.schober.vinylcast.sendspin.protocol.AudioFormat
import tech.schober.vinylcast.sendspin.protocol.Messages
import tech.schober.vinylcast.sendspin.protocol.Protocol

/** Messages a Sendspin client with the `source@v1` role sends. */
object SourceMessages {
    data class DeviceInfo(val productName: String?, val manufacturer: String?, val softwareVersion: String?)

    fun clientInit(clientId: String, suite: String): String =
        Messages.encode("client/init", buildJsonObject {
            put("client_id", clientId)
            put("version", Protocol.VERSION)
            put("suite", suite)
        })

    fun noiseHandshake(data: String): String =
        Messages.encode("noise/handshake", buildJsonObject { put("data", data) })

    fun clientHello(name: String, device: DeviceInfo, unpairedAccess: Boolean): String =
        Messages.encode("client/hello", buildJsonObject {
            put("name", truncateUtf8(name, 64))
            putJsonObject("device_info") {
                device.productName?.let { put("product_name", truncateUtf8(it, 64)) }
                device.manufacturer?.let { put("manufacturer", truncateUtf8(it, 64)) }
                device.softwareVersion?.let { put("software_version", truncateUtf8(it, 64)) }
            }
            putJsonArray("supported_roles") { add(JsonPrimitive(Protocol.ROLE_SOURCE)) }
            putJsonObject("supported_pair_methods") {
                putJsonObject(Protocol.PAIR_METHOD_PSK) {
                    putJsonArray("locations") { add(JsonPrimitive("device")) }
                }
            }
            putJsonObject("unpaired_access") { put("enabled", unpairedAccess) }
        })

    fun clientTime(clientTransmitted: Long): String =
        Messages.encode("client/time", buildJsonObject { put("client_transmitted", clientTransmitted) })

    /** `client/state`; the `source` object only while the role is active. */
    fun clientState(source: SourceState?): String =
        Messages.encode("client/state", buildJsonObject {
            put("available", true)
            if (source != null) putJsonObject("source") {
                put("signal", if (source.signal) "present" else "absent")
                if (source.acceptsSetName) putJsonArray("supported_commands") { add(JsonPrimitive("set_name")) }
                if (source.name.isNotEmpty()) put("name", truncateUtf8(source.name, 64))
            }
        })

    data class SourceState(val signal: Boolean, val name: String, val acceptsSetName: Boolean)

    fun clientStreamStart(format: AudioFormat, codecHeaderBase64: String?): String =
        Messages.encode("client-stream/start", buildJsonObject {
            putJsonObject("source") {
                put("codec", format.codec)
                put("channels", format.channels)
                put("sample_rate", format.sampleRate)
                put("bit_depth", format.bitDepth)
                if (codecHeaderBase64 != null) put("codec_header", codecHeaderBase64)
            }
        })

    /** Ends every client-to-server stream: the source's is the only one. */
    fun clientStreamEnd(): String = Messages.encode("client-stream/end", JsonObject(emptyMap()))

    fun clientGoodbye(reason: String): String =
        Messages.encode("client/goodbye", buildJsonObject { put("reason", reason) })

    fun clientPairInit(pairingIndex: Int): String =
        Messages.encode("client/pair-init", buildJsonObject { put("pairing_index", pairingIndex) })

    fun clientPairFinalize(longTermPskB64: String): String =
        Messages.encode("client/pair-finalize", buildJsonObject { put("long_term_psk", longTermPskB64) })

    fun pairAbort(reason: String): String = Messages.pairAbort(reason)

    /** Source audio chunk: `[type:uint8 = 12][timestamp:int64 BE, server clock µs][audio]`. */
    fun audioChunk(serverTimestampMicros: Long, payload: ByteArray): ByteArray {
        val out = ByteArray(9 + payload.size)
        out[0] = Protocol.BINARY_SOURCE_AUDIO.toByte()
        for (i in 0 until 8) out[1 + i] = (serverTimestampMicros ushr (56 - 8 * i)).toByte()
        System.arraycopy(payload, 0, out, 9, payload.size)
        return out
    }

    /** Cuts [s] to at most [maxBytes] of UTF-8 without splitting a character. */
    fun truncateUtf8(s: String, maxBytes: Int): String {
        if (s.toByteArray(Charsets.UTF_8).size <= maxBytes) return s
        var end = s.length
        while (end > 0 && s.substring(0, end).toByteArray(Charsets.UTF_8).size > maxBytes) {
            end--
            if (end > 0 && Character.isLowSurrogate(s[end])) end--
        }
        return s.substring(0, end)
    }
}
