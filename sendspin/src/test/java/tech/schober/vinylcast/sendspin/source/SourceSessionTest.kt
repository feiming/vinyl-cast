package tech.schober.vinylcast.sendspin.source

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import tech.schober.vinylcast.sendspin.crypto.Base64Codec
import tech.schober.vinylcast.sendspin.crypto.CipherState
import tech.schober.vinylcast.sendspin.crypto.KKpsk2Initiator
import tech.schober.vinylcast.sendspin.crypto.NoiseException
import tech.schober.vinylcast.sendspin.crypto.NoiseSuite
import tech.schober.vinylcast.sendspin.crypto.SendspinKeys
import tech.schober.vinylcast.sendspin.crypto.X25519
import tech.schober.vinylcast.sendspin.protocol.Messages
import tech.schober.vinylcast.sendspin.server.Transport
import java.util.concurrent.Callable
import java.util.concurrent.Delayed
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlin.math.abs

private fun JsonObject.str(k: String) = this[k]!!.jsonPrimitive.content

class SourceSessionTest {

    /** Never runs delayed tasks on its own: tests stay deterministic. */
    private class ManualScheduler : ScheduledThreadPoolExecutor(1) {
        val pending = mutableListOf<Runnable>()
        override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> {
            pending += command
            return object : ScheduledFuture<Any?> {
                var cancelled = false
                override fun cancel(mayInterruptIfRunning: Boolean): Boolean { cancelled = true; pending.remove(command); return true }
                override fun isCancelled() = cancelled
                override fun isDone() = cancelled
                override fun get(): Any? = null
                override fun get(timeout: Long, unit: TimeUnit): Any? = null
                override fun getDelay(unit: TimeUnit) = 0L
                override fun compareTo(other: Delayed?) = 0
            }
        }
        override fun <V> schedule(callable: Callable<V>, delay: Long, unit: TimeUnit): ScheduledFuture<V> = throw UnsupportedOperationException()
        override fun execute(command: Runnable) = command.run()
    }

    private class FakeTransport : Transport {
        val texts = mutableListOf<String>()
        val binaries = mutableListOf<ByteArray>()
        var closed = false
        override val description = "fake"
        override fun sendText(text: String) { texts += text }
        override fun sendBinary(bytes: ByteArray) { binaries += bytes }
        override fun close(code: Int, reason: String) { closed = true }
        override val isOpen get() = !closed
    }

    private class Host(override val store: SourceStore) : SourceSession.Host {
        override val clientName = "Vinyl Cast (test)"
        override val deviceInfo = SourceMessages.DeviceInfo("Pixel", "Google", "1.0")
        var signal = true
        var admit = true
        override fun nowMicros() = System.nanoTime() / 1000
        override fun captureFormat() = SourceSession.CaptureFormat(48_000, 2)
        override fun signalPresent() = signal
        override fun arbitrate(session: SourceSession, activities: Set<String>) = admit
        override fun recordsInUse() = emptySet<String>()
        override fun onStateChanged(session: SourceSession) {}
        override fun onClosed(session: SourceSession) {}
    }

    /** A scripted Sendspin server, playing the Noise initiator. */
    private class FakeServer(private val transport: FakeTransport, private val session: SourceSession, clientId: String) {
        val key = X25519.generatePrivateKey()
        val serverId = SendspinKeys.b64url(X25519.publicKey(key))
        private val clientKey = SendspinKeys.decodePeerId(clientId)!!
        private lateinit var send: CipherState
        private lateinit var recv: CipherState
        private lateinit var handshakeHash: ByteArray
        private var read = 0
        /** Server clock = client clock + this. */
        val offsetMicros = 5_000_000L

        fun connect(psk: ByteArray, category: String) {
            val clientInit = transport.texts[0]
            val serverInit = """{"type":"server/init","payload":{"server_id":"$serverId","version":1}}"""
            val init = KKpsk2Initiator(NoiseSuite.AESGCM, key, clientKey, (clientInit + serverInit).toByteArray(), psk)
            val msg1 = init.writeMessage1(payload1(psk, category))
            session.onText(serverInit)
            session.onText("""{"type":"noise/handshake","payload":{"data":"${SendspinKeys.b64url(msg1)}"}}""")
            val msg2 = SendspinKeys.b64urlDecode(Messages.parse(transport.texts.last())!!.payload.str("data"))
            // Like a real server, verify under the Sentinel too: the client's credential-mismatch signal.
            val keys = try {
                init.readMessage2(msg2).second
            } catch (e: NoiseException) {
                KKpsk2Initiator(NoiseSuite.AESGCM, key, clientKey, (clientInit + serverInit).toByteArray(), SendspinKeys.SENTINEL_PSK, init.ephemeralPrivate)
                    .also { it.writeMessage1(payload1(psk, category)) }
                    .readMessage2(msg2).second
            }
            send = keys.send; recv = keys.receive; handshakeHash = keys.handshakeHash
        }

        fun rehandshake(psk: ByteArray, category: String) {
            val init = KKpsk2Initiator(NoiseSuite.AESGCM, key, clientKey, handshakeHash, psk)
            sendJson("noise/handshake", """{"data":"${SendspinKeys.b64url(init.writeMessage1(payload1(psk, category)))}"}""")
            val reply = receive().first { it.first == "noise/handshake" }
            val keys = init.readMessage2(SendspinKeys.b64urlDecode(reply.second.str("data"))).second
            send = keys.send; recv = keys.receive; handshakeHash = keys.handshakeHash
        }

        private fun payload1(psk: ByteArray, category: String) =
            """{"psk_id":"${SendspinKeys.pskId(psk)}","psk_category":"$category"}""".toByteArray()

        fun sendJson(type: String, payload: String) {
            val pt = byteArrayOf(0) + """{"type":"$type","payload":$payload}""".toByteArray()
            session.onBinary(send.encrypt(ByteArray(0), pt), System.nanoTime() / 1000)
        }

        /** Decrypts what the client sent since the last call; answers client/time on the way. */
        fun receive(): List<Pair<String, JsonObject>> {
            val out = mutableListOf<Pair<String, JsonObject>>()
            while (read < transport.binaries.size) {
                val pt = recv.decrypt(ByteArray(0), transport.binaries[read++])
                if (pt[0].toInt() != 0) { out += "binary" to JsonObject(emptyMap()); audio += pt; continue }
                val env = Messages.parse(String(pt, 1, pt.size - 1))!!
                if (env.type == "client/time") {
                    val now = System.nanoTime() / 1000 + offsetMicros
                    val t1 = env.payload["client_transmitted"]!!.jsonPrimitive.long
                    sendJson("server/time", """{"client_transmitted":$t1,"server_received":$now,"server_transmitted":${now + 10}}""")
                    continue
                }
                out += env.type to env.payload
            }
            return out
        }

        val audio = mutableListOf<ByteArray>()
    }

    private fun newSession(store: SourceStore = InMemorySourceStore()): Triple<SourceSession, FakeTransport, Host> {
        val transport = FakeTransport()
        val host = Host(store)
        val session = SourceSession("t", transport, host, ManualScheduler())
        session.start()
        return Triple(session, transport, host)
    }

    @Test fun pairsWithTokenThenStreamsToTheServer() {
        val store = InMemorySourceStore()
        val (session, transport, _) = newSession(store)
        val init = Messages.parse(transport.texts[0])!!
        assertEquals("client/init", init.type)
        assertEquals(store.identity.clientId, init.payload.str("client_id"))
        assertEquals("25519_AESGCM_SHA256", init.payload.str("suite"))

        // Unpaired: the server connects under the Sentinel PSK.
        val server = FakeServer(transport, session, store.identity.clientId)
        server.connect(SendspinKeys.SENTINEL_PSK, "sn")
        server.sendJson("server/hello", """{"name":"Music Assistant","source@v1_support":{"supported_codecs":["flac","pcm"]}}""")
        val hello = server.receive().single { it.first == "client/hello" }.second
        assertEquals(listOf("source@v1"), hello["supported_roles"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertFalse(hello["unpaired_access"]!!.jsonObject["enabled"]!!.jsonPrimitive.boolean)
        assertNotNull(hello["supported_pair_methods"]!!.jsonObject["pairing_psk"])

        server.sendJson("server/activate", """{"activities":[],"active_roles":[]}""")
        val idleState = server.receive().single { it.first == "client/state" }.second
        assertTrue(idleState["available"]!!.jsonPrimitive.boolean)
        assertNull(idleState["source"])
        assertFalse(session.isPaired)

        // The operator enters the pairing token: the server re-handshakes onto the pairing PSK.
        val token = SendspinKeys.decodePairingToken(store.pairingToken)!!
        assertEquals(store.identity.clientId, token.clientId)
        server.rehandshake(token.pairingPsk, "pr")
        server.sendJson("server/activate", """{"activities":["pairing"],"active_roles":[],"pairing":{"method":"pairing_psk"}}""")
        val pairing = server.receive()
        assertEquals(1, pairing.single { it.first == "client/pair-init" }.second["pairing_index"]!!.jsonPrimitive.int)
        val ltPsk = SendspinKeys.b64urlDecode(pairing.single { it.first == "client/pair-finalize" }.second.str("long_term_psk"))
        assertEquals(32, ltPsk.size)
        server.sendJson("server/pair-finalize", "{}")
        assertTrue(store.records()[server.serverId]!!.contentEquals(ltPsk))

        // Paired: re-handshake onto the long-term PSK, then the source role.
        server.rehandshake(ltPsk, "lt")
        assertTrue(session.isPaired)
        server.sendJson("server/activate", """{"activities":["playback"],"active_roles":["source@v1"]}""")
        val state = server.receive().last { it.first == "client/state" }.second["source"]!!.jsonObject
        assertEquals("present", state.str("signal"))
        assertEquals("Record player", state.str("name"))
        assertEquals(listOf("set_name"), state["supported_commands"]!!.jsonArray.map { it.jsonPrimitive.content })

        // The server asks for audio.
        server.sendJson("server/command", """{"source":{"command":"start"}}""")
        val start = server.receive().single { it.first == "client-stream/start" }.second["source"]!!.jsonObject
        assertEquals("flac", start.str("codec"))
        assertEquals(48_000, start["sample_rate"]!!.jsonPrimitive.int)
        assertEquals(2, start["channels"]!!.jsonPrimitive.int)
        val header = Base64Codec.decode(start.str("codec_header"))
        assertEquals(42, header.size)
        assertEquals("fLaC", String(header, 0, 4))

        val capture = System.nanoTime() / 1000
        session.sendAudio(capture, ShortArray(960 * 2) { (it % 100).toShort() }, 2)
        server.receive()
        val chunk = server.audio.single()
        assertEquals(12, chunk[0].toInt())
        var ts = 0L
        for (i in 1..8) ts = (ts shl 8) or (chunk[i].toLong() and 0xFF)
        assertTrue("timestamp off by ${ts - capture - server.offsetMicros} µs", abs(ts - capture - server.offsetMicros) < 50_000)

        server.sendJson("server/command", """{"source":{"command":"stop"}}""")
        assertEquals(listOf("client-stream/end"), server.receive().map { it.first })
        assertFalse(session.isStreaming)

        // The server renames the input.
        server.sendJson("server/command", """{"source":{"command":"set_name","name":"Turntable"}}""")
        assertEquals("Turntable", store.inputName)
        assertEquals("Turntable", server.receive().single().second["source"]!!.jsonObject.str("name"))

        // The server drops the pairing.
        server.sendJson("server/unpair", "{}")
        assertEquals("unpaired", server.receive().single { it.first == "client/goodbye" }.second.str("reason"))
        assertTrue(transport.closed)
        assertTrue(store.records().isEmpty())
    }

    @Test fun unpairedPlaybackIsRefusedWithPairingRequired() {
        val (session, transport, _) = newSession()
        val server = FakeServer(transport, session, Messages.parse(transport.texts[0])!!.payload.str("client_id"))
        server.connect(SendspinKeys.SENTINEL_PSK, "sn")
        server.sendJson("server/hello", """{"name":"MA","source@v1_support":{"supported_codecs":["flac","pcm"]}}""")
        server.receive()
        server.sendJson("server/activate", """{"activities":["playback"],"active_roles":["source@v1"]}""")
        assertEquals("pairing_required", server.receive().single { it.first == "client/goodbye" }.second.str("reason"))
        assertTrue(session.pairingRequired)
        assertTrue(transport.closed)
    }

    @Test fun unknownLongTermPskFallsBackToSentinel() {
        // The server still holds a record this client lost: the handshake completes as unpaired.
        val (session, transport, _) = newSession()
        val server = FakeServer(transport, session, Messages.parse(transport.texts[0])!!.payload.str("client_id"))
        server.connect(SourceStore.randomKey(), "lt") // verifies message 2 under the Sentinel
        assertFalse(transport.closed)
        assertEquals("sn", session.pskCategory)
        assertFalse(session.isPaired)
    }

    @Test fun unsupportedFormatSwitchesToPcmAndStartWithoutPlaybackIsIgnored() {
        val store = InMemorySourceStore()
        val (session, transport, _) = newSession(store)
        val server = FakeServer(transport, session, store.identity.clientId)
        val lt = SourceStore.randomKey()
        store.storeRecord(server.serverId, lt, emptySet())
        server.connect(lt, "lt")
        assertTrue(session.isPaired)
        server.sendJson("server/hello", """{"name":"MA","source@v1_support":{"supported_codecs":["flac","pcm"]}}""")
        server.sendJson("server/activate", """{"activities":[],"active_roles":["source@v1"]}""")
        server.receive()

        server.sendJson("server/command", """{"source":{"command":"start"}}""")
        assertTrue(server.receive().none { it.first == "client-stream/start" }) // no 'playback' activity

        server.sendJson("server/activate", """{"activities":["playback"]}""") // roles persist
        server.sendJson("server/command", """{"source":{"command":"start"}}""")
        assertEquals("flac", server.receive().single { it.first == "client-stream/start" }.second["source"]!!.jsonObject.str("codec"))
        server.sendJson("server/command", """{"source":{"command":"stop","unsupported_format":true}}""")
        server.sendJson("server/command", """{"source":{"command":"start"}}""")
        val msgs = server.receive()
        assertEquals("client-stream/end", msgs[0].first)
        assertEquals("pcm", msgs[1].second["source"]!!.jsonObject.str("codec"))
        assertNull(msgs[1].second["source"]!!.jsonObject["codec_header"])
    }
}
