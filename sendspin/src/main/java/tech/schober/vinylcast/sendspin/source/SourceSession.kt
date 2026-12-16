package tech.schober.vinylcast.sendspin.source

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import tech.schober.vinylcast.sendspin.audio.FlacEncoder
import tech.schober.vinylcast.sendspin.audio.PcmConvert
import tech.schober.vinylcast.sendspin.crypto.Base64Codec
import tech.schober.vinylcast.sendspin.crypto.KKpsk2Responder
import tech.schober.vinylcast.sendspin.crypto.NoiseException
import tech.schober.vinylcast.sendspin.crypto.NoiseSuite
import tech.schober.vinylcast.sendspin.crypto.SecureChannel
import tech.schober.vinylcast.sendspin.crypto.SendspinKeys
import tech.schober.vinylcast.sendspin.protocol.AudioFormat
import tech.schober.vinylcast.sendspin.protocol.Messages
import tech.schober.vinylcast.sendspin.protocol.Messages.bool
import tech.schober.vinylcast.sendspin.protocol.Messages.long
import tech.schober.vinylcast.sendspin.protocol.Messages.obj
import tech.schober.vinylcast.sendspin.protocol.Messages.str
import tech.schober.vinylcast.sendspin.protocol.Messages.strList
import tech.schober.vinylcast.sendspin.protocol.Protocol
import tech.schober.vinylcast.sendspin.server.Transport
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * One connection from a Sendspin server (such as Music Assistant) to Vinyl Cast acting as a client
 * with the `source@v1` role: Vinyl Cast captures the record and the server distributes it.
 *
 * ```
 * client/init -> server/init + noise/handshake(msg1) -> noise/handshake(msg2)
 *   => [encrypted] server/hello -> client/hello -> server/activate -> client/time bursts
 *   -> client/state{source} ... server/command{source: start} -> client-stream/start -> audio chunks
 * ```
 * Pairing uses the pairing PSK flow: the operator enters Vinyl Cast's pairing token in the server,
 * which re-handshakes onto the pairing PSK, after which Vinyl Cast delivers a fresh long-term PSK.
 *
 * Unpaired access is never admitted: the capture may be a phone microphone, and the spec requires
 * such clients to ship with unpaired access disabled. All entry points are synchronized on the session.
 */
class SourceSession(
    val connectionId: String,
    private val transport: Transport,
    private val host: Host,
    private val scheduler: ScheduledExecutorService,
) {
    interface Host {
        val store: SourceStore
        val clientName: String
        val deviceInfo: SourceMessages.DeviceInfo

        /** Local monotonic clock, microseconds. */
        fun nowMicros(): Long

        /** The capture's PCM layout, or null when nothing is being captured. */
        fun captureFormat(): CaptureFormat?

        /** Whether the input currently carries audio. */
        fun signalPresent(): Boolean

        /**
         * True the first time [serverId] gets a signal report since the input was started. A
         * server may treat a client's first report as a baseline (Music Assistant does, so that a
         * reconnect never starts playback); reporting "absent" first lets it see the record that
         * was already playing when the user started the input as a new signal.
         */
        fun firstReportSinceStart(serverId: String): Boolean = false

        /** Admission between connections (spec 6.1.1); false rejects this activation. */
        fun arbitrate(session: SourceSession, activities: Set<String>): Boolean

        /** Pairing records backing open connections, which must not be evicted. */
        fun recordsInUse(): Set<String>

        fun onStateChanged(session: SourceSession)
        fun onClosed(session: SourceSession)
    }

    data class CaptureFormat(val sampleRate: Int, val channels: Int)

    enum class Phase { INIT, HANDSHAKE, HELLO, ACTIVATE, ACTIVE, CLOSED }

    @Volatile var phase = Phase.INIT; private set
    @Volatile var serverId: String? = null; private set
    @Volatile var serverName: String? = null; private set
    /** Which PSK the current Noise session runs on: 'lt' (paired), 'pr' (pairing) or 'sn'. */
    @Volatile var pskCategory: String? = null; private set
    @Volatile var activities: Set<String> = emptySet(); private set
    @Volatile var activeRoles: List<String> = emptyList(); private set
    @Volatile var streamFormat: AudioFormat? = null; private set
    @Volatile var error: String? = null; private set
    /** We told the server it has to pair first. */
    @Volatile var pairingRequired = false; private set
    @Volatile var admitted = false
    @Volatile var sentChunks = 0L; private set

    val isPaired: Boolean get() = pskCategory == "lt"
    val sourceActive: Boolean get() = Protocol.ROLE_SOURCE in activeRoles
    val isStreaming: Boolean get() = streamFormat != null
    val pairingInProgress: Boolean get() = pairingAttempt != null

    private val suite = NoiseSuite.AESGCM
    private val store get() = host.store
    private var clientInitText = ""
    private var serverStatic: ByteArray? = null
    private var channel: SecureChannel? = null
    private var rehandshaking = false
    private var activatedOnce = false
    private var serverCodecs: List<String> = emptyList()

    // pairing
    private var pairingIndex = 0
    private var pairingAttempt: ScheduledFuture<*>? = null
    private var pendingLongTermPsk: ByteArray? = null

    // clock sync
    val filter = TimeFilter()
    private var burst: MutableList<TimeFilter.Measurement>? = null
    private var burstStartedAt = 0L
    private var awaitingT1: Long? = null
    private var timeTimeout: ScheduledFuture<*>? = null
    private var nextBurst: ScheduledFuture<*>? = null
    /** A `client/state` is owed: initial, after re-handshake, or when the source role was added. */
    private var stateDirty = false
    private var initialStateSent = false

    // source stream
    private var startAuthorized = false
    private var forcePcm = false
    private var unsupportedFormatStops = 0
    private var flac: FlacEncoder? = null
    private var lastSignal: Boolean? = null
    private var baselineChecked = false

    private var deadline: ScheduledFuture<*>? = null

    // ------------------------------------------------------------------ lifecycle

    @Synchronized
    fun start() {
        clientInitText = SourceMessages.clientInit(store.identity.clientId, suite.wireName)
        transport.sendText(clientInitText)
        // the handshake, and then the first server/activate, must each arrive within 30 s
        armDeadline("Server did not finish connecting")
    }

    /** Leaves gracefully, e.g. when casting stops. */
    @Synchronized
    fun goodbye(reason: String) {
        if (phase == Phase.CLOSED) return
        if (channel != null && !rehandshaking) {
            if (isStreaming) endStream()
            sendJson(SourceMessages.clientGoodbye(reason))
        }
        close()
    }

    @Synchronized
    fun onTransportClosed() {
        if (phase == Phase.CLOSED) return
        phase = Phase.CLOSED
        cancelTimers()
        host.onClosed(this)
    }

    // ------------------------------------------------------------------ inbound

    @Synchronized
    fun onText(text: String) {
        try {
            when (phase) {
                Phase.INIT -> onServerInit(text)
                Phase.HANDSHAKE -> onNoiseMessage1(text)
                Phase.CLOSED -> Unit
                // cleartext after the handshake is a silent failure
                else -> fail("Unexpected cleartext message")
            }
        } catch (e: Exception) {
            fail("Protocol error: ${e.message}")
        }
    }

    @Synchronized
    fun onBinary(bytes: ByteArray, receivedMicros: Long) {
        val ch = channel ?: return fail("Unexpected binary message")
        try {
            val pt = ch.open(bytes) ?: return
            if ((pt[0].toInt() and 0xFF) != SecureChannel.TYPE_JSON) return // the server sends no source binaries
            val env = Messages.parse(String(pt, 1, pt.size - 1, Charsets.UTF_8))
                ?: return fail("Malformed message")
            handleJson(env.type, env.payload, receivedMicros)
        } catch (e: NoiseException) {
            fail("Encrypted message failed: ${e.message}")
        } catch (e: Exception) {
            fail("Protocol error: ${e.message}")
        }
    }

    private fun onServerInit(text: String) {
        val env = Messages.parse(text) ?: return fail("Malformed server/init")
        if (env.type == "server/error") return fail("Server refused: ${env.payload.str("reason")}")
        if (env.type != "server/init") return fail("Expected server/init, got ${env.type}")
        if ((env.payload["version"] as? JsonPrimitive)?.intOrNull != Protocol.VERSION) return fail("Unsupported server version")
        val id = env.payload.str("server_id") ?: return fail("Malformed server/init")
        serverStatic = SendspinKeys.decodePeerId(id) ?: return fail("Malformed server_id")
        serverId = id
        clientInitText += text // the prologue: client/init then server/init, as sent and received
        phase = Phase.HANDSHAKE
    }

    private fun onNoiseMessage1(text: String) {
        val env = Messages.parse(text) ?: return fail("Malformed handshake")
        if (env.type != "noise/handshake") return fail("Expected noise/handshake, got ${env.type}")
        val msg1 = SendspinKeys.b64urlDecode(env.payload.str("data") ?: return fail("Malformed handshake"))
        val responder = KKpsk2Responder(suite, store.identity.privateKey, serverStatic!!, clientInitText.toByteArray(Charsets.UTF_8))
        val (category, psk) = choosePsk(responder.readMessage1(msg1), allowSentinelFallback = true)
            ?: return fail("Handshake failed")
        val (msg2, keys) = responder.writeMessage2(EMPTY_PAYLOAD, psk)
        transport.sendText(SourceMessages.noiseHandshake(SendspinKeys.b64url(msg2)))
        channel = SecureChannel(keys)
        pskCategory = category
        if (category == "lt") store.touchRecord(serverId!!)
        phase = Phase.HELLO
        host.onStateChanged(this)
    }

    /**
     * Picks the PSK message 1's `psk_id` refers to, within its declared category. A miss in the initial
     * handshake falls back to the Sentinel PSK; a long-term PSK bound to another server fails.
     */
    private fun choosePsk(payload: ByteArray, allowSentinelFallback: Boolean): Pair<String, ByteArray>? {
        val p = Messages.json.parseToJsonElement(String(payload, Charsets.UTF_8)) as? JsonObject ?: return null
        val pskId = p.str("psk_id") ?: return null
        val category = p.str("psk_category") ?: return null
        val match: ByteArray? = when (category) {
            "lt" -> {
                val hit = store.records().entries.firstOrNull { SendspinKeys.pskId(it.value) == pskId }
                if (hit != null && hit.key != serverId) return null // record of another server: misbinding
                hit?.value
            }
            "pr" -> store.pairingPsk.takeIf { SendspinKeys.pskId(it) == pskId }
            "sn" -> SendspinKeys.SENTINEL_PSK.takeIf { SendspinKeys.pskId(it) == pskId }
            else -> return null
        }
        if (match != null) return category to match
        return if (allowSentinelFallback) "sn" to SendspinKeys.SENTINEL_PSK else null
    }

    private fun handleJson(type: String, p: JsonObject, receivedMicros: Long) {
        if (rehandshaking && type != "server/activate") return
        when (type) {
            "server/hello" -> if (phase == Phase.HELLO) onServerHello(p)
            "server/activate" -> onActivate(p)
            "noise/handshake" -> onRehandshake(p)
            "server/time" -> onServerTime(p, receivedMicros)
            "server/command" -> onCommand(p)
            "server/pair-finalize" -> onPairFinalize()
            "pair/abort" -> onPairAbort(p)
            "server/unpair" -> onUnpair()
            else -> Unit // group/update, server/state, unknown types
        }
    }

    private fun onServerHello(p: JsonObject) {
        serverName = p.str("name")
        val known = setOf(Protocol.Codec.FLAC, Protocol.Codec.PCM, Protocol.Codec.OPUS)
        serverCodecs = p.obj("source@v1_support")?.strList("supported_codecs")?.filter { it in known } ?: emptyList()
        sendJson(SourceMessages.clientHello(host.clientName, host.deviceInfo, unpairedAccess = false))
        phase = Phase.ACTIVATE
        host.onStateChanged(this)
    }

    // ------------------------------------------------------------------ activation

    private fun onActivate(p: JsonObject) {
        if (phase != Phase.ACTIVATE && phase != Phase.ACTIVE) return
        val acts = (p["activities"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            ?: return fail("Malformed server/activate")
        val newActivities = acts.toSet()
        if (newActivities.size != acts.size || !newActivities.all { it == ACT_PLAYBACK || it == ACT_PAIRING }) {
            return goodbyeAndClose("unauthorized")
        }
        val explicitRoles = (p["active_roles"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
        val wasRehandshaking = rehandshaking
        rehandshaking = false

        // Persisted roles lapse on a connection that is no longer playback-capable.
        fun rolesFor(unpaired: Boolean): List<String> = explicitRoles ?: when {
            !activatedOnce -> emptyList()
            (newActivities + ACT_PLAYBACK) !in allowedSets(unpaired) -> emptyList()
            else -> activeRoles
        }
        fun admissible(unpaired: Boolean): Boolean {
            val allowed = allowedSets(unpaired)
            val roles = rolesFor(unpaired)
            return newActivities in allowed && roles.all { it == Protocol.ROLE_SOURCE } &&
                (roles.isEmpty() || (newActivities + ACT_PLAYBACK) in allowed)
        }

        // Rejections, in the order the spec gives them.
        if (!admissible(unpaired = false)) {
            if (!isPaired && admissible(unpaired = true)) {
                pairingRequired = true
                return goodbyeAndClose("pairing_required")
            }
            return goodbyeAndClose("unauthorized")
        }
        if (ACT_PAIRING in newActivities) {
            val method = p.obj("pairing")?.str("method")
            if (method != Protocol.PAIR_METHOD_PSK || pskCategory != "pr") {
                sendJson(SourceMessages.pairAbort("method_not_supported"))
                return
            }
        }

        if (!host.arbitrate(this, newActivities)) {
            if (ACT_PAIRING in newActivities) abortPairingAndClose() else goodbyeAndClose("concurrent_attempt")
            return
        }
        val roles = rolesFor(unpaired = false)

        // Apply.
        val sourceWasActive = sourceActive
        val activatedBefore = activatedOnce
        val hadPlayback = ACT_PLAYBACK in activities
        activities = newActivities
        activeRoles = roles
        activatedOnce = true
        deadline?.cancel(false); deadline = null
        if (phase == Phase.ACTIVATE) phase = Phase.ACTIVE

        if ((sourceWasActive && !sourceActive) || (hadPlayback && ACT_PLAYBACK !in activities)) {
            startAuthorized = false
            if (isStreaming) endStream()
        }
        if (!sourceActive) lastSignal = null

        if (ACT_PAIRING in activities) {
            beginPairing()
        } else {
            // An activation in place of server/pair-finalize ends the attempt without persisting.
            endPairingAttempt()
        }
        if (ACT_PLAYBACK in activities && isPaired) store.lastPlaybackServer = serverId

        if (burst == null && nextBurst == null) startBurst()
        if (!activatedBefore || wasRehandshaking || (sourceActive && !sourceWasActive)) stateDirty = true
        sendStateIfReady()
        host.onStateChanged(this)
    }

    /** Allowed `activities` sets for the PSK this session runs on (spec 10.7). */
    private fun allowedSets(unpairedAccess: Boolean): Set<Set<String>> = when (pskCategory) {
        "lt" -> setOf(emptySet(), setOf(ACT_PLAYBACK))
        else -> buildSet {
            add(emptySet()); add(setOf(ACT_PAIRING))
            if (unpairedAccess) { add(setOf(ACT_PLAYBACK)); add(setOf(ACT_PLAYBACK, ACT_PAIRING)) }
        }
    }

    // ------------------------------------------------------------------ pairing (pairing PSK flow)

    private fun beginPairing() {
        pairingIndex++
        endPairingAttempt()
        var psk: ByteArray
        do { psk = SourceStore.randomKey() } while (psk.contentEquals(SendspinKeys.SENTINEL_PSK) || psk.contentEquals(store.pairingPsk))
        pendingLongTermPsk = psk
        sendJson(SourceMessages.clientPairInit(pairingIndex))
        sendJson(SourceMessages.clientPairFinalize(SendspinKeys.b64url(psk)))
        pairingAttempt = scheduler.schedule({
            synchronized(this) {
                if (pairingAttempt == null || phase == Phase.CLOSED) return@schedule
                endPairingAttempt()
                sendJson(SourceMessages.pairAbort("attempt_timeout"))
                host.onStateChanged(this)
            }
        }, PAIRING_TIMEOUT_S, TimeUnit.SECONDS)
    }

    private fun endPairingAttempt() {
        pairingAttempt?.cancel(false)
        pairingAttempt = null
        pendingLongTermPsk = null
    }

    private fun onPairFinalize() {
        val psk = pendingLongTermPsk ?: return
        val id = serverId ?: return
        store.storeRecord(id, psk, host.recordsInUse())
        pairingRequired = false
        endPairingAttempt()
        host.onStateChanged(this)
        // the server now re-handshakes onto the new long-term PSK
    }

    private fun onPairAbort(p: JsonObject) {
        endPairingAttempt()
        if (p.str("reason") == "concurrent_attempt") close()
        host.onStateChanged(this)
    }

    private fun onUnpair() {
        if (!isPaired) return
        serverId?.let(store::removeRecord)
        goodbyeAndClose("unpaired")
    }

    /** In-band re-handshake (spec 7.8): message 1 arrives encrypted under the current keys. */
    private fun onRehandshake(p: JsonObject) {
        val ch = channel ?: return
        val msg1 = SendspinKeys.b64urlDecode(p.str("data") ?: return fail("Malformed re-handshake"))
        rehandshaking = true
        abortBurst()
        val responder = KKpsk2Responder(suite, store.identity.privateKey, serverStatic!!, ch.keys.handshakeHash)
        val (category, psk) = choosePsk(responder.readMessage1(msg1), allowSentinelFallback = false)
            ?: return fail("Re-handshake failed: unknown credential")
        val (msg2, keys) = responder.writeMessage2(EMPTY_PAYLOAD, psk)
        sendJson(SourceMessages.noiseHandshake(SendspinKeys.b64url(msg2))) // under the old keys
        ch.keys = keys
        pskCategory = category
        if (category == "lt") store.touchRecord(serverId!!)
        pairingIndex = 0
        endPairingAttempt()
        // the server's next message is server/activate under the new keys
    }

    // ------------------------------------------------------------------ clock sync (spec 9)

    private fun startBurst() {
        nextBurst = null
        if (phase == Phase.CLOSED || rehandshaking) return
        burst = mutableListOf()
        burstStartedAt = host.nowMicros()
        sendTimeRequest()
    }

    private fun sendTimeRequest() {
        val t1 = host.nowMicros()
        awaitingT1 = t1
        sendJson(SourceMessages.clientTime(t1))
        timeTimeout = scheduler.schedule({
            synchronized(this) { if (awaitingT1 == t1) { abortBurst(); scheduleBurst() } }
        }, TIME_REPLY_TIMEOUT_MS, TimeUnit.MILLISECONDS)
    }

    private fun onServerTime(p: JsonObject, t4: Long) {
        val t1 = p.long("client_transmitted") ?: return
        if (t1 != awaitingT1) return
        val t2 = p.long("server_received") ?: return
        val t3 = p.long("server_transmitted") ?: return
        timeTimeout?.cancel(false)
        awaitingT1 = null
        val list = burst ?: return
        list += TimeFilter.Measurement.of(t1, t2, t3, t4)
        if (list.size < BURST_SIZE) return sendTimeRequest()
        // a complete burst: feed only its best measurement
        list.filter { it.maxError > 0 }.minByOrNull { it.maxError }?.let {
            filter.update(it.measurement, it.maxError, it.timeAdded)
        }
        burst = null
        scheduleBurst()
        sendStateIfReady()
    }

    private fun abortBurst() {
        timeTimeout?.cancel(false)
        awaitingT1 = null
        burst = null
    }

    private fun scheduleBurst() {
        if (phase == Phase.CLOSED) return
        // bursts start at most 10 s apart; sync faster while the filter is young
        val interval = if (filter.count < 3) 1_000_000L else BURST_INTERVAL_US
        val delay = (burstStartedAt + interval - host.nowMicros()).coerceAtLeast(0)
        nextBurst = scheduler.schedule({ synchronized(this) { startBurst() } }, delay, TimeUnit.MICROSECONDS)
    }

    // ------------------------------------------------------------------ state + commands

    /** Sends an owed `client/state` once allowed: a source must first have synced its clock. */
    private fun sendStateIfReady() {
        if (!stateDirty || phase != Phase.ACTIVE || rehandshaking) return
        if (sourceActive && filter.count < 1) return
        stateDirty = false
        initialStateSent = true
        sendJson(SourceMessages.clientState(sourceState()))
    }

    private fun sourceState(): SourceMessages.SourceState? {
        if (!sourceActive) return null
        var signal = host.signalPresent()
        if (!baselineChecked) {
            baselineChecked = true
            val id = serverId
            if (signal && id != null && host.firstReportSinceStart(id)) {
                // Report absent as the baseline, then the real signal once the server is watching.
                signal = false
                scheduler.schedule({ refreshState() }, BASELINE_DELAY_MS, TimeUnit.MILLISECONDS)
            }
        }
        lastSignal = signal
        // set_name is only offered on a paired session (spec: a client holding a pairing record)
        return SourceMessages.SourceState(signal, store.inputName, acceptsSetName = isPaired)
    }

    /** Re-reports state when the input's signal changed, or always when [force]d (e.g. a new name). */
    @Synchronized
    fun refreshState(force: Boolean = false) {
        if (phase != Phase.ACTIVE || !initialStateSent || !sourceActive || rehandshaking) return
        if (!force && host.signalPresent() == lastSignal) return
        sendJson(SourceMessages.clientState(sourceState()))
        host.onStateChanged(this)
    }

    private fun onCommand(p: JsonObject) {
        val source = p.obj("source") ?: return
        if (!sourceActive) return
        when (source.str("command")) {
            "start" -> onStart()
            "stop" -> {
                startAuthorized = false
                if (source.bool("unsupported_format") == true) { unsupportedFormatStops++; forcePcm = true }
                if (isStreaming) endStream()
            }
            "set_name" -> {
                if (!isPaired) return
                val name = source.str("name") ?: return
                store.inputName = SourceMessages.truncateUtf8(name, 64)
                sendJson(SourceMessages.clientState(sourceState()))
            }
        }
        host.onStateChanged(this)
    }

    private fun onStart() {
        if (ACT_PLAYBACK !in activities || startAuthorized || isStreaming) return
        startAuthorized = true
        val capture = host.captureFormat()
        val format = capture?.let(::streamFormatFor)
        if (format == null || unsupportedFormatStops >= 2) {
            // decline: clear the authorization without opening a stream
            startAuthorized = false
            sendJson(SourceMessages.clientStreamEnd())
            return
        }
        var header: String? = null
        flac = null
        if (format.codec == Protocol.Codec.FLAC) {
            val enc = FlacEncoder(format.sampleRate, format.channels, format.bitDepth, format.sampleRate * CHUNK_MS / 1000)
            header = Base64Codec.encode(enc.streamHeader(), urlSafe = false, padding = true)
            flac = enc
        }
        sendJson(SourceMessages.clientStreamStart(format, header))
        startAuthorized = false
        streamFormat = format
    }

    /** The format to announce for [capture]: 16-bit at a rate every server accepts, FLAC when offered. */
    private fun streamFormatFor(capture: CaptureFormat): AudioFormat? {
        if (capture.sampleRate !in ACCEPTED_RATES) return null
        val channels = capture.channels.coerceIn(1, 2)
        val codec = if (!forcePcm && Protocol.Codec.FLAC in serverCodecs) Protocol.Codec.FLAC else Protocol.Codec.PCM
        return AudioFormat(codec, capture.sampleRate, channels, 16)
    }

    private fun endStream() {
        streamFormat = null
        flac = null
        sendJson(SourceMessages.clientStreamEnd())
    }

    /**
     * Sends one chunk of captured audio (interleaved 16-bit, [captureChannels] channels) captured at
     * local time [captureMicros]. Chunks must be 5-150 ms long.
     */
    @Synchronized
    fun sendAudio(captureMicros: Long, pcm: ShortArray, captureChannels: Int) {
        val format = streamFormat ?: return
        if (rehandshaking || phase != Phase.ACTIVE || !transport.isOpen) return
        val payload = flac?.encodeFrame(PcmConvert.toPlanar(pcm, captureChannels, format.channels))
            ?: PcmConvert.toPcmBytes(pcm, captureChannels, format.channels, 16)
        sendBinary(SourceMessages.audioChunk(filter.computeServerTime(captureMicros), payload))
        sentChunks++
    }

    // ------------------------------------------------------------------ plumbing

    private fun sendJson(json: String) {
        val ch = channel ?: return transport.sendText(json)
        for (frame in ch.sealJson(json)) transport.sendBinary(frame)
    }

    private fun sendBinary(plaintext: ByteArray) {
        val ch = channel ?: return
        for (frame in ch.seal(plaintext)) transport.sendBinary(frame)
    }

    private fun armDeadline(message: String) {
        deadline = scheduler.schedule({
            synchronized(this) { if (!activatedOnce && phase != Phase.CLOSED) fail(message) }
        }, HANDSHAKE_TIMEOUT_S, TimeUnit.SECONDS)
    }

    /** Sends `client/goodbye` and closes; used for the spec's rejection reasons. */
    @Synchronized
    fun goodbyeAndClose(reason: String) {
        if (phase == Phase.CLOSED) return
        if (channel != null) sendJson(SourceMessages.clientGoodbye(reason))
        if (reason != "another_server") error = goodbyeMessage(reason)
        close()
    }

    /** Rejects a pairing activation under the multiple-server rules. */
    @Synchronized
    fun abortPairingAndClose() {
        if (phase == Phase.CLOSED) return
        sendJson(SourceMessages.pairAbort("concurrent_attempt"))
        close()
    }

    private fun goodbyeMessage(reason: String) = when (reason) {
        "pairing_required" -> "Needs pairing: enter Vinyl Cast's pairing token in the server"
        "unauthorized" -> "Server asked for something Vinyl Cast does not allow"
        "unpaired" -> "Server removed the pairing"
        "concurrent_attempt" -> "Another server is using the live input"
        else -> null
    }

    private fun fail(message: String) {
        if (error == null) error = message
        close()
    }

    private fun close() {
        cancelTimers()
        try { transport.close(1000, "") } catch (_: Exception) {}
        onTransportClosed()
    }

    private fun cancelTimers() {
        deadline?.cancel(false); deadline = null
        nextBurst?.cancel(false); nextBurst = null
        timeTimeout?.cancel(false); timeTimeout = null
        pairingAttempt?.cancel(false); pairingAttempt = null
    }

    companion object {
        const val ACT_PLAYBACK = Protocol.ACTIVITY_PLAYBACK
        const val ACT_PAIRING = Protocol.ACTIVITY_PAIRING
        const val CHUNK_MS = 20
        /** Gap between a baseline "absent" report and the real signal. */
        const val BASELINE_DELAY_MS = 1_000L
        private val ACCEPTED_RATES = setOf(16_000, 44_100, 48_000)
        private val EMPTY_PAYLOAD = "{}".toByteArray(Charsets.UTF_8)
        private const val HANDSHAKE_TIMEOUT_S = 30L
        private const val PAIRING_TIMEOUT_S = 120L
        private const val BURST_SIZE = 8
        private const val TIME_REPLY_TIMEOUT_MS = 1_000L
        private const val BURST_INTERVAL_US = 5_000_000L
    }
}
