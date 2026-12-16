package tech.schober.vinylcast.sendspin.source

import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import tech.schober.vinylcast.sendspin.audio.PcmRechunker
import tech.schober.vinylcast.sendspin.net.SourceEndpoint
import tech.schober.vinylcast.sendspin.net.WebSocketTransport
import tech.schober.vinylcast.sendspin.protocol.Protocol
import tech.schober.vinylcast.sendspin.server.Transport
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlin.math.log10
import kotlin.math.sqrt

/** What the app shows about the live input. */
data class LiveInputStatus(
    val state: State,
    val serverName: String? = null,
    val message: String? = null,
) {
    enum class State {
        /** Not running. */
        OFF,
        /** Advertised; no server has connected yet. */
        WAITING,
        /** A server connected but has to pair first. */
        NEEDS_PAIRING,
        /** A server is pairing with Vinyl Cast. */
        PAIRING,
        /** Paired and connected; the server has not asked for audio. */
        CONNECTED,
        /** Sending the record to the server. */
        STREAMING,
    }
}

/**
 * Vinyl Cast as a Sendspin source client ("live input" in Music Assistant): advertises itself, accepts
 * server connections, and streams the capture when a server asks for it. Runs while casting.
 *
 * Admits one connection at a time, arbitrated by the spec's multiple-server rules (6.1.1).
 */
class LiveInput(
    override val store: SourceStore,
    override val clientName: String,
    override val deviceInfo: SourceMessages.DeviceInfo,
    private val advertiser: Advertiser,
) : SourceSession.Host {

    /** mDNS advertising of `_sendspin._tcp`, abstracted for tests. */
    interface Advertiser {
        fun advertise(name: String, port: Int)
        fun stopAdvertising()
    }

    private val _status = MutableStateFlow(LiveInputStatus(LiveInputStatus.State.OFF))
    val status: StateFlow<LiveInputStatus> = _status

    private val sessions = ConcurrentHashMap<String, SourceSession>()
    private var scheduler: ScheduledExecutorService? = null
    private var endpoint: SourceEndpoint? = null
    @Volatile private var capture: SourceSession.CaptureFormat? = null
    @Volatile var port: Int = 0; private set

    // capture -> worker
    private class Buffer(val pcm: ByteArray, val receivedMicros: Long)
    private val queue = ArrayBlockingQueue<Buffer>(256)
    private var worker: Thread? = null
    private val signal = SignalDetector()

    /** The token the operator enters in the server to pair. */
    val pairingToken: String get() = store.pairingToken
    val clientId: String get() = store.identity.clientId

    // Lifecycle has its own lock: arbitrate() is reached with a session's lock held, and stop() takes
    // session locks, so sharing one lock would allow a deadlock.
    private val lifecycle = Any()

    fun start(sampleRate: Int, channels: Int, listenPort: Int = Protocol.DEFAULT_CLIENT_PORT): Unit = synchronized(lifecycle) {
        if (scheduler != null) stop()
        capture = SourceSession.CaptureFormat(sampleRate, channels)
        signal.reset()
        reportedServers.clear()
        queue.clear()
        val sched = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "LiveInputTimers") }
        scheduler = sched
        val ep = SourceEndpoint(listenPort, endpointHandler(sched))
        ep.start()
        endpoint = ep
        // WebSocketServer binds on its own thread; wait briefly to learn the port it got
        val deadline = System.currentTimeMillis() + 2_000
        while (ep.port == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10)
        port = if (ep.port != 0) ep.port else listenPort
        worker = Thread({ runWorker(sampleRate, channels) }, "LiveInputStream").apply {
            priority = Thread.MAX_PRIORITY
            start()
        }
        advertiser.advertise(clientName, port)
        publish()
    }

    fun stop(): Unit = synchronized(lifecycle) {
        val sched = scheduler ?: return
        advertiser.stopAdvertising()
        for (s in sessions.values.toList()) s.goodbye("shutdown")
        sessions.clear()
        try { endpoint?.stop(500) } catch (_: Exception) {}
        endpoint = null
        worker?.interrupt()
        worker = null
        sched.shutdownNow()
        scheduler = null
        capture = null
        _status.value = LiveInputStatus(LiveInputStatus.State.OFF)
    }

    val isRunning: Boolean get() = scheduler != null

    /** Queues one capture buffer (interleaved 16-bit LE PCM). Non-blocking: safe on the audio thread. */
    fun writePcm16(pcm: ByteArray) {
        if (worker == null) return
        queue.offer(Buffer(pcm, System.nanoTime() / 1000))
    }

    /** Opens a session on [transport], as if a server had connected. Also used by tests. */
    fun accept(id: String, transport: Transport, sched: ScheduledExecutorService) {
        val session = SourceSession(id, transport, this, sched)
        sessions[id] = session
        session.start()
        publish()
    }

    private fun endpointHandler(sched: ScheduledExecutorService) = object : SourceEndpoint.Handler {
        override fun onOpen(id: String, transport: WebSocketTransport) = accept(id, transport, sched)
        override fun onText(id: String, text: String) { sessions[id]?.onText(text) }
        override fun onBinary(id: String, bytes: ByteArray, receivedMicros: Long) {
            sessions[id]?.onBinary(bytes, receivedMicros)
        }
        override fun onClose(id: String) { sessions[id]?.onTransportClosed() }
    }

    private fun runWorker(sampleRate: Int, channels: Int) {
        val chunkFrames = sampleRate * SourceSession.CHUNK_MS / 1000
        val rechunker = PcmRechunker(sampleRate, channels, chunkFrames) { pcm, captureMicros ->
            if (signal.push(pcm)) {
                for (s in sessions.values) s.refreshState()
                publish()
            }
            for (s in sessions.values) if (s.admitted) s.sendAudio(captureMicros, pcm, channels)
        }
        try {
            while (!Thread.currentThread().isInterrupted) {
                val buf = queue.poll(250, TimeUnit.MILLISECONDS) ?: continue
                rechunker.push(buf.pcm, buf.receivedMicros)
            }
        } catch (_: InterruptedException) {
        } catch (e: Exception) {
            Log.e(TAG, "live input worker failed", e)
        }
    }

    // ------------------------------------------------------------------ SourceSession.Host

    override fun nowMicros(): Long = System.nanoTime() / 1000
    override fun captureFormat(): SourceSession.CaptureFormat? = capture
    override fun signalPresent(): Boolean = signal.present

    /** Servers given a signal report since [start]; reconnects within a run report truthfully. */
    private val reportedServers: MutableSet<String> = java.util.Collections.synchronizedSet(HashSet())
    override fun firstReportSinceStart(serverId: String): Boolean = reportedServers.add(serverId)
    override fun recordsInUse(): Set<String> = sessions.values.mapNotNull { s -> s.serverId?.takeIf { s.isPaired } }.toSet()

    /**
     * Spec 6.1.1 with a cap of one admitted connection. Called with [session]'s lock held, so a
     * displaced connection is told on the timer thread, never under this lock.
     */
    @Synchronized
    override fun arbitrate(session: SourceSession, activities: Set<String>): Boolean {
        if (session.admitted) return true
        val other = sessions.values.firstOrNull { it.admitted && it !== session && it.phase != SourceSession.Phase.CLOSED }
        if (other == null || wins(session, activities, other)) {
            session.admitted = true
            if (other != null) {
                other.admitted = false
                scheduler?.execute {
                    if (other.pairingInProgress) other.abortPairingAndClose() else other.goodbyeAndClose("another_server")
                }
            }
            return true
        }
        return false
    }

    private fun wins(new: SourceSession, activities: Set<String>, current: SourceSession): Boolean {
        if (current.pairingInProgress) return false
        val newRank = rank(activities)
        val curRank = rank(current.activities)
        if (newRank == 0 && curRank == 0) {
            val last = store.lastPlaybackServer
            return new.serverId == last && current.serverId != last
        }
        if (SourceSession.ACT_PLAYBACK in activities && SourceSession.ACT_PLAYBACK in current.activities &&
            !new.isPaired && current.isPaired
        ) return false
        return newRank >= curRank
    }

    private fun rank(activities: Set<String>) = when {
        SourceSession.ACT_PLAYBACK in activities -> 2
        SourceSession.ACT_PAIRING in activities -> 1
        else -> 0
    }

    override fun onStateChanged(session: SourceSession) = publish()

    override fun onClosed(session: SourceSession) {
        sessions.remove(session.connectionId, session)
        if (session.error != null) Log.i(TAG, "${session.serverName ?: session.connectionId}: ${session.error}")
        lastClosed = session
        publish()
    }

    @Volatile private var lastClosed: SourceSession? = null

    private fun publish() {
        if (scheduler == null) return
        val s = sessions.values.firstOrNull { it.admitted } ?: sessions.values.firstOrNull()
        val signalText = if (signal.present) "signal" else "no signal"
        _status.value = when {
            s == null -> {
                val closed = lastClosed
                if (closed?.pairingRequired == true) {
                    LiveInputStatus(LiveInputStatus.State.NEEDS_PAIRING, closed.serverName, closed.error)
                } else {
                    LiveInputStatus(LiveInputStatus.State.WAITING, message = closed?.error)
                }
            }
            s.pairingInProgress || s.pskCategory == "pr" -> LiveInputStatus(LiveInputStatus.State.PAIRING, s.serverName)
            !s.isPaired && s.phase == SourceSession.Phase.ACTIVE ->
                LiveInputStatus(LiveInputStatus.State.NEEDS_PAIRING, s.serverName)
            s.isStreaming -> LiveInputStatus(LiveInputStatus.State.STREAMING, s.serverName, signalText)
            s.isPaired && s.phase == SourceSession.Phase.ACTIVE ->
                LiveInputStatus(LiveInputStatus.State.CONNECTED, s.serverName, signalText)
            else -> LiveInputStatus(LiveInputStatus.State.WAITING)
        }
    }

    /** The input's name, shown in the server. Servers may also rename it. */
    var inputName: String
        get() = store.inputName
        set(value) {
            store.inputName = SourceMessages.truncateUtf8(value.trim(), 64)
            for (s in sessions.values) s.refreshState(force = true)
        }

    /** Forgets every paired server; they have to pair again. */
    fun forgetPairings() = store.removeAllRecords()

    companion object { private const val TAG = "LiveInput" }
}

/**
 * Decides whether the input carries audio from 20 ms chunks: present after [ON_MS] above the
 * threshold, absent after [OFF_MS] below it. Deciding when to start or stop playback is the server's
 * policy: Music Assistant itself keeps playing for a minute after the signal goes absent, which covers
 * the gaps between tracks.
 */
class SignalDetector {
    @Volatile var present = false; private set
    private var loudMs = 0
    private var quietMs = 0

    fun reset() { present = false; loudMs = 0; quietMs = 0 }

    /** Feeds one chunk; returns true when [present] changed. */
    fun push(pcm: ShortArray): Boolean {
        var sum = 0.0
        for (s in pcm) sum += s.toDouble() * s
        val rms = sqrt(sum / pcm.size.coerceAtLeast(1))
        val db = if (rms <= 0) -120.0 else 20 * log10(rms / 32768.0)
        val ms = SourceSession.CHUNK_MS
        if (db > THRESHOLD_DBFS) { loudMs += ms; quietMs = 0 } else { quietMs += ms; loudMs = 0 }
        val next = when {
            !present && loudMs >= ON_MS -> true
            present && quietMs >= OFF_MS -> false
            else -> return false
        }
        present = next
        return true
    }

    companion object {
        const val THRESHOLD_DBFS = -50.0
        const val ON_MS = 200
        const val OFF_MS = 5_000
    }
}
