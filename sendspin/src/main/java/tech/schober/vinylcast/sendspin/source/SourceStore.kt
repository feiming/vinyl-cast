package tech.schober.vinylcast.sendspin.source

import tech.schober.vinylcast.sendspin.crypto.SendspinKeys
import tech.schober.vinylcast.sendspin.crypto.X25519
import java.security.SecureRandom

/** The source client's long-term X25519 identity. `clientId` is the base64url public key. */
class ClientIdentity(val privateKey: ByteArray) {
    val publicKey: ByteArray = X25519.publicKey(privateKey)
    val clientId: String = SendspinKeys.b64url(publicKey)
}

/**
 * What a source client keeps across restarts: its identity, its pairing PSK (exposed as the pairing
 * token), one pairing record per paired server, the last-playback server and the input name.
 */
interface SourceStore {
    val identity: ClientIdentity
    val pairingPsk: ByteArray

    /** server_id -> long-term PSK. */
    fun records(): Map<String, ByteArray>

    /**
     * Persists a pairing record, replacing any for [serverId]. At capacity it evicts the least
     * recently used record, never one in [inUse].
     */
    fun storeRecord(serverId: String, psk: ByteArray, inUse: Set<String>)
    fun removeRecord(serverId: String)
    fun removeAllRecords()

    /** Marks [serverId]'s record as just used, for eviction order. */
    fun touchRecord(serverId: String)

    var lastPlaybackServer: String?
    var inputName: String

    val pairingToken: String get() = SendspinKeys.encodePairingToken(identity.publicKey, pairingPsk)

    companion object {
        /** The spec requires at least 5. */
        const val RECORD_CAPACITY = 8

        private val random = SecureRandom()
        fun randomKey(): ByteArray = ByteArray(32).also { random.nextBytes(it) }
    }
}

/** Keeps everything in memory, for tests. */
class InMemorySourceStore(
    override val identity: ClientIdentity = ClientIdentity(X25519.generatePrivateKey()),
    override val pairingPsk: ByteArray = SourceStore.randomKey(),
    override var inputName: String = "Record player",
) : SourceStore {
    private val records = LinkedHashMap<String, ByteArray>(16, 0.75f, true) // access order = LRU
    override var lastPlaybackServer: String? = null

    @Synchronized override fun records(): Map<String, ByteArray> = LinkedHashMap(records)

    @Synchronized override fun storeRecord(serverId: String, psk: ByteArray, inUse: Set<String>) {
        records.remove(serverId)
        if (records.size >= SourceStore.RECORD_CAPACITY) {
            records.keys.firstOrNull { it !in inUse }?.let(records::remove)
        }
        records[serverId] = psk
    }

    @Synchronized override fun removeRecord(serverId: String) { records.remove(serverId) }
    @Synchronized override fun removeAllRecords() = records.clear()
    @Synchronized override fun touchRecord(serverId: String) { records[serverId] }
}
