package tech.schober.vinylcast.sendspin.crypto

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Sendspin's two Noise cipher suites. */
enum class NoiseSuite(val wireName: String) {
    CHACHAPOLY("25519_ChaChaPoly_SHA256"),
    AESGCM("25519_AESGCM_SHA256");

    val protocolName: String get() = "Noise_KKpsk2_$wireName"

    companion object {
        fun fromWire(name: String): NoiseSuite? = entries.firstOrNull { it.wireName == name }
    }
}

class NoiseException(message: String) : Exception(message)

/**
 * Noise CipherState: one AEAD key plus a 64-bit nonce counter. Uses the platform cipher when it has one;
 * ChaCha20-Poly1305 falls back to [ChaCha20Poly1305] on Android 8.1 and older.
 */
class CipherState internal constructor(
    private val suite: NoiseSuite,
    private val key: ByteArray,
    forcePureKotlin: Boolean,
) {
    constructor(suite: NoiseSuite, key: ByteArray) : this(suite, key, false)

    var nonce = 0L; private set
    private val cipher: Cipher? = if (forcePureKotlin && suite == NoiseSuite.CHACHAPOLY) null else createCipher(suite)
    private val keySpec = SecretKeySpec(key, if (suite == NoiseSuite.AESGCM) "AES" else "ChaCha20")

    private fun nonceBytes(n: Long): ByteArray {
        val iv = ByteArray(12)
        if (suite == NoiseSuite.CHACHAPOLY) {
            for (i in 0 until 8) iv[4 + i] = (n ushr (8 * i)).toByte() // little-endian
        } else {
            for (i in 0 until 8) iv[4 + i] = (n ushr (56 - 8 * i)).toByte() // big-endian
        }
        return iv
    }

    private fun spec(n: Long) = if (suite == NoiseSuite.AESGCM) GCMParameterSpec(128, nonceBytes(n)) else IvParameterSpec(nonceBytes(n))

    @Synchronized
    fun encrypt(ad: ByteArray, plaintext: ByteArray): ByteArray {
        if (nonce == -1L) throw NoiseException("nonce exhausted")
        val c = cipher
        val out = if (c == null) {
            ChaCha20Poly1305.seal(key, nonceBytes(nonce), ad, plaintext)
        } else {
            c.init(Cipher.ENCRYPT_MODE, keySpec, spec(nonce))
            c.updateAAD(ad)
            c.doFinal(plaintext)
        }
        nonce++
        return out
    }

    @Synchronized
    fun decrypt(ad: ByteArray, ciphertext: ByteArray): ByteArray {
        if (ciphertext.size < 16) throw NoiseException("ciphertext too short")
        val c = cipher
        val out = if (c == null) {
            ChaCha20Poly1305.open(key, nonceBytes(nonce), ad, ciphertext) ?: throw NoiseException("authentication failed")
        } else try {
            c.init(Cipher.DECRYPT_MODE, keySpec, spec(nonce))
            c.updateAAD(ad)
            c.doFinal(ciphertext)
        } catch (e: Exception) {
            throw NoiseException("authentication failed")
        }
        nonce++
        return out
    }

    companion object {
        /** The platform cipher, or null for ChaCha20-Poly1305 when the platform has none. */
        fun createCipher(suite: NoiseSuite): Cipher? = when (suite) {
            NoiseSuite.AESGCM -> Cipher.getInstance("AES/GCM/NoPadding")
            NoiseSuite.CHACHAPOLY -> try {
                Cipher.getInstance("ChaCha20/Poly1305/NoPadding") // Android 9+ (Conscrypt)
            } catch (e: Exception) {
                try { Cipher.getInstance("ChaCha20-Poly1305") } catch (e2: Exception) { null } // desktop JDK
            }
        }
    }
}

internal object NoiseHash {
    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }

    fun hmac(key: ByteArray, vararg data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (d in data) mac.update(d)
        return mac.doFinal()
    }

    fun hkdf(ck: ByteArray, ikm: ByteArray, outputs: Int): List<ByteArray> {
        val temp = hmac(ck, ikm)
        val o1 = hmac(temp, byteArrayOf(1))
        val o2 = hmac(temp, o1, byteArrayOf(2))
        if (outputs == 2) return listOf(o1, o2)
        val o3 = hmac(temp, o2, byteArrayOf(3))
        return listOf(o1, o2, o3)
    }
}

/** Noise SymmetricState for Sendspin's suites: the handshake hash, chaining key and current cipher. */
internal class SymmetricState(private val suite: NoiseSuite, prologue: ByteArray) {
    var h: ByteArray
        private set
    private var ck: ByteArray
    private var k: CipherState? = null

    init {
        val name = suite.protocolName.toByteArray(Charsets.US_ASCII)
        h = if (name.size <= 32) name.copyOf(32) else NoiseHash.sha256(name)
        ck = h.copyOf()
        mixHash(prologue)
    }

    fun mixHash(data: ByteArray) { h = NoiseHash.sha256(h, data) }

    fun mixKey(ikm: ByteArray) {
        val (newCk, tempK) = NoiseHash.hkdf(ck, ikm, 2)
        ck = newCk; k = CipherState(suite, tempK)
    }

    fun mixKeyAndHash(ikm: ByteArray) {
        val (newCk, tempH, tempK) = NoiseHash.hkdf(ck, ikm, 3)
        ck = newCk; mixHash(tempH); k = CipherState(suite, tempK)
    }

    fun encryptAndHash(plaintext: ByteArray): ByteArray {
        val c = k?.encrypt(h, plaintext) ?: plaintext
        mixHash(c); return c
    }

    fun decryptAndHash(ciphertext: ByteArray): ByteArray {
        val p = k?.decrypt(h, ciphertext) ?: ciphertext
        mixHash(ciphertext); return p
    }

    /** The two transport keys: first for initiator-to-responder, second for responder-to-initiator. */
    fun split(): Pair<ByteArray, ByteArray> {
        val (k1, k2) = NoiseHash.hkdf(ck, ByteArray(0), 2)
        return k1 to k2
    }
}

/**
 * Initiator (server) side of the Noise `KKpsk2` handshake used by Sendspin:
 *
 * ```
 * KKpsk2:
 *   -> s
 *   <- s
 *   ...
 *   -> e, es, ss
 *   <- e, ee, se, psk
 * ```
 *
 * The ephemeral key can be injected so message 1 can be replayed under a second PSK (the Sentinel
 * fallback): the PSK is only mixed in at message 2.
 */
class KKpsk2Initiator(
    private val suite: NoiseSuite,
    private val localStaticPrivate: ByteArray,
    private val remoteStaticPublic: ByteArray,
    prologue: ByteArray,
    private val psk: ByteArray,
    val ephemeralPrivate: ByteArray = X25519.generatePrivateKey(),
) {
    private val ss = SymmetricState(suite, prologue)
    private val ephemeralPublic = X25519.publicKey(ephemeralPrivate)
    private var step = 0

    var handshakeHash: ByteArray? = null; private set

    init {
        require(psk.size == 32)
        ss.mixHash(X25519.publicKey(localStaticPrivate)) // -> s
        ss.mixHash(remoteStaticPublic) // <- s
    }

    /** Message 1: e, es, ss + payload. */
    fun writeMessage1(payload: ByteArray): ByteArray {
        check(step == 0); step = 1
        ss.mixHash(ephemeralPublic)
        ss.mixKey(ephemeralPublic) // psk handshakes also MixKey(e)
        ss.mixKey(X25519.sharedSecret(ephemeralPrivate, remoteStaticPublic)) // es
        ss.mixKey(X25519.sharedSecret(localStaticPrivate, remoteStaticPublic)) // ss
        return ephemeralPublic + ss.encryptAndHash(payload)
    }

    /** Message 2: e, ee, se, psk. Returns the decrypted payload and the transport cipher states. */
    fun readMessage2(message: ByteArray): Pair<ByteArray, TransportKeys> {
        check(step == 1); step = 2
        if (message.size < 32 + 16) throw NoiseException("message 2 too short")
        val re = message.copyOfRange(0, 32)
        ss.mixHash(re)
        ss.mixKey(re)
        ss.mixKey(X25519.sharedSecret(ephemeralPrivate, re)) // ee
        ss.mixKey(X25519.sharedSecret(localStaticPrivate, re)) // se (initiator static, responder ephemeral)
        ss.mixKeyAndHash(psk)
        val payload = ss.decryptAndHash(message.copyOfRange(32, message.size))
        val (k1, k2) = ss.split()
        handshakeHash = ss.h.copyOf()
        return payload to TransportKeys(send = CipherState(suite, k1), receive = CipherState(suite, k2), handshakeHash = ss.h.copyOf())
    }
}

/**
 * Responder (client) side of `KKpsk2`. Sendspin clients are always the responder, whichever side
 * opened the WebSocket. The PSK is chosen only after [readMessage1]: message 1's payload carries the
 * `psk_id` that selects it, and is readable before any PSK is mixed in.
 */
class KKpsk2Responder(
    private val suite: NoiseSuite,
    private val localStaticPrivate: ByteArray,
    private val remoteStaticPublic: ByteArray,
    prologue: ByteArray,
    private val ephemeralPrivate: ByteArray = X25519.generatePrivateKey(),
) {
    private val ss = SymmetricState(suite, prologue)
    private var re: ByteArray? = null
    private var step = 0

    init {
        ss.mixHash(remoteStaticPublic) // -> s (initiator's static)
        ss.mixHash(X25519.publicKey(localStaticPrivate)) // <- s
    }

    /** Message 1: e, es, ss. Returns the decrypted payload. */
    fun readMessage1(message: ByteArray): ByteArray {
        check(step == 0); step = 1
        if (message.size < 32 + 16) throw NoiseException("message 1 too short")
        val e = message.copyOfRange(0, 32)
        re = e
        ss.mixHash(e)
        ss.mixKey(e)
        ss.mixKey(X25519.sharedSecret(localStaticPrivate, e)) // es (initiator ephemeral, responder static)
        ss.mixKey(X25519.sharedSecret(localStaticPrivate, remoteStaticPublic)) // ss
        return ss.decryptAndHash(message.copyOfRange(32, message.size))
    }

    /** Message 2: e, ee, se, psk + payload. Returns the message and the transport cipher states. */
    fun writeMessage2(payload: ByteArray, psk: ByteArray): Pair<ByteArray, TransportKeys> {
        check(step == 1); step = 2
        require(psk.size == 32)
        val ephemeralPublic = X25519.publicKey(ephemeralPrivate)
        ss.mixHash(ephemeralPublic)
        ss.mixKey(ephemeralPublic)
        ss.mixKey(X25519.sharedSecret(ephemeralPrivate, re!!)) // ee
        ss.mixKey(X25519.sharedSecret(ephemeralPrivate, remoteStaticPublic)) // se
        ss.mixKeyAndHash(psk)
        val message = ephemeralPublic + ss.encryptAndHash(payload)
        val (k1, k2) = ss.split()
        return message to TransportKeys(send = CipherState(suite, k2), receive = CipherState(suite, k1), handshakeHash = ss.h.copyOf())
    }
}

class TransportKeys(val send: CipherState, val receive: CipherState, val handshakeHash: ByteArray)
