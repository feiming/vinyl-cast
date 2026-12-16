package tech.schober.vinylcast.sendspin.source

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import tech.schober.vinylcast.sendspin.crypto.KKpsk2Initiator
import tech.schober.vinylcast.sendspin.crypto.KKpsk2Responder
import tech.schober.vinylcast.sendspin.crypto.NoiseException
import tech.schober.vinylcast.sendspin.crypto.NoiseSuite
import tech.schober.vinylcast.sendspin.crypto.X25519
import kotlin.math.abs

class TimeFilterAndNoiseTest {

    @Test fun responderCompletesHandshakeWithInitiator() {
        for (suite in NoiseSuite.entries) {
            val server = X25519.generatePrivateKey()
            val client = X25519.generatePrivateKey()
            val prologue = "prologue".toByteArray()
            val psk = SourceStore.randomKey()
            val init = KKpsk2Initiator(suite, server, X25519.publicKey(client), prologue, psk)
            val resp = KKpsk2Responder(suite, client, X25519.publicKey(server), prologue)

            val payload1 = resp.readMessage1(init.writeMessage1("""{"psk_id":"x"}""".toByteArray()))
            assertEquals("""{"psk_id":"x"}""", String(payload1))
            val (msg2, clientKeys) = resp.writeMessage2("{}".toByteArray(), psk)
            val (payload2, serverKeys) = init.readMessage2(msg2)
            assertEquals("{}", String(payload2))
            assertArrayEquals(serverKeys.handshakeHash, clientKeys.handshakeHash)

            val toClient = serverKeys.send.encrypt(ByteArray(0), "hello client".toByteArray())
            assertEquals("hello client", String(clientKeys.receive.decrypt(ByteArray(0), toClient)))
            val toServer = clientKeys.send.encrypt(ByteArray(0), "hello server".toByteArray())
            assertEquals("hello server", String(serverKeys.receive.decrypt(ByteArray(0), toServer)))
        }
    }

    @Test fun responderWithWrongPskIsRejected() {
        val server = X25519.generatePrivateKey()
        val client = X25519.generatePrivateKey()
        val init = KKpsk2Initiator(NoiseSuite.AESGCM, server, X25519.publicKey(client), ByteArray(0), SourceStore.randomKey())
        val resp = KKpsk2Responder(NoiseSuite.AESGCM, client, X25519.publicKey(server), ByteArray(0))
        resp.readMessage1(init.writeMessage1("{}".toByteArray()))
        val (msg2, _) = resp.writeMessage2("{}".toByteArray(), SourceStore.randomKey())
        try {
            init.readMessage2(msg2)
            fail("expected NoiseException")
        } catch (_: NoiseException) {
        }
    }

    @Test fun timeFilterTracksOffsetAndDrift() {
        val f = TimeFilter()
        val offset = 5_000_000L
        val driftPpm = 50.0
        var client = 1_000_000L
        val rtt = 2_000L
        repeat(300) { i ->
            val t1 = client
            val serverAtT1 = (t1 + offset + t1 * driftPpm / 1e6).toLong()
            val t2 = serverAtT1 + rtt / 2
            val t3 = t2 + 100
            val t4 = t1 + rtt + 100 + (if (i % 7 == 0) 3_000 else 0) // occasional delayed reply
            f.update(t1, t2, t3, t4)
            client += 1_000_000
        }
        val at = client
        val expected = at + offset + (at * driftPpm / 1e6).toLong()
        assertTrue("server time off by ${f.computeServerTime(at) - expected} µs", abs(f.computeServerTime(at) - expected) < 1_000)
        assertTrue(abs(f.computeClientTime(f.computeServerTime(at)) - at) <= 1)
    }

    @Test fun firstMeasurementSetsOffset() {
        val f = TimeFilter()
        f.update(t1 = 100, t2 = 1_100, t3 = 1_110, t4 = 130)
        assertEquals(1, f.count)
        // measurement = ((1100-100) + (1110-130)) / 2 = 990
        assertEquals(990.0, f.offset, 0.0)
        assertEquals(1_990L, f.computeServerTime(1_000))
    }

    @Test fun roundsHalvesAwayFromZero() {
        assertEquals(3L, TimeFilter.roundHalfAway(2.5))
        assertEquals(-3L, TimeFilter.roundHalfAway(-2.5))
        assertEquals(2L, TimeFilter.roundHalfAway(2.4))
    }
}
