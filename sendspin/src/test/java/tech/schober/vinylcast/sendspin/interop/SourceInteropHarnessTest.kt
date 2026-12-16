package tech.schober.vinylcast.sendspin.interop

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import tech.schober.vinylcast.sendspin.source.InMemorySourceStore
import tech.schober.vinylcast.sendspin.source.LiveInput
import tech.schober.vinylcast.sendspin.source.SourceMessages
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * End-to-end interop for the live input: Vinyl Cast's real source classes (LiveInput, SourceSession,
 * Noise responder, FLAC encoder, WebSocket endpoint) used as a source by the reference Sendspin server
 * (aiosendspin, the library Music Assistant runs), in strict mode, over a real WebSocket.
 * Skipped unless `-PinteropPython=<python with aiosendspin[server], av, numpy>` is given.
 */
class SourceInteropHarnessTest {
    private val python = System.getProperty("interop.python").orEmpty()
    private val script = System.getProperty("interop.sourceScript").orEmpty()
    /** "flac" needs PyAV in the interop Python; "pcm" does not. */
    private val codec = System.getProperty("interop.sourceCodec").orEmpty().ifEmpty { "flac" }

    companion object {
        /** Deterministic integer test signal; mirrored in interop_source_server.py. */
        fun sample(i: Long, ch: Int): Int {
            val k = i + ch * 7919L
            val tri = ((k * 37) % 20000 - 10000).toInt()
            val noise = ((((k * 1103515245L + 12345L) and 0x7FFFFFFFL) shr 16) % 201 - 100).toInt()
            return tri + noise
        }
    }

    @Test fun referenceServerUsesLiveInput() {
        assumeTrue("set -PinteropPython to run", python.isNotEmpty())
        val store = InMemorySourceStore()
        val live = LiveInput(store, "Vinyl Cast Interop", SourceMessages.DeviceInfo("JVM", "Test", "1"),
            object : LiveInput.Advertiser {
                override fun advertise(name: String, port: Int) {}
                override fun stopAdvertising() {}
            })
        val port = 18_928
        live.start(48_000, 2, port)

        // Feed the capture in real time, 10 ms buffers like a capture callback.
        val running = AtomicBoolean(true)
        val pump = Thread {
            val t0 = System.nanoTime()
            var k = 0L
            while (running.get()) {
                val due = t0 + (k + 1) * 10_000_000L
                val wait = due - System.nanoTime()
                if (wait > 0) { Thread.sleep(wait / 1_000_000, (wait % 1_000_000).toInt()); continue }
                val bytes = ByteArray(480 * 2 * 2)
                for (f in 0 until 480) for (ch in 0 until 2) {
                    val v = sample(k * 480 + f, ch)
                    val o = (f * 2 + ch) * 2
                    bytes[o] = v.toByte(); bytes[o + 1] = (v shr 8).toByte()
                }
                live.writePcm16(bytes)
                k++
            }
        }.apply { start() }

        val out = File.createTempFile("source-interop", ".json")
        val proc = ProcessBuilder(python, "-I", script, "--port", "$port", "--token", live.pairingToken,
            "--seconds", "2", "--codec", codec, "--report", out.absolutePath)
            .redirectErrorStream(true).start()
        val log = proc.inputStream.bufferedReader().readText()
        assertTrue("server timed out", proc.waitFor(90, TimeUnit.SECONDS))
        running.set(false)
        pump.join()
        live.stop()
        println("=== source interop ===\n$log")

        val r = Json.parseToJsonElement(out.readText()).jsonObject
        assertTrue("run failed: $r", r["ok"]!!.jsonPrimitive.boolean)
        assertTrue("audio must decode bit-exactly: $r", r["bit_exact"]!!.jsonPrimitive.boolean)
        assertTrue(r["timestamps_monotonic"]!!.jsonPrimitive.boolean)
        assertEquals(48_000, r["format"]!!.jsonObject["sample_rate"]!!.jsonPrimitive.int)
        assertEquals("Record player", r["input_name"]!!.jsonPrimitive.content)
        // The record was already playing when the input started: an "absent" baseline comes first,
        // so a server that ignores the first report (Music Assistant) still sees the signal arrive.
        val signals = r["signals"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals("signal reports", listOf("absent", "present"), signals.take(2))
        assertEquals("paired via token", 1, store.records().size)
        assertTrue("paired on the long-term PSK", r["security_after_pairing"]!!.jsonPrimitive.content.contains("LONG_TERM"))
    }
}
