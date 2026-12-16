package tech.schober.vinylcast.sendspin.source

import kotlin.math.abs
import kotlin.math.sqrt

/**
 * Sendspin's clock-synchronization filter (spec section 9.1): a two-dimensional Kalman filter tracking
 * `offset` (server clock minus client clock) and its `drift`, in microseconds. Not thread-safe.
 */
class TimeFilter {
    var offset = 0.0; private set
    var drift = 0.0; private set
    private var pOO = Double.POSITIVE_INFINITY
    private var pOD = 0.0
    private var pDD = 0.0
    var lastUpdate = 0L; private set
    var count = 0; private set
    private var useDrift = false

    /** Offset standard deviation in microseconds. */
    val stdDevMicros: Double get() = sqrt(pOO)

    /**
     * Feeds one `server/time` exchange: [t1] client_transmitted, [t2] server_received,
     * [t3] server_transmitted, [t4] the client's receive time.
     */
    fun update(t1: Long, t2: Long, t3: Long, t4: Long) {
        val m = Measurement.of(t1, t2, t3, t4)
        update(m.measurement, m.maxError, m.timeAdded)
    }

    fun update(measurement: Long, maxError: Long, timeAdded: Long) {
        if (timeAdded <= lastUpdate || maxError <= 0) return
        val dt = (timeAdded - lastUpdate).toDouble()
        lastUpdate = timeAdded
        val r = (MAX_ERROR_SCALE * maxError).let { it * it }
        val meas = measurement.toDouble()

        if (count == 0) {
            offset = meas; pOO = r; drift = 0.0; count = 1
            return
        }
        if (count == 1) {
            drift = (meas - offset) / dt
            pDD = (pOO + r) / (dt * dt)
            offset = meas; pOO = r; count = 2
            return
        }

        val offsetP = offset + drift * dt
        var pOOp = pOO + 2 * pOD * dt + pDD * dt * dt + PROCESS_STD_DEV * PROCESS_STD_DEV * dt
        var pODp = pOD + pDD * dt
        var pDDp = pDD + DRIFT_PROCESS_STD_DEV * DRIFT_PROCESS_STD_DEV * dt

        val y = meas - offsetP
        if (count < MIN_SAMPLES) {
            count++
        } else if (abs(y) > ADAPTIVE_CUTOFF * maxError) {
            val f = FORGET_FACTOR * FORGET_FACTOR
            pOOp *= f; pODp *= f; pDDp *= f
        }

        val s = pOOp + r
        val kO = pOOp / s
        val kD = pODp / s
        offset = offsetP + kO * y
        drift += kD * y
        pOO = pOOp - kO * pOOp
        pOD = pODp - kD * pOOp
        pDD = pDDp - kD * pODp

        useDrift = drift * drift > DRIFT_SIGNIFICANCE_THRESHOLD * DRIFT_SIGNIFICANCE_THRESHOLD * pDD
    }

    private val d: Double get() = if (useDrift) drift else 0.0

    fun computeServerTime(clientMicros: Long): Long =
        clientMicros + roundHalfAway(offset + d * (clientMicros - lastUpdate))

    fun computeClientTime(serverMicros: Long): Long =
        roundHalfAway((serverMicros - offset + d * lastUpdate) / (1 + d))

    /** One `server/time` exchange reduced to what the filter consumes. */
    data class Measurement(val measurement: Long, val maxError: Long, val timeAdded: Long) {
        companion object {
            /** Integer division truncating toward zero, as the spec requires. */
            fun of(t1: Long, t2: Long, t3: Long, t4: Long) = Measurement(
                measurement = ((t2 - t1) + (t3 - t4)) / 2,
                maxError = ((t4 - t1) - (t3 - t2)) / 2,
                timeAdded = t4,
            )
        }
    }

    companion object {
        const val PROCESS_STD_DEV = 0.0
        const val DRIFT_PROCESS_STD_DEV = 1e-11
        const val FORGET_FACTOR = 2.0
        const val ADAPTIVE_CUTOFF = 3.0
        const val MIN_SAMPLES = 100
        const val DRIFT_SIGNIFICANCE_THRESHOLD = 2.0
        const val MAX_ERROR_SCALE = 0.5

        /** Rounds to the nearest integer, halves away from zero. */
        fun roundHalfAway(v: Double): Long = (abs(v) + 0.5).toLong().let { if (v < 0) -it else it }
    }
}
