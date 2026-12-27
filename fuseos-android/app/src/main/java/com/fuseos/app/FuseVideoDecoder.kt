package com.fuseos.app

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicInteger

class FuseVideoDecoder(
    private val onRequestIdr: () -> Unit,
    private val onError: (String) -> Unit = {}
) {
    private val lock = Any()
    private var codec: MediaCodec? = null
    private var currentSurface: Surface? = null
    private var currentMime = "video/avc"
    private var lastFrameId = -1L
    private var awaitingKeyFrame = true
    @Volatile private var lastIdrReqMs = 0L

    private class Reasm(val id: Long, val flags: Int, val total: Int) {
        val parts = arrayOfNulls<ByteArray>(total)
        var got = 0
    }
    private var active: Reasm? = null

    val decodedFrames = AtomicInteger(0)
    val rxPackets = AtomicInteger(0)
    @Volatile var videoWidth = 1280
        private set
    @Volatile var videoHeight = 720
        private set
    @Volatile var lastError = ""
        private set

    private fun reportError(msg: String) {
        lastError = msg
        onError(msg)
    }

    private fun requestIdrThrottled() {
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - lastIdrReqMs >= 1000L) {
            lastIdrReqMs = now
            onRequestIdr()
        }
    }

    fun attachSurface(surface: Surface) {
        synchronized(lock) {
            currentSurface = surface
            initCodecLocked(currentMime, videoWidth, videoHeight, surface)
        }
        requestIdrThrottled()
    }

    fun detachSurface() {
        synchronized(lock) { releaseLocked(); currentSurface = null }
    }

    private fun initCodecLocked(mime: String, w: Int, h: Int, surface: Surface) {
        releaseLocked()
        awaitingKeyFrame = true
        val lowLatencyOk = runCatching {
            val fmt = MediaFormat.createVideoFormat(mime, w, h).apply {
                setInteger(MediaFormat.KEY_PRIORITY, 0)
                setInteger(MediaFormat.KEY_OPERATING_RATE, 60)
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 2 * 1024 * 1024)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                }
            }
            val dec = MediaCodec.createDecoderByType(mime)
            dec.configure(fmt, surface, null, 0)
            dec.start()
            codec = dec
            currentMime = mime
            lastError = ""
        }.isSuccess

        if (!lowLatencyOk) {
            runCatching {
                val fmt = MediaFormat.createVideoFormat(mime, w, h).apply {
                    setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 2 * 1024 * 1024)
                }
                val dec = MediaCodec.createDecoderByType(mime)
                dec.configure(fmt, surface, null, 0)
                dec.start()
                codec = dec
                currentMime = mime
                lastError = ""
            }.onFailure { err ->
                reportError("MediaCodec init failed: ${err.message}")
            }
        }
    }

    /** Direct TCP video path: 1 complete Access Unit (SPS+PPS+IDR or P-frame), zero packet reassembly. */
    fun feedFullAccessUnit(flags: Int, annexB: ByteArray) {
        if (annexB.isEmpty()) return
        rxPackets.incrementAndGet()
        decodeAccessUnit(flags, annexB)
    }

    /** Legacy UDP video path. */
    fun feedLane2Packet(p: ByteArray) {
        if (p.size < 11) return
        rxPackets.incrementAndGet()
        val bb = ByteBuffer.wrap(p).order(ByteOrder.BIG_ENDIAN)
        val fid = bb.int.toLong() and 0xFFFFFFFFL
        val flags = bb.get().toInt() and 0xFF
        val idx = bb.short.toInt() and 0xFFFF
        val total = bb.short.toInt() and 0xFFFF
        bb.short
        if (total == 0 || idx >= total) return
        val body = p.copyOfRange(11, p.size)

        val complete: Pair<Int, ByteArray>? = synchronized(lock) {
            if (lastFrameId >= 0 && fid <= lastFrameId) return@synchronized null
            var cur = active
            if (cur == null || fid > cur.id) {
                if (cur != null && cur.got < cur.total) requestIdrThrottled()
                cur = Reasm(fid, flags, total)
                active = cur
            } else if (fid < cur.id) return@synchronized null
            if (cur.parts[idx] == null) { cur.parts[idx] = body; cur.got++ }
            if (cur.got >= cur.total) {
                val merged = ByteArray(cur.parts.sumOf { it?.size ?: 0 })
                var pos = 0
                for (part in cur.parts) if (part != null) { System.arraycopy(part, 0, merged, pos, part.size); pos += part.size }
                active = null
                if (lastFrameId >= 0 && fid > lastFrameId + 1 && (cur.flags and 0x05) == 0) requestIdrThrottled()
                lastFrameId = fid
                cur.flags to merged
            } else null
        }
        if (complete != null) decodeAccessUnit(complete.first, complete.second)
    }

    private fun decodeAccessUnit(flags: Int, annexB: ByteArray) {
        val mime = if ((flags and 0x02) != 0) "video/hevc" else "video/avc"
        val isConfig = (flags and 0x04) != 0
        val isKey = (flags and 0x01) != 0
        synchronized(lock) {
            val surface = currentSurface ?: run {
                reportError("Video surface not attached")
                return
            }
            if (codec == null || mime != currentMime) initCodecLocked(mime, videoWidth, videoHeight, surface)
            val dec = codec ?: return
            if (awaitingKeyFrame) {
                if (!isKey) {
                    requestIdrThrottled()
                    return
                }
                awaitingKeyFrame = false
            }
            runCatching {
                val inIdx = dec.dequeueInputBuffer(15_000L)
                if (inIdx >= 0) {
                    val buf = dec.getInputBuffer(inIdx) ?: return@runCatching
                    if (annexB.size > buf.capacity()) {
                        reportError("AU too big (${annexB.size} > ${buf.capacity()})")
                        requestIdrThrottled()
                        return@runCatching
                    }
                    buf.clear()
                    buf.put(annexB)
                    var cFlags = 0
                    if (isConfig && !isKey) cFlags = cFlags or MediaCodec.BUFFER_FLAG_CODEC_CONFIG
                    if (isKey) cFlags = cFlags or MediaCodec.BUFFER_FLAG_KEY_FRAME
                    dec.queueInputBuffer(inIdx, 0, annexB.size, System.nanoTime() / 1_000L, cFlags)
                }
                val info = MediaCodec.BufferInfo()
                while (true) {
                    val outIdx = dec.dequeueOutputBuffer(info, 0L)
                    when {
                        outIdx >= 0 -> { dec.releaseOutputBuffer(outIdx, true); decodedFrames.incrementAndGet() }
                        outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                            val f = dec.outputFormat
                            if (f.containsKey(MediaFormat.KEY_WIDTH)) videoWidth = f.getInteger(MediaFormat.KEY_WIDTH)
                            if (f.containsKey(MediaFormat.KEY_HEIGHT)) videoHeight = f.getInteger(MediaFormat.KEY_HEIGHT)
                        }
                        else -> break
                    }
                }
            }.onFailure { err ->
                reportError("Decode err: ${err.message}")
                awaitingKeyFrame = true
                requestIdrThrottled()
            }
        }
    }

    private fun releaseLocked() {
        runCatching { codec?.stop() }
        runCatching { codec?.release() }
        codec = null; active = null; lastFrameId = -1L; awaitingKeyFrame = true
    }

    fun dispose() = detachSurface()
}
