package com.fuseos.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.view.Surface
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.fuseos.app.FuseCrypto.toHex
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPair
import java.util.ArrayDeque
import java.util.BitSet
import java.util.concurrent.ConcurrentHashMap

data class FuseTelemetry(
    val fps: Int = 0,
    val queuingDelayMs: Double = 0.0,
    val cwndKb: Int = 0,
    val lossPct: Double = 0.0,
    val fecParity: Int = 1,
    val fecRecovered: Long = 0L,
    val deltaSavedBytes: Long = 0L,
    val activePath: String = "Off",
    val ptaBlePaused: Boolean = false
)

data class FuseUiState(
    val serviceRunning: Boolean = false,
    val linkMode: String = "Off",
    val statusText: String = "Tap FuseOS in Control Center or Start below",
    val bleLive: Boolean = false,
    val wfdLive: Boolean = false,
    val pairedName: String = "",
    val pendingPairName: String = "",
    val pendingPairSas: String = "",
    val lastClip: String = "",
    val lastTransfer: String = "",
    val streaming: Boolean = false,
    val videoAspect: Float = 16f / 9f,
    val localCursorX: Float = -1f,
    val localCursorY: Float = -1f,
    val telemetry: FuseTelemetry = FuseTelemetry()
)

object FuseRuntime {
    val _state = MutableStateFlow(FuseUiState())
    val state: StateFlow<FuseUiState> = _state.asStateFlow()
    @Volatile var serviceRef: FuseCoreService? = null
}

class FuseCoreService : Service() {
    companion object {
        const val CHANNEL_ID = "fuseos_pure_radio"
        const val NOTIF_ID = 7703
        const val ACTION_START = "com.fuseos.app.START_CORE"
        const val ACTION_STOP = "com.fuseos.app.STOP_CORE"
        private const val BULK_FRAG_MAX = 1300
        private const val BULK_FEC_BATCH = 24

        fun start(context: Context) {
            val i = Intent(context, FuseCoreService::class.java).setAction(ACTION_START)
            runCatching { ContextCompat.startForegroundService(context, i) }
        }

        fun stop(context: Context) {
            runCatching { context.startService(Intent(context, FuseCoreService::class.java).setAction(ACTION_STOP)) }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val prefs by lazy { getSharedPreferences("fuseos_v3_prefs", Context.MODE_PRIVATE) }
    private val clipboard by lazy { getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager }
    private val tmpDir by lazy { File(cacheDir, "fuseos_v3_tmp").apply { mkdirs() } }
    private val deviceName = Build.MODEL?.take(32) ?: "Android"

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    private var psk: ByteArray? = null
    private var pairedName = ""
    private var pairKp: KeyPair? = null
    private var pairPub = ""
    private var pairShared: ByteArray? = null
    private var pairRemotePub = ""
    private var pairRemoteName = ""
    private var localUserApproved = false
    private var remoteConfirmed = false

    private var sesKey: ByteArray? = null
    private var cid: ByteArray? = null
    private var bleCrypto: TransportCryptoState? = null
    private var udpCrypto: TransportCryptoState? = null
    private var tcpDataCrypto: TransportCryptoState? = null
    private var tcpVideoCrypto: TransportCryptoState? = null
    @Volatile private var wfdActive = false
    @Volatile private var activeWfdPeer: InetSocketAddress? = null
    @Volatile private var authenticated = false

    private var lastNormX = 0.5f
    private var lastNormY = 0.5f
    private val ledbat = FuseLedbat(
        targetDelayMs = 35.0,
        gain = 2.0,
        minCwnd = (16 * FuseProtocol.UDP_MTU_PAYLOAD).toDouble()
    )
    private var fecBlockSeq = 0L
    private var lastFrameCount = 0

    private val qLock = Any()
    private val qReflex = ArrayDeque<ByteArray>()
    private val qCtrl = ArrayDeque<ByteArray>()
    private val qBulk = ArrayDeque<ByteArray>()
    private val qSignal = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.CONFLATED)

    private class ChunkAssembly(val buf: ByteArray, val fragCount: Int) {
        val frags = BitSet(fragCount)
        var gotFrags = 0
    }

    private data class IncomingDeltaFile(
        val id: String, val name: String, val root: ByteArray,
        val leaves: List<ByteArray>, val offsets: LongArray, val lengths: IntArray,
        val received: BitSet, val file: File,
        val assembling: ConcurrentHashMap<Int, ChunkAssembly> = ConcurrentHashMap(),
        var raf: RandomAccessFile? = null,
        var chunksSinceBits: Int = 0,
        var lastBitsMs: Long = System.currentTimeMillis(),
        val startMs: Long = System.currentTimeMillis(),
        val totalBytes: Long = lengths.sumOf { it.toLong() }
    )
    private val incomingFiles = ConcurrentHashMap<String, IncomingDeltaFile>()

    private data class PendingSendOffer(
        val id: String, val idBytes: ByteArray, val txFile: File,
        val offsets: LongArray, val lengths: IntArray
    )
    private val pendingOffers = ConcurrentHashMap<String, PendingSendOffer>()

    private val videoDecoder = FuseVideoDecoder(
        onRequestIdr = { enqueueCtrl(JSONObject().put("kind", "media:idr")) },
        onError = { err -> FuseRuntime._state.update { it.copy(statusText = err) } }
    )
    private lateinit var bleServer: FuseBleServer
    private lateinit var wfdEngine: FuseWfdEngine
    private lateinit var udpTransport: FuseUdpTransport
    private lateinit var tcpDataServer: FuseTcpServer
    private lateinit var tcpVideoServer: FuseTcpServer

    private var beaconJob: Job? = null
    private var schedulerJob: Job? = null
    private var telemetryJob: Job? = null
    private var wfdPathJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        FuseRuntime.serviceRef = this
        psk = prefs.getString("psk", null)?.let { runCatching { FuseCrypto.b64uDec(it) }.getOrNull() }
        pairedName = prefs.getString("remote_name", "") ?: ""

        udpTransport = FuseUdpTransport(
            scope = scope,
            getCrypto = { udpCrypto },
            onOpenedFrame = { frame, sender -> handleUdpFrame(frame, sender) },
            onPathValidated = { addr -> onWfdPathLive(addr) }
        ).also {
            it.onRecoveredPayload = { inner ->
                if (inner.isNotEmpty()) handleLane(inner[0].toInt() and 0xFF, inner.copyOfRange(1, inner.size))
            }
        }
        tcpDataServer = FuseTcpServer(
            scope = scope,
            name = "data",
            getCrypto = { tcpDataCrypto },
            onOpenedFrame = { frame, _ -> handleTcpDataFrame(frame) },
            onAuthenticated = { remote ->
                onWfdPathLive(remote)
                FuseRuntime._state.update {
                    it.copy(statusText = "WFD TCP Data+Video ready (${remote.address.hostAddress})")
                }
            }
        )
        tcpVideoServer = FuseTcpServer(
            scope = scope,
            name = "video",
            getCrypto = { tcpVideoCrypto },
            onOpenedFrame = { frame, _ ->
                if (frame.lane == FuseProtocol.LANE_MEDIA_TCP && frame.payload.size > 1) {
                    val flags = frame.payload[0].toInt() and 0xFF
                    videoDecoder.feedFullAccessUnit(flags, frame.payload.copyOfRange(1, frame.payload.size))
                }
            }
        )
        wfdEngine = FuseWfdEngine(this, scope).also { it.warmUp() }
        bleServer = FuseBleServer(
            context = this,
            onMessage = { kind, body -> handleBleMessage(kind, body) },
            onConnectionState = { connected ->
                if (!connected) {
                    authenticated = false
                    bleCrypto = null
                    if (!wfdActive) {
                        val tag = psk?.let { FuseCrypto.bleEpochTag(it) } ?: FuseProtocol.UNPAIRED_TAG
                        bleServer.resumeAdvertising(tag)
                    }
                    FuseRuntime._state.update {
                        it.copy(
                            bleLive = false,
                            linkMode = if (wfdActive) "WFD TCP" else "Beacon",
                            statusText = if (wfdActive) "WFD live (BLE asleep)" else "Advertising invisible BLE…"
                        )
                    }
                } else {
                    FuseRuntime._state.update {
                        it.copy(bleLive = true, linkMode = "BLE Whisper", statusText = "BLE connected · authenticating…")
                    }
                }
            },
            onError = { err -> FuseRuntime._state.update { it.copy(statusText = err) } }
        )
        FuseRuntime._state.update { it.copy(pairedName = pairedName, serviceRunning = true) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            prefs.edit().putBoolean("tile_active", false).apply()
            shutdownRadios()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        prefs.edit().putBoolean("tile_active", true).apply()
        startFgNotification("Pure BLE + direct TCP/UDP WFD ready")
        acquireLocks()
        startRadios()
        return START_STICKY
    }

    private fun startFgNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "FuseOS Radio", NotificationManager.IMPORTANCE_LOW).apply { setShowBadge(false) }
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("FuseOS Pure Radio")
            .setContentText(text)
            .setOngoing(true).setSilent(true).build()
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0
        ServiceCompat.startForeground(this, NOTIF_ID, notif, fgsType)
    }

    private fun acquireLocks() {
        if (wakeLock?.isHeld != true) {
            wakeLock = (getSystemService(Context.POWER_SERVICE) as PowerManager)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "fuseos:core").apply { acquire(4L * 3600L * 1000L) }
        }
        if (wifiLock?.isHeld != true) {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            else @Suppress("DEPRECATION") WifiManager.WIFI_MODE_FULL_HIGH_PERF
            wifiLock = wm.createWifiLock(mode, "fuseos:wfd_ll").apply { setReferenceCounted(false); acquire() }
        }
    }

    private fun startRadios() {
        val tag = psk?.let { FuseCrypto.bleEpochTag(it) } ?: FuseProtocol.UNPAIRED_TAG
        bleServer.start(tag)
        udpTransport.start(FuseProtocol.UDP_DATA_PORT)
        tcpDataServer.start(FuseProtocol.TCP_DATA_PORT)
        tcpVideoServer.start(FuseProtocol.TCP_VIDEO_PORT)
        schedulerJob?.cancel(); schedulerJob = scope.launch { runScheduler() }
        telemetryJob?.cancel(); telemetryJob = scope.launch { runTelemetryLoop() }
        beaconJob?.cancel(); beaconJob = scope.launch {
            while (true) {
                delay(45_000L)
                val cur = psk ?: continue
                if (!authenticated && !wfdActive) {
                    bleServer.updateBeaconTag(FuseCrypto.bleEpochTag(cur))
                }
            }
        }
        FuseRuntime._state.update {
            it.copy(
                serviceRunning = true,
                linkMode = if (psk != null) "Beacon" else "Pair Ready",
                statusText = if (psk != null) "Invisible BLE beacon active for $pairedName" else "Waiting invisibly for Windows PC…"
            )
        }
    }

    private fun onWfdPathLive(addr: InetSocketAddress) {
        if (wfdActive && activeWfdPeer?.address == addr.address) return
        wfdActive = true
        activeWfdPeer = addr
        wfdPathJob?.cancel()
        wfdPathJob = null
        bleServer.pauseAdvertisingForPta()
        qSignal.trySend(Unit)
        startFgNotification("Direct WFD TCP+UDP live (${addr.address.hostAddress})")
        FuseRuntime._state.update {
            it.copy(
                wfdLive = true,
                linkMode = "WFD TCP",
                statusText = "Direct WFD TCP+UDP live (normal Wi-Fi untouched)",
                telemetry = it.telemetry.copy(activePath = "WFD ${addr.address.hostAddress}", ptaBlePaused = true)
            )
        }
    }

    private fun handleBleMessage(kind: Byte, body: ByteArray) {
        if (kind == FuseProtocol.BLE_KIND_HANDSHAKE) {
            val obj = runCatching { JSONObject(String(body, Charsets.UTF_8)) }.getOrNull() ?: return
            handleHandshake(obj)
        } else if (kind == FuseProtocol.BLE_KIND_FRAME) {
            val opened = bleCrypto?.open(body) ?: return
            handleLane(opened.lane, opened.payload)
        }
    }

    private fun handleHandshake(obj: JSONObject) {
        when (obj.optString("kind")) {
            "pair:init" -> {
                val remPub = obj.optString("pub")
                val remName = obj.optString("name", "Windows PC")
                val (kp, myPub) = FuseCrypto.genP256()
                val shared = runCatching { FuseCrypto.ecdhSharedX32(kp.private, remPub) }.getOrNull() ?: return
                pairKp = kp; pairPub = myPub; pairShared = shared; pairRemotePub = remPub; pairRemoteName = remName
                localUserApproved = false; remoteConfirmed = false
                val sas = FuseCrypto.computeSas6Digit(myPub, remPub)
                FuseRuntime._state.update { it.copy(pendingPairName = remName, pendingPairSas = sas, statusText = "Confirm 6-digit code matches PC") }
                scope.launch {
                    val ack = JSONObject().put("kind", "pair:ack").put("pub", myPub).put("name", deviceName)
                    bleServer.sendPayload(FuseProtocol.BLE_KIND_HANDSHAKE, ack.toString().toByteArray(Charsets.UTF_8))
                }
            }
            "pair:confirm" -> {
                remoteConfirmed = true
                pairRemoteName = obj.optString("name", pairRemoteName)
                maybeFinalizePair()
            }
            "auth:init" -> {
                val curPsk = psk ?: return
                val wPub = obj.optString("pub")
                val wNonceB64 = obj.optString("nonce")
                val cidHex = obj.optString("cid")
                if (cidHex.length != 16) return
                val wTag = runCatching { FuseCrypto.b64uDec(obj.optString("tag")) }.getOrNull() ?: return
                val exp = FuseCrypto.hmacSha256(curPsk, "ai|$wPub|$wNonceB64|$cidHex".toByteArray(Charsets.UTF_8))
                if (!FuseCrypto.constantTimeEq(exp, wTag)) return

                val wNonce = runCatching { FuseCrypto.b64uDec(wNonceB64) }.getOrNull() ?: return
                val cidBytes = runCatching { FuseCrypto.hexToBytes(cidHex) }.getOrNull() ?: return
                if (cidBytes.size != 8) return
                val (aKp, aPub) = FuseCrypto.genP256()
                val aNonce = FuseCrypto.randBytes(16)
                val aNonceB64 = FuseCrypto.b64uEnc(aNonce)
                val sharedX = runCatching { FuseCrypto.ecdhSharedX32(aKp.private, wPub) }.getOrNull() ?: return
                val sk = FuseCrypto.deriveSessionKey(sharedX, curPsk, wNonce, aNonce, cidBytes)

                sesKey = sk; cid = cidBytes
                bleCrypto = TransportCryptoState(sk, cidBytes, FuseProtocol.TRANSPORT_BLE)
                udpCrypto = TransportCryptoState(sk, cidBytes, FuseProtocol.TRANSPORT_UDP_WFD)
                tcpDataCrypto = TransportCryptoState(sk, cidBytes, FuseProtocol.TRANSPORT_TCP_DATA)
                tcpVideoCrypto = TransportCryptoState(sk, cidBytes, FuseProtocol.TRANSPORT_TCP_VIDEO)
                authenticated = true
                qSignal.trySend(Unit)

                val aTag = FuseCrypto.hmacSha256(curPsk, "aa|$aPub|$aNonceB64|$wNonceB64|$cidHex".toByteArray(Charsets.UTF_8))
                FuseRuntime._state.update { it.copy(bleLive = true, linkMode = "BLE Whisper", statusText = "Auto-fused with $pairedName (v4 Forward Secret)") }
                scope.launch {
                    val ack = JSONObject()
                        .put("kind", "auth:ack")
                        .put("pub", aPub)
                        .put("nonce", aNonceB64)
                        .put("udpPort", udpTransport.boundPort)
                        .put("tcpDataPort", tcpDataServer.boundPort)
                        .put("tcpVideoPort", tcpVideoServer.boundPort)
                        .put("tag", FuseCrypto.b64uEnc(aTag))
                    bleServer.sendPayload(FuseProtocol.BLE_KIND_HANDSHAKE, ack.toString().toByteArray(Charsets.UTF_8))
                }
            }
        }
    }

    fun approvePair() {
        localUserApproved = true
        FuseRuntime._state.update { it.copy(statusText = "Approved! Type 'yes' on PC to finish.") }
        scope.launch {
            val msg = JSONObject().put("kind", "pair:approved").put("name", deviceName)
            bleServer.sendPayload(FuseProtocol.BLE_KIND_HANDSHAKE, msg.toString().toByteArray(Charsets.UTF_8))
        }
        maybeFinalizePair()
    }

    private fun maybeFinalizePair() {
        if (!localUserApproved || !remoteConfirmed) return
        val shared = pairShared ?: return
        val derived = FuseCrypto.derivePsk(shared, pairPub, pairRemotePub)
        psk = derived; pairedName = pairRemoteName
        prefs.edit().putString("psk", FuseCrypto.b64uEnc(derived)).putString("remote_name", pairRemoteName).apply()
        pairShared = null; localUserApproved = false; remoteConfirmed = false
        bleServer.updateBeaconTag(FuseCrypto.bleEpochTag(derived))
        FuseRuntime._state.update { it.copy(pendingPairName = "", pendingPairSas = "", pairedName = pairedName, statusText = "Mutually paired with $pairedName!") }
    }

    fun unpair() {
        prefs.edit().remove("psk").remove("remote_name").apply()
        psk = null; pairedName = ""; authenticated = false
        sesKey = null; cid = null; bleCrypto = null; udpCrypto = null
        tcpDataCrypto = null; tcpVideoCrypto = null
        closeWfd()
        bleServer.resumeAdvertising(FuseProtocol.UNPAIRED_TAG)
        FuseRuntime._state.update { it.copy(pairedName = "", pendingPairName = "", pendingPairSas = "", linkMode = "Pair Ready", statusText = "Unpaired.") }
    }

    private fun handleTcpDataFrame(frame: OpenedFrame) {
        when (frame.lane) {
            FuseProtocol.LANE_CTRL -> runCatching { JSONObject(String(frame.payload, Charsets.UTF_8)) }.getOrNull()?.let { handleCtrl(it) }
            FuseProtocol.LANE_BULK_TCP -> handleTcpBulkChunk(frame.payload)
            else -> handleLane(frame.lane, frame.payload)
        }
    }

    private fun handleUdpFrame(frame: OpenedFrame, sender: InetSocketAddress) {
        val localRxMs = FuseCrypto.monotonicMs32()
        if (frame.lane == FuseProtocol.LANE_ACK && frame.payload.size == 12) {
            val bb = ByteBuffer.wrap(frame.payload).order(ByteOrder.BIG_ENDIAN)
            val echoTxMs = bb.int; val remoteRxMs = bb.int; val ackedBytes = bb.int
            ledbat.onAck(ackedBytes, remoteRxMs, echoTxMs)
            ledbat.onRttSample((localRxMs - echoTxMs).coerceAtLeast(1).toDouble())
            return
        }
        if (frame.lane == FuseProtocol.LANE_MEDIA || frame.lane == FuseProtocol.LANE_BULK) {
            udpTransport.fecReceiver.feed(frame.payload)
            return
        }
        handleLane(frame.lane, frame.payload)
    }

    private fun handleLane(lane: Int, payload: ByteArray) {
        when (lane) {
            FuseProtocol.LANE_CTRL -> runCatching { JSONObject(String(payload, Charsets.UTF_8)) }.getOrNull()?.let { handleCtrl(it) }
            FuseProtocol.LANE_MEDIA -> videoDecoder.feedLane2Packet(payload)
            FuseProtocol.LANE_BULK -> handleBulkChunk(payload)
            FuseProtocol.LANE_BULK_TCP -> handleTcpBulkChunk(payload)
        }
    }

    private fun handleCtrl(obj: JSONObject) {
        when (obj.optString("kind")) {
            "tcp:hello" -> Unit
            "clip" -> {
                val text = obj.optString("text", "")
                if (text.isNotEmpty()) {
                    mainHandler.post {
                        runCatching { clipboard.setPrimaryClip(ClipData.newPlainText("FuseOS", text)) }
                    }
                    FuseRuntime._state.update { it.copy(lastClip = text) }
                }
            }
            "wfd:connect_to_win" -> {
                val ssid = obj.optString("ssid")
                val pass = obj.optString("pass")
                val rawPort = obj.optInt("udpPort", FuseProtocol.UDP_DATA_PORT)
                val remoteUdpPort = if (rawPort in 1..65535) rawPort else FuseProtocol.UDP_DATA_PORT
                if (ssid.isBlank() || pass.length < 8) {
                    enqueueCtrl(JSONObject().put("kind", "wfd:client_failed").put("reason", "Invalid SSID/passphrase"))
                    return
                }
                FuseRuntime._state.update { it.copy(statusText = "Joining PC WFD GO '$ssid'…") }
                wfdEngine.connectToGroup(
                    ssid = ssid,
                    passphrase = pass,
                    onReady = { ownerIp, localIp ->
                        FuseRuntime._state.update { it.copy(statusText = "Joined PC WFD ($ownerIp) · validating UDP…") }
                        enqueueCtrl(
                            JSONObject()
                                .put("kind", "wfd:client_joined")
                                .put("ownerIp", ownerIp)
                                .put("ip", localIp)
                                .put("udpPort", udpTransport.boundPort)
                                .put("tcpDataPort", tcpDataServer.boundPort)
                                .put("tcpVideoPort", tcpVideoServer.boundPort)
                        )
                        wfdPathJob?.cancel()
                        wfdPathJob = scope.launch {
                            val target = InetSocketAddress(ownerIp, remoteUdpPort)
                            repeat(30) {
                                if (wfdActive) return@launch
                                udpTransport.sendPathChallenge(target)
                                delay(250L)
                            }
                        }
                    },
                    onError = { err ->
                        FuseRuntime._state.update { it.copy(statusText = err) }
                        enqueueCtrl(JSONObject().put("kind", "wfd:client_failed").put("reason", err))
                    }
                )
            }
            "wfd:req" -> {
                val prefer2g = obj.optBoolean("prefer2g", true)
                val rawFreq = obj.optInt("freqMhz", 0)
                val cidHex = cid?.toHex().orEmpty()
                FuseRuntime._state.update {
                    it.copy(statusText = "Raising hidden WFD GO (${if (prefer2g) "2.4 GHz" else "${rawFreq} MHz"})…")
                }
                wfdEngine.startGroupOwner(
                    prefer2g = prefer2g,
                    preferredFreqMhz = if (rawFreq in 2412..5825) rawFreq else null,
                    cidHex = cidHex,
                    onReady = { grp ->
                        FuseRuntime._state.update {
                            it.copy(statusText = "Hidden WFD GO '${grp.p2pDeviceName}' ready (${grp.freqMhz} MHz) · awaiting PC…")
                        }
                        enqueueCtrl(
                            JSONObject()
                                .put("kind", "wfd:ready")
                                .put("name", grp.ssid)
                                .put("mac", grp.ownerMac)
                                .put("p2pName", grp.p2pDeviceName)
                                .put("p2pMac", grp.p2pDeviceMac)
                                .put("ip", grp.ownerIp)
                                .put("pass", grp.passphrase)
                                .put("freqMhz", grp.freqMhz)
                                .put("udpPort", udpTransport.boundPort)
                                .put("tcpDataPort", tcpDataServer.boundPort)
                                .put("tcpVideoPort", tcpVideoServer.boundPort)
                        )
                    },
                    onError = { err ->
                        FuseRuntime._state.update { it.copy(statusText = err) }
                        enqueueCtrl(JSONObject().put("kind", "wfd:go_failed").put("reason", err))
                    }
                )
            }
            "wfd:stop" -> closeWfd()
            "file:manifest" -> runCatching { handleFileManifest(obj) }
            "file:need" -> {
                val id = obj.optString("id")
                val arr = obj.optJSONArray("indices") ?: return
                val list = List(arr.length()) { arr.getInt(it) }
                enqueueBulkChunks(id, list)
            }
            "file:nack" -> {
                val id = obj.optString("id")
                val idx = obj.optInt("idx", -1)
                if (idx >= 0) enqueueBulkChunks(id, listOf(idx))
            }
            "file:verified" -> {
                val id = obj.optString("id")
                pendingOffers.remove(id)?.txFile?.delete()
                val ok = obj.optBoolean("verified")
                val dt = obj.optDouble("mbps", 0.0)
                val suffix = if (dt > 0.0) " (${"%.2f".format(dt)} MB/s)" else ""
                FuseRuntime._state.update { it.copy(lastTransfer = if (ok) "Merkle verified & delivered$suffix" else "Leaf mismatch") }
            }
        }
    }

    private fun saveBitsLocked(rec: IncomingDeltaFile) {
        val key = rec.root.toHex().take(24)
        runCatching { File(tmpDir, "$key.bits").writeBytes(rec.received.toByteArray()) }
        rec.chunksSinceBits = 0
        rec.lastBitsMs = System.currentTimeMillis()
    }

    private fun closeIncomingFiles() {
        incomingFiles.values.forEach { rec ->
            synchronized(rec) {
                saveBitsLocked(rec)
                runCatching { rec.raf?.close() }
                rec.raf = null
            }
        }
        incomingFiles.clear()
    }

    private fun handleFileManifest(obj: JSONObject) {
        val id = obj.optString("id")
        if (id.isBlank()) return
        val name = FuseProtocol.sanitizeName(obj.optString("name", "file.bin"))
        val rootHex = obj.optString("root")
        if (rootHex.length < 24 || rootHex.length % 2 != 0) return
        val root = FuseCrypto.hexToBytes(rootHex)
        val leavesArr = obj.getJSONArray("leaves")
        val offsetsArr = obj.getJSONArray("offsets")
        val lengthsArr = obj.getJSONArray("lengths")
        val n = leavesArr.length()
        if (n == 0 || offsetsArr.length() != n || lengthsArr.length() != n) return
        val leaves = List(n) { FuseCrypto.hexToBytes(leavesArr.getString(it)) }
        val offsets = LongArray(n) { offsetsArr.getLong(it) }
        val lengths = IntArray(n) { lengthsArr.getInt(it) }

        val key = rootHex.take(24)
        val partFile = File(tmpDir, "$key.part")
        val bitFile = File(tmpDir, "$key.bits")
        val received = if (bitFile.exists()) BitSet.valueOf(bitFile.readBytes()) else BitSet(n)
        val missing = JSONArray()
        var savedBytes = 0L
        for (i in 0 until n) if (received.get(i)) savedBytes += lengths[i] else missing.put(i)
        val rec = IncomingDeltaFile(id, name, root, leaves, offsets, lengths, received, partFile)
        if (missing.length() == 0 && partFile.exists()) {
            scope.launch {
                val exported = exportAtomically(rec)
                bitFile.delete()
                enqueueCtrl(JSONObject().put("kind", "file:verified").put("id", id).put("verified", exported))
                FuseRuntime._state.update { it.copy(lastTransfer = if (exported) "Saved ${rec.name} (cached)" else "Export failed") }
            }
            return
        }
        incomingFiles.remove(id)?.let { old ->
            synchronized(old) { runCatching { old.raf?.close() }; old.raf = null }
        }
        rec.raf = runCatching { RandomAccessFile(partFile, "rw") }.getOrNull()
        incomingFiles[id] = rec
        FuseRuntime._state.update {
            it.copy(
                lastTransfer = "FastCDC delta: ${missing.length()}/$n missing",
                telemetry = it.telemetry.copy(deltaSavedBytes = it.telemetry.deltaSavedBytes + savedBytes)
            )
        }
        enqueueCtrl(JSONObject().put("kind", "file:need").put("id", id).put("indices", missing))
    }

    /** Fast direct TCP bulk receiver: 1 whole FastCDC chunk per frame, zero fragmentation. */
    private fun handleTcpBulkChunk(p: ByteArray) {
        if (p.size < 6) return
        val idLen = p[0].toInt() and 0xFF
        if (idLen == 0 || p.size < 1 + idLen + 4) return
        val id = String(p, 1, idLen, Charsets.UTF_8)
        val chunkIdx = ByteBuffer.wrap(p, 1 + idLen, 4).order(ByteOrder.BIG_ENDIAN).int
        val chunkBytes = p.copyOfRange(1 + idLen + 4, p.size)
        val rec = incomingFiles[id] ?: return
        if (chunkIdx !in rec.leaves.indices || chunkBytes.size != rec.lengths[chunkIdx]) return
        commitVerifiedChunk(rec, id, chunkIdx, chunkBytes)
    }

    private fun handleBulkChunk(p: ByteArray) {
        if (p.size < 18) return
        val idLen = p[0].toInt() and 0xFF
        if (idLen == 0 || p.size < 1 + idLen + 16) return
        val id = String(p, 1, idLen, Charsets.UTF_8)
        val bb = ByteBuffer.wrap(p, 1 + idLen, 16).order(ByteOrder.BIG_ENDIAN)
        val chunkIdx = bb.int
        val fragIdx = bb.short.toInt() and 0xFFFF
        val fragCount = bb.short.toInt() and 0xFFFF
        val totalLen = bb.int
        val fragOff = bb.int
        val fragData = p.copyOfRange(1 + idLen + 16, p.size)

        val rec = incomingFiles[id] ?: return
        if (chunkIdx !in rec.leaves.indices) return
        if (fragCount < 1 || fragIdx >= fragCount || totalLen != rec.lengths[chunkIdx]) return
        if (fragOff < 0 || fragOff + fragData.size > totalLen) return

        val assembledChunk: ByteArray = synchronized(rec) {
            if (rec.received.get(chunkIdx)) return@synchronized null
            val asm = rec.assembling.getOrPut(chunkIdx) { ChunkAssembly(ByteArray(totalLen), fragCount) }
            if (asm.fragCount != fragCount || asm.buf.size != totalLen) return@synchronized null
            if (!asm.frags.get(fragIdx)) {
                System.arraycopy(fragData, 0, asm.buf, fragOff, fragData.size)
                asm.frags.set(fragIdx)
                asm.gotFrags++
            }
            if (asm.gotFrags >= fragCount) {
                rec.assembling.remove(chunkIdx)
                asm.buf
            } else null
        } ?: return

        commitVerifiedChunk(rec, id, chunkIdx, assembledChunk)
    }

    private fun commitVerifiedChunk(rec: IncomingDeltaFile, id: String, chunkIdx: Int, chunkBytes: ByteArray) {
        if (!FuseCrypto.constantTimeEq(FuseMerkle.hashLeaf(chunkBytes), rec.leaves[chunkIdx])) {
            enqueueCtrl(JSONObject().put("kind", "file:nack").put("id", id).put("idx", chunkIdx))
            return
        }
        runCatching {
            var completed = false
            val key = rec.root.toHex().take(24)
            synchronized(rec) {
                if (rec.received.get(chunkIdx)) return@synchronized
                val raf = rec.raf ?: RandomAccessFile(rec.file, "rw").also { rec.raf = it }
                raf.seek(rec.offsets[chunkIdx])
                raf.write(chunkBytes)
                rec.received.set(chunkIdx)
                rec.chunksSinceBits++
                val now = System.currentTimeMillis()
                completed = rec.received.cardinality() >= rec.leaves.size
                if (completed || rec.chunksSinceBits >= 16 || (now - rec.lastBitsMs) >= 500L) {
                    saveBitsLocked(rec)
                }
                if (completed) {
                    runCatching { raf.close() }
                    rec.raf = null
                    incomingFiles.remove(id)
                }
            }
            if (completed) {
                val secs = maxOf(0.001, (System.currentTimeMillis() - rec.startMs) / 1000.0)
                val mb = rec.totalBytes / (1024.0 * 1024.0)
                val mbps = mb / secs
                scope.launch {
                    val exported = exportAtomically(rec)
                    File(tmpDir, "$key.bits").delete()
                    enqueueCtrl(JSONObject().put("kind", "file:verified").put("id", id).put("verified", exported).put("mbps", mbps))
                    FuseRuntime._state.update {
                        it.copy(lastTransfer = if (exported) "Saved ${rec.name} (${"%.2f".format(mb)} MB @ ${"%.2f".format(mbps)} MB/s)" else "Export failed")
                    }
                }
            }
        }
    }

    private fun exportAtomically(rec: IncomingDeltaFile): Boolean = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val cv = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, rec.name)
                put(MediaStore.MediaColumns.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/FuseOS")
                put(MediaStore.MediaColumns.IS_PENDING, 1)
            }
            val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv) ?: return false
            contentResolver.openOutputStream(uri)?.use { out -> FileInputStream(rec.file).use { it.copyTo(out) } }
            contentResolver.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
        } else {
            val dir = File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "FuseOS").apply { mkdirs() }
            rec.file.copyTo(File(dir, rec.name), overwrite = true)
        }
        true
    } catch (_: Exception) { false } finally {
        synchronized(rec) { runCatching { rec.raf?.close() }; rec.raf = null }
        rec.file.delete()
    }

    private fun closeWfd() {
        wfdPathJob?.cancel()
        wfdPathJob = null
        wfdActive = false
        activeWfdPeer = null
        tcpDataServer.disconnectClient()
        tcpVideoServer.disconnectClient()
        ledbat.resetFlight()
        udpTransport.resetPeer()
        wfdEngine.teardown()
        val tag = psk?.let { FuseCrypto.bleEpochTag(it) } ?: FuseProtocol.UNPAIRED_TAG
        if (!authenticated) bleServer.resumeAdvertising(tag)
        FuseRuntime._state.update {
            it.copy(
                wfdLive = false, streaming = false,
                linkMode = if (it.bleLive) "BLE Whisper" else "Beacon",
                telemetry = it.telemetry.copy(activePath = if (it.bleLive) "BLE" else "Off", ptaBlePaused = false)
            )
        }
    }

    private fun enqueue(lane: Int, bytes: ByteArray) {
        synchronized(qLock) {
            when (lane) {
                FuseProtocol.LANE_REFLEX -> qReflex.addLast(bytes)
                FuseProtocol.LANE_CTRL -> qCtrl.addLast(bytes)
                else -> qBulk.addLast(bytes)
            }
        }
        qSignal.trySend(Unit)
    }

    private fun enqueueCtrl(obj: JSONObject) = enqueue(FuseProtocol.LANE_CTRL, obj.toString().toByteArray(Charsets.UTF_8))

    private suspend fun runScheduler() {
        while (true) {
            if (!authenticated && !wfdActive && !tcpDataServer.isAuthenticated) {
                qSignal.receive()
                continue
            }
            val next: Pair<Int, ByteArray>? = synchronized(qLock) {
                when {
                    qReflex.isNotEmpty() -> FuseProtocol.LANE_REFLEX to qReflex.removeFirst()
                    qCtrl.isNotEmpty() -> FuseProtocol.LANE_CTRL to qCtrl.removeFirst()
                    qBulk.isNotEmpty() -> FuseProtocol.LANE_BULK to qBulk.removeFirst()
                    else -> null
                }
            }
            if (next == null) { qSignal.receive(); continue }

            val (lane, plain) = next
            when (lane) {
                FuseProtocol.LANE_REFLEX -> {
                    if (wfdActive) udpTransport.sendRaw(lane, plain, dupCount = 2)
                    else bleCrypto?.seal(lane, plain)?.let { bleServer.sendPayload(FuseProtocol.BLE_KIND_FRAME, it) }
                }
                FuseProtocol.LANE_CTRL -> {
                    if (tcpDataServer.isAuthenticated) tcpDataServer.send(lane, plain)
                    else if (wfdActive) udpTransport.sendRaw(lane, plain, dupCount = 2)
                    else bleCrypto?.seal(lane, plain)?.let { bleServer.sendPayload(FuseProtocol.BLE_KIND_FRAME, it) }
                }
                else -> {
                    bleCrypto?.seal(lane, plain)?.let { bleServer.sendPayload(FuseProtocol.BLE_KIND_FRAME, it) }
                }
            }
        }
    }

    private suspend fun runTelemetryLoop() {
        while (true) {
            delay(1000L)
            val now = videoDecoder.decodedFrames.get()
            val fps = now - lastFrameCount; lastFrameCount = now
            val rxPkts = videoDecoder.rxPackets.get()
            val w = videoDecoder.videoWidth; val h = videoDecoder.videoHeight
            val pathLabel = when {
                tcpVideoServer.isAuthenticated -> "TCP-VID(rx:$rxPkts)"
                tcpDataServer.isAuthenticated -> "TCP-DATA"
                wfdActive -> "WFD-UDP"
                else -> FuseRuntime.state.value.telemetry.activePath
            }
            FuseRuntime._state.update {
                it.copy(
                    videoAspect = if (h > 0) w.toFloat() / h.toFloat() else 16f / 9f,
                    statusText = if (it.wfdLive && fps == 0 && rxPkts > 0 && videoDecoder.lastError.isNotEmpty()) videoDecoder.lastError else it.statusText,
                    telemetry = it.telemetry.copy(
                        fps = fps,
                        activePath = pathLabel,
                        queuingDelayMs = ledbat.lastQueuingDelayMs,
                        cwndKb = ledbat.currentCwndBytes() / 1024,
                        lossPct = ledbat.lossEwma * 100.0,
                        fecParity = 0,
                        fecRecovered = udpTransport.fecReceiver.totalShardsRecovered
                    )
                )
            }
        }
    }

    fun attachVideoSurface(surface: Surface) = videoDecoder.attachSurface(surface)
    fun detachVideoSurface() = videoDecoder.detachSurface()

    fun sendPointerMove(nx: Float, ny: Float, pressure: Float = 0f, tiltX: Float = 0f, tiltY: Float = 0f) {
        val x = nx.coerceIn(0f, 1f).also { lastNormX = it }
        val y = ny.coerceIn(0f, 1f).also { lastNormY = it }
        FuseRuntime._state.update { it.copy(localCursorX = x, localCursorY = y) }
        val pkt = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN)
            .put(0x01).putShort((x * 65535).toInt().toShort()).putShort((y * 65535).toInt().toShort())
            .putShort((pressure.coerceIn(0f, 1f) * 65535).toInt().toShort())
            .put(tiltX.toInt().coerceIn(-90, 90).toByte()).put(tiltY.toInt().coerceIn(-90, 90).toByte()).array()
        enqueue(FuseProtocol.LANE_REFLEX, pkt)
    }

    fun sendPointerBtn(btn: Int, down: Boolean, nx: Float = lastNormX, ny: Float = lastNormY) {
        val x = nx.coerceIn(0f, 1f).also { lastNormX = it }
        val y = ny.coerceIn(0f, 1f).also { lastNormY = it }
        val pkt = ByteBuffer.allocate(7).order(ByteOrder.BIG_ENDIAN)
            .put(0x02).put(btn.toByte()).put(if (down) 1.toByte() else 0.toByte())
            .putShort((x * 65535).toInt().toShort()).putShort((y * 65535).toInt().toShort()).array()
        enqueue(FuseProtocol.LANE_REFLEX, pkt)
    }

    fun sendClipboardText(text: String) {
        val clean = text.trim(); if (clean.isEmpty()) return
        enqueueCtrl(JSONObject().put("kind", "clip").put("text", clean))
        FuseRuntime._state.update { it.copy(lastClip = clean) }
    }

    fun toggleScreenStream() {
        val want = !FuseRuntime.state.value.streaming
        enqueueCtrl(JSONObject().put("kind", if (want) "screen:start" else "screen:stop"))
        FuseRuntime._state.update { it.copy(streaming = want) }
    }

    fun releaseWfd() {
        val stopBytes = JSONObject().put("kind", "wfd:stop").toString().toByteArray(Charsets.UTF_8)
        if (tcpDataServer.isAuthenticated) tcpDataServer.send(FuseProtocol.LANE_CTRL, stopBytes)
        if (wfdActive) udpTransport.sendRaw(FuseProtocol.LANE_CTRL, stopBytes, dupCount = 2)
        scope.launch {
            bleCrypto?.seal(FuseProtocol.LANE_CTRL, stopBytes)?.let { bleServer.sendPayload(FuseProtocol.BLE_KIND_FRAME, it) }
        }
        closeWfd()
    }

    fun sendFileDelta(uri: Uri) {
        scope.launch {
            var name = "file.bin"
            contentResolver.query(uri, null, null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (ni >= 0) name = c.getString(ni) ?: name
                }
            }
            val clean = FuseProtocol.sanitizeName(name)
            val id = FuseCrypto.randBytes(6).toHex()
            val idBytes = id.toByteArray(Charsets.US_ASCII)
            val txFile = File(tmpDir, "$id.tx")
            val leaves = ArrayList<ByteArray>()
            val offsetList = ArrayList<Long>()
            val lengthList = ArrayList<Int>()

            val root = contentResolver.openInputStream(uri)?.use { ins ->
                FileOutputStream(txFile).use { fos ->
                    FuseFastCdc.chunkStream(ins) { meta, bytes ->
                        leaves.add(meta.leafHash)
                        offsetList.add(meta.offset)
                        lengthList.add(meta.length)
                        fos.write(bytes)
                    }
                }
            } ?: run { txFile.delete(); return@launch }

            if (leaves.isEmpty()) {
                txFile.delete()
                FuseRuntime._state.update { it.copy(lastTransfer = "Cannot send empty 0-byte file") }
                return@launch
            }

            if (pendingOffers.size >= 4) {
                pendingOffers.keys.firstOrNull()?.let { k -> pendingOffers.remove(k)?.txFile?.delete() }
            }
            val offsets = offsetList.toLongArray()
            val lengths = lengthList.toIntArray()
            pendingOffers[id] = PendingSendOffer(id, idBytes, txFile, offsets, lengths)

            val offsetsJson = JSONArray().apply { offsets.forEach { put(it) } }
            val lengthsJson = JSONArray().apply { lengths.forEach { put(it) } }
            enqueueCtrl(
                JSONObject().put("kind", "file:manifest").put("id", id).put("name", clean)
                    .put("root", root.toHex()).put("leaves", JSONArray(leaves.map { it.toHex() }))
                    .put("offsets", offsetsJson).put("lengths", lengthsJson)
            )
            FuseRuntime._state.update { it.copy(lastTransfer = "FastCDC manifest sent (${leaves.size} chunks)…") }
        }
    }

    private fun enqueueBulkChunks(id: String, indices: List<Int>) {
        val offer = pendingOffers[id] ?: return
        scope.launch {
            if (!offer.txFile.exists()) return@launch
            val startMs = System.currentTimeMillis()
            var sentBytes = 0L
            val useTcp = tcpDataServer.isAuthenticated
            FuseRuntime._state.update {
                it.copy(lastTransfer = "${if (useTcp) "TCP" else "BLE"} beaming ${indices.size}/${offer.offsets.size} chunks…")
            }
            RandomAccessFile(offer.txFile, "r").use { raf ->
                for (chunkIdx in indices) {
                    if (chunkIdx !in offer.offsets.indices) continue
                    val totalLen = offer.lengths[chunkIdx]
                    val data = ByteArray(totalLen)
                    raf.seek(offer.offsets[chunkIdx])
                    raf.readFully(data)
                    sentBytes += totalLen
                    if (useTcp) {
                        val pkt = ByteBuffer.allocate(1 + offer.idBytes.size + 4 + totalLen)
                            .order(ByteOrder.BIG_ENDIAN)
                            .put(offer.idBytes.size.toByte())
                            .put(offer.idBytes)
                            .putInt(chunkIdx)
                            .put(data)
                            .array()
                        if (!tcpDataServer.send(FuseProtocol.LANE_BULK_TCP, pkt)) {
                            FuseRuntime._state.update { it.copy(lastTransfer = "TCP send interrupted") }
                            return@launch
                        }
                    } else {
                        val fragCount = maxOf(1, (totalLen + BULK_FRAG_MAX - 1) / BULK_FRAG_MAX)
                        for (fragIdx in 0 until fragCount) {
                            while (synchronized(qLock) { qBulk.size > 160 }) delay(2)
                            val fragOff = fragIdx * BULK_FRAG_MAX
                            val fragLen = minOf(BULK_FRAG_MAX, totalLen - fragOff)
                            val pkt = ByteBuffer.allocate(1 + offer.idBytes.size + 16 + fragLen)
                                .order(ByteOrder.BIG_ENDIAN)
                                .put(offer.idBytes.size.toByte())
                                .put(offer.idBytes)
                                .putInt(chunkIdx)
                                .putShort(fragIdx.toShort())
                                .putShort(fragCount.toShort())
                                .putInt(totalLen)
                                .putInt(fragOff)
                                .put(data, fragOff, fragLen)
                                .array()
                            enqueue(FuseProtocol.LANE_BULK, pkt)
                        }
                    }
                }
            }
            val secs = maxOf(0.001, (System.currentTimeMillis() - startMs) / 1000.0)
            val mb = sentBytes / (1024.0 * 1024.0)
            FuseRuntime._state.update {
                it.copy(lastTransfer = "Sent ${"%.2f".format(mb)} MB @ ${"%.2f".format(mb / secs)} MB/s")
            }
        }
    }

    private fun shutdownRadios() {
        beaconJob?.cancel(); schedulerJob?.cancel(); telemetryJob?.cancel()
        closeWfd()
        closeIncomingFiles()
        tcpDataServer.stop()
        tcpVideoServer.stop()
        videoDecoder.dispose()
        udpTransport.stop()
        bleServer.stop()
        pendingOffers.values.forEach { it.txFile.delete() }
        pendingOffers.clear()
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() }
        wakeLock = null; wifiLock = null
        FuseRuntime._state.update { it.copy(serviceRunning = false, bleLive = false, wfdLive = false, linkMode = "Off", statusText = "Stopped") }
    }

    override fun onDestroy() {
        shutdownRadios()
        scope.cancel()
        if (FuseRuntime.serviceRef === this) FuseRuntime.serviceRef = null
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
