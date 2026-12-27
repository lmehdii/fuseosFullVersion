package com.fuseos.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceInfo
import android.os.Build
import android.os.Looper
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

data class WfdGroupReady(
    val ssid: String,
    val passphrase: String,
    val ownerIp: String,
    val ownerMac: String,
    val freqMhz: Int
)

/**
 * Pure Peer-to-Peer Wi-Fi Direct engine (keeps normal router Wi-Fi untouched on wlan0).
 */
@SuppressLint("MissingPermission")
class FuseWfdEngine(
    context: Context,
    private val scope: CoroutineScope
) {
    private companion object {
        const val OP_SUCCESS = -1
    }

    private val appContext = context.applicationContext
    private val mgr = appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private val wifiMgr = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val locMgr = appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
    private var channel: WifiP2pManager.Channel? = null
    private var activeService: WifiP2pDnsSdServiceInfo? = null
    private var activeOpJob: Job? = null

    fun warmUp() {
        ensureChannel()
    }

    private fun ensureChannel(): WifiP2pManager.Channel? {
        val m = mgr ?: return null
        return channel ?: m.initialize(appContext, Looper.getMainLooper(), null).also { channel = it }
    }

    private fun isWifiOn(): Boolean = wifiMgr?.isWifiEnabled != false

    private fun isLocationOn(): Boolean {
        val lm = locMgr ?: return true
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) lm.isLocationEnabled else true
    }

    private fun hasFineLocation(): Boolean =
        ContextCompat.checkSelfPermission(appContext, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED

    private fun normalizeMac(mac: String): String =
        mac.replace(":", "").replace("-", "").trim().uppercase()

    private fun expandMacVariants(macs: List<String>): Set<String> {
        val out = HashSet<String>()
        for (raw in macs) {
            val hex = normalizeMac(raw)
            if (hex.length == 12) {
                out.add(hex)
                runCatching {
                    val b0 = hex.substring(0, 2).toInt(16)
                    out.add("%02X%s".format(b0 xor 0x02, hex.substring(2)))
                }
            }
        }
        return out
    }

    private fun peerMatches(peer: WifiP2pDevice, winName: String, macSet: Set<String>): Boolean {
        val pMac = normalizeMac(peer.deviceAddress.orEmpty())
        if (pMac.isNotEmpty() && pMac in macSet) return true
        val pName = peer.deviceName.orEmpty().trim()
        val wName = winName.trim()
        if (pName.isNotEmpty() && wName.isNotEmpty() && (
                pName.equals(wName, ignoreCase = true) ||
                pName.contains(wName, ignoreCase = true) ||
                wName.contains(pName, ignoreCase = true)
            )
        ) return true
        return false
    }

    /** Stage 1: Standard negotiable P2P (Android discovers Windows and initiates PBC connect). */
    fun connectToWindowsP2p(
        winName: String,
        winMacs: List<String>,
        onProgress: (String) -> Unit,
        onConnected: (isGroupOwner: Boolean, goIp: String) -> Unit,
        onError: (String) -> Unit
    ) {
        val m = mgr ?: run { onError("Wi-Fi Direct unsupported."); return }
        if (!isWifiOn()) {
            onError("Enable Wi-Fi on Android (required for Wi-Fi Direct; your router stays untouched).")
            return
        }
        val ch = ensureChannel() ?: run { onError("Wi-Fi Direct init failed."); return }
        val macSet = expandMacVariants(winMacs)

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            var peersReceiver: BroadcastReceiver? = null
            try {
                var matchedPeer: WifiP2pDevice? = null
                val seenNames = LinkedHashSet<String>()

                val filter = IntentFilter(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
                peersReceiver = object : BroadcastReceiver() {
                    override fun onReceive(ctx: Context?, intent: Intent?) {
                        if (matchedPeer != null) return
                        m.requestPeers(ch) { list ->
                            for (p in list.deviceList) {
                                seenNames.add("${p.deviceName}(${p.deviceAddress})")
                                if (peerMatches(p, winName, macSet)) {
                                    matchedPeer = p
                                    break
                                }
                            }
                        }
                    }
                }
                ContextCompat.registerReceiver(appContext, peersReceiver, filter, ContextCompat.RECEIVER_EXPORTED)

                val discRes = discoverPeersAsync(m, ch)
                if (discRes != OP_SUCCESS) {
                    val hint = buildString {
                        append("P2P discovery failed (code $discRes).")
                        if (!isLocationOn()) append(" Location=OFF.")
                        if (!hasFineLocation()) append(" FineLocation=DENIED.")
                    }
                    onError(hint)
                    return@launch
                }

                onProgress("Scanning P2P for $winName…")
                repeat(18) { tick ->
                    if (matchedPeer != null) return@repeat
                    if (tick % 2 == 0) {
                        val list = requestPeersAsync(m, ch)
                        if (list != null) {
                            for (p in list.deviceList) {
                                seenNames.add("${p.deviceName}(${p.deviceAddress})")
                                if (peerMatches(p, winName, macSet)) {
                                    matchedPeer = p
                                    break
                                }
                            }
                        }
                    }
                    if (matchedPeer == null) delay(350L)
                }

                val target = matchedPeer
                if (target == null) {
                    val seenSummary = if (seenNames.isEmpty()) "none" else seenNames.joinToString(", ")
                    val diag = buildString {
                        append("P2P peer '$winName' not found (saw: $seenSummary).")
                        if (!isLocationOn()) append(" Location=OFF.")
                        if (!hasFineLocation()) append(" FineLocation=DENIED.")
                    }
                    onError(diag)
                    return@launch
                }

                onProgress("Found ${target.deviceName.ifBlank { target.deviceAddress }}, linking P2P…")
                val connRes = connectP2pPeerOnce(m, ch, target.deviceAddress, goIntent = 15)
                if (connRes != OP_SUCCESS) {
                    onError("P2P connect failed (code $connRes).")
                    return@launch
                }

                repeat(40) {
                    val info = requestConnectionInfoAsync(m, ch)
                    val goIp = info?.groupOwnerAddress?.hostAddress
                    if (info?.groupFormed == true && !goIp.isNullOrBlank()) {
                        onConnected(info.isGroupOwner, goIp)
                        return@launch
                    }
                    delay(250L)
                }
                onError("Timed out waiting for P2P group IP.")
            } finally {
                peersReceiver?.let { runCatching { appContext.unregisterReceiver(it) } }
            }
        }
    }

    /** Stage 2: Creates a concurrent hidden Wi-Fi Direct Group Owner on p2p0. */
    fun startGroupOwner(
        preferredFreqMhz: Int?,
        cidHex: String,
        onReady: (WfdGroupReady) -> Unit,
        onError: (String) -> Unit
    ) {
        val m = mgr ?: run { onError("Wi-Fi Direct unsupported."); return }
        if (!isWifiOn()) {
            onError("Enable Wi-Fi on Android (required for Wi-Fi Direct; your router stays untouched).")
            return
        }
        val ch = ensureChannel() ?: run { onError("Wi-Fi Direct init failed."); return }
        val targetFreq = when {
            preferredFreqMhz != null &&
                (preferredFreqMhz in FuseProtocol.NON_DFS_5GHZ_FREQS || preferredFreqMhz in 2412..2472) -> preferredFreqMhz
            else -> 0
        }

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            val steps = if (targetFreq > 0) listOf(0, 2) else listOf(2)
            var lastReason = -1
            for (step in steps) {
                for (attempt in 1..2) {
                    val result = tryCreateGroupOnce(m, ch, targetFreq, step)
                    if (result == OP_SUCCESS) {
                        registerDnsSd(m, ch, cidHex)
                        runCatching { m.discoverPeers(ch, null) }
                        delay(180L)
                        pollGroup(m, ch, attempts = 12, usedFreq = targetFreq, onReady, onError)
                        return@launch
                    }
                    lastReason = result
                    if (result == WifiP2pManager.BUSY && attempt == 1) delay(450L) else break
                }
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) break
                delay(300L)
            }

            val hint = buildString {
                append("Wi-Fi Direct GO failed (code $lastReason).")
                if (!isLocationOn()) append(" Enable Location.")
                if (lastReason == WifiP2pManager.BUSY) append(" Ensure Hotspot/Cast are off.")
            }
            onError(hint)
        }
    }

    /** Stage 3: Joins Windows Virtual Adapter AP directly on p2p0 (real Windows ICS DHCP). */
    fun connectToWindowsGo(
        ssid: String,
        passphrase: String,
        onConnected: (goIp: String) -> Unit,
        onError: (String) -> Unit
    ) {
        val m = mgr ?: run { onError("Wi-Fi Direct unsupported."); return }
        if (!isWifiOn()) {
            onError("Enable Wi-Fi on Android to join Windows WFD.")
            return
        }
        val ch = ensureChannel() ?: run { onError("Wi-Fi Direct init failed."); return }

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            var lastReason = -1
            for (attempt in 1..2) {
                val res = withTimeoutOrNull(5000L) {
                    suspendCancellableCoroutine { cont ->
                        val listener = object : WifiP2pManager.ActionListener {
                            override fun onSuccess() { if (cont.isActive) cont.resume(OP_SUCCESS) }
                            override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(reason) }
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                            val cfg = WifiP2pConfig.Builder()
                                .setNetworkName(ssid)
                                .setPassphrase(passphrase)
                                .enablePersistentMode(false)
                                .build()
                            m.connect(ch, cfg, listener)
                        } else {
                            val cfg = WifiP2pConfig().apply { wps.setup = WpsInfo.PBC }
                            m.connect(ch, cfg, listener)
                        }
                    }
                } ?: WifiP2pManager.BUSY

                if (res == OP_SUCCESS) {
                    repeat(60) {
                        val info = requestConnectionInfoAsync(m, ch)
                        val goIp = info?.groupOwnerAddress?.hostAddress
                        if (info?.groupFormed == true && !goIp.isNullOrBlank()) {
                            onConnected(goIp)
                            return@launch
                        }
                        delay(250L)
                    }
                    onError("Timed out joining Windows WFD AP ($ssid).")
                    return@launch
                }
                lastReason = res
                if (res == WifiP2pManager.BUSY && attempt == 1) delay(450L) else break
            }
            onError("WFD AP join failed (code $lastReason).")
        }
    }

    private suspend fun clearP2pState(m: WifiP2pManager, ch: WifiP2pManager.Channel) {
        activeService?.let {
            runCatching { m.removeLocalService(ch, it, null) }
            activeService = null
        }
        runCatching { m.stopPeerDiscovery(ch, null) }
        cancelConnectAsync(m, ch)
        val existing = requestGroupInfoAsync(m, ch)
        if (existing != null) {
            removeGroupAsync(m, ch)
            delay(350L)
        } else {
            delay(120L)
        }
    }

    private suspend fun discoverPeersAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): Int =
        withTimeoutOrNull(3000L) {
            suspendCancellableCoroutine { cont ->
                m.discoverPeers(ch, object : WifiP2pManager.ActionListener {
                    override fun onSuccess() { if (cont.isActive) cont.resume(OP_SUCCESS) }
                    override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(reason) }
                })
            }
        } ?: WifiP2pManager.BUSY

    private suspend fun connectP2pPeerOnce(
        m: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        peerAddr: String,
        goIntent: Int
    ): Int = withTimeoutOrNull(5000L) {
        suspendCancellableCoroutine { cont ->
            val cfg = WifiP2pConfig().apply {
                deviceAddress = peerAddr
                wps.setup = WpsInfo.PBC
                groupOwnerIntent = goIntent
            }
            m.connect(ch, cfg, object : WifiP2pManager.ActionListener {
                override fun onSuccess() { if (cont.isActive) cont.resume(OP_SUCCESS) }
                override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(reason) }
            })
        }
    } ?: WifiP2pManager.BUSY

    private suspend fun requestPeersAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pDeviceList? =
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                m.requestPeers(ch) { peers ->
                    if (cont.isActive) cont.resume(peers)
                }
            }
        }

    private suspend fun cancelConnectAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel) {
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                m.cancelConnect(ch, object : WifiP2pManager.ActionListener {
                    override fun onSuccess() { if (cont.isActive) cont.resume(Unit) }
                    override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(Unit) }
                })
            }
        }
    }

    private suspend fun removeGroupAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel) {
        withTimeoutOrNull(2000L) {
            suspendCancellableCoroutine { cont ->
                m.removeGroup(ch, object : WifiP2pManager.ActionListener {
                    override fun onSuccess() { if (cont.isActive) cont.resume(Unit) }
                    override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(Unit) }
                })
            }
        }
    }

    private suspend fun requestGroupInfoAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pGroup? =
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                m.requestGroupInfo(ch) { group ->
                    if (cont.isActive) cont.resume(group)
                }
            }
        }

    private suspend fun requestConnectionInfoAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pInfo? =
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                m.requestConnectionInfo(ch) { info ->
                    if (cont.isActive) cont.resume(info)
                }
            }
        }

    private suspend fun tryCreateGroupOnce(
        m: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        targetFreq: Int,
        step: Int
    ): Int = withTimeoutOrNull(4500L) {
        suspendCancellableCoroutine { cont ->
            val listener = object : WifiP2pManager.ActionListener {
                override fun onSuccess() { if (cont.isActive) cont.resume(OP_SUCCESS) }
                override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(reason) }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val suffix = FuseCrypto.randBytes(2).joinToString("") { "%02X".format(it) }
                val pass = FuseCrypto.b64uEnc(FuseCrypto.randBytes(12))
                val builder = WifiP2pConfig.Builder()
                    .setNetworkName("DIRECT-FS-$suffix")
                    .setPassphrase(pass)
                when (step) {
                    0 -> builder.setGroupOperatingFrequency(targetFreq)
                    1 -> builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ)
                    else -> builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_AUTO)
                }
                m.createGroup(ch, builder.build(), listener)
            } else {
                m.createGroup(ch, listener)
            }
        }
    } ?: WifiP2pManager.BUSY

    private fun registerDnsSd(m: WifiP2pManager, ch: WifiP2pManager.Channel, cidHex: String) {
        activeService?.let { runCatching { m.removeLocalService(ch, it, null) } }
        val info = WifiP2pDnsSdServiceInfo.newInstance(
            "fuseos",
            "_fuseos._udp",
            mapOf("c" to cidHex.take(8))
        )
        activeService = info
        runCatching { m.addLocalService(ch, info, null) }
    }

    private suspend fun pollGroup(
        m: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        attempts: Int,
        usedFreq: Int,
        onReady: (WfdGroupReady) -> Unit,
        onError: (String) -> Unit
    ) {
        repeat(attempts) {
            val group = requestGroupInfoAsync(m, ch)
            if (group != null && !group.networkName.isNullOrBlank() && !group.passphrase.isNullOrBlank()) {
                val info = requestConnectionInfoAsync(m, ch)
                val ip = info?.groupOwnerAddress?.hostAddress ?: "192.168.49.1"
                val freq = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) group.frequency else usedFreq
                val mac = group.owner?.deviceAddress.orEmpty()
                onReady(WfdGroupReady(group.networkName, group.passphrase, ip, mac, freq))
                return
            }
            delay(180L)
        }
        onError("Timed out reading WFD group info.")
    }

    fun teardown() {
        activeOpJob?.cancel()
        activeOpJob = null
        val m = mgr ?: return
        val ch = channel ?: return
        activeService?.let { runCatching { m.removeLocalService(ch, it, null) } }
        activeService = null
        runCatching { m.stopPeerDiscovery(ch, null) }
        runCatching { m.cancelConnect(ch, null) }
        runCatching { m.removeGroup(ch, null) }
    }
}
