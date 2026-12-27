package com.fuseos.app

import android.annotation.SuppressLint
import android.content.Context
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceInfo
import android.os.Build
import android.os.Looper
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
 * Pure Peer-to-Peer Wi-Fi Direct engine (zero normal router dependency, zero visible Hotspot toggle).
 *  - Forces non-DFS 5 GHz (matching Windows active channel for SCC when available -> RTL8821CE optimal).
 *  - Cleans up stale P2P state and backs off on WifiP2pManager.BUSY (code 2).
 *  - Supports reverse connect (joining Windows Autonomous WFD GO) if Android GO cannot start.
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

    /** Creates a concurrent hidden non-DFS 5 GHz Wi-Fi Direct Group Owner on p2p0. */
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
            preferredFreqMhz != null && preferredFreqMhz in FuseProtocol.NON_DFS_5GHZ_FREQS -> preferredFreqMhz
            else -> 5180 // Non-DFS Ch 36 — avoids 2.4 GHz BT collision on RTL8821CE.
        }

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            var lastReason = -1
            for (step in 0..2) {
                val maxTriesForStep = 2
                for (attempt in 1..maxTriesForStep) {
                    val result = tryCreateGroupOnce(m, ch, targetFreq, step)
                    if (result == OP_SUCCESS) {
                        registerDnsSd(m, ch, cidHex)
                        delay(150L)
                        pollGroup(m, ch, attempts = 12, usedFreq = targetFreq, onReady, onError)
                        return@launch
                    }
                    lastReason = result
                    if (result == WifiP2pManager.BUSY && attempt < maxTriesForStep) {
                        delay(450L)
                    } else {
                        break
                    }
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
                override fun onSuccess() {
                    if (cont.isActive) cont.resume(OP_SUCCESS)
                }
                override fun onFailure(reason: Int) {
                    if (cont.isActive) cont.resume(reason)
                }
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

    /** Reverse fallback: joins Windows' Autonomous Wi-Fi Direct GO (no primary Wi-Fi change on PC). */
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
                    repeat(24) {
                        val info = requestConnectionInfoAsync(m, ch)
                        val goIp = info?.groupOwnerAddress?.hostAddress
                        if (info?.groupFormed == true && !goIp.isNullOrBlank()) {
                            onConnected(goIp)
                            return@launch
                        }
                        delay(250L)
                    }
                    onError("Timed out joining Windows WFD GO.")
                    return@launch
                }
                lastReason = res
                if (res == WifiP2pManager.BUSY && attempt == 1) delay(450L) else break
            }
            onError("WFD join failed (code $lastReason).")
        }
    }

    fun teardown() {
        activeOpJob?.cancel()
        activeOpJob = null
        val m = mgr ?: return
        val ch = channel ?: return
        activeService?.let { runCatching { m.removeLocalService(ch, it, null) } }
        activeService = null
        runCatching { m.cancelConnect(ch, null) }
        runCatching { m.removeGroup(ch, null) }
    }
}
