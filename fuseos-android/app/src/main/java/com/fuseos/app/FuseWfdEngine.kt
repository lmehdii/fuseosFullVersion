package com.fuseos.app

import android.annotation.SuppressLint
import android.content.Context
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pGroup
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceInfo
import android.os.Build
import android.os.Looper
import android.provider.Settings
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
    val freqMhz: Int,
    val p2pDeviceName: String,
    val p2pDeviceMac: String
)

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

    /** Creates a hidden Wi-Fi Direct GO and enables P2P find/listen so Windows connects directly. */
    fun startGroupOwner(
        prefer2g: Boolean,
        preferredFreqMhz: Int?,
        cidHex: String,
        onReady: (WfdGroupReady) -> Unit,
        onError: (String) -> Unit
    ) {
        val m = mgr ?: run { onError("Wi-Fi Direct unsupported."); return }
        if (!isWifiOn()) {
            onError("Enable Wi-Fi on Android (required by OS for Wi-Fi Direct; router not needed).")
            return
        }
        val ch = ensureChannel() ?: run { onError("Wi-Fi Direct init failed."); return }
        val targetFreq = when {
            prefer2g -> 2437
            preferredFreqMhz != null &&
                (preferredFreqMhz in FuseProtocol.NON_DFS_5GHZ_FREQS || preferredFreqMhz in 2412..2472) -> preferredFreqMhz
            else -> 0
        }

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            val steps = when {
                prefer2g -> listOf(3, 2)
                targetFreq > 0 -> listOf(0, 1, 3, 2)
                else -> listOf(1, 3, 2)
            }
            var lastReason = -1
            for (step in steps) {
                for (attempt in 1..2) {
                    val res = tryCreateGroupOnce(m, ch, if (targetFreq > 0) targetFreq else 5180, step)
                    if (res == OP_SUCCESS) {
                        registerDnsSd(m, ch, cidHex)
                        runCatching { m.discoverPeers(ch, null) }
                        delay(180L)
                        pollGroup(m, ch, attempts = 12, usedFreq = targetFreq, onReady, onError)
                        return@launch
                    }
                    lastReason = res
                    if (res == WifiP2pManager.BUSY && attempt == 1) delay(450L) else break
                }
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) break
                delay(250L)
            }
            onError("Wi-Fi Direct GO failed (code $lastReason).")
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

    private suspend fun getOwnP2pDeviceAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pDevice? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        return withTimeoutOrNull(1000L) {
            suspendCancellableCoroutine { cont ->
                m.requestDeviceInfo(ch) { dev ->
                    if (cont.isActive) cont.resume(dev)
                }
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
                    3 -> builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_2GHZ)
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
                val dev = getOwnP2pDeviceAsync(m, ch)
                val ip = info?.groupOwnerAddress?.hostAddress ?: "192.168.49.1"
                val freq = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) group.frequency else usedFreq
                val ownerMac = group.owner?.deviceAddress.orEmpty().let { if (it == "02:00:00:00:00:00") "" else it }
                val p2pMac = dev?.deviceAddress.orEmpty().let { if (it == "02:00:00:00:00:00") "" else it }
                val p2pName = dev?.deviceName?.takeIf { it.isNotBlank() }
                    ?: runCatching { Settings.Global.getString(appContext.contentResolver, "device_name") }.getOrNull()
                    ?: Build.MODEL.orEmpty()
                onReady(WfdGroupReady(group.networkName, group.passphrase, ip, ownerMac, freq, p2pName, p2pMac))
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
