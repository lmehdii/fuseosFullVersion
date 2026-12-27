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
import java.net.Inet4Address
import java.net.NetworkInterface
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
        const val OP_SECURITY_ERROR = -2
        const val OP_TIMEOUT = -3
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
        return channel ?: runCatching {
            m.initialize(appContext, Looper.getMainLooper(), null)
        }.getOrNull().also { channel = it }
    }

    private fun isWifiOn(): Boolean = wifiMgr?.isWifiEnabled != false

    private fun reasonText(code: Int): String = when (code) {
        WifiP2pManager.ERROR -> "ERROR (check Location toggle & Nearby Wi-Fi permission)"
        WifiP2pManager.P2P_UNSUPPORTED -> "P2P_UNSUPPORTED"
        WifiP2pManager.BUSY -> "BUSY"
        WifiP2pManager.NO_SERVICE_REQUESTS -> "NO_SERVICE_REQUESTS"
        OP_SECURITY_ERROR -> "PERMISSION_DENIED"
        OP_TIMEOUT -> "TIMEOUT"
        else -> "code $code"
    }

    /** Primary concurrent path: join Windows's Legacy Autonomous GO directly by SSID + WPA2 passphrase over P2P. */
    fun connectToGroup(
        ssid: String,
        passphrase: String,
        onReady: (ownerIp: String, localIp: String) -> Unit,
        onError: (String) -> Unit
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            onError("Android < 10 requires Android-GO fallback.")
            return
        }
        val m = mgr ?: run { onError("Wi-Fi Direct unsupported."); return }
        if (!isWifiOn()) {
            onError("Enable Wi-Fi on Android (required by OS for Wi-Fi Direct; router not needed).")
            return
        }
        if (!ssid.startsWith("DIRECT-") || ssid.length > 32 || passphrase.length !in 8..63) {
            onError("Invalid WFD SSID/passphrase.")
            return
        }
        val ch = ensureChannel() ?: run { onError("Wi-Fi Direct init failed."); return }

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            var lastReason = OP_TIMEOUT
            for (attempt in 1..2) {
                val res = tryConnectOnce(m, ch, ssid, passphrase)
                if (res == OP_SUCCESS) {
                    pollConnectionInfo(m, ch, onReady, onError)
                    return@launch
                }
                lastReason = res
                if (res == OP_SECURITY_ERROR) break
                if (attempt == 1) delay(650L)
            }
            onError("Wi-Fi Direct join failed: ${reasonText(lastReason)}.")
        }
    }

    /** Fallback concurrent path: Android becomes Autonomous GO and Windows connects as a P2P client. */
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
            else -> 2437
        }

        activeOpJob?.cancel()
        activeOpJob = scope.launch(Dispatchers.Main) {
            clearP2pState(m, ch)

            val steps = when {
                prefer2g -> listOf(3, 2)
                targetFreq > 0 -> listOf(0, 1, 3, 2)
                else -> listOf(3, 1, 2)
            }
            var lastReason = OP_TIMEOUT
            for (step in steps) {
                for (attempt in 1..2) {
                    val res = tryCreateGroupOnce(m, ch, if (targetFreq > 0) targetFreq else 2437, step)
                    if (res == OP_SUCCESS) {
                        registerDnsSd(m, ch, cidHex)
                        // Do NOT call discoverPeers() after createGroup(): on single-radio phones it
                        // triggers off-channel scanning that disrupts GO beacons and probe responses.
                        delay(200L)
                        pollGroup(m, ch, attempts = 16, usedFreq = targetFreq, onReady, onError)
                        return@launch
                    }
                    lastReason = res
                    if (res == OP_SECURITY_ERROR) {
                        onError("Wi-Fi Direct GO failed: ${reasonText(res)}.")
                        return@launch
                    }
                    if (res == WifiP2pManager.BUSY && attempt == 1) delay(800L) else break
                }
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) break
                delay(250L)
            }
            onError("Wi-Fi Direct GO failed: ${reasonText(lastReason)}.")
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
            delay(800L)
        } else {
            delay(150L)
        }
    }

    private suspend fun getOwnP2pDeviceAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pDevice? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        return withTimeoutOrNull(1000L) {
            suspendCancellableCoroutine { cont ->
                try {
                    m.requestDeviceInfo(ch) { dev ->
                        if (cont.isActive) cont.resume(dev)
                    }
                } catch (_: SecurityException) {
                    if (cont.isActive) cont.resume(null)
                } catch (_: Exception) {
                    if (cont.isActive) cont.resume(null)
                }
            }
        }
    }

    private suspend fun cancelConnectAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel) {
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                try {
                    m.cancelConnect(ch, object : WifiP2pManager.ActionListener {
                        override fun onSuccess() { if (cont.isActive) cont.resume(Unit) }
                        override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(Unit) }
                    })
                } catch (_: Exception) {
                    if (cont.isActive) cont.resume(Unit)
                }
            }
        }
    }

    private suspend fun removeGroupAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel) {
        withTimeoutOrNull(2000L) {
            suspendCancellableCoroutine { cont ->
                try {
                    m.removeGroup(ch, object : WifiP2pManager.ActionListener {
                        override fun onSuccess() { if (cont.isActive) cont.resume(Unit) }
                        override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(Unit) }
                    })
                } catch (_: Exception) {
                    if (cont.isActive) cont.resume(Unit)
                }
            }
        }
    }

    private suspend fun requestGroupInfoAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pGroup? =
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                try {
                    m.requestGroupInfo(ch) { group ->
                        if (cont.isActive) cont.resume(group)
                    }
                } catch (_: Exception) {
                    if (cont.isActive) cont.resume(null)
                }
            }
        }

    private suspend fun requestConnectionInfoAsync(m: WifiP2pManager, ch: WifiP2pManager.Channel): WifiP2pInfo? =
        withTimeoutOrNull(1200L) {
            suspendCancellableCoroutine { cont ->
                try {
                    m.requestConnectionInfo(ch) { info ->
                        if (cont.isActive) cont.resume(info)
                    }
                } catch (_: Exception) {
                    if (cont.isActive) cont.resume(null)
                }
            }
        }

    private suspend fun tryConnectOnce(
        m: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        ssid: String,
        passphrase: String
    ): Int = withTimeoutOrNull(5000L) {
        suspendCancellableCoroutine { cont ->
            val listener = object : WifiP2pManager.ActionListener {
                override fun onSuccess() { if (cont.isActive) cont.resume(OP_SUCCESS) }
                override fun onFailure(reason: Int) { if (cont.isActive) cont.resume(reason) }
            }
            try {
                val cfg = WifiP2pConfig.Builder()
                    .setNetworkName(ssid)
                    .setPassphrase(passphrase)
                    .build()
                m.connect(ch, cfg, listener)
            } catch (_: SecurityException) {
                if (cont.isActive) cont.resume(OP_SECURITY_ERROR)
            } catch (_: Exception) {
                if (cont.isActive) cont.resume(WifiP2pManager.ERROR)
            }
        }
    } ?: OP_TIMEOUT

    private suspend fun pollConnectionInfo(
        m: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        onReady: (ownerIp: String, localIp: String) -> Unit,
        onError: (String) -> Unit
    ) {
        repeat(60) {
            val info = requestConnectionInfoAsync(m, ch)
            val ownerIp = info?.groupOwnerAddress?.hostAddress
            if (info != null && info.groupFormed && !info.isGroupOwner && !ownerIp.isNullOrBlank()) {
                var localIp = ""
                repeat(10) {
                    localIp = findLocalP2pIp(ownerIp)
                    if (localIp.isNotEmpty()) return@repeat
                    delay(200L)
                }
                onReady(ownerIp, localIp)
                return
            }
            delay(250L)
        }
        onError("Timed out joining Windows WFD GO.")
    }

    private fun findLocalP2pIp(ownerIp: String): String {
        val prefix = ownerIp.substringBeforeLast('.', "")
        val ifaces = runCatching { NetworkInterface.getNetworkInterfaces() }.getOrNull() ?: return ""
        var fallback = ""
        while (ifaces.hasMoreElements()) {
            val ni = ifaces.nextElement()
            val up = runCatching { ni.isUp }.getOrDefault(false)
            val loop = runCatching { ni.isLoopback }.getOrDefault(true)
            if (!up || loop) continue
            val addrs = ni.inetAddresses
            while (addrs.hasMoreElements()) {
                val a = addrs.nextElement()
                if (a is Inet4Address) {
                    val ip = a.hostAddress ?: continue
                    if (ni.name.contains("p2p", ignoreCase = true)) return ip
                    if (prefix.isNotEmpty() && ip.startsWith("$prefix.") && ip != ownerIp) fallback = ip
                }
            }
        }
        return fallback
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
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val suffix = FuseCrypto.randBytes(2).joinToString("") { "%02X".format(it) }
                    val pass = FuseCrypto.randBytes(8).joinToString("") { "%02x".format(it) }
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
            } catch (_: SecurityException) {
                if (cont.isActive) cont.resume(OP_SECURITY_ERROR)
            } catch (_: Exception) {
                if (cont.isActive) cont.resume(WifiP2pManager.ERROR)
            }
        }
    } ?: OP_TIMEOUT

    private fun registerDnsSd(m: WifiP2pManager, ch: WifiP2pManager.Channel, cidHex: String) {
        activeService?.let { runCatching { m.removeLocalService(ch, it, null) } }
        runCatching {
            val info = WifiP2pDnsSdServiceInfo.newInstance(
                "fuseos",
                "_fuseos._udp",
                mapOf("c" to cidHex.take(8))
            )
            activeService = info
            m.addLocalService(ch, info, null)
        }
    }

    private suspend fun pollGroup(
        m: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        attempts: Int,
        usedFreq: Int,
        onReady: (WfdGroupReady) -> Unit,
        onError: (String) -> Unit
    ) {
        repeat(attempts) { idx ->
            val group = requestGroupInfoAsync(m, ch)
            if (group != null && !group.networkName.isNullOrBlank() && !group.passphrase.isNullOrBlank()) {
                val info = requestConnectionInfoAsync(m, ch)
                val formedIp = info?.groupOwnerAddress?.hostAddress
                if (info?.groupFormed == true || idx == attempts - 1) {
                    val dev = getOwnP2pDeviceAsync(m, ch)
                    val ip = formedIp ?: "192.168.49.1"
                    val freq = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) group.frequency else usedFreq
                    val ownerMac = group.owner?.deviceAddress.orEmpty().let { if (it == "02:00:00:00:00:00") "" else it }
                    val p2pMac = dev?.deviceAddress.orEmpty().let { if (it == "02:00:00:00:00:00") "" else it }
                    val p2pName = dev?.deviceName?.takeIf { it.isNotBlank() }
                        ?: runCatching { Settings.Global.getString(appContext.contentResolver, "device_name") }.getOrNull()
                        ?: Build.MODEL.orEmpty()
                    onReady(WfdGroupReady(group.networkName, group.passphrase, ip, ownerMac, freq, p2pName, p2pMac))
                    return
                }
            }
            delay(200L)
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
