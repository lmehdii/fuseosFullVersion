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

    /** Primary concurrent path: join Windows's Legacy Autonomous GO using SSID + WPA2 passphrase over P2P. */
    fun connectToGroup(
        ssid: String,
        passphrase: String,
        onReady: (owner
