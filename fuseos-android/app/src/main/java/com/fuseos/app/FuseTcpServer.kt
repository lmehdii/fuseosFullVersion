package com.fuseos.app

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/** Length-prefixed AES-256-GCM TCP server with TCP_NODELAY and 4 MB kernel buffers. */
class FuseTcpServer(
    private val scope: CoroutineScope,
    private val name: String,
    private val getCrypto: () -> TransportCryptoState?,
    private val onOpenedFrame: (OpenedFrame, InetSocketAddress) -> Unit,
    private val onAuthenticated: (InetSocketAddress) -> Unit = {}
) {
    private companion object {
        const val MAX_FRAME_LEN = 4 * 1024 * 1024
        const val SOCK_BUF = 4 * 1024 * 1024
    }

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var clientJob: Job? = null
    @Volatile private var clientSocket: Socket? = null
    private var clientOut: BufferedOutputStream? = null
    private val txLock = Any()

    @Volatile var boundPort: Int = 0
        private set
    @Volatile var isAuthenticated: Boolean = false
        private set

    fun start(preferredPort: Int) {
        stop()
        val ss = runCatching {
            ServerSocket().apply {
                reuseAddress = true
                receiveBufferSize = SOCK_BUF
                bind(InetSocketAddress(preferredPort))
            }
        }.getOrElse {
            ServerSocket().apply {
                reuseAddress = true
                receiveBufferSize = SOCK_BUF
                bind(InetSocketAddress(0))
            }
        }
        serverSocket = ss
        boundPort = ss.localPort

        acceptJob = scope.launch(Dispatchers.IO) {
            while (isActive && !ss.isClosed) {
                val sock = runCatching { ss.accept() }.getOrNull() ?: break
                runCatching {
                    sock.tcpNoDelay = true
                    sock.keepAlive = true
                    sock.sendBufferSize = SOCK_BUF
                    sock.receiveBufferSize = SOCK_BUF
                }
                disconnectClient()
                val out = BufferedOutputStream(sock.getOutputStream(), 256 * 1024)
                val dis = DataInputStream(BufferedInputStream(sock.getInputStream(), 256 * 1024))
                val remote = InetSocketAddress(sock.inetAddress, sock.port)
                synchronized(txLock) {
                    clientSocket = sock
                    clientOut = out
                }
                isAuthenticated = false

                clientJob = scope.launch(Dispatchers.IO) {
                    var authedOnce = false
                    try {
                        while (isActive && !sock.isClosed) {
                            val len = dis.readInt()
                            if (len <= 0 || len > MAX_FRAME_LEN) break
                            val raw = ByteArray(len)
                            dis.readFully(raw)
                            val crypto = getCrypto() ?: break
                            val opened = crypto.open(raw) ?: break
                            if (!authedOnce) {
                                authedOnce = true
                                isAuthenticated = true
                                onAuthenticated(remote)
                            }
                            onOpenedFrame(opened, remote)
                        }
                    } catch (_: Exception) {
                    } finally {
                        if (clientSocket === sock) disconnectClient()
                    }
                }
            }
        }
    }

    fun send(lane: Int, plain: ByteArray): Boolean {
        val crypto = getCrypto() ?: return false
        val sealed = crypto.seal(lane, plain)
        val n = sealed.size
        val lenHdr = byteArrayOf(
            ((n ushr 24) and 0xFF).toByte(),
            ((n ushr 16) and 0xFF).toByte(),
            ((n ushr 8) and 0xFF).toByte(),
            (n and 0xFF).toByte()
        )
        return synchronized(txLock) {
            val out = clientOut ?: return@synchronized false
            try {
                out.write(lenHdr)
                out.write(sealed)
                out.flush()
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    fun disconnectClient() {
        isAuthenticated = false
        val old = synchronized(txLock) {
            val s = clientSocket
            clientSocket = null
            clientOut = null
            s
        }
        clientJob?.cancel()
        clientJob = null
        runCatching { old?.close() }
    }

    fun stop() {
        disconnectClient()
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        boundPort = 0
    }
}
