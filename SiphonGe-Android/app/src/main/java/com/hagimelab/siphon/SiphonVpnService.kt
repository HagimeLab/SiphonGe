package com.hagimelab.siphon

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import bridge.Bridge
import java.io.File
import java.net.Inet4Address

/**
 * VpnService 壳：只负责"建 TUN、把 fd 交出去、换网时换 fd"。
 * 转发、DNS、分流全在内核里，壳不碰数据面。
 *
 * fd 生命周期约定（和内核 tun_swap.go 对齐）：
 *   - establish() 后必须 detachFd()，ParcelFileDescriptor 不要再 close；
 *   - 换网若 ifindex 未变，走 resetNetwork()；
 *   - ifindex 变了才 replaceFD()，由内核在内部完成 fd 替换。
 */
class SiphonVpnService : VpnService() {

    companion object {
        private const val TAG = "SiphonVpn"
        private const val CHANNEL = "siphon_vpn"
        private const val NOTI_ID = 1001
        const val ACTION_START = "com.hagimelab.siphon.START"
        const val ACTION_STOP = "com.hagimelab.siphon.STOP"
        const val ACTION_RESET = "com.hagimelab.siphon.RESET"

        @Volatile var running: Boolean = false
            private set

        @Volatile var lastError: String = ""
            private set
    }

    private var pfd: ParcelFileDescriptor? = null
    private var lastIfName: String? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    private val protector = object : Bridge.Protector {
        override fun protect(fd: Int): Boolean = this@SiphonVpnService.protect(fd)
    }

    override fun onCreate() {
        super.onCreate()
        createChannel()
        Bridge.init(protector, upstreamDns())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startVpn()
            ACTION_STOP -> shutdown()
            ACTION_RESET -> resetNetwork()
        }
        return START_STICKY
    }

    // ---------------- 启停 ----------------

    private fun startVpn() {
        if (running) return
        val cfg = ensureConfig()
        val fd = establish()?.detachFd()
        if (fd == null) {
            fail("establish() 返回 null（授权被撤销）")
            return
        }
        val err = runCatching { Bridge.start(cfg.absolutePath, fd) }.exceptionOrNull()
        if (err != null) {
            // 内核没起来就不能留一条黑洞路由
            fail(err.message ?: "bridge.start 失败")
            return
        }
        running = true
        lastError = ""
        startForeground(NOTI_ID, notification())
        watchNetwork()
    }

    private fun shutdown() {
        unwatchNetwork()
        runCatching { Bridge.stop() }
        closeTun()
        running = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun fail(msg: String) {
        lastError = msg
        Log.e(TAG, msg)
        closeTun()
        running = false
        stopSelf()
    }

    private fun closeTun() {
        runCatching { pfd?.close() }
        pfd = null
    }

    override fun onRevoke() {
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    // ---------------- TUN ----------------

    private fun establish(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("SiphonGe")
            .setMtu(1500)
            .addAddress("198.18.0.1", 16)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")
            .setBlocking(false)
        // 放行自身，否则内核的上游连接会被自己抓回来
        runCatching { builder.addDisallowedApplication(packageName) }
        pfd = builder.establish()
        return pfd
    }

    private fun currentIfName(): String? {
        val cm = getSystemService(ConnectivityManager::class.java)
        val net = cm.activeNetwork ?: return null
        return cm.getLinkProperties(net)?.interfaceName
    }

    private fun watchNetwork() {
        lastIfName = currentIfName()
        val cm = getSystemService(ConnectivityManager::class.java)
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // 网卡没变 → fd 还有效，只清连接；网卡变了才换 fd
                val name = cm.getLinkProperties(network)?.interfaceName
                if (name == null || name == lastIfName) {
                    resetNetwork()
                } else {
                    lastIfName = name
                    replaceFd()
                }
            }

            override fun onLost(network: Network) {
                lastError = "网络断开，等待重连"
            }
        }
        netCallback = cb
        cm.registerNetworkCallback(req, cb)
    }

    private fun unwatchNetwork() {
        netCallback?.let {
            runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        }
        netCallback = null
    }

    private fun resetNetwork() {
        val err = runCatching { Bridge.resetNetwork() }.exceptionOrNull()
        if (err != null) {
            lastError = err.message ?: "resetNetwork 失败"
        }
    }

    private fun replaceFd() {
        val newFd = establish()?.detachFd() ?: return
        val err = runCatching { Bridge.replaceFD(newFd) }.exceptionOrNull()
        if (err != null) {
            lastError = err.message ?: "replaceFD 失败"
        }
    }

    // ---------------- 配置 / 通知 ----------------

    /** 系统 DNS 才是真上游；内核自己劫持 :53 后再转发到这里。 */
    private fun upstreamDns(): String {
        val cm = getSystemService(ConnectivityManager::class.java)
        val dns = cm.activeNetwork?.let { cm.getLinkProperties(it)?.dnsServers }
            ?.filterIsInstance<Inet4Address>()
            ?.firstOrNull()
        return dns?.hostAddress ?: "223.5.5.5"
    }

    private fun ensureConfig(): File {
        val f = File(filesDir, "config.yaml")
        if (!f.exists()) {
            f.writeText(
                """
                mode: rule
                mixed-port: 7890
                allow-lan: false
                external-controller: 127.0.0.1:9090
                dns:
                  enable: true
                  enhanced-mode: redir-host
                  nameserver:
                    - udp://223.5.5.5
                tun:
                  enable: true
                  stack: gvisor
                  mtu: 1500
                rules:
                  - MATCH,DIRECT
                """.trimIndent()
            )
        }
        return f
    }

    private fun createChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "SiphonGe VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    private fun notification(): Notification =
        NotificationCompat.Builder(this, CHANNEL)
            .setContentTitle("SiphonGe")
            .setContentText("内核运行中")
            .setSmallIcon(android.R.drawable.stat_sys_vpn_ic)
            .setOngoing(true)
            .build()
}
