package com.seltran.net.adb

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.util.Log
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/**
 * 用系统 mDNS（NsdManager）找 adbd 公布的服务端口（移植自 seltran 的 NsdAdbServiceFinder）。
 * 同一服务可能查到好几条（关了又开无线调试后，旧记录可能还留在 mDNS 里，新的改名带上序号），
 * 全部交出，先查到的在前，由调用方挨个试。
 */
class NsdAdbServiceFinder(private val context: Context) {

    /** NsdManager 同类型服务同时只允许一个 discovery；并发调用会互相踩，串行化。 */
    private val discoveryLock = Any()

    /** 找本机 adbd 公布的服务端口;找不到(超时)返回空列表。 */
    fun findPorts(serviceType: String, timeoutMs: Long): List<Int> = synchronized(discoveryLock) {
        val nsd = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
            ?: return emptyList()
        val found = CopyOnWriteArrayList<Int>()
        val latch = CountDownLatch(1)

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) { latch.countDown() }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                // 只收 adb 的 TLS 服务类型；端口在 resolve 后才有
                if (!serviceInfo.serviceType.contains(serviceType.removePrefix("."))) return
                val resolveListener = object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(info: NsdServiceInfo) {
                        val p = info.port
                        // 本机过滤：同一网段另一台开着无线调试的设备也会广播同样的服务类型，
                        // 旧实现照单全收 —— 可能「连上」的其实是别人的手机。只认解析到本机地址的。
                        if (p in 1..65535 && !found.contains(p) && isLocalAddress(info.host)) {
                            found.add(p)
                            latch.countDown() // 找到一条就够，不必空等满超时
                        }
                    }
                }
                runCatching { nsd.resolveService(serviceInfo, resolveListener) }
            }
        }

        try {
            runCatching { nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener) }
                .onFailure { latch.countDown() }
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            found.toList()
        } catch (t: Throwable) {
            Log.w(TAG, "mDNS 查找失败: ${t.message}")
            emptyList()
        } finally {
            runCatching { nsd.stopServiceDiscovery(listener) }
        }
    }

    /** 解析结果是否为本机地址（回环或本机任一网卡地址）。 */
    private fun isLocalAddress(host: java.net.InetAddress?): Boolean {
        if (host == null) return false
        return runCatching {
            if (host.isLoopbackAddress) true
            else java.net.NetworkInterface.getNetworkInterfaces().asSequence()
                .flatMap { it.inetAddresses.asSequence() }
                .any { it == host }
        }.getOrDefault(false)
    }

    companion object {
        private const val TAG = "NsdAdbServiceFinder"
    }
}
