package local.flashclip

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

internal data class Route(val network: Network, val addresses: List<LinkAddress>)
internal data class Endpoint(val route: Route, val address: InetSocketAddress)

internal class LocalNetwork(context: Context, private val changed: (Network?) -> Unit) {
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = changed(null)
        override fun onLost(network: Network) = changed(network)
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = changed(null)
    }

    init {
        manager.registerNetworkCallback(
            NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                .build(), callback)
    }

    @Suppress("DEPRECATION")
    fun routes(): List<Route> {
        val preferred = manager.activeNetwork
        return manager.allNetworks.mapNotNull(::route).sortedBy { it.network != preferred }
    }

    fun route(network: Network): Route? {
        val capabilities = manager.getNetworkCapabilities(network) ?: return null
        if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return null
        val addresses = manager.getLinkProperties(network)?.linkAddresses.orEmpty().filter { it.address is Inet4Address }
        return if (addresses.isEmpty()) null else Route(network, addresses)
    }

    fun discover(selector: ByteArray? = null): List<Endpoint> {
        val candidates = routes()
        if (candidates.isEmpty()) throw LinkUnavailable("Connect this phone to the same Wi-Fi as Windows.")
        var error: IOException? = null
        for (route in candidates) {
            try {
                val discovered = probe(route, selector)
                if (discovered.isNotEmpty()) return discovered
            } catch (failure: IOException) { error = failure }
        }
        throw LinkUnavailable(
            if (selector == null) "Click Generate pairing words on Windows and connect both devices to the same Wi-Fi."
            else if (error == null) "Windows is unreachable. Check Wi-Fi and make sure FlashClip is running."
            else "Could not reach FlashClip on the local network."
        )
    }

    private fun probe(route: Route, selector: ByteArray?): List<Endpoint> {
        val nonce = randomBytes(16)
        val query = if (selector == null) "FCLQ2".toByteArray(Charsets.US_ASCII) else DISCOVERY_QUERY
        val answer = if (selector == null) "FCLR2".toByteArray(Charsets.US_ASCII) else DISCOVERY_ANSWER
        val probe = query + nonce + (selector ?: byteArrayOf())
        val broadcasts = route.addresses.mapNotNull { broadcast(it) }.distinct()
        if (broadcasts.isEmpty()) return emptyList()
        DatagramSocket(null).use { socket ->
            socket.broadcast = true
            route.network.bindSocket(socket)
            socket.bind(InetSocketAddress(0))
            val matches = linkedSetOf<Endpoint>()
            repeat(2) {
                for (address in broadcasts) socket.send(DatagramPacket(probe, probe.size, address, DISCOVERY_PORT))
                var until = SystemClock.elapsedRealtime() + 380
                val data = ByteArray(256)
                while (SystemClock.elapsedRealtime() < until) {
                    socket.soTimeout = (until - SystemClock.elapsedRealtime()).coerceAtLeast(1).toInt()
                    val packet = DatagramPacket(data, data.size)
                    try { socket.receive(packet) } catch (_: SocketTimeoutException) { break }
                    if (packet.port != DISCOVERY_PORT || packet.length !in 23..256) continue
                    if (!data.copyOfRange(0, 5).contentEquals(answer) ||
                        !data.copyOfRange(5, 21).contentEquals(nonce)) continue
                    val port = ((data[21].toInt() and 255) shl 8) or (data[22].toInt() and 255)
                    if (port == 0 || packet.address !is Inet4Address ||
                        route.addresses.none { onSubnet(it, packet.address) }) continue
                    matches += Endpoint(route, InetSocketAddress(packet.address, port))
                    if (matches.size == 1) until = minOf(until, SystemClock.elapsedRealtime() + 35)
                    if (matches.size >= 4) break
                }
                if (matches.isNotEmpty()) return matches.toList()
            }
            return emptyList()
        }
    }

    private fun broadcast(link: LinkAddress): InetAddress? {
        if (link.prefixLength !in 1..30) return null
        val ip = ipv4(link.address)
        val mask = -1 shl (32 - link.prefixLength)
        val address = ip or mask.inv()
        return InetAddress.getByAddress(ByteArray(4) { index -> (address ushr (24 - index * 8)).toByte() })
    }

    private fun onSubnet(link: LinkAddress, remote: InetAddress): Boolean {
        if (link.prefixLength !in 1..32) return false
        val mask = -1 shl (32 - link.prefixLength)
        return (ipv4(link.address) and mask) == (ipv4(remote) and mask)
    }

    private fun ipv4(address: InetAddress): Int =
        address.address.fold(0) { value, byte -> (value shl 8) or (byte.toInt() and 255) }
}

