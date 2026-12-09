package tech.balenshah.airgorah

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiManager
import java.io.File

data class Ap(
    val ssid: String,
    val bssid: String,
    val level: Int,        // dBm
    val frequency: Int,    // MHz
    val capabilities: String
) {
    val channel: Int get() = when {
        frequency in 2412..2484 -> (frequency - 2407) / 5
        frequency in 5030..5895 -> (frequency - 5000) / 5
        else -> 0
    }
}

/**
 * Nearby-AP scanning — works on ANY Android phone, no root.
 * Needs ACCESS_FINE_LOCATION + NEARBY_WIFI_DEVICES; Android
 * throttles startScan() to ~4 calls / 2 minutes.
 */
class WifiScanner(private val ctx: Context) {
    private val wifi = ctx.applicationContext
        .getSystemService(Context.WIFI_SERVICE) as WifiManager

    fun scan(onDone: (List<Ap>) -> Unit) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                ctx.unregisterReceiver(this)
                @Suppress("DEPRECATION")
                val results = wifi.scanResults.map {
                    Ap(it.SSID ?: "", it.BSSID.uppercase(), it.level,
                        it.frequency, it.capabilities ?: "")
                }.sortedByDescending { it.level }
                onDone(results)
            }
        }
        ctx.registerReceiver(receiver,
            IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION))
        @Suppress("DEPRECATION")
        wifi.startScan()
    }
}

/** Clients on YOUR OWN network: the kernel ARP table. No root. */
object OwnNetworkClients {
    data class Client(val ip: String, val mac: String, val iface: String)

    fun list(): List<Client> {
        val out = mutableListOf<Client>()
        try {
            File("/proc/net/arp").readLines().drop(1).forEach { line ->
                val p = line.trim().split(Regex("\\s+"))
                if (p.size >= 6 && p[3] != "00:00:00:00:00:00") {
                    out.add(Client(p[0], p[3].uppercase(), p[5]))
                }
            }
        } catch (_: Exception) { /* permission denied on some builds */ }
        return out
    }
}

/**
 * Monitor-mode capture / deauth — ROOT ONLY, and only on hardware
 * that supports it: Nexmon-patched Broadcom chips (many Pixel /
 * Samsung / older phones) or a USB WiFi adapter over OTG driven by
 * a rooted environment with the aircrack-ng suite (e.g. Kali
 * NetHunter). The app detects root and the tools; features stay
 * greyed out otherwise, like the desktop editions.
 */
object RootCapture {
    fun hasRoot(): Boolean = try {
        Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
            .inputStream.bufferedReader().readText().contains("uid=0")
    } catch (_: Exception) { false }

    fun hasTool(name: String): Boolean = try {
        val p = Runtime.getRuntime()
            .exec(arrayOf("su", "-c", "command -v $name"))
        p.inputStream.bufferedReader().readText().isNotBlank()
    } catch (_: Exception) { false }

    fun capabilities(): Map<String, Boolean> = mapOf(
        "root" to hasRoot(),
        "tcpdump" to hasTool("tcpdump"),
        "aircrack" to hasTool("aireplay-ng"),
    )

    /** Start a channel-locked capture to /sdcard/airgorah/<bssid>.pcap */
    fun startCapture(iface: String, channel: Int, bssid: String): Process =
        Runtime.getRuntime().exec(arrayOf(
            "su", "-c",
            "iwconfig $iface channel $channel; " +
            "tcpdump -i $iface -w /sdcard/airgorah/${bssid.replace(":", "")}.pcap " +
            "'ether host $bssid'"))

    fun deauth(iface: String, apMac: String,
               clientMac: String = "FF:FF:FF:FF:FF:FF", count: Int = 10) {
        Runtime.getRuntime().exec(arrayOf(
            "su", "-c",
            "aireplay-ng --deauth $count -a $apMac -c $clientMac $iface"))
            .waitFor()
    }

    /** Change the interface MAC address (the original's settings
     *  option). Pass null to restore the hardware address. Root. */
    fun setMac(iface: String, newMac: String?) {
        val cmd = if (newMac == null)
            "ip link set dev $iface down; " +
            "ip link set dev $iface address $(cat /sys/class/net/$iface/perm_addr 2>/dev/null || echo reset); " +
            "ip link set dev $iface up"
        else
            "ip link set dev $iface down; " +
            "ip link set dev $iface address $newMac; " +
            "ip link set dev $iface up"
        Runtime.getRuntime().exec(arrayOf("su", "-c", cmd)).waitFor()
    }
}
