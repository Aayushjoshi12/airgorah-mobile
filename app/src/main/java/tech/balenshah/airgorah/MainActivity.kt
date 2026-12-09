package tech.balenshah.airgorah

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.text.method.ScrollingMovementMethod
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.io.File

/**
 * Airgorah — Android edition. Same layout idea as the desktop apps:
 * AP list, clients list, action buttons, log. Features the phone
 * cannot do (no root / no monitor hardware) stay disabled with the
 * reason in the status line.
 */
class MainActivity : Activity() {
    private lateinit var apList: TextView
    private lateinit var logBox: TextView
    private lateinit var status: TextView
    private var aps: List<Ap> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#1e1e2e"))
            setPadding(24, 24, 24, 24)
        }
        fun label(text: String, size: Float = 15f) = TextView(this).apply {
            this.text = text; textSize = size
            setTextColor(Color.parseColor("#cdd6f4"))
        }
        fun btn(text: String, onClick: () -> Unit) = Button(this).apply {
            this.text = text; setOnClickListener { onClick() }
        }

        root.addView(label("Airgorah — WiFi Auditing", 18f))
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(btn("Scan") { doScan() })
        row.addView(btn("Clients (mine)") { doClients() })
        row.addView(btn("Capabilities") { doCaps() })
        root.addView(row)

        apList = label("Access points will appear here.\nTap Scan.")
        apList.movementMethod = ScrollingMovementMethod()
        root.addView(apList, LinearLayout.LayoutParams(-1, 0, 1f))

        logBox = label("", 12f)
        logBox.movementMethod = ScrollingMovementMethod()
        root.addView(logBox, LinearLayout.LayoutParams(-1, 0, 1f))

        status = label("", 12f)
        status.setTextColor(Color.parseColor("#f9e2af"))
        root.addView(status)
        setContentView(root)

        requestPermissions(arrayOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.NEARBY_WIFI_DEVICES), 1)
        File("/sdcard/airgorah").mkdirs()
    }

    private fun log(msg: String) {
        runOnUiThread { logBox.text = "${logBox.text}\n$msg" }
    }

    private fun doScan() {
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
            != PackageManager.PERMISSION_GRANTED) {
            log("[!] Location permission needed for WiFi scan results")
            return
        }
        log("[*] Scanning… (Android throttles scans to ~4 per 2 min)")
        WifiScanner(this).scan { results ->
            aps = results
            val text = results.joinToString("\n") {
                "${it.ssid.ifBlank { "<hidden>" }}  ${it.bssid}  " +
                "${it.level} dBm  ch ${it.channel}  ${it.capabilities}"
            }
            runOnUiThread { apList.text = text }
            log("[*] ${results.size} access points")
        }
    }

    private fun doClients() {
        val clients = OwnNetworkClients.list()
        val text = if (clients.isEmpty())
            "No ARP entries visible (Android build may restrict /proc/net/arp)"
        else clients.joinToString("\n") { "${it.ip}  ${it.mac}  ${it.iface}" }
        runOnUiThread { apList.text = text }
        log("[*] ${clients.size} clients on your network")
    }

    private fun doCaps() {
        Thread {
            val caps = RootCapture.capabilities()
            val msg = "root: ${caps["root"]} • tcpdump: ${caps["tcpdump"]} • " +
                "aircrack-ng: ${caps["aircrack"]}"
            runOnUiThread { status.text = msg }
            log("[*] Capture/deauth need root + monitor-mode hardware " +
                "(Nexmon chip or USB adapter via NetHunter). $msg")
        }.start()
    }
}
