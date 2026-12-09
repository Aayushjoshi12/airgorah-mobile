# Airgorah — Android edition

The same WiFi security auditing app as the Windows/Linux editions,
for your phone. Kotlin, no third-party dependencies.

## ⭐ The main feature: cracking

The cracker (`WpaCrack.crackAll`) is the headline here, same as
`wifi_crack.py` on Windows: give it a capture file and a wordlist
and it finds **every network in the file by itself** and attacks
each handshake/PMKID — wordlist plus rule mutations (Capitalize,
UPPER, leet, `+123`, `+year`), or bruteforce. Copy
`capture.pcap` + `wordlist.txt` into `/sdcard/airgorah/` and tap
**"Crack capture file (all networks)"**.

Scanning and root capture are the helper services that feed it.

## What works where

| Feature | Any Android phone | Rooted + monitor hardware |
|---|---|---|
| Scan nearby APs (SSID, BSSID, signal, channel, security) | ✅ `WifiManager` (needs location permission; Android throttles scans) | ✅ |
| Clients on **your own** network | ✅ ARP table (`/proc/net/arp`, some builds restrict it) | ✅ |
| Capture handshakes | ❌ | ✅ Nexmon-patched Broadcom chip, or USB adapter + NetHunter tools (tcpdump) |
| Deauth (your own AP) | ❌ | ✅ aireplay-ng via root |
| Crack password — wordlist **or bruteforce**, handshake **or PMKID** | ✅ `WpaCrack.kt` — same crypto as the desktop editions, verified there against the IEEE test vector | ✅ |
| Change interface MAC (settings) | ❌ | ✅ root `ip link` |

## Legal

For testing networks **you own** only — the same notice as the
original project. Attacking networks you do not own is illegal in
almost all countries.

## Build

Open the folder in Android Studio (it will fetch Gradle + the
Android Gradle plugin), or from the command line with the Android
SDK installed:

```
gradle wrapper        # once, generates ./gradlew
./gradlew assembleDebug
```

The APK lands in `app/build/outputs/apk/debug/`.

## Layout

- `MainActivity.kt` — the screen (AP list, clients, capabilities, log, crack-file button)
- `WifiScanner.kt` — scanning, own-network clients, root capture/deauth
- `WpaCrack.kt` — WPA/WPA2-PSK PMK/PTK/MIC cracking core + whole-file `crackAll` (every network in a .pcap, same as `wifi_crack.py` on Windows)

**Crack a capture on the phone:** copy a capture to
`/sdcard/airgorah/capture.pcap` and a wordlist to
`/sdcard/airgorah/wordlist.txt`, then tap
"Crack capture file (all networks)".
