# Feature parity — Airgorah editions

Original: martin-olivier/airgorah (Linux, Rust + GTK4, MIT).
Function list below follows the original's own Usage wiki; both
new editions implement every function, gated only by what the
platform/hardware can actually do.

| Original function | Windows edition | Android edition |
|---|---|---|
| Interface picker | ✅ interface dropdown | ✅ single radio (phone) |
| Live AP scan, sortable list | ✅ netsh scan + sortable table | ✅ WifiManager scan |
| Band + channel selection | ✅ filters on results | ✅ channel shown per AP |
| Clients of selected AP | ✅ ARP (own net) + passive from capture | ✅ ARP table |
| Start/stop scan, clear results | ✅ | ✅ |
| Save capture (.pcap) | ⚠️ Npcap + monitor adapter | ⚠️ root + tcpdump |
| Handshake capture | ⚠️ monitor adapter | ⚠️ root + monitor chip |
| PMKID capture | ⚠️ monitor adapter (extracted from pcap) | ⚠️ root + monitor chip |
| Deauth window (pick clients or all) | ⚠️ injection adapter | ⚠️ root + aireplay-ng |
| Decrypt: wordlist mode | ✅ | ✅ |
| Decrypt: bruteforce mode (charset/length) | ✅ | ✅ |
| Decrypt PMKID (no handshake needed) | ✅ | ✅ |
| Settings: MAC address change | ✅ registry, admin | ✅ root `ip link` |
| Settings saved to a config file | ✅ %APPDATA%\airgorah\config.json | ✅ app preferences |
| Privilege model | admin only for Npcap/MAC ops | root only for capture/deauth/MAC |

The pattern is the original's own rule, applied per platform: a
feature lights up only when the hardware/OS actually supports it,
and the app tells you what is missing instead of failing silently.
