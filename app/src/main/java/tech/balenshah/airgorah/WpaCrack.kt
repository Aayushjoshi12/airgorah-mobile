package tech.balenshah.airgorah

import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * WPA/WPA2-PSK dictionary cracking core — same algorithm as the
 * Windows/Linux editions (and verified there against the IEEE
 * 802.11 PMK test vector):
 *   PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)
 *   PTK = PRF-512(PMK, "Pairwise key expansion", MACs + nonces)
 *   MIC = HMAC-SHA1(KCK, EAPOL frame, MIC zeroed)[0..16]
 * For auditing handshakes captured from networks you own.
 */
object WpaCrack {

    fun derivePmk(passphrase: String, ssid: String): ByteArray {
        val spec = PBEKeySpec(passphrase.toCharArray(),
            ssid.toByteArray(Charsets.UTF_8), 4096, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")
            .generateSecret(spec).encoded
    }

    private fun hmacSha1(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        return mac.doFinal(data)
    }

    private fun prf512(pmk: ByteArray, label: ByteArray, data: ByteArray): ByteArray {
        var out = ByteArray(0)
        for (i in 0 until 4) {
            val block = label + byteArrayOf(0) + data + byteArrayOf(i.toByte())
            out += hmacSha1(pmk, block)
        }
        return out.copyOfRange(0, 64)
    }

    fun derivePtk(pmk: ByteArray, apMac: ByteArray, staMac: ByteArray,
                  aNonce: ByteArray, sNonce: ByteArray): ByteArray {
        val macs = if (apMac.contentCompareTo(staMac) < 0) apMac + staMac else staMac + apMac
        val nonces = if (aNonce.contentCompareTo(sNonce) < 0) aNonce + sNonce else sNonce + aNonce
        return prf512(pmk, "Pairwise key expansion".toByteArray(), macs + nonces)
    }

    fun computeMic(ptk: ByteArray, eapolFrame: ByteArray): ByteArray =
        hmacSha1(ptk.copyOfRange(0, 16), eapolFrame).copyOfRange(0, 16)

    /** eapolFrame must have its MIC field (bytes 81..96) zeroed. */
    fun check(passphrase: String, ssid: String, apMac: ByteArray,
              staMac: ByteArray, aNonce: ByteArray, sNonce: ByteArray,
              eapolFrame: ByteArray, expectedMic: ByteArray): Boolean {
        val pmk = derivePmk(passphrase, ssid)
        val ptk = derivePtk(pmk, apMac, staMac, aNonce, sNonce)
        return computeMic(ptk, eapolFrame).contentEquals(expectedMic)
    }

    /**
     * PMKID check — PMKID = HMAC-SHA1-128(PMK, "PMK Name" | AP | STA).
     * A PMKID comes from a single AP frame (no client needed) and
     * cracks with the same dictionary/bruteforce as a handshake.
     */
    fun checkPmkid(passphrase: String, ssid: String, apMac: ByteArray,
                   staMac: ByteArray, expectedPmkid: ByteArray): Boolean {
        val pmk = derivePmk(passphrase, ssid)
        val data = "PMK Name".toByteArray() + apMac + staMac
        return hmacSha1(pmk, data).copyOfRange(0, 16)
            .contentEquals(expectedPmkid)
    }

    // ---- whole-file cracking (same as wifi_crack.py on Windows) ----
    // Reads a .pcap, finds every network in it (beacon SSIDs), and
    // for each one with a captured handshake or PMKID, runs the
    // wordlist. Returns BSSID -> found password.

    private class Frame(val linktype: Int, val bytes: ByteArray)

    private fun readPcap(path: String): List<Frame> {
        val data = java.io.File(path).readBytes()
        require(data.size >= 24) { "not a pcap file" }
        val le = data[0] == 0xd4.toByte() // little-endian magic
        fun u32(off: Int): Long {
            val b = data.copyOfRange(off, off + 4)
            return if (le) (b[0].toLong() and 0xFF) or
                ((b[1].toLong() and 0xFF) shl 8) or
                ((b[2].toLong() and 0xFF) shl 16) or
                ((b[3].toLong() and 0xFF) shl 24)
            else ((b[0].toLong() and 0xFF) shl 24) or
                ((b[1].toLong() and 0xFF) shl 16) or
                ((b[2].toLong() and 0xFF) shl 8) or
                (b[3].toLong() and 0xFF)
        }
        val linktype = u32(20).toInt()
        val frames = mutableListOf<Frame>()
        var off = 24
        while (off + 16 <= data.size) {
            val incl = u32(off + 8).toInt()
            off += 16
            if (incl < 0 || off + incl > data.size) break
            frames.add(Frame(linktype, data.copyOfRange(off, off + incl)))
            off += incl
        }
        return frames
    }

    private fun strip(f: Frame): ByteArray? {
        var pkt = f.bytes
        if (f.linktype == 127) {
            if (pkt.size < 4) return null
            val rt = (pkt[2].toInt() and 0xFF) or ((pkt[3].toInt() and 0xFF) shl 8)
            if (rt > pkt.size) return null
            pkt = pkt.copyOfRange(rt, pkt.size)
        } else if (f.linktype != 1) return null
        return pkt
    }

    private fun hex(b: ByteArray) =
        b.joinToString(":") { "%02X".format(it) }

    /** BSSID(hex) -> SSID from beacon frames. */
    fun beaconSsids(frames: List<Frame>): Map<String, String> {
        val out = mutableMapOf<String, String>()
        for (f in frames) {
            val pkt = strip(f) ?: continue
            if (pkt.size < 36 || pkt[0] != 0x80.toByte()) continue
            val bssid = pkt.copyOfRange(16, 22)
            var i = 36
            while (i + 2 <= pkt.size) {
                val tag = pkt[i].toInt() and 0xFF
                val ln = pkt[i + 1].toInt() and 0xFF
                if (tag == 0 && ln > 0 && i + 2 + ln <= pkt.size) {
                    out[hex(bssid)] = String(pkt.copyOfRange(i + 2, i + 2 + ln))
                    break
                }
                i += 2 + ln
            }
        }
        return out
    }

    private fun eapolFor(frames: List<Frame>, ap: ByteArray):
            List<Pair<ByteArray, ByteArray>> {
        val out = mutableListOf<Pair<ByteArray, ByteArray>>()
        for (f in frames) {
            val pkt = strip(f) ?: continue
            if (pkt.size < 36 || ((pkt[0].toInt() shr 2) and 0xF) != 2) continue
            val hdr = if (((pkt[0].toInt() shr 4) and 0x8) != 0) 26 else 24
            val a1 = pkt.copyOfRange(4, 10)
            val a2 = pkt.copyOfRange(10, 16)
            val isA1 = a1.contentEquals(ap)
            if (!isA1 && !a2.contentEquals(ap)) continue
            if (pkt.size < hdr + 8) continue
            val payload = pkt.copyOfRange(hdr, pkt.size)
            val snap = byteArrayOf(0xAA.toByte(), 0xAA.toByte(), 3, 0, 0, 0)
            if (!payload.copyOfRange(0, 6).contentEquals(snap)) continue
            if (payload[6] != 0x88.toByte() || payload[7] != 0x8E.toByte()) continue
            val eapol = payload.copyOfRange(8, payload.size)
            if (eapol.size < 99 || eapol[1].toInt() != 3) continue
            out.add((if (isA1) a2 else a1) to eapol)
        }
        return out
    }

    /** A password checker for one AP, or null if nothing crackable. */
    fun checkerFor(frames: List<Frame>, ssid: String,
                   ap: ByteArray): ((String) -> Boolean)? {
        var anonce: ByteArray? = null
        var msg2: Pair<ByteArray, ByteArray>? = null
        var pmkidHit: Pair<ByteArray, ByteArray>? = null
        val kde = byteArrayOf(0xDD.toByte(), 0x10, 0, 0x0F, 0xAC.toByte(), 4)
        for ((sta, eapol) in eapolFor(frames, ap)) {
            val ki = ((eapol[5].toInt() and 0xFF) shl 8) or
                (eapol[6].toInt() and 0xFF)
            if (ki and 0x200 != 0) anonce = eapol.copyOfRange(17, 49)
            if (ki and 0x100 != 0 && ki and 0x200 == 0) msg2 = sta to eapol
            val kdLen = ((eapol[97].toInt() and 0xFF) shl 8) or
                (eapol[98].toInt() and 0xFF)
            if (99 + kdLen <= eapol.size) {
                val kd = eapol.copyOfRange(99, 99 + kdLen)
                var idx = -1
                for (i in 0..kd.size - kde.size) {
                    if (kd.copyOfRange(i, i + kde.size).contentEquals(kde)) {
                        idx = i; break
                    }
                }
                if (idx >= 0 && pmkidHit == null && idx + 22 <= kd.size)
                    pmkidHit = sta to kd.copyOfRange(idx + 6, idx + 22)
            }
        }
        val m2 = msg2
        val an = anonce
        if (m2 != null && an != null) {
            val (sta, eapol) = m2
            val snonce = eapol.copyOfRange(17, 49)
            val mic = eapol.copyOfRange(81, 97)
            val zeroed = eapol.copyOf()
            for (i in 81 until 97) zeroed[i] = 0
            return { pw -> check(pw, ssid, ap, sta, an, snonce, zeroed, mic) }
        }
        val pk = pmkidHit
        if (pk != null) {
            val (sta, pmkid) = pk
            return { pw -> checkPmkid(pw, ssid, ap, sta, pmkid) }
        }
        return null
    }

    private val SUFFIXES = listOf("", "1", "12", "123", "1234",
        "12345", "123456", "!", "@", "#", "007", "69", "99") +
        (1990..2026).map { it.toString() }

    private fun leet(w: String): String {
        val m = mapOf('a' to '4', 'e' to '3', 'i' to '1', 'o' to '0',
            's' to '5', 't' to '7', 'A' to '4', 'E' to '3', 'I' to '1',
            'O' to '0', 'S' to '5', 'T' to '7')
        return w.map { m[it] ?: it }.joinToString("")
    }

    /** Rule variants of one wordlist word (same rules as the
     *  Windows cracker): case changes, leet, digit/year suffixes. */
    fun mutate(word: String, full: Boolean = true): List<String> {
        val seen = LinkedHashSet<String>()
        val bases = mutableListOf(word, word.lowercase(),
            word.uppercase(),
            word.replaceFirstChar { it.uppercase() }, leet(word))
        for (base in bases) {
            if (base.length in 8..63) seen.add(base)
            if (full) for (suf in SUFFIXES.drop(1)) {
                val cand = base + suf
                if (cand.length in 8..63) seen.add(cand)
            }
        }
        return seen.toList()
    }

    /**
     * Crack every network in a capture file against a wordlist.
     * With rules on (default), each word is also tried in its rule
     * variants — same attacks as wifi_crack.py on Windows.
     * log receives progress lines. Returns BSSID -> password found.
     */
    fun crackAll(pcapPath: String, wordlistPath: String,
                 log: (String) -> Unit,
                 rules: Boolean = true): Map<String, String> {
        val frames = readPcap(pcapPath)
        val networks = beaconSsids(frames)
        log("${networks.size} networks in the file")
        val words = java.io.File(wordlistPath).readLines()
        val found = mutableMapOf<String, String>()
        for ((bssidHex, ssid) in networks) {
            val ap = bssidHex.split(":").map { it.toInt(16).toByte() }
                .toByteArray()
            val checker = checkerFor(frames, ssid, ap)
            if (checker == null) {
                log("$ssid: no handshake/PMKID captured — skip")
                continue
            }
            log("$ssid: cracking…")
            var hit: String? = null
            for (w in words) {
                val base = w.trim()
                val candidates = if (rules) mutate(base) else listOf(base)
                for (cand in candidates) {
                    if (cand.length in 8..63 && checker(cand)) {
                        hit = cand
                        break
                    }
                }
                if (hit != null) break
            }
            if (hit != null) {
                log("$ssid: PASSWORD FOUND: $hit")
                found[bssidHex] = hit
            }
        }
        return found
    }

    val CHARSETS = mapOf(
        "digits" to "0123456789",
        "lower" to "abcdefghijklmnopqrstuvwxyz",
        "upper" to "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "alpha" to "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "alnum" to "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    )

    /**
     * Bruteforce over charset + length range (the original's second
     * decrypt mode). Only practical for short lengths — same as the
     * desktop editions. Returns the found passphrase or null.
     */
    fun bruteforce(charset: String, minLen: Int, maxLen: Int,
                   check: (String) -> Boolean): String? {
        val chars = CHARSETS[charset] ?: charset
        for (n in minLen..maxLen) {
            val idx = IntArray(n)
            while (true) {
                val word = buildString { for (i in idx) append(chars[i]) }
                if (check(word)) return word
                var pos = n - 1
                while (pos >= 0) {
                    idx[pos]++
                    if (idx[pos] < chars.length) break
                    idx[pos] = 0
                    pos--
                }
                if (pos < 0) break
            }
        }
        return null
    }
}

private fun ByteArray.contentCompareTo(other: ByteArray): Int {
    for (i in indices) {
        if (i >= other.size) return 1
        val d = (this[i].toInt() and 0xFF) - (other[i].toInt() and 0xFF)
        if (d != 0) return d
    }
    return size - other.size
}
