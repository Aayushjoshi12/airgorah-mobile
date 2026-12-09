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
