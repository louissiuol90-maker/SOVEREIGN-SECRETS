package com.arlo.veil

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Double Ratchet (Signal-style), standard primitives only:
 * EC P-256 ECDH, HKDF-SHA256 (RFC 5869), HMAC-SHA256 chain KDF,
 * AES-256-GCM with key+IV derived from each unique message key.
 * Pure JVM (no Android APIs) so it is unit-testable off-device.
 *
 * Initial handshake ("X3DH-lite", no signed prekeys in v0.2):
 *   SK = HKDF( ECDH(myIdPriv, theirIdPub) || ECDH(myEphPriv, theirIdPub) )
 * The ephemeral ratchet pubkey travels in the header of initial messages;
 * the identity-ECDH component authenticates the claimed sender identity
 * (an impostor who doesn't hold the identity private key can't produce a
 * ciphertext the recipient can open). Responder's first ratchet keypair is
 * its identity keypair; it rotates to a fresh keypair on first reply.
 */
object Ratchet {
    private val rnd = SecureRandom()
    private const val MAX_SKIP = 100
    private const val MAX_SKIPPED_STORED = 1000

    fun b64(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    fun unb64(s: String): ByteArray = Base64.getUrlDecoder().decode(s.trim())

    // ---------- EC helpers ----------
    private val ecParams: ECParameterSpec by lazy {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        (kpg.generateKeyPair().public as java.security.interfaces.ECPublicKey).params
    }

    class KeyPair(val privScalar: ByteArray, val pubPoint: ByteArray)

    fun generateKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rnd)
        val kp = kpg.generateKeyPair()
        val pub = kp.public as java.security.interfaces.ECPublicKey
        val point = ByteArray(65); point[0] = 4
        fun put(v: BigInteger, off: Int) {
            val b = v.toByteArray()
            val src = if (b.size > 32) b.copyOfRange(b.size - 32, b.size) else b
            System.arraycopy(src, 0, point, off + (32 - src.size), src.size)
        }
        put(pub.w.affineX, 1); put(pub.w.affineY, 33)
        var scalar = (kp.private as java.security.interfaces.ECPrivateKey).s.toByteArray()
        if (scalar.size > 32) scalar = scalar.copyOfRange(scalar.size - 32, scalar.size)
        if (scalar.size < 32) scalar = ByteArray(32 - scalar.size) + scalar
        return KeyPair(scalar, point)
    }

    fun dh(privScalar: ByteArray, pubPoint: ByteArray): ByteArray {
        require(pubPoint.size == 65 && pubPoint[0].toInt() == 4) { "bad point" }
        val priv = KeyFactory.getInstance("EC").generatePrivate(
            ECPrivateKeySpec(BigInteger(1, privScalar), ecParams))
        val pub = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(
                BigInteger(1, pubPoint.copyOfRange(1, 33)),
                BigInteger(1, pubPoint.copyOfRange(33, 65))), ecParams))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(priv); ka.doPhase(pub, true)
        return ka.generateSecret()
    }

    // ---------- KDFs ----------
    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun hkdf(ikm: ByteArray, salt: ByteArray, info: String, len: Int): ByteArray {
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = ByteArray(len); var t = ByteArray(0); var done = 0; var counter = 1
        while (done < len) {
            t = hmac(prk, t + info.toByteArray(Charsets.UTF_8) + byteArrayOf(counter.toByte()))
            val n = minOf(t.size, len - done)
            System.arraycopy(t, 0, out, done, n); done += n; counter++
        }
        return out
    }

    /** Root KDF: (RK, DH out) -> (new RK, chain key) */
    private fun kdfRk(rk: ByteArray, dhOut: ByteArray): Pair<ByteArray, ByteArray> {
        val out = hkdf(dhOut, rk, "SovereignSecretsRatchet", 64)
        return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
    }

    /** Chain KDF: CK -> (message key, next CK). Signal constants 0x01/0x02. */
    private fun kdfCk(ck: ByteArray): Pair<ByteArray, ByteArray> =
        hmac(ck, byteArrayOf(0x01)) to hmac(ck, byteArrayOf(0x02))

    private fun aeadEncrypt(mk: ByteArray, ad: ByteArray, plaintext: ByteArray): ByteArray {
        val keyIv = hkdf(mk, ByteArray(0), "SovereignSecretsMsgKey", 44)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyIv.copyOfRange(0, 32), "AES"),
            GCMParameterSpec(128, keyIv.copyOfRange(32, 44)))
        cipher.updateAAD(ad)
        return cipher.doFinal(plaintext)
    }

    private fun aeadDecrypt(mk: ByteArray, ad: ByteArray, ciphertext: ByteArray): ByteArray {
        val keyIv = hkdf(mk, ByteArray(0), "SovereignSecretsMsgKey", 44)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyIv.copyOfRange(0, 32), "AES"),
            GCMParameterSpec(128, keyIv.copyOfRange(32, 44)))
        cipher.updateAAD(ad)
        return cipher.doFinal(ciphertext)
    }

    // ---------- Session ----------
    class Header(val dhPub: ByteArray, val pn: Int, val n: Int, val init: Boolean) {
        fun ad(senderId: String, recipientId: String): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update("sovereign-secrets-v2".toByteArray()); md.update(dhPub)
            md.update(byteArrayOf((pn ushr 24).toByte(), (pn ushr 16).toByte(), (pn ushr 8).toByte(), pn.toByte()))
            md.update(byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte()))
            md.update(if (init) byteArrayOf(1) else byteArrayOf(0))
            md.update(senderId.toByteArray()); md.update(recipientId.toByteArray())
            return md.digest()
        }
    }

    class Session {
        var rk: ByteArray = ByteArray(0)
        var cks: ByteArray? = null
        var ckr: ByteArray? = null
        var dhsPriv: ByteArray? = null   // null => dhs is identity key (responder pre-reply)
        var dhsPub: ByteArray = ByteArray(0)
        var dhrPub: ByteArray? = null
        var ns = 0; var nr = 0; var pn = 0
        var sendInit = false
        val skipped = LinkedHashMap<String, ByteArray>() // "dhB64:n" -> mk

        fun copy(): Session {
            val s = Session()
            s.rk = rk.copyOf(); s.cks = cks?.copyOf(); s.ckr = ckr?.copyOf()
            s.dhsPriv = dhsPriv?.copyOf(); s.dhsPub = dhsPub.copyOf(); s.dhrPub = dhrPub?.copyOf()
            s.ns = ns; s.nr = nr; s.pn = pn; s.sendInit = sendInit
            for ((k, v) in skipped) s.skipped[k] = v.copyOf()
            return s
        }

        fun serialize(): String {
            fun e(b: ByteArray?) = if (b == null) "" else b64(b)
            val sk = skipped.entries.joinToString(",") { it.key + "=" + b64(it.value) }
            return listOf("2", e(rk), e(cks), e(ckr), e(dhsPriv), e(dhsPub), e(dhrPub),
                ns.toString(), nr.toString(), pn.toString(), if (sendInit) "1" else "0", sk)
                .joinToString("|")
        }

        companion object {
            fun deserialize(s: String): Session? = try {
                val p = s.split("|")
                if (p.size != 12 || p[0] != "2") null else {
                    val ses = Session()
                    fun d(x: String): ByteArray? = if (x.isEmpty()) null else unb64(x)
                    ses.rk = unb64(p[1]); ses.cks = d(p[2]); ses.ckr = d(p[3])
                    ses.dhsPriv = d(p[4]); ses.dhsPub = unb64(p[5]); ses.dhrPub = d(p[6])
                    ses.ns = p[7].toInt(); ses.nr = p[8].toInt(); ses.pn = p[9].toInt()
                    ses.sendInit = p[10] == "1"
                    if (p[11].isNotEmpty()) for (entry in p[11].split(",")) {
                        val kv = entry.split("=", limit = 2)
                        ses.skipped[kv[0]] = unb64(kv[1])
                    }
                    ses
                }
            } catch (e: Exception) { null }
        }
    }

    private fun initialSecret(myIdPriv: ByteArray, myEphPriv: ByteArray?, theirIdPub: ByteArray,
                              theirEphPub: ByteArray?): ByteArray {
        // Initiator: dh1=DH(myId, theirId), dh2=DH(myEph, theirId)
        // Responder: dh1=DH(myId, theirId), dh2=DH(myId, theirEph)  (same values)
        val dh1 = dh(myIdPriv, theirIdPub)
        val dh2 = if (myEphPriv != null) dh(myEphPriv, theirIdPub) else dh(myIdPriv, theirEphPub!!)
        return hkdf(dh1 + dh2, ByteArray(0), "SovereignSecretsX3DHLite", 32)
    }

    fun initInitiator(myIdPriv: ByteArray, myIdPub: ByteArray, theirIdPub: ByteArray): Session {
        val eph = generateKeyPair()
        val sk = initialSecret(myIdPriv, eph.privScalar, theirIdPub, null)
        val s = Session()
        s.dhsPriv = eph.privScalar; s.dhsPub = eph.pubPoint; s.dhrPub = theirIdPub
        val (rk, cks) = kdfRk(sk, dh(eph.privScalar, theirIdPub))
        s.rk = rk; s.cks = cks; s.sendInit = true
        return s
    }

    fun initResponder(myIdPriv: ByteArray, myIdPub: ByteArray, theirIdPub: ByteArray,
                      theirEphPub: ByteArray): Session {
        val sk = initialSecret(myIdPriv, null, theirIdPub, theirEphPub)
        val s = Session()
        s.dhsPriv = null; s.dhsPub = myIdPub; s.dhrPub = theirEphPub
        val (rk, ckr) = kdfRk(sk, dh(myIdPriv, theirEphPub))
        s.rk = rk; s.ckr = ckr
        return s
    }

    /** Encrypt; mutates session (caller persists after). Returns header+ciphertext. */
    fun encrypt(s: Session, senderId: String, recipientId: String, plaintext: ByteArray): Pair<Header, ByteArray> {
        if (s.cks == null) {
            // Responder's first send: DH ratchet step with a fresh keypair.
            val kp = generateKeyPair()
            val (rk, cks) = kdfRk(s.rk, dh(kp.privScalar, s.dhrPub!!))
            s.rk = rk; s.cks = cks; s.dhsPriv = kp.privScalar; s.dhsPub = kp.pubPoint
            s.pn = s.ns; s.ns = 0
        }
        val (mk, nextCk) = kdfCk(s.cks!!)
        s.cks = nextCk
        val header = Header(s.dhsPub, s.pn, s.ns, s.sendInit)
        s.ns++
        return header to aeadEncrypt(mk, header.ad(senderId, recipientId), plaintext)
    }

    private fun skipMessageKeys(s: Session, until: Int) {
        if (s.ckr == null) return
        if (until - s.nr > MAX_SKIP) throw IllegalStateException("too many skipped")
        while (s.nr < until) {
            val (mk, nextCk) = kdfCk(s.ckr!!)
            s.ckr = nextCk
            if (s.skipped.size >= MAX_SKIPPED_STORED) {
                val first = s.skipped.keys.first(); s.skipped.remove(first)
            }
            s.skipped[b64(s.dhrPub!!) + ":" + s.nr] = mk
            s.nr++
        }
    }

    private fun dhRatchetStep(s: Session, header: Header, myIdPriv: ByteArray) {
        s.pn = s.ns; s.ns = 0; s.nr = 0
        s.dhrPub = header.dhPub
        val myPriv = s.dhsPriv ?: myIdPriv
        val (rk1, ckr) = kdfRk(s.rk, dh(myPriv, s.dhrPub!!))
        s.rk = rk1; s.ckr = ckr
        val kp = generateKeyPair()
        s.dhsPriv = kp.privScalar; s.dhsPub = kp.pubPoint
        val (rk2, cks) = kdfRk(s.rk, dh(kp.privScalar, s.dhrPub!!))
        s.rk = rk2; s.cks = cks
    }

    /**
     * Decrypt on a copy; returns (plaintext, newSession) or null on failure
     * (session left untouched by caller in that case).
     */
    fun decrypt(sIn: Session, myIdPriv: ByteArray, senderId: String, recipientId: String,
                header: Header, ciphertext: ByteArray): Pair<ByteArray, Session>? {
        val s = sIn.copy()
        return try {
            val skippedKey = b64(header.dhPub) + ":" + header.n
            val skippedMk = s.skipped.remove(skippedKey)
            if (skippedMk != null) {
                return aeadDecrypt(skippedMk, header.ad(senderId, recipientId), ciphertext) to s
            }
            if (s.dhrPub == null || !header.dhPub.contentEquals(s.dhrPub)) {
                skipMessageKeys(s, header.pn)
                dhRatchetStep(s, header, myIdPriv)
            }
            skipMessageKeys(s, header.n)
            val (mk, nextCk) = kdfCk(s.ckr!!)
            s.ckr = nextCk; s.nr++
            val plain = aeadDecrypt(mk, header.ad(senderId, recipientId), ciphertext)
            s.sendInit = false
            plain to s
        } catch (e: Exception) { null }
    }
}
