package com.arlo.veil

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.EllipticCurve
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Identity: EC P-256 keypair generated on-device.
 * Private scalar is stored AES-GCM-encrypted under an Android Keystore key
 * (the Keystore key never leaves the TEE/StrongBox where available).
 * Public key is the 65-byte uncompressed point; the contact ID is
 * "veil1_" + base64url(point). Fingerprint = SHA-256(point).
 *
 * Message encryption: ECDH(myPrivate, theirPublic) -> SHA-256 KDF over
 * shared secret + both public points (sorted) -> AES-256-GCM, random IV.
 * NOTE: static-static ECDH, no Double Ratchet yet (v2). See README.
 */
object Crypto {
    private const val KS_ALIAS = "veil_wrap_key"
    private val rnd = SecureRandom()

    fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    fun unb64(s: String): ByteArray = Base64.decode(s.trim(), Base64.URL_SAFE or Base64.NO_WRAP)

    private fun ecParams(): ECParameterSpec {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        return (kp.public as java.security.interfaces.ECPublicKey).params
    }

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(KS_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(
            KeyGenParameterSpec.Builder(KS_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return kg.generateKey()
    }

    class Identity(val pubPoint: ByteArray, val priv: PrivateKey, val privScalar: ByteArray) {
        val id: String get() = "sov1_" + b64(pubPoint)
        val fingerprint: String get() = fingerprintOf(pubPoint)
    }

    fun fingerprintOf(pubPoint: ByteArray): String {
        val h = MessageDigest.getInstance("SHA-256").digest(pubPoint)
        return h.take(16).joinToString("") { "%02x".format(it) }
            .chunked(4).joinToString(" ")
    }

    fun loadOrCreateIdentity(prefs: SharedPreferences): Identity {
        val storedPub = prefs.getString("pub", null)
        val storedPriv = prefs.getString("priv_enc", null)
        if (storedPub != null && storedPriv != null) {
            val raw = unb64(storedPriv)
            val iv = raw.copyOfRange(0, 12); val ct = raw.copyOfRange(12, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, iv))
            val scalar = cipher.doFinal(ct)
            val priv = KeyFactory.getInstance("EC").generatePrivate(
                ECPrivateKeySpec(BigInteger(1, scalar), ecParams())
            )
            return Identity(unb64(storedPub), priv, scalar)
        }
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rnd)
        val kp = kpg.generateKeyPair()
        val pub = kp.public as java.security.interfaces.ECPublicKey
        val point = ByteArray(65)
        point[0] = 4
        fun put(v: BigInteger, off: Int) {
            val b = v.toByteArray()
            val src = if (b.size > 32) b.copyOfRange(b.size - 32, b.size) else b
            System.arraycopy(src, 0, point, off + (32 - src.size), src.size)
        }
        put(pub.w.affineX, 1); put(pub.w.affineY, 33)
        val scalar = (kp.private as java.security.interfaces.ECPrivateKey).s.toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        val enc = cipher.iv + cipher.doFinal(scalar)
        prefs.edit().putString("pub", b64(point)).putString("priv_enc", b64(enc)).apply()
        var sc = scalar; if (sc.size>32) sc=sc.copyOfRange(sc.size-32,sc.size); if (sc.size<32) sc=ByteArray(32-sc.size)+sc
        return Identity(point, kp.private, sc)
    }

    fun normalizeId(id: String): String? = parseId(id)?.let { "sov1_" + b64(it) }
    fun legacyId(id: String): String? = parseId(id)?.let { "veil1_" + b64(it) }

    /** Encrypt a string at rest under the Keystore wrap key (session state). */
    fun wrapString(plain: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        return b64(cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8)))
    }
    fun unwrapString(blob: String): String? = try {
        val raw = unb64(blob)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, raw.copyOfRange(0,12)))
        String(cipher.doFinal(raw.copyOfRange(12, raw.size)), Charsets.UTF_8)
    } catch (e: Exception) { null }

    fun parseId(id: String): ByteArray? {
        val s = id.trim().removePrefix("sov1_").removePrefix("veil1_")
        return try {
            val b = unb64(s)
            if (b.size == 65 && b[0].toInt() == 4) b else null
        } catch (e: Exception) { null }
    }

    private fun publicFromPoint(point: ByteArray): PublicKey {
        val x = BigInteger(1, point.copyOfRange(1, 33))
        val y = BigInteger(1, point.copyOfRange(33, 65))
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), ecParams()))
    }

    private fun sharedKey(me: Identity, theirPoint: ByteArray): SecretKeySpec {
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(me.priv); ka.doPhase(publicFromPoint(theirPoint), true)
        val secret = ka.generateSecret()
        val a = me.pubPoint; val b = theirPoint
        // Canonical order both sides agree on: lexicographic by unsigned bytes.
        var cmp = 0
        for (i in a.indices) {
            cmp = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (cmp != 0) break
        }
        val first = if (cmp <= 0) a else b
        val second = if (cmp <= 0) b else a
        val md = MessageDigest.getInstance("SHA-256")
        md.update("veil-v1".toByteArray()); md.update(secret); md.update(first); md.update(second)
        return SecretKeySpec(md.digest(), "AES")
    }

    /** Returns base64url(iv || ciphertext). */
    fun encrypt(me: Identity, theirPoint: ByteArray, plaintext: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, sharedKey(me, theirPoint))
        return b64(cipher.iv + cipher.doFinal(plaintext))
    }

    fun decrypt(me: Identity, theirPoint: ByteArray, blob: String): ByteArray {
        val raw = unb64(blob)
        val iv = raw.copyOfRange(0, 12); val ct = raw.copyOfRange(12, raw.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, sharedKey(me, theirPoint), GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }
}
