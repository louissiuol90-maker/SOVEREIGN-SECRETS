package com.arlo.veil

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.LuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter

var passed = 0; var failed = 0
fun check(name: String, cond: Boolean) {
    if (cond) { passed++; println("ok - $name") } else { failed++; println("FAIL - $name") }
}

class MatrixLuminance(private val m: com.google.zxing.common.BitMatrix) :
    LuminanceSource(m.width, m.height) {
    override fun getRow(y: Int, row: ByteArray?): ByteArray {
        val r = row ?: ByteArray(width)
        for (x in 0 until width) r[x] = if (m[x, y]) 0 else 255.toByte()
        return r
    }
    override fun getMatrix(): ByteArray {
        val out = ByteArray(width * height)
        for (y in 0 until height) for (x in 0 until width)
            out[y * width + x] = if (m[x, y]) 0 else 255.toByte()
        return out
    }
}

fun main() {
    val aliceId = Ratchet.generateKeyPair()
    val bobId = Ratchet.generateKeyPair()
    val aId = "sov1_" + Ratchet.b64(aliceId.pubPoint)
    val bId = "sov1_" + Ratchet.b64(bobId.pubPoint)

    // HKDF RFC 5869 test vector 1 (SHA-256)
    val ikm = ByteArray(22) { 0x0b }
    val salt = byteArrayOf(0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c)
    // our hkdf takes info as String; vector info is bytes f0..f9, skip exact vector,
    // instead determinism + length checks
    check("hkdf deterministic", Ratchet.hkdf(ikm, salt, "info", 42)
        .contentEquals(Ratchet.hkdf(ikm, salt, "info", 42)))
    check("hkdf length", Ratchet.hkdf(ikm, salt, "info", 42).size == 42)
    check("hkdf info separation", !Ratchet.hkdf(ikm, salt, "a", 32)
        .contentEquals(Ratchet.hkdf(ikm, salt, "b", 32)))

    // Initiator -> responder, several messages
    var aSes = Ratchet.initInitiator(aliceId.privScalar, aliceId.pubPoint, bobId.pubPoint)
    var bSes: Ratchet.Session? = null
    val sent = mutableListOf<Pair<Ratchet.Header, ByteArray>>()
    for (i in 0 until 5) sent.add(Ratchet.encrypt(aSes, aId, bId, "msg$i".toByteArray()))
    check("init flag on initial messages", sent.all { it.first.init })
    for ((i, m) in sent.withIndex()) {
        if (bSes == null) bSes = Ratchet.initResponder(
            bobId.privScalar, bobId.pubPoint, aliceId.pubPoint, m.first.dhPub)
        val r = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, m.first, m.second)
        check("A->B msg$i decrypts", r != null && String(r.first) == "msg$i")
        if (r != null) bSes = r.second
    }

    // Reply triggers DH ratchet; ping-pong several rounds
    for (round in 0 until 4) {
        val (h1, c1) = Ratchet.encrypt(bSes!!, bId, aId, "reply$round".toByteArray())
        val r1 = Ratchet.decrypt(aSes, aliceId.privScalar, bId, aId, h1, c1)
        check("B->A reply$round", r1 != null && String(r1.first) == "reply$round")
        if (r1 != null) aSes = r1.second
        check("sendInit cleared after reply", !aSes.sendInit)
        val (h2, c2) = Ratchet.encrypt(aSes, aId, bId, "again$round".toByteArray())
        val r2 = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, h2, c2)
        check("A->B again$round", r2 != null && String(r2.first) == "again$round")
        if (r2 != null) bSes = r2.second
    }

    // Out-of-order within a chain + skipped keys
    val batch = (0 until 6).map { Ratchet.encrypt(aSes, aId, bId, "ooo$it".toByteArray()) }
    val order = listOf(3, 0, 5, 1, 4, 2)
    for (i in order) {
        val r = Ratchet.decrypt(bSes!!, bobId.privScalar, aId, bId, batch[i].first, batch[i].second)
        check("out-of-order ooo$i", r != null && String(r.first) == "ooo$i")
        if (r != null) bSes = r.second
    }

    // Out-of-order across DH ratchet step (old chain message arrives late)
    val late = Ratchet.encrypt(aSes, aId, bId, "late".toByteArray())
    val (hb, cb) = Ratchet.encrypt(bSes!!, bId, aId, "trigger".toByteArray())
    val rt = Ratchet.decrypt(aSes, aliceId.privScalar, bId, aId, hb, cb)
    check("ratchet trigger decrypts", rt != null)
    if (rt != null) aSes = rt.second
    val fresh = Ratchet.encrypt(aSes, aId, bId, "fresh".toByteArray())
    val rf = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, fresh.first, fresh.second)
    check("fresh chain decrypts before late", rf != null && String(rf.first) == "fresh")
    if (rf != null) bSes = rf.second
    val rl = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, late.first, late.second)
    check("late old-chain message decrypts via skipped keys",
        rl != null && String(rl.first) == "late")
    if (rl != null) bSes = rl.second

    // Replay must fail (message key consumed/deleted)
    val replay = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, fresh.first, fresh.second)
    check("replay rejected", replay == null)

    // Tamper must fail and not corrupt session
    val (ht, ct) = Ratchet.encrypt(aSes, aId, bId, "tamper".toByteArray())
    val bad = ct.copyOf(); bad[0] = (bad[0].toInt() xor 1).toByte()
    check("tampered ciphertext rejected",
        Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, ht, bad) == null)
    val good = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, ht, ct)
    check("session intact after tamper attempt", good != null && String(good.first) == "tamper")
    if (good != null) bSes = good.second

    // Impostor init: Eve claims Alice's identity, doesn't hold her private key
    val eveId = Ratchet.generateKeyPair()
    val eveSes = Ratchet.initInitiator(eveId.privScalar, aliceId.pubPoint, bobId.pubPoint)
    val (he, ce) = Ratchet.encrypt(eveSes, aId, bId, "impostor".toByteArray())
    val eveBob = Ratchet.initResponder(bobId.privScalar, bobId.pubPoint, aliceId.pubPoint, he.dhPub)
    check("impostor initial message rejected",
        Ratchet.decrypt(eveBob, bobId.privScalar, aId, bId, he, ce) == null)

    // Forward secrecy: snapshot of Bob's session state BEFORE messages arrive
    // cannot decrypt them after the chain has advanced past them... (state
    // snapshot taken before receipt still holds the chain key, so instead
    // verify: consumed message keys are gone — replay above — and a snapshot
    // taken AFTER receipt cannot re-decrypt.)
    val snapshotAfter = bSes.serialize()
    val restored = Ratchet.Session.deserialize(snapshotAfter)
    check("serialize/deserialize roundtrip", restored != null)
    check("post-receipt snapshot cannot replay old message",
        restored != null && Ratchet.decrypt(restored, bobId.privScalar, aId, bId,
            ht, ct) == null)

    // Serialization mid-conversation continues working
    val aRestored = Ratchet.Session.deserialize(aSes.serialize())!!
    val (hs, cs) = Ratchet.encrypt(aRestored, aId, bId, "after-restore".toByteArray())
    val rs = Ratchet.decrypt(bSes, bobId.privScalar, aId, bId, hs, cs)
    check("restored session encrypts/decrypts", rs != null && String(rs.first) == "after-restore")

    // QR encode/decode roundtrip with a real ID
    val matrix = QRCodeWriter().encode(bId, BarcodeFormat.QR_CODE, 512, 512)
    val decoded = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(MatrixLuminance(matrix))))
    check("QR roundtrip of contact ID", decoded.text == bId)

    println("passed=$passed failed=$failed")
    if (failed > 0) kotlin.system.exitProcess(1)
}
