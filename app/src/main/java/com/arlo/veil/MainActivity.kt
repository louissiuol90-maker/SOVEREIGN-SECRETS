package com.arlo.veil

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.SharedPreferences
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.HandlerThread
import android.view.Surface
import android.view.TextureView
import android.widget.ImageView
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val bg = Color.parseColor("#101418")
    private val card = Color.parseColor("#1B222B")
    private val bubbleMe = Color.parseColor("#00695C")
    private val textCol = Color.parseColor("#ECEFF1")
    private val muted = Color.parseColor("#90A4AE")
    private val accent = Color.parseColor("#26A69A")
    private val red = Color.parseColor("#E53935")

    private lateinit var prefs: SharedPreferences
    private lateinit var me: Crypto.Identity
    private val io = Executors.newSingleThreadExecutor()
    private val ui = Handler(Looper.getMainLooper())
    private var openContact: String? = null // contact id
    private var scanning = false
    private var camDevice: CameraDevice? = null
    private var camSession: CameraCaptureSession? = null
    private var imgReader: ImageReader? = null
    private var camThread: HandlerThread? = null
    @Volatile private var lastScanTry = 0L
    private val titleFont: Typeface by lazy {
        try { Typeface.createFromAsset(assets, "fonts/FasterOne-Regular.ttf") }
        catch (e: Exception) { Typeface.DEFAULT_BOLD }
    }
    private var statusLine = ""
    @Volatile private var polling = false

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun relay(): String = (prefs.getString("relay", "") ?: "").trim().trimEnd('/')
    private fun myName(): String = prefs.getString("name", "") ?: ""

    // ---------- storage (org.json in SharedPreferences) ----------
    private fun contacts(): JSONArray = try { JSONArray(prefs.getString("contacts", "[]")) } catch (e: Exception) { JSONArray() }
    private fun saveContacts(a: JSONArray) = prefs.edit().putString("contacts", a.toString()).apply()
    private fun messages(): JSONArray = try { JSONArray(prefs.getString("messages", "[]")) } catch (e: Exception) { JSONArray() }
    private fun saveMessages(a: JSONArray) = prefs.edit().putString("messages", a.toString()).apply()

    private fun loadSession(contactId: String): Ratchet.Session? {
        val all = try { JSONObject(prefs.getString("sessions", "{}")) } catch (e: Exception) { JSONObject() }
        val wrapped = all.optString(contactId, "")
        if (wrapped.isEmpty()) return null
        val plain = Crypto.unwrapString(wrapped) ?: return null
        return Ratchet.Session.deserialize(plain)
    }
    private fun saveSession(contactId: String, ses: Ratchet.Session) {
        val all = try { JSONObject(prefs.getString("sessions", "{}")) } catch (e: Exception) { JSONObject() }
        all.put(contactId, Crypto.wrapString(ses.serialize()))
        prefs.edit().putString("sessions", all.toString()).apply()
    }

    private fun addMessage(contactId: String, mine: Boolean, text: String, ts: Long, status: String, expiry: Long) {
        val a = messages()
        a.put(JSONObject().put("c", contactId).put("mine", mine).put("t", text)
            .put("ts", ts).put("s", status).put("exp", expiry))
        saveMessages(a)
    }

    private fun purgeExpired() {
        val now = System.currentTimeMillis()
        val a = messages(); val out = JSONArray(); var changed = false
        for (i in 0 until a.length()) {
            val m = a.getJSONObject(i)
            val exp = m.optLong("exp", 0)
            if (exp in 1..now) changed = true else out.put(m)
        }
        if (changed) saveMessages(out)
    }

    private fun contactName(id: String): String {
        val a = contacts()
        for (i in 0 until a.length()) { val c = a.getJSONObject(i); if (c.getString("id") == id) return c.optString("name", "Contact") }
        return "Unknown"
    }
    private fun contactDisappear(id: String): Long {
        val a = contacts()
        for (i in 0 until a.length()) { val c = a.getJSONObject(i); if (c.getString("id") == id) return c.optLong("disappear", 0) }
        return 0
    }

    // ---------- relay HTTP ----------
    private fun http(method: String, path: String, body: JSONObject?): JSONObject? {
        val base = relay(); if (base.isEmpty()) return null
        var conn: HttpURLConnection? = null
        return try {
            conn = URL(base + path).openConnection() as HttpURLConnection
            conn.requestMethod = method
            conn.connectTimeout = 8000; conn.readTimeout = 8000
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val txt = stream?.bufferedReader()?.readText() ?: ""
            if (code in 200..299 && txt.isNotBlank()) JSONObject(txt) else if (code in 200..299) JSONObject() else null
        } catch (e: Exception) { null } finally { conn?.disconnect() }
    }

    private fun register() {
        io.execute {
            http("POST", "/register", JSONObject().put("id", me.id))
            Crypto.legacyId(me.id)?.let { http("POST", "/register", JSONObject().put("id", it)) }
        }
    }

    private fun pollOnce() {
        if (relay().isEmpty()) return
        io.execute {
            var reachable = false; var got = 0
            for (ownId in listOfNotNull(me.id, Crypto.legacyId(me.id))) {
                val res = http("GET", "/poll?id=" + URLEncoder.encode(ownId, "UTF-8"), null) ?: continue
                reachable = true
                val items = res.optJSONArray("messages") ?: JSONArray()
                val ackIds = JSONArray()
                for (i in 0 until items.length()) {
                    val it = items.getJSONObject(i)
                    ackIds.put(it.getLong("mid"))
                    try {
                        val senderPoint = Crypto.parseId(it.getString("from")) ?: continue
                        val fromId = "sov1_" + Crypto.b64(senderPoint)
                        val blob = it.getString("blob")
                        val plain: ByteArray = if (blob.trimStart().startsWith("{")) {
                            val env = JSONObject(blob)
                            val header = Ratchet.Header(Crypto.unb64(env.getString("dh")),
                                env.getInt("pn"), env.getInt("n"), env.optBoolean("init", false))
                            var ses = loadSession(fromId)
                            if (header.init && (ses == null ||
                                (ses.sendInit && me.id > fromId))) {
                                // Simultaneous initiation tie-break: higher ID becomes responder.
                                ses = Ratchet.initResponder(me.privScalar, me.pubPoint, senderPoint, header.dhPub)
                            }
                            if (ses == null) continue
                            val r = Ratchet.decrypt(ses, me.privScalar, fromId, me.id, header,
                                Crypto.unb64(env.getString("ct"))) ?: continue
                            saveSession(fromId, r.second)
                            r.first
                        } else {
                            Crypto.decrypt(me, senderPoint, blob) // v0.1 legacy
                        }
                        val pp = JSONObject(String(plain, Charsets.UTF_8))
                        ensureContact(fromId, pp.optString("name", ""))
                        addMessage(fromId, false, pp.getString("text"),
                            pp.optLong("ts", System.currentTimeMillis()),
                            "received", pp.optLong("exp", 0))
                        got++
                    } catch (e: Exception) { /* undecryptable: ack anyway to clear queue */ }
                }
                if (ackIds.length() > 0) http("POST", "/ack", JSONObject().put("id", ownId).put("mids", ackIds))
            }
            if (!reachable) { setStatus("Relay unreachable — check URL in settings"); return@execute }
            if (got > 0) ui.post { purgeExpired(); render() }
            setStatus("Connected to relay")
        }
    }

    private fun ensureContact(id: String, name: String) {
        val a = contacts()
        for (i in 0 until a.length()) if (a.getJSONObject(i).getString("id") == id) return
        a.put(JSONObject().put("id", id).put("name", name.ifBlank { "Contact " + Crypto.fingerprintOf(Crypto.parseId(id)!!).take(9) }).put("disappear", 0))
        saveContacts(a)
    }

    private fun setStatus(s: String) { statusLine = s; ui.post { render() } }

    // ---------- UI helpers ----------
    private fun tv(s: String, size: Float = 15f, color: Int = textCol, bold: Boolean = false): TextView =
        TextView(this).apply {
            text = s; textSize = size; setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            setPadding(dp(4), dp(2), dp(4), dp(2))
        }

    private fun cardBox(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply { setColor(card); cornerRadius = dp(12).toFloat() }
        setPadding(dp(14), dp(12), dp(14), dp(12))
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { setMargins(dp(12), dp(6), dp(12), dp(6)) }
    }

    private fun btn(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label; setTextColor(Color.WHITE)
        background = GradientDrawable().apply { setColor(accent); cornerRadius = dp(10).toFloat() }
        setPadding(dp(14), dp(8), dp(14), dp(8))
        layoutParams = LinearLayout.LayoutParams(-2, -2).apply { setMargins(dp(4), dp(6), dp(4), dp(6)) }
        setOnClickListener { onClick() }
    }

    private fun input(hint: String, initial: String = "", multi: Boolean = false): EditText = EditText(this).apply {
        this.hint = hint; setText(initial); setTextColor(textCol); setHintTextColor(muted)
        background = GradientDrawable().apply { setColor(bg); cornerRadius = dp(8).toFloat(); setStroke(dp(1), muted) }
        setPadding(dp(10), dp(8), dp(10), dp(8))
        if (!multi) setSingleLine(true)
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { setMargins(dp(4), dp(6), dp(4), dp(6)) }
    }

    private fun copy(text: String, label: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = getSharedPreferences("veil", MODE_PRIVATE)
        me = Crypto.loadOrCreateIdentity(prefs)
        // Migrate stored veil1_ contact/message IDs to sov1_ (same keys).
        run {
            val a = contacts(); var changed = false
            for (i in 0 until a.length()) { val c = a.getJSONObject(i)
                Crypto.normalizeId(c.getString("id"))?.let { if (it != c.getString("id")) { c.put("id", it); changed = true } } }
            if (changed) saveContacts(a)
            val m = messages(); changed = false
            for (i in 0 until m.length()) { val mm = m.getJSONObject(i)
                Crypto.normalizeId(mm.getString("c"))?.let { if (it != mm.getString("c")) { mm.put("c", it); changed = true } } }
            if (changed) saveMessages(m)
        }
        purgeExpired(); register(); render()
    }

    override fun onResume() {
        super.onResume(); polling = true
        Thread {
            while (polling) { pollOnce(); try { Thread.sleep(5000) } catch (e: Exception) { } }
        }.start()
    }
    override fun onPause() { super.onPause(); polling = false; stopCamera() }

    private fun render() {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(bg) }
        val scroll = ScrollView(this).apply { addView(root) }
        if (scanning) renderScan(root)
        else if (openContact == null) renderHome(root) else renderChat(root, openContact!!)
        setContentView(scroll)
    }

    private fun renderHome(root: LinearLayout) {
        root.addView(tv("⚡ SOVEREIGN SECRETS ⚡", 24f, textCol, true).apply { setPadding(dp(16), dp(16), dp(16), dp(2)); typeface = titleFont })
        root.addView(tv("⚡ Sovereign Secrets — encrypted messaging. No phone number, no account. ⚡", 13f, muted).apply { setPadding(dp(16), 0, dp(16), dp(8)) })

        val idCard = cardBox()
        idCard.addView(tv("Your ID — share this so people can message you", 13f, muted, true))
        idCard.addView(tv(me.id, 12f).apply { setTextIsSelectable(true) })
        idCard.addView(tv("Fingerprint: " + me.fingerprint, 12f, muted))
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(btn("Copy my ID") { copy(me.id, "Sovereign Secrets ID") })
        row.addView(btn("Copy fingerprint") { copy(me.fingerprint, "Fingerprint") })
        idCard.addView(row)
        try {
            val matrix = QRCodeWriter().encode(me.id, BarcodeFormat.QR_CODE, 512, 512)
            val bmp = Bitmap.createBitmap(512, 512, Bitmap.Config.RGB_565)
            for (x in 0 until 512) for (y in 0 until 512)
                bmp.setPixel(x, y, if (matrix[x, y]) Color.BLACK else Color.WHITE)
            idCard.addView(ImageView(this).apply {
                setImageBitmap(bmp)
                layoutParams = LinearLayout.LayoutParams(dp(220), dp(220)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                    setMargins(dp(4), dp(8), dp(4), dp(4)) }
            })
            idCard.addView(tv("QR contains only your public ID — nothing else.", 12f, muted))
        } catch (e: Exception) { }
        root.addView(idCard)

        val setCard = cardBox()
        setCard.addView(tv("Settings", 15f, textCol, true))
        val nameIn = input("Display name", myName())
        val relayIn = input("Relay URL e.g. https://sovereign-secrets-relay.example.com", relay())
        setCard.addView(nameIn); setCard.addView(relayIn)
        setCard.addView(btn("Save") {
            prefs.edit().putString("name", nameIn.text.toString().trim())
                .putString("relay", relayIn.text.toString().trim()).apply()
            register(); pollOnce(); render()
            Toast.makeText(this, "Saved", Toast.LENGTH_SHORT).show()
        })
        if (relay().isEmpty()) setCard.addView(tv("No relay set — messages can't send/receive until you deploy the relay (see README) and paste its URL here.", 13f, red))
        else if (statusLine.isNotEmpty()) setCard.addView(tv(statusLine, 13f, muted))
        root.addView(setCard)

        val addCard = cardBox()
        addCard.addView(tv("Add contact", 15f, textCol, true))
        val idIn = input("Paste their Sovereign Secrets ID (sov1_…)", "", multi = true)
        val cnameIn = input("Name for them (optional)")
        addCard.addView(idIn); addCard.addView(cnameIn)
        addCard.addView(btn("⚡ Scan contact QR") {
            if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                scanning = true; render()
            } else requestPermissions(arrayOf(Manifest.permission.CAMERA), 7)
        })
        addCard.addView(btn("Add") {
            val point = Crypto.parseId(idIn.text.toString())
            when {
                point == null -> Toast.makeText(this, "That ID doesn't look valid", Toast.LENGTH_LONG).show()
                "sov1_" + Crypto.b64(point) == me.id -> Toast.makeText(this, "That's your own ID", Toast.LENGTH_LONG).show()
                else -> {
                    ensureContact("sov1_" + Crypto.b64(point), cnameIn.text.toString().trim())
                    render()
                }
            }
        })
        root.addView(addCard)

        root.addView(tv("Chats", 18f, textCol, true).apply { setPadding(dp(16), dp(12), dp(16), dp(4)) })
        val a = contacts()
        if (a.length() == 0) root.addView(tv("No contacts yet. Add one above, or share your ID.", 14f, muted).apply { setPadding(dp(16), dp(4), dp(16), dp(16)) })
        for (i in 0 until a.length()) {
            val c = a.getJSONObject(i); val id = c.getString("id")
            val box = cardBox()
            box.addView(tv(c.optString("name", "Contact"), 16f, textCol, true))
            box.addView(tv(Crypto.fingerprintOf(Crypto.parseId(id)!!), 12f, muted))
            box.setOnClickListener { openContact = id; render() }
            root.addView(box)
        }
        root.addView(tv("Sovereign Secrets v0.2 — Double Ratchet, not audited. Relay sees recipient ID, timing and size, never plaintext. No push notifications; polls every 5s while open.", 12f, muted)
            .apply { setPadding(dp(16), dp(12), dp(16), dp(24)) })
    }

    private fun renderChat(root: LinearLayout, contactId: String) {
        purgeExpired()
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; setPadding(dp(8), dp(10), dp(8), dp(4)) }
        head.addView(btn("‹ Back") { openContact = null; render() })
        val title = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        title.addView(tv(contactName(contactId), 18f, textCol, true))
        title.addView(tv(Crypto.fingerprintOf(Crypto.parseId(contactId)!!), 11f, muted))
        head.addView(title)
        root.addView(head)

        val dis = contactDisappear(contactId)
        val disLabel = when (dis) { 0L -> "Disappearing: off"; 60L -> "Disappearing: 1 min"; 3600L -> "Disappearing: 1 hour"; else -> "Disappearing: 1 day" }
        root.addView(btn(disLabel + " (tap to change)") {
            val next = when (dis) { 0L -> 60L; 60L -> 3600L; 3600L -> 86400L; else -> 0L }
            val a = contacts()
            for (i in 0 until a.length()) { val c = a.getJSONObject(i); if (c.getString("id") == contactId) c.put("disappear", next) }
            saveContacts(a); render()
        })

        val msgs = messages()
        var any = false
        val fmt = SimpleDateFormat("d MMM HH:mm", Locale.getDefault())
        for (i in 0 until msgs.length()) {
            val m = msgs.getJSONObject(i)
            if (m.getString("c") != contactId) continue
            any = true
            val mine = m.getBoolean("mine")
            val wrap = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = if (mine) Gravity.END else Gravity.START
                setPadding(dp(12), dp(3), dp(12), dp(3))
            }
            val bubble = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = GradientDrawable().apply { setColor(if (mine) bubbleMe else card); cornerRadius = dp(12).toFloat() }
                setPadding(dp(12), dp(8), dp(12), dp(8))
            }
            bubble.addView(tv(m.getString("t"), 15f))
            val meta = fmt.format(Date(m.optLong("ts", 0))) + if (mine) " · " + m.optString("s", "") else ""
            bubble.addView(tv(meta, 11f, muted))
            wrap.addView(bubble); root.addView(wrap)
        }
        if (!any) root.addView(tv("No messages yet. Say g'day — it's encrypted end to end.", 14f, muted).apply { setPadding(dp(16), dp(16), dp(16), dp(16)) })

        val compose = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; setPadding(dp(8), dp(8), dp(8), dp(16)) }
        val msgIn = input("Message…", "", multi = true).apply {
            layoutParams = LinearLayout.LayoutParams(0, -2, 1f).apply { setMargins(dp(4), dp(6), dp(4), dp(6)) }
        }
        compose.addView(msgIn)
        compose.addView(btn("Send") {
            val text = msgIn.text.toString().trim()
            if (text.isEmpty()) return@btn
            if (relay().isEmpty()) { Toast.makeText(this, "Set a relay URL first (home screen)", Toast.LENGTH_LONG).show(); return@btn }
            val ts = System.currentTimeMillis()
            val expiry = if (dis > 0) ts + dis * 1000 else 0
            addMessage(contactId, true, text, ts, "sending…", expiry)
            render()
            io.execute {
                val plain = JSONObject().put("text", text).put("ts", ts).put("exp", expiry)
                    .put("name", myName()).toString().toByteArray(Charsets.UTF_8)
                val ses = loadSession(contactId) ?: Ratchet.initInitiator(
                    me.privScalar, me.pubPoint, Crypto.parseId(contactId)!!)
                val (header, ct) = Ratchet.encrypt(ses, me.id, contactId, plain)
                saveSession(contactId, ses)
                val blob = JSONObject().put("v", 2).put("init", header.init)
                    .put("dh", Crypto.b64(header.dhPub)).put("pn", header.pn)
                    .put("n", header.n).put("ct", Crypto.b64(ct)).toString()
                val res = http("POST", "/send", JSONObject().put("from", me.id).put("to", contactId).put("blob", blob))
                // update status of that message
                val a = messages()
                for (i in a.length() - 1 downTo 0) {
                    val m = a.getJSONObject(i)
                    if (m.getString("c") == contactId && m.getBoolean("mine") && m.optLong("ts") == ts) {
                        m.put("s", if (res != null) "sent to relay" else "failed — relay unreachable"); break
                    }
                }
                saveMessages(a); ui.post { render() }
            }
        })
        root.addView(compose)
    }

    // ---------- QR scanning (Camera2 + ZXing, on-device only) ----------
    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == 7 && grantResults.isNotEmpty() &&
            grantResults[0] == PackageManager.PERMISSION_GRANTED) { scanning = true; render() }
        else if (requestCode == 7) Toast.makeText(this, "Camera permission needed to scan", Toast.LENGTH_LONG).show()
    }

    private fun renderScan(root: LinearLayout) {
        root.addView(tv("⚡ Scan contact QR ⚡", 20f, textCol, true).apply {
            setPadding(dp(16), dp(16), dp(16), dp(8)); typeface = titleFont })
        val tex = TextureView(this).apply {
            layoutParams = LinearLayout.LayoutParams(-1, dp(420))
        }
        root.addView(tex)
        root.addView(btn("Cancel") { scanning = false; stopCamera(); render() })
        root.addView(tv("Point at their Sovereign Secrets QR. Decoding happens on this phone only.", 13f, muted)
            .apply { setPadding(dp(16), dp(8), dp(16), dp(16)) })
        if (tex.isAvailable) startCamera(tex)
        else tex.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) = startCamera(tex)
            override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {}
            override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean { stopCamera(); return true }
            override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}
        }
    }

    private fun stopCamera() {
        try { camSession?.close() } catch (e: Exception) {}
        try { camDevice?.close() } catch (e: Exception) {}
        try { imgReader?.close() } catch (e: Exception) {}
        camSession = null; camDevice = null; imgReader = null
        camThread?.quitSafely(); camThread = null
    }

    private fun startCamera(tex: TextureView) {
        if (camDevice != null) return
        try {
            val manager = getSystemService(Context.CAMERA_SERVICE) as CameraManager
            val camId = manager.cameraIdList.firstOrNull { id ->
                manager.getCameraCharacteristics(id)
                    .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: manager.cameraIdList.firstOrNull() ?: return
            camThread = HandlerThread("qr-scan").apply { start() }
            val handler = Handler(camThread!!.looper)
            imgReader = ImageReader.newInstance(1280, 720, ImageFormat.YUV_420_888, 2)
            imgReader!!.setOnImageAvailableListener({ reader ->
                val image = try { reader.acquireLatestImage() } catch (e: Exception) { null }
                if (image != null) {
                    try { tryDecode(image) } catch (e: Exception) {} finally { image.close() }
                }
            }, handler)
            val st = tex.surfaceTexture ?: return
            st.setDefaultBufferSize(1280, 720)
            val previewSurface = Surface(st)
            if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
            manager.openCamera(camId, object : CameraDevice.StateCallback() {
                override fun onOpened(device: CameraDevice) {
                    camDevice = device
                    try {
                        device.createCaptureSession(listOf(previewSurface, imgReader!!.surface),
                            object : CameraCaptureSession.StateCallback() {
                                override fun onConfigured(session: CameraCaptureSession) {
                                    camSession = session
                                    val req = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                                    req.addTarget(previewSurface); req.addTarget(imgReader!!.surface)
                                    req.set(CaptureRequest.CONTROL_AF_MODE,
                                        CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                                    session.setRepeatingRequest(req.build(), null, handler)
                                }
                                override fun onConfigureFailed(session: CameraCaptureSession) {}
                            }, handler)
                    } catch (e: Exception) {}
                }
                override fun onDisconnected(device: CameraDevice) { device.close() }
                override fun onError(device: CameraDevice, error: Int) { device.close() }
            }, handler)
        } catch (e: Exception) {
            ui.post { Toast.makeText(this, "Camera unavailable", Toast.LENGTH_LONG).show() }
        }
    }

    private fun tryDecode(image: android.media.Image) {
        val now = System.currentTimeMillis()
        if (now - lastScanTry < 300) return
        lastScanTry = now
        val plane = image.planes[0]
        val buf = plane.buffer
        val w = image.width; val h = image.height
        val rowStride = plane.rowStride
        val data = ByteArray(w * h)
        val row = ByteArray(rowStride)
        for (y in 0 until h) {
            buf.position(y * rowStride)
            buf.get(row, 0, minOf(rowStride, buf.remaining()))
            System.arraycopy(row, 0, data, y * w, w)
        }
        val candidates = listOf(
            PlanarYUVLuminanceSource(data, w, h, 0, 0, w, h, false),
            PlanarYUVLuminanceSource(rotate90(data, w, h), h, w, 0, 0, h, w, false))
        for (src in candidates) {
            try {
                val result = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(src)))
                val point = Crypto.parseId(result.text)
                if (point != null) {
                    val id = "sov1_" + Crypto.b64(point)
                    ui.post {
                        scanning = false; stopCamera()
                        if (id == me.id) Toast.makeText(this, "That's your own ID", Toast.LENGTH_LONG).show()
                        else { ensureContact(id, ""); Toast.makeText(this, "Contact added ⚡", Toast.LENGTH_SHORT).show() }
                        render()
                    }
                    return
                }
            } catch (e: Exception) { /* no QR in frame */ }
        }
    }

    private fun rotate90(data: ByteArray, w: Int, h: Int): ByteArray {
        val out = ByteArray(w * h)
        for (y in 0 until h) for (x in 0 until w) out[x * h + (h - 1 - y)] = data[y * w + x]
        return out
    }
}
