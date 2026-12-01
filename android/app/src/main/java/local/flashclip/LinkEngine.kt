package local.flashclip

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.net.Socket
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

internal class LinkEngine(private val context: Context) {
    private class Link(val endpoint: Endpoint, val socket: SSLSocket, val wire: Wire) : Closeable {
        @Volatile var progress = SystemClock.elapsedRealtime()
        override fun close() { runCatching { socket.close() } }
    }

    private val main = Handler(Looper.getMainLooper())
    private val worker = ScheduledThreadPoolExecutor(1) { task -> Thread(task, "FlashClip link") }
    private val wakeQueued = AtomicBoolean()
    private val transfers = AtomicInteger()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val store = PairStore(context)
    @Volatile var laptop = store.load()
        private set
    @Volatile var status = if (laptop == null) "No paired Windows computer" else "Waiting for Windows"
        private set
    @Volatile private var link: Link? = null
    @Volatile private var foreground = false
    private var cached: Endpoint? = null
    private var retryAt = 0L
    private var backoff = 1_000L
    private var revoked = false
    private val network = LocalNetwork(context, ::networkChanged)

    init {
        worker.scheduleWithFixedDelay({ runCatching { maintain() } }, 0, 2500, TimeUnit.MILLISECONDS)
    }

    var keepReady: Boolean
        get() = store.keepReady
        set(value) { store.keepReady = value; notifyListeners() }

    fun observe(listener: () -> Unit) { listeners += listener; listener() }
    fun remove(listener: () -> Unit) { listeners -= listener }

    fun foreground(running: Boolean) {
        foreground = running
        worker.execute {
            if (foreground) {
                retryAt = 0
                maintain()
            } else {
                closeLink()
                setStatus(if (laptop == null) "No paired Windows computer" else "Background connection paused")
            }
        }
    }

    fun pair(code: String, name: String, done: (Result<Unit>) -> Unit) {
        worker.execute {
            val result = runCatching {
                if (laptop != null) throw IOException("Forget the current computer before pairing another.")
                val decoded = try {
                    Base64.decode(code.filterNot(Char::isWhitespace), Base64.URL_SAFE or Base64.NO_WRAP)
                } catch (_: IllegalArgumentException) { throw IOException("Enter the one-time pairing code from Windows.") }
                if (decoded.size != 20) throw IOException("Enter the one-time pairing code from Windows.")
                val selector = decoded.copyOfRange(0, 4)
                val secret = decoded.copyOfRange(4, 20)
                val endpoints = network.discover(selector)
                var failure: Exception = LinkUnavailable("Windows could not complete pairing.")
                for (endpoint in endpoints) {
                    try {
                        secure(endpoint, null).use { socket ->
                            val cert = socket.session.peerCertificates[0] as X509Certificate
                            val pin = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                            if (!equal(pin.copyOf(4), selector)) throw IOException("Windows identity did not match the code.")
                            val wire = Wire(socket)
                            val challenge = randomBytes(16)
                            wire.output.write(HELLO)
                            wire.output.writeByte(1)
                            wire.output.write(challenge)
                            wire.output.flush()
                            wire.response()
                            val nonce = wire.bytes(16)
                            if (!equal(wire.bytes(32), proof(secret, true, challenge, nonce, pin)))
                                throw IOException("The code did not authenticate Windows. Open a new pairing code and try again.")
                            wire.output.write(proof(secret, false, challenge, nonce, pin))
                            wire.string(name, 128)
                            wire.output.flush()
                            val computer = wire.response()
                            val paired = Laptop(pin, wire.bytes(32), computer)
                            store.save(paired)
                            laptop = paired
                            keepReady = true
                            revoked = false
                            cached = endpoint
                            retryAt = 0
                            setStatus("Connecting to " + paired.name)
                        }
                        return@runCatching
                    } catch (error: Exception) { failure = error }
                }
                throw failure
            }
            main.post { done(result) }
        }
    }

    fun forget(done: (Result<Unit>) -> Unit) {
        worker.execute {
            val result = runCatching {
                store.clear()
                laptop = null
                revoked = false
                cached = null
                closeLink()
                setStatus("No paired Windows computer")
            }
            main.post { done(result) }
        }
    }

    fun send(intent: Intent, started: Long, done: (Result<Int>) -> Unit) {
        if (transfers.incrementAndGet() > 8) {
            transfers.decrementAndGet()
            main.post { done(Result.failure(IOException("FlashClip is busy. Try sharing again shortly."))) }
            return
        }
        worker.execute {
            val result = runCatching {
                val paired = laptop ?: throw LinkUnavailable("Pair FlashClip with Windows first.")
                val files = SharedFiles.read(context, intent)
                if (files.any { it.size > MAX_BYTES } || files.sumOf { it.size.coerceAtLeast(0) } > MAX_BYTES)
                    throw IOException("The batch exceeds FlashClip’s 2 GiB maximum.")
                if (revoked) throw LinkUnavailable("Windows revoked this pairing. Forget the computer and pair again.")
                val connection = try { beginShare(paired, files) } catch (error: IOException) {
                    setStatus(if (revoked) "Pairing was revoked on Windows" else "Windows disconnected")
                    throw error
                }
                var completed = false
                connection.progress = SystemClock.elapsedRealtime()
                val watchdog = object : Runnable {
                    override fun run() {
                        if (SystemClock.elapsedRealtime() - connection.progress >= 35_000) connection.close()
                        else main.postDelayed(this, 3_000)
                    }
                }
                main.postDelayed(watchdog, 35_000)
                try {
                    val wire = connection.wire
                    val buffer = ByteArray(CHUNK)
                    var total = 0L
                    for (file in files) {
                        file.open().use { source ->
                            var remaining = file.size
                            while (file.size < 0 || remaining > 0) {
                                val want = if (file.size < 0) buffer.size else minOf(remaining, buffer.size.toLong()).toInt()
                                val read = source.read(buffer, 0, want)
                                if (read < 0 && file.size < 0) break
                                if (read < 0) throw EOFException("A shared file changed during the transfer.")
                                if (read == 0) throw IOException("Android could not read a shared file.")
                                total += read
                                if (total > MAX_BYTES) throw IOException("The batch exceeds FlashClip’s 2 GiB maximum.")
                                if (file.size < 0) wire.output.writeInt(read)
                                wire.output.write(buffer, 0, read)
                                remaining -= read
                                connection.progress = SystemClock.elapsedRealtime()
                            }
                            if (file.size < 0) wire.output.writeInt(0)
                            else if (source.read() != -1) throw IOException("A shared file changed during the transfer.")
                        }
                    }
                    wire.output.writeByte(0xa5)
                    wire.output.flush()
                    wire.response()
                    completed = true
                    val elapsed = (SystemClock.elapsedRealtime() - started).coerceIn(0, Int.MAX_VALUE.toLong()).toInt()
                    try {
                        wire.output.writeByte(3)
                        wire.output.writeInt(elapsed)
                        wire.output.flush()
                    } catch (_: IOException) { closeLink() }
                    elapsed
                } catch (error: IOException) {
                    closeLink()
                    setStatus("Waiting for Windows")
                    if (error is EOFException && error.message == null)
                        throw LinkUnavailable("Windows disconnected before confirming the clipboard. Share again if the files are missing.")
                    throw error
                } finally {
                    main.removeCallbacks(watchdog)
                    if (!completed || !foreground) closeLink()
                }
            }
            transfers.decrementAndGet()
            main.post { done(result) }
        }
    }

    private fun beginShare(paired: Laptop, files: List<SharedFile>): Link {
        val existing = link
        val connection = connect(paired)
        try {
            writeManifest(connection, files)
            return connection
        } catch (error: IOException) {
            closeLink()
            if (error is RemoteRejection || existing !== connection) throw error
        }
        // Until the final marker arrives, the receiver cannot commit this batch.
        val replacement = connect(paired)
        try {
            writeManifest(replacement, files)
            return replacement
        } catch (error: IOException) {
            closeLink()
            throw error
        }
    }

    private fun writeManifest(connection: Link, files: List<SharedFile>) {
        val wire = connection.wire
        connection.socket.soTimeout = 2_500
        try {
            wire.output.writeByte(2)
            wire.output.writeShort(files.size)
            for (file in files) {
                wire.string(file.name, 640)
                wire.string(file.mime, 128)
                wire.output.writeLong(file.size)
            }
            wire.output.flush()
            wire.response()
        } finally {
            if (!connection.socket.isClosed) connection.socket.soTimeout = 35_000
        }
    }

    private fun networkChanged(lost: android.net.Network?) {
        val existing = link
        if (lost != null && existing?.endpoint?.route?.network == lost) existing.close()
        if (wakeQueued.compareAndSet(false, true)) {
            worker.execute {
                wakeQueued.set(false)
                retryAt = 0
                maintain()
            }
        }
    }

    private fun maintain() {
        val paired = laptop ?: return
        if (!foreground || revoked) return
        val now = SystemClock.elapsedRealtime()
        if (now < retryAt) return
        try {
            val connection = connect(paired)
            if (now - connection.progress >= 15_000) {
                connection.socket.soTimeout = 2_500
                try {
                    connection.wire.output.writeByte(1)
                    connection.wire.output.flush()
                    connection.wire.response()
                    connection.progress = SystemClock.elapsedRealtime()
                } finally { connection.socket.soTimeout = 35_000 }
            }
            retryAt = 0
            backoff = 1_000
        } catch (_: IOException) {
            closeLink()
            setStatus(if (revoked) "Pairing was revoked on Windows" else "Windows disconnected")
            retryAt = SystemClock.elapsedRealtime() + backoff
            backoff = (backoff * 2).coerceAtMost(15_000)
        }
    }

    private fun connect(paired: Laptop): Link {
        link?.let { active ->
            if (!active.socket.isClosed && network.route(active.endpoint.route.network) == active.endpoint.route) return active
            closeLink()
        }
        val prior = cached
        if (prior != null && network.route(prior.route.network) == prior.route) {
            try { return authenticate(prior, paired) }
            catch (error: RemoteRejection) { throw error }
            catch (_: IOException) { cached = null }
        }
        val endpoints = network.discover(paired.pin.copyOf(4))
        var error: IOException = LinkUnavailable("Windows is unreachable.")
        for (endpoint in endpoints) {
            try { return authenticate(endpoint, paired) }
            catch (failure: RemoteRejection) { throw failure }
            catch (failure: IOException) { error = failure }
        }
        throw error
    }

    private fun authenticate(endpoint: Endpoint, paired: Laptop): Link {
        val socket = secure(endpoint, paired.pin)
        try {
            val wire = Wire(socket)
            wire.output.write(HELLO)
            wire.output.writeByte(2)
            wire.output.write(paired.token)
            wire.output.flush()
            try { wire.response() } catch (error: RemoteRejection) { revoked = true; throw error }
            socket.soTimeout = 35_000
            cached = endpoint
            val connection = Link(endpoint, socket, wire)
            link = connection
            setStatus("Connected to " + paired.name)
            return connection
        } catch (error: Exception) {
            runCatching { socket.close() }
            throw error
        }
    }

    private fun secure(endpoint: Endpoint, pin: ByteArray?): SSLSocket {
        val trust = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, auth: String?) =
                throw CertificateException("Unexpected client certificate.")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, auth: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("Windows identity is missing.")
                leaf.checkValidity()
                if (pin != null && !equal(pin, MessageDigest.getInstance("SHA-256").digest(leaf.encoded)))
                    throw CertificateException("Windows identity changed.")
            }
        }
        val raw = Socket()
        try {
            raw.tcpNoDelay = true
            raw.keepAlive = true
            raw.soTimeout = 3_500
            endpoint.route.network.bindSocket(raw)
            raw.connect(endpoint.address, 550)
            val factory = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), RANDOM) }.socketFactory
            val tls = factory.createSocket(raw, endpoint.address.hostString, endpoint.address.port, true) as SSLSocket
            tls.soTimeout = 3_500
            tls.enabledProtocols = tls.supportedProtocols.filter { it == "TLSv1.3" || it == "TLSv1.2" }.toTypedArray()
            tls.startHandshake()
            return tls
        } catch (error: Exception) {
            runCatching { raw.close() }
            throw error
        }
    }

    private fun closeLink() {
        link?.close()
        link = null
    }

    private fun setStatus(text: String) {
        if (status == text) return
        status = text
        notifyListeners()
    }

    private fun notifyListeners() = main.post { listeners.forEach { it() } }
}

