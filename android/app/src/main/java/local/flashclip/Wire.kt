package local.flashclip

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.charset.CharacterCodingException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLSocket

internal val HELLO = byteArrayOf(70, 67, 76, 49)
internal val DISCOVERY_QUERY = "FCLQ1".toByteArray(Charsets.US_ASCII)
internal val DISCOVERY_ANSWER = "FCLR1".toByteArray(Charsets.US_ASCII)
internal const val DISCOVERY_PORT = 45882
internal const val CHUNK = 64 * 1024
internal const val MAX_FILES = 128
internal const val MAX_BYTES = 2048L * 1024 * 1024
internal val RANDOM = SecureRandom()

internal class RemoteRejection(message: String) : IOException(message)
internal class LinkUnavailable(message: String) : IOException(message)

internal class Wire(socket: SSLSocket) {
    val input = DataInputStream(BufferedInputStream(socket.inputStream, 8 * 1024))
    val output = DataOutputStream(BufferedOutputStream(socket.outputStream, CHUNK))

    fun bytes(count: Int): ByteArray = ByteArray(count).also(input::readFully)

    fun response(): String {
        val status = input.readUnsignedByte()
        val length = input.readUnsignedShort()
        if (status !in 0..1 || length > 1024) throw IOException("Invalid FlashClip response.")
        val message = decode(bytes(length))
        if (status != 0) throw RemoteRejection(message.ifBlank { "Windows rejected the request." })
        return message
    }

    fun string(value: String, limit: Int) {
        val data = value.toByteArray(Charsets.UTF_8)
        if (data.size > limit) throw IOException("File or device information is too long.")
        output.writeShort(data.size)
        output.write(data)
    }
}

internal fun decode(bytes: ByteArray): String = try {
    Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
} catch (error: CharacterCodingException) {
    throw IOException("Invalid text from FlashClip.", error)
}

internal fun randomBytes(length: Int): ByteArray = ByteArray(length).also(RANDOM::nextBytes)

internal fun proof(secret: ByteArray, server: Boolean, client: ByteArray, nonce: ByteArray, fingerprint: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(secret, "HmacSHA256"))
        doFinal(HELLO + byteArrayOf(if (server) 1 else 2) + client + nonce + fingerprint)
    }

internal fun equal(left: ByteArray, right: ByteArray): Boolean = MessageDigest.isEqual(left, right)

