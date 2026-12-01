package local.flashclip

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal data class Laptop(val pin: ByteArray, val token: ByteArray, val name: String)

internal class PairStore(context: Context) {
    private val data = context.getSharedPreferences("flashclip", Context.MODE_PRIVATE)
    private val alias = "flashclip-pair"

    var keepReady: Boolean
        get() = data.getBoolean("keep_ready", true)
        set(value) { data.edit().putBoolean("keep_ready", value).apply() }

    fun load(): Laptop? {
        val encoded = data.getString("laptop", null) ?: return null
        return runCatching {
            val raw = Base64.decode(encoded, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, raw.copyOfRange(0, 12)))
            val clear = cipher.doFinal(raw, 12, raw.size - 12)
            Laptop(clear.copyOfRange(0, 32), clear.copyOfRange(32, 64), decode(clear.copyOfRange(64, clear.size)))
        }.getOrNull()
    }

    fun save(laptop: Laptop) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(true))
        val clear = laptop.pin + laptop.token + laptop.name.toByteArray(Charsets.UTF_8)
        val encrypted = try { cipher.iv + cipher.doFinal(clear) } finally { clear.fill(0) }
        if (!data.edit().putString("laptop", Base64.encodeToString(encrypted, Base64.NO_WRAP)).commit())
            throw IOException("Could not save the pairing on this phone.")
    }

    fun clear() {
        if (!data.edit().remove("laptop").commit()) throw IOException("Could not clear the saved phone pairing.")
    }

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(alias, null) as? SecretKey
        if (existing != null) return existing
        if (!create) throw IOException("The Android pairing key is unavailable.")
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build())
            generateKey()
        }
    }
}

