package local.flashclip

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.util.Log

internal class ShareActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        val shareStarted = SystemClock.elapsedRealtime()
        super.onCreate(savedInstanceState)
        val engine = (application as FlashClipApp).engine
        if (engine.laptop != null && engine.keepReady) runCatching { LinkService.start(this) }
        engine.send(intent, shareStarted) { result ->
            if (isDestroyed || isFinishing) return@send
            result.onSuccess { elapsed ->
                Log.i("FlashClip", "Share-to-clipboard confirmation: ${elapsed} ms")
                finish()
            }.onFailure { error ->
                val message = when (error) {
                    is SecurityException -> "Android did not grant FlashClip access to this file."
                    is java.net.SocketException, is java.net.SocketTimeoutException ->
                        "Windows disconnected before confirming the clipboard. Share again if the files are missing."
                    else -> error.message ?: "Could not send the share to Windows."
                }
                val dialog = AlertDialog.Builder(this)
                    .setTitle("FlashClip")
                    .setMessage(message)
                    .setPositiveButton("Close") { _, _ -> finish() }
                    .setNeutralButton("Open FlashClip") { _, _ ->
                        startActivity(Intent(this, MainActivity::class.java))
                        finish()
                    }
                    .setOnCancelListener { finish() }
                    .create()
                dialog.show()
            }
        }
    }
}

