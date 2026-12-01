package local.flashclip

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.os.Build
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView

internal class MainActivity : Activity() {
    private val engine get() = (application as FlashClipApp).engine
    private lateinit var status: TextView
    private lateinit var pairGroup: LinearLayout
    private lateinit var pairedGroup: LinearLayout
    private lateinit var code: EditText
    private lateinit var pair: Button
    private lateinit var keep: Switch
    private var busy = false
    private val updater: () -> Unit = { update() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(29), dp(24), dp(28))
            if (Build.VERSION.SDK_INT >= 35) {
                setOnApplyWindowInsetsListener { view, insets ->
                    val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars())
                    view.setPadding(dp(24) + bars.left, dp(29) + bars.top, dp(24) + bars.right, dp(28) + bars.bottom)
                    insets
                }
            }
        }
        body.addView(TextView(this).apply { text = "FlashClip"; textSize = 31f })
        status = TextView(this).apply { textSize = 17f; setPadding(0, dp(9), 0, dp(23)) }
        body.addView(status)
        pairGroup = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        pairGroup.addView(TextView(this).apply {
            text = "Connect both devices to the same Wi-Fi. Open FlashClip Pair Phone from the Windows Start menu."
        })
        code = EditText(this).apply {
            hint = "One-time pairing code"
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        pairGroup.addView(code)
        pair = Button(this).apply { text = "Pair with Windows"; setOnClickListener { beginPairing() } }
        pairGroup.addView(pair)
        body.addView(pairGroup)

        pairedGroup = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        pairedGroup.addView(TextView(this).apply {
            text = "Choose FlashClip from the Android Share menu, then press Ctrl + V on Windows."
        })
        keep = Switch(this).apply {
            text = "Keep connection ready"
            minHeight = dp(48)
            setOnCheckedChangeListener { _, checked ->
                if (checked != engine.keepReady) {
                    engine.keepReady = checked
                    if (checked) startLink() else LinkService.stop(this@MainActivity)
                }
            }
        }
        pairedGroup.addView(keep)
        pairedGroup.addView(Button(this).apply { text = "Forget computer"; setOnClickListener { forget() } })
        body.addView(pairedGroup)
        setContentView(ScrollView(this).apply { addView(body) })
    }

    override fun onStart() {
        super.onStart()
        engine.observe(updater)
        if (engine.laptop != null && engine.keepReady) startLink()
    }

    override fun onStop() {
        engine.remove(updater)
        super.onStop()
    }

    private fun beginPairing() {
        if (busy) return
        busy = true
        update()
        val name = Build.MODEL.filterNot(Char::isISOControl).trim().take(30).ifEmpty { "Android phone" }
        engine.pair(code.text.toString(), name) { result ->
            if (isDestroyed || isFinishing) return@pair
            busy = false
            result.onSuccess {
                code.text.clear()
                if (hasWindowFocus()) startLink()
            }.onFailure { showError(it.message ?: "Pairing failed.") }
            update()
        }
    }

    private fun forget() {
        AlertDialog.Builder(this)
            .setMessage("Remove the saved computer from this phone? Revoke the phone from the Windows tray to close its pairing there.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Forget") { _, _ ->
                engine.forget { result ->
                    if (isDestroyed || isFinishing) return@forget
                    result.onSuccess { LinkService.stop(this) }
                        .onFailure { showError(it.message ?: "Could not remove the pairing.") }
                }
            }.show()
    }

    private fun startLink() {
        try { LinkService.start(this) }
        catch (_: IllegalStateException) { status.text = "Open FlashClip to resume the Windows connection." }
        catch (_: SecurityException) { status.text = "Android blocked the background Windows connection." }
    }

    private fun update() {
        val paired = engine.laptop != null
        status.text = if (busy) "Pairing with Windows…" else engine.status
        pairGroup.visibility = if (paired) View.GONE else View.VISIBLE
        pairedGroup.visibility = if (paired) View.VISIBLE else View.GONE
        keep.isChecked = engine.keepReady
        pair.isEnabled = !busy
        code.isEnabled = !busy
    }

    private fun showError(message: String) {
        AlertDialog.Builder(this).setTitle("FlashClip").setMessage(message).setPositiveButton("OK", null).show()
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}

