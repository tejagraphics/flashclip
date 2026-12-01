package local.flashclip

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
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
    private lateinit var words: List<EditText>
    private lateinit var wordGroup: LinearLayout
    private lateinit var pair: Button
    private lateinit var cancel: Button
    private lateinit var keep: Switch
    private var lastStage = LinkEngine.PairStage.Idle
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
            text = "On the same Wi-Fi, open FlashClip on Windows and click Generate pairing words. Then tap Find Windows here."
        })
        wordGroup = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        words = List(3) { index ->
            EditText(this).apply {
                id = View.generateViewId()
                hint = "Word " + (index + 1)
                setSingleLine(true)
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                filters = arrayOf(android.text.InputFilter.LengthFilter(90))
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                imeOptions = if (index < 2) EditorInfo.IME_ACTION_NEXT else EditorInfo.IME_ACTION_DONE
                if (index == 2) setOnEditorActionListener { _, action, _ ->
                    if (action == EditorInfo.IME_ACTION_DONE) { submitWords(); true } else false
                }
                wordGroup.addView(this)
            }
        }
        words.zipWithNext().forEach { (first, next) -> first.nextFocusForwardId = next.id; first.nextFocusDownId = next.id }
        wordGroup.addView(TextView(this).apply { text = "One word per box. To paste all three, use the first box." })
        pairGroup.addView(wordGroup)
        pair = Button(this).apply {
            setOnClickListener {
                if (engine.pairStage == LinkEngine.PairStage.Words) submitWords()
                else {
                    val name = Build.MODEL.filterNot(Char::isISOControl).trim().take(30).ifEmpty { "Android phone" }
                    engine.pair(name)
                }
            }
        }
        pairGroup.addView(pair)
        cancel = Button(this).apply { text = "Cancel pairing"; setOnClickListener { engine.cancelPairing() } }
        pairGroup.addView(cancel)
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

    private fun submitWords() {
        val entered = words.map { it.text.toString() }
        if (entered.first().isBlank()) {
            words.first().requestFocus()
            return
        }
        engine.enterWords(entered)
    }

    private fun forget() {
        AlertDialog.Builder(this)
            .setMessage("Remove the saved computer from this phone? To remove it on Windows too, open FlashClip and click Remove phone.")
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
        val stage = engine.pairStage
        status.text = if (paired || engine.pairHint.isEmpty()) engine.status else engine.pairHint
        pairGroup.visibility = if (paired) View.GONE else View.VISIBLE
        pairedGroup.visibility = if (paired) View.VISIBLE else View.GONE
        keep.isChecked = engine.keepReady
        wordGroup.visibility = if (stage == LinkEngine.PairStage.Words) View.VISIBLE else View.GONE
        pair.text = if (stage == LinkEngine.PairStage.Words) "Check words" else "Find Windows"
        pair.visibility = if (stage == LinkEngine.PairStage.Words || stage == LinkEngine.PairStage.Idle) View.VISIBLE else View.GONE
        cancel.visibility = if (stage == LinkEngine.PairStage.Idle) View.GONE else View.VISIBLE
        if (lastStage != stage) {
            if (stage == LinkEngine.PairStage.Words) words.first().requestFocus()
            else if (lastStage == LinkEngine.PairStage.Words) {
                val keyboard = getSystemService(InputMethodManager::class.java)
                keyboard.hideSoftInputFromWindow(wordGroup.windowToken, 0)
                words.forEach { it.text.clear() }
            }
            if (paired && stage == LinkEngine.PairStage.Idle && engine.keepReady) startLink()
            lastStage = stage
        }
    }

    private fun showError(message: String) {
        AlertDialog.Builder(this).setTitle("FlashClip").setMessage(message).setPositiveButton("OK", null).show()
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
}

