package local.flashclip

import android.app.Application

internal class FlashClipApp : Application() {
    val engine by lazy { LinkEngine(this) }
}

