package local.flashclip

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder

internal class LinkService : Service() {
    private var running = false
    private val engine get() = (application as FlashClipApp).engine

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (engine.laptop == null || !engine.keepReady) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (!running) {
            val channel = getSystemService(NotificationManager::class.java)
            channel.createNotificationChannel(NotificationChannel(CHANNEL, "Windows connection", NotificationManager.IMPORTANCE_LOW))
            val open = PendingIntent.getActivity(
                this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notification = Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_flashclip)
                .setContentTitle("FlashClip")
                .setContentText("Keeping your Windows connection ready")
                .setContentIntent(open)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .build()
            if (Build.VERSION.SDK_INT >= 29)
                startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
            else startForeground(1, notification)
            running = true
            engine.foreground(true)
        }
        return START_STICKY
    }

    override fun onDestroy() {
        if (running) engine.foreground(false)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL = "flashclip_connection"

        fun start(context: Context) {
            context.startForegroundService(Intent(context, LinkService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, LinkService::class.java))
        }
    }
}

