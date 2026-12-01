package local.flashclip

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import java.io.IOException
import java.io.InputStream

internal data class SharedFile(val name: String, val mime: String, val size: Long, val open: () -> InputStream)

internal object SharedFiles {
    private val windowsReserved = Regex("^(CON|PRN|AUX|NUL|CONIN\\$|CONOUT\\$|COM[1-9¹²³]|LPT[1-9¹²³])$", RegexOption.IGNORE_CASE)

    fun read(context: Context, intent: Intent): List<SharedFile> {
        if (intent.action != Intent.ACTION_SEND && intent.action != Intent.ACTION_SEND_MULTIPLE)
            throw IOException("Choose a file or text from Android’s Share menu.")
        val uris = linkedSetOf<Uri>()
        if (intent.action == Intent.ACTION_SEND_MULTIPLE) {
            @Suppress("DEPRECATION")
            val streams = if (Build.VERSION.SDK_INT >= 33)
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
            streams?.let(uris::addAll)
        } else {
            @Suppress("DEPRECATION")
            val uri = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            uri?.let(uris::add)
        }
        intent.clipData?.let { clip ->
            for (index in 0 until clip.itemCount) clip.getItemAt(index).uri?.let(uris::add)
        }
        if (uris.size > MAX_FILES) throw IOException("Choose up to 128 files.")
        if (uris.isNotEmpty()) return uris.mapIndexed { index, uri -> entry(context.contentResolver, uri, index, intent.type) }

        throw IOException("FlashClip shares files. Select a file, image, or document and share it again.")
    }

    private fun entry(resolver: ContentResolver, uri: Uri, index: Int, fallbackMime: String?): SharedFile {
        if (uri.scheme != ContentResolver.SCHEME_CONTENT || uri.authority.isNullOrBlank())
            throw IOException("This app did not share a readable Android file.")
        var name: String? = null
        var size = -1L
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameColumn = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeColumn = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameColumn >= 0 && !cursor.isNull(nameColumn)) name = cursor.getString(nameColumn)
                if (sizeColumn >= 0 && !cursor.isNull(sizeColumn)) size = cursor.getLong(sizeColumn).coerceAtLeast(-1)
            }
        }
        val mime = resolver.getType(uri) ?: fallbackMime?.takeUnless { '*' in it } ?: "application/octet-stream"
        val extension = android.webkit.MimeTypeMap.getSingleton().getExtensionFromMimeType(mime)?.let { ".$it" }.orEmpty()
        return SharedFile(
            safeName(name ?: "Shared file " + (index + 1) + extension),
            mime.takeIf { it.toByteArray(Charsets.UTF_8).size <= 128 } ?: "application/octet-stream",
            size
        ) {
            resolver.openInputStream(uri) ?: throw IOException("Android could not read the shared file.")
        }
    }

    private fun safeName(input: String): String {
        val safe = buildString {
            for (character in input) append(if (character < ' ' || character in "<>:\"/\\|?*") '_' else character)
        }.trim().trimEnd('.').ifEmpty { "Shared file" }
        val extension = safe.substringAfterLast('.', "").takeIf { it.length in 1..24 && !safe.startsWith('.') }
        val suffix = extension?.let { ".$it" }.orEmpty()
        val stem = safe.removeSuffix(suffix)
        val prefix = if (windowsReserved.matches(stem.substringBefore('.').trimEnd())) "_" else ""
        val trimmed = stem.take(155 - prefix.length - suffix.length).trimEnd().trimEnd('.')
        val clean = trimmed.dropLast(if (trimmed.lastOrNull()?.isHighSurrogate() == true) 1 else 0).ifBlank { "Shared file" }
        return prefix + clean + suffix
    }
}

