package local.flashclip

import java.security.MessageDigest
import java.util.Locale

internal object PairWords {
    private val words = listOf(
        "original", "baby", "parent", "set", "zombies", "grayson", "sonitor", "sonny", "soncrates",
        "soneybun", "songus", "goku", "henson", "songlasses", "khan", "kinsperson", "timmy", "clowns",
        "chum", "brainrot", "matey", "shon", "la", "woodrow", "jackson", "boss", "tucker", "playsta",
        "sahur", "toliver", "bison", "daughter", "harley", "steel", "sonch", "dyson", "sonopoly",
        "sonton", "sonflower", "sontario", "one"
    )

    fun hash(label: String, pin: ByteArray, first: ByteArray, second: ByteArray = byteArrayOf()): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(label.toByteArray(Charsets.US_ASCII) + pin + first + second)

    fun phrase(pin: ByteArray, server: ByteArray, phone: ByteArray): List<String> {
        var digest = hash("FlashClip/words/v2", pin, server, phone)
        val chosen = linkedSetOf<Int>()
        while (true) {
            for (byte in digest) {
                val number = byte.toInt() and 255
                if (number < 246) chosen.add(number % words.size)
                if (chosen.size == 3) return chosen.map(words::get)
            }
            digest = hash("FlashClip/more-words/v2", pin, digest)
        }
    }

    fun matches(input: List<String>, expected: List<String>): Boolean {
        val entries = input.map { it.filterNot(Char::isWhitespace).lowercase(Locale.ROOT) }
        return entries == expected ||
            (entries.drop(1).all(String::isEmpty) && entries.first() == expected.joinToString(""))
    }
}
