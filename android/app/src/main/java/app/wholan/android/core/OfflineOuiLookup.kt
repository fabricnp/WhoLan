package app.wholan.android.core

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.util.Locale

/**
 * IEEE MAC registration block length matched in SQLite (`assets/oui.db`).
 */
enum class OuiPrefixType(val hexLength: Int) {
    MA_S(9),
    MA_M(7),
    MA_L(6),
}

/**
 * Result of resolving a MAC address against randomized-bit rules and IEEE OUI blocks.
 */
sealed interface OuiLookupResult {
    data class Vendor(
        val vendorName: String,
        val matchedPrefix: String,
        val prefixType: OuiPrefixType,
    ) : OuiLookupResult

    data object RandomizedMac : OuiLookupResult
    data object Unknown : OuiLookupResult
}

internal interface OuiPrefixDatabase : Closeable {
    fun findMatchingPrefixes(prefixes: List<String>): Map<String, String>
}

/**
 * Offline read-only IEEE OUI (MA-S / MA-M / MA-L) lookup backed by bundled `assets/oui.db`.
 *
 * Detects locally administered randomized MAC addresses before consulting the SQLite database
 * so synthetic local MACs are never misattributed to real hardware vendors.
 */
class OfflineOuiLookup internal constructor(
    private val prefixDatabase: OuiPrefixDatabase,
) : Closeable {

    constructor(context: Context, assetName: String = DEFAULT_ASSET_NAME) : this(
        AndroidAssetOuiDatabase(context.applicationContext, assetName)
    )

    /**
     * Resolves a MAC address into either [OuiLookupResult.RandomizedMac],
     * [OuiLookupResult.Vendor], or [OuiLookupResult.Unknown].
     */
    fun lookup(mac: String): OuiLookupResult {
        val hex = toCompactUppercaseHex(mac) ?: return OuiLookupResult.Unknown
        if (hex.length != COMPACT_MAC_HEX_LENGTH) return OuiLookupResult.Unknown

        if (hex[1] in RANDOMIZED_SECOND_NIBBLES) {
            return OuiLookupResult.RandomizedMac
        }

        val candidates = extractCandidatePrefixes(hex)
        val matches = runCatching { prefixDatabase.findMatchingPrefixes(candidates) }
            .getOrDefault(emptyMap())

        // Match most-specific registry first: MA-S (36-bit) -> MA-M (28-bit) -> MA-L (24-bit).
        for ((type, prefix) in ORDERED_TYPES.zip(candidates)) {
            val vendor = matches[prefix]
            if (!vendor.isNullOrBlank()) {
                return OuiLookupResult.Vendor(
                    vendorName = vendor,
                    matchedPrefix = prefix,
                    prefixType = type,
                )
            }
        }
        return OuiLookupResult.Unknown
    }

    override fun close() {
        runCatching { prefixDatabase.close() }
    }

    companion object {
        const val DEFAULT_ASSET_NAME = "oui.db"
        private const val COMPACT_MAC_HEX_LENGTH = 12
        private val RANDOMIZED_SECOND_NIBBLES = setOf('2', '6', 'A', 'E')
        private val ORDERED_TYPES = listOf(
            OuiPrefixType.MA_S,
            OuiPrefixType.MA_M,
            OuiPrefixType.MA_L,
        )

        /**
         * Normalizes any colon, hyphen, dot, or bare 12-hex-digit MAC to uppercase
         * `AA:BB:CC:DD:EE:FF`, or returns `null` if invalid.
         */
        fun normalizeMac(rawMac: String): String? {
            val hex = toCompactUppercaseHex(rawMac) ?: return null
            if (hex.length != COMPACT_MAC_HEX_LENGTH) return null
            return buildString(17) {
                for (i in 0 until 6) {
                    if (i > 0) append(':')
                    append(hex[i * 2])
                    append(hex[i * 2 + 1])
                }
            }
        }

        /**
         * Returns `true` when [rawMac] is a valid 48-bit MAC whose second hex character
         * of the first octet is `2`, `6`, `A`, or `E` (locally administered unicast).
         */
        fun isRandomizedMac(rawMac: String): Boolean {
            val hex = toCompactUppercaseHex(rawMac) ?: return false
            return hex.length == COMPACT_MAC_HEX_LENGTH && hex[1] in RANDOMIZED_SECOND_NIBBLES
        }

        internal fun extractCandidatePrefixes(compactHex: String): List<String> = listOf(
            compactHex.substring(0, OuiPrefixType.MA_S.hexLength),
            compactHex.substring(0, OuiPrefixType.MA_M.hexLength),
            compactHex.substring(0, OuiPrefixType.MA_L.hexLength),
        )

        private fun toCompactUppercaseHex(rawMac: String): String? {
            if (rawMac.isBlank()) return null
            val sb = StringBuilder(COMPACT_MAC_HEX_LENGTH)
            for (ch in rawMac) {
                when {
                    ch in '0'..'9' || ch in 'A'..'F' -> sb.append(ch)
                    ch in 'a'..'f' -> sb.append(ch.uppercaseChar())
                    ch == ':' || ch == '-' || ch == '.' || ch.isWhitespace() -> Unit
                    else -> return null
                }
                if (sb.length > COMPACT_MAC_HEX_LENGTH) return null
            }
            return sb.toString()
        }
    }
}

private class AndroidAssetOuiDatabase(
    private val appContext: Context,
    private val assetName: String,
) : OuiPrefixDatabase {

    private val lock = Any()

    @Volatile
    private var database: SQLiteDatabase? = null

    @Volatile
    private var closed = false

    override fun findMatchingPrefixes(prefixes: List<String>): Map<String, String> {
        if (prefixes.isEmpty() || closed) return emptyMap()
        val db = getOrOpenDatabase() ?: return emptyMap()
        val placeholders = prefixes.joinToString(separator = ",") { "?" }
        val sql = "SELECT prefix, vendor FROM oui_prefixes WHERE prefix IN ($placeholders)"
        val args = prefixes.toTypedArray()

        val result = HashMap<String, String>(prefixes.size)
        db.rawQuery(sql, args).use { cursor ->
            val prefixCol = cursor.getColumnIndex("prefix")
            val vendorCol = cursor.getColumnIndex("vendor")
            if (prefixCol < 0 || vendorCol < 0) return emptyMap()
            while (cursor.moveToNext()) {
                val key = cursor.getString(prefixCol)?.uppercase(Locale.US)
                val vendor = cursor.getString(vendorCol)
                if (!key.isNullOrEmpty() && !vendor.isNullOrBlank()) {
                    result[key] = vendor
                }
            }
        }
        return result
    }

    override fun close() {
        synchronized(lock) {
            closed = true
            runCatching { database?.close() }
            database = null
        }
    }

    private fun getOrOpenDatabase(): SQLiteDatabase? {
        database?.takeIf { it.isOpen }?.let { return it }
        synchronized(lock) {
            if (closed) return null
            database?.takeIf { it.isOpen }?.let { return it }

            val dbFile = ensureExtractedDatabaseFile() ?: return null
            val opened = runCatching {
                SQLiteDatabase.openDatabase(
                    dbFile.absolutePath,
                    null,
                    SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS,
                )
            }.getOrNull() ?: return null

            database = opened
            return opened
        }
    }

    private fun ensureExtractedDatabaseFile(): File? {
        val targetDir = appContext.noBackupFilesDir
        if (!targetDir.exists() && !targetDir.mkdirs()) return null

        val targetFile = File(targetDir, assetName)
        val assetLength = runCatching {
            appContext.assets.openFd(assetName).use { it.length }
        }.getOrNull()

        if (targetFile.isFile && targetFile.length() > 0L) {
            if (assetLength == null || assetLength < 0L || targetFile.length() == assetLength) {
                return targetFile
            }
        }

        val tempFile = File(targetDir, "$assetName.tmp")
        val copied = runCatching {
            appContext.assets.open(assetName).use { input ->
                FileOutputStream(tempFile).use { output ->
                    input.copyTo(output)
                }
            }
            if (targetFile.exists()) {
                targetFile.delete()
            }
            tempFile.renameTo(targetFile)
        }.getOrDefault(false)

        if (!copied) {
            tempFile.delete()
            return if (targetFile.isFile && targetFile.length() > 0L) targetFile else null
        }
        return targetFile
    }
}
