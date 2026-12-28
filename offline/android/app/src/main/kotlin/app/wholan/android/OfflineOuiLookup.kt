package app.wholan.android

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.util.AtomicFile
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.zip.InflaterInputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class MacKind { MISSING, INVALID, ZERO, BROADCAST, MULTICAST, LOCAL, GLOBAL }

data class MacAddress private constructor(val value: String?, val kind: MacKind) {
    companion object {
        private val syntax = Regex(
            "[a-fA-F0-9]{12}|(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}|" +
                "(?:[a-fA-F0-9]{2}-){5}[a-fA-F0-9]{2}|(?:[a-fA-F0-9]{4}\\.){2}[a-fA-F0-9]{4}",
        )

        fun parse(raw: String?): MacAddress {
            val s = raw?.trim().orEmpty()
            if (s.isEmpty()) return MacAddress(null, MacKind.MISSING)
            if (!syntax.matches(s)) return MacAddress(null, MacKind.INVALID)
            val hex = s.filter { it.isLetterOrDigit() }.uppercase()
            val first = hex.take(2).toInt(16)
            val kind = when {
                hex == "000000000000" -> MacKind.ZERO
                hex == "FFFFFFFFFFFF" -> MacKind.BROADCAST
                first and 1 != 0 -> MacKind.MULTICAST
                first and 2 != 0 -> MacKind.LOCAL
                else -> MacKind.GLOBAL
            }
            return MacAddress(hex.chunked(2).joinToString(":"), kind)
        }
    }

    // The extra digit preserves both leading zeros and the assignment length.
    fun candidates(): List<Long> {
        if (kind != MacKind.GLOBAL) return emptyList()
        val digits = requireNotNull(value).replace(":", "")
        return listOf(9, 7, 6).map { ("1" + digits.take(it)).toLong(16) }
    }
}

sealed interface Vendor {
    data class Match(val name: String, val bits: Int) : Vendor
    data object NotApplicable : Vendor
    data object Unmatched : Vendor
    data object Unavailable : Vendor
}

internal fun decodeNames(blob: ByteArray): List<String> {
    require(blob.size in 1..33_000)
    val bytes = ByteArray(32_769)
    var size = 0
    InflaterInputStream(blob.inputStream()).use { input ->
        while (size < bytes.size) {
            val count = input.read(bytes, size, bytes.size - size)
            if (count == -1) break
            size += count
        }
    }
    require(size in 1..32_768)
    val names = Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes, 0, size)).toString().split('\u0000')
    require(names.size in 1..64 && names.none { it.isBlank() })
    return names
}

/** All disk work runs on Dispatchers.IO, including first install and checksum validation. */
class OfflineOuiLookup(context: Context) : Closeable {
    private val app = context.applicationContext
    private var database: SQLiteDatabase? = null
    private var closed = false
    private val cache = object : LinkedHashMap<Int, List<String>>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, List<String>>?) = size > 12
    }

    private fun valid(file: File): Boolean {
        if (file.length() != 1_024_000L) return false
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val bytes = ByteArray(16_384)
            while (true) {
                val count = input.read(bytes)
                if (count == -1) break
                digest.update(bytes, 0, count)
            }
        }
        return digest.digest().toHexString() == DIGEST
    }

    private fun open(): SQLiteDatabase {
        check(!closed)
        database?.let { return it }
        val file = File(app.noBackupFilesDir, "oui.db")
        if (!valid(file)) {
            val target = AtomicFile(file)
            val output = target.startWrite()
            try {
                app.assets.open("oui.db").use { it.copyTo(output) }
                target.finishWrite(output)
            } catch (e: Exception) {
                target.failWrite(output)
                throw e
            }
            if (!valid(file)) throw IOException("Registry checksum mismatch")
        }
        val db = SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS)
        try {
            check(db.version == 1)
            check(db.compileStatement("SELECT COUNT(*) FROM assignment").use { it.simpleQueryForLong() } == COUNT.toLong())
            database = db
            return db
        } catch (e: Exception) {
            db.close()
            throw e
        }
    }

    private fun match(db: SQLiteDatabase, mac: MacAddress): Vendor {
        val keys = mac.candidates()
        if (keys.isEmpty()) return Vendor.NotApplicable
        val (index, owner) = db.rawQuery(
            "SELECT prefix, owner FROM assignment WHERE prefix IN (?, ?, ?) ORDER BY prefix DESC LIMIT 1",
            keys.map(Long::toString).toTypedArray(),
        ).use { row ->
            if (!row.moveToFirst()) return Vendor.Unmatched
            keys.indexOf(row.getLong(0)) to row.getInt(1)
        }
        val block = owner / 64
        val names = cache.getOrPut(block) {
            db.rawQuery("SELECT names FROM owners WHERE id = ?", arrayOf(block.toString())).use { row ->
                check(row.moveToFirst())
                decodeNames(row.getBlob(0))
            }
        }
        return Vendor.Match(names[owner % 64], listOf(36, 28, 24)[index])
    }

    data class Result(val available: Boolean, val vendors: Map<MacAddress, Vendor>)

    suspend fun lookup(addresses: Collection<MacAddress>): Result = withContext(Dispatchers.IO) {
        synchronized(this@OfflineOuiLookup) {
            val unique = addresses.toSet()
            try {
                val db = open()
                Result(true, unique.associateWith { match(db, it) })
            } catch (cancel: CancellationException) {
                throw cancel
            } catch (_: Exception) {
                database?.close()
                database = null
                cache.clear()
                Result(false, unique.associateWith {
                    if (it.kind == MacKind.GLOBAL) Vendor.Unavailable else Vendor.NotApplicable
                })
            }
        }
    }

    @Synchronized
    override fun close() {
        closed = true
        database?.close()
        database = null
        cache.clear()
    }

    companion object {
        const val COUNT = 52_893
        const val DIGEST = "472bb81c9a180587b9d91320b35ce79eca8e2be4bb0afcda0f61f269dbb5b291"
    }
}
