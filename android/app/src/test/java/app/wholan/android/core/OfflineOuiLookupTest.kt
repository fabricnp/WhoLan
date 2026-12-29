package app.wholan.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.sql.Connection
import java.sql.DriverManager
import java.util.Locale

class OfflineOuiLookupTest {

    @Test
    fun detectsRandomizedLocallyAdministeredMacsBeforeDatabaseLookup() {
        // Seed a DB containing prefixes that match the randomized nibbles below to prove
        // randomized MACs always short-circuit to RandomizedMac instead of returning a vendor.
        val dbFile = File.createTempFile("wholan-oui-rand", ".db")
        dbFile.deleteOnExit()

        DriverManager.getConnection("jdbc:sqlite:${dbFile.absolutePath}").use { conn ->
            conn.createStatement().use { stmt ->
                stmt.execute("CREATE TABLE oui_prefixes (prefix TEXT PRIMARY KEY NOT NULL, vendor TEXT NOT NULL)")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('021122', 'Should Not Match')")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('D6AABB', 'Should Not Match')")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('7A1020', 'Should Not Match')")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('FE0011', 'Should Not Match')")
            }
        }

        OfflineOuiLookup(JdbcOuiPrefixDatabase(dbFile)).use { lookup ->
            val randomizedSamples = listOf(
                "02:11:22:33:44:55",
                "d6-aa-bb-cc-dd-ee",
                "7a10.2030.4050",
                "fe:00:11:22:33:44",
                "A2:00:00:00:00:01",
                "06:00:00:00:00:01",
                "0A:00:00:00:00:01",
                "0E:00:00:00:00:01",
            )
            for (mac in randomizedSamples) {
                assertTrue("Expected randomized MAC: $mac", OfflineOuiLookup.isRandomizedMac(mac))
                assertEquals(OuiLookupResult.RandomizedMac, lookup.lookup(mac))
            }

            assertFalse(OfflineOuiLookup.isRandomizedMac("00:11:22:33:44:55"))
            assertFalse(OfflineOuiLookup.isRandomizedMac("28:6F:B9:00:00:01"))
            assertFalse(OfflineOuiLookup.isRandomizedMac("8C:1F:64:AF:A0:01"))
        }
    }

    @Test
    fun resolvesMostSpecificPrefixAmongMaSMaMAndMaL() {
        val dbFile = File.createTempFile("wholan-oui-specificity", ".db")
        dbFile.deleteOnExit()

        DriverManager.getConnection("jdbc:sqlite:${dbFile.absolutePath}").use { conn ->
            conn.createStatement().use { stmt ->
                stmt.execute("CREATE TABLE oui_prefixes (prefix TEXT PRIMARY KEY NOT NULL, vendor TEXT NOT NULL)")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('70B3D5', 'IEEE Registration Authority')")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('70B3D51', 'MA-M Example Corp')")
                stmt.execute("INSERT INTO oui_prefixes(prefix, vendor) VALUES ('70B3D5123', 'MA-S Specific Camera Ltd')")
            }
        }

        OfflineOuiLookup(JdbcOuiPrefixDatabase(dbFile)).use { lookup ->
            assertEquals(
                OuiLookupResult.Vendor(
                    vendorName = "MA-S Specific Camera Ltd",
                    matchedPrefix = "70B3D5123",
                    prefixType = OuiPrefixType.MA_S,
                ),
                lookup.lookup("70:b3:d5:12:34:56"),
            )

            assertEquals(
                OuiLookupResult.Vendor(
                    vendorName = "MA-M Example Corp",
                    matchedPrefix = "70B3D51",
                    prefixType = OuiPrefixType.MA_M,
                ),
                lookup.lookup("70:B3:D5:19:99:88"),
            )

            assertEquals(
                OuiLookupResult.Vendor(
                    vendorName = "IEEE Registration Authority",
                    matchedPrefix = "70B3D5",
                    prefixType = OuiPrefixType.MA_L,
                ),
                lookup.lookup("70:B3:D5:AA:BB:CC"),
            )

            assertEquals(OuiLookupResult.Unknown, lookup.lookup("00:00:01:02:03:04"))
            assertEquals(OuiLookupResult.Unknown, lookup.lookup("invalid-mac"))
            assertNull(OfflineOuiLookup.normalizeMac("aa:bb:cc"))
        }
    }

    @Test
    fun queriesBundledAssetsOuiDbForMaLMaMAndMaSPrefixes() {
        val bundledDb = resolveBundledOuiAssetFile()
        assertTrue("Expected bundled assets/oui.db at ${bundledDb.absolutePath}", bundledDb.isFile)

        OfflineOuiLookup(JdbcOuiPrefixDatabase(bundledDb)).use { lookup ->
            val mal = lookup.lookup("28:6f:b9:01:02:03") as OuiLookupResult.Vendor
            assertEquals("286FB9", mal.matchedPrefix)
            assertEquals(OuiPrefixType.MA_L, mal.prefixType)
            assertEquals("Nokia Shanghai Bell Co., Ltd.", mal.vendorName)

            val mam = lookup.lookup("c8-5c-e2-7a-bc-de") as OuiLookupResult.Vendor
            assertEquals("C85CE27", mam.matchedPrefix)
            assertEquals(OuiPrefixType.MA_M, mam.prefixType)
            assertEquals("SYNERGY SYSTEMS AND SOLUTIONS", mam.vendorName)

            val mas = lookup.lookup("8c:1f:64:af:a1:23") as OuiLookupResult.Vendor
            assertEquals("8C1F64AFA", mas.matchedPrefix)
            assertEquals(OuiPrefixType.MA_S, mas.prefixType)
            assertEquals("DATA ELECTRONIC DEVICES, INC", mas.vendorName)

            assertEquals(OuiLookupResult.RandomizedMac, lookup.lookup("02:6F:B9:01:02:03"))
        }
    }

    private fun resolveBundledOuiAssetFile(): File {
        val candidates = listOf(
            File("src/main/assets/oui.db"),
            File("app/src/main/assets/oui.db"),
            File("android/app/src/main/assets/oui.db"),
        )
        return candidates.firstOrNull { it.isFile } ?: candidates.first()
    }
}

private class JdbcOuiPrefixDatabase(dbFile: File) : OuiPrefixDatabase {
    private val connection: Connection =
        DriverManager.getConnection("jdbc:sqlite:${dbFile.absolutePath}")

    override fun findMatchingPrefixes(prefixes: List<String>): Map<String, String> {
        if (prefixes.isEmpty()) return emptyMap()
        val placeholders = prefixes.joinToString(",") { "?" }
        val sql = "SELECT prefix, vendor FROM oui_prefixes WHERE prefix IN ($placeholders)"
        val matches = HashMap<String, String>(prefixes.size)

        connection.prepareStatement(sql).use { stmt ->
            prefixes.forEachIndexed { index, prefix ->
                stmt.setString(index + 1, prefix)
            }
            stmt.executeQuery().use { rs ->
                while (rs.next()) {
                    val prefix = rs.getString(1)?.uppercase(Locale.US)
                    val vendor = rs.getString(2)
                    if (!prefix.isNullOrEmpty() && !vendor.isNullOrBlank()) {
                        matches[prefix] = vendor
                    }
                }
            }
        }
        return matches
    }

    override fun close() {
        runCatching { connection.close() }
    }
}
