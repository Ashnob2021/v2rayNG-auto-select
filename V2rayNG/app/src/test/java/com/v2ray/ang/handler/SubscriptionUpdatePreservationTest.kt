package com.v2ray.ang.handler

import android.util.Log
import android.webkit.URLUtil
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isGroupType
import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mockStatic

/**
 * Regression tests for the subscription-update bug: adding a new
 * subscription used to refresh every stored subscription, recreate all of
 * its profiles with fresh GUIDs, scramble the user's sort order and zero
 * the per-config traffic statistics.
 *
 * Note: saveServerProfiles and removeOrphanedServerProfiles themselves
 * cannot run in JVM unit tests — they take MMKV's native lock(), which
 * Mockito cannot intercept — so their order and removal logic is tested
 * here through the pure functions they call (buildReplacedServerList,
 * buildAppendedServerList, removeProfilePayloads) and the pure
 * OrphanProfileCleaner (tested separately).
 */
class SubscriptionUpdatePreservationTest {

    companion object {
        private const val SUB_ID = "sub-preservation-test"

        @BeforeAll
        @JvmStatic
        fun installMocks() {
            MmkvTestFixtures.install()
        }
    }

    @BeforeEach
    fun resetStorage() {
        MmkvTestFixtures.reset()
    }

    @Test
    fun parseBatchSubscriptionReturnsOnlyNewlyImportedSubs() {
        MmkvManager.encodeSubscription(
            "old-sub-guid",
            SubscriptionItem().apply {
                remarks = "Old"
                url = "https://old.example.com/sub"
            },
        )

        val imported = mockStatic(URLUtil::class.java).use { mockedUrlUtil ->
            mockedUrlUtil.`when`<Boolean> { URLUtil.isHttpsUrl("https://old.example.com/sub") }.thenReturn(true)
            mockedUrlUtil.`when`<Boolean> { URLUtil.isHttpsUrl("https://new.example.com/sub") }.thenReturn(true)
            // Utils.isValidSubUrl logs through android.util.Log when the
            // URLUtil stub throws; neutralise it like on a device.
            mockStatic(Log::class.java).use {
                AngConfigManager.parseBatchSubscription(
                    "https://old.example.com/sub\nhttps://new.example.com/sub",
                )
            }
        }

        assertEquals(1, imported.size)
        assertNotEquals("old-sub-guid", imported[0])
        assertEquals("https://new.example.com/sub", MmkvManager.decodeSubscription(imported[0])?.url)
        assertEquals(listOf("old-sub-guid", imported[0]), MmkvManager.decodeSubsList())
    }

    @Test
    fun assignStableGuidsReusesGuidForMatchingProfile() {
        seedProfiles(
            SUB_ID,
            mapOf(
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
                "guid-b" to vlessProfile("Beta", "beta.example.com", password = "uuid-beta"),
            ),
        )

        val assigned = AngConfigManager.assignStableGuids(
            listOf(
                AngConfigManager.ParsedProfile(
                    // Same config, only letter case and whitespace differ.
                    vlessProfile("  ALPHA ", "ALPHA.example.com", password = "uuid-alpha"),
                ),
                AngConfigManager.ParsedProfile(
                    vlessProfile("Gamma", "gamma.example.com", password = "uuid-gamma"),
                ),
            ),
            SUB_ID,
        )

        assertEquals(2, assigned.size)
        assertEquals("guid-a", assigned.keys.first())
        assertTrue("guid-a" in assigned)
        assertTrue(assigned.keys.any { it != "guid-a" && it != "guid-b" })
    }

    @Test
    fun assignStableGuidsPreservesLocalFixesOnUpdate() {
        val stored = vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha").apply {
            directDohEnabled = true
            directDohPreferred = "https://doh.dns4all.eu/dns-query"
            sniCaseMixed = true
            fragmentEnabled = true
            fragmentLength = "1-3"
            fragmentInterval = "10-20"
            dialMode = "Decoy222.auto.grok.com"
        }
        seedProfiles(SUB_ID, mapOf("guid-a" to stored))

        val assigned = AngConfigManager.assignStableGuids(
            listOf(AngConfigManager.ParsedProfile(
                vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"))),
            SUB_ID,
        )

        val updated = assigned.getValue("guid-a").profile
        assertTrue(updated.directDohEnabled)
        assertEquals("https://doh.dns4all.eu/dns-query", updated.directDohPreferred)
        assertTrue(updated.sniCaseMixed)
        assertTrue(updated.fragmentEnabled)
        assertEquals("1-3", updated.fragmentLength)
        assertEquals("10-20", updated.fragmentInterval)
        assertEquals("Decoy222.auto.grok.com", updated.dialMode)
    }

    @Test
    fun assignStableGuidsPanelDialModeWinsOverLocal() {
        val stored = vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha").apply {
            dialMode = "Decoy222.auto.grok.com"
        }
        seedProfiles(SUB_ID, mapOf("guid-a" to stored))

        val assigned = AngConfigManager.assignStableGuids(
            listOf(AngConfigManager.ParsedProfile(
                vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha").apply {
                    dialMode = "Decoy222.auto.aparat.com"
                })),
            SUB_ID,
        )

        assertEquals("Decoy222.auto.aparat.com", assigned.getValue("guid-a").profile.dialMode)
    }

    @Test
    fun assignStableGuidsGivesFreshGuidToDuplicateMatch() {
        seedProfiles(
            SUB_ID,
            mapOf(
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
            ),
        )

        val assigned = AngConfigManager.assignStableGuids(
            listOf(
                AngConfigManager.ParsedProfile(vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha")),
                AngConfigManager.ParsedProfile(vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha")),
            ),
            SUB_ID,
        )

        assertEquals(2, assigned.size)
        assertEquals(1, assigned.keys.count { it == "guid-a" })
        assertTrue(assigned.keys.any { it != "guid-a" })
    }

    @Test
    fun buildReplacedServerListPreservesStoredOrderOfSurvivors() {
        val result = MmkvManager.buildReplacedServerList(
            // User-sorted order: c, a, b (deliberately not the parse order).
            replacedServers = listOf("guid-c", "guid-a", "guid-b"),
            profiles = mapOf(
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
                "guid-b" to vlessProfile("Beta", "beta.example.com", password = "uuid-beta"),
                "guid-fresh" to vlessProfile("Delta", "delta.example.com", password = "uuid-delta"),
            ),
            isGroupConfig = { false },
        )

        // Surviving profiles keep their stored order; the new config is
        // appended in parsed order instead of scrambling the list.
        assertEquals(listOf("guid-a", "guid-b", "guid-fresh"), result)
    }

    @Test
    fun buildReplacedServerListKeepsGroupConfigsInPlace() {
        val result = MmkvManager.buildReplacedServerList(
            replacedServers = listOf("guid-group", "guid-a"),
            profiles = mapOf(
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
            ),
            isGroupConfig = { guid -> guid == "guid-group" },
        )

        assertEquals(listOf("guid-group", "guid-a"), result)
    }

    @Test
    fun buildAppendedServerListPrependsNewConfigsWithoutDuplicating() {
        assertEquals(
            listOf("guid-new", "guid-a"),
            MmkvManager.buildAppendedServerList(
                storedList = listOf("guid-a"),
                profiles = mapOf(
                    "guid-new" to vlessProfile("Beta", "beta.example.com", password = "uuid-beta"),
                ),
            ),
        )
        assertEquals(
            listOf("guid-a"),
            MmkvManager.buildAppendedServerList(
                storedList = listOf("guid-a"),
                profiles = mapOf(
                    "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
                ),
            ),
        )
    }

    @Test
    fun refreshKeepsOrderAndTrafficForReusedGuids() {
        // User-sorted order: c, a, b (deliberately not the parse order).
        seedProfiles(
            SUB_ID,
            mapOf(
                "guid-c" to vlessProfile("Charlie", "charlie.example.com", password = "uuid-charlie"),
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
                "guid-b" to vlessProfile("Beta", "beta.example.com", password = "uuid-beta"),
            ),
        )
        MmkvManager.addTrafficStats("guid-a", 111L, 222L)
        MmkvManager.addTrafficStats("guid-b", 333L, 444L)
        MmkvManager.addTrafficStats("guid-c", 555L, 666L)

        // Refresh: Alpha and Beta survive (Beta only changed letter case),
        // Charlie is gone, Delta is new and parsed first.
        val keyToParsed = AngConfigManager.assignStableGuids(
            listOf(
                AngConfigManager.ParsedProfile(vlessProfile("Delta", "delta.example.com", password = "uuid-delta")),
                AngConfigManager.ParsedProfile(vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha")),
                AngConfigManager.ParsedProfile(vlessProfile("BETA", "beta.example.com", password = "uuid-beta")),
            ),
            SUB_ID,
        )
        val keyToProfile = keyToParsed.mapValues { (_, parsed) -> parsed.profile }
        val newList = MmkvManager.buildReplacedServerList(
            replacedServers = MmkvManager.decodeServerList(SUB_ID),
            profiles = keyToProfile,
            isGroupConfig = { guid ->
                MmkvManager.decodeServerConfig(guid)?.configType?.isGroupType() == true
            },
        )

        val freshDeltaGuid = keyToParsed.keys.first()
        assertEquals(listOf("guid-a", "guid-b", freshDeltaGuid), newList)
        // The traffic of survivors is untouched: their GUIDs survived.
        assertEquals(111L, MmkvManager.getTrafficUpload("guid-a"))
        assertEquals(222L, MmkvManager.getTrafficDownload("guid-a"))
        assertEquals(333L, MmkvManager.getTrafficUpload("guid-b"))
        assertEquals(444L, MmkvManager.getTrafficDownload("guid-b"))
        // Charlie is gone: its payload and its traffic records go away.
        val removed = MmkvManager.decodeServerList(SUB_ID).filter { it !in newList }.toSet()
        assertEquals(setOf("guid-c"), removed)
        MmkvManager.removeProfilePayloads(removed)
        assertNull(MmkvManager.decodeServerConfig("guid-c"))
        assertNull(MmkvManager.getTrafficUpload("guid-c"))
        assertNull(MmkvManager.getTrafficDownload("guid-c"))
        assertEquals(111L, MmkvManager.getTrafficUpload("guid-a"))
    }

    @Test
    fun removeProfilePayloadsRemovesPayloadAndTrafficOnlyForRemovedGuids() {
        seedProfiles(
            SUB_ID,
            mapOf(
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
                "guid-b" to vlessProfile("Beta", "beta.example.com", password = "uuid-beta"),
            ),
        )
        MmkvManager.addTrafficStats("guid-a", 111L, 222L)
        MmkvManager.addTrafficStats("guid-b", 333L, 444L)

        MmkvManager.removeProfilePayloads(setOf("guid-b"))

        assertNull(MmkvManager.decodeServerConfig("guid-b"))
        assertNull(MmkvManager.getTrafficUpload("guid-b"))
        assertNull(MmkvManager.getTrafficDownload("guid-b"))
        assertEquals("Alpha", MmkvManager.decodeServerConfig("guid-a")?.remarks)
        assertEquals(111L, MmkvManager.getTrafficUpload("guid-a"))
        assertEquals(222L, MmkvManager.getTrafficDownload("guid-a"))

        // Empty input is a no-op.
        MmkvManager.removeProfilePayloads(emptySet())
        assertEquals("Alpha", MmkvManager.decodeServerConfig("guid-a")?.remarks)
        assertEquals(111L, MmkvManager.getTrafficUpload("guid-a"))
    }

    private fun vlessProfile(
        remarks: String,
        server: String,
        port: String = "443",
        password: String,
        subscriptionId: String = SUB_ID,
    ): ProfileItem {
        return ProfileItem.create(EConfigType.VLESS).apply {
            this.remarks = remarks
            this.server = server
            this.serverPort = port
            this.password = password
            this.subscriptionId = subscriptionId
        }
    }

    /**
     * Seeds profile payloads and their server index straight into the
     * in-memory fixture maps. (MmkvManager.encodeServerConfig and
     * encodeServerList take MMKV's native lock(), which cannot run in JVM
     * unit tests.)
     */
    private fun seedProfiles(subId: String, profiles: Map<String, ProfileItem>) {
        profiles.forEach { (guid, profile) ->
            MmkvTestFixtures.profileFullValues[guid] = JsonUtil.toJson(profile)
        }
        MmkvTestFixtures.mainValues["SUB_SERVERS_$subId"] =
            JsonUtil.toJson(profiles.keys.toList())
    }
}
