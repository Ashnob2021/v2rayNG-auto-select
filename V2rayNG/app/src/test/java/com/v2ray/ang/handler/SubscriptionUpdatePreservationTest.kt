package com.v2ray.ang.handler

import android.util.Log
import android.webkit.URLUtil
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.enums.EConfigType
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
        seedSub(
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
    fun assignStableGuidsGivesFreshGuidToDuplicateMatch() {
        seedSub(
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
    fun saveServerProfilesPreservesUserSortOrderAndTraffic() {
        // User-sorted order: c, a, b (deliberately not the parse order).
        seedSub(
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
        MmkvManager.saveServerProfiles(keyToProfile, emptyMap(), SUB_ID, append = false)

        val freshDeltaGuid = keyToParsed.keys.first()
        // Surviving profiles keep their stored order; the new config is
        // appended in parsed order instead of scrambling the list.
        assertEquals(listOf("guid-a", "guid-b", freshDeltaGuid), MmkvManager.decodeServerList(SUB_ID))
        assertEquals("Alpha", MmkvManager.decodeServerConfig("guid-a")?.remarks)
        assertEquals(111L, MmkvManager.getTrafficUpload("guid-a"))
        assertEquals(222L, MmkvManager.getTrafficDownload("guid-a"))
        assertEquals(333L, MmkvManager.getTrafficUpload("guid-b"))
        assertEquals(444L, MmkvManager.getTrafficDownload("guid-b"))
        // Charlie is gone, with its payload and its traffic records.
        assertNull(MmkvManager.decodeServerConfig("guid-c"))
        assertNull(MmkvManager.getTrafficUpload("guid-c"))
        assertNull(MmkvManager.getTrafficDownload("guid-c"))
    }

    @Test
    fun saveServerProfilesAppendStillPrependsNewConfigs() {
        seedSub(
            SUB_ID,
            mapOf(
                "guid-a" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
            ),
        )

        MmkvManager.saveServerProfiles(
            mapOf("guid-new" to vlessProfile("Beta", "beta.example.com", password = "uuid-beta")),
            emptyMap(),
            SUB_ID,
            append = true,
        )

        assertEquals(listOf("guid-new", "guid-a"), MmkvManager.decodeServerList(SUB_ID))
    }

    @Test
    fun removeOrphanedServerProfilesCleansUpTraffic() {
        seedSub(
            SUB_ID,
            mapOf(
                "guid-live" to vlessProfile("Alpha", "alpha.example.com", password = "uuid-alpha"),
            ),
        )
        // Payload present but referenced by no server index.
        MmkvTestFixtures.profileFullValues["guid-orphan"] =
            JsonUtil.toJson(vlessProfile("Orphan", "orphan.example.com", password = "uuid-orphan"))
        MmkvManager.addTrafficStats("guid-live", 10L, 20L)
        MmkvManager.addTrafficStats("guid-orphan", 30L, 40L)

        assertEquals(1, MmkvManager.removeOrphanedServerProfiles())

        assertNull(MmkvManager.decodeServerConfig("guid-orphan"))
        assertNull(MmkvManager.getTrafficUpload("guid-orphan"))
        assertNull(MmkvManager.getTrafficDownload("guid-orphan"))
        assertEquals("Alpha", MmkvManager.decodeServerConfig("guid-live")?.remarks)
        assertEquals(10L, MmkvManager.getTrafficUpload("guid-live"))
        assertEquals(20L, MmkvManager.getTrafficDownload("guid-live"))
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

    private fun seedSub(subId: String, profiles: Map<String, ProfileItem>) {
        MmkvManager.encodeSubscription(
            subId,
            SubscriptionItem().apply {
                remarks = "Sub $subId"
                url = "https://$subId.example.com/sub"
            },
        )
        profiles.forEach { (guid, profile) ->
            MmkvManager.encodeServerConfig(guid, profile)
        }
        // encodeServerConfig prepends each GUID; restore the intended order.
        MmkvManager.encodeServerList(profiles.keys.toMutableList(), subId)
    }
}
