package com.v2ray.ang.ui.main

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class MainImportMenuTest {

    @Test
    fun regularShareMenuContainsOnlyShareActions() {
        val expected = listOf(
            ServerMenuAction.ShareQRCode,
            ServerMenuAction.ShareClipboard,
            ServerMenuAction.ShareFullContent,
        )
        assertEquals(expected, serverMenuActions(isComplexProfile = false, includeManagementActions = false))
    }

    @Test
    fun regularMoreMenuContainsEveryActionInDisplayOrder() {
        assertEquals(
            ServerMenuAction.entries,
            serverMenuActions(isComplexProfile = false, includeManagementActions = true, canDiagnoseDns = true, hasAppliedFixes = true),
        )
    }

    @Test
    fun moreMenuWithoutDomainExcludesDiagnoseDns() {
        assertEquals(
            ServerMenuAction.entries - ServerMenuAction.DiagnoseDns - ServerMenuAction.AppliedChanges,
            serverMenuActions(isComplexProfile = false, includeManagementActions = true),
        )
    }

    @Test
    fun complexMoreMenuExcludesDiagnoseDns() {
        assertEquals(
            listOf(ServerMenuAction.ShareFullContent, ServerMenuAction.Edit, ServerMenuAction.Delete),
            serverMenuActions(isComplexProfile = true, includeManagementActions = true, canDiagnoseDns = true),
        )
    }

    @Test
    fun shareMenuNeverContainsDiagnoseDns() {
        assertEquals(
            listOf(
                ServerMenuAction.ShareQRCode,
                ServerMenuAction.ShareClipboard,
                ServerMenuAction.ShareFullContent,
            ),
            serverMenuActions(isComplexProfile = false, includeManagementActions = false, canDiagnoseDns = true),
        )
    }

    @Test
    fun complexShareMenuContainsOnlyFullContent() {
        assertEquals(
            listOf(ServerMenuAction.ShareFullContent),
            serverMenuActions(isComplexProfile = true, includeManagementActions = false),
        )
    }

    @Test
    fun complexMoreMenuRetainsManagementActions() {
        val expected = listOf(
            ServerMenuAction.ShareFullContent,
            ServerMenuAction.Edit,
            ServerMenuAction.Delete,
        )
        assertEquals(expected, serverMenuActions(isComplexProfile = true, includeManagementActions = true))
    }

    @Test
    fun moreMenuWithoutAppliedFixesExcludesAppliedChanges() {
        assertEquals(
            ServerMenuAction.entries - ServerMenuAction.AppliedChanges,
            serverMenuActions(isComplexProfile = false, includeManagementActions = true, canDiagnoseDns = true),
        )
    }

    @Test
    fun appliedFixesListsAllActiveFixesInDisplayOrder() {
        val profile = ProfileItem.create(EConfigType.VLESS).apply {
            directDohEnabled = true
            directDohPreferred = "149.112.112.112"
            sniCaseMixed = true
            fragmentEnabled = true
            fragmentLength = "10-20"
            fragmentInterval = "10-20"
        }
        assertEquals(
            listOf(
                AppliedFix.DirectDoh("149.112.112.112"),
                AppliedFix.SniCaseMixed,
                AppliedFix.Fragment("10-20", "10-20"),
            ),
            appliedFixes(profile),
        )
    }

    @Test
    fun appliedFixesEmptyWhenNoFixActive() {
        assertEquals(emptyList<AppliedFix>(), appliedFixes(ProfileItem.create(EConfigType.VLESS)))
    }

    @Test
    fun appliedFixesKeepsOnlyActiveFixes() {
        val profile = ProfileItem.create(EConfigType.VLESS).apply {
            sniCaseMixed = true
        }
        assertEquals(listOf(AppliedFix.SniCaseMixed), appliedFixes(profile))
    }

    @Test
    fun appliedFixesKeepsNullPreferredAndNullFragmentValues() {
        val profile = ProfileItem.create(EConfigType.VLESS).apply {
            directDohEnabled = true
            fragmentEnabled = true
        }
        assertEquals(
            listOf(AppliedFix.DirectDoh(null), AppliedFix.Fragment(null, null)),
            appliedFixes(profile),
        )
    }
}
