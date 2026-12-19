package com.v2ray.ang.ui.main

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isComplexType
import com.v2ray.ang.ui.compose.AppDropdownMenuItems
import com.v2ray.ang.ui.compose.SelectListDialog
import com.v2ray.ang.util.Utils

private enum class ImportMenuAction(@StringRes val labelRes: Int, val action: MainAction) {
    QRCode(R.string.menu_item_import_config_qrcode, MainAction.ImportQRcode),
    Clipboard(R.string.menu_item_import_config_clipboard, MainAction.ImportClipboard),
    LocalFile(R.string.menu_item_import_config_local, MainAction.ImportConfigLocal),
    PolicyGroup(R.string.menu_item_import_config_policy_group, MainAction.ImportManually(EConfigType.POLICYGROUP.value)),
    ProxyChain(R.string.menu_item_import_config_proxy_chain, MainAction.ImportManually(EConfigType.PROXYCHAIN.value)),
    Vmess(R.string.menu_item_import_config_manually_vmess, MainAction.ImportManually(EConfigType.VMESS.value)),
    Vless(R.string.menu_item_import_config_manually_vless, MainAction.ImportManually(EConfigType.VLESS.value)),
    Shadowsocks(R.string.menu_item_import_config_manually_ss, MainAction.ImportManually(EConfigType.SHADOWSOCKS.value)),
    Socks(R.string.menu_item_import_config_manually_socks, MainAction.ImportManually(EConfigType.SOCKS.value)),
    Http(R.string.menu_item_import_config_manually_http, MainAction.ImportManually(EConfigType.HTTP.value)),
    Trojan(R.string.menu_item_import_config_manually_trojan, MainAction.ImportManually(EConfigType.TROJAN.value)),
    WireGuard(R.string.menu_item_import_config_manually_wireguard, MainAction.ImportManually(EConfigType.WIREGUARD.value)),
    Hysteria2(R.string.menu_item_import_config_manually_hysteria2, MainAction.ImportManually(EConfigType.HYSTERIA2.value))
}

enum class MainMoreMenuAction(@StringRes val labelRes: Int) {
    RestartService(R.string.title_service_restart),
    DeleteAll(R.string.title_del_all_config),
    DeleteDuplicate(R.string.title_del_duplicate_config),
    DeleteInvalid(R.string.title_del_invalid_config),
    ExportAll(R.string.title_export_all),
    LocateSelected(R.string.title_locate_selected_config),
    SortByTestResults(R.string.title_sort_by_test_results),
    ClearTrafficStats(R.string.title_clear_traffic_stats),
    TestAll(R.string.title_ping_all_server),
    TestAllRealPing(R.string.title_real_ping_all_server),
    AutoSelectFastest(R.string.title_auto_select),
    UpdateSubscriptions(R.string.title_sub_update)
}

internal enum class ServerMenuAction(
    @StringRes val labelRes: Int,
    val isShareAction: Boolean,
    val supportsComplexProfiles: Boolean,
) {
    ShareQRCode(R.string.share_method_qrcode, isShareAction = true, supportsComplexProfiles = false),
    ShareClipboard(R.string.share_method_clipboard, isShareAction = true, supportsComplexProfiles = false),
    ShareFullContent(R.string.share_method_full_content, isShareAction = true, supportsComplexProfiles = true),
    Edit(R.string.action_edit, isShareAction = false, supportsComplexProfiles = true),
    DiagnoseDns(R.string.dns_diagnose_menu, isShareAction = false, supportsComplexProfiles = false),
    // Shown only when a fix is active on this profile (see
    // hasAppliedFixes). Complex profiles support it too, matching the
    // red dot in the server list, which also shows whenever a flag is on.
    AppliedChanges(R.string.applied_changes_menu, isShareAction = false, supportsComplexProfiles = true),
    Delete(R.string.action_delete, isShareAction = false, supportsComplexProfiles = true),
}

/**
 * One diagnose fix currently active on a profile, with the value the
 * applied-changes dialog shows for it. Built from the profile's stored
 * fix flags only; nothing here changes a fix.
 */
internal sealed interface AppliedFix {
    data class DirectDoh(val preferred: String?) : AppliedFix
    data object SniCaseMixed : AppliedFix
    data class Fragment(val length: String?, val interval: String?) : AppliedFix
}

/** The diagnose fixes active on [profile], in menu order. Empty when no fix is on. */
internal fun appliedFixes(profile: ProfileItem): List<AppliedFix> = buildList {
    if (profile.directDohEnabled) add(AppliedFix.DirectDoh(profile.directDohPreferred))
    if (profile.sniCaseMixed) add(AppliedFix.SniCaseMixed)
    if (profile.fragmentEnabled) add(AppliedFix.Fragment(profile.fragmentLength, profile.fragmentInterval))
}

internal fun serverMenuActions(
    isComplexProfile: Boolean,
    includeManagementActions: Boolean,
    canDiagnoseDns: Boolean = false,
    hasAppliedFixes: Boolean = false,
): List<ServerMenuAction> = ServerMenuAction.entries.filter { action ->
    (includeManagementActions || action.isShareAction)
        && (!isComplexProfile || action.supportsComplexProfiles)
        && (action != ServerMenuAction.DiagnoseDns || canDiagnoseDns)
        && (action != ServerMenuAction.AppliedChanges || hasAppliedFixes)
}

@Composable
fun ImportMenuContent(onAction: (MainAction) -> Unit) = AppDropdownMenuItems(
    items = ImportMenuAction.entries,
    labelRes = { it.labelRes },
    onSelected = { onAction(it.action) }
)

@Composable
fun MoreMenuContent(onSelected: (MainMoreMenuAction) -> Unit) = AppDropdownMenuItems(
    items = MainMoreMenuAction.entries,
    labelRes = { it.labelRes },
    onSelected = onSelected
)

@Composable
fun ShareMethodDialog(
    guid: String,
    profile: ProfileItem,
    more: Boolean,
    onDismiss: () -> Unit,
    onAction: (MainAction) -> Unit,
    onRemove: (String, String) -> Unit,
) {
    // Read-only view of the fixes already on this profile. Transient
    // presentation state only: the dialog shows the flags as stored,
    // and Apply/Revert stay on the diagnose screen.
    var showAppliedChanges by remember { mutableStateOf(false) }
    val menuActions = serverMenuActions(
        isComplexProfile = profile.configType.isComplexType(),
        includeManagementActions = more,
        canDiagnoseDns = Utils.isDomainName(profile.server),
        hasAppliedFixes = appliedFixes(profile).isNotEmpty(),
    )
    if (showAppliedChanges) {
        AppliedChangesDialog(profile = profile, onDismiss = onDismiss)
        return
    }
    SelectListDialog(
        options = menuActions,
        optionText = { stringResource(it.labelRes) },
        onSelected = { action ->
            when (action) {
                ServerMenuAction.AppliedChanges -> showAppliedChanges = true
                else -> {
                    onDismiss()
                    when (action) {
                        ServerMenuAction.ShareQRCode -> onAction(MainAction.ShareQRCode(guid))
                        ServerMenuAction.ShareClipboard -> onAction(MainAction.ShareClipboard(guid))
                        ServerMenuAction.ShareFullContent -> onAction(MainAction.ShareFullContent(guid))
                        ServerMenuAction.Edit -> onAction(MainAction.EditServer(guid, profile))
                        ServerMenuAction.DiagnoseDns -> onAction(MainAction.DiagnoseDns(guid))
                        ServerMenuAction.Delete -> onRemove(guid, profile.remarks)
                        ServerMenuAction.AppliedChanges -> Unit
                    }
                }
            }
        },
        onDismiss = onDismiss
    )
}

/**
 * Read-only list of the diagnose fixes active on [profile], opened from
 * the config long-press menu. Apply/Revert live on the diagnose screen.
 */
@Composable
private fun AppliedChangesDialog(
    profile: ProfileItem,
    onDismiss: () -> Unit,
) {
    val lines = appliedFixes(profile).map { fix ->
        when (fix) {
            is AppliedFix.DirectDoh -> stringResource(
                R.string.applied_changes_doh_preferred,
                // No stored preferred (applied before one was recorded):
                // name the endpoint the generated config tries first
                // instead of a bare "on".
                fix.preferred ?: AppConfig.orderedDirectDohAddresses(emptyList()).first()
            )
            AppliedFix.SniCaseMixed -> stringResource(R.string.applied_changes_sni_case)
            is AppliedFix.Fragment -> if (fix.length != null && fix.interval != null) {
                stringResource(R.string.applied_changes_fragment_values, fix.length, fix.interval)
            } else {
                stringResource(R.string.applied_changes_fragment_defaults)
            }
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.applied_changes_menu)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                lines.forEach { line ->
                    Text(text = line, style = MaterialTheme.typography.bodyMedium)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_close)) }
        },
        containerColor = MaterialTheme.colorScheme.surface,
    )
}
