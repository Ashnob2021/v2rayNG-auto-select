package com.v2ray.ang.ui.dnsdiagnose

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.v2ray.ang.R
import com.v2ray.ang.core.FragmentRecipes
import androidx.compose.ui.semantics.Role
import androidx.compose.material3.RadioButton
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import com.v2ray.ang.ui.compose.AppTopBar
import com.v2ray.ang.ui.compose.ItemDivider

@Composable
fun DnsDiagnoseScreen(
    state: DnsDiagnoseUiState,
    onBackClick: () -> Unit,
    onAction: (DnsDiagnoseAction) -> Unit,
) {
    Scaffold(
        contentWindowInsets = WindowInsets(0),
        topBar = {
            AppTopBar(
                title = stringResource(R.string.dns_diagnose_title),
                onBackClick = onBackClick,
                isLoading = state.probing,
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp)
                .verticalScroll(rememberScrollState())
        ) {
            when (state.phase) {
                DnsDiagnosePhase.LOADING -> {
                    Spacer(modifier = Modifier.height(32.dp))
                    CircularProgressIndicator()
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(text = stringResource(R.string.dns_diagnose_testing))
                }

                DnsDiagnosePhase.NO_PROFILE -> {
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(text = stringResource(R.string.dns_diagnose_no_profile))
                }

                DnsDiagnosePhase.NO_DOMAIN -> {
                    Spacer(modifier = Modifier.height(16.dp))
                    Text(text = stringResource(R.string.dns_diagnose_no_domain))
                }

                DnsDiagnosePhase.READY -> {
                    DnsDiagnoseContent(state = state, onAction = onAction)
                }
            }
        }
    }
}

@Composable
private fun DnsDiagnoseContent(
    state: DnsDiagnoseUiState,
    onAction: (DnsDiagnoseAction) -> Unit,
) {
    Spacer(modifier = Modifier.height(8.dp))

    // Domain: read from the selected config, never typed by hand.
    Text(
        text = stringResource(R.string.dns_diagnose_domain_label),
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
    )
    if (state.remarks.isNotEmpty()) {
        Text(text = state.remarks, style = MaterialTheme.typography.bodyMedium)
    }
    Text(text = state.domain, style = MaterialTheme.typography.bodyLarge)
    Text(
        text = stringResource(R.string.dns_diagnose_domain_note),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )

    // Applied fix: always visible while the flag is on, before or after
    // the test and whatever the verdict says. Before this, the applied
    // state and the Revert button only existed inside the Fix section,
    // which is shown only when the verdict is a DNS problem — so on a
    // network where DNS looks healthy the flag was invisible and there
    // was no way to revert it from this screen, even though the fix
    // itself can break the config on that network.
    if (state.flagOn) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.dns_diagnose_fix_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = stringResource(R.string.dns_diagnose_applied),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.primary,
        )
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = { onAction(DnsDiagnoseAction.RevertFix) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.dns_diagnose_revert))
        }
        Text(
            text = stringResource(R.string.dns_diagnose_revert_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = stringResource(R.string.dns_diagnose_restart_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (state.fixVerified) {
            Text(
                text = stringResource(R.string.dns_diagnose_fix_verified),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
            )
        }
    }

    // Applied mixed-case SNI fix: always visible while its flag is on,
    // whatever the verdict says — same reason as the DoH block above.
    if (state.sniCaseMixed) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.sni_fix_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = stringResource(R.string.sni_fix_applied),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.primary,
        )
        Text(
            text = stringResource(R.string.sni_fix_applied_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = { onAction(DnsDiagnoseAction.RevertSniFix) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.dns_diagnose_revert))
        }
        Text(
            text = stringResource(R.string.dns_diagnose_revert_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = stringResource(R.string.dns_diagnose_restart_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    Spacer(modifier = Modifier.height(16.dp))
    ItemDivider()
    Spacer(modifier = Modifier.height(16.dp))

    // Probe rows.
    Text(
        text = stringResource(R.string.dns_diagnose_tests_title),
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
    )
    Text(
        text = stringResource(R.string.dns_diagnose_tests_note),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Spacer(modifier = Modifier.height(8.dp))
    state.rows.forEach { row ->
        ProbeRow(result = row)
    }
    if (state.probing) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator()
            Text(
                text = stringResource(R.string.dns_diagnose_testing),
                modifier = Modifier.padding(start = 12.dp),
            )
        }
    }

    // Verdict.
    state.verdict?.let { verdict ->
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.dns_diagnose_verdict_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(text = verdictText(verdict), style = MaterialTheme.typography.bodyLarge)
        if (verdict.kind == DnsVerdictKind.HIJACKED || verdict.kind == DnsVerdictKind.FILTERED) {
            if (verdict.dohIps.isNotEmpty()) {
                Text(
                    text = stringResource(
                        R.string.dns_diagnose_verdict_hijacked_evidence,
                        verdict.systemIps.joinToString(", "),
                        verdict.dohIps.joinToString(", "),
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                )
            } else if (verdict.kind == DnsVerdictKind.FILTERED) {
                // The sinkhole address alone proves filtering, but no DoH
                // endpoint answered, so the real address is still unknown.
                Text(
                    text = stringResource(R.string.dns_diagnose_verdict_filtered_no_doh),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }

    // TCP, SNI and TLS: run after DNS, against the IP DNS trusted.
    if (!state.probing && state.verdict != null) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        ConnectionSection(state = state)
    }

    // Applied per-profile fragment: always visible while its flag is
    // on, whatever the verdict says, so Revert is always reachable.
    if (state.fragmentEnabled) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.fragment_fix_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = stringResource(R.string.fragment_fix_applied),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.primary,
        )
        Text(
            text = if (state.fragmentRecipe != null) {
                stringResource(R.string.fragment_values_recipe, fragmentRecipeName(state.fragmentRecipe))
            } else if (state.fragmentLength != null && state.fragmentInterval != null) {
                stringResource(R.string.fragment_values_in_use, state.fragmentLength, state.fragmentInterval)
            } else {
                stringResource(R.string.fragment_values_settings)
            },
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            text = stringResource(R.string.fragment_fix_applied_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = { onAction(DnsDiagnoseAction.RevertFragmentFix) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.dns_diagnose_revert))
        }
    }

    // Fix: per-profile fragment, offered only when the real SNI is
    // FILTERED (see shouldOfferFragmentFix). Only Apply lives here;
    // the applied state and Revert are in the block above.
    if (!state.probing && state.fragmentFixOffered && !state.fragmentEnabled) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.fragment_fix_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = stringResource(R.string.fragment_fix_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        FragmentTrials(
            trials = state.fragmentTrials,
            best = state.fragmentBest,
            selected = presetToApply(state.fragmentTrials, state.fragmentSelected, state.fragmentBest),
            onSelect = { preset -> onAction(DnsDiagnoseAction.SelectFragmentTrial(preset)) },
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = { onAction(DnsDiagnoseAction.ApplyFragmentFix) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.fragment_fix_apply))
        }
        Text(
            text = stringResource(R.string.dns_diagnose_revert_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    // Fix: offered when the verdict proves the SNI is filtered
    // case-sensitively (CASE_SENSITIVE), and as a try when the probe
    // could not compare the two SNI forms but the stored SNI is
    // all-lowercase, so the capitalized form may evade the filter
    // (see shouldOfferSniFix). The applied state and Revert live in
    // the block above the tests now, so they are reachable whatever
    // the verdict is. This section only offers Apply when the flag
    // is off.
    if (!state.probing && state.sniFixOffered && !state.sniCaseMixed) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.sni_fix_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = stringResource(
                if (state.sniVerdict == SniVerdictKind.CASE_SENSITIVE) {
                    R.string.sni_fix_note
                } else {
                    R.string.sni_fix_try_note
                }
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = { onAction(DnsDiagnoseAction.ApplySniFix) },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(text = stringResource(R.string.sni_fix_apply))
        }
        Text(
            text = stringResource(R.string.dns_diagnose_revert_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    // Fix: only offered when the system resolver is the problem.
    val showFix = state.verdict?.kind == DnsVerdictKind.HIJACKED ||
        state.verdict?.kind == DnsVerdictKind.FILTERED ||
        state.verdict?.kind == DnsVerdictKind.SYSTEM_DNS_FAILED
    if (showFix) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.dns_diagnose_fix_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = stringResource(R.string.dns_diagnose_fix_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (state.verdict?.kind == DnsVerdictKind.FILTERED) {
            Text(
                text = stringResource(
                    if (state.isReality) R.string.dns_diagnose_fix_filtered_note_reality
                    else R.string.dns_diagnose_fix_filtered_note
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (state.verdict?.kind == DnsVerdictKind.FILTERED &&
            state.verdict?.dohIps.isNullOrEmpty() == true
        ) {
            // The probes are one snapshot with a short timeout; DoH on a
            // filtered network is flaky, and the fix is free to try and
            // one tap to revert — so it is offered even when no DoH
            // endpoint answered in this round.
            Text(
                text = stringResource(R.string.dns_diagnose_fix_filtered_no_doh_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(modifier = Modifier.height(8.dp))
        // The applied state and Revert live in the block above the
        // tests now, so they are reachable whatever the verdict is.
        // This section only offers Apply when the flag is off.
        if (!state.flagOn) {
            Button(
                onClick = { onAction(DnsDiagnoseAction.ApplyFix) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(text = stringResource(R.string.dns_diagnose_apply))
            }
            Text(
                text = stringResource(R.string.dns_diagnose_revert_note),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }

    // Core test: the real connection through the Xray core — the final
    // proof the probes cannot give. Shown once the probes finished.
    if (!state.probing && state.verdict != null) {
        Spacer(modifier = Modifier.height(16.dp))
        ItemDivider()
        Spacer(modifier = Modifier.height(16.dp))
        CoreTestSection(state = state, onAction = onAction)
    }

    // Re-test.
    Spacer(modifier = Modifier.height(24.dp))
    OutlinedButton(
        onClick = { onAction(DnsDiagnoseAction.Retest) },
        enabled = !state.probing,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(text = stringResource(R.string.dns_diagnose_retest))
    }
    Spacer(modifier = Modifier.height(24.dp))
}

@Composable
private fun CoreTestSection(state: DnsDiagnoseUiState, onAction: (DnsDiagnoseAction) -> Unit) {
    Text(
        text = stringResource(R.string.core_test_title),
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
    )
    Text(
        text = stringResource(R.string.core_test_desc),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (state.verdict?.kind == DnsVerdictKind.FILTERED) {
        Text(
            text = stringResource(R.string.core_test_dns_filtered_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    Spacer(modifier = Modifier.height(8.dp))
    when (val coreTest = state.coreTest) {
        CoreTestState.Idle -> Unit
        CoreTestState.Testing -> Text(
            text = stringResource(R.string.core_test_testing),
            style = MaterialTheme.typography.bodyMedium,
        )
        is CoreTestState.Success -> Text(
            text = stringResource(R.string.core_test_success, coreTest.delayMs),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.primary,
        )
        is CoreTestState.Failed -> {
            Text(
                text = stringResource(R.string.core_test_failed),
                style = MaterialTheme.typography.bodyMedium,
            )
            val stageRes = when (coreTest.stage) {
                CoreTestStage.DNS -> R.string.core_test_stage_dns
                CoreTestStage.TCP -> R.string.core_test_stage_tcp
                CoreTestStage.TLS -> R.string.core_test_stage_tls
                CoreTestStage.WS -> R.string.core_test_stage_ws
                CoreTestStage.UNKNOWN -> R.string.core_test_stage_unknown
            }
            Text(
                text = stringResource(R.string.core_test_failed_stage, stringResource(stageRes)),
                style = MaterialTheme.typography.bodyMedium,
            )
            if (!coreTest.message.isNullOrBlank()) {
                Text(
                    text = coreTest.message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
    Spacer(modifier = Modifier.height(8.dp))
    Button(
        onClick = { onAction(DnsDiagnoseAction.TestCore) },
        enabled = state.coreTest != CoreTestState.Testing,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(text = stringResource(R.string.core_test_action))
    }
    if (state.flagOn) {
        Text(
            text = stringResource(R.string.core_test_no_doh_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ConnectionSection(state: DnsDiagnoseUiState) {
    Text(
        text = stringResource(R.string.conn_diagnose_title),
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
    )
    val tcp = state.tcp
    if (tcp == null) {
        Text(
            text = stringResource(R.string.conn_diagnose_skipped),
            style = MaterialTheme.typography.bodyMedium,
        )
        return
    }
    // TCP row.
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = if (tcp.outcome == TcpOutcome.CONNECTED) "✓" else "✕",
            color = if (tcp.outcome == TcpOutcome.CONNECTED) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            modifier = Modifier.padding(end = 8.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "TCP ${tcp.ip}:${tcp.port}",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold,
            )
            Text(text = tcpOutcomeText(tcp.outcome), style = MaterialTheme.typography.bodySmall)
        }
        tcp.latencyMs?.let { latency ->
            Text(text = "$latency ms", style = MaterialTheme.typography.bodySmall)
        }
    }
    // TLS rows: only the SNI varies between them.
    state.tls.forEach { result ->
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (reachedServer(result)) "✓" else "✕",
                color = if (reachedServer(result)) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(end = 8.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = tlsVariantText(result),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                )
                Text(text = tlsOutcomeText(result.outcome), style = MaterialTheme.typography.bodySmall)
                if (result.tlsVersion != null || result.negotiatedAlpn != null) {
                    Text(
                        text = listOfNotNull(result.tlsVersion, result.negotiatedAlpn).joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                result.peerCertSubject?.let { subject ->
                    Text(
                        text = subject,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            result.latencyMs?.let { latency ->
                Text(text = "$latency ms", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
    // SNI verdict.
    when (state.sniVerdict) {
        SniVerdictKind.NOT_BLOCKED -> Text(
            text = stringResource(R.string.conn_diagnose_sni_ok),
            style = MaterialTheme.typography.bodyLarge,
        )
        SniVerdictKind.FILTERED -> Text(
            text = stringResource(R.string.conn_diagnose_sni_filtered),
            style = MaterialTheme.typography.bodyLarge,
        )
        SniVerdictKind.TLS_BLOCKED -> Text(
            text = stringResource(R.string.conn_diagnose_tls_blocked),
            style = MaterialTheme.typography.bodyLarge,
        )
        SniVerdictKind.INCONCLUSIVE -> Text(
            text = stringResource(R.string.conn_diagnose_sni_inconclusive),
            style = MaterialTheme.typography.bodyLarge,
        )
        SniVerdictKind.CASE_SENSITIVE -> Text(
            // When the fix is on, the probe's "real" row is the
            // mixed-case SNI and the "case" row is the stored
            // lowercase SNI, so the plain sentence would read
            // backwards ("the real SNI is blocked, but the case
            // variant reaches"). Name no form; say the two forms
            // behave differently and point at the core test.
            text = stringResource(
                if (state.sniCaseMixed) {
                    R.string.conn_diagnose_sni_case_sensitive_fixed
                } else {
                    R.string.conn_diagnose_sni_case_sensitive
                }
            ),
            style = MaterialTheme.typography.bodyLarge,
        )
        SniVerdictKind.SKIPPED, null -> Unit
    }
    // Without an ALPN the probe's ClientHello carried none, while
    // the real connection sends the fingerprint's ALPN — so when
    // the verdict is inconclusive, say so instead of letting the
    // user read it as "TLS is blocked".
    if (!state.hasAlpn && state.sniVerdict == SniVerdictKind.INCONCLUSIVE) {
        Text(
            text = stringResource(R.string.conn_diagnose_sni_no_alpn_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    // WebSocket transport probe: only present for WS profiles whose
    // real-SNI handshake completed.
    state.ws?.let { ws ->
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (wsReachedServer(ws)) "✓" else "✕",
                color = if (wsReachedServer(ws)) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(end = 8.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "WebSocket ${ws.path}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                )
                Text(text = wsOutcomeText(ws), style = MaterialTheme.typography.bodySmall)
            }
            ws.latencyMs?.let { latency ->
                Text(text = "$latency ms", style = MaterialTheme.typography.bodySmall)
            }
        }
        when (state.wsVerdict) {
            WsVerdictKind.OK -> Text(
                text = stringResource(R.string.conn_diagnose_ws_ok),
                style = MaterialTheme.typography.bodyLarge,
            )
            WsVerdictKind.REACHED -> Text(
                text = stringResource(R.string.conn_diagnose_ws_reached, ws.httpStatus ?: 0),
                style = MaterialTheme.typography.bodyLarge,
            )
            WsVerdictKind.BLOCKED -> Text(
                text = stringResource(R.string.conn_diagnose_ws_blocked),
                style = MaterialTheme.typography.bodyLarge,
            )
            WsVerdictKind.SKIPPED, null -> Unit
        }
    }
    if (state.tls.isNotEmpty()) {
        Text(
            text = stringResource(R.string.conn_diagnose_fingerprint_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    // For a REALITY config the handshakes above test the
    // front-domain TLS, not REALITY itself: say so, so a failed
    // handshake is not read as "REALITY is blocked". Only the
    // core test proves REALITY connects.
    if (state.isReality && state.tls.isNotEmpty()) {
        Text(
            text = stringResource(R.string.conn_diagnose_reality_tls_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    when (state.tlsSkipped) {
        TlsSkippedReason.NOT_TLS -> Text(
            text = stringResource(R.string.conn_diagnose_tls_skipped_no_tls),
            style = MaterialTheme.typography.bodyMedium,
        )
        null -> Unit
    }
}

@Composable
private fun tcpOutcomeText(outcome: TcpOutcome): String {
    return when (outcome) {
        TcpOutcome.CONNECTED -> stringResource(R.string.conn_diagnose_tcp_ok)
        TcpOutcome.TIMEOUT -> stringResource(R.string.dns_diagnose_error_timeout)
        TcpOutcome.REFUSED -> stringResource(R.string.conn_diagnose_tcp_refused)
        TcpOutcome.RESET -> stringResource(R.string.conn_diagnose_tcp_reset)
        TcpOutcome.NETWORK -> stringResource(R.string.dns_diagnose_error_network)
    }
}

@Composable
private fun wsOutcomeText(result: WsProbeResult): String {
    return when (result.outcome) {
        WsOutcome.UPGRADED -> stringResource(R.string.conn_diagnose_ws_upgraded)
        WsOutcome.HTTP_ERROR -> "HTTP ${result.httpStatus ?: 0}"
        WsOutcome.TIMEOUT -> stringResource(R.string.dns_diagnose_error_timeout)
        WsOutcome.RESET -> stringResource(R.string.conn_diagnose_tcp_reset)
        WsOutcome.NETWORK -> stringResource(R.string.dns_diagnose_error_network)
    }
}

@Composable
private fun tlsVariantText(result: TlsProbeResult): String {
    return when (result.variant) {
        TlsProbeVariant.REAL_SNI -> stringResource(R.string.conn_diagnose_sni_real, result.sni.orEmpty())
        TlsProbeVariant.HARMLESS_SNI -> stringResource(R.string.conn_diagnose_sni_harmless)
        TlsProbeVariant.NO_SNI -> stringResource(R.string.conn_diagnose_sni_none)
        TlsProbeVariant.CASE_SNI -> stringResource(R.string.conn_diagnose_sni_case, result.sni.orEmpty())
    }
}

/** The fragment trials of this run, one line each, the suggested one
 *  marked. A trial whose handshake completed can be picked (radio);
 *  Apply stores the picked one. Or a line saying none completed (Apply
 *  then uses Settings). */
@Composable
private fun FragmentTrials(
    trials: List<FragmentTrialResult>,
    best: FragmentPreset?,
    selected: FragmentPreset?,
    onSelect: (FragmentPreset) -> Unit,
) {
    if (trials.isEmpty()) return
    Spacer(modifier = Modifier.height(8.dp))
    Text(
        text = stringResource(R.string.fragment_trials_title),
        style = MaterialTheme.typography.bodyMedium,
        fontWeight = FontWeight.Bold,
    )
    trials.forEach { trial ->
        val label = trial.preset.recipeId?.let { fragmentRecipeName(it) }
            ?: stringResource(R.string.fragment_trial_values, trial.preset.length, trial.preset.interval)
        val outcome = tlsOutcomeText(trial.outcome)
        val latency = trial.latencyMs?.let { stringResource(R.string.server_test_delay_value, it.toInt()) }
        val line = listOfNotNull(label, outcome, latency).joinToString(" · ")
        val isBest = trial.preset == best
        val selectable = isSelectableTrial(trial)
        val isSelected = selectable && trial.preset == selected
        val rowModifier = if (selectable) {
            Modifier
                .fillMaxWidth()
                .selectable(selected = isSelected, onClick = { onSelect(trial.preset) }, role = Role.RadioButton)
        } else {
            Modifier.fillMaxWidth()
        }
        Row(modifier = rowModifier, verticalAlignment = Alignment.CenterVertically) {
            if (selectable) {
                // The row is the click target; the radio only shows the state.
                RadioButton(selected = isSelected, onClick = null)
                Spacer(modifier = Modifier.width(8.dp))
            }
            Text(
                text = if (isBest) stringResource(R.string.fragment_trial_best, line) else line,
                style = MaterialTheme.typography.bodySmall,
                color = if (isBest) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                fontWeight = if (isBest) FontWeight.Bold else FontWeight.Normal,
            )
        }
    }
    Text(
        text = stringResource(if (best == null) R.string.fragment_trials_none else R.string.fragment_trials_limit),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

/** Display name of a layered fragment recipe id. */
@Composable
private fun fragmentRecipeName(id: String): String {
    return when (id) {
        FragmentRecipes.FRAG_A.id -> stringResource(R.string.fragment_recipe_frag_a)
        FragmentRecipes.FRAG_A_REORDERED.id -> stringResource(R.string.fragment_recipe_frag_a_reordered)
        else -> id
    }
}

@Composable
private fun tlsOutcomeText(outcome: TlsOutcome): String {
    return when (outcome) {
        TlsOutcome.HANDSHAKE_OK -> stringResource(R.string.conn_diagnose_handshake_ok)
        TlsOutcome.HANDSHAKE_FAILED -> stringResource(R.string.conn_diagnose_handshake_failed)
        TlsOutcome.TIMEOUT -> stringResource(R.string.dns_diagnose_error_timeout)
        TlsOutcome.RESET -> stringResource(R.string.conn_diagnose_tcp_reset)
        TlsOutcome.NETWORK -> stringResource(R.string.dns_diagnose_error_network)
    }
}

@Composable
private fun ProbeRow(result: DnsProbeResult) {
    val label = if (result.resolver == DnsResolver.SYSTEM) {
        stringResource(R.string.dns_diagnose_resolver_system)
    } else {
        result.resolver.displayName
    }
    val statusText = when {
        result.error != null -> stringResource(errorStringRes(result.error))
        result.ips != null -> result.ips.joinToString(", ")
        else -> ""
    }
    val answered = result.error == null && !result.ips.isNullOrEmpty()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = if (answered) "✓" else "✕",
            color = if (answered) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            modifier = Modifier.padding(end = 8.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold,
            )
            Text(text = statusText, style = MaterialTheme.typography.bodySmall)
            // System DNS already asks the resolvers the active network
            // assigned (usually the ISP's); show which ones were asked,
            // so the user can see whose answers the row reports.
            if (result.resolver == DnsResolver.SYSTEM && result.queriedServers.isNotEmpty()) {
                Text(
                    text = stringResource(
                        R.string.dns_diagnose_system_resolvers,
                        result.queriedServers.joinToString(", "),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        result.latencyMs?.let { latency ->
            Text(text = "$latency ms", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun verdictText(verdict: DnsVerdict): String {
    return when (verdict.kind) {
        DnsVerdictKind.HEALTHY -> stringResource(R.string.dns_diagnose_verdict_healthy)
        DnsVerdictKind.HIJACKED -> stringResource(R.string.dns_diagnose_verdict_hijacked)
        DnsVerdictKind.FILTERED -> stringResource(R.string.dns_diagnose_verdict_filtered)
        DnsVerdictKind.UNRESOLVABLE -> stringResource(R.string.dns_diagnose_verdict_unresolvable)
        DnsVerdictKind.DOH_UNREACHABLE -> stringResource(R.string.dns_diagnose_verdict_doh_unreachable)
        DnsVerdictKind.SYSTEM_DNS_FAILED -> stringResource(R.string.dns_diagnose_verdict_system_failed)
    }
}

private fun errorStringRes(error: ProbeError): Int {
    return when (error) {
        ProbeError.TIMEOUT -> R.string.dns_diagnose_error_timeout
        ProbeError.NETWORK -> R.string.dns_diagnose_error_network
        ProbeError.NO_ANSWER -> R.string.dns_diagnose_error_no_answer
        ProbeError.BAD_RESPONSE -> R.string.dns_diagnose_error_bad_response
        ProbeError.NO_RESOLVER -> R.string.dns_diagnose_error_no_resolver
    }
}
