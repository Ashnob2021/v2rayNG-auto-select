package com.v2ray.ang.ui.dnsdiagnose

enum class DnsDiagnosePhase {
    LOADING,
    NO_PROFILE,
    NO_DOMAIN,
    READY,
}

data class DnsDiagnoseUiState(
    val guid: String = "",
    val remarks: String = "",
    val domain: String = "",
    val flagOn: Boolean = false,
    val sniCaseMixed: Boolean = false,
    val phase: DnsDiagnosePhase = DnsDiagnosePhase.LOADING,
    val probing: Boolean = false,
    val rows: List<DnsProbeResult> = emptyList(),
    val verdict: DnsVerdict? = null,
    val fixVerified: Boolean = false,
    val tcp: TcpProbeResult? = null,
    val tls: List<TlsProbeResult> = emptyList(),
    val sniVerdict: SniVerdictKind? = null,
    val sniFixOffered: Boolean = false,
    val fragmentEnabled: Boolean = false,
    val fragmentFixOffered: Boolean = false,
    // The profile's own fragment values (null = Settings → Fragment).
    val fragmentLength: String? = null,
    val fragmentInterval: String? = null,
    // The profile's layered fragment recipe id (null = none).
    val fragmentRecipe: String? = null,
    // Fragment trials of this run and the preset they suggest (null
    // when none completed: Apply then uses Settings → Fragment).
    val fragmentTrials: List<FragmentTrialResult> = emptyList(),
    val fragmentBest: FragmentPreset? = null,
    // The trial the user picked to apply (null = the suggested one).
    val fragmentSelected: FragmentPreset? = null,
    // Whether the probe's TLS handshakes carried an ALPN (false
    // when the profile has none). The screen needs it to explain
    // an inconclusive SNI verdict honestly.
    val hasAlpn: Boolean = true,
    // Whether the profile is REALITY. The screen needs it to phrase
    // the FILTERED fix note honestly: for REALITY the SNI is the front
    // domain, not the server domain, and fragment is not the fix.
    val isReality: Boolean = false,
    val tlsSkipped: TlsSkippedReason? = null,
    val ws: WsProbeResult? = null,
    val wsVerdict: WsVerdictKind? = null,
    val coreTest: CoreTestState = CoreTestState.Idle,
)

sealed interface DnsDiagnoseAction {
    data object Retest : DnsDiagnoseAction
    data object ApplyFix : DnsDiagnoseAction
    data object RevertFix : DnsDiagnoseAction
    data object ApplySniFix : DnsDiagnoseAction
    data object RevertSniFix : DnsDiagnoseAction
    data object ApplyFragmentFix : DnsDiagnoseAction
    data object RevertFragmentFix : DnsDiagnoseAction
    data class SelectFragmentTrial(val preset: FragmentPreset) : DnsDiagnoseAction
    data object TestCore : DnsDiagnoseAction
}
