package com.v2ray.ang.ui.dnsdiagnose

/**
 * State of the core test: a real connection through the Xray core, the
 * same way the app itself connects. The probes can only test the
 * phone's TLS handshake, which differs from the core's (fingerprint),
 * so a probe verdict never proves the config itself works — or fails.
 * The core test is the final proof.
 *
 * Honest limit: the test runs the speed-test config
 * ([com.v2ray.ang.core.CoreConfigManager.getV2rayConfig4Speedtest]),
 * which clears the inbounds so it can run alongside a connected core
 * and strips the DNS section — so it does not exercise the direct-DoH
 * fix. DNS is covered by the DNS stage and the fix verification above;
 * this test proves the TLS and transport path through the core.
 */
sealed interface CoreTestState {
    data object Idle : CoreTestState
    data object Testing : CoreTestState
    data class Success(val delayMs: Long) : CoreTestState
    data class Failed(val stage: CoreTestStage, val message: String?) : CoreTestState
}

/**
 * The stage of the connection where the core test failed. The core
 * reports the failure as one error string; [coreTestStageFromError]
 * reads the stage out of it. The raw message is always kept on
 * [CoreTestState.Failed] alongside the stage, so a wrong guess never
 * hides what the core actually said.
 */
enum class CoreTestStage {
    DNS,
    TCP,
    TLS,
    WS,
    UNKNOWN,
}

/**
 * Best-effort stage of a core-test failure, read from the core's error
 * message. The message is a chain (the HTTP client wraps the dial and
 * transport errors), so the match is by substring, case-insensitive,
 * in this order: DNS first, because a DNS failure also contains
 * "dial tcp"; then WebSocket, before TLS, because a WebSocket
 * handshake failure also contains "handshake"; then TLS; then TCP.
 * Anything else, including a null or blank message and a bare timeout
 * ("context deadline exceeded"), is [CoreTestStage.UNKNOWN] — the
 * message itself is what the screen shows, the stage is only a label.
 */
fun coreTestStageFromError(message: String?): CoreTestStage {
    if (message.isNullOrBlank()) return CoreTestStage.UNKNOWN
    val text = message.lowercase()
    if (text.contains("no such host") ||
        text.contains("lookup") ||
        text.contains("name resolution") ||
        text.contains("server misbehaving") ||
        text.contains("dns")
    ) {
        return CoreTestStage.DNS
    }
    if (text.contains("websocket")) return CoreTestStage.WS
    if (text.contains("tls") ||
        text.contains("handshake") ||
        text.contains("x509") ||
        text.contains("certificate") ||
        text.contains("first record")
    ) {
        return CoreTestStage.TLS
    }
    if (text.contains("connection refused") ||
        text.contains("connection reset") ||
        text.contains("network is unreachable") ||
        text.contains("no route to host") ||
        text.contains("broken pipe") ||
        text.contains("dial tcp") ||
        text.contains("i/o timeout")
    ) {
        return CoreTestStage.TCP
    }
    return CoreTestStage.UNKNOWN
}

/** Pure mapping of a measured delay to a test state; covered by unit tests. */
fun coreTestStateFromDelay(delayMs: Long, errorMessage: String? = null): CoreTestState {
    return if (delayMs >= 0) CoreTestState.Success(delayMs)
    else CoreTestState.Failed(coreTestStageFromError(errorMessage), errorMessage)
}
