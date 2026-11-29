package com.v2ray.ang.ui.dnsdiagnose

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser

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
 * this test proves the TLS and transport path through the core. The
 * probe's trusted IP is pinned in the test config's `dns.hosts`
 * ([pinProbeIpInConfig]) so the core dials the real server: without
 * it, on a network where the system DNS is poisoned, the core dials
 * the filtering sinkhole and the measurement hangs on the blackholed
 * connection instead of answering.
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

/**
 * Pins the probe's trusted IP for [domain] into a speed-test config,
 * so the core test dials the real server instead of the system DNS
 * answer, and resolves the delay-test URL through DoH instead of the
 * system DNS. Pure logic, covered by unit tests.
 *
 * The speed-test config strips the DNS section, so the core resolves
 * every domain through the system DNS. On a network where the system
 * DNS is poisoned (it returns the filtering sinkhole), the core dials
 * the sinkhole and the measurement hangs on the blackholed connection
 * instead of answering — that is why the core test "does not answer"
 * for a domain-based config on such a network (2026-11-29: the
 * World-Civil REALITY config, system DNS 10.10.34.35). The diagnose
 * already has a trusted IP for the domain (a DoH answer the probes
 * dialled and reached); pinning it in `dns.hosts` lets the core test
 * reach the TLS stage. But the test also fetches a delay-test URL
 * (gstatic.com), which the core must resolve too — and on the same
 * poisoned network that lookup returns a sinkhole as well, so the
 * inner TLS handshake times out ("TLS handshake timeout", 2026-11-29
 * 19:18) even though the tunnel is up. So the probe's fastest
 * answering DoH endpoint is added as a catch-all DNS server
 * ([dohAddress], a plain DoH URL string): the test URL resolves
 * through DoH, and the test can prove the connection, which is its
 * job. DNS itself is covered by the DNS stage, not by this test.
 *
 * This is test-only, in the throwaway speed-test config: it does not
 * change the profile or the direct-DoH fix. It adds a `dns` section
 * (or merges into the existing one) with a `hosts` entry mapping the
 * domain to the single IP, the same shape NetDoctor writes, plus the
 * DoH server when one is given. Returns the config unchanged when
 * there is no domain or IP to pin, or when the JSON cannot be parsed.
 * A missing DoH address only skips the server entry; the hosts pin
 * still applies.
 */
fun pinProbeIpInConfig(
    configJson: String,
    domain: String,
    ip: String,
    dohAddress: String? = null,
): String {
    val domainTrimmed = domain.trim()
    val ipTrimmed = ip.trim()
    if (configJson.isBlank() || domainTrimmed.isEmpty() || ipTrimmed.isEmpty()) return configJson
    return try {
        val root = JsonParser.parseString(configJson).asJsonObject
        val dns = root.get("dns")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: JsonObject().also { root.add("dns", it) }
        val hosts = dns.get("hosts")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: JsonObject().also { dns.add("hosts", it) }
        val ips = JsonArray().also { it.add(ipTrimmed) }
        hosts.add(domainTrimmed, ips)
        val dohTrimmed = dohAddress?.trim().orEmpty()
        if (dohTrimmed.isNotEmpty()) {
            val servers = dns.get("servers")?.takeIf { it.isJsonArray }?.asJsonArray
                ?: JsonArray().also { dns.add("servers", it) }
            // A plain DoH URL string is a catch-all server: it resolves
            // every domain, including the delay-test URL's. It goes
            // first, so the core does not burn time on a dead entry
            // before reaching it.
            if (servers.none { it.isJsonPrimitive && it.asString == dohTrimmed }) {
                val withDoh = JsonArray()
                withDoh.add(dohTrimmed)
                servers.forEach { withDoh.add(it) }
                dns.add("servers", withDoh)
            }
        }
        root.toString()
    } catch (e: Exception) {
        configJson
    }
}
