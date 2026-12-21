package com.v2ray.ang.ui.dnsdiagnose

import com.v2ray.ang.AppConfig

/**
 * The verdict of one diagnose round, decided from the probe rows.
 * Pure logic, covered by unit tests.
 */
enum class DnsVerdictKind {
    /** Every resolver that answered agrees. */
    HEALTHY,

    /** The system resolver returns a bogon/private address, or answers that
     *  do not overlap with the DoH answers at all. */
    HIJACKED,

    /** The system resolver returns the known filtering sinkhole
     *  (10.10.34.34 / 10.10.34.35): the domain is filtered, not merely
     *  hijacked. Direct DoH fixes DNS, but the SNI is filtered too, so a
     *  fragment is also needed to reach the server. */
    FILTERED,

    /** Nothing answered: neither the system resolver nor any DoH endpoint. */
    UNRESOLVABLE,

    /** The system resolver answers but no DoH endpoint does, so the answers
     *  cannot be checked against a trusted source. */
    DOH_UNREACHABLE,

    /** The system resolver answers nothing while direct DoH works. */
    SYSTEM_DNS_FAILED,
}

data class DnsVerdict(
    val kind: DnsVerdictKind,
    val systemIps: List<String> = emptyList(),
    val dohIps: List<String> = emptyList(),
)

data class VerdictEvaluation(
    val verdict: DnsVerdict,
    /** True when the round should be run once more before concluding. */
    val needsRetry: Boolean,
)

/**
 * Decide the verdict from one probe round.
 *
 * IP sets are compared, not exact strings: a domain may legitimately
 * resolve to several addresses (round-robin), so any overlap between the
 * system answer and the DoH answers counts as agreement.
 */
fun evaluateVerdict(results: List<DnsProbeResult>): VerdictEvaluation {
    val system = results.firstOrNull { it.resolver == DnsResolver.SYSTEM }
    val dohResults = results.filter { it.resolver != DnsResolver.SYSTEM }
    val dohOk = dohResults.filter { it.ips != null && it.ips.isNotEmpty() }
    val systemIps = system?.ips.orEmpty()
    val systemOk = systemIps.isNotEmpty()
    val dohIps = dohOk.flatMap { it.ips.orEmpty() }.toSet().toList()

    if (!systemOk && dohOk.isEmpty()) {
        return VerdictEvaluation(DnsVerdict(DnsVerdictKind.UNRESOLVABLE), needsRetry = false)
    }
    if (!systemOk) {
        return VerdictEvaluation(
            DnsVerdict(DnsVerdictKind.SYSTEM_DNS_FAILED, dohIps = dohIps),
            needsRetry = false
        )
    }
    // The filtering sinkhole is checked before DOH_UNREACHABLE on
    // purpose: 10.10.34.34/35 alone proves the domain is filtered,
    // even when no DoH endpoint answered to confirm the real address.
    // In that case the verdict is FILTERED with an empty DoH list, and
    // the screen says so instead of hiding the filtering behind
    // "DoH does not answer".
    if (systemIps.any { isFilteringIp(it) }) {
        return VerdictEvaluation(
            DnsVerdict(DnsVerdictKind.FILTERED, systemIps = systemIps, dohIps = dohIps),
            needsRetry = false
        )
    }
    if (dohOk.isEmpty()) {
        return VerdictEvaluation(
            DnsVerdict(DnsVerdictKind.DOH_UNREACHABLE, systemIps = systemIps),
            needsRetry = false
        )
    }
    if (systemIps.any { isBogonIp(it) }) {
        return VerdictEvaluation(
            DnsVerdict(DnsVerdictKind.HIJACKED, systemIps = systemIps, dohIps = dohIps),
            needsRetry = false
        )
    }
    val systemSet = systemIps.toSet()
    val dohSet = dohIps.toSet()
    if (systemSet.intersect(dohSet).isNotEmpty()) {
        return VerdictEvaluation(
            DnsVerdict(DnsVerdictKind.HEALTHY, systemIps = systemIps, dohIps = dohIps),
            // No retry: DoH endpoints may legitimately return different
            // subsets of a round-robin pool, and the verdict is already
            // conclusive (the system answer overlaps the DoH union).
            needsRetry = false
        )
    }
    // Disjoint public answers with no bogon: most likely a hijack, but DNS
    // can be flaky, so the caller retries once before concluding.
    return VerdictEvaluation(
        DnsVerdict(DnsVerdictKind.HIJACKED, systemIps = systemIps, dohIps = dohIps),
        needsRetry = true
    )
}

/**
 * The direct-DoH endpoint to write first when the fix is applied: the
 * fastest endpoint that answered this diagnose round. IP-based and
 * hostname endpoints both qualify (AppConfig.isDirectDohAddress):
 * hostname endpoints are written with bootstrap hosts entries, and
 * on some networks one of them is the only resolver that answers.
 * An endpoint qualifies only when at least one of its
 * answers is a plausible public address: an endpoint whose answers are
 * all bogons is itself intercepted, and promoting it to first place
 * would make the core ask the filter for the domain. Null when no such
 * endpoint answered, in which case the fix keeps the standard order.
 */
fun preferredDohAddress(results: List<DnsProbeResult>): String? {
    return results
        .filter { AppConfig.isDirectDohAddress(it.resolver.dohUrl) }
        .filter { it.ips.orEmpty().any { ip -> !isBogonIp(ip) } }
        .minByOrNull { it.latencyMs ?: Long.MAX_VALUE }
        ?.resolver?.dohUrl
}

/**
 * The IP a direct-DoH endpoint answered for the domain, for the core
 * test to dial directly: the delay measurement never loads the
 * config's DNS section, so the direct-DoH fix cannot take effect
 * there and the server domain would resolve through the poisoned
 * system resolver. Only DoH answers count — the system IP would make
 * the test succeed for a config whose real connection fails on DNS —
 * and only plausible public addresses: a bogon answer (including the
 * filtering sinkhole) means that endpoint is itself intercepted.
 * This returns an IP literal, never an endpoint URL; confusing the
 * two is what broke the 2026-11-28 attempt (reverted in 467a773).
 * Null when no DoH endpoint answered plausibly.
 */
fun trustedDohIp(results: List<DnsProbeResult>): String? {
    return results
        .filter { it.resolver != DnsResolver.SYSTEM }
        .filter { it.ips.orEmpty().any { ip -> !isBogonIp(ip) } }
        .minByOrNull { it.latencyMs ?: Long.MAX_VALUE }
        ?.ips.orEmpty()
        .firstOrNull { !isBogonIp(it) }
}

/**
 * True for the known filtering sinkhole addresses: when the system
 * resolver returns one of these for a public domain, the domain is
 * filtered (for example, pages.dev on Iranian networks returns
 * 10.10.34.35). This is a subset of [isBogonIp] and must be checked
 * first, so a filtered domain is not reported as a generic hijack.
 */
fun isFilteringIp(ip: String): Boolean {
    return ip.trim() == "10.10.34.34" || ip.trim() == "10.10.34.35"
}

/**
 * True for addresses a public DNS answer should never contain:
 * RFC1918, loopback, 0/8, link-local, shared address space, and the
 * IPv6 equivalents. A resolver answering one of these for a public domain
 * is proof of hijacking, not a flaky race.
 */
fun isBogonIp(ip: String): Boolean {
    val trimmed = ip.trim()
    val v4 = trimmed.split(".")
    if (v4.size == 4) {
        val octets = v4.map { it.toIntOrNull() ?: return false }
        if (octets.any { it < 0 || it > 255 }) return false
        val (a, b) = octets
        return when {
            a == 10 -> true
            a == 172 && b in 16..31 -> true
            a == 192 && b == 168 -> true
            a == 127 -> true
            a == 0 -> true
            a == 169 && b == 254 -> true
            a == 100 && b in 64..127 -> true
            else -> false
        }
    }
    val lower = trimmed.lowercase()
    if (lower == "::1") return true
    val firstHextet = lower.substringBefore(":")
    return when {
        firstHextet.startsWith("fe8") || firstHextet.startsWith("fe9") ||
            firstHextet.startsWith("fea") || firstHextet.startsWith("feb") -> true
        firstHextet.startsWith("fc") || firstHextet.startsWith("fd") -> true
        else -> false
    }
}
