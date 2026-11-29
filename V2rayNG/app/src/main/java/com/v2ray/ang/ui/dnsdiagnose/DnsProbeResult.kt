package com.v2ray.ang.ui.dnsdiagnose

/**
 * DNS probe result for one resolver.
 *
 * [ips] is non-null only when the resolver answered with a well-formed
 * response; an empty list means a valid response with no A records.
 * [error] is non-null when the probe failed for that resolver.
 * [queriedServers] holds the resolver server addresses actually asked,
 * for the system row: the DNS servers the active network assigned
 * (usually the ISP's), read from its link properties. Empty for DoH
 * rows, whose endpoint is in [DnsResolver.dohUrl].
 */
data class DnsProbeResult(
    val resolver: DnsResolver,
    val ips: List<String>?,
    val latencyMs: Long?,
    val error: ProbeError?,
    val queriedServers: List<String> = emptyList(),
)

enum class DnsResolver(
    /** Label shown in the UI for the DoH rows. The system row uses a string resource instead. */
    val displayName: String,
    /** DoH endpoint, or null for the system UDP resolver. */
    val dohUrl: String?,
    /**
     * Hardcoded bootstrap IPs for a hostname endpoint: the probe pins
     * the hostname to these IPs (an OkHttp [Dns] override) instead of
     * asking the system resolver, which may be the poisoned one under
     * test. Empty for IP-based endpoints, whose URL needs no lookup.
     */
    val bootstrapIps: List<String> = emptyList(),
) {
    SYSTEM("System DNS", null),
    DOH_1_1_1_1("DoH 1.1.1.1", "https://1.1.1.1/dns-query"),
    DOH_1_0_0_1("DoH 1.0.0.1", "https://1.0.0.1/dns-query"),
    // Secondaries of the big operators, next to their primaries: a
    // network that blocks a provider's main IP may still let its
    // secondary through (verified answering, 2026-11-29).
    DOH_1_0_0_2("DoH 1.0.0.2", "https://1.0.0.2/dns-query"),
    DOH_1_0_0_3("DoH 1.0.0.3", "https://1.0.0.3/dns-query"),
    DOH_8_8_8_8("DoH 8.8.8.8", "https://8.8.8.8/dns-query"),
    DOH_8_8_4_4("DoH 8.8.4.4", "https://8.8.4.4/dns-query"),
    DOH_9_9_9_9("DoH 9.9.9.9", "https://9.9.9.9/dns-query"),
    // More operators, same purpose: a filtered network blocks DoH
    // per IP/path, so the biggest endpoints (Cloudflare, Google,
    // Quad9) are the most likely to be blocked, while a smaller
    // operator's address may still be reachable.
    DOH_149_112_112_112("DoH 149.112.112.112", "https://149.112.112.112/dns-query"),
    DOH_208_67_222_222("DoH 208.67.222.222", "https://208.67.222.222/dns-query"),
    DOH_208_67_220_220("DoH 208.67.220.220", "https://208.67.220.220/dns-query"),
    DOH_94_140_14_14("DoH 94.140.14.14", "https://94.140.14.14/dns-query"),
    DOH_94_140_15_15("DoH 94.140.15.15", "https://94.140.15.15/dns-query"),
    DOH_94_140_14_15("DoH 94.140.14.15", "https://94.140.14.15/dns-query"),
    DOH_76_76_2_0("DoH 76.76.2.0", "https://76.76.2.0/dns-query"),
    DOH_185_222_222_222("DoH 185.222.222.222", "https://185.222.222.222/dns-query"),
    DOH_194_242_2_2("DoH 194.242.2.2", "https://194.242.2.2/dns-query"),
    DOH_77_88_8_8("DoH 77.88.8.8", "https://77.88.8.8/dns-query"),
    // Two more IP-based endpoints from NetDoctor (HarkTop): a network
    // that blocks a provider's main IP may still let a smaller
    // operator's address through (verified answering, 2026-11-29).
    DOH_45_11_45_11("DoH 45.11.45.11", "https://45.11.45.11/dns-query"),
    DOH_101_101_101_101("DoH 101.101.101.101", "https://101.101.101.101/dns-query"),
    DOH_CLOUDFLARE("DoH cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
    // Hostname endpoints from NetDoctor, with hardcoded bootstrap IPs:
    // the TLS handshake carries the hostname as SNI and connects to a
    // bootstrap IP the filter may not have blocklisted, unlike the
    // well-known DoH IPs. The direct-DoH fix can use one when the
    // diagnose found it answering: the generated config pins its
    // hostname to these bootstrap IPs in dns.hosts (see
    // AppConfig.DIRECT_DOH_HOSTNAME_BOOTSTRAPS), so the core never
    // asks the system resolver for it. Verified answering from
    // outside Iran, 2026-11-29.
    DOH_DNS_GOOGLE("DoH dns.google", "https://dns.google/dns-query", listOf("8.8.8.8", "8.8.4.4")),
    DOH_MOZILLA_CF("DoH mozilla.cloudflare-dns.com", "https://mozilla.cloudflare-dns.com/dns-query", listOf("104.16.248.249", "104.16.249.249")),
    DOH_OPENDNS("DoH doh.opendns.com", "https://doh.opendns.com/dns-query", listOf("146.112.41.2")),
    DOH_ADGUARD_DOMAIN("DoH dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query", listOf("94.140.14.14", "94.140.15.15")),
    DOH_NEXTDNS("DoH dns.nextdns.io", "https://dns.nextdns.io/dns-query", listOf("45.90.28.0", "45.90.30.0")),
    DOH_CONTROLD_DOMAIN("DoH freedns.controld.com", "https://freedns.controld.com/p0", listOf("76.76.2.0", "76.76.10.0")),
    DOH_CLEANBROWSING("DoH doh.cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/security-filter/", listOf("185.228.168.9")),
    DOH_LIBREDNS("DoH doh.libredns.gr", "https://doh.libredns.gr/dns-query", listOf("116.202.176.26")),
    // Two hostname endpoints wrongly excluded in 88fb3d86: plain curl
    // got HTTP 505 from them, but that was the servers rejecting
    // HTTP/1.1 DoH — over HTTP/2 (which OkHttp negotiates) both
    // answer with a valid DNS response (re-tested 2026-11-29).
    // doh.dns4all.eu is also the primary DoH in NetDoctor's own
    // working fix, pinned there to 194.0.5.3.
    DOH_DNS4ALL("DoH doh.dns4all.eu", "https://doh.dns4all.eu/dns-query", listOf("194.0.5.3")),
    DOH_QUAD9_DOMAIN("DoH dns.quad9.net", "https://dns.quad9.net/dns-query", listOf("9.9.9.9", "149.112.112.112")),
    // A third hostname endpoint wrongly excluded in 88fb3d86 (plain
    // curl got no response, 000): over HTTP/2 it answers with a valid
    // DNS response (re-tested 2026-11-29).
    DOH_MULLVAD_DOMAIN("DoH doh.mullvad.net", "https://doh.mullvad.net/dns-query", listOf("194.242.2.2"));

    /** Hostname of the DoH endpoint, or "" for the system resolver. */
    val hostName: String
        get() = dohUrl?.substringAfter("://")?.substringBefore('/')?.substringBefore(':') ?: ""
}

enum class ProbeError {
    TIMEOUT,
    NETWORK,
    NO_ANSWER,
    BAD_RESPONSE,
    NO_RESOLVER,
}
