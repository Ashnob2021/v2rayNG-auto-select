package com.v2ray.ang.ui.dnsdiagnose

import com.v2ray.ang.AppConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The hostname DoH endpoints (NetDoctor's list) carry hardcoded
 * bootstrap IPs so the probe never asks the system resolver for
 * their hostname; the IP-based endpoints carry none.
 */
class DnsResolverTest {

    private val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    private val hostnameResolvers = listOf(
        DnsResolver.DOH_DNS_GOOGLE,
        DnsResolver.DOH_MOZILLA_CF,
        DnsResolver.DOH_OPENDNS,
        DnsResolver.DOH_ADGUARD_DOMAIN,
        DnsResolver.DOH_NEXTDNS,
        DnsResolver.DOH_CONTROLD_DOMAIN,
        DnsResolver.DOH_CLEANBROWSING,
        DnsResolver.DOH_LIBREDNS,
        DnsResolver.DOH_DNS4ALL,
        DnsResolver.DOH_QUAD9_DOMAIN,
        DnsResolver.DOH_MULLVAD_DOMAIN,
    )

    @Test
    fun hostnameResolversHaveBootstrapIps() {
        for (resolver in hostnameResolvers) {
            assertTrue("${resolver.name} must have bootstrap IPs", resolver.bootstrapIps.isNotEmpty())
            assertTrue("${resolver.name} must have a hostname", resolver.hostName.isNotEmpty())
            assertTrue("${resolver.name} hostname must not be an IP", !ipv4.matches(resolver.hostName))
            for (ip in resolver.bootstrapIps) {
                assertTrue("${resolver.name} bootstrap $ip must be IPv4", ipv4.matches(ip))
            }
            // The hostname is the host part of the endpoint URL.
            val urlHost = resolver.dohUrl!!.substringAfter("://").substringBefore('/').substringBefore(':')
            assertEquals(resolver.name, urlHost, resolver.hostName)
        }
    }

    @Test
    fun ipResolversHaveNoBootstrapIps() {
        for (resolver in listOf(DnsResolver.DOH_45_11_45_11, DnsResolver.DOH_101_101_101_101)) {
            assertTrue("${resolver.name} must have no bootstrap IPs", resolver.bootstrapIps.isEmpty())
            assertTrue("${resolver.name} hostname must be the IP", ipv4.matches(resolver.hostName))
        }
    }

    @Test
    fun cloudflareIsTheOnlyHostnameResolverWithoutBootstrap() {
        // cloudflare-dns.com resolves its hostname through the 1.1.1.1
        // DoH endpoint first (probeDohCloudflare); every other
        // hostname endpoint pins hardcoded bootstrap IPs.
        val withoutBootstrap = DnsResolver.entries
            .filter { it.dohUrl != null && !ipv4.matches(it.hostName) && it.bootstrapIps.isEmpty() }
        assertEquals(listOf(DnsResolver.DOH_CLOUDFLARE), withoutBootstrap)
    }

    @Test
    fun appConfigBootstrapMapMatchesTheResolverEnum() {
        // AppConfig.DIRECT_DOH_HOSTNAME_BOOTSTRAPS mirrors these
        // bootstrap IPs for the core (which cannot import this enum);
        // the two must not drift, or the fix would pin a different IP
        // than the probe used.
        val expected = DnsResolver.entries
            .filter { it.bootstrapIps.isNotEmpty() }
            .associate { it.hostName to it.bootstrapIps }
        assertEquals(expected, AppConfig.DIRECT_DOH_HOSTNAME_BOOTSTRAPS)
    }
}
