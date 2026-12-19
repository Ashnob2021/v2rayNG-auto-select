package com.v2ray.ang.ui.dnsdiagnose

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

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
        DnsResolver.DOH_CLOUDFLARE,
    )

    @Test
    fun hostnameResolversHaveBootstrapIps() {
        for (resolver in hostnameResolvers) {
            assertTrue(resolver.bootstrapIps.isNotEmpty(), "${resolver.name} must have bootstrap IPs")
            assertTrue(resolver.hostName.isNotEmpty(), "${resolver.name} must have a hostname")
            assertTrue(!ipv4.matches(resolver.hostName), "${resolver.name} hostname must not be an IP")
            for (ip in resolver.bootstrapIps) {
                assertTrue(ipv4.matches(ip), "${resolver.name} bootstrap $ip must be IPv4")
            }
            // The hostname is the host part of the endpoint URL.
            val urlHost = resolver.dohUrl!!.substringAfter("://").substringBefore('/').substringBefore(':')
            assertEquals(urlHost, resolver.hostName, resolver.name)
        }
    }

    @Test
    fun ipResolversHaveNoBootstrapIps() {
        for (resolver in listOf(DnsResolver.DOH_45_11_45_11, DnsResolver.DOH_101_101_101_101)) {
            assertTrue(resolver.bootstrapIps.isEmpty(), "${resolver.name} must have no bootstrap IPs")
            assertTrue(ipv4.matches(resolver.hostName), "${resolver.name} hostname must be the IP")
        }
    }

    @Test
    fun everyHostnameResolverHasBootstrap() {
        // Single source in AppConfig: probe and fix pin the same IPs,
        // cloudflare-dns.com included.
        val withoutBootstrap = DnsResolver.entries
            .filter { it.dohUrl != null && !ipv4.matches(it.hostName) && it.bootstrapIps.isEmpty() }
        assertEquals(emptyList<DnsResolver>(), withoutBootstrap)
        assertEquals(listOf("1.1.1.1", "1.0.0.1"), DnsResolver.DOH_CLOUDFLARE.bootstrapIps)
    }
}
