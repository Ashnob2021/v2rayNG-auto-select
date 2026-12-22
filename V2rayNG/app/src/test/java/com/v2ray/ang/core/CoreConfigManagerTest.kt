package com.v2ray.ang.core

import com.v2ray.ang.core.CoreConfigManager.OutboundDomainResolution
import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.V2rayConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class CoreConfigManagerTest {

    private val directDohDomains = setOf("example.org")

    @Test
    fun `direct doh domain uses core dns when resolve method is do not resolve`() {
        assertEquals(
            OutboundDomainResolution.USE_CORE_DNS,
            CoreConfigManager.planOutboundDomainResolution("example.org", directDohDomains, "0", false)
        )
    }

    @Test
    fun `direct doh domain uses core dns when resolve method is resolve and add`() {
        assertEquals(
            OutboundDomainResolution.USE_CORE_DNS,
            CoreConfigManager.planOutboundDomainResolution("example.org", directDohDomains, "1", false)
        )
    }

    @Test
    fun `direct doh domain uses core dns when resolve method is resolve and replace`() {
        assertEquals(
            OutboundDomainResolution.USE_CORE_DNS,
            CoreConfigManager.planOutboundDomainResolution("example.org", directDohDomains, "2", false)
        )
    }

    @Test
    fun `direct doh domain match is case insensitive`() {
        assertEquals(
            OutboundDomainResolution.USE_CORE_DNS,
            CoreConfigManager.planOutboundDomainResolution("Example.Org", directDohDomains, "0", false)
        )
    }

    @Test
    fun `other domain is untouched when resolve method is do not resolve`() {
        assertEquals(
            OutboundDomainResolution.NONE,
            CoreConfigManager.planOutboundDomainResolution("example.com", directDohDomains, "0", false)
        )
    }

    @Test
    fun `other domain is untouched when resolve method is resolve and replace`() {
        assertEquals(
            OutboundDomainResolution.NONE,
            CoreConfigManager.planOutboundDomainResolution("example.com", directDohDomains, "2", false)
        )
    }

    @Test
    fun `other domain is untouched when resolve method is unknown`() {
        assertEquals(
            OutboundDomainResolution.NONE,
            CoreConfigManager.planOutboundDomainResolution("example.com", directDohDomains, null, false)
        )
    }

    @Test
    fun `other domain with existing hosts entry uses it when resolve method is resolve and add`() {
        assertEquals(
            OutboundDomainResolution.USE_EXISTING_HOSTS,
            CoreConfigManager.planOutboundDomainResolution("example.com", directDohDomains, "1", true)
        )
    }

    @Test
    fun `other domain is pre resolved when resolve method is resolve and add`() {
        assertEquals(
            OutboundDomainResolution.PRE_RESOLVE_TO_HOSTS,
            CoreConfigManager.planOutboundDomainResolution("example.com", directDohDomains, "1", false)
        )
    }

    private fun dohServer(address: String) = V2rayConfig.DnsBean.ServersBean(
        address = address,
        domains = listOf("full:example.org"),
        tag = AppConfig.TAG_DIRECT_DOH,
    )

    private fun dnsWith(vararg servers: Any) = V2rayConfig.DnsBean(
        servers = arrayListOf(*servers),
        tag = AppConfig.TAG_DNS,
    )

    @Test
    fun `direct doh domains and endpoints come from the tagged entries in order`() {
        val dns = dnsWith(
            dohServer("https://doh.dns4all.eu/dns-query"),
            V2rayConfig.DnsBean.ServersBean(address = "223.5.5.5", domains = listOf("geosite:cn")),
            dohServer("https://1.1.1.1/dns-query"),
            dohServer("https://doh.dns4all.eu/dns-query"),
        )
        assertEquals(setOf("example.org"), CoreConfigManager.directDohDomainsOf(dns))
        assertEquals(
            listOf("https://doh.dns4all.eu/dns-query", "https://1.1.1.1/dns-query"),
            CoreConfigManager.directDohEndpointsOf(dns),
        )
        assertEquals(emptySet<String>(), CoreConfigManager.directDohDomainsOf(null))
        assertEquals(emptyList<String>(), CoreConfigManager.directDohEndpointsOf(null))
    }

    private fun proxyOutbound(protocol: String, address: String) = V2rayConfig.OutboundBean(
        protocol = protocol,
        settings = V2rayConfig.OutboundBean.OutSettingsBean(address = address, port = 443),
    )

    @Test
    fun `outbound address is rewritten to the trusted ip only for direct doh domains`() {
        val matching = proxyOutbound("vless", "example.org")
        val upperCase = proxyOutbound("vless", "EXAMPLE.ORG")
        val otherDomain = proxyOutbound("trojan", "other.org")
        val ipAddress = proxyOutbound("vless", "1.2.3.4")
        val wireguard = proxyOutbound("wireguard", "example.org")
        CoreConfigManager.rewriteOutboundAddressesToProbeIp(
            listOf(matching, upperCase, otherDomain, ipAddress, wireguard),
            mapOf("example.org" to "93.184.216.34"),
        )
        assertEquals("93.184.216.34", matching.getServerAddress())
        assertEquals("93.184.216.34", upperCase.getServerAddress())
        assertEquals("other.org", otherDomain.getServerAddress())
        assertEquals("1.2.3.4", ipAddress.getServerAddress())
        assertEquals("example.org", wireguard.settings?.address)
    }

    @Test
    fun `a doh endpoint url is never written as the outbound address`() {
        // Regression: the Nov 2026 attempt passed preferredDohAddress
        // (the endpoint URL) as the probe IP, breaking the core test
        // for a working config; it was reverted in 467a773.
        val outbound = proxyOutbound("vless", "example.org")
        CoreConfigManager.rewriteOutboundAddressesToProbeIp(
            listOf(outbound),
            mapOf("example.org" to "https://208.67.222.222/dns-query"),
        )
        assertEquals("example.org", outbound.getServerAddress())
        CoreConfigManager.rewriteOutboundAddressesToProbeIp(
            listOf(outbound),
            mapOf("example.org" to null),
        )
        assertEquals("example.org", outbound.getServerAddress())
    }

    @Test
    fun `probe ip applies only to its own domain`() {
        assertEquals("93.184.216.34",
            CoreConfigManager.probeIpForDomain("example.org", "93.184.216.34", "Example.Org"))
        // Chain domain must not inherit the diagnose profile's IP.
        assertEquals(null,
            CoreConfigManager.probeIpForDomain("other.org", "93.184.216.34", "example.org"))
        assertEquals(null,
            CoreConfigManager.probeIpForDomain("example.org", "93.184.216.34", null))
        assertEquals(null,
            CoreConfigManager.probeIpForDomain("example.org", "https://8.8.8.8/dns-query", "example.org"))
    }
}
