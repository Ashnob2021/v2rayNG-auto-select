package com.v2ray.ang.ui.dnsdiagnose

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DnsFixVerificationTest {

    private fun config(
        servers: String = """{"address": "https://1.1.1.1/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}""",
        hosts: String = "{}",
        outboundAddress: String = "example.org",
        domainStrategy: String? = "UseIP",
    ): String {
        val sockopt = if (domainStrategy == null) {
            ""
        } else {
            """, "sockopt": {"domainStrategy": "$domainStrategy"}"""
        }
        return """
            {
              "dns": {"hosts": $hosts, "servers": [$servers, "https://cloudflare-dns.com/dns-query"]},
              "outbounds": [
                {"protocol": "vless", "settings": {"address": "$outboundAddress", "port": 443}, "streamSettings": {"network": "tcp"$sockopt}, "tag": "proxy"},
                {"protocol": "freedom", "tag": "direct"}
              ]
            }
        """.trimIndent()
    }

    private fun configWithSettings(protocol: String, settings: String, domain: String = "example.org"): String {
        return """
            {
              "dns": {"hosts": {}, "servers": [{"address": "https://1.1.1.1/dns-query", "domains": ["full:$domain"], "tag": "direct-doh"}, "https://cloudflare-dns.com/dns-query"]},
              "outbounds": [
                {"protocol": "$protocol", "settings": $settings, "streamSettings": {"network": "tcp", "sockopt": {"domainStrategy": "UseIP"}}, "tag": "proxy"},
                {"protocol": "freedom", "tag": "direct"}
              ]
            }
        """.trimIndent()
    }

    @Test
    fun `applied config is verified`() {
        assertTrue(isDirectDohAppliedInConfig(config(), "example.org"))
    }

    @Test
    fun `config with a newer doh address is verified`() {
        assertTrue(
            isDirectDohAppliedInConfig(
                config(servers = """{"address": "https://208.67.222.222/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `config with a small operator doh address is verified`() {
        assertTrue(
            isDirectDohAppliedInConfig(
                config(servers = """{"address": "https://185.222.222.222/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `domain match is case insensitive`() {
        assertTrue(isDirectDohAppliedInConfig(config(outboundAddress = "Example.Org"), "EXAMPLE.ORG"))
    }

    @Test
    fun `config without useip sockopt is not verified`() {
        assertFalse(isDirectDohAppliedInConfig(config(domainStrategy = null), "example.org"))
    }

    @Test
    fun `config with asis domain strategy is not verified`() {
        assertFalse(isDirectDohAppliedInConfig(config(domainStrategy = "AsIs"), "example.org"))
    }

    @Test
    fun `config without direct doh server is not verified`() {
        assertFalse(
            isDirectDohAppliedInConfig(
                config(servers = """{"address": "https://cloudflare-dns.com/dns-query", "domains": ["geosite:google"]}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `config with another known doh address is verified`() {
        assertTrue(
            isDirectDohAppliedInConfig(
                config(servers = """{"address": "https://8.8.8.8/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `config with several direct doh servers is verified`() {
        assertTrue(
            isDirectDohAppliedInConfig(
                config(
                    servers = """{"address": "https://1.1.1.1/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}, {"address": "https://9.9.9.9/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}"""
                ),
                "example.org"
            )
        )
    }

    @Test
    fun `config with an unknown doh address is not verified`() {
        assertFalse(
            isDirectDohAppliedInConfig(
                config(servers = """{"address": "https://dns.example.com/dns-query", "domains": ["full:example.org"], "tag": "direct-doh"}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `config with a poisoned hosts entry is not verified`() {
        assertFalse(
            isDirectDohAppliedInConfig(
                config(hosts = """{"example.org": "10.10.34.35"}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `config for another domain is not verified`() {
        assertFalse(isDirectDohAppliedInConfig(config(), "example.com"))
    }

    @Test
    fun `vmess config is verified`() {
        assertTrue(
            isDirectDohAppliedInConfig(
                configWithSettings("vmess", """{"vnext": [{"address": "example.org", "port": 443, "users": []}]}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `vmess config for another domain is not verified`() {
        assertFalse(
            isDirectDohAppliedInConfig(
                configWithSettings("vmess", """{"vnext": [{"address": "example.com", "port": 443, "users": []}]}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `shadowsocks config is verified`() {
        assertTrue(
            isDirectDohAppliedInConfig(
                configWithSettings("shadowsocks", """{"servers": [{"address": "example.org", "port": 8388, "method": "aes-256-gcm", "password": "x"}]}"""),
                "example.org"
            )
        )
    }

    @Test
    fun `invalid json is not verified`() {
        assertFalse(isDirectDohAppliedInConfig("{not json", "example.org"))
        assertFalse(isDirectDohAppliedInConfig("", "example.org"))
        assertFalse(isDirectDohAppliedInConfig(null, "example.org"))
    }

    @Test
    fun `config without dns is not verified`() {
        assertFalse(isDirectDohAppliedInConfig("""{"outbounds": []}""", "example.org"))
    }
}
