package com.v2ray.ang

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AppConfigTest {

    @Test
    fun `preferred endpoint moves first and rest keep order`() {
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://208.67.222.222/dns-query")
        )
        assertEquals("https://208.67.222.222/dns-query", ordered.first())
        // Preferred + short fallback list, not all ~31 endpoints.
        assertEquals(AppConfig.DIRECT_DOH_FALLBACKS.size, ordered.size)
        assertEquals(AppConfig.DIRECT_DOH_FALLBACKS.toSet(), ordered.toSet())
    }

    @Test
    fun `unknown preferred endpoint is dropped`() {
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://unknown.example/dns-query")
        )
        assertEquals(AppConfig.DIRECT_DOH_FALLBACKS, ordered)
    }

    @Test
    fun `hostname preferred endpoint moves first`() {
        // 2026-12-20: every IP-based endpoint timed out on the user's
        // network and only doh.dns4all.eu answered; Apply must write
        // it first instead of dropping it as probe-only.
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://doh.dns4all.eu/dns-query")
        )
        assertEquals("https://doh.dns4all.eu/dns-query", ordered.first())
        assertEquals(AppConfig.DIRECT_DOH_FALLBACKS.toSet(), ordered.toSet())
    }

    @Test
    fun `bootstrap hosts pin hostname endpoints`() {
        val hosts = AppConfig.directDohBootstrapHosts()
        assertEquals(listOf("194.0.5.3"), hosts["doh.dns4all.eu"])
        assertTrue(AppConfig.isDirectDohAddress("https://doh.dns4all.eu/dns-query"))
    }

    @Test
    fun `empty preferred keeps standard order`() {
        assertEquals(
            AppConfig.DIRECT_DOH_FALLBACKS,
            AppConfig.orderedDirectDohAddresses(emptyList())
        )
    }

    @Test
    fun `duplicate preferred is written once`() {
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://208.67.222.222/dns-query", "https://208.67.222.222/dns-query")
        )
        assertEquals(1, ordered.count { it == "https://208.67.222.222/dns-query" })
        assertTrue(ordered.size == AppConfig.DIRECT_DOH_FALLBACKS.size)
    }
}
