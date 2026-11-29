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
        assertEquals(AppConfig.DIRECT_DOH_ADDRESSES.size, ordered.size)
        assertEquals(AppConfig.DIRECT_DOH_ADDRESSES.toSet(), ordered.toSet())
        assertEquals(
            AppConfig.DIRECT_DOH_ADDRESSES.filter { it != "https://208.67.222.222/dns-query" },
            ordered.drop(1)
        )
    }

    @Test
    fun `unknown preferred endpoint is dropped`() {
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://cloudflare-dns.com/dns-query")
        )
        assertEquals(AppConfig.DIRECT_DOH_ADDRESSES, ordered)
    }

    @Test
    fun `empty preferred keeps standard order`() {
        assertEquals(
            AppConfig.DIRECT_DOH_ADDRESSES,
            AppConfig.orderedDirectDohAddresses(emptyList())
        )
    }

    @Test
    fun `duplicate preferred is written once`() {
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://208.67.222.222/dns-query", "https://208.67.222.222/dns-query")
        )
        assertEquals(1, ordered.count { it == "https://208.67.222.222/dns-query" })
        assertTrue(ordered.size == AppConfig.DIRECT_DOH_ADDRESSES.size)
    }

    @Test
    fun `hostname preferred endpoint moves first before the ip chain`() {
        val ordered = AppConfig.orderedDirectDohAddresses(
            listOf("https://doh.dns4all.eu/dns-query")
        )
        assertEquals("https://doh.dns4all.eu/dns-query", ordered.first())
        assertEquals(AppConfig.DIRECT_DOH_ADDRESSES.size + 1, ordered.size)
        assertEquals(AppConfig.DIRECT_DOH_ADDRESSES, ordered.drop(1))
    }

    @Test
    fun `doh url hostname extracts the host`() {
        assertEquals("doh.dns4all.eu", AppConfig.dohUrlHostname("https://doh.dns4all.eu/dns-query"))
        assertEquals("1.1.1.1", AppConfig.dohUrlHostname("https://1.1.1.1/dns-query"))
        assertEquals("freedns.controld.com", AppConfig.dohUrlHostname("https://freedns.controld.com/p0"))
        assertEquals("", AppConfig.dohUrlHostname("not a url"))
    }

    @Test
    fun `is direct doh address accepts ip and pinnable hostname`() {
        assertTrue(AppConfig.isDirectDohAddress("https://1.1.1.1/dns-query"))
        assertTrue(AppConfig.isDirectDohAddress("https://doh.dns4all.eu/dns-query"))
        assertTrue(AppConfig.isDirectDohAddress("https://dns.google/dns-query"))
    }

    @Test
    fun `is direct doh address rejects unpinnable hostname`() {
        assertTrue(!AppConfig.isDirectDohAddress("https://cloudflare-dns.com/dns-query"))
        assertTrue(!AppConfig.isDirectDohAddress("https://dns.example.com/dns-query"))
        assertTrue(!AppConfig.isDirectDohAddress(""))
    }
}
