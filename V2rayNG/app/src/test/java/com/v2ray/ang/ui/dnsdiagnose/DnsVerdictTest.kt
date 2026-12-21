package com.v2ray.ang.ui.dnsdiagnose

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DnsVerdictTest {

    private fun ok(resolver: DnsResolver, vararg ips: String) =
        DnsProbeResult(resolver, ips.toList(), 42L, null)

    private fun failed(resolver: DnsResolver, error: ProbeError) =
        DnsProbeResult(resolver, null, null, error)

    @Test
    fun `all resolvers agree is healthy`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "93.184.216.34"),
            ok(DnsResolver.DOH_1_1_1_1, "93.184.216.34"),
            ok(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            ok(DnsResolver.DOH_CLOUDFLARE, "93.184.216.34"),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.HEALTHY, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `partial overlap is healthy for round robin`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "93.184.216.34", "93.184.216.35"),
            ok(DnsResolver.DOH_1_1_1_1, "93.184.216.35"),
            ok(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            ok(DnsResolver.DOH_CLOUDFLARE, "93.184.216.34"),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.HEALTHY, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `filtering sinkhole ip is filtered without retry`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.35"),
            ok(DnsResolver.DOH_1_1_1_1, "93.184.216.34"),
            ok(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            ok(DnsResolver.DOH_CLOUDFLARE, "93.184.216.34"),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.FILTERED, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
        assertEquals(listOf("10.10.34.35"), evaluation.verdict.systemIps)
        assertEquals(listOf("93.184.216.34"), evaluation.verdict.dohIps)
    }

    @Test
    fun `other filtering sinkhole ip is filtered without retry`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.34"),
            ok(DnsResolver.DOH_1_1_1_1, "93.184.216.34"),
            ok(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            ok(DnsResolver.DOH_CLOUDFLARE, "93.184.216.34"),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.FILTERED, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `private system ip is hijacked without retry`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.0.0.1"),
            ok(DnsResolver.DOH_1_1_1_1, "93.184.216.34"),
            ok(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            ok(DnsResolver.DOH_CLOUDFLARE, "93.184.216.34"),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.HIJACKED, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
        assertEquals(listOf("10.0.0.1"), evaluation.verdict.systemIps)
        assertEquals(listOf("93.184.216.34"), evaluation.verdict.dohIps)
    }

    @Test
    fun `disjoint public ips request one retry`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "1.2.3.4"),
            ok(DnsResolver.DOH_1_1_1_1, "5.6.7.8"),
            ok(DnsResolver.DOH_8_8_8_8, "5.6.7.8"),
            ok(DnsResolver.DOH_CLOUDFLARE, "5.6.7.8"),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.HIJACKED, evaluation.verdict.kind)
        assertTrue(evaluation.needsRetry)
    }

    @Test
    fun `all fail is unresolvable`() {
        val results = listOf(
            failed(DnsResolver.SYSTEM, ProbeError.TIMEOUT),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_1_0_0_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_8_8_8_8, ProbeError.NETWORK),
            failed(DnsResolver.DOH_8_8_4_4, ProbeError.NETWORK),
            failed(DnsResolver.DOH_9_9_9_9, ProbeError.NETWORK),
            failed(DnsResolver.DOH_CLOUDFLARE, ProbeError.NETWORK),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.UNRESOLVABLE, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `system fails but doh works`() {
        val results = listOf(
            failed(DnsResolver.SYSTEM, ProbeError.NO_ANSWER),
            ok(DnsResolver.DOH_1_1_1_1, "93.184.216.34"),
            ok(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            failed(DnsResolver.DOH_CLOUDFLARE, ProbeError.NETWORK),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.SYSTEM_DNS_FAILED, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `system works but doh all fail`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "93.184.216.34"),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_1_0_0_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_8_8_8_8, ProbeError.TIMEOUT),
            failed(DnsResolver.DOH_8_8_4_4, ProbeError.NETWORK),
            failed(DnsResolver.DOH_9_9_9_9, ProbeError.NETWORK),
            failed(DnsResolver.DOH_CLOUDFLARE, ProbeError.NETWORK),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.DOH_UNREACHABLE, evaluation.verdict.kind)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `filtering sinkhole is filtered even when no doh answers`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.35"),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.BAD_RESPONSE),
            failed(DnsResolver.DOH_1_0_0_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_8_8_8_8, ProbeError.TIMEOUT),
            failed(DnsResolver.DOH_8_8_4_4, ProbeError.NETWORK),
            failed(DnsResolver.DOH_9_9_9_9, ProbeError.NETWORK),
            failed(DnsResolver.DOH_CLOUDFLARE, ProbeError.NETWORK),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.FILTERED, evaluation.verdict.kind)
        assertTrue(evaluation.verdict.dohIps.isEmpty())
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `one answering doh endpoint is enough for filtered`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.35"),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.BAD_RESPONSE),
            failed(DnsResolver.DOH_1_0_0_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_8_8_8_8, ProbeError.TIMEOUT),
            failed(DnsResolver.DOH_8_8_4_4, ProbeError.NETWORK),
            ok(DnsResolver.DOH_9_9_9_9, "93.184.216.34"),
            failed(DnsResolver.DOH_CLOUDFLARE, ProbeError.NETWORK),
        )
        val evaluation = evaluateVerdict(results)
        assertEquals(DnsVerdictKind.FILTERED, evaluation.verdict.kind)
        assertEquals(listOf("93.184.216.34"), evaluation.verdict.dohIps)
        assertFalse(evaluation.needsRetry)
    }

    @Test
    fun `preferred doh is the fastest answering endpoint`() {
        val results = listOf(
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            DnsProbeResult(DnsResolver.DOH_8_8_8_8, listOf("93.184.216.34"), 300L, null),
            DnsProbeResult(DnsResolver.DOH_208_67_222_222, listOf("93.184.216.34"), 121L, null),
            failed(DnsResolver.DOH_94_140_14_14, ProbeError.TIMEOUT),
        )
        assertEquals("https://208.67.222.222/dns-query", preferredDohAddress(results))
    }

    @Test
    fun `bogon answering endpoint is not preferred`() {
        val results = listOf(
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            DnsProbeResult(DnsResolver.DOH_8_8_8_8, listOf("10.10.34.35"), 50L, null),
            DnsProbeResult(DnsResolver.DOH_208_67_222_222, listOf("93.184.216.34"), 121L, null),
            failed(DnsResolver.DOH_94_140_14_14, ProbeError.TIMEOUT),
        )
        assertEquals("https://208.67.222.222/dns-query", preferredDohAddress(results))
    }

    @Test
    fun `no preferred endpoint when every answer is a bogon`() {
        val results = listOf(
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            DnsProbeResult(DnsResolver.DOH_8_8_8_8, listOf("10.10.34.35"), 50L, null),
            failed(DnsResolver.DOH_94_140_14_14, ProbeError.TIMEOUT),
        )
        assertEquals(null, preferredDohAddress(results))
    }

    @Test
    fun `hostname doh answer counts as preferred`() {
        val results = listOf(
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            ok(DnsResolver.DOH_CLOUDFLARE, "93.184.216.34"),
        )
        assertEquals("https://cloudflare-dns.com/dns-query", preferredDohAddress(results))
    }

    @Test
    fun `only dns4all answering makes it the preferred endpoint`() {
        // The user's 2026-12-20 network: all IP DoHs timed out, only
        // doh.dns4all.eu answered with the real address.
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.35"),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.TIMEOUT),
            failed(DnsResolver.DOH_8_8_8_8, ProbeError.TIMEOUT),
            DnsProbeResult(DnsResolver.DOH_DNS4ALL, listOf("13.63.176.250"), 513L, null),
        )
        assertEquals("https://doh.dns4all.eu/dns-query", preferredDohAddress(results))
    }

    @Test
    fun `no answering endpoint gives no preferred`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.35"),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.NETWORK),
            failed(DnsResolver.DOH_208_67_222_222, ProbeError.TIMEOUT),
        )
        assertEquals(null, preferredDohAddress(results))
    }

    @Test
    fun `trusted doh ip is an ip literal from doh answers only`() {
        // Regression: preferredDohAddress returns the endpoint URL;
        // the core test must dial an IP, never that URL.
        val results = listOf(
            ok(DnsResolver.SYSTEM, "10.10.34.35"),
            DnsProbeResult(DnsResolver.DOH_8_8_8_8, listOf("10.10.34.35"), 50L, null),
            DnsProbeResult(DnsResolver.DOH_DNS4ALL, listOf("13.63.176.250"), 513L, null),
        )
        assertEquals("13.63.176.250", trustedDohIp(results))
    }

    @Test
    fun `trusted doh ip is null when only the system answered`() {
        val results = listOf(
            ok(DnsResolver.SYSTEM, "93.184.216.34"),
            failed(DnsResolver.DOH_1_1_1_1, ProbeError.TIMEOUT),
        )
        assertEquals(null, trustedDohIp(results))
    }

    @Test
    fun `filtering sinkhole detection`() {
        assertTrue(isFilteringIp("10.10.34.35"))
        assertTrue(isFilteringIp("10.10.34.34"))
        assertTrue(isFilteringIp(" 10.10.34.35 "))
        assertFalse(isFilteringIp("10.0.0.1"))
        assertFalse(isFilteringIp("10.10.34.36"))
        assertFalse(isFilteringIp("93.184.216.34"))
    }

    @Test
    fun `bogon detection covers private ranges`() {
        assertTrue(isBogonIp("10.0.0.1"))
        assertTrue(isBogonIp("172.16.0.1"))
        assertTrue(isBogonIp("172.31.255.255"))
        assertTrue(isBogonIp("192.168.1.1"))
        assertTrue(isBogonIp("127.0.0.1"))
        assertTrue(isBogonIp("0.0.0.0"))
        assertTrue(isBogonIp("169.254.1.1"))
        assertTrue(isBogonIp("100.64.0.1"))
        assertTrue(isBogonIp("::1"))
        assertTrue(isBogonIp("fe80::1"))
        assertTrue(isBogonIp("fc00::1"))
        assertFalse(isBogonIp("93.184.216.34"))
        assertFalse(isBogonIp("8.8.8.8"))
        assertFalse(isBogonIp("172.32.0.1"))
        assertFalse(isBogonIp("100.128.0.1"))
    }
}
