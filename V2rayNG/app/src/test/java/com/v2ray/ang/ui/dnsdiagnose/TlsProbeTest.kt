package com.v2ray.ang.ui.dnsdiagnose

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.SocketException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException

class TlsProbeTest {

    private fun tls(variant: TlsProbeVariant, outcome: TlsOutcome) =
        TlsProbeResult(variant, "example.com", listOf("http/1.1"), outcome, 42L, "TLSv1.3", "http/1.1", null)

    private fun dns(resolver: DnsResolver, vararg ips: String) =
        DnsProbeResult(resolver, ips.toList(), 42L, null)

    private fun dnsFailed(resolver: DnsResolver) =
        DnsProbeResult(resolver, null, null, ProbeError.TIMEOUT)

    @Test
    fun `real sni handshake ok means sni is not blocked`() {
        assertEquals(
            SniVerdictKind.NOT_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `real sni handshake failed after serverhello without a completing control means tls blocked`() {
        assertTrue(reachedServer(tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED)))
        // The server answered, then the handshake failed — but no
        // control completed, so the probe cannot blame the SNI. A
        // failed handshake after ServerHello is not proof the SNI
        // is fine: it is exactly how a filter that disrupts the
        // handshake after reading the SNI behaves.
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `real sni failing after serverhello while harmless sni reaches means sni is filtered`() {
        assertEquals(
            SniVerdictKind.FILTERED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `reality front sni failing after serverhello while harmless sni reaches is inconclusive`() {
        // A plain TLS handshake is not a REALITY handshake: the front
        // domain answers with a ServerHello and then the handshake
        // fails. That proves neither filtering nor health — a healthy
        // REALITY server usually completes the plain handshake by
        // falling through to its dest, and a filter that breaks the
        // handshake after reading the SNI looks the same. Only the
        // core test can decide whether REALITY connects, so the
        // verdict is INCONCLUSIVE and no fragment is offered.
        assertEquals(
            SniVerdictKind.INCONCLUSIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                isReality = true,
            )
        )
    }

    @Test
    fun `reality all handshakes failing after serverhello is inconclusive`() {
        // Every handshake fails after ServerHello: the plain
        // handshakes all reach a server that rejects them — or a
        // filter breaks them all. Either way the SNI is not proven
        // fine, so the verdict is INCONCLUSIVE, not NOT_BLOCKED.
        assertEquals(
            SniVerdictKind.INCONCLUSIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.HANDSHAKE_FAILED),
                isReality = true,
            )
        )
    }

    @Test
    fun `reality inconclusive text only when the real sni failed after serverhello`() {
        val realFailed = tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED)
        assertTrue(
            shouldUseRealityInconclusiveText(SniVerdictKind.INCONCLUSIVE, realFailed, isReality = true)
        )
        // A REALITY verdict from network errors keeps the shared text.
        assertFalse(
            shouldUseRealityInconclusiveText(
                SniVerdictKind.INCONCLUSIVE,
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                isReality = true,
            )
        )
        // Not a REALITY config: the shared text.
        assertFalse(
            shouldUseRealityInconclusiveText(SniVerdictKind.INCONCLUSIVE, realFailed, isReality = false)
        )
        // Any other verdict: the shared text (or no text at all).
        assertFalse(
            shouldUseRealityInconclusiveText(SniVerdictKind.FILTERED, realFailed, isReality = true)
        )
    }

    @Test
    fun `reality front sni timeout while harmless sni reaches is still filtered`() {
        // A front SNI that never reaches the server while a harmless
        // one does is the filtering shape even for REALITY: the
        // ClientHello carrying the front domain is dropped.
        assertEquals(
            SniVerdictKind.FILTERED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                isReality = true,
            )
        )
    }

    @Test
    fun `reality front sni handshake ok means sni is not blocked`() {
        assertEquals(
            SniVerdictKind.NOT_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                isReality = true,
            )
        )
    }

    @Test
    fun `real sni failing after serverhello while the controls fail with network errors means tls blocked`() {
        // Device run 2026-11-28 02:23, EXAMPLE-443-IP-6: the server
        // answered the real SNI, then the handshake failed, while the
        // harmless SNI and the case variant both failed with network
        // errors and no-SNI was reset. Nothing completed.
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.NETWORK),
            )
        )
    }

    @Test
    fun `without a case variant the stored form reaching cannot yield case sensitive`() {
        // Device run 2026-11-28 02:39, EXAMPLE-443-IP-6, with the
        // mixed-case fix on: the probe no longer runs the case
        // variant, so the stored lowercase form reaching the server
        // must not produce a CASE_SENSITIVE verdict. Real SNI
        // (mixed-case) and harmless SNI both failed with network
        // errors, no-SNI was reset: nothing completed.
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
            )
        )
    }

    @Test
    fun `real sni timeout but harmless sni ok means sni is filtered`() {
        assertEquals(
            SniVerdictKind.FILTERED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `real sni reset but no sni ok means sni is filtered`() {
        assertEquals(
            SniVerdictKind.FILTERED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.RESET),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.HANDSHAKE_OK),
            )
        )
    }

    @Test
    fun `all sni variants failing means tls is blocked`() {
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.RESET),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `all handshakes failing with network error means inconclusive not tls blocked`() {
        assertEquals(
            SniVerdictKind.INCONCLUSIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.NETWORK),
            )
        )
    }

    @Test
    fun `mixed network and timeout failures stay tls blocked`() {
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `network failures with a reset stay tls blocked`() {
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
            )
        )
    }

    @Test
    fun `tls blocked with an alpn stays tls blocked`() {
        // Same shape as above, with the ALPN made explicit: the
        // handshakes carried an ALPN, so the failure is the TLS
        // layer, not the missing ALPN.
        assertEquals(
            SniVerdictKind.TLS_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                hasAlpn = true,
            )
        )
    }

    @Test
    fun `tls blocked without an alpn is inconclusive`() {
        // The 04:24 device run: every handshake failed, but the
        // profile had no ALPN, so the probe's ClientHello carried
        // none — the failure may be the missing ALPN, not TLS.
        assertEquals(
            SniVerdictKind.INCONCLUSIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.NETWORK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                hasAlpn = false,
            )
        )
    }

    @Test
    fun `sni filtered without an alpn stays filtered`() {
        // A completing harmless handshake proves a no-ALPN
        // ClientHello passes, so the real SNI is the problem.
        assertEquals(
            SniVerdictKind.FILTERED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                hasAlpn = false,
            )
        )
    }

    @Test
    fun `case sensitive without an alpn stays case sensitive`() {
        assertEquals(
            SniVerdictKind.CASE_SENSITIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
                hasAlpn = false,
            )
        )
    }

    @Test
    fun `real sni handshake ok without an alpn still means not blocked`() {
        assertEquals(
            SniVerdictKind.NOT_BLOCKED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                hasAlpn = false,
            )
        )
    }

    @Test
    fun `case variant reaching while real sni fails means case sensitive filtering`() {
        assertEquals(
            SniVerdictKind.CASE_SENSITIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
            )
        )
    }

    @Test
    fun `case variant reaching beats filtered when harmless sni also reaches`() {
        assertEquals(
            SniVerdictKind.CASE_SENSITIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_FAILED),
            )
        )
    }

    @Test
    fun `case variant failing while harmless sni reaches stays filtered`() {
        assertEquals(
            SniVerdictKind.FILTERED,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.TIMEOUT),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.TIMEOUT),
            )
        )
    }

    @Test
    fun `real sni failing after serverhello while case variant completes means case sensitive`() {
        assertEquals(
            SniVerdictKind.CASE_SENSITIVE,
            evaluateSniVerdict(
                tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
                tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
                tls(TlsProbeVariant.NO_SNI, TlsOutcome.RESET),
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
            )
        )
    }

    @Test
    fun `case sensitive verdict always offers the sni fix`() {
        assertTrue(
            shouldOfferSniFix(
                SniVerdictKind.CASE_SENSITIVE,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
                "example.com",
            )
        )
        // Proven even when the stored SNI is already mixed-case: the
        // fix then sends the lowercase form, which is the one that
        // completed.
        assertTrue(
            shouldOfferSniFix(
                SniVerdictKind.CASE_SENSITIVE,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
                "ExAmPlE.CoM",
            )
        )
    }

    @Test
    fun `tls blocked with a lowercase sni and an uncompared case variant offers the sni fix as a try`() {
        // Device run 2026-11-28 02:23, EXAMPLE-443-IP-6: the case variant
        // failed with a network error, so the probe never compared the
        // two forms — but the stored SNI is all-lowercase, so the
        // capitalized form is worth trying.
        assertTrue(
            shouldOfferSniFix(
                SniVerdictKind.TLS_BLOCKED,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.NETWORK),
                "example.com",
            )
        )
    }

    @Test
    fun `tls blocked with a case variant that failed after serverhello does not offer the sni fix`() {
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.TLS_BLOCKED,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_FAILED),
                "example.com",
            )
        )
    }

    @Test
    fun `tls blocked with a mixed-case sni does not offer the sni fix`() {
        // The variant of a mixed-case SNI is the all-lowercase form,
        // which is the form a case-sensitive lowercase match blocks.
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.TLS_BLOCKED,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.NETWORK),
                "ExAmPlE.CoM",
            )
        )
    }

    @Test
    fun `filtered with a lowercase sni and a timed out case variant offers the sni fix as a try`() {
        assertTrue(
            shouldOfferSniFix(
                SniVerdictKind.FILTERED,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.TIMEOUT),
                "example.com",
            )
        )
    }

    @Test
    fun `inconclusive never offers the sni fix`() {
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.INCONCLUSIVE,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.NETWORK),
                "example.com",
            )
        )
    }

    @Test
    fun `not blocked and skipped never offer the sni fix`() {
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.NOT_BLOCKED,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
                "example.com",
            )
        )
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.SKIPPED,
                null,
                "example.com",
            )
        )
        assertFalse(
            shouldOfferSniFix(
                null,
                null,
                "example.com",
            )
        )
    }

    @Test
    fun `reality never offers the sni fix`() {
        // The front-domain SNI must match the server's serverName
        // exactly; changing its letter case would break the REALITY
        // handshake. So the mixed-case fix is never offered for
        // REALITY configs, even when the verdict proves the
        // front-domain SNI is filtered case-sensitively.
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.CASE_SENSITIVE,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_OK),
                "example.com",
                isReality = true,
            )
        )
        assertFalse(
            shouldOfferSniFix(
                SniVerdictKind.FILTERED,
                tls(TlsProbeVariant.CASE_SNI, TlsOutcome.TIMEOUT),
                "example.com",
                isReality = true,
            )
        )
    }

    @Test
    fun `no real sni result means skipped`() {
        assertEquals(SniVerdictKind.SKIPPED, evaluateSniVerdict(null, null, null))
    }

    @Test
    fun `timeout and reset do not count as reaching the server`() {
        assertFalse(reachedServer(tls(TlsProbeVariant.REAL_SNI, TlsOutcome.TIMEOUT)))
        assertFalse(reachedServer(tls(TlsProbeVariant.REAL_SNI, TlsOutcome.RESET)))
        assertFalse(reachedServer(tls(TlsProbeVariant.REAL_SNI, TlsOutcome.NETWORK)))
    }

    @Test
    fun `doh ip is preferred over system ip`() {
        val results = listOf(
            dns(DnsResolver.SYSTEM, "10.10.34.35"),
            dns(DnsResolver.DOH_1_1_1_1, "93.184.216.34"),
            dns(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
            dnsFailed(DnsResolver.DOH_CLOUDFLARE),
        )
        assertEquals("93.184.216.34", pickProbeIp(results))
    }

    @Test
    fun `bogon doh answer is skipped for the probe ip`() {
        val results = listOf(
            dns(DnsResolver.SYSTEM, "10.10.34.35"),
            dns(DnsResolver.DOH_1_1_1_1, "10.10.34.35"),
            dns(DnsResolver.DOH_8_8_8_8, "93.184.216.34"),
        )
        assertEquals("93.184.216.34", pickProbeIp(results))
    }

    @Test
    fun `no plausible ip when every answer is a bogon`() {
        val results = listOf(
            dns(DnsResolver.SYSTEM, "10.10.34.35"),
            dns(DnsResolver.DOH_1_1_1_1, "10.10.34.35"),
        )
        assertNull(pickProbeIp(results))
    }

    @Test
    fun `public system ip is used even when no doh endpoint answered`() {
        val results = listOf(
            dns(DnsResolver.SYSTEM, "104.17.148.22", "104.17.147.22"),
            dnsFailed(DnsResolver.DOH_1_1_1_1),
            dnsFailed(DnsResolver.DOH_1_0_0_1),
            dnsFailed(DnsResolver.DOH_8_8_8_8),
            dnsFailed(DnsResolver.DOH_8_8_4_4),
            dnsFailed(DnsResolver.DOH_9_9_9_9),
            dnsFailed(DnsResolver.DOH_CLOUDFLARE),
        )
        assertEquals("104.17.148.22", pickProbeIp(results))
    }

    @Test
    fun `poisoned system ip is never dialled when doh has no answer`() {
        val results = listOf(
            dns(DnsResolver.SYSTEM, "10.10.34.35"),
            dnsFailed(DnsResolver.DOH_1_1_1_1),
            dnsFailed(DnsResolver.DOH_8_8_8_8),
            dnsFailed(DnsResolver.DOH_CLOUDFLARE),
        )
        assertNull(pickProbeIp(results))
    }

    @Test
    fun `bogon system ip is never dialled when doh has no answer`() {
        val results = listOf(
            dns(DnsResolver.SYSTEM, "192.168.0.1"),
            dnsFailed(DnsResolver.DOH_1_1_1_1),
            dnsFailed(DnsResolver.DOH_8_8_8_8),
            dnsFailed(DnsResolver.DOH_CLOUDFLARE),
        )
        assertNull(pickProbeIp(results))
    }

    @Test
    fun `no ip at all means no probe ip`() {
        val results = listOf(
            dnsFailed(DnsResolver.SYSTEM),
            dnsFailed(DnsResolver.DOH_1_1_1_1),
            dnsFailed(DnsResolver.DOH_8_8_8_8),
            dnsFailed(DnsResolver.DOH_CLOUDFLARE),
        )
        assertNull(pickProbeIp(results))
    }

    @Test
    fun `tls probe mode follows the security type`() {
        assertEquals(TlsProbeMode.TLS, tlsProbeMode("tls"))
        assertEquals(TlsProbeMode.TLS, tlsProbeMode("TLS"))
        assertEquals(TlsProbeMode.REALITY, tlsProbeMode("reality"))
        assertEquals(TlsProbeMode.REALITY, tlsProbeMode("REALITY"))
        assertEquals(TlsProbeMode.NONE, tlsProbeMode("none"))
        assertEquals(TlsProbeMode.NONE, tlsProbeMode(""))
        assertEquals(TlsProbeMode.NONE, tlsProbeMode(null))
    }

    @Test
    fun `tcp exception classification`() {
        assertEquals(TcpOutcome.TIMEOUT, classifyTcpException(SocketTimeoutException()))
        assertEquals(TcpOutcome.REFUSED, classifyTcpException(ConnectException("Connection refused")))
        assertEquals(TcpOutcome.NETWORK, classifyTcpException(ConnectException("Connection failed")))
        assertEquals(TcpOutcome.RESET, classifyTcpException(SocketException("Connection reset")))
        assertEquals(TcpOutcome.NETWORK, classifyTcpException(IOException("boom")))
    }

    @Test
    fun `tls exception classification`() {
        assertEquals(TlsOutcome.TIMEOUT, classifyTlsException(SocketTimeoutException()))
        assertEquals(TlsOutcome.HANDSHAKE_FAILED, classifyTlsException(SSLHandshakeException("Received fatal alert")))
        assertEquals(TlsOutcome.HANDSHAKE_FAILED, classifyTlsException(SSLException("Unsupported extension")))
        assertEquals(TlsOutcome.RESET, classifyTlsException(SSLException("Connection reset by peer")))
        assertEquals(TlsOutcome.NETWORK, classifyTlsException(IOException("boom")))
        // The SSLEngine handshake surfaces a server that closes the
        // connection without a ServerHello as an EOFException: it is a
        // socket-level close, not a TLS failure, so it stays NETWORK.
        assertEquals(TlsOutcome.NETWORK, classifyTlsException(EOFException("server closed the connection")))
        assertEquals(TlsOutcome.NETWORK, classifyTlsException(EOFException("closed by server")))
    }

    @Test
    fun `fragment fix is offered only for a filtered sni`() {
        assertTrue(shouldOfferFragmentFix(SniVerdictKind.FILTERED))
        SniVerdictKind.values().filter { it != SniVerdictKind.FILTERED }.forEach {
            assertFalse(shouldOfferFragmentFix(it), "offered for $it")
        }
        assertFalse(shouldOfferFragmentFix(null))
    }

    @Test
    fun `real and case variant both failing after serverhello is filtered not case sensitive`() {
        val verdict = evaluateSniVerdict(
            tls(TlsProbeVariant.REAL_SNI, TlsOutcome.HANDSHAKE_FAILED),
            tls(TlsProbeVariant.HARMLESS_SNI, TlsOutcome.HANDSHAKE_OK),
            tls(TlsProbeVariant.NO_SNI, TlsOutcome.HANDSHAKE_OK),
            tls(TlsProbeVariant.CASE_SNI, TlsOutcome.HANDSHAKE_FAILED),
        )
        assertEquals(SniVerdictKind.FILTERED, verdict)
        assertTrue(shouldOfferFragmentFix(verdict))
    }
}
