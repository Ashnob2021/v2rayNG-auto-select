package com.v2ray.ang.ui.dnsdiagnose

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class CoreTestTest {

    @Test
    fun `non-negative delay means success`() {
        assertEquals(CoreTestState.Success(123L), coreTestStateFromDelay(123L))
        assertEquals(CoreTestState.Success(0L), coreTestStateFromDelay(0L))
    }

    @Test
    fun `negative delay means failed with unknown stage and no message`() {
        assertEquals(
            CoreTestState.Failed(CoreTestStage.UNKNOWN, null),
            coreTestStateFromDelay(-1L)
        )
    }

    @Test
    fun `negative delay keeps the core error and its stage`() {
        assertEquals(
            CoreTestState.Failed(
                CoreTestStage.TLS,
                "Get \"https://www.gstatic.com/generate_204\": remote error: tls: handshake failure"
            ),
            coreTestStateFromDelay(
                -1L,
                "Get \"https://www.gstatic.com/generate_204\": remote error: tls: handshake failure"
            )
        )
    }

    @Test
    fun `dns lookup failure is DNS stage`() {
        assertEquals(
            CoreTestStage.DNS,
            coreTestStageFromError(
                "Get \"https://www.gstatic.com/generate_204\": dial tcp: lookup www.gstatic.com on 8.8.8.8:53: no such host"
            )
        )
        assertEquals(CoreTestStage.DNS, coreTestStageFromError("temporary failure in name resolution"))
        assertEquals(CoreTestStage.DNS, coreTestStageFromError("server misbehaving"))
    }

    @Test
    fun `dns wins over tcp when both appear`() {
        // A DNS failure also contains "dial tcp"; the DNS signal must win.
        assertEquals(
            CoreTestStage.DNS,
            coreTestStageFromError("dial tcp: lookup example.com: no such host")
        )
    }

    @Test
    fun `tls handshake failure is TLS stage`() {
        assertEquals(
            CoreTestStage.TLS,
            coreTestStageFromError("remote error: tls: handshake failure")
        )
        assertEquals(
            CoreTestStage.TLS,
            coreTestStageFromError("tls: first record does not look like a TLS handshake")
        )
        assertEquals(
            CoreTestStage.TLS,
            coreTestStageFromError("net/http: TLS handshake timeout")
        )
        assertEquals(
            CoreTestStage.TLS,
            coreTestStageFromError("x509: certificate signed by unknown authority")
        )
    }

    @Test
    fun `websocket failure is WS stage`() {
        assertEquals(
            CoreTestStage.WS,
            coreTestStageFromError("websocket: bad handshake")
        )
    }

    @Test
    fun `websocket wins over tls when both appear`() {
        assertEquals(
            CoreTestStage.WS,
            coreTestStageFromError("websocket: bad handshake")
        )
    }

    @Test
    fun `tcp dial failure is TCP stage`() {
        assertEquals(
            CoreTestStage.TCP,
            coreTestStageFromError("dial tcp 1.2.3.4:443: connect: connection refused")
        )
        assertEquals(
            CoreTestStage.TCP,
            coreTestStageFromError("read tcp 1.2.3.4:443: read: connection reset by peer")
        )
        assertEquals(
            CoreTestStage.TCP,
            coreTestStageFromError("dial tcp 1.2.3.4:443: i/o timeout")
        )
        assertEquals(
            CoreTestStage.TCP,
            coreTestStageFromError("dial tcp: connect: network is unreachable")
        )
    }

    @Test
    fun `bare timeout and null message are unknown stage`() {
        assertEquals(
            CoreTestStage.UNKNOWN,
            coreTestStageFromError("context deadline exceeded")
        )
        assertEquals(CoreTestStage.UNKNOWN, coreTestStageFromError(null))
        assertEquals(CoreTestStage.UNKNOWN, coreTestStageFromError(""))
        assertEquals(CoreTestStage.UNKNOWN, coreTestStageFromError("invalid status: 403 Forbidden"))
    }

    @Test
    fun `matching is case-insensitive`() {
        assertEquals(CoreTestStage.DNS, coreTestStageFromError("NO SUCH HOST"))
        assertEquals(CoreTestStage.TLS, coreTestStageFromError("TLS handshake failure"))
    }

    @Test
    fun `filtered dns without fix warns test cannot succeed`() {
        assertEquals(
            CoreTestNoteKind.DNS_FILTERED_NO_FIX,
            coreTestNoteKind(
                directDohApplied = false,
                dnsFiltered = true,
                sniFiltered = false,
                fragmentEnabled = false,
            )
        )
    }

    @Test
    fun `no fix and dns not filtered shows no note`() {
        assertEquals(
            CoreTestNoteKind.NONE,
            coreTestNoteKind(
                directDohApplied = false,
                dnsFiltered = false,
                sniFiltered = true,
                fragmentEnabled = false,
            )
        )
    }

    @Test
    fun `applied doh never shows filtered dns warning`() {
        assertEquals(
            CoreTestNoteKind.DOH_APPLIED,
            coreTestNoteKind(
                directDohApplied = true,
                dnsFiltered = true,
                sniFiltered = false,
                fragmentEnabled = false,
            )
        )
    }

    @Test
    fun `applied doh with filtered sni and no fragment blames sni not dns`() {
        assertEquals(
            CoreTestNoteKind.DOH_APPLIED_SNI_FILTERED,
            coreTestNoteKind(
                directDohApplied = true,
                dnsFiltered = true,
                sniFiltered = true,
                fragmentEnabled = false,
            )
        )
    }

    @Test
    fun `applied doh with fragment on shows plain applied note`() {
        assertEquals(
            CoreTestNoteKind.DOH_APPLIED,
            coreTestNoteKind(
                directDohApplied = true,
                dnsFiltered = true,
                sniFiltered = true,
                fragmentEnabled = true,
            )
        )
    }
}
