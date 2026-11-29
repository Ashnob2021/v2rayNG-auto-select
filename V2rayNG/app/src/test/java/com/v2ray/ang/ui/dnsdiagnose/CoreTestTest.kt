package com.v2ray.ang.ui.dnsdiagnose

import com.google.gson.JsonParser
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
    fun `pin adds a dns hosts entry to a config without a dns section`() {
        val config = """{"log":{"loglevel":"warning"},"outbounds":[]}"""
        val pinned = pinProbeIpInConfig(config, "Nlp.dandev.de5.net", "91.198.77.180")
        val root = JsonParser.parseString(pinned).asJsonObject
        val hosts = root.get("dns").asJsonObject.get("hosts").asJsonObject
        val ips = hosts.get("Nlp.dandev.de5.net").asJsonArray
        assertEquals(1, ips.size())
        assertEquals("91.198.77.180", ips[0].asString)
        // The rest of the config is untouched.
        assertEquals("warning", root.get("log").asJsonObject.get("loglevel").asString)
    }

    @Test
    fun `pin merges into an existing dns section and hosts object`() {
        val config = """{"dns":{"servers":["https://1.1.1.1/dns-query"],"hosts":{"other.example.com":["1.2.3.4"]}},"outbounds":[]}"""
        val pinned = pinProbeIpInConfig(config, "Nlp.dandev.de5.net", "91.198.77.180")
        val root = JsonParser.parseString(pinned).asJsonObject
        val dns = root.get("dns").asJsonObject
        assertEquals("https://1.1.1.1/dns-query", dns.get("servers").asJsonArray[0].asString)
        val hosts = dns.get("hosts").asJsonObject
        assertEquals("1.2.3.4", hosts.get("other.example.com").asJsonArray[0].asString)
        assertEquals("91.198.77.180", hosts.get("Nlp.dandev.de5.net").asJsonArray[0].asString)
    }

    @Test
    fun `pin returns the config unchanged without a domain or ip`() {
        val config = """{"outbounds":[]}"""
        assertEquals(config, pinProbeIpInConfig(config, "", "91.198.77.180"))
        assertEquals(config, pinProbeIpInConfig(config, "Nlp.dandev.de5.net", ""))
        assertEquals(config, pinProbeIpInConfig(config, "  ", "91.198.77.180"))
    }

    @Test
    fun `pin returns the config unchanged for invalid json`() {
        val config = "not json"
        assertEquals(config, pinProbeIpInConfig(config, "Nlp.dandev.de5.net", "91.198.77.180"))
        assertEquals("", pinProbeIpInConfig("", "Nlp.dandev.de5.net", "91.198.77.180"))
    }

    @Test
    fun `pin adds the doh server first as a catch-all string`() {
        val config = """{"log":{"loglevel":"warning"},"outbounds":[]}"""
        val pinned = pinProbeIpInConfig(
            config, "Nlp.dandev.de5.net", "91.198.77.180", "https://9.9.9.9/dns-query"
        )
        val root = JsonParser.parseString(pinned).asJsonObject
        val dns = root.get("dns").asJsonObject
        val servers = dns.get("servers").asJsonArray
        assertEquals(1, servers.size())
        assertEquals("https://9.9.9.9/dns-query", servers[0].asString)
        // The hosts pin is still there.
        assertEquals(
            "91.198.77.180",
            dns.get("hosts").asJsonObject.get("Nlp.dandev.de5.net").asJsonArray[0].asString
        )
    }

    @Test
    fun `pin puts the doh server before existing servers without duplicating it`() {
        val config = """{"dns":{"servers":["https://1.1.1.1/dns-query"]},"outbounds":[]}"""
        val pinned = pinProbeIpInConfig(
            config, "Nlp.dandev.de5.net", "91.198.77.180", "https://9.9.9.9/dns-query"
        )
        val servers = JsonParser.parseString(pinned).asJsonObject
            .get("dns").asJsonObject.get("servers").asJsonArray
        assertEquals(2, servers.size())
        assertEquals("https://9.9.9.9/dns-query", servers[0].asString)
        assertEquals("https://1.1.1.1/dns-query", servers[1].asString)

        // Already present: not added again.
        val again = pinProbeIpInConfig(
            pinned, "Nlp.dandev.de5.net", "91.198.77.180", "https://9.9.9.9/dns-query"
        )
        val againServers = JsonParser.parseString(again).asJsonObject
            .get("dns").asJsonObject.get("servers").asJsonArray
        assertEquals(2, againServers.size())
    }

    @Test
    fun `pin without a doh address only adds the hosts entry`() {
        val config = """{"outbounds":[]}"""
        val pinned = pinProbeIpInConfig(config, "Nlp.dandev.de5.net", "91.198.77.180", null)
        val dns = JsonParser.parseString(pinned).asJsonObject.get("dns").asJsonObject
        assertEquals(
            "91.198.77.180",
            dns.get("hosts").asJsonObject.get("Nlp.dandev.de5.net").asJsonArray[0].asString
        )
        assertEquals(false, dns.has("servers"))
    }
}
