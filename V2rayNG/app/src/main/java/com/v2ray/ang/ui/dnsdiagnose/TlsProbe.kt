package com.v2ray.ang.ui.dnsdiagnose

import android.os.SystemClock
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.v2ray.ang.util.Utils
import com.v2ray.ang.util.alterSniCase
import java.io.BufferedReader
import java.io.EOFException
import java.io.IOException
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.random.Random

/** Probe timeouts, shared by the TLS and WebSocket probes. */
private const val PROBE_CONNECT_TIMEOUT_MS = 5000
private const val PROBE_HANDSHAKE_TIMEOUT_MS = 5000

private fun trustAllContext(): SSLContext {
    val trustAll = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
    return SSLContext.getInstance("TLS").apply {
        init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
    }
}

/**
 * TCP, SNI and TLS probes for one server, run after the DNS stage.
 *
 * The probes dial the IP the DNS stage trusted: a DoH answer when one
 * exists, otherwise the system resolver's answer when it is a plausible
 * public address. A bogon — including the filtering sinkhole
 * 10.10.34.34/35 — is never dialled. The probes stop at the TLS
 * handshake: no application data is ever sent. A plain [Socket] first proves the
 * IP:port is reachable at all; then TLS handshakes vary only the
 * SNI — the profile's real SNI, a harmless SNI, and no SNI — so a
 * difference between them isolates SNI filtering from a general TLS
 * block. A fourth handshake with the real SNI in a different letter
 * case proves the filter is case-sensitive; it is skipped when the
 * mixed-case SNI fix is already on, because then the "real" handshake
 * already tests the SNI the connection sends, and the case variant
 * would only re-test the stored form.
 *
 * Honest limits, recorded here so the UI does not over-claim:
 * - The handshakes use the phone's TLS stack, so they cannot reproduce
 *   the profile's fingerprint (chrome / randomized): fingerprint stays a
 *   fix to try, not something this probe measures.
 * - The handshakes are driven by hand through an [SSLEngine], the way
 *   NetDoctor does it — not through an [SSLSocket]. The SSLSocket
 *   handshake was closed by the server/DPI on the same IP:port/SNI
 *   where NetDoctor's SSLEngine handshake succeeded (2026-11-29:
 *   all three SSLSocket handshakes failed with a network error while
 *   NetDoctor's handshake to the same REALITY front domain completed
 *   in 306 ms). The ClientHello the two produce differs; the engine's
 *   is the one the server accepts.
 * - For REALITY configs the real SNI is the front domain, and a plain
 *   TLS handshake is not a REALITY handshake: reaching the server here
 *   proves the TLS layer and the SNI are not blocked, not that REALITY
 *   itself works. REALITY validation (public key / short id) is a later
 *   stage.
 */
object TlsProbe {

    const val HARMLESS_SNI = "example.com"

    suspend fun probeConnection(
        ip: String,
        port: Int,
        realSni: String?,
        alpn: List<String>,
        includeCaseVariant: Boolean = true,
        fragmentConfig: FragmentProbeConfig? = null,
        isReality: Boolean = false,
    ): ConnectionProbeResult {
        val tcp = probeTcp(ip, port)
        if (tcp.outcome != TcpOutcome.CONNECTED) {
            return ConnectionProbeResult(tcp, emptyList(), SniVerdictKind.SKIPPED)
        }
        val tls = buildList {
            add(probeTls(ip, port, TlsProbeVariant.REAL_SNI, realSni, alpn))
            add(probeTls(ip, port, TlsProbeVariant.HARMLESS_SNI, HARMLESS_SNI, alpn))
            add(probeTls(ip, port, TlsProbeVariant.NO_SNI, null, alpn))
            // The case variant exists to prove the filter is
            // case-sensitive, i.e. that changing the SNI case would
            // help. Once the mixed-case fix is on, that question is
            // already answered: the "real" handshake tests the SNI
            // the connection actually sends, and the case variant
            // would only re-test the stored form — the one already
            // known to be blocked — and its result can only confuse
            // the verdict. So the caller skips it when the fix is on.
            if (includeCaseVariant) {
                add(probeTls(ip, port, TlsProbeVariant.CASE_SNI, alterSniCase(realSni), alpn))
            }
        }
        val verdict = evaluateSniVerdict(tls[0], tls[1], tls[2], tls.getOrNull(3), hasAlpn = alpn.isNotEmpty(), isReality = isReality)
        // Fragment trials only where fragment is the offered fix: the
        // real SNI is filtered while a harmless one reaches the server.
        val trials = if (fragmentConfig != null && shouldOfferFragmentFix(verdict)) {
            FRAGMENT_PRESETS.map { preset ->
                val result = probeTls(ip, port, TlsProbeVariant.REAL_SNI, realSni, alpn, preset to fragmentConfig)
                FragmentTrialResult(preset, result.outcome, result.latencyMs)
            }
        } else {
            emptyList()
        }
        return ConnectionProbeResult(tcp, tls, verdict, hasAlpn = alpn.isNotEmpty(), fragmentTrials = trials)
    }

    suspend fun probeTcp(ip: String, port: Int): TcpProbeResult = withContext(Dispatchers.IO) {
        try {
            Socket().use { socket ->
                val start = SystemClock.elapsedRealtime()
                socket.connect(InetSocketAddress(ip, port), PROBE_CONNECT_TIMEOUT_MS)
                TcpProbeResult(ip, port, TcpOutcome.CONNECTED, SystemClock.elapsedRealtime() - start)
            }
        } catch (e: Exception) {
            TcpProbeResult(ip, port, classifyTcpException(e), null)
        }
    }

    suspend fun probeTls(
        ip: String,
        port: Int,
        variant: TlsProbeVariant,
        sni: String?,
        alpn: List<String>,
        fragment: Pair<FragmentPreset, FragmentProbeConfig>? = null,
    ): TlsProbeResult = withContext(Dispatchers.IO) {
        val start = SystemClock.elapsedRealtime()
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(ip, port), PROBE_CONNECT_TIMEOUT_MS)
            socket.soTimeout = PROBE_HANDSHAKE_TIMEOUT_MS
            // The peer host is the SNI (a hostname) when one is sent,
            // the IP otherwise — the engine uses it for SNI and
            // session lookup, the same way NetDoctor builds its engine.
            val engine = trustAllContext().createSSLEngine(sni ?: ip, port)
            engine.useClientMode = true
            val params = engine.sslParameters
            // SNI only for a hostname: an IP is not a valid SNI value.
            if (sni != null && !Utils.isIpAddress(sni)) {
                params.serverNames = listOf(SNIHostName(sni))
            }
            if (alpn.isNotEmpty()) {
                params.applicationProtocols = alpn.toTypedArray()
            }
            engine.sslParameters = params
            driveHandshake(engine, socket, fragment)
            val latency = SystemClock.elapsedRealtime() - start
            TlsProbeResult(
                variant = variant,
                sni = sni,
                alpn = alpn,
                outcome = TlsOutcome.HANDSHAKE_OK,
                latencyMs = latency,
                tlsVersion = engine.session.protocol,
                negotiatedAlpn = engine.applicationProtocol?.takeIf { protocol -> protocol.isNotBlank() },
                peerCertSubject = peerCertSubject(engine.session),
            )
        } catch (e: Exception) {
            try {
                socket.close()
            } catch (_: Exception) {
            }
            TlsProbeResult(
                variant = variant,
                sni = sni,
                alpn = alpn,
                outcome = classifyTlsException(e),
                latencyMs = null,
                tlsVersion = null,
                negotiatedAlpn = null,
                peerCertSubject = null,
            )
        }
    }

    /**
     * Drives a TLS handshake by hand through [engine] over [socket],
     * following NetDoctor's Probes.tls. With [fragment], the first
     * flight (the ClientHello) is written in pieces for a fragment trial. Throws on any handshake failure; the caller
     * classifies the exception. A server that closes the connection
     * without a ServerHello surfaces as an [EOFException], which the
     * classifier maps to NETWORK — the same as the SSLSocket probe's
     * socket-level close.
     */
    private fun driveHandshake(
        engine: SSLEngine,
        socket: Socket,
        fragment: Pair<FragmentPreset, FragmentProbeConfig>? = null,
    ) {
        var fragmentPending = fragment != null
        val out = socket.getOutputStream()
        val inp = socket.getInputStream()
        val session = engine.session
        var netOut = ByteBuffer.allocate(session.packetBufferSize)
        var netIn = ByteBuffer.allocate(session.packetBufferSize * 2)
        var appIn = ByteBuffer.allocate(session.applicationBufferSize + 64)
        val empty = ByteBuffer.allocate(0)
        val tmp = ByteArray(16384)
        engine.beginHandshake()
        var hs = engine.handshakeStatus
        var guard = 0
        while (hs != SSLEngineResult.HandshakeStatus.FINISHED &&
            hs != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING) {
            if (++guard > 500) throw SSLException("handshake loop")
            when (hs) {
                SSLEngineResult.HandshakeStatus.NEED_WRAP -> {
                    netOut.clear()
                    val r = engine.wrap(empty, netOut)
                    if (r.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                        netOut = ByteBuffer.allocate(netOut.capacity() * 2)
                        hs = engine.handshakeStatus
                        continue
                    }
                    netOut.flip()
                    val bytes = ByteArray(netOut.remaining())
                    netOut.get(bytes)
                    if (bytes.isNotEmpty() && fragmentPending && fragment != null) {
                        // Only the first flight (the ClientHello) is cut.
                        fragmentPending = false
                        writeFragmented(out, bytes, fragment.first, fragment.second)
                    } else if (bytes.isNotEmpty()) {
                        out.write(bytes)
                        out.flush()
                    }
                    hs = r.handshakeStatus
                    if (r.status == SSLEngineResult.Status.CLOSED) throw EOFException("engine closed")
                }
                SSLEngineResult.HandshakeStatus.NEED_TASK -> {
                    while (true) {
                        val task = engine.delegatedTask ?: break
                        task.run()
                    }
                    hs = engine.handshakeStatus
                }
                else -> { // NEED_UNWRAP (and NEED_UNWRAP_AGAIN on newer runtimes)
                    netIn.flip()
                    val r = engine.unwrap(netIn, appIn)
                    netIn.compact()
                    when (r.status) {
                        SSLEngineResult.Status.BUFFER_UNDERFLOW -> {
                            if (netIn.remaining() < 4096) {
                                val bigger = ByteBuffer.allocate(netIn.capacity() * 2)
                                netIn.flip()
                                bigger.put(netIn)
                                netIn = bigger
                            }
                            val n = inp.read(tmp)
                            if (n < 0) throw EOFException("server closed the connection")
                            netIn.put(tmp, 0, n)
                        }
                        SSLEngineResult.Status.BUFFER_OVERFLOW -> {
                            appIn = ByteBuffer.allocate(appIn.capacity() * 2)
                        }
                        SSLEngineResult.Status.CLOSED -> throw EOFException("closed by server")
                        else -> {}
                    }
                    hs = if (r.status == SSLEngineResult.Status.BUFFER_UNDERFLOW ||
                        r.status == SSLEngineResult.Status.BUFFER_OVERFLOW) engine.handshakeStatus
                    else r.handshakeStatus
                }
            }
        }
    }

    /** Writes [bytes] as [planFragments] cuts them, sleeping a random
     *  interval of [preset] between writes, like Xray's fragment. */
    private fun writeFragmented(
        out: java.io.OutputStream,
        bytes: ByteArray,
        preset: FragmentPreset,
        config: FragmentProbeConfig,
    ) {
        val length = parseFragmentRange(preset.length) ?: 50..100
        val interval = parseFragmentRange(preset.interval) ?: 10..20
        val maxSplit = parseFragmentRange(config.maxSplit)?.let { Random.nextInt(it.first, it.last + 1) } ?: 10
        val pieces = planFragments(bytes, length, maxSplit, config.recordSplit) { range ->
            Random.nextInt(range.first, range.last + 1)
        }
        pieces.forEachIndexed { index, piece ->
            out.write(piece)
            out.flush()
            if (index < pieces.lastIndex) {
                Thread.sleep(Random.nextInt(interval.first, interval.last + 1).toLong())
            }
        }
    }

    private fun peerCertSubject(session: SSLSession): String? {
        return try {
            val cert = session.peerCertificates.firstOrNull() as? X509Certificate
            cert?.subjectX500Principal?.name
        } catch (e: SSLPeerUnverifiedException) {
            null
        } catch (e: Exception) {
            null
        }
    }

}

/**
 * WebSocket transport probe, run after the TLS stage for WS profiles.
 *
 * It re-opens the connection the TLS probe already proved — a plain
 * [Socket] to the trusted IP, a TLS handshake with the profile's
 * effective SNI (mixed-case when the fix is on) and ALPN http/1.1 —
 * then sends a plain WebSocket Upgrade request (the profile's path and
 * Host) and reads the HTTP status line. A 101 means the server
 * accepted the upgrade: the transport works. Any other HTTP status
 * means the server answered but refused the upgrade: the path is open,
 * so the transport is not blocked by DPI, but the probe's upgrade
 * differs from Xray's (headers) — the core test decides whether the
 * config connects. A timeout, reset or network failure means the
 * upgrade never reached the server: the transport is blocked.
 *
 * Honest limits: like the TLS probe it uses the phone's TLS stack, so
 * it cannot reproduce the profile's fingerprint; and it only sends the
 * Upgrade, never the VLESS payload, so it proves the transport, not
 * the whole connection. It runs only when the real-SNI handshake
 * completed — if TLS already failed, the TLS stage explains it and
 * the upgrade cannot run. TCP profiles (including REALITY) have no
 * Upgrade to test: the TCP probe already covers their transport.
 */
object WsProbe {

    suspend fun probeWebSocket(
        ip: String,
        port: Int,
        sni: String?,
        host: String,
        path: String,
    ): WsProbeResult = withContext(Dispatchers.IO) {
        val requestPath = if (path.startsWith("/")) path else "/$path"
        val start = SystemClock.elapsedRealtime()
        val plain = Socket()
        try {
            plain.connect(InetSocketAddress(ip, port), PROBE_CONNECT_TIMEOUT_MS)
            plain.soTimeout = PROBE_HANDSHAKE_TIMEOUT_MS
            val ssl = trustAllContext().socketFactory.createSocket(plain, ip, port, true) as SSLSocket
            ssl.use {
                val params = it.sslParameters
                params.serverNames = if (sni != null) listOf(SNIHostName(sni)) else emptyList()
                // A WebSocket Upgrade is an HTTP/1.1 request: force that
                // ALPN even if the profile lists another one.
                params.applicationProtocols = arrayOf("http/1.1")
                it.sslParameters = params
                it.startHandshake()
                val keyBytes = ByteArray(16).also { bytes -> SecureRandom().nextBytes(bytes) }
                val key = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
                val out = it.outputStream.bufferedWriter(Charsets.US_ASCII)
                out.write("GET $requestPath HTTP/1.1\r\n")
                out.write("Host: $host\r\n")
                out.write("Upgrade: websocket\r\n")
                out.write("Connection: Upgrade\r\n")
                out.write("Sec-WebSocket-Key: $key\r\n")
                out.write("Sec-WebSocket-Version: 13\r\n")
                out.write("\r\n")
                out.flush()
                val reader = BufferedReader(InputStreamReader(it.inputStream, Charsets.US_ASCII))
                val status = parseHttpStatus(reader.readLine())
                val latency = SystemClock.elapsedRealtime() - start
                WsProbeResult(
                    path = requestPath,
                    outcome = when {
                        status == null -> WsOutcome.NETWORK
                        status == 101 -> WsOutcome.UPGRADED
                        else -> WsOutcome.HTTP_ERROR
                    },
                    httpStatus = status,
                    latencyMs = latency,
                )
            }
        } catch (e: Exception) {
            try {
                plain.close()
            } catch (_: Exception) {
            }
            WsProbeResult(
                path = requestPath,
                outcome = classifyWsException(e),
                httpStatus = null,
                latencyMs = null,
            )
        }
    }

    private fun classifyWsException(e: Exception): WsOutcome {
        return when {
            e is SocketTimeoutException -> WsOutcome.TIMEOUT
            e.message?.contains("reset", ignoreCase = true) == true -> WsOutcome.RESET
            else -> WsOutcome.NETWORK
        }
    }
}

enum class WsOutcome {
    /** The server answered 101: the upgrade — and the transport — works. */
    UPGRADED,

    /** The server answered with another HTTP status: the path is open,
     *  the upgrade was refused. */
    HTTP_ERROR,
    TIMEOUT,
    RESET,
    NETWORK,
}

data class WsProbeResult(
    val path: String,
    val outcome: WsOutcome,
    val httpStatus: Int?,
    val latencyMs: Long?,
)

enum class WsVerdictKind {
    OK,

    /** The server answered but refused the upgrade: transport open,
     *  upgrade refused. */
    REACHED,
    BLOCKED,
    SKIPPED,
}

/** Pure decision for the WS verdict; covered by unit tests. */
fun evaluateWsVerdict(result: WsProbeResult?): WsVerdictKind {
    return when (result?.outcome) {
        null -> WsVerdictKind.SKIPPED
        WsOutcome.UPGRADED -> WsVerdictKind.OK
        WsOutcome.HTTP_ERROR -> WsVerdictKind.REACHED
        WsOutcome.TIMEOUT, WsOutcome.RESET, WsOutcome.NETWORK -> WsVerdictKind.BLOCKED
    }
}

/** Parse an HTTP status line such as "HTTP/1.1 101 Switching Protocols".
 *  Returns null for a missing or malformed line. Pure logic, covered by
 *  unit tests. */
fun parseHttpStatus(statusLine: String?): Int? {
    val parts = statusLine?.trim()?.split(" ") ?: return null
    if (parts.size < 2) return null
    return parts[1].toIntOrNull()?.takeIf { it in 100..599 }
}

/** Pure decision: only the WS network has an Upgrade to probe. TCP
 *  profiles (including REALITY) are covered by the TCP probe. */
fun isWsTransport(network: String?): Boolean {
    return "ws".equals(network, ignoreCase = true)
}

enum class TcpOutcome {
    CONNECTED,
    TIMEOUT,
    REFUSED,
    RESET,
    NETWORK,
}

data class TcpProbeResult(
    val ip: String,
    val port: Int,
    val outcome: TcpOutcome,
    val latencyMs: Long?,
)

enum class TlsProbeVariant {
    REAL_SNI,
    HARMLESS_SNI,
    NO_SNI,
    /** The real SNI with its letter case changed, to test whether the
     *  SNI filter matches case-sensitively. */
    CASE_SNI,
}

enum class TlsOutcome {
    /** The handshake completed; the TLS layer and the SNI reached the server. */
    HANDSHAKE_OK,

    /** A ServerHello arrived but the handshake then failed (alert, or a
     *  server that rejects the plain handshake): the SNI reached the
     *  server, the TLS layer did not. */
    HANDSHAKE_FAILED,
    TIMEOUT,
    RESET,
    NETWORK,
}

data class TlsProbeResult(
    val variant: TlsProbeVariant,
    val sni: String?,
    val alpn: List<String>,
    val outcome: TlsOutcome,
    val latencyMs: Long?,
    val tlsVersion: String?,
    val negotiatedAlpn: String?,
    val peerCertSubject: String?,
)

data class ConnectionProbeResult(
    val tcp: TcpProbeResult,
    val tls: List<TlsProbeResult>,
    val sniVerdict: SniVerdictKind,
    val tlsSkipped: TlsSkippedReason? = null,
    val ws: WsProbeResult? = null,
    val wsVerdict: WsVerdictKind? = null,
    // Whether the probe's TLS handshakes carried an ALPN: false
    // when the profile has none. The verdict and the screen need
    // it — a failed handshake without an ALPN may be the missing
    // ALPN, not the SNI or TLS.
    val hasAlpn: Boolean = true,
    // Fragment trials, one per preset; empty unless the verdict is
    // FILTERED and the caller asked for them.
    val fragmentTrials: List<FragmentTrialResult> = emptyList(),
)

enum class SniVerdictKind {
    NOT_BLOCKED,
    FILTERED,
    TLS_BLOCKED,
    SKIPPED,
    /** Every handshake failed immediately with a network error, so the
     *  probe itself could not run: this says nothing about whether TLS
     *  is blocked. A config can still connect — its handshake (fingerprint)
     *  differs from the phone stack's, which is what failed here. */
    INCONCLUSIVE,
    /** The real SNI is blocked, but the same SNI with different letter
     *  case reaches the server: the SNI filter matches case-sensitively,
     *  so changing the SNI case (or fragmenting the ClientHello) is a fix. */
    CASE_SENSITIVE,
}

/**
 * Whether a plain TLS/SNI probe means anything for a config.
 * TLS configs get the full probe. REALITY configs get a front-domain
 * probe: the real SNI is the front domain (serverName), and the
 * handshake proves the front-domain SNI and the TLS layer are not
 * filtered — not that REALITY itself works. That proof is the core
 * test. Anything else has no TLS handshake to test at all.
 */
enum class TlsProbeMode {
    TLS,
    REALITY,
    NONE,
}

enum class TlsSkippedReason {
    NOT_TLS,
}

/** Pure decision for [TlsProbeMode]; covered by unit tests. */
fun tlsProbeMode(security: String?): TlsProbeMode {
    return when {
        "tls".equals(security, ignoreCase = true) -> TlsProbeMode.TLS
        "reality".equals(security, ignoreCase = true) -> TlsProbeMode.REALITY
        else -> TlsProbeMode.NONE
    }
}

/** Pure decision for [TlsProbe.probeConnection]; covered by unit tests.
 * [hasAlpn] says whether the probe's handshakes carried an ALPN. A
 * ClientHello without one does not look like a real browser, so when
 * the handshakes fail and no ALPN was offered, the failure may be
 * the missing ALPN rather than the SNI or TLS — the real connection
 * sends the fingerprint's ALPN instead. So a would-be TLS_BLOCKED
 * verdict becomes INCONCLUSIVE. A verdict the handshakes themselves
 * prove (NOT_BLOCKED, FILTERED, CASE_SENSITIVE) is unchanged: a
 * completing control handshake proves a no-ALPN ClientHello passes.
 * [isReality] says the real SNI is a REALITY front domain: a plain TLS
 * handshake is not a REALITY handshake, so a failure after ServerHello
 * proves neither filtering nor health — a healthy REALITY server
 * usually completes the plain handshake by falling through to its
 * dest. Only a front SNI that never reaches the server while a
 * harmless one does is FILTERED for REALITY; a failure after
 * ServerHello is INCONCLUSIVE, and only the core test decides
 * whether REALITY connects.
 */
fun evaluateSniVerdict(
    real: TlsProbeResult?,
    harmless: TlsProbeResult?,
    noSni: TlsProbeResult?,
    caseSni: TlsProbeResult? = null,
    hasAlpn: Boolean = true,
    isReality: Boolean = false,
): SniVerdictKind {
    if (real == null) return SniVerdictKind.SKIPPED
    // A completed handshake with the real SNI means the SNI is fine,
    // whatever the other variants did.
    if (real.outcome == TlsOutcome.HANDSHAKE_OK) return SniVerdictKind.NOT_BLOCKED
    // For REALITY the real SNI is the front domain, and a plain TLS
    // handshake is not a REALITY handshake: the server answers with a
    // ServerHello and then the handshake fails. That failure proves
    // neither filtering nor health — a healthy REALITY server usually
    // completes the plain handshake by falling through to its dest,
    // and a filter that breaks the handshake after reading the SNI
    // looks the same. Only the core test can decide whether REALITY
    // connects, so the verdict is INCONCLUSIVE: no fragment is
    // offered, and nothing claims the SNI is fine. (The case check
    // below is skipped too: the front domain must match the server's
    // serverName exactly, so changing its letter case is never a fix.)
    if (isReality && real.outcome == TlsOutcome.HANDSHAKE_FAILED) return SniVerdictKind.INCONCLUSIVE
    // The real SNI's handshake failed but the same SNI with different
    // letter case reaches the server: the filter matches
    // case-sensitively. This check runs before the harmless/no-SNI
    // check below, because a handshake that fails after ServerHello is
    // itself the blocking.
    // The case variant must get strictly further than the real SNI:
    // both failing the same way after ServerHello shows no case
    // sensitivity, whatever the variant's letter case.
    if (!isReality && caseSni != null && reachedServer(caseSni) &&
        handshakeProgress(caseSni.outcome) > handshakeProgress(real.outcome)
    ) {
        return SniVerdictKind.CASE_SENSITIVE
    }
    // A handshake that failed after ServerHello is NOT proof the SNI
    // is fine: the server answered, then the handshake failed — which
    // is exactly how a filter that disrupts the handshake after reading
    // the SNI behaves. Only a completed handshake proves the SNI.
    // So a failed real SNI falls through here: if a harmless SNI or
    // no SNI reaches the server, the SNI is the problem.
    if (harmless?.let { reachedServer(it) } == true || noSni?.let { reachedServer(it) } == true) {
        return SniVerdictKind.FILTERED
    }
    if (real.outcome == TlsOutcome.NETWORK &&
        harmless?.outcome == TlsOutcome.NETWORK &&
        noSni?.outcome == TlsOutcome.NETWORK
    ) {
        return SniVerdictKind.INCONCLUSIVE
    }
    // Without an ALPN the probe's ClientHello carried no ALPN
    // extension, so a failed handshake may be the missing ALPN
    // rather than the SNI or TLS. Do not call it blocked.
    if (!hasAlpn) return SniVerdictKind.INCONCLUSIVE
    return SniVerdictKind.TLS_BLOCKED
}

/**
 * Whether the INCONCLUSIVE verdict should use the REALITY wording:
 * the real (front-domain) SNI failed after ServerHello, so the shared
 * "every handshake failed with a network error" sentence would be
 * wrong. True only for that shape — a REALITY verdict from network
 * errors or a missing ALPN keeps the shared text.
 * Pure logic, covered by unit tests.
 */
fun shouldUseRealityInconclusiveText(
    verdict: SniVerdictKind?,
    real: TlsProbeResult?,
    isReality: Boolean,
): Boolean {
    return verdict == SniVerdictKind.INCONCLUSIVE && isReality &&
        real?.outcome == TlsOutcome.HANDSHAKE_FAILED
}

/**
 * Whether the diagnose screen should offer the mixed-case SNI fix.
 * Proven when the verdict is CASE_SENSITIVE: the case variant
 * completed while the real SNI did not, so the fix is known to work.
 * Otherwise offered as a try when the probe could not compare the two
 * SNI forms — the verdict is FILTERED or TLS_BLOCKED, the stored SNI
 * is all-lowercase (so the variant is the capitalized form that evades
 * a case-sensitive lowercase match), and the case variant did not
 * already reach the server and fail (that would be evidence the case
 * change does not help). INCONCLUSIVE is excluded: no handshake
 * reached the server at all, so the probe has no information about
 * the SNI. Never offered for REALITY configs: the SNI there is the
 * front domain and must match the server's serverName exactly, so
 * changing its letter case would break the REALITY handshake.
 * Pure logic, covered by unit tests.
 */
fun shouldOfferSniFix(
    verdict: SniVerdictKind?,
    caseSni: TlsProbeResult?,
    storedSni: String?,
    isReality: Boolean = false,
): Boolean {
    if (isReality) return false
    if (verdict == null ||
        verdict == SniVerdictKind.SKIPPED ||
        verdict == SniVerdictKind.NOT_BLOCKED
    ) return false
    if (verdict == SniVerdictKind.CASE_SENSITIVE) return true
    if (verdict != SniVerdictKind.FILTERED && verdict != SniVerdictKind.TLS_BLOCKED) return false
    if (storedSni.isNullOrBlank() || storedSni.any { it.isUpperCase() }) return false
    if (caseSni?.outcome == TlsOutcome.HANDSHAKE_FAILED) return false
    return true
}

/** Whether the diagnose offers the per-profile fragment fix: only when
 *  the real SNI is FILTERED (a harmless SNI reaches the same server,
 *  the real one does not) and the case-change fix is not the answer.
 *  CASE_SENSITIVE has the cheaper mixed-case fix; TLS_BLOCKED,
 *  INCONCLUSIVE and NOT_BLOCKED do not show an SNI filter, so
 *  fragment is not offered for them. */
fun shouldOfferFragmentFix(verdict: SniVerdictKind?): Boolean {
    return verdict == SniVerdictKind.FILTERED
}

/** How far a handshake got: completed, failed after ServerHello, or
 *  never reached the server. Used to compare two SNI forms. */
internal fun handshakeProgress(outcome: TlsOutcome): Int = when (outcome) {
    TlsOutcome.HANDSHAKE_OK -> 2
    TlsOutcome.HANDSHAKE_FAILED -> 1
    else -> 0
}

/** A handshake that completed, or one that failed after a ServerHello
 *  arrived, proves the SNI reached the server. A timeout, reset or
 *  network failure before any ServerHello does not. */
fun reachedServer(result: TlsProbeResult): Boolean {
    return result.outcome == TlsOutcome.HANDSHAKE_OK || result.outcome == TlsOutcome.HANDSHAKE_FAILED
}

/** A 101, or any other HTTP status, proves the server answered the
 *  upgrade request. A timeout, reset or network failure does not. */
fun wsReachedServer(result: WsProbeResult): Boolean {
    return result.outcome == WsOutcome.UPGRADED || result.outcome == WsOutcome.HTTP_ERROR
}

/**
 * Pick the IP the connection probes dial: a trusted DoH answer first.
 * When no DoH endpoint answered, the system resolver's answer is the
 * only candidate: dial it only when it looks like a real public
 * address. A bogon — including the filtering sinkhole 10.10.34.34/35 —
 * must never be dialled, from either source: a DoH endpoint can itself
 * be intercepted and return the sinkhole, and dialling it would make
 * the TCP/TLS probes test the filter instead of the server. This matters
 * on a network that blocks the DoH endpoints themselves while the system
 * resolver still answers correctly (for example, speedtest.net on such
 * a network): the domain is not filtered, DoH is, and skipping TCP/SNI
 * would throw away the one test that can still run. The verdict no
 * longer gates this choice: whether an answer is plausible is decided
 * from the address itself, not from whether DoH happened to answer.
 * Pure logic, covered by unit tests.
 */
fun pickProbeIp(results: List<DnsProbeResult>): String? {
    val dohIps = results.filter { it.resolver != DnsResolver.SYSTEM }.flatMap { it.ips.orEmpty() }
        .filter { !isBogonIp(it) }
    if (dohIps.isNotEmpty()) return dohIps.first()
    return results.firstOrNull { it.resolver == DnsResolver.SYSTEM }
        ?.ips.orEmpty()
        .firstOrNull { !isBogonIp(it) }
}

fun classifyTcpException(e: Exception): TcpOutcome {
    return when {
        e is SocketTimeoutException -> TcpOutcome.TIMEOUT
        e is ConnectException -> if (e.message?.contains("refused", ignoreCase = true) == true) {
            TcpOutcome.REFUSED
        } else {
            TcpOutcome.NETWORK
        }
        e is SocketException -> if (e.message?.contains("reset", ignoreCase = true) == true) {
            TcpOutcome.RESET
        } else {
            TcpOutcome.NETWORK
        }
        else -> TcpOutcome.NETWORK
    }
}

fun classifyTlsException(e: Exception): TlsOutcome {
    return when {
        e is SocketTimeoutException -> TlsOutcome.TIMEOUT
        e.message?.contains("reset", ignoreCase = true) == true -> TlsOutcome.RESET
        e is SSLHandshakeException -> TlsOutcome.HANDSHAKE_FAILED
        e is SSLException -> TlsOutcome.HANDSHAKE_FAILED
        e is IOException -> TlsOutcome.NETWORK
        else -> TlsOutcome.NETWORK
    }
}
