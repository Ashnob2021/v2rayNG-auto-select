package com.v2ray.ang.ui.dnsdiagnose

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class FragmentProbeTest {

    private fun record(payloadSize: Int): ByteArray {
        val payload = ByteArray(payloadSize) { (it % 251).toByte() }
        return byteArrayOf(0x16, 0x03, 0x01, (payloadSize shr 8).toByte(), payloadSize.toByte()) + payload
    }

    @Test
    fun `parses ranges and single values`() {
        assertEquals(10..20, parseFragmentRange("10-20"))
        assertEquals(5..5, parseFragmentRange(" 5 "))
        assertNull(parseFragmentRange(null))
        assertNull(parseFragmentRange(""))
        assertNull(parseFragmentRange("20-10"))
        assertNull(parseFragmentRange("a-b"))
        assertNull(parseFragmentRange("1-2-3"))
    }

    @Test
    fun `record split re-cuts the clienthello into records with the original header`() {
        val bytes = record(100)
        val pieces = planFragments(bytes, 30..30, maxSplit = 10, recordSplit = true) { it.first }
        assertEquals(listOf(35, 35, 35, 15), pieces.map { it.size })
        pieces.forEach { piece ->
            assertEquals(0x16.toByte(), piece[0])
            val len = ((piece[3].toInt() and 0xff) shl 8) or (piece[4].toInt() and 0xff)
            assertEquals(piece.size - 5, len)
        }
        val joined = pieces.fold(ByteArray(0)) { acc, piece -> acc + piece.copyOfRange(5, piece.size) }
        assertArrayEquals(bytes.copyOfRange(5, bytes.size), joined)
    }

    @Test
    fun `max split sends the rest in the last piece`() {
        val pieces = planFragments(record(100), 10..10, maxSplit = 3, recordSplit = true) { it.first }
        assertEquals(listOf(15, 15, 85), pieces.map { it.size })
    }

    @Test
    fun `raw split cuts the bytes as they are`() {
        val bytes = record(50)
        val pieces = planFragments(bytes, 20..20, maxSplit = 10, recordSplit = false) { it.first }
        assertEquals(listOf(20, 20, 15), pieces.map { it.size })
        assertArrayEquals(bytes, pieces.fold(ByteArray(0)) { acc, piece -> acc + piece })
    }

    @Test
    fun `non handshake bytes fall back to a raw cut`() {
        val bytes = ByteArray(25) { 1 }
        val pieces = planFragments(bytes, 10..10, maxSplit = 10, recordSplit = true) { it.first }
        assertEquals(listOf(10, 10, 5), pieces.map { it.size })
    }

    @Test
    fun `zero length cuts are raised to one byte`() {
        val pieces = planFragments(ByteArray(3), 0..0, maxSplit = 10, recordSplit = false) { it.first }
        assertEquals(listOf(1, 1, 1), pieces.map { it.size })
    }

    @Test
    fun `best is the fastest completed handshake`() {
        val trials = listOf(
            FragmentTrialResult(FRAGMENT_PRESETS[0], TlsOutcome.HANDSHAKE_OK, 400),
            FragmentTrialResult(FRAGMENT_PRESETS[1], TlsOutcome.HANDSHAKE_OK, 250),
            FragmentTrialResult(FRAGMENT_PRESETS[2], TlsOutcome.TIMEOUT, null),
        )
        assertEquals(FRAGMENT_PRESETS[1], pickBestFragment(trials)?.preset)
    }

    @Test
    fun `no best when no handshake completed`() {
        val trials = FRAGMENT_PRESETS.map { FragmentTrialResult(it, TlsOutcome.HANDSHAKE_FAILED, null) }
        assertNull(pickBestFragment(trials))
        assertNull(pickBestFragment(emptyList()))
    }

    private fun trial(preset: FragmentPreset, ok: Boolean, latency: Long?) =
        FragmentTrialResult(preset, if (ok) TlsOutcome.HANDSHAKE_OK else TlsOutcome.TIMEOUT, latency)

    @Test
    fun `apply uses the picked trial when it completed`() {
        val small = FRAGMENT_PRESETS[0]
        val big = FRAGMENT_PRESETS[2]
        val trials = listOf(trial(small, true, 386), trial(big, true, 266))
        assertEquals(small, presetToApply(trials, selected = small, best = big))
    }

    @Test
    fun `apply falls back to the suggested one when nothing or a failed trial is picked`() {
        val small = FRAGMENT_PRESETS[0]
        val big = FRAGMENT_PRESETS[2]
        val trials = listOf(trial(small, false, null), trial(big, true, 266))
        assertEquals(big, presetToApply(trials, selected = null, best = big))
        assertEquals(big, presetToApply(trials, selected = small, best = big))
    }

    @Test
    fun `single masks first and only the reordered recipe as fallback`() {
        assertEquals(emptyList<String>(), FRAGMENT_PRESETS.mapNotNull { it.recipeId })
        assertEquals(listOf("frag-a-reordered"), FRAGMENT_FALLBACK_PRESETS.mapNotNull { it.recipeId })
    }

    @Test
    fun `fallback runs only when no single mask completed`() {
        val failed = FRAGMENT_PRESETS.map { trial(it, false, null) }
        assertEquals(true, needsFragmentFallback(failed))
        assertEquals(false, needsFragmentFallback(failed.dropLast(1) + trial(FRAGMENT_PRESETS[2], true, 272)))
    }
}
