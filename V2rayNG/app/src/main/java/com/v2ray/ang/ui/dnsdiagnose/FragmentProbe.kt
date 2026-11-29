package com.v2ray.ang.ui.dnsdiagnose

import com.v2ray.ang.core.FragmentRecipes

/**
 * Fragment trials for a FILTERED SNI: the TLS probe sends the real-SNI
 * ClientHello in pieces, once per preset, and the fastest preset whose
 * handshake completes is suggested for the profile. The user decides
 * whether to apply it; Revert clears it.
 *
 * Honest limits: the trials use the phone's TLS stack, not the profile's
 * fingerprint, and they do not send Xray's noise packets, so a passing
 * preset is a strong hint, not proof. Connecting in the main app is
 * the proof.
 */

/** One fragment setting to try: length and interval as Xray ranges
 *  ("a-b"), or, with [recipeId], a layered recipe
 *  ([com.v2ray.ang.core.FragmentRecipes]) whose length and interval
 *  are empty. */
data class FragmentPreset(val length: String, val interval: String, val recipeId: String? = null)

/** The presets tried first: three single masks from small pieces to
 *  large ones. */
val FRAGMENT_PRESETS = listOf(
    FragmentPreset(length = "10-20", interval = "10-20"),
    FragmentPreset(length = "50-100", interval = "10-20"),
    FragmentPreset(length = "100-200", interval = "10-20"),
)

/** Tried only when no single mask completed the handshake: the layered
 *  FragA recipe in working order (merge, then tiny records, then TCP
 *  pieces). FragA as written is not tried: its merge layer ends up
 *  last and joins the pieces back into one write. */
val FRAGMENT_FALLBACK_PRESETS = listOf(
    FragmentPreset(length = "", interval = "", recipeId = FragmentRecipes.FRAG_A_REORDERED.id),
)

/** Whether the fallback presets run after [trials] of the single masks. */
fun needsFragmentFallback(trials: List<FragmentTrialResult>): Boolean = trials.none(::isSelectableTrial)

/**
 * How the trials cut the ClientHello, mirroring what the profile's
 * outbound would do. [recordSplit] true is Xray's "tlshello" packets
 * mode: the ClientHello record is re-cut into several TLS records, one
 * per write. False cuts the raw bytes (REALITY's "1-3" mode). [maxSplit]
 * is Settings → Fragment max split: after that many pieces the rest goes
 * out in one write.
 */
data class FragmentProbeConfig(
    val recordSplit: Boolean,
    val maxSplit: String,
)

data class FragmentTrialResult(
    val preset: FragmentPreset,
    val outcome: TlsOutcome,
    val latencyMs: Long?,
)

/** Parses an Xray range "a-b" or a single number "a"; null when invalid. */
fun parseFragmentRange(value: String?): IntRange? {
    val text = value?.trim().orEmpty()
    if (text.isEmpty()) return null
    val parts = text.split("-").map { it.trim() }
    val low = parts.getOrNull(0)?.toIntOrNull() ?: return null
    val high = if (parts.size == 1) low else parts.getOrNull(1)?.toIntOrNull() ?: return null
    if (parts.size > 2 || low < 0 || high < low) return null
    return low..high
}

/**
 * Cuts [bytes] (one TLS ClientHello flight) into the pieces written one
 * by one. [pick] returns a value in a range (random in the app, fixed in
 * tests). With [recordSplit], a valid handshake record (0x16 header) is
 * re-cut into records that each carry the original record header with
 * the new length; any bytes after that record follow as a last piece.
 * Without it, or when the bytes are not a handshake record, the raw
 * bytes are cut. The pieces never exceed [maxSplit]; zero-length cuts
 * are raised to 1. Pure, covered by unit tests.
 */
fun planFragments(
    bytes: ByteArray,
    length: IntRange,
    maxSplit: Int,
    recordSplit: Boolean,
    pick: (IntRange) -> Int,
): List<ByteArray> {
    val limit = maxSplit.coerceAtLeast(1)
    val isRecord = recordSplit && bytes.size >= 5 && bytes[0] == 0x16.toByte()
    if (!isRecord) return cut(bytes, length, limit, pick)
    val recordLen = ((bytes[3].toInt() and 0xff) shl 8) or (bytes[4].toInt() and 0xff)
    if (5 + recordLen > bytes.size) return cut(bytes, length, limit, pick)
    val payload = bytes.copyOfRange(5, 5 + recordLen)
    val records = cut(payload, length, limit, pick).map { chunk ->
        byteArrayOf(bytes[0], bytes[1], bytes[2], (chunk.size shr 8).toByte(), chunk.size.toByte()) + chunk
    }
    val rest = bytes.copyOfRange(5 + recordLen, bytes.size)
    return if (rest.isEmpty()) records else records + listOf(rest)
}

private fun cut(bytes: ByteArray, length: IntRange, limit: Int, pick: (IntRange) -> Int): List<ByteArray> {
    val pieces = mutableListOf<ByteArray>()
    var offset = 0
    while (offset < bytes.size) {
        val size = if (pieces.size == limit - 1) {
            bytes.size - offset
        } else {
            pick(length).coerceAtLeast(1).coerceAtMost(bytes.size - offset)
        }
        pieces.add(bytes.copyOfRange(offset, offset + size))
        offset += size
    }
    return pieces
}

/** Whether [trial] can be applied: only a completed handshake. */
fun isSelectableTrial(trial: FragmentTrialResult): Boolean = trial.outcome == TlsOutcome.HANDSHAKE_OK

/** The preset Apply stores: the user's pick when it is still one of
 *  the selectable trials, otherwise the suggested one. */
fun presetToApply(trials: List<FragmentTrialResult>, selected: FragmentPreset?, best: FragmentPreset?): FragmentPreset? {
    if (selected != null && trials.any { it.preset == selected && isSelectableTrial(it) }) return selected
    return best
}

/** The preset to suggest: the fastest whose handshake completed; null when none did. */
fun pickBestFragment(trials: List<FragmentTrialResult>): FragmentTrialResult? {
    return trials.filter { it.outcome == TlsOutcome.HANDSHAKE_OK }.minByOrNull { it.latencyMs ?: Long.MAX_VALUE }
}
