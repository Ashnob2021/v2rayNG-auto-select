package com.v2ray.ang.core

import com.google.gson.JsonArray
import com.google.gson.JsonObject

/**
 * Layered fragment recipes: several finalmask TCP layers stacked, as
 * opposed to the single "fragment" mask built from Settings → Fragment.
 * The diagnose tries them as fragment trials and, when the user picks
 * one, the profile stores its [FragmentRecipe.id] and the outbound
 * carries exactly these layers.
 *
 * Layer order follows Xray's finalmask: the first layer wraps the
 * socket (innermost), the last one receives the app's writes first
 * (outermost). Each write goes through the layers from last to first.
 */
sealed interface FragmentLayer {
    /** "merge": buffers writes and sends them as one once no write
     *  arrives for [delayMs], or the buffer reaches [maxBytes]. */
    data class Merge(val times: Int, val delayMs: Int, val maxBytes: Int) : FragmentLayer

    /** "fragment" with packets "tlshello": re-cuts the ClientHello
     *  record into TLS records of [lengths] (one entry per piece, the
     *  last repeating). [delays] of exactly "0" sends all records in
     *  one write. [maxSplit] 0 is unlimited. */
    data class RecordSplit(val lengths: List<IntRange>, val delays: List<IntRange>, val maxSplit: Int) : FragmentLayer

    /** "fragment" with packets "a-b": cuts the raw bytes of the a-th to
     *  b-th writes into pieces of [lengths], sleeping [delays] ms after
     *  each. [maxSplit] 0 is unlimited. */
    data class RawSplit(val packets: IntRange, val lengths: List<IntRange>, val delays: List<IntRange>, val maxSplit: Int) : FragmentLayer
}

data class FragmentRecipe(val id: String, val layers: List<FragmentLayer>)

object FragmentRecipes {

    private val FRAG_A_MERGE = FragmentLayer.Merge(times = 100, delayMs = 30, maxBytes = 16384)
    private val FRAG_A_RECORDS = FragmentLayer.RecordSplit(
        lengths = listOf(6..6, 32..32, 1..1),
        delays = listOf(0..0),
        maxSplit = 0,
    )
    private val FRAG_A_RAW = FragmentLayer.RawSplit(
        packets = 1..1,
        lengths = listOf(48..48, 1..1),
        delays = listOf(1..1),
        maxSplit = 11,
    )

    /** The fragment layers of the user's FragA config ("transport-frag"),
     *  in the order that config lists them. Its plain-first fallback is
     *  not part of it: for a FILTERED SNI the plain try only waits. */
    val FRAG_A = FragmentRecipe(id = "frag-a", layers = listOf(FRAG_A_MERGE, FRAG_A_RECORDS, FRAG_A_RAW))

    /** The same three layers in reverse order: the app's write is merged
     *  first, then re-cut into tiny records, then the result is cut into
     *  TCP pieces — what FragA's layers look meant to do. */
    val FRAG_A_REORDERED = FragmentRecipe(id = "frag-a-reordered", layers = listOf(FRAG_A_RAW, FRAG_A_RECORDS, FRAG_A_MERGE))

    val ALL = listOf(FRAG_A, FRAG_A_REORDERED)

    fun byId(id: String?): FragmentRecipe? = ALL.firstOrNull { it.id == id }

    /** The finalmask "tcp" array for [recipe], in Xray's JSON form. */
    fun tcpMasksJson(recipe: FragmentRecipe): JsonArray {
        val array = JsonArray()
        recipe.layers.forEach { array.add(layerJson(it)) }
        return array
    }

    private fun layerJson(layer: FragmentLayer): JsonObject {
        val settings = JsonObject()
        val type = when (layer) {
            is FragmentLayer.Merge -> {
                settings.addProperty("times", layer.times)
                settings.addProperty("delayMs", layer.delayMs)
                settings.addProperty("maxBytes", layer.maxBytes)
                "merge"
            }
            is FragmentLayer.RecordSplit -> {
                settings.addProperty("packets", "tlshello")
                settings.add("lengths", rangesJson(layer.lengths))
                settings.add("delays", rangesJson(layer.delays))
                settings.addProperty("maxSplit", layer.maxSplit.toString())
                "fragment"
            }
            is FragmentLayer.RawSplit -> {
                settings.addProperty("packets", rangeText(layer.packets))
                settings.add("lengths", rangesJson(layer.lengths))
                settings.add("delays", rangesJson(layer.delays))
                settings.addProperty("maxSplit", layer.maxSplit.toString())
                "fragment"
            }
        }
        return JsonObject().apply {
            addProperty("type", type)
            add("settings", settings)
        }
    }

    private fun rangesJson(ranges: List<IntRange>): JsonArray {
        val array = JsonArray()
        ranges.forEach { array.add(rangeText(it)) }
        return array
    }

    private fun rangeText(range: IntRange): String =
        if (range.first == range.last) range.first.toString() else "${range.first}-${range.last}"

    /** One socket write and the pause after it, in ms. */
    class TimedWrite(val bytes: ByteArray, val delayAfterMs: Int)

    /**
     * What [recipe] sends to the socket for one ClientHello flight
     * [bytes]: the layers applied from last to first, like Xray. [pick]
     * returns a value in a range (random in the app, fixed in tests).
     * The merge layer's own wait before its flush is not modelled. Pure.
     */
    fun plan(bytes: ByteArray, recipe: FragmentRecipe, pick: (IntRange) -> Int): List<TimedWrite> {
        var writes = listOf(TimedWrite(bytes, 0))
        recipe.layers.asReversed().forEach { layer ->
            writes = when (layer) {
                is FragmentLayer.Merge -> merge(writes, layer)
                is FragmentLayer.RecordSplit -> recordSplit(writes, layer, pick)
                is FragmentLayer.RawSplit -> rawSplit(writes, layer, pick)
            }
        }
        return writes
    }

    private fun merge(writes: List<TimedWrite>, layer: FragmentLayer.Merge): List<TimedWrite> {
        val out = mutableListOf<TimedWrite>()
        var buffer = ByteArray(0)
        writes.forEach { write ->
            buffer += write.bytes
            if (buffer.size >= layer.maxBytes || write.delayAfterMs >= layer.delayMs) {
                out.add(TimedWrite(buffer, write.delayAfterMs))
                buffer = ByteArray(0)
            }
        }
        if (buffer.isNotEmpty()) out.add(TimedWrite(buffer, 0))
        return out
    }

    private fun recordSplit(writes: List<TimedWrite>, layer: FragmentLayer.RecordSplit, pick: (IntRange) -> Int): List<TimedWrite> {
        val first = writes.firstOrNull() ?: return writes
        val p = first.bytes
        if (p.size <= 5 || p[0] != 0x16.toByte()) return writes
        val recordLen = 5 + (((p[3].toInt() and 0xff) shl 8) or (p[4].toInt() and 0xff))
        if (p.size < recordLen) return writes
        val payload = p.copyOfRange(5, recordLen)
        val pieces = cutPieces(payload, layer.lengths, layer.maxSplit, pick)
        val records = pieces.map { chunk ->
            byteArrayOf(p[0], p[1], p[2], (chunk.size shr 8).toByte(), chunk.size.toByte()) + chunk
        }
        val mergeHello = layer.delays.size == 1 && layer.delays[0].last == 0
        val out = mutableListOf<TimedWrite>()
        if (mergeHello) {
            out.add(TimedWrite(records.fold(ByteArray(0)) { acc, r -> acc + r }, 0))
        } else {
            records.forEachIndexed { index, record ->
                out.add(TimedWrite(record, pick(segment(layer.delays, index))))
            }
        }
        if (p.size > recordLen) out.add(TimedWrite(p.copyOfRange(recordLen, p.size), 0))
        val last = out.removeAt(out.lastIndex)
        out.add(TimedWrite(last.bytes, maxOf(last.delayAfterMs, first.delayAfterMs)))
        return out + writes.drop(1)
    }

    private fun rawSplit(writes: List<TimedWrite>, layer: FragmentLayer.RawSplit, pick: (IntRange) -> Int): List<TimedWrite> {
        val out = mutableListOf<TimedWrite>()
        writes.forEachIndexed { index, write ->
            if (index + 1 !in layer.packets) {
                out.add(write)
                return@forEachIndexed
            }
            val pieces = cutPieces(write.bytes, layer.lengths, layer.maxSplit, pick)
            pieces.forEachIndexed { pieceIndex, piece ->
                val delay = pick(segment(layer.delays, pieceIndex))
                val isLast = pieceIndex == pieces.lastIndex
                out.add(TimedWrite(piece, if (isLast) maxOf(delay, write.delayAfterMs) else delay))
            }
        }
        return out
    }

    /** Xray's cut: piece i takes lengths[i] (the last entry repeats);
     *  with [maxSplit] > 0 the maxSplit-th piece takes the rest. */
    internal fun cutPieces(bytes: ByteArray, lengths: List<IntRange>, maxSplit: Int, pick: (IntRange) -> Int): List<ByteArray> {
        val pieces = mutableListOf<ByteArray>()
        var from = 0
        while (from < bytes.size) {
            val index = pieces.size
            var to = from + pick(segment(lengths, index)).coerceAtLeast(1)
            if (to > bytes.size || (maxSplit > 0 && index + 1 >= maxSplit)) to = bytes.size
            pieces.add(bytes.copyOfRange(from, to))
            from = to
        }
        return pieces
    }

    private fun segment(ranges: List<IntRange>, index: Int): IntRange = ranges[minOf(index, ranges.lastIndex)]
}
