package com.v2ray.ang.core

import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class FragmentRecipesTest {

    private fun record(payloadSize: Int): ByteArray {
        val payload = ByteArray(payloadSize) { (it % 251).toByte() }
        return byteArrayOf(0x16, 0x03, 0x01, (payloadSize shr 8).toByte(), payloadSize.toByte()) + payload
    }

    @Test
    fun `frag a json matches the layers of the user's transport-frag outbound`() {
        val expected = JsonParser.parseString(
            """
            [
              {"type":"merge","settings":{"times":100,"delayMs":30,"maxBytes":16384}},
              {"type":"fragment","settings":{"packets":"tlshello","lengths":["6","32","1"],"delays":["0"],"maxSplit":"0"}},
              {"type":"fragment","settings":{"packets":"1-1","lengths":["48","1"],"delays":["1"],"maxSplit":"11"}}
            ]
            """.trimIndent()
        )
        assertEquals(expected, FragmentRecipes.tcpMasksJson(FragmentRecipes.FRAG_A))
    }

    @Test
    fun `reordered json lists the same layers in reverse`() {
        val asWritten = FragmentRecipes.tcpMasksJson(FragmentRecipes.FRAG_A)
        val reordered = FragmentRecipes.tcpMasksJson(FragmentRecipes.FRAG_A_REORDERED)
        assertEquals(asWritten.reversed(), reordered.toList())
    }

    @Test
    fun `frag a as written sends the clienthello unchanged in one write`() {
        // The raw split (outermost) cuts 48 + 1-byte pieces; the record
        // split then sees a first write shorter than the record and
        // passes it through; the merge (innermost) joins the pieces,
        // 1 ms apart, back into one write.
        val bytes = record(300)
        val writes = FragmentRecipes.plan(bytes, FragmentRecipes.FRAG_A) { it.first }
        assertEquals(1, writes.size)
        assertArrayEquals(bytes, writes[0].bytes)
    }

    @Test
    fun `frag a reordered sends tiny records cut into eleven tcp pieces`() {
        val bytes = record(100)
        val writes = FragmentRecipes.plan(bytes, FragmentRecipes.FRAG_A_REORDERED) { it.first }
        // Records: 6, 32, then 62 of 1 byte = 64 records, 5-byte header each.
        val total = 64 * 5 + 100
        assertEquals(listOf(48) + List(9) { 1 } + listOf(total - 57), writes.map { it.bytes.size })
        assertEquals(List(10) { 1 }, writes.dropLast(1).map { it.delayAfterMs })
        val joined = writes.fold(ByteArray(0)) { acc, w -> acc + w.bytes }
        assertArrayEquals(byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x06), joined.copyOfRange(0, 5))
        assertArrayEquals(bytes.copyOfRange(5, 11), joined.copyOfRange(5, 11))
        assertArrayEquals(byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x20), joined.copyOfRange(11, 16))
        assertArrayEquals(byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x01), joined.copyOfRange(48, 53))
    }

    @Test
    fun `cut takes lengths per piece and the rest at max split`() {
        val pieces = FragmentRecipes.cutPieces(ByteArray(20), listOf(5..5, 2..2), maxSplit = 4) { it.first }
        assertEquals(listOf(5, 2, 2, 11), pieces.map { it.size })
        val unlimited = FragmentRecipes.cutPieces(ByteArray(9), listOf(5..5, 2..2), maxSplit = 0) { it.first }
        assertEquals(listOf(5, 2, 2), unlimited.map { it.size })
    }

    @Test
    fun `unknown recipe id is none`() {
        assertNull(FragmentRecipes.byId(null))
        assertNull(FragmentRecipes.byId("nope"))
        assertEquals(FragmentRecipes.FRAG_A, FragmentRecipes.byId("frag-a"))
    }
}
