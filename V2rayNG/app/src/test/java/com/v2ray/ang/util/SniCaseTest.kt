package com.v2ray.ang.util

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class SniCaseTest {

    @Test
    fun `all lowercase sni gets first letter of each label capitalized`() {
        assertEquals("Example.Com", alterSniCase("example.com"))
    }

    @Test
    fun `mixed case sni is lowercased`() {
        assertEquals("example.com", alterSniCase("eXaMpLe.CoM"))
    }

    @Test
    fun `null sni stays null`() {
        assertNull(alterSniCase(null))
    }
}
