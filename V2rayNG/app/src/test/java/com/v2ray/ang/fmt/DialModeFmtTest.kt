package com.v2ray.ang.fmt

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class DialModeFmtTest {

    @Test
    fun blankDialModeParsesAsNull() {
        // An empty dialMode= must not wipe the locally set dialMode on
        // subscription update: copyLocalFixes only falls back when null.
        val profile = VlessFmt.parse(
            "vless://test@example.com:443?encryption=none&security=tls&dialMode=#example"
        )

        assertNull(profile?.dialMode)
    }

    @Test
    fun dialModeValueIsPreserved() {
        val profile = VlessFmt.parse(
            "vless://test@example.com:443?encryption=none&security=tls&dialMode=Decoy222.auto.grok.com#example"
        )

        assertEquals("Decoy222.auto.grok.com", profile?.dialMode)
    }
}
