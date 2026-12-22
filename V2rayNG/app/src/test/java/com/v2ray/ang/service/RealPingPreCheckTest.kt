package com.v2ray.ang.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class RealPingPreCheckTest {
    @Test
    fun `non doh profile pre-checks the server as before`() {
        assertEquals("example.org",
            RealPingWorkerService.preCheckTarget("example.org", false) { "93.184.216.34" })
    }

    @Test
    fun `direct doh domain pre-checks the doh ip not the system resolver`() {
        assertEquals("93.184.216.34",
            RealPingWorkerService.preCheckTarget("example.org", true) { "93.184.216.34" })
    }

    @Test
    fun `direct doh domain with no doh answer skips the pre-check`() {
        assertEquals(null,
            RealPingWorkerService.preCheckTarget("example.org", true) { null })
        assertEquals(null,
            RealPingWorkerService.preCheckTarget("example.org", true) { "not-an-ip" })
    }

    @Test
    fun `ip server is unchanged`() {
        assertEquals("93.184.216.34",
            RealPingWorkerService.preCheckTarget("93.184.216.34", true) { null })
    }
}
