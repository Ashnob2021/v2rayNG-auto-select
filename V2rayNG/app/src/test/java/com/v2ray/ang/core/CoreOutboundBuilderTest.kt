package com.v2ray.ang.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CoreOutboundBuilderTest {

    @Test
    fun `direct doh profile keeps its domain when resolve method is resolve and replace`() {
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(true, "2"))
    }

    @Test
    fun `other profile replaces its domain when resolve method is resolve and replace`() {
        assertTrue(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(false, "2"))
    }

    @Test
    fun `no profile replaces its domain when resolve method is resolve and add`() {
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(true, "1"))
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(false, "1"))
    }

    @Test
    fun `no profile replaces its domain when resolve method is do not resolve`() {
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(true, "0"))
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(false, "0"))
    }

    @Test
    fun `no profile replaces its domain when resolve method is unknown`() {
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(true, null))
        assertFalse(CoreOutboundBuilder.shouldReplaceDomainWithResolvedIp(false, null))
    }

    @Test
    fun `profile fragment applies to tls when global switch is off`() {
        assertTrue(CoreOutboundBuilder.shouldApplyFragment(false, true, "tls", false))
        assertTrue(CoreOutboundBuilder.shouldApplyFragment(false, true, "reality", false))
    }

    @Test
    fun `no fragment when neither global nor profile flag is on`() {
        assertFalse(CoreOutboundBuilder.shouldApplyFragment(false, false, "tls", false))
    }

    @Test
    fun `global fragment still applies to every tls profile`() {
        assertTrue(CoreOutboundBuilder.shouldApplyFragment(true, false, "tls", false))
    }

    @Test
    fun `no fragment without tls or reality or on a dialer proxy`() {
        assertFalse(CoreOutboundBuilder.shouldApplyFragment(true, true, "none", false))
        assertFalse(CoreOutboundBuilder.shouldApplyFragment(true, true, null, false))
        assertFalse(CoreOutboundBuilder.shouldApplyFragment(true, true, "tls", true))
    }

    @Test
    fun `profile fragment values win only while its flag is on`() {
        assertEquals("10-20", CoreOutboundBuilder.fragmentValue(true, "10-20", "50-100", "50-100"))
        assertEquals("50-100", CoreOutboundBuilder.fragmentValue(false, "10-20", "50-100", "1-1"))
        assertEquals("30-40", CoreOutboundBuilder.fragmentValue(true, null, "30-40", "50-100"))
        assertEquals("30-40", CoreOutboundBuilder.fragmentValue(true, " ", "30-40", "50-100"))
        assertEquals("50-100", CoreOutboundBuilder.fragmentValue(true, null, null, "50-100"))
    }
}
