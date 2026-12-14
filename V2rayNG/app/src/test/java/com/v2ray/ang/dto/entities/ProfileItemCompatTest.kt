package com.v2ray.ang.dto.entities

import com.v2ray.ang.util.JsonUtil
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Backward compatibility for the direct-DoH ordering field: profiles
 * stored before directDohPreferred existed must still decode, with the
 * field null (standard endpoint order).
 */
class ProfileItemCompatTest {

    @Test
    fun `profile json without directDohPreferred decodes to null`() {
        val profile = JsonUtil.fromJson(
            """{"configType":"VLESS","server":"example.com","serverPort":"443","directDohEnabled":true}""",
            ProfileItem::class.java
        )
        assertTrue(profile!!.directDohEnabled)
        assertNull(profile.directDohPreferred)
    }

    @Test
    fun `profile json with directDohPreferred round trips`() {
        val profile = JsonUtil.fromJson(
            """{"configType":"VLESS","directDohEnabled":true,"directDohPreferred":"https://208.67.222.222/dns-query"}""",
            ProfileItem::class.java
        )
        assertEquals("https://208.67.222.222/dns-query", profile!!.directDohPreferred)
        val reparsed = JsonUtil.fromJson(JsonUtil.toJson(profile), ProfileItem::class.java)
        assertEquals("https://208.67.222.222/dns-query", reparsed!!.directDohPreferred)
    }

    @Test
    fun `profile json without fragmentEnabled decodes to false`() {
        val profile = JsonUtil.fromJson(
            """{"configType":"TROJAN","server":"example.com","serverPort":"443","sniCaseMixed":false}""",
            ProfileItem::class.java
        )
        assertFalse(profile!!.fragmentEnabled)
        assertNull(profile.fragmentLength)
        assertNull(profile.fragmentInterval)
    }

    @Test
    fun `profile fragment values round trip`() {
        val profile = JsonUtil.fromJson(
            """{"configType":"TROJAN","fragmentEnabled":true,"fragmentLength":"10-20","fragmentInterval":"10-20"}""",
            ProfileItem::class.java
        )
        val reparsed = JsonUtil.fromJson(JsonUtil.toJson(profile), ProfileItem::class.java)
        assertEquals("10-20", reparsed!!.fragmentLength)
        assertEquals("10-20", reparsed.fragmentInterval)
    }

    @Test
    fun `profile json without dialMode decodes to null and dialMode round trips`() {
        val old = JsonUtil.fromJson(
            """{"configType":"VLESS","server":"example.com","serverPort":"443"}""",
            ProfileItem::class.java
        )
        assertNull(old!!.dialMode)
        val profile = JsonUtil.fromJson(
            """{"configType":"VLESS","dialMode":"Decoy222.auto.hcaptcha.com"}""",
            ProfileItem::class.java
        )
        val reparsed = JsonUtil.fromJson(JsonUtil.toJson(profile), ProfileItem::class.java)
        assertEquals("Decoy222.auto.hcaptcha.com", reparsed!!.dialMode)
    }

    @Test
    fun `profile json with fragmentEnabled round trips`() {
        val profile = JsonUtil.fromJson(
            """{"configType":"TROJAN","fragmentEnabled":true}""",
            ProfileItem::class.java
        )
        assertTrue(profile!!.fragmentEnabled)
        val reparsed = JsonUtil.fromJson(JsonUtil.toJson(profile), ProfileItem::class.java)
        assertTrue(reparsed!!.fragmentEnabled)
    }
}
