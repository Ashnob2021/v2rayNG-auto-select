package com.v2ray.ang.handler

import com.v2ray.ang.dto.entities.SubscriptionCache
import com.v2ray.ang.dto.entities.SubscriptionItem
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

/**
 * JVM-safe tests for [AngConfigManager.refreshSubscriptionUsage]. Anything
 * past validation reaches TextUtils, HttpUtil or MmkvManager, which are
 * Android stubs on the JVM, so only the pre-network branches are covered
 * here; the fetch-and-save path is verified by CI build + a phone test.
 */
class SubscriptionUsageRefreshTest {

    @Test
    fun `disabled subscription refresh returns false without fetching`() {
        val item = SubscriptionItem().apply { enabled = false }
        val result = AngConfigManager.refreshSubscriptionUsage(SubscriptionCache("sub-guid", item))
        assertFalse(result)
    }
}
