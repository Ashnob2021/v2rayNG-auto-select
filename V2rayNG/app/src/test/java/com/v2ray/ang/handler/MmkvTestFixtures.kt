package com.v2ray.ang.handler

import com.tencent.mmkv.MMKV
import org.mockito.MockedStatic
import org.mockito.Mockito.clearInvocations
import org.mockito.Mockito.mockStatic
import org.mockito.kotlin.any
import org.mockito.kotlin.doAnswer
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shared in-memory MMKV mocks for handler tests.
 *
 * [MmkvManager]'s storage handles are `lazy` properties of a Kotlin object,
 * so they are initialised exactly once per test JVM. Every test class that
 * touches [MmkvManager] must therefore share one set of mocks, otherwise the
 * class that runs second would silently operate on the first class's mocks.
 * Call [install] from `@BeforeAll` and [reset] from `@BeforeEach`.
 */
object MmkvTestFixtures {

    val main: MMKV = mock()
    val profileFull: MMKV = mock()
    val serverRaw: MMKV = mock()
    val serverAff: MMKV = mock()
    val sub: MMKV = mock()
    val asset: MMKV = mock()
    val settings: MMKV = mock()
    val trafficStats: MMKV = mock()

    val mainValues = mutableMapOf<String, String>()
    val profileFullValues = mutableMapOf<String, String>()
    val serverRawValues = mutableMapOf<String, String>()
    val serverAffValues = mutableMapOf<String, String>()
    val subValues = mutableMapOf<String, String>()
    val assetValues = mutableMapOf<String, String>()
    val settingsValues = mutableMapOf<String, String>()
    val trafficValues = mutableMapOf<String, Long>()

    private val installed = AtomicBoolean(false)
    private var staticMock: MockedStatic<MMKV>? = null

    /**
     * Opens the MMKV static mock, wires every storage handle to an in-memory
     * map and triggers the lazy initialisation of [MmkvManager]'s handles
     * while the mock is active. Only the first call installs the mock;
     * later calls are no-ops. The static mock is intentionally kept open
     * for the lifetime of the test JVM.
     */
    fun install() {
        if (!installed.compareAndSet(false, true)) return
        staticMock = mockStatic(MMKV::class.java).apply {
            `when`<MMKV> { MMKV.mmkvWithID("MAIN", MMKV.MULTI_PROCESS_MODE) }.thenReturn(main)
            `when`<MMKV> { MMKV.mmkvWithID("PROFILE_FULL_CONFIG", MMKV.MULTI_PROCESS_MODE) }.thenReturn(profileFull)
            `when`<MMKV> { MMKV.mmkvWithID("SERVER_RAW", MMKV.MULTI_PROCESS_MODE) }.thenReturn(serverRaw)
            `when`<MMKV> { MMKV.mmkvWithID("SERVER_AFF", MMKV.MULTI_PROCESS_MODE) }.thenReturn(serverAff)
            `when`<MMKV> { MMKV.mmkvWithID("SUB", MMKV.MULTI_PROCESS_MODE) }.thenReturn(sub)
            `when`<MMKV> { MMKV.mmkvWithID("ASSET", MMKV.MULTI_PROCESS_MODE) }.thenReturn(asset)
            `when`<MMKV> { MMKV.mmkvWithID("SETTING", MMKV.MULTI_PROCESS_MODE) }.thenReturn(settings)
            `when`<MMKV> { MMKV.mmkvWithID("TRAFFIC_STATS", MMKV.MULTI_PROCESS_MODE) }.thenReturn(trafficStats)
        }
        stubStringStore(main, mainValues)
        stubStringStore(profileFull, profileFullValues)
        stubStringStore(serverRaw, serverRawValues)
        stubStringStore(serverAff, serverAffValues)
        stubStringStore(sub, subValues)
        stubStringStore(asset, assetValues)
        stubStringStore(settings, settingsValues)
        stubTrafficStore()
        // Trigger the lazy initialisation of every handle while the static
        // mock is active, so later calls use these mocks.
        MmkvManager.decodeSubsList()
        MmkvManager.decodeServerConfig("init")
        MmkvManager.decodeServerRaw("init")
        MmkvManager.decodeServerAffiliationInfo("init")
        MmkvManager.getTrafficUpload("init")
        MmkvManager.decodeSettingsString("init")
        MmkvManager.decodeAssetUrls()
    }

    /**
     * Clears every in-memory map and the recorded invocations, so each test
     * starts from empty storage. The stubbings installed by [install] are
     * kept: they read the maps, so clearing the maps is enough.
     */
    fun reset() {
        mainValues.clear()
        profileFullValues.clear()
        serverRawValues.clear()
        serverAffValues.clear()
        subValues.clear()
        assetValues.clear()
        settingsValues.clear()
        trafficValues.clear()
        clearInvocations(main, profileFull, serverRaw, serverAff, sub, asset, settings, trafficStats)
    }

    private fun stubStringStore(store: MMKV, values: MutableMap<String, String>) {
        whenever(store.decodeString(any())).thenAnswer { invocation ->
            values[invocation.getArgument<String>(0)]
        }
        whenever(store.encode(any<String>(), any<String>())).thenAnswer { invocation ->
            values[invocation.getArgument<String>(0)] = invocation.getArgument<String>(1)
            true
        }
        whenever(store.allKeys()).thenAnswer { values.keys.toTypedArray() }
        // Note: MMKV.removeValuesForKeys is a directly-native method, so it
        // cannot be stubbed on a Mockito mock; production code removes keys
        // one by one through removeValueForKey instead (see
        // MmkvManager.removeProfilePayloads).
        doAnswer { invocation ->
            values.remove(invocation.getArgument<String>(0))
            null
        }.whenever(store).removeValueForKey(any())
    }

    private fun stubTrafficStore() {
        whenever(trafficStats.containsKey(any())).thenAnswer { invocation ->
            trafficValues.containsKey(invocation.getArgument<String>(0))
        }
        whenever(trafficStats.decodeLong(any(), any())).thenAnswer { invocation ->
            trafficValues[invocation.getArgument<String>(0)] ?: invocation.getArgument<Long>(1)
        }
        whenever(trafficStats.encode(any<String>(), any<Long>())).thenAnswer { invocation ->
            trafficValues[invocation.getArgument<String>(0)] = invocation.getArgument<Long>(1)
            true
        }
        doAnswer { invocation ->
            trafficValues.remove(invocation.getArgument<String>(0))
            null
        }.whenever(trafficStats).removeValueForKey(any())
    }
}
