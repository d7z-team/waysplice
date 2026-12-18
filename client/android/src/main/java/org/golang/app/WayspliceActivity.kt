package org.golang.app

import android.animation.ValueAnimator
import android.app.Activity
import android.app.LocaleManager
import android.content.Intent
import android.content.res.Configuration
import android.content.res.Resources
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.LocaleList
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.TypedValue
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class WayspliceActivity : GoNativeActivity() {
    private val background = BackgroundSettings(this)

    companion object {
        private const val VPN_REQUEST = 1024
        @Volatile var pending = 0
            private set
        @Volatile var pendingName = ""
            private set
        @JvmStatic external fun windowChanged(focused: Boolean)
        @JvmStatic external fun event(id: Int, code: Int)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33) {
            // Forward predictive back to Fyne's keyboard and overlay handling.
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT) {
                super.onBackPressed()
            }
        }
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        windowChanged(hasWindowFocus())
    }

    // A system dialog can take focus without destroying Fyne's drawing surface.
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        windowChanged(hasFocus)
    }

    override fun finishActivity() {
        runOnUiThread { moveTaskToBack(true) }
    }

    private fun startNetwork(id: Int, forward: Boolean = false) {
        if (pending != id) return
        try {
            val service = if (forward) ForwardService::class.java else MeshVPN::class.java
            startForegroundService(Intent(this, service).putExtra("id", id).putExtra("name", pendingName))
        } catch (_: RuntimeException) {
            event(id, 0)
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == BackgroundSettings.REQUEST) backgroundSettingsReturned()
    }

    private fun backgroundSettingsReturned() {
        // Android may have discarded the original notification while it was blocked.
        NetworkSession.active?.refreshNotification()
        if (hasWindowFocus()) windowChanged(true)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == BackgroundSettings.REQUEST) return backgroundSettingsReturned()
        if (requestCode < VPN_REQUEST) {
            if (resultCode == Activity.RESULT_OK && data?.data != null) {
                try {
                    return super.onActivityResult(requestCode, resultCode, data)
                } catch (_: SecurityException) {
                    // Fyne requests persistent access even from temporary-only providers.
                }
            }
            return super.onActivityResult(requestCode, Activity.RESULT_CANCELED, null)
        }
        val id = requestCode - VPN_REQUEST
        if (id != pending) return
        if (resultCode == Activity.RESULT_OK) startNetwork(id) else event(id, 0)
    }

    private fun systemColors(dark: Boolean): JSONObject {
        val colors = JSONObject()
        fun role(name: String, lightId: Int, darkId: Int) {
            val value = try {
                getColor(if (dark) darkId else lightId)
            } catch (_: Resources.NotFoundException) {
                return
            }
            colors.put(name, value.toLong() and 0xffffffffL)
        }
        if (Build.VERSION.SDK_INT >= 34) {
            role("Primary", android.R.color.system_primary_light, android.R.color.system_primary_dark)
            role("OnPrimary", android.R.color.system_on_primary_light, android.R.color.system_on_primary_dark)
            role("SecondaryContainer", android.R.color.system_secondary_container_light, android.R.color.system_secondary_container_dark)
            role("Surface", android.R.color.system_surface_light, android.R.color.system_surface_dark)
            role("OnSurface", android.R.color.system_on_surface_light, android.R.color.system_on_surface_dark)
            role("OnSurfaceVariant", android.R.color.system_on_surface_variant_light, android.R.color.system_on_surface_variant_dark)
            role("Panel", android.R.color.system_surface_container_low_light, android.R.color.system_surface_container_low_dark)
            role("Button", android.R.color.system_surface_container_highest_light, android.R.color.system_surface_container_highest_dark)
            role("Overlay", android.R.color.system_surface_container_high_light, android.R.color.system_surface_container_high_dark)
            role("Outline", android.R.color.system_outline_light, android.R.color.system_outline_dark)
            role("OutlineVariant", android.R.color.system_outline_variant_light, android.R.color.system_outline_variant_dark)
            role("Error", android.R.color.system_error_light, android.R.color.system_error_dark)
            role("OnError", android.R.color.system_on_error_light, android.R.color.system_on_error_dark)
        } else if (Build.VERSION.SDK_INT >= 31) {
            role("Primary", android.R.color.system_accent1_600, android.R.color.system_accent1_200)
            role("OnPrimary", android.R.color.system_accent1_0, android.R.color.system_accent1_800)
            role("SecondaryContainer", android.R.color.system_accent2_100, android.R.color.system_accent2_700)
            role("Surface", android.R.color.system_neutral1_10, android.R.color.system_neutral1_1000)
            role("OnSurface", android.R.color.system_neutral1_900, android.R.color.system_neutral1_100)
            role("OnSurfaceVariant", android.R.color.system_neutral2_700, android.R.color.system_neutral2_200)
            role("Panel", android.R.color.system_neutral1_50, android.R.color.system_neutral1_900)
            role("Button", android.R.color.system_neutral2_100, android.R.color.system_neutral2_800)
            role("Overlay", android.R.color.system_neutral1_50, android.R.color.system_neutral1_800)
            role("Outline", android.R.color.system_neutral2_500, android.R.color.system_neutral2_400)
            role("OutlineVariant", android.R.color.system_neutral2_200, android.R.color.system_neutral2_700)
        }
        return colors
    }

    // Invoked through Fyne's current Activity on a JVM-attached Go thread.
    fun dispatch(op: String, data: ByteArray): ByteArray {
        when (op) {
            "background" -> return background.status().toString().toByteArray()
            "openBackground" -> runOnUiThread { background.open(data.decodeToString()) }
            "display" -> {
                val metrics = resources.displayMetrics
                fun sp(size: Float) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, size, metrics)
                return JSONObject()
                    .put("Density", metrics.density)
                    .put("Text", sp(14f))
                    .put("Heading", sp(24f))
                    .put("Subheading", sp(18f))
                    .put("Caption", sp(11f))
                    .put("ReducedMotion", !ValueAnimator.areAnimatorsEnabled())
                    .put("Light", systemColors(false))
                    .put("Dark", systemColors(true))
                    .toString().toByteArray()
            }
            "languages" -> {
                fun LocaleList.tags() = JSONArray(List(size()) { get(it).toLanguageTag() })
                val result = JSONObject()
                val locales = if (Build.VERSION.SDK_INT >= 33) {
                    val manager = getSystemService(LocaleManager::class.java)
                    result.put("App", manager.applicationLocales.tags())
                    manager.systemLocales
                } else {
                    resources.configuration.locales
                }
                result.put("System", locales.tags())
                return result.toString().toByteArray()
            }
            "language" -> {
                if (Build.VERSION.SDK_INT >= 33) {
                    getSystemService(LocaleManager::class.java).applicationLocales =
                        LocaleList.forLanguageTags(data.decodeToString())
                }
            }
            "notificationLanguage" -> {
                val tag = data.decodeToString()
                runOnUiThread { NetworkSession.language = tag }
            }
            "encrypt", "decrypt" -> try {
                return vault(op == "encrypt", data)
            } finally {
                data.fill(0)
            }
            "prepare", "forward" -> {
                val parts = data.decodeToString().split('\n', limit = 2)
                val id = parts[0].toInt()
                pending = id
                pendingName = parts.getOrNull(1).orEmpty()
                runOnUiThread {
                    if (pending != id) return@runOnUiThread
                    try {
                        if (op == "forward") {
                            startNetwork(id, true)
                            return@runOnUiThread
                        }
                        val intent = VpnService.prepare(this)
                        if (intent == null) startNetwork(id) else startActivityForResult(intent, VPN_REQUEST + id)
                    } catch (_: RuntimeException) {
                        event(id, 0)
                    }
                }
            }
            "stop" -> {
                val id = data.decodeToString().toInt()
                if (pending == id) pending = 0
                runOnUiThread { NetworkSession.active?.stop(id) }
            }
            "establish" -> return checkNotNull(NetworkSession.tunnel).open(JSONObject(data.decodeToString())).toString().toByteArray()
            "protect" -> check(checkNotNull(NetworkSession.tunnel).protect(data.decodeToString().toInt()))
            "resolve" -> return checkNotNull(NetworkSession.active?.uplink).getAllByName(data.decodeToString())
                .joinToString(" ") { it.hostAddress.orEmpty() }.toByteArray()
            else -> error("Invalid operation")
        }
        return byteArrayOf()
    }

    @Synchronized private fun vault(encrypt: Boolean, bytes: ByteArray): ByteArray {
        val alias = "waysplice.profiles"
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = store.getKey(alias, null) as? SecretKey ?: run {
            check(encrypt)
            KeyGenerator.getInstance("AES", "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build())
            }.generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        if (encrypt) {
            cipher.init(Cipher.ENCRYPT_MODE, key)
            return cipher.iv + cipher.doFinal(bytes)
        }
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, 12))
        return cipher.doFinal(bytes, 12, bytes.size - 12)
    }
}
