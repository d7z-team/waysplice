package org.golang.app

import android.app.Activity
import android.app.LocaleManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.LocaleList
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class WayspliceActivity : GoNativeActivity() {
    companion object {
        private const val VPN_REQUEST = 1024
        @Volatile var pending = 0
            private set
        @Volatile var pendingName = ""
            private set
        @JvmStatic external fun languageChanged()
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
        languageChanged()
    }

    override fun finishActivity() {
        runOnUiThread { moveTaskToBack(true) }
    }

    private fun startNetwork(id: Int, forward: Boolean = false) {
        if (pending != id) return
        try {
            val service = if (forward) ForwardService::class.java else MeshVPN::class.java
            startForegroundService(Intent(this, service).putExtra("id", id).putExtra("name", pendingName))
            if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 101)
            }
        } catch (_: RuntimeException) {
            event(id, 0)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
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

    // Invoked through Fyne's current Activity on a JVM-attached Go thread.
    fun dispatch(op: String, data: ByteArray): ByteArray {
        when (op) {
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
