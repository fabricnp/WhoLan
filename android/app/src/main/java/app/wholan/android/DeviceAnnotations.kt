package app.wholan.android

import android.content.Context
import org.json.JSONObject

data class DeviceAnnotation(
    val note: String = "",
    val customAppearance: DeviceAppearance? = null,
)

internal class DeviceAnnotationStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("device_annotations", Context.MODE_PRIVATE)

    fun loadAll(): Map<String, DeviceAnnotation> {
        val out = HashMap<String, DeviceAnnotation>()
        for ((key, raw) in prefs.all) {
            val text = raw as? String ?: continue
            val obj = runCatching { JSONObject(text) }.getOrNull() ?: continue
            val note = obj.optString("note", "")
            val iconName = obj.optString("icon", "").takeIf { it.isNotBlank() }
            val icon = iconName?.let { name -> DeviceAppearance.entries.find { it.name == name } }
            if (note.isNotBlank() || icon != null) {
                out[key] = DeviceAnnotation(note, icon)
            }
        }
        return out
    }

    fun save(key: NetworkKey, address: String, note: String, customAppearance: DeviceAppearance?) {
        val storageKey = storageKey(key, address)
        val trimmed = note.trim().take(500)
        if (trimmed.isEmpty() && customAppearance == null) {
            prefs.edit().remove(storageKey).apply()
        } else {
            val obj = JSONObject().put("note", trimmed)
            if (customAppearance != null) {
                obj.put("icon", customAppearance.name)
            }
            prefs.edit().putString(storageKey, obj.toString()).apply()
        }
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }

    companion object {
        fun storageKey(key: NetworkKey?, address: String): String =
            if (key == null) address else "${key.gateway}|${key.subnet}|$address"
    }
}
