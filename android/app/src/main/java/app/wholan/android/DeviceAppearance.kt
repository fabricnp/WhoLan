package app.wholan.android

import uniffi.wholan_core.DeviceCategory

enum class DeviceAppearance(val icon: Int, val title: String) {
    PHONE(R.drawable.ic_device_mobile, "Phone"),
    TABLET(R.drawable.ic_device_tablet, "Tablet"),
    LAPTOP(R.drawable.ic_device_laptop, "Laptop"),
    COMPUTER(R.drawable.ic_device_desktop, "Computer"),
    CAMERA(R.drawable.ic_device_cctv, "Camera indicator"),
    ROUTER(R.drawable.ic_router, "Router"),
    PRINTER(R.drawable.ic_printer, "Printer"),
    MEDIA(R.drawable.ic_device_tv, "TV or media"),
    SERVER(R.drawable.ic_server, "Storage or server"),
    OTHER(R.drawable.ic_devices, "Unknown")
}

// Saved rows have just a label. Match whole words, including hyphenated device names.
private val tabletName = Regex("""\b(tablet|ipad(?:pro|air|mini)?|galaxy *tab|pixel *tablet|fire *hd|surface *pro|oneplus *pad)\d*\b""", RegexOption.IGNORE_CASE)
private val laptopName = Regex("""\b(laptop|notebook|macbook(?:air|pro)?|chromebook|thinkpad|ideapad|zenbook|elitebook|desktop-[a-z0-9]+|win-[a-z0-9]+)\d*\b""", RegexOption.IGNORE_CASE)
private val phoneName = Regex("""\b(mobile(?: *phone)?|phone|smartphone|iphone|pixel *[0-9]+a?|galaxy *[saz][0-9]+|mi-connect|xiaomi|redmi|poco|oneplus|oppo|vivo|realme|huawei|honor|motorola|nothing|android)\d*\b""", RegexOption.IGNORE_CASE)

private fun namedAppearance(name: String): DeviceAppearance? {
    val label = name.replace('_', ' ')
    return when {
        tabletName.containsMatchIn(label) -> DeviceAppearance.TABLET
        laptopName.containsMatchIn(label) -> DeviceAppearance.LAPTOP
        phoneName.containsMatchIn(label) -> DeviceAppearance.PHONE
        else -> null
    }
}

internal fun Device.appearance(category: DeviceCategory? = null, displayName: String? = null): DeviceAppearance {
    if (camera) return DeviceAppearance.CAMERA
    return when (category) {
        DeviceCategory.CAMERA_IOT -> DeviceAppearance.CAMERA
        DeviceCategory.ROUTER -> DeviceAppearance.ROUTER
        DeviceCategory.PRINTER -> DeviceAppearance.PRINTER
        DeviceCategory.TV_MEDIA -> DeviceAppearance.MEDIA
        DeviceCategory.NAS_SERVER -> DeviceAppearance.SERVER
        else -> namedAppearance(label) ?: displayName?.takeUnless { it == label }?.let(::namedAppearance)
            ?: when (category) {
                DeviceCategory.PHONE -> DeviceAppearance.PHONE
                DeviceCategory.COMPUTER -> DeviceAppearance.COMPUTER
                else -> DeviceAppearance.OTHER
            }
    }
}
