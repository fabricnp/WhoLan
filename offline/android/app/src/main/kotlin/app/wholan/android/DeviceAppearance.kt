package app.wholan.android


internal enum class DeviceAppearance(val icon: Int, val title: String) {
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
private val laptopName = Regex("""\b(laptop|notebook|macbook(?:air|pro)?|chromebook|thinkpad|ideapad|zenbook|elitebook)\d*\b""", RegexOption.IGNORE_CASE)
private val phoneName = Regex("""\b(mobile(?: *phone)?|phone|smartphone|iphone|pixel *[0-9]+a?|galaxy *[saz][0-9]+)\d*\b""", RegexOption.IGNORE_CASE)

private fun namedAppearance(name: String): DeviceAppearance? {
    val label = name.replace('_', ' ')
    return when {
        tabletName.containsMatchIn(label) -> DeviceAppearance.TABLET
        laptopName.containsMatchIn(label) -> DeviceAppearance.LAPTOP
        phoneName.containsMatchIn(label) -> DeviceAppearance.PHONE
        else -> null
    }
}

internal val Entry.appearance: DeviceAppearance get() = when {
    device.camera -> DeviceAppearance.CAMERA
    else -> namedAppearance(device.label) ?: when (device.label.lowercase().substringBefore(' ')) {
        "router", "gateway" -> DeviceAppearance.ROUTER
        "printer" -> DeviceAppearance.PRINTER
        "server", "nas" -> DeviceAppearance.SERVER
        "tv", "television" -> DeviceAppearance.MEDIA
        "desktop", "computer" -> DeviceAppearance.COMPUTER
        else -> DeviceAppearance.OTHER
    }
}
