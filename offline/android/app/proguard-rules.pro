-keep class com.sun.jna.** { *; }
-keep class uniffi.wholan_core.** { *; }
-keep class * extends androidx.room3.RoomDatabase { *; }
# Only JNA's desktop Native.AWT window/component helpers refer to these types.
-dontwarn java.awt.Component
-dontwarn java.awt.GraphicsEnvironment
-dontwarn java.awt.HeadlessException
-dontwarn java.awt.Window
