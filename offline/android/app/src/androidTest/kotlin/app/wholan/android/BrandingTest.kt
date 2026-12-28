package app.wholan.android

import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.drawable.AdaptiveIconDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.TypedValue
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test

class BrandingTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext

    private fun Drawable.render(size: Int): Bitmap {
        val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        setBounds(0, 0, size, size)
        draw(Canvas(bitmap))
        return bitmap
    }

    @Test fun launcherKeepsBothEyesAndBeakAtEveryDensity() {
        assertEquals(R.mipmap.ic_launcher, app.applicationInfo.icon)
        for (dpi in listOf(120, 160, 240, 320, 420, 480, 640)) {
            val icon = app.resources.getDrawableForDensity(R.mipmap.ic_launcher, dpi, app.theme) as AdaptiveIconDrawable
            val size = 48 * dpi / 160
            val bitmap = icon.render(size)
            fun orange(x: Float, y: Float) = Color.red(bitmap.getPixel((x * size).toInt(), (y * size).toInt())) > 160
            assertTrue("Left pupil at $dpi", orange(.31f, .51f))
            assertTrue("Right pupil at $dpi", orange(.69f, .51f))
            assertTrue("Beak at $dpi", orange(.5f, .73f))
            assertFalse("Beak cutout at $dpi", orange(.5f, .65f))
            assertFalse("Backdrop at $dpi", orange(.5f, .22f))
        }
    }

    @Test fun owlStaysInsideTheAdaptiveSafeCircle() {
        val icon = app.getDrawable(R.mipmap.ic_launcher) as AdaptiveIconDrawable
        // Sample the 108dp foreground at 4x before a launcher applies its mask.
        val bitmap = icon.foreground.render(432)
        var ink = 0
        for (y in 0 until 432) for (x in 0 until 432) {
            if (Color.alpha(bitmap.getPixel(x, y)) < 128) continue
            ink++
            val dx = x - 215.5f
            val dy = y - 215.5f
            assertTrue(dx * dx + dy * dy <= 132 * 132)
        }
        assertTrue(ink > 10000)
        if (Build.VERSION.SDK_INT >= 33) {
            val mask = requireNotNull(icon.monochrome).render(432)
            assertTrue(mask.sameAs(bitmap))
        }
    }

    @Test fun launchThemeAndBadgeResolveInBothModes() {
        for (night in listOf(Configuration.UI_MODE_NIGHT_NO, Configuration.UI_MODE_NIGHT_YES)) {
            val context = app.createConfigurationContext(Configuration().apply { uiMode = night })
            val theme = context.resources.newTheme().apply { applyStyle(R.style.Theme_WhoLan_Starting, true) }
            val value = TypedValue()
            if (Build.VERSION.SDK_INT >= 31) {
                assertTrue(theme.resolveAttribute(android.R.attr.windowSplashScreenAnimatedIcon, value, true))
                assertEquals(R.mipmap.ic_launcher, value.resourceId)
            } else {
                assertTrue(theme.resolveAttribute(android.R.attr.windowBackground, value, true))
                assertEquals(R.drawable.wholan_launch, value.resourceId)
            }
            val badge = requireNotNull(context.getDrawable(R.drawable.wholan_badge)).render(128)
            assertEquals(0, Color.alpha(badge.getPixel(0, 0)))
            assertTrue(Color.red(badge.getPixel(40, 64)) > 210)
        }
    }
}
