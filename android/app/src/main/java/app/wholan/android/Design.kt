package app.wholan.android

import android.content.res.Configuration
import android.view.ContextThemeWrapper
import android.view.HapticFeedbackConstants
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.*
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal object Ui {
    val gutter = 20.dp
    val gap = 12.dp
    val shape = RoundedCornerShape(8.dp)
    val touch = 48.dp
    val padding = PaddingValues(horizontal = gutter, vertical = 16.dp)
}

internal val colors @Composable get() = MaterialTheme.colorScheme
internal val type @Composable get() = MaterialTheme.typography

internal fun countLabel(count: Long, singular: String): String =
    if (count == 1L) "1 $singular" else "$count ${singular}s"

internal enum class ThemeMode(val title: String) {
    SYSTEM("System"), LIGHT("Light"), DARK("Dark");

    fun isDark(systemDark: Boolean) = this == DARK || (this == SYSTEM && systemDark)

    companion object {
        fun saved(name: String?) = entries.find { it.name == name } ?: SYSTEM
    }
}

@Composable
internal fun WhoLanTheme(dark: Boolean, content: @Composable () -> Unit) {
    val base = LocalContext.current
    val config = LocalConfiguration.current
    // Resolve the same night resources for Compose and the native animated vector.
    val themed = remember(base, config, dark) {
        val night = if (dark) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
        if (config.uiMode and Configuration.UI_MODE_NIGHT_MASK == night) base
        else ContextThemeWrapper(base, R.style.Theme_WhoLan).apply {
            applyOverrideConfiguration(Configuration().apply { uiMode = night })
        }
    }
    CompositionLocalProvider(LocalContext provides themed, LocalConfiguration provides themed.resources.configuration) {
        AppPalette(dark, content)
    }
}

@Composable
private fun AppPalette(dark: Boolean, content: @Composable () -> Unit) {
    val surface = colorResource(R.color.wholan_surface)
    val ink = colorResource(R.color.wholan_text)
    val secondary = colorResource(R.color.wholan_secondary)
    val orange = colorResource(R.color.wholan_dark_orange)
    val selected = colorResource(R.color.wholan_selected)
    val raised = colorResource(R.color.wholan_raised)
    val base = if (dark) darkColorScheme() else lightColorScheme()
    val scheme = base.copy(
        primary = orange, onPrimary = surface, primaryContainer = selected, onPrimaryContainer = orange,
        secondary = orange, onSecondary = surface, secondaryContainer = selected, onSecondaryContainer = orange,
        background = surface, onBackground = ink, surface = surface, onSurface = ink,
        surfaceContainer = raised, surfaceContainerLow = raised, surfaceContainerHigh = raised,
        surfaceContainerLowest = surface, surfaceContainerHighest = raised, surfaceTint = orange,
        surfaceVariant = selected, onSurfaceVariant = secondary, outline = secondary,
        outlineVariant = colorResource(R.color.wholan_divider), inverseSurface = ink, inverseOnSurface = surface,
        error = colorResource(R.color.wholan_error), errorContainer = colorResource(R.color.wholan_error_surface),
        onErrorContainer = colorResource(R.color.wholan_error), tertiary = colorResource(R.color.wholan_orange),
    )
    val font = remember { FontFamily(Font(R.font.space_grotesk)) }
    fun text(size: Int, height: Int, bold: Boolean = false) = TextStyle(fontFamily = font,
        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal, fontSize = size.sp,
        lineHeight = height.sp, letterSpacing = 0.sp)
    val typography = Typography(headlineSmall = text(26,32,true), titleLarge = text(21,28,true),
        titleMedium = text(17,24,true), bodyLarge = text(16,23), bodyMedium = text(15,21),
        bodySmall = text(14,20), labelLarge = text(16,22,true), labelMedium = text(14,20,true),
        labelSmall = text(13,18,true))
    MaterialTheme(colorScheme = scheme, typography = typography,
        shapes = Shapes(small = Ui.shape, medium = Ui.shape, large = Ui.shape), content = content)
}

@Composable
internal fun feedback(action: () -> Unit): () -> Unit {
    val view = LocalView.current
    return {
        view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
        action()
    }
}

@Composable
internal fun Action(label: String, modifier: Modifier = Modifier, primary: Boolean = false,
                    enabled: Boolean = true, click: () -> Unit) {
    val size = modifier.heightIn(min = Ui.touch)
    if (primary) Button(onClick = feedback(click), enabled = enabled, modifier = size, shape = Ui.shape) { Text(label) }
    else OutlinedButton(onClick = feedback(click), enabled = enabled, modifier = size, shape = Ui.shape) { Text(label) }
}

@Composable
internal fun Link(label: String, click: () -> Unit) {
    TextButton(onClick = feedback(click), modifier = Modifier.heightIn(min = Ui.touch)) { Text(label) }
}

@Composable
internal fun BackButton(enabled: Boolean = true, click: () -> Unit) {
    IconButton(onClick = feedback(click), enabled = enabled, modifier = Modifier.size(Ui.touch)) {
        Icon(painterResource(R.drawable.ic_back), "Back", tint = colors.primary)
    }
}

@Composable
internal fun Heading(label: String, modifier: Modifier = Modifier) {
    Text(label, modifier.semantics { heading() }, style = type.headlineSmall)
}

@Composable
internal fun Note(label: String, modifier: Modifier = Modifier) {
    Text(label, modifier, style = type.bodyMedium, color = colors.onSurfaceVariant)
}

@Composable
internal fun Problem(reason: String, retry: (() -> Unit)? = null) {
    Column(Modifier.fillMaxWidth().background(colors.errorContainer, Ui.shape).padding(Ui.gap)) {
        Text(reason, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = colors.error, style = type.titleMedium)
        if (retry != null) Link("Retry", retry)
    }
}

@Composable
internal fun Fact(label: String, value: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
        Note(label)
        Text(value, style = type.titleMedium)
    }
}

@Composable
internal fun AppNavigation(page: Page, rail: Boolean, select: (Page) -> Unit) {
    @Composable fun target(tab: Page, modifier: Modifier) {
        val active = page == tab
        val color = if (active) colors.primary else colors.onSurfaceVariant
        val hideLabel = LocalDensity.current.fontScale > 1.35f
        Column(modifier.heightIn(min = 64.dp).semantics { selected = active }
            .clickable(role = Role.Tab, onClick = feedback { select(tab) }).padding(vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            Box(Modifier.size(58.dp,32.dp).background(if (active) colors.primaryContainer else colors.surface, Ui.shape),
                contentAlignment = Alignment.Center) {
                Icon(painterResource(tab.icon), if (hideLabel) tab.title else null, tint = color)
            }
            if (!hideLabel) Text(tab.title, color = color, style = type.labelMedium)
        }
    }
    if (rail) Column(Modifier.width(96.dp).fillMaxHeight().verticalScroll(rememberScrollState()).padding(top = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Page.entries.forEach { target(it, Modifier.fillMaxWidth()) }
    } else Row(Modifier.fillMaxWidth()) { Page.entries.forEach { target(it, Modifier.weight(1f)) } }
}
