package io.cyberfort.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import io.cyberfort.core.Severity

/** Same palette as the admin portal: teal/indigo accents on deep navy, or a clean light variant. */
object CfColors {
    val Teal = Color(0xFF2DD4BF)
    val Indigo = Color(0xFF6366F1)
    val Green = Color(0xFF34D399)
    val Blue = Color(0xFF60A5FA)
    val Amber = Color(0xFFFBBF24)
    val Red = Color(0xFFF87171)
    val Grey = Color(0xFF8B97AE)

    fun forSeverity(s: Severity): Color = when (s) {
        Severity.CRITICAL, Severity.HIGH -> Red
        Severity.MEDIUM -> Amber
        Severity.LOW -> Blue
        Severity.INFO -> Grey
    }

    fun forWire(v: String): Color = when (v.lowercase()) {
        "critical", "high", "malicious", "compromised", "error" -> Red
        "medium", "suspicious", "warning" -> Amber
        "low" -> Blue
        "clean", "ok", "info" -> Green
        else -> Grey
    }
}

private val Dark = darkColorScheme(
    primary = CfColors.Teal, onPrimary = Color(0xFF04121A),
    secondary = CfColors.Indigo, onSecondary = Color.White,
    background = Color(0xFF070B14), onBackground = Color(0xFFE6EBF5),
    surface = Color(0xFF0B1120), onSurface = Color(0xFFE6EBF5),
    surfaceVariant = Color(0xFF151E33), onSurfaceVariant = Color(0xFF8B97AE),
    surfaceContainer = Color(0xFF0F1626), surfaceContainerHigh = Color(0xFF151E33),
    surfaceContainerHighest = Color(0xFF1B2640), surfaceContainerLow = Color(0xFF0B1120),
    outline = Color(0xFF2A3754), outlineVariant = Color(0xFF1F2A42),
    error = CfColors.Red,
)

private val Light = lightColorScheme(
    primary = Color(0xFF0F9488), onPrimary = Color.White,
    secondary = CfColors.Indigo, onSecondary = Color.White,
    background = Color(0xFFF6F8FC), surface = Color(0xFFF6F8FC),
    surfaceContainer = Color.White, surfaceContainerHigh = Color(0xFFEEF2F8),
    surfaceVariant = Color(0xFFEEF2F8), onSurfaceVariant = Color(0xFF5B6880),
    outline = Color(0xFFD5DCE8), outlineVariant = Color(0xFFE3E8F1),
)

@Composable
fun CyberfortTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        shapes = Shapes(
            small = RoundedCornerShape(10.dp), medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(22.dp),
        ),
        content = content,
    )
}
