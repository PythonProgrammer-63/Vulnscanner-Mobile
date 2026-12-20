package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val ColorPaletteCardHigh = androidx.compose.ui.graphics.Color(0xFF1D2B44)

private val VulnScanDarkColorScheme = darkColorScheme(
    primary = CyberCyan,
    onPrimary = ObsidianBg,
    primaryContainer = CyberCyanContainer,
    onPrimaryContainer = CyberCyan,
    secondary = CyberEmerald,
    onSecondary = ObsidianBg,
    secondaryContainer = CyberEmeraldContainer,
    onSecondaryContainer = CyberEmerald,
    tertiary = SeverityLow,
    onTertiary = ObsidianBg,
    background = ObsidianBg,
    onBackground = TextPrimary,
    surface = DeepNavySurface,
    onSurface = TextPrimary,
    surfaceVariant = ElevatedNavyCard,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = DeepNavySurface,
    surfaceContainer = ElevatedNavyCard,
    surfaceContainerHigh = ColorPaletteCardHigh,
    outline = SlateBorder,
    outlineVariant = SlateBorder,
    error = SeverityCritical,
    onError = TextPrimary
)

private val VulnScanShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun VulnScanTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = VulnScanDarkColorScheme,
        typography = VulnScanTypography,
        shapes = VulnScanShapes,
        content = content
    )
}
