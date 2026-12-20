package com.example.ui.theme

import androidx.compose.ui.graphics.Color
import com.example.model.Severity

// Core Cybersecurity Obsidian & Navy Surfaces
val ObsidianBg = Color(0xFF070B12)
val DeepNavySurface = Color(0xFF0E1523)
val ElevatedNavyCard = Color(0xFF151F32)
val SlateBorder = Color(0xFF23324D)

// Primary & Accent Colors
val CyberCyan = Color(0xFF00E5FF)
val CyberCyanContainer = Color(0xFF003845)
val CyberEmerald = Color(0xFF00E676)
val CyberEmeraldContainer = Color(0xFF043922)

// Text Hierarchy
val TextPrimary = Color(0xFFF1F5F9)
val TextSecondary = Color(0xFF94A3B8)
val TextMuted = Color(0xFF64748B)

// Nessus-Inspired Severity Colors
val SeverityCritical = Color(0xFFFF3B5C)
val SeverityHigh = Color(0xFFFF7A00)
val SeverityMedium = Color(0xFFFFD600)
val SeverityLow = Color(0xFF38BDF8)
val SeverityInfo = Color(0xFF94A3B8)

fun Severity.color(): Color = when (this) {
    Severity.CRITICAL -> SeverityCritical
    Severity.HIGH -> SeverityHigh
    Severity.MEDIUM -> SeverityMedium
    Severity.LOW -> SeverityLow
    Severity.INFORMATIONAL -> SeverityInfo
}

fun securityScoreColor(score: Int): Color = when {
    score >= 85 -> CyberEmerald
    score >= 65 -> SeverityLow
    score >= 45 -> SeverityMedium
    score >= 25 -> SeverityHigh
    else -> SeverityCritical
}
