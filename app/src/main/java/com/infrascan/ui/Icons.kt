package com.infrascan.ui

import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.infrascan.data.Glyphs
import com.infrascan.net.DeviceType
import java.util.concurrent.ConcurrentHashMap

private val vectors = ConcurrentHashMap<String, ImageVector>()
private val paths = ConcurrentHashMap<String, Path>()

/** A Glyphs path as a stroked 24dp vector; tinted when drawn. */
fun glyphVector(d: String): ImageVector = vectors.getOrPut(d) {
    ImageVector.Builder(defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f)
        .addPath(
            pathData = PathParser().parsePathString(d).toNodes(),
            fill = null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 1.8f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
        .build()
}

private fun glyphPath(d: String): Path = paths.getOrPut(d) { PathParser().parsePathString(d).toPath() }

@Composable
fun Glyph(d: String, modifier: Modifier = Modifier, color: Color = C.Fg, size: Dp = 20.dp) =
    Icon(glyphVector(d), contentDescription = null, modifier = modifier.size(size), tint = color)

@Composable
fun DeviceGlyph(t: DeviceType, modifier: Modifier = Modifier, color: Color = C.Fg, size: Dp = 22.dp) =
    Glyph(Glyphs.device(t), modifier, color, size)

/** Draws a glyph centred on [center], [size] px wide, for canvases such as the network map. */
fun DrawScope.drawGlyph(d: String, center: Offset, size: Float, color: Color, strokeWidth: Float = 1.8f) {
    val s = size / 24f
    translate(center.x - size / 2f, center.y - size / 2f) {
        scale(s, s, pivot = Offset.Zero) {
            drawPath(glyphPath(d), color, style = Stroke(width = strokeWidth, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}
