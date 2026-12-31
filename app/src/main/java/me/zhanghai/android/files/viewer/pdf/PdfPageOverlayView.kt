/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.viewer.pdf

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View

/**
 * What is drawn over a page: the matches of a search. Everything is placed by fractions of the
 * page, so it stays in its place with any zoom, scroll or size of the screen.
 */
class PdfPageOverlayView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    /**
     * In paged mode the page is only a part of its view and zooms inside it: [setPageFrame] says
     * where it is. Otherwise it is the whole view.
     */
    var hasPageFrame = false
        set(value) {
            if (field == value) return
            field = value
            invalidate()
        }

    private val pageFrame = RectF()
    private val frame = RectF()

    private var matches: List<List<FloatArray>> = emptyList()
    private var currentMatch = -1

    private val fill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val path = Path()

    fun setPageFrame(rect: RectF?) {
        if (rect == null) pageFrame.setEmpty() else pageFrame.set(rect)
        if (hasPageFrame) invalidate()
    }

    fun setMatches(matches: List<List<FloatArray>>, current: Int) {
        if (this.matches === matches && currentMatch == current) return
        this.matches = matches
        currentMatch = current
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (matches.isEmpty()) return
        if (hasPageFrame) frame.set(pageFrame) else frame.set(0f, 0f, width.toFloat(), height.toFloat())
        if (frame.isEmpty) return
        for ((i, match) in matches.withIndex()) {
            fill.color = if (i == currentMatch) CURRENT_MATCH_COLOR else MATCH_COLOR
            for (area in match) drawArea(canvas, area)
        }
    }

    private fun x(fraction: Float) = frame.left + fraction * frame.width()

    private fun y(fraction: Float) = frame.top + fraction * frame.height()

    /** Fills [area]: top left, top right, bottom left and bottom right corners. */
    private fun drawArea(canvas: Canvas, area: FloatArray) {
        path.rewind()
        path.moveTo(x(area[0]), y(area[1]))
        path.lineTo(x(area[2]), y(area[3]))
        path.lineTo(x(area[6]), y(area[7]))
        path.lineTo(x(area[4]), y(area[5]))
        path.close()
        canvas.drawPath(path, fill)
    }

    companion object {
        private const val MATCH_COLOR = 0x66FFC400
        private const val CURRENT_MATCH_COLOR = 0xA6FF6D00.toInt()
    }
}
