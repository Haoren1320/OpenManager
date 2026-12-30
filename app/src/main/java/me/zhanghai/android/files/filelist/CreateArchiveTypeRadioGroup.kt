/*
 * Copyright (c) 2019 Hai Zhang <dreaming.in.code.zh@gmail.com>
 * All Rights Reserved.
 */

package me.zhanghai.android.files.filelist

import android.content.Context
import android.util.AttributeSet
import android.view.View
import android.widget.RadioButton
import android.widget.RadioGroup
import me.zhanghai.android.files.R
import me.zhanghai.android.files.settings.Settings
import me.zhanghai.android.files.util.valueCompat

/**
 * Arranges archive format radio buttons in a compact 4-column grid, so all of them are seen above
 * the keyboard, while keeping them as direct [RadioGroup] children so mutual exclusion works
 * natively.
 */
class CreateArchiveTypeRadioGroup : RadioGroup {
    private var onCheckedChangeListener: OnCheckedChangeListener? = null

    constructor(context: Context) : super(context)

    constructor(context: Context, attrs: AttributeSet?) : super(context, attrs)

    init {
        check(Settings.CREATE_ARCHIVE_TYPE.valueCompat)
        super.setOnCheckedChangeListener { group, checkedId ->
            // MDict and the formats of a single file are chosen for that file: the next archive is a
            // normal one again.
            if (checkedId !in ONE_TIME_IDS) {
                Settings.CREATE_ARCHIVE_TYPE.putValue(checkedId)
            }
            onCheckedChangeListener?.onCheckedChanged(group, checkedId)
        }
    }

    override fun onFinishInflate() {
        for (i in 0 until childCount) {
            (getChildAt(i) as? RadioButton)?.buttonDrawable = null
        }
        super.onFinishInflate()
    }

    override fun setOnCheckedChangeListener(listener: OnCheckedChangeListener?) {
        onCheckedChangeListener = listener
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val visibleChildren = (0 until childCount)
            .map { getChildAt(it) }
            .filter { it.visibility != View.GONE }
        if (visibleChildren.isEmpty()) {
            setMeasuredDimension(
                resolveSize(paddingLeft + paddingRight, widthMeasureSpec),
                resolveSize(paddingTop + paddingBottom, heightMeasureSpec)
            )
            return
        }
        val columns = COLUMNS
        val widthMode = MeasureSpec.getMode(widthMeasureSpec)
        val widthSize = MeasureSpec.getSize(widthMeasureSpec)
        val availableWidth = if (widthMode == MeasureSpec.UNSPECIFIED) {
            0
        } else {
            (widthSize - paddingLeft - paddingRight).coerceAtLeast(0)
        }
        val cellWidth = if (availableWidth > 0) availableWidth / columns else 0
        val childWidthSpec = if (cellWidth > 0) {
            MeasureSpec.makeMeasureSpec(cellWidth, MeasureSpec.EXACTLY)
        } else {
            MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)
        }
        val childHeightSpec = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)

        var totalHeight = paddingTop + paddingBottom
        var maxRowWidth = 0
        var i = 0
        while (i < visibleChildren.size) {
            var rowHeight = 0
            var rowWidth = 0
            for (col in 0 until columns) {
                val idx = i + col
                if (idx >= visibleChildren.size) break
                val child = visibleChildren[idx]
                child.measure(childWidthSpec, childHeightSpec)
                rowHeight = maxOf(rowHeight, child.measuredHeight)
                rowWidth += child.measuredWidth
            }
            totalHeight += rowHeight
            maxRowWidth = maxOf(maxRowWidth, rowWidth)
            i += columns
        }
        val measuredWidth = if (widthMode == MeasureSpec.EXACTLY) {
            widthSize
        } else {
            resolveSize(maxRowWidth + paddingLeft + paddingRight, widthMeasureSpec)
        }
        setMeasuredDimension(measuredWidth, resolveSize(totalHeight, heightMeasureSpec))
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val visibleChildren = (0 until childCount)
            .map { getChildAt(it) }
            .filter { it.visibility != View.GONE }
        if (visibleChildren.isEmpty()) return
        val columns = COLUMNS
        val isRtl = layoutDirection == View.LAYOUT_DIRECTION_RTL
        val contentLeft = paddingLeft
        val contentRight = r - l - paddingRight
        val cellWidth = ((contentRight - contentLeft).coerceAtLeast(0)) / columns
        var top = paddingTop
        var i = 0
        while (i < visibleChildren.size) {
            var rowHeight = 0
            for (col in 0 until columns) {
                val idx = i + col
                if (idx >= visibleChildren.size) break
                rowHeight = maxOf(rowHeight, visibleChildren[idx].measuredHeight)
            }
            for (col in 0 until columns) {
                val idx = i + col
                if (idx >= visibleChildren.size) break
                val child = visibleChildren[idx]
                val visualCol = if (isRtl) columns - 1 - col else col
                val childLeft = contentLeft + visualCol * cellWidth
                val childTop = top + (rowHeight - child.measuredHeight) / 2
                child.layout(
                    childLeft,
                    childTop,
                    childLeft + cellWidth,
                    childTop + child.measuredHeight
                )
            }
            top += rowHeight
            i += columns
        }
    }

    companion object {
        private const val COLUMNS = 4

        private val ONE_TIME_IDS = setOf(
            R.id.mdictRadio, R.id.gzRadio, R.id.xzRadio, R.id.zstRadio, R.id.bz2Radio, R.id.lz4Radio
        )
    }
}
