/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.text.format.DateUtils
import android.view.LayoutInflater
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import me.zhanghai.android.files.R
import me.zhanghai.android.files.app.clipboardManager
import me.zhanghai.android.files.databinding.ItemNetworkEventBinding
import me.zhanghai.android.files.databinding.ItemNetworkSocketBinding
import me.zhanghai.android.files.theme.custom.OpenManagerPalette
import me.zhanghai.android.files.util.copyText

/** An event ready to be shown: with a new [ago] it is drawn again. */
internal data class EventRow(val event: FirewallEvent, val ago: String) {
    companion object {
        fun of(event: FirewallEvent, now: Long) = EventRow(
            event,
            // The clock of the phone may have been moved back.
            DateUtils.getRelativeTimeSpanString(
                minOf(event.time, now), now, DateUtils.SECOND_IN_MILLIS, DateUtils.FORMAT_ABBREV_RELATIVE
            ).toString()
        )
    }
}

/** The title of a part of a list, or a line that explains something in it. */
internal class NetworkTextHolder(val view: TextView) : RecyclerView.ViewHolder(view) {
    companion object {
        fun create(context: Context, palette: OpenManagerPalette, isHeader: Boolean) = NetworkTextHolder(TextView(context).apply {
            textSize = 13f
            setTextColor(if (isHeader) palette.accentColor else palette.textSecondary)
            typeface = if (isHeader) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            val side = FirewallUi.dp(context, 16)
            setPadding(side, FirewallUi.dp(context, if (isHeader) 14 else 6), side, FirewallUi.dp(context, if (isHeader) 4 else 10))
            layoutParams = RecyclerView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        })
    }
}

internal class NetworkEventHolder(
    private val item: ItemNetworkEventBinding, private val palette: OpenManagerPalette
) : RecyclerView.ViewHolder(item.root) {
    private var iconJob: Job? = null

    /** Without [scope] it is one of the list of a single app, and its name would be repeated. */
    fun show(row: EventRow, app: NetworkApp?, name: String, scope: CoroutineScope?) {
        val context = item.root.context
        val event = row.event
        val countries = IpCountryLookup.get(context)
        val place = IpCountryLookup.flag(countries.countryOf(event.address))
        val target = "$place ${event.destination}"
        val port = if (event.port == 0) null else NetworkStatsAggregator.service(event.port, event.proto)
        iconJob?.cancel()
        item.ivIcon.isVisible = scope != null
        if (scope != null) iconJob = FirewallUi.showIcon(scope, item.ivIcon, app)
        // Of a question to a DNS server, what matters is the name.
        item.tvTitle.text = if (scope != null) name else event.host.ifEmpty { target }
        item.tvRemote.text = when {
            event.host.isNotEmpty() && scope != null -> event.host
            event.host.isNotEmpty() -> target
            scope != null -> target
            else -> port.orEmpty()
        }
        item.tvTime.text = row.ago
        item.tvProto.text = listOfNotNull(port.takeIf { event.host.isNotEmpty() }, event.proto.uppercase()).joinToString(" · ")
        FirewallUi.showPill(
            item.tvAction, palette,
            context.getString(if (event.isBlocked) R.string.om_fw_state_blocked else R.string.om_fw_state_allowed),
            if (event.isBlocked) FirewallUi.blockedColor(palette) else FirewallUi.allowedColor(palette)
        )
    }

    fun recycle() {
        iconJob?.cancel()
    }

    companion object {
        fun create(parent: ViewGroup, palette: OpenManagerPalette): NetworkEventHolder {
            val item = ItemNetworkEventBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            item.tvTitle.setTextColor(palette.textPrimary)
            item.tvTime.setTextColor(palette.textSecondary)
            item.tvRemote.setTextColor(palette.textSecondary)
            item.tvProto.setTextColor(palette.textSecondary)
            return NetworkEventHolder(item, palette)
        }
    }
}

internal class NetworkSocketHolder(
    private val item: ItemNetworkSocketBinding, private val palette: OpenManagerPalette
) : RecyclerView.ViewHolder(item.root) {
    fun show(socket: LiveSocket) {
        val context = item.root.context
        val country = IpCountryLookup.get(context).countryOf(socket.remoteAddress)
        item.tvFlag.text = IpCountryLookup.flag(country)
        item.tvCountry.text = country ?: "?"
        item.tvRemote.text = socket.destination
        FirewallUi.showPill(item.tvProto, palette, socket.proto.uppercase(), palette.accentColor)
        item.tvDetail.text = listOfNotNull(
            NetworkStatsAggregator.service(socket.remotePort, socket.proto), socket.state,
            context.getString(R.string.om_net_local_port, socket.localPort)
        ).joinToString(" · ")
        item.root.setOnClickListener { clipboardManager.copyText(socket.destination, context) }
    }

    companion object {
        fun create(parent: ViewGroup, palette: OpenManagerPalette): NetworkSocketHolder {
            val context = parent.context
            val item = ItemNetworkSocketBinding.inflate(LayoutInflater.from(context), parent, false)
            item.root.background =
                FirewallUi.box(context, palette, palette.cardBg, palette.dividerLineColor, FirewallUi.dp(context, 1).coerceAtLeast(1))
            item.tvCountry.setTextColor(palette.textSecondary)
            item.tvRemote.setTextColor(palette.textPrimary)
            item.tvDetail.setTextColor(palette.textSecondary)
            item.ivCopy.imageTintList = ColorStateList.valueOf(palette.textSecondary)
            return NetworkSocketHolder(item, palette)
        }
    }
}
