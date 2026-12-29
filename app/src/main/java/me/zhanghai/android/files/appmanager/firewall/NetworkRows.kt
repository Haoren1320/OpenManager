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

/** The country as it is read, or null if it is not known. */
internal fun placeName(country: String?): String? =
    if (country == null || country == IpCountryLookup.LAN) country else IpCountryLookup.name(country)

/**
 * What goes under the name [host] of a computer: whose it is, its address "ip:port", where it is and
 * what it is for. Without a name, the address is already the title.
 */
internal fun endpointDetails(context: Context, host: String?, destination: String, port: Int, proto: String): String = listOfNotNull(
    IpHostResolver.provider(host), destination.takeIf { !host.isNullOrEmpty() },
    placeName(IpCountryLookup.get(context).countryOf(LiveSocket.plainAddress(destination))),
    NetworkStatsAggregator.service(port, proto)
).joinToString(" · ")

/** An event ready to be shown: with a new [ago] it is drawn again. [name]: the one of its address, if it is known. */
internal data class EventRow(val event: FirewallEvent, val name: String?, val ago: String) {
    companion object {
        fun of(event: FirewallEvent, now: Long) = EventRow(
            event,
            IpHostResolver.instance.hostOf(event.address),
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
        val flag = IpCountryLookup.flag(IpCountryLookup.get(context).countryOf(event.address))
        val host = event.host.ifEmpty { row.name.orEmpty() }
        val headline = when {
            host.isEmpty() -> "$flag ${event.destination}"
            // What matters is the name, and it is not the one of the server that was asked.
            event.isQuestion -> host
            else -> "$flag ${IpHostResolver.formatEndpoint(host, event.address, event.port, event.proto)}"
        }
        val details = if (host.isEmpty()) "" else endpointDetails(context, host, event.destination, event.port, event.proto)
        iconJob?.cancel()
        item.ivIcon.isVisible = scope != null
        if (scope != null) iconJob = FirewallUi.showIcon(scope, item.ivIcon, app)
        item.tvTitle.text = if (scope != null) name else headline
        item.tvRemote.text = if (scope != null) headline else {
            details.ifEmpty { NetworkStatsAggregator.service(event.port, event.proto).orEmpty() }
        }
        item.tvDetail.isVisible = scope != null && details.isNotEmpty()
        item.tvDetail.text = details
        item.tvTime.text = row.ago
        item.tvProto.text = event.proto.uppercase()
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
            item.tvDetail.setTextColor(palette.textSecondary)
            item.tvProto.setTextColor(palette.textSecondary)
            return NetworkEventHolder(item, palette)
        }
    }
}

internal class NetworkSocketHolder(
    private val item: ItemNetworkSocketBinding, private val palette: OpenManagerPalette
) : RecyclerView.ViewHolder(item.root) {
    /** [host]: the name of the other end, if it is known. */
    fun show(socket: LiveSocket, host: String?) {
        val context = item.root.context
        val country = IpCountryLookup.get(context).countryOf(socket.remoteAddress)
        item.tvFlag.text = IpCountryLookup.flag(country)
        item.tvCountry.text = country ?: "?"
        item.tvRemote.text = title(socket, host)
        FirewallUi.showPill(item.tvProto, palette, socket.proto.uppercase(), palette.accentColor)
        item.tvDetail.text = details(context, socket, host)
        item.root.setOnClickListener {
            val text = if (host == null) socket.destination else "${title(socket, host)}\n${socket.destination}"
            clipboardManager.copyText(text, context)
        }
    }

    companion object {
        fun title(socket: LiveSocket, host: String?): String =
            if (host == null) socket.destination
            else IpHostResolver.formatEndpoint(host, socket.remoteAddress, socket.remotePort, socket.proto)

        fun details(context: Context, socket: LiveSocket, host: String?): String = listOf(
            endpointDetails(context, host, socket.destination, socket.remotePort, socket.proto), socket.state,
            context.getString(R.string.om_net_local_port, socket.localPort)
        ).filter { it.isNotEmpty() }.joinToString(" · ")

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
