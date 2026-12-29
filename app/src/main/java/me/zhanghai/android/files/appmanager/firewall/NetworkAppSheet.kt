/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Process
import android.view.View
import android.view.ViewGroup
import androidx.appcompat.app.AppCompatActivity
import androidx.core.graphics.ColorUtils
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import me.zhanghai.android.files.R
import me.zhanghai.android.files.app.clipboardManager
import me.zhanghai.android.files.databinding.SheetNetworkAppBinding
import me.zhanghai.android.files.file.formatBinaryFileSize
import me.zhanghai.android.files.theme.custom.OpenManagerPalette
import me.zhanghai.android.files.ui.bindToLifecycle
import me.zhanghai.android.files.util.copyText

/** All about one app in the network: its rule, what it is, its open connections and what it did lately. */
internal class NetworkAppSheet(
    private val activity: AppCompatActivity,
    private val palette: OpenManagerPalette,
    val uid: Int,
    private val app: NetworkApp?,
    private val name: String,
    private val changer: FirewallChanger,
    private val onToggle: (NetworkKind) -> Unit,
    private val onKill: () -> Unit
) {
    private sealed class Item {
        data class Header(val title: Int, val count: Int) : Item()
        data class Hint(val text: Int) : Item()
        data class Info(val text: String) : Item()
        data class Socket(val socket: LiveSocket, val host: String?) : Item()
        data class Event(val row: EventRow) : Item()
    }

    private val selfUid = Process.myUid()
    private val binding = SheetNetworkAppBinding.inflate(activity.layoutInflater)
    private val dialog = BottomSheetDialog(activity)
    private val adapter = ItemAdapter()

    private var info = ""
    private var sockets = emptyList<LiveSocket>()
    private var events = emptyList<FirewallEvent>()

    val isShowing: Boolean
        get() = dialog.isShowing

    fun show() {
        applyPalette()
        binding.tvLabel.text = name
        binding.tvPackage.text = listOfNotNull(
            app?.packageName?.let { if (app.packageCount > 1) "$it (+${app.packageCount - 1})" else it },
            NetworkStatsAggregator.uidName(uid)
        ).joinToString(" · ")
        FirewallUi.showIcon(activity.lifecycleScope, binding.ivIcon, app)
        binding.recyclerView.apply {
            layoutManager = LinearLayoutManager(context)
            adapter = this@NetworkAppSheet.adapter
            itemAnimator = null
        }
        binding.btnWifi.setOnClickListener { onToggle(NetworkKind.WIFI) }
        binding.btnMobile.setOnClickListener { onToggle(NetworkKind.MOBILE) }
        binding.btnKill.setOnClickListener { onKill() }
        binding.btnCopy.setOnClickListener { clipboardManager.copyText(text(), activity) }
        binding.btnClose.setOnClickListener { dialog.dismiss() }
        dialog.setContentView(binding.root)
        // Its corners are ours.
        (binding.root.parent as? View)?.setBackgroundColor(Color.TRANSPARENT)
        dialog.behavior.apply {
            maxHeight = (activity.resources.displayMetrics.heightPixels * MAX_HEIGHT).toInt()
            skipCollapsed = true
            state = BottomSheetBehavior.STATE_EXPANDED
        }
        showRule()
        dialog.bindToLifecycle(activity).show()
    }

    private fun applyPalette() {
        val radius = FirewallUi.dp(activity, 18).toFloat()
        binding.root.background = GradientDrawable().apply {
            setColor(palette.dialogBg)
            cornerRadii = floatArrayOf(radius, radius, radius, radius, 0f, 0f, 0f, 0f)
        }
        binding.handle.background = GradientDrawable().apply {
            setColor(ColorUtils.setAlphaComponent(palette.textSecondary, 0x66))
            cornerRadius = radius
        }
        binding.headerDivider.setBackgroundColor(palette.dividerLineColor)
        binding.footerDivider.setBackgroundColor(palette.dividerLineColor)
        binding.tvLabel.setTextColor(palette.textPrimary)
        binding.tvPackage.setTextColor(palette.textSecondary)
        val width = FirewallUi.dp(activity, 1).coerceAtLeast(1)
        val blocked = FirewallUi.blockedColor(palette)
        binding.btnKill.setTextColor(blocked)
        binding.btnKill.background = FirewallUi.box(activity, palette, ColorUtils.setAlphaComponent(blocked, 0x1A), blocked, width)
        binding.btnCopy.setTextColor(palette.textPrimary)
        binding.btnCopy.background = FirewallUi.box(activity, palette, palette.cardBg, palette.dividerLineColor, width)
        binding.btnClose.setTextColor(palette.onAccentColor)
        binding.btnClose.background = FirewallUi.box(activity, palette, palette.accentColor, palette.accentColor, width)
    }

    /** Whether it has network now, and the two buttons that change it. */
    fun showRule() {
        val state = changer.state
        val hasWifi = state.isAllowed(uid, NetworkKind.WIFI, selfUid)
        val hasMobile = state.isAllowed(uid, NetworkKind.MOBILE, selfUid)
        val isProtected = state.isProtected(uid, selfUid)
        val (text, color) = when {
            changer.isApplying -> R.string.om_fw_applying to palette.textSecondary
            isProtected -> R.string.om_fw_state_protected to FirewallUi.allowedColor(palette)
            // The rule is there, but nobody follows it.
            !state.enabled -> R.string.om_fw_off to palette.textSecondary
            else -> FirewallUi.stateName(hasWifi, hasMobile) to
                if (hasWifi || hasMobile) FirewallUi.allowedColor(palette) else FirewallUi.blockedColor(palette)
        }
        FirewallUi.showPill(binding.tvState, palette, activity.getString(text), color)
        FirewallUi.showToggle(binding.btnWifi, palette, NetworkKind.WIFI, hasWifi, isProtected, name)
        FirewallUi.showToggle(binding.btnMobile, palette, NetworkKind.MOBILE, hasMobile, isProtected, name)
    }

    /** [all]: null if Android does not let them be seen. [traffic] is the one of the time called [period]. */
    fun update(all: List<LiveSocket>?, log: FirewallEventLog?, traffic: Traffic?, period: String) {
        sockets = all.orEmpty().filter { it.uid == uid && it.isActive }.sortedWith(compareBy({ it.destination }, { it.localPort }))
        events = log?.events(uid = uid).orEmpty().take(MAX_EVENTS)
        info = info(traffic, period)
        IpHostResolver.instance.request(sockets.map { it.remoteAddress } + events.filter { it.host.isEmpty() }.map { it.address })
        binding.btnKill.isVisible = sockets.isNotEmpty() && uid != selfUid
        binding.btnCopy.isVisible = sockets.isNotEmpty() || events.isNotEmpty() || info.isNotEmpty()

        val items = mutableListOf<Item>()
        if (info.isNotEmpty()) items += Item.Info(info)
        items += Item.Header(R.string.om_net_section_connections, sockets.size)
        when {
            all == null -> items += Item.Hint(R.string.om_net_connections_root)
            sockets.isEmpty() -> items += Item.Hint(R.string.om_net_no_connections)
        }
        sockets.mapTo(items) { Item.Socket(it, hostOf(it)) }
        if (events.isNotEmpty()) {
            val now = System.currentTimeMillis()
            items += Item.Header(R.string.om_net_section_activity, 0)
            events.mapTo(items) { Item.Event(EventRow.of(it, now)) }
        }
        adapter.submitList(items)
        showRule()
    }

    private fun hostOf(socket: LiveSocket): String? = IpHostResolver.instance.hostOf(socket.remoteAddress)

    private fun info(traffic: Traffic?, period: String): String {
        val lines = mutableListOf<String>()
        fun add(label: Int, value: String?) {
            if (!value.isNullOrEmpty()) lines += activity.getString(label, value)
        }
        add(R.string.om_net_info_version, app?.versionName)
        add(R.string.om_net_info_apk, app?.sourceDir)
        add(R.string.om_net_info_data, app?.dataDir)
        if (traffic != null) {
            val bytes = "▲ ${formatBinaryFileSize(traffic.tx)}   ▼ ${formatBinaryFileSize(traffic.rx)}"
            lines += activity.getString(R.string.om_net_info_traffic, period, bytes)
        }
        if (app != null && app.totalPermissionCount > 0) {
            lines += activity.getString(R.string.om_net_info_permissions, app.grantedPermissionCount, app.totalPermissionCount)
            if (app.keyPermissions.isNotEmpty()) lines += app.keyPermissions.joinToString(", ")
        }
        return lines.joinToString("\n")
    }

    private fun text(): String {
        val open = sockets.map {
            val host = hostOf(it)
            "${it.proto.uppercase()} · ${NetworkSocketHolder.title(it, host)}\n${NetworkSocketHolder.details(activity, it, host)}"
        }
        val parts = open.ifEmpty {
            events.map {
                val action = activity.getString(if (it.isBlocked) R.string.om_fw_state_blocked else R.string.om_fw_state_allowed)
                val host = it.host.ifEmpty { IpHostResolver.instance.hostOf(it.address).orEmpty() }
                listOf(action, it.proto.uppercase(), host, it.destination).filter { part -> part.isNotEmpty() }.joinToString(" · ")
            }
        }
        return (listOf("$name (${binding.tvPackage.text})", info).filter { it.isNotEmpty() } + parts).joinToString("\n\n")
    }

    private inner class ItemAdapter : ListAdapter<Item, RecyclerView.ViewHolder>(DIFF) {
        override fun getItemViewType(position: Int): Int = when (getItem(position)) {
            is Item.Header -> 0
            is Item.Hint -> 1
            is Item.Socket -> 2
            is Item.Event -> 3
            is Item.Info -> 4
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder = when (viewType) {
            2 -> NetworkSocketHolder.create(parent, palette)
            3 -> NetworkEventHolder.create(parent, palette).apply { itemView.background = null }
            4 -> NetworkTextHolder.create(parent.context, palette, false).apply {
                val space = FirewallUi.dp(activity, 12)
                view.textSize = 11.5f
                view.setPadding(space, space, space, space)
                view.background =
                    FirewallUi.box(activity, palette, palette.cardBg, palette.dividerLineColor, FirewallUi.dp(activity, 1).coerceAtLeast(1))
                (view.layoutParams as RecyclerView.LayoutParams).apply {
                    val side = FirewallUi.dp(activity, 16)
                    setMargins(side, space, side, 0)
                }
                view.setOnClickListener { clipboardManager.copyText(view.text.toString(), activity) }
            }
            else -> NetworkTextHolder.create(parent.context, palette, viewType == 0)
        }

        override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
            when (val item = getItem(position)) {
                is Item.Header -> (holder as NetworkTextHolder).view.text =
                    activity.getString(item.title) + if (item.count > 0) " (${item.count})" else ""
                is Item.Hint -> (holder as NetworkTextHolder).view.setText(item.text)
                is Item.Info -> (holder as NetworkTextHolder).view.text = item.text
                is Item.Socket -> (holder as NetworkSocketHolder).show(item.socket, item.host)
                is Item.Event -> (holder as NetworkEventHolder).show(item.row, app, name, null)
            }
        }
    }

    companion object {
        private const val MAX_EVENTS = 20
        private const val MAX_HEIGHT = 0.88f

        private val DIFF = object : DiffUtil.ItemCallback<Item>() {
            override fun areItemsTheSame(oldItem: Item, newItem: Item) = when {
                oldItem is Item.Header && newItem is Item.Header -> oldItem.title == newItem.title
                oldItem is Item.Info && newItem is Item.Info -> true
                oldItem is Item.Socket && newItem is Item.Socket ->
                    oldItem.socket.copy(state = "") == newItem.socket.copy(state = "")
                oldItem is Item.Event && newItem is Item.Event -> oldItem.row.event == newItem.row.event
                else -> oldItem == newItem
            }

            override fun areContentsTheSame(oldItem: Item, newItem: Item) = oldItem == newItem

            override fun getChangePayload(oldItem: Item, newItem: Item): Any = Unit
        }
    }
}
