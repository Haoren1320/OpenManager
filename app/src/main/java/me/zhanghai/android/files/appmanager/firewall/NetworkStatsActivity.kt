/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.text.format.DateUtils
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuItem
import android.view.ViewGroup
import android.widget.TextView
import android.widget.Toast
import androidx.core.view.isVisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.zhanghai.android.files.R
import me.zhanghai.android.files.app.AppActivity
import me.zhanghai.android.files.app.clipboardManager
import me.zhanghai.android.files.appmanager.running.RunningAppsActivity
import me.zhanghai.android.files.appmanager.running.RunningAppsLoader
import me.zhanghai.android.files.databinding.ActivityNetworkStatsBinding
import me.zhanghai.android.files.databinding.ItemNetworkRowBinding
import me.zhanghai.android.files.file.formatBinaryFileSize
import me.zhanghai.android.files.theme.custom.OpenManagerPalette
import me.zhanghai.android.files.ui.ThemedFastScroller
import me.zhanghai.android.files.ui.applyEdgeToEdgeInsets
import me.zhanghai.android.files.ui.bindToLifecycle
import me.zhanghai.android.files.util.copyText

/** Who uses the network: the open connections, the bytes of each app and where they go. */
class NetworkStatsActivity : AppActivity() {
    private enum class Window(val ms: Long, val label: Int) {
        HOUR(TrafficHistory.HOUR_MS, R.string.om_net_hour),
        DAY(TrafficHistory.DAY_MS, R.string.om_net_day),
        WEEK(TrafficHistory.WEEK_MS, R.string.om_net_week)
    }

    private sealed class Item {
        data class Header(val title: Int) : Item()
        data class Hint(val text: Int, val isUsageAccess: Boolean = false) : Item()

        /** With [uid] it is an app; without it, an address. */
        data class Row(
            val key: String, val uid: Int?, val title: String, val value: String, val subtitle: String, val share: Int
        ) : Item()
    }

    private lateinit var binding: ActivityNetworkStatsBinding
    private lateinit var palette: OpenManagerPalette
    private val adapter = ItemAdapter()
    private val selfUid = Process.myUid()

    private var period = Window.DAY
    private var apps = emptyMap<Int, NetworkApp>()
    private var report: NetworkTraffic.Report? = null
    /** Null: Android does not let them be seen. */
    private var sockets: List<LiveSocket>? = emptyList()
    private var hasSockets = false
    private var trafficJob: Job? = null
    private var trafficAt = -TRAFFIC_MS - 1
    private var lastTouch = SystemClock.elapsedRealtime()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        theme.applyStyle(R.style.ThemeOverlay_OmCompactBar, true)
        palette = OpenManagerPalette.from(this)
        binding = ActivityNetworkStatsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        savedInstanceState?.getString(STATE_WINDOW)?.let { period = Window.valueOf(it) }

        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        binding.toolbar.setNavigationOnClickListener { finish() }
        binding.appBarLayout.applyEdgeToEdgeInsets(applyTop = true, applyHorizontal = true)
        binding.recyclerView.applyEdgeToEdgeInsets(applyBottom = true, applyHorizontal = true)
        applyPalette()
        binding.recyclerView.apply {
            layoutManager = LinearLayoutManager(context)
            adapter = this@NetworkStatsActivity.adapter
            itemAnimator = null
            setHasFixedSize(true)
        }
        ThemedFastScroller.create(binding.recyclerView)
        binding.tvSource.setOnClickListener { giveUsageAccess() }
        showWindows()
        showSummary()
        binding.progressBar.isVisible = true
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                while (true) {
                    // Also what changed in Android's settings meanwhile.
                    val isOld = SystemClock.elapsedRealtime() - trafficAt > TRAFFIC_MS
                    val canAsk = report?.source != NetworkTraffic.Source.ANDROID && RunningAppsLoader.hasUsageAccess(applicationContext)
                    if (isOld || canAsk) loadTraffic()
                    loadSockets()
                    // Like the list of processes: left alone it reads less and less.
                    val idle = SystemClock.elapsedRealtime() - lastTouch
                    delay(REFRESH_MS * RunningAppsActivity.autoRefreshSlowdown(idle))
                }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        lastTouch = SystemClock.elapsedRealtime()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_WINDOW, period.name)
    }

    private fun applyPalette() {
        FirewallUi.applyBars(this, palette, binding.rootLayout, binding.appBarLayout, binding.toolbar)
        binding.cardSummary.setBackgroundColor(palette.cardBg)
        binding.headerDivider.setBackgroundColor(palette.dividerLineColor)
        binding.tvTotal.setTextColor(palette.textPrimary)
        binding.tvConnections.setTextColor(palette.accentColor)
        binding.tvAllowed.setTextColor(palette.accentColor)
        binding.tvBlocked.setTextColor(FirewallUi.blockedColor(palette))
        binding.tvSource.setTextColor(palette.textSecondary)
        binding.pbSummary.progressTintList = ColorStateList.valueOf(palette.accentColor)
        binding.progressBar.indeterminateTintList = ColorStateList.valueOf(palette.accentColor)
    }

    // region Loading

    private suspend fun loadSockets() {
        val context = applicationContext
        val (newApps, newSockets) = withContext(Dispatchers.IO) {
            runCatching { FirewallApps.load(context).byUid }.getOrDefault(apps) to
                runCatching { FirewallEngine.sockets(context) }.getOrNull()
        }
        apps = newApps
        sockets = newSockets
        hasSockets = true
        show()
    }

    private fun loadTraffic() {
        trafficJob?.cancel()
        trafficAt = SystemClock.elapsedRealtime()
        val asked = period
        trafficJob = lifecycleScope.launch {
            val context = applicationContext
            val new = withContext(Dispatchers.IO) { runCatching { NetworkTraffic.load(context, asked.ms) }.getOrNull() }
            if (new == null || asked != period) return@launch
            report = new
            show()
        }
    }

    private fun giveUsageAccess() {
        if (report?.source == NetworkTraffic.Source.ANDROID) return
        lifecycleScope.launch {
            val isGiven = Shell.isAppGrantedRoot() == true && withContext(Dispatchers.IO) {
                Shell.cmd("cmd appops set $packageName GET_USAGE_STATS allow").exec().isSuccess
            }
            if (isGiven) loadTraffic() else runCatching { startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
        }
    }

    // endregion

    // region Showing

    private fun showWindows() {
        FirewallUi.showChips(binding.chips, palette, Window.entries.map { getString(it.label) }, period.ordinal) {
            period = Window.entries[it]
            showWindows()
            loadTraffic()
        }
    }

    private fun showSummary() {
        val allowed = report?.window?.allowedBytes ?: 0
        val blocked = report?.blockedBytes
        val total = allowed + (blocked ?: 0)
        binding.tvTotal.text = getString(R.string.om_net_total, formatBinaryFileSize(total))
        binding.tvAllowed.text = getString(R.string.om_net_allowed, formatBinaryFileSize(allowed))
        binding.tvBlocked.text = getString(R.string.om_net_blocked, blocked?.let { formatBinaryFileSize(it) } ?: "—")
        binding.pbSummary.progress = share(allowed, total)
        binding.pbSummary.progressBackgroundTintList = ColorStateList.valueOf(
            if (blocked != null && blocked > 0) FirewallUi.blockedColor(palette) else palette.dividerLineColor
        )
        val count = sockets?.count { it.isActive }
        binding.tvConnections.isVisible = hasSockets && count != null
        if (count != null) binding.tvConnections.text = getString(R.string.om_net_connections, count)
        val isMeasured = report?.source == NetworkTraffic.Source.COUNTERS
        binding.tvSource.isVisible = isMeasured
        if (isMeasured) {
            val since = DateUtils.formatDateTime(
                this, report!!.window.since,
                DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_ALL
            )
            binding.tvSource.text = getString(R.string.om_net_since, since, getString(R.string.om_net_usage_access))
        }
    }

    private fun show() {
        showSummary()
        // Until both are known the list would jump under the finger.
        val report = report
        if (report == null || !hasSockets) return
        binding.progressBar.isVisible = false
        val items = mutableListOf<Item>()
        val sockets = sockets
        val connections = NetworkStatsAggregator.connections(sockets.orEmpty())
        items += Item.Header(R.string.om_net_section_connections)
        when {
            sockets == null -> items += Item.Hint(R.string.om_net_connections_root)
            connections.isEmpty() -> items += Item.Hint(R.string.om_net_no_connections)
        }
        val most = connections.firstOrNull()?.sockets?.size ?: 0
        connections.take(MAX_APPS).mapTo(items) { own ->
            Item.Row(
                "c${own.uid}", own.uid, label(own.uid), own.sockets.size.toString(),
                getString(R.string.om_net_destinations, own.sockets.distinctBy { it.destination }.size),
                share(own.sockets.size.toLong(), most.toLong())
            )
        }

        items += Item.Header(R.string.om_net_section_traffic)
        val traffic = NetworkStatsAggregator.topTraffic(report.window.traffic, MAX_APPS)
        if (report.source == NetworkTraffic.Source.NONE) items += Item.Hint(R.string.om_net_usage_access, true)
        else if (traffic.isEmpty()) items += Item.Hint(R.string.om_net_no_traffic)
        traffic.mapTo(items) { (uid, bytes) ->
            Item.Row(
                "t$uid", uid, label(uid), formatBinaryFileSize(bytes.total),
                "▲ ${formatBinaryFileSize(bytes.tx)}   ▼ ${formatBinaryFileSize(bytes.rx)}",
                share(bytes.total, traffic.first().second.total)
            )
        }

        val destinations = NetworkStatsAggregator.topDestinations(sockets.orEmpty(), MAX_DESTINATIONS)
        if (destinations.isNotEmpty()) items += Item.Header(R.string.om_net_section_destinations)
        destinations.mapTo(items) {
            Item.Row(
                "d${it.address}", null, it.address, it.count.toString(), it.uids.joinToString(", ") { uid -> label(uid) },
                share(it.count.toLong(), destinations.first().count.toLong())
            )
        }
        adapter.submitList(items)
    }

    private fun share(part: Long, whole: Long): Int = if (whole <= 0) 0 else (part * 1000 / whole).toInt()

    private fun label(uid: Int): String = apps[uid]?.label ?: when (uid) {
        0 -> "root"
        else -> "UID $uid"
    }

    // endregion

    // region Connections

    private fun showConnections(uid: Int) {
        val own = sockets.orEmpty().filter { it.uid == uid && it.isActive }
        val text = own.joinToString("\n\n") {
            "${it.proto.uppercase()} · ${it.destination}\n${it.state} · ${getString(R.string.om_net_local_port, it.localPort)}"
        }
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(label(uid))
            .setMessage(
                text.ifEmpty { getString(if (sockets == null) R.string.om_net_connections_root else R.string.om_net_no_connections) }
            )
            .setPositiveButton(R.string.close, null)
        if (own.isNotEmpty()) {
            if (uid != selfUid) dialog.setNegativeButton(R.string.om_net_close_app) { _, _ -> kill(listOf(uid)) }
            dialog.setNeutralButton(R.string.copy) { _, _ -> clipboardManager.copyText(text, this) }
        }
        dialog.create().bindToLifecycle(this).show()
    }

    private fun showDestination(row: Item.Row) {
        MaterialAlertDialogBuilder(this)
            .setTitle(row.title)
            .setMessage(row.subtitle)
            .setPositiveButton(R.string.close, null)
            .setNeutralButton(R.string.copy) { _, _ -> clipboardManager.copyText(row.title, this) }
            .create().bindToLifecycle(this).show()
    }

    private fun confirmCloseAll() {
        // The parts of Android and this app keep theirs.
        val own = sockets.orEmpty().filter { it.isActive && it.uid != selfUid && !FirewallState.isEssential(it.uid) }
        if (own.isEmpty()) {
            toast(getString(if (sockets == null) R.string.om_net_connections_root else R.string.om_fw_kill_none))
            return
        }
        val uids = own.map { it.uid }.distinct()
        lifecycleScope.launch {
            val state = withContext(Dispatchers.IO) { FirewallEngine.state(applicationContext) }
            val blocked = uids.filter { uid -> NetworkKind.entries.any { !state.isAllowed(uid, it, selfUid) } }
            val dialog = MaterialAlertDialogBuilder(this@NetworkStatsActivity)
                .setTitle(R.string.om_net_close_all)
                .setMessage(getString(R.string.om_net_close_all_message, own.size, uids.size))
                .setPositiveButton(R.string.om_net_close_all) { _, _ -> kill(uids) }
                .setNegativeButton(android.R.string.cancel, null)
            if (blocked.isNotEmpty()) dialog.setNeutralButton(R.string.om_net_close_blocked) { _, _ -> kill(blocked) }
            dialog.create().bindToLifecycle(this@NetworkStatsActivity).show()
        }
    }

    private fun kill(uids: List<Int>) {
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { FirewallEngine.kill(applicationContext, uids) }
            toast(
                when {
                    !result.isDone -> getString(R.string.om_fw_kill_failed)
                    result.killed == 0 -> getString(R.string.om_fw_kill_none)
                    else -> getString(R.string.om_fw_kill_done, result.killed)
                }
            )
            loadSockets()
        }
    }

    // endregion

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        menuInflater.inflate(R.menu.menu_network_stats, menu)
        FirewallUi.tintMenu(menu, palette)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.itemId) {
            R.id.action_refresh -> {
                FirewallEngine.retryRoot()
                loadTraffic()
                lifecycleScope.launch { loadSockets() }
            }
            R.id.action_close_all -> confirmCloseAll()
            else -> return super.onOptionsItemSelected(item)
        }
        return true
    }

    private inner class ItemAdapter : ListAdapter<Item, RecyclerView.ViewHolder>(DIFF) {
        override fun getItemViewType(position: Int): Int = when (getItem(position)) {
            is Item.Header -> 0
            is Item.Hint -> 1
            is Item.Row -> 2
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
            if (viewType == 2) {
                val item = ItemNetworkRowBinding.inflate(LayoutInflater.from(parent.context), parent, false)
                item.tvTitle.setTextColor(palette.textPrimary)
                item.tvValue.setTextColor(palette.accentColor)
                item.tvSubtitle.setTextColor(palette.textSecondary)
                item.pbShare.progressTintList = ColorStateList.valueOf(palette.accentColor)
                item.pbShare.progressBackgroundTintList = ColorStateList.valueOf(palette.dividerLineColor)
                return RowHolder(item)
            }
            val isHeader = viewType == 0
            return TextHolder(TextView(parent.context).apply {
                textSize = 13f
                setTextColor(if (isHeader) palette.accentColor else palette.textSecondary)
                typeface = if (isHeader) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                val side = FirewallUi.dp(context, 16)
                setPadding(side, FirewallUi.dp(context, if (isHeader) 14 else 6), side, FirewallUi.dp(context, if (isHeader) 4 else 10))
                layoutParams = RecyclerView.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            })
        }

        override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
            when (val item = getItem(position)) {
                is Item.Header -> (holder as TextHolder).view.setText(item.title)
                is Item.Hint -> (holder as TextHolder).view.apply {
                    setText(item.text)
                    if (item.isUsageAccess) setOnClickListener { giveUsageAccess() } else setOnClickListener(null)
                    isClickable = item.isUsageAccess
                }
                is Item.Row -> showRow(holder as RowHolder, item)
            }
        }

        override fun onViewRecycled(holder: RecyclerView.ViewHolder) {
            (holder as? RowHolder)?.iconJob?.cancel()
        }
    }

    private fun showRow(holder: RowHolder, row: Item.Row) {
        val item = holder.item
        holder.iconJob?.cancel()
        if (row.uid != null) {
            holder.iconJob = FirewallUi.showIcon(lifecycleScope, item.ivIcon, apps[row.uid])
        } else {
            item.ivIcon.tag = null
            item.ivIcon.setImageResource(R.drawable.ic_net_remote_24dp)
            item.ivIcon.imageTintList = ColorStateList.valueOf(palette.textSecondary)
        }
        item.tvTitle.text = row.title
        item.tvValue.text = row.value
        item.tvSubtitle.text = row.subtitle
        item.pbShare.progress = row.share
        item.root.setOnClickListener { if (row.uid != null) showConnections(row.uid) else showDestination(row) }
    }

    private class TextHolder(val view: TextView) : RecyclerView.ViewHolder(view)

    private class RowHolder(val item: ItemNetworkRowBinding) : RecyclerView.ViewHolder(item.root) {
        var iconJob: Job? = null
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

    companion object {
        private const val STATE_WINDOW = "window"
        private const val REFRESH_MS = 4000L
        private const val TRAFFIC_MS = 60_000L
        private const val MAX_APPS = 40
        private const val MAX_DESTINATIONS = 20

        private val DIFF = object : DiffUtil.ItemCallback<Item>() {
            override fun areItemsTheSame(oldItem: Item, newItem: Item) =
                if (oldItem is Item.Row && newItem is Item.Row) oldItem.key == newItem.key else oldItem == newItem

            override fun areContentsTheSame(oldItem: Item, newItem: Item) = oldItem == newItem

            override fun getChangePayload(oldItem: Item, newItem: Item): Any = Unit
        }
    }
}
