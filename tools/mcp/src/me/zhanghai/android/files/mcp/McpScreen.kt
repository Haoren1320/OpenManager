/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.mcp

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.PersistableBundle
import android.text.InputFilter
import android.view.Gravity
import android.view.ViewGroup
import android.view.ViewTreeObserver
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.lifecycle.Observer
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import me.zhanghai.android.files.extensions.OmPluginService
import me.zhanghai.android.files.extensions.PluginScreen
import me.zhanghai.android.files.theme.custom.OpenManagerPalette
import java.text.DateFormat
import java.util.Date
import java.util.UUID

/** Turning the server on, who can connect to it and with what permission, and what they did. */
class McpScreen : PluginScreen {
    private lateinit var host: PluginScreen.Host
    private lateinit var activity: Activity
    private lateinit var store: McpStore
    private var shown = 0
    /** Back here, or after a question: with what they have done meanwhile. */
    private val focus = ViewTreeObserver.OnWindowFocusChangeListener { hasFocus -> if (hasFocus && shown != store.changes) show() }
    private val observer = Observer<OmPluginService.Status> { show() }

    override fun open(host: PluginScreen.Host) {
        this.host = host
        activity = host.activity()
        store = McpStore.get(activity)
        OmPluginService.status.observeForever(observer)
        activity.window.decorView.viewTreeObserver.addOnWindowFocusChangeListener(focus)
    }

    override fun close() {
        OmPluginService.status.removeObserver(observer)
        activity.window.decorView.viewTreeObserver.removeOnWindowFocusChangeListener(focus)
    }

    private fun show() {
        val status = OmPluginService.status.value!!
        host.clear()
        val isRunning = McpStore.isRunning()
        when {
            isRunning -> host.card(PluginScreen.GOOD, Texts.ON.get(), McpService.address(activity) + "\n" + (if (store.isOnNetwork) Texts.ON_NETWORK else Texts.ON_USB).get())
            status.pluginId == McpStore.PLUGIN_ID -> host.busy(Texts.STARTING.get())
            else -> host.card(if (status.error != null) PluginScreen.BAD else PluginScreen.PLAIN, Texts.OFF.get(), status.error ?: Texts.ABOUT.get())
        }
        host.buttons(
            arrayOf((if (isRunning) Texts.TURN_OFF else Texts.TURN_ON).get(), (if (store.isOnNetwork) Texts.USE_USB else Texts.USE_NETWORK).get()),
            arrayOf(Runnable { if (isRunning) OmPluginService.stop(activity) else turnOn() }, Runnable { changeNetwork(isRunning) })
        )

        host.heading(Texts.PROGRAMS.get())
        if (store.clients.isEmpty()) host.card(PluginScreen.PLAIN, "", Texts.NO_PROGRAMS.get())
        for (client in store.clients) {
            host.card(PluginScreen.PLAIN, client.name, describe(client))
            host.buttons(arrayOf(Texts.PERMISSIONS.get(), Texts.REMOVE.get()), arrayOf(Runnable { edit(client) }, Runnable { remove(client) }))
        }
        host.buttons(arrayOf(Texts.ADD.get()), arrayOf(Runnable { edit(null) }))

        val log = store.log(30)
        shown = store.changes
        if (!isRunning && log.isEmpty()) return
        host.heading(Texts.DONE.get())
        if (log.isEmpty()) {
            host.card(PluginScreen.PLAIN, "", Texts.NOTHING_DONE.get())
            host.buttons(arrayOf(Texts.REFRESH.get()), arrayOf(Runnable { show() }))
            return
        }
        val format = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM)
        host.table(*log.flatMap { e ->
            val end = when (e.outcome) {
                McpProtocol.Outcome.DONE -> ""
                McpProtocol.Outcome.FAILED -> " · " + Texts.FAILED.get()
                McpProtocol.Outcome.REFUSED -> " · " + Texts.REFUSED.get()
            }
            listOf("${format.format(Date(e.time))} · ${e.client}$end", (e.tool + " " + McpService.readable(e.summary).take(300)).trim())
        }.toTypedArray())
        host.buttons(arrayOf(Texts.REFRESH.get(), Texts.CLEAR.get()), arrayOf(Runnable { show() }, Runnable {
            store.clearLog()
            show()
        }))
    }

    private fun turnOn() {
        // Without them nothing could be asked with the screen of another app in front.
        if (Build.VERSION.SDK_INT >= 33 && activity.checkSelfPermission(NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) activity.requestPermissions(arrayOf(NOTIFICATIONS), 1)
        OmPluginService.start(activity, McpStore.PLUGIN_ID)
        if (store.clients.isEmpty()) edit(null)
    }

    private fun changeNetwork(isRunning: Boolean) {
        fun change() {
            store.setOnNetwork(!store.isOnNetwork)
            if (isRunning) {
                OmPluginService.stop(activity)
                // Once the port is free.
                activity.window.decorView.postDelayed({ if (!activity.isFinishing) OmPluginService.start(activity, McpStore.PLUGIN_ID) }, 700)
            } else show()
        }
        if (store.isOnNetwork) change() else MaterialAlertDialogBuilder(activity).setTitle(Texts.USE_NETWORK.get()).setMessage(Texts.NETWORK_WARNING.get())
            .setPositiveButton(android.R.string.ok) { _, _ -> change() }.setNegativeButton(android.R.string.cancel, null).show()
    }

    private fun describe(client: McpClient): String {
        val lines = ArrayList<String>()
        for (access in listOf(McpAccess.CHANGE, McpAccess.READ)) {
            val groups = McpGroup.entries.filter { client.access[it] == access }
            if (groups.isNotEmpty()) lines += Texts.of(access).get() + ": " + groups.joinToString(", ") { Texts.of(it).get() }
        }
        if (lines.isEmpty()) lines += Texts.NOTHING.get()
        if (client.canUseRoot) lines += Texts.WITH_ROOT.get()
        if (!client.asksDestructive) lines += Texts.WITHOUT_ASKING.get()
        return lines.joinToString("\n")
    }

    /** Of what can be touched. */
    private val accent: Int get() = OpenManagerPalette.from(activity).accentColor

    private fun dp(value: Int) = (value * activity.resources.displayMetrics.density).toInt()

    /** A new one when [client] is null. */
    private fun edit(client: McpClient?) {
        val access = McpGroup.entries.associateWithTo(LinkedHashMap()) { group ->
            client?.access?.get(group) ?: if (group in OFF_AT_FIRST) McpAccess.NONE else McpAccess.READ
        }
        val name = EditText(activity).apply {
            hint = Texts.NAME.get()
            setSingleLine()
            filters = arrayOf(InputFilter.LengthFilter(40))
            setText(client?.name ?: "Claude Code")
        }
        val root = CheckBox(activity).apply {
            text = Texts.ROOT.get()
            isChecked = client?.canUseRoot == true
        }
        val asks = CheckBox(activity).apply {
            text = Texts.ASKS.get()
            isChecked = client?.asksDestructive != false
        }
        val form = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(8), dp(24), 0)
            addView(name)
            addView(TextView(activity).apply {
                text = Texts.TOUCH_TO_CHANGE.get()
                setPadding(0, dp(8), 0, dp(4))
            })
            for (group in McpGroup.entries) {
                // Of what does not change anything it is only yes or no.
                val steps = if (group in ONLY_READ) listOf(McpAccess.NONE, McpAccess.READ) else if (group == McpGroup.TERMINAL) listOf(McpAccess.NONE, McpAccess.CHANGE) else McpAccess.entries
                val value = TextView(activity).apply {
                    text = Texts.of(access.getValue(group)).get()
                    setTextColor(accent)
                }
                addView(LinearLayout(activity).apply {
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, dp(10), 0, dp(10))
                    addView(LinearLayout(activity).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(TextView(activity).apply {
                            text = Texts.of(group).get()
                            textSize = 15f
                        })
                        addView(TextView(activity).apply {
                            text = Texts.detailOf(group).get()
                            textSize = 12f
                            alpha = .7f
                        })
                    }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                    addView(value, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(12) })
                    setOnClickListener {
                        access[group] = steps[(steps.indexOf(access.getValue(group)) + 1) % steps.size]
                        value.text = Texts.of(access.getValue(group)).get()
                    }
                })
            }
            addView(root)
            addView(asks)
        }
        MaterialAlertDialogBuilder(activity).setTitle((if (client == null) Texts.ADD else Texts.PERMISSIONS).get())
            .setView(ScrollView(activity).apply { addView(form) })
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val key = if (client == null) McpClient.newKey() else null
                store.put(
                    McpClient(
                        client?.id ?: UUID.randomUUID().toString(), name.text.toString().trim().ifEmpty { "Claude Code" }, key?.let { McpClient.hash(it) } ?: client!!.keyHash,
                        access, root.isChecked, asks.isChecked
                    )
                )
                show()
                if (key != null) showKey(key)
            }.show()
    }

    /** The only time it is seen: the phone does not keep it. */
    private fun showKey(key: String) {
        val url = McpService.address(activity)
        val name = "openmanager-" + McpService.device
        val header = "\"Authorization\": \"Bearer $key\""
        val ways = arrayOf(
            "Claude Code" to "claude mcp add --transport http $name $url --header \"Authorization: Bearer $key\"",
            "OpenCode" to "\"mcp\": {\n  \"$name\": {\n    \"type\": \"remote\",\n    \"url\": \"$url\",\n    \"headers\": { $header }\n  }\n}",
            "mcpServers (JSON)" to "\"mcpServers\": {\n  \"$name\": {\n    \"type\": \"http\",\n    \"url\": \"$url\",\n    \"headers\": { $header }\n  }\n}",
            Texts.ONLY_KEY.get() to key
        )
        val message = TextView(activity).apply {
            text = Texts.KEY_ONCE.get() + if (store.isOnNetwork) "" else "\n\n" + Texts.USB_HOW.get("adb forward tcp:${McpService.PORT} tcp:${McpService.PORT}")
            setTextIsSelectable(true)
            setPadding(dp(24), dp(8), dp(24), dp(4))
        }
        val form = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            addView(message)
        }
        for ((label, text) in ways) {
            form.addView(TextView(activity).apply {
                this.text = Texts.COPY_FOR.get(label)
                textSize = 15f
                setTextColor(accent)
                setPadding(dp(24), dp(12), dp(24), dp(12))
                setOnClickListener { copy(text) }
            })
        }
        MaterialAlertDialogBuilder(activity).setTitle(Texts.CONNECT.get()).setView(ScrollView(activity).apply { addView(form) })
            .setCancelable(false).setPositiveButton(android.R.string.ok, null).show()
    }

    private fun copy(text: String) {
        val clip = ClipData.newPlainText("MCP", text)
        // Android does not show it on the screen.
        if (Build.VERSION.SDK_INT >= 33) clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        (activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
        host.toast(Texts.COPIED.get())
    }

    private fun remove(client: McpClient) {
        MaterialAlertDialogBuilder(activity).setTitle(client.name).setMessage(Texts.REMOVE_ASK.get())
            .setPositiveButton(Texts.REMOVE.get()) { _, _ ->
                store.remove(client.id)
                show()
            }.setNegativeButton(android.R.string.cancel, null).show()
    }

    companion object {
        private const val NOTIFICATIONS = "android.permission.POST_NOTIFICATIONS"
        private val ONLY_READ = setOf(McpGroup.KERNEL, McpGroup.MEMORY)
        /** The memory of an app has what the person writes in it, also their passwords. */
        private val OFF_AT_FIRST = setOf(McpGroup.TERMINAL, McpGroup.MEMORY)
    }
}
