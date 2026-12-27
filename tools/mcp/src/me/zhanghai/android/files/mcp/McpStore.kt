/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.mcp

import android.content.Context
import android.util.AtomicFile
import me.zhanghai.android.files.extensions.OmPluginService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** What is kept between one time and the next: who can connect, and what they did. */
class McpStore private constructor(context: Context) {
    // Not in the backups of the phone: a key is of this phone only.
    private val file = AtomicFile(File(context.noBackupFilesDir, "om_mcp.json"))
    private val logFile = File(context.noBackupFilesDir, "om_mcp_log.jsonl")

    class Entry(val time: Long, val client: String, val tool: String, val summary: String, val outcome: McpProtocol.Outcome)

    @Volatile
    var clients: List<McpClient> = emptyList()
        private set
    /** Also from the rest of the network, and not only from the phone and by USB. */
    @Volatile
    var isOnNetwork = false
        private set

    init {
        runCatching {
            val json = JSONObject(String(file.readFully()))
            isOnNetwork = json.optBoolean("network")
            clients = json.getJSONArray("clients").let { list -> (0 until list.length()).map { read(list.getJSONObject(it)) } }
        }
    }

    private fun read(json: JSONObject): McpClient {
        val access = json.getJSONObject("access")
        return McpClient(
            json.getString("id"), json.getString("name"), json.getString("key"),
            McpGroup.entries.associateWith { group -> McpAccess.entries.firstOrNull { it.name == access.optString(group.name) } ?: McpAccess.NONE },
            json.getBoolean("root"), json.getBoolean("asks")
        )
    }

    @Synchronized
    private fun save() {
        val list = JSONArray()
        for (c in clients) {
            val access = JSONObject()
            for ((group, value) in c.access) access.put(group.name, value.name)
            list.put(JSONObject().put("id", c.id).put("name", c.name).put("key", c.keyHash).put("access", access).put("root", c.canUseRoot).put("asks", c.asksDestructive))
        }
        val stream = file.startWrite()
        try {
            stream.write(JSONObject().put("network", isOnNetwork).put("clients", list).toString().toByteArray())
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
    }

    @Synchronized
    fun put(client: McpClient) {
        clients = if (clients.any { it.id == client.id }) clients.map { if (it.id == client.id) client else it } else clients + client
        save()
    }

    @Synchronized
    fun remove(id: String) {
        clients = clients.filterNot { it.id == id }
        save()
    }

    @Synchronized
    fun setOnNetwork(value: Boolean) {
        isOnNetwork = value
        save()
    }

    /** How many times the list of what was done has changed. */
    @Volatile
    var changes = 0
        private set

    @Synchronized
    fun add(entry: Entry) {
        changes++
        runCatching {
            if (logFile.length() > MAX_LOG) {
                val lines = logFile.readLines()
                logFile.writeText(lines.drop(lines.size / 2).joinToString("") { it + "\n" })
            }
            logFile.appendText(
                JSONObject().put("time", entry.time).put("client", entry.client).put("tool", entry.tool).put("summary", entry.summary.take(2000)).put("outcome", entry.outcome.name).toString() + "\n"
            )
        }
    }

    /** The latest first. */
    @Synchronized
    fun log(limit: Int): List<Entry> = runCatching {
        logFile.readLines().takeLast(limit).asReversed().mapNotNull { line ->
            runCatching {
                val json = JSONObject(line)
                Entry(json.getLong("time"), json.getString("client"), json.getString("tool"), json.getString("summary"), McpProtocol.Outcome.valueOf(json.getString("outcome")))
            }.getOrNull()
        }
    }.getOrDefault(emptyList())

    @Synchronized
    fun clearLog() {
        changes++
        logFile.delete()
    }

    companion object {
        private const val MAX_LOG = 512 * 1024L
        const val PLUGIN_ID = "org.openmanager.mcp"

        private var instance: McpStore? = null

        @Synchronized
        fun get(context: Context): McpStore = instance ?: McpStore(context.applicationContext).also { instance = it }

        fun isRunning(): Boolean = OmPluginService.status.value?.let { it.pluginId == PLUGIN_ID && it.isRunning } == true
    }
}
