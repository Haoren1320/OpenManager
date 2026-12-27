/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.settingsdb

import android.content.Context
import android.net.Uri
import com.topjohnwu.superuser.Shell
import me.zhanghai.android.files.appmanager.PrivilegedCommand
import me.zhanghai.android.files.provider.root.ShizukuShell
import org.json.JSONObject

/**
 * Android's settings tables. With root or Shizuku they are read whole and can be changed, by
 * Android's own `settings` command; without them only what Android lets any app read is there.
 * Everything here blocks: call it off the main thread.
 */
class SettingsDatabase(private val context: Context) {

    class Row(val namespace: String, val name: String, val value: String?)

    /** What a setting was before the first change made here; [value] is null if it did not exist. */
    class Original(val value: String?)

    private val originals = context.getSharedPreferences("om_settings_database", Context.MODE_PRIVATE)

    val canWrite: Boolean get() = PrivilegedCommand.available() != PrivilegedCommand.Via.NONE

    fun list(namespace: String): List<Row> {
        val readable = query(namespace)
        val output = if (canWrite) run(SettingsList.listCommand(namespace)) else null
        val values = if (output != null && output.isSuccess && output.out.isNotBlank()) {
            SettingsList.parse(output.out, readable)
        } else {
            readable
        }
        return values.map { Row(namespace, it.key, it.value) }
    }

    /** The settings changed here, with the value they have now. */
    fun listChanged(): List<Row> {
        val changed = originals.all.keys.mapNotNull { key ->
            key.split('/', limit = 2).takeIf { it.size == 2 && it[0] in SettingsList.NAMESPACES }
        }.groupBy({ it[0] }, { it[1] })
        return changed.flatMap { (namespace, names) ->
            val values = list(namespace).associate { it.name to it.value }
            names.sorted().map { Row(namespace, it, values[it]) }
        }
    }

    fun original(namespace: String, name: String): Original? =
        originals.getString("$namespace/$name", null)?.let { json ->
            runCatching { JSONObject(json) }.getOrNull()?.let { Original(if (it.has("value")) it.getString("value") else null) }
        }

    /** Changes a setting, or deletes it when [value] is null. Returns the error, or null if it is done. */
    fun write(namespace: String, name: String, value: String?): String? {
        val before = read(namespace, name) ?: return "settings get: no answer"
        val result = run(
            if (value == null) SettingsList.deleteCommand(namespace, name)
            else SettingsList.putCommand(namespace, name, value)
        )
        if (!result.isSuccess) return result.message()
        // Android may refuse a value without saying so: what counts is what is there afterwards.
        val after = read(namespace, name)
        if (after?.value != value) return result.message()
        val key = "$namespace/$name"
        val original = original(namespace, name)
        when {
            original == null -> if (before.value != value) {
                originals.edit().putString(key, JSONObject().put("value", before.value).toString()).commit()
            }
            // Back to how it was: nothing to restore any more.
            original.value == value -> originals.edit().remove(key).commit()
        }
        return null
    }

    /** Null when it could not be read, which is not the same as a setting that does not exist. */
    private fun read(namespace: String, name: String): Original? {
        val result = run(SettingsList.getCommand(namespace, name))
        if (!result.isSuccess) return null
        val value = result.out.removeSuffix("\n")
        if (value != "null") return Original(value)
        // The command prints "null" for a missing setting and for that very text.
        val listed = SettingsList.parse(run(SettingsList.listCommand(namespace)).out)
        return Original(if (name in listed) value else null)
    }

    /** What any app can read. Newer versions of Android leave out the settings that are not public. */
    private fun query(namespace: String): Map<String, String?> {
        val values = sortedMapOf<String, String?>()
        runCatching {
            context.contentResolver.query(
                Uri.parse("content://settings/$namespace"), arrayOf("name", "value"), null, null, null
            )?.use { cursor ->
                while (cursor.moveToNext()) values[cursor.getString(0) ?: continue] = cursor.getString(1)
            }
        }
        return values
    }

    private class Output(val isSuccess: Boolean, val out: String, val error: String) {
        fun message(): String = (error.ifBlank { out }).trim().lineSequence().firstOrNull { it.isNotBlank() }.orEmpty()
    }

    private fun run(command: String): Output = when (PrivilegedCommand.available()) {
        PrivilegedCommand.Via.ROOT -> Shell.cmd(command).to(ArrayList(), ArrayList()).exec().let {
            Output(it.isSuccess, it.out.joinToString("\n"), it.err.joinToString("\n"))
        }
        PrivilegedCommand.Via.SHIZUKU -> ShizukuShell.exec(command).let { Output(it.isSuccess, it.out, it.err) }
        PrivilegedCommand.Via.NONE -> Output(false, "", "")
    }
}
