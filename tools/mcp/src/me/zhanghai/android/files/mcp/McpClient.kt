/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.mcp

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * A program that can connect, with a key of its own: the phone only keeps what recognizes it, and
 * taking the key away from one leaves the others as they were.
 */
class McpClient(
    val id: String,
    val name: String,
    val keyHash: String,
    val access: Map<McpGroup, McpAccess>,
    val canUseRoot: Boolean,
    /** Whether what cannot be undone is asked on the phone each time. */
    val asksDestructive: Boolean = true
) {
    fun allows(tool: McpTool): Boolean =
        (access[tool.group] ?: McpAccess.NONE) >= tool.access && (canUseRoot || !tool.needsRoot)

    companion object {
        private const val PREFIX = "om_"

        /** 256 bits: nobody guesses it by trying. */
        fun newKey(): String = PREFIX + hex(ByteArray(32).also { SecureRandom().nextBytes(it) })

        fun hash(key: String): String = hex(MessageDigest.getInstance("SHA-256").digest(key.toByteArray()))

        /** The one that [authorization] (the header of the request) belongs to. */
        fun find(clients: List<McpClient>, authorization: String?): McpClient? {
            val key = authorization?.takeIf { it.startsWith("Bearer ", true) }?.substring(7)?.trim() ?: return null
            val hash = hash(key).toByteArray()
            return clients.firstOrNull { MessageDigest.isEqual(it.keyHash.toByteArray(), hash) }
        }

        private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
    }
}
