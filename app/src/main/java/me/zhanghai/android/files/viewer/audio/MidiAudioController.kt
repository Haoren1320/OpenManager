/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.viewer.audio

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.MediaPlayer
import android.os.Build
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.media3.common.Player
import java.io.File
import kotlin.random.Random

/**
 * Native MIDI playback engine backed by Android's built-in [MediaPlayer] (Sonivox EAS synthesizer),
 * because Media3 ExoPlayer does not ship a MIDI synthesizer and fails/skips `.mid`/`.midi` tracks.
 */
internal class MidiAudioController(
    context: Context,
    private val onStateChanged: () -> Unit,
    private val onError: (String) -> Unit
) {
    private val appContext = context.applicationContext
    private val audioManager = appContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager
    private val audioAttributes = AudioAttributes.Builder()
        .setUsage(AudioAttributes.USAGE_MEDIA)
        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
        .build()

    private var player: MediaPlayer? = null
    private var prepared = false
    private var ended = false
    private var files: List<File> = emptyList()
    private var order: List<Int> = emptyList()
    private var orderPos: Int = 0
    private var noisyRegistered = false
    private var focusRequest: AudioFocusRequest? = null

    var repeatMode: Int = Player.REPEAT_MODE_OFF
        set(value) {
            field = value
            onStateChanged()
        }

    var shuffleModeEnabled: Boolean = false
        set(value) {
            if (field == value) return
            field = value
            rebuildOrder(keepCurrent = true)
            onStateChanged()
        }

    var playbackSpeed: Float = 1.0f
        private set

    val itemCount: Int
        get() = files.size

    val currentIndex: Int
        get() = order.getOrNull(orderPos) ?: 0

    val currentFile: File?
        get() = files.getOrNull(currentIndex)

    val isPlaying: Boolean
        get() = prepared && runCatching { player?.isPlaying == true }.getOrDefault(false)

    val duration: Long
        get() = if (prepared) runCatching { player?.duration?.toLong() ?: 0L }.getOrDefault(0L).coerceAtLeast(0L) else 0L

    val currentPosition: Long
        get() = if (prepared) runCatching { player?.currentPosition?.toLong() ?: 0L }.getOrDefault(0L).coerceAtLeast(0L) else 0L

    private val noisyReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == AudioManager.ACTION_AUDIO_BECOMING_NOISY) {
                pause()
            }
        }
    }

    private val focusListener = AudioManager.OnAudioFocusChangeListener { change ->
        when (change) {
            AudioManager.AUDIOFOCUS_LOSS,
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> pause()
            AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> runCatching { player?.setVolume(0.25f, 0.25f) }
            AudioManager.AUDIOFOCUS_GAIN -> runCatching { player?.setVolume(1.0f, 1.0f) }
        }
    }

    fun setItems(items: List<File>, startIndex: Int) {
        files = items
        order = items.indices.toList()
        orderPos = startIndex.coerceIn(0, (items.size - 1).coerceAtLeast(0))
        if (shuffleModeEnabled) rebuildOrder(keepCurrent = true)
        loadCurrent(autoPlay = true)
    }

    fun play() {
        if (!prepared) {
            loadCurrent(autoPlay = true)
            return
        }
        val mp = player ?: return
        if (ended) {
            runCatching { mp.seekTo(0) }
            ended = false
        }
        requestFocus()
        registerNoisy()
        runCatching {
            mp.start()
            applySpeed(mp, playbackSpeed)
        }.onFailure { err ->
            Log.w(TAG, "MIDI start failed", err)
            onError(err.message ?: "MIDI playback error")
        }
        onStateChanged()
    }

    fun pause() {
        if (prepared) {
            runCatching { if (player?.isPlaying == true) player?.pause() }
        }
        unregisterNoisy()
        onStateChanged()
    }

    fun stop() {
        releasePlayer()
        unregisterNoisy()
        abandonFocus()
        onStateChanged()
    }

    fun seekTo(positionMs: Long) {
        if (!prepared) return
        val clamped = positionMs.coerceIn(0L, duration.coerceAtLeast(0L)).toInt()
        ended = false
        runCatching { player?.seekTo(clamped) }
        onStateChanged()
    }

    fun seekToNext() {
        if (order.isEmpty()) return
        val nextPos = when {
            orderPos + 1 < order.size -> orderPos + 1
            repeatMode == Player.REPEAT_MODE_ALL -> 0
            else -> return
        }
        orderPos = nextPos
        loadCurrent(autoPlay = true)
    }

    fun seekToPrevious() {
        if (order.isEmpty()) return
        if (currentPosition > 3_000L) {
            seekTo(0)
            return
        }
        val prevPos = when {
            orderPos > 0 -> orderPos - 1
            repeatMode == Player.REPEAT_MODE_ALL -> order.lastIndex
            else -> {
                seekTo(0)
                return
            }
        }
        orderPos = prevPos
        loadCurrent(autoPlay = true)
    }

    fun setPlaybackSpeed(speed: Float) {
        playbackSpeed = speed
        player?.let { if (prepared) applySpeed(it, speed) }
        onStateChanged()
    }

    fun release() {
        releasePlayer()
        unregisterNoisy()
        abandonFocus()
    }

    private fun loadCurrent(autoPlay: Boolean) {
        releasePlayer()
        val file = currentFile ?: return
        ended = false
        val mp = MediaPlayer()
        player = mp
        try {
            mp.setAudioAttributes(audioAttributes)
            mp.setDataSource(file.absolutePath)
            mp.setOnPreparedListener { ready ->
                if (player !== ready) return@setOnPreparedListener
                prepared = true
                if (autoPlay) {
                    requestFocus()
                    registerNoisy()
                    runCatching {
                        ready.start()
                        applySpeed(ready, playbackSpeed)
                    }
                }
                onStateChanged()
            }
            mp.setOnCompletionListener { done ->
                if (player !== done) return@setOnCompletionListener
                when {
                    repeatMode == Player.REPEAT_MODE_ONE -> {
                        runCatching {
                            done.seekTo(0)
                            done.start()
                        }
                        onStateChanged()
                    }
                    orderPos + 1 < order.size -> {
                        orderPos += 1
                        loadCurrent(autoPlay = true)
                    }
                    repeatMode == Player.REPEAT_MODE_ALL && order.isNotEmpty() -> {
                        orderPos = 0
                        loadCurrent(autoPlay = true)
                    }
                    else -> {
                        ended = true
                        unregisterNoisy()
                        onStateChanged()
                    }
                }
            }
            mp.setOnErrorListener { failed, what, extra ->
                if (player !== failed) return@setOnErrorListener true
                Log.w(TAG, "MIDI playback error what=$what extra=$extra file=${file.name}")
                prepared = false
                unregisterNoisy()
                onError("MIDI error ($what/$extra)")
                onStateChanged()
                true
            }
            mp.prepareAsync()
            onStateChanged()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to open MIDI ${file.name}", e)
            releasePlayer()
            onError(e.message ?: "Cannot play MIDI")
            onStateChanged()
        }
    }

    private fun applySpeed(mp: MediaPlayer, speed: Float) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && speed != 1.0f) {
            // Some MIDI synthesizers ignore or throw on non-1x speed; keep playback alive if unsupported.
            runCatching {
                val params = mp.playbackParams
                params.speed = speed
                mp.playbackParams = params
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            runCatching {
                val params = mp.playbackParams
                if (params.speed != 1.0f) {
                    params.speed = 1.0f
                    mp.playbackParams = params
                }
            }
        }
    }

    private fun rebuildOrder(keepCurrent: Boolean) {
        if (files.isEmpty()) {
            order = emptyList()
            orderPos = 0
            return
        }
        val current = currentIndex
        order = if (shuffleModeEnabled) {
            val rest = files.indices.filter { it != current }.shuffled(Random.Default)
            if (keepCurrent) listOf(current) + rest else files.indices.shuffled(Random.Default)
        } else {
            files.indices.toList()
        }
        orderPos = order.indexOf(current).coerceAtLeast(0)
    }

    private fun releasePlayer() {
        prepared = false
        ended = false
        player?.let { mp ->
            runCatching { mp.setOnPreparedListener(null) }
            runCatching { mp.setOnCompletionListener(null) }
            runCatching { mp.setOnErrorListener(null) }
            runCatching { mp.reset() }
            runCatching { mp.release() }
        }
        player = null
    }

    private fun requestFocus() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                .setAudioAttributes(audioAttributes)
                .setOnAudioFocusChangeListener(focusListener)
                .build()
            focusRequest = req
            audioManager.requestAudioFocus(req)
        } else {
            @Suppress("DEPRECATION")
            audioManager.requestAudioFocus(
                focusListener,
                AudioManager.STREAM_MUSIC,
                AudioManager.AUDIOFOCUS_GAIN
            )
        }
    }

    private fun abandonFocus() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            focusRequest?.let { audioManager.abandonAudioFocusRequest(it) }
            focusRequest = null
        } else {
            @Suppress("DEPRECATION")
            audioManager.abandonAudioFocus(focusListener)
        }
    }

    private fun registerNoisy() {
        if (noisyRegistered) return
        ContextCompat.registerReceiver(
            appContext,
            noisyReceiver,
            IntentFilter(AudioManager.ACTION_AUDIO_BECOMING_NOISY),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        noisyRegistered = true
    }

    private fun unregisterNoisy() {
        if (!noisyRegistered) return
        runCatching { appContext.unregisterReceiver(noisyReceiver) }
        noisyRegistered = false
    }

    companion object {
        private const val TAG = "OMMidi"
    }
}
