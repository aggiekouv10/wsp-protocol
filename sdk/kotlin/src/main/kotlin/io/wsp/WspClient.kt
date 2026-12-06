package io.wsp

import java.io.Closeable
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Locale

/**
 * Idiomatic Kotlin SDK for {@code wsp/1} and {@code WSP-TP} on JVM 22+ (Panama FFM)
 * and Android-compatible APIs — Universal C-ABI v1.3 (`32` exports, `0x00010003`, `caps = 0x3F`).
 *
 * Wraps [WspNative], [WspQuicClient], live `WSP-TP` UDP ([WspTpServer], [WspTpClient]),
 * and Hyper-Frontier v1.3 (`LzRansSuperCodec`, `PrivacyShaper`, `AiTokenFrame`,
 * `PqDoubleRatchet`) with Kotlin data classes, default parameters, and [Closeable]
 * (`use { ... }`) resource management.
 */

enum class WspMsgType(val code: Byte) {
    AUTH(WspNative.MSG_AUTH),
    AUTH_OK(WspNative.MSG_AUTH_OK),
    SUBSCRIBE(WspNative.MSG_SUBSCRIBE),
    SNAPSHOT(WspNative.MSG_SNAPSHOT),
    PATCH(WspNative.MSG_PATCH),
    RESET(WspNative.MSG_RESET),
    UNSUBSCRIBE(WspNative.MSG_UNSUBSCRIBE),
    INVOKE(WspNative.MSG_INVOKE),
    ACTION_STATUS(WspNative.MSG_ACTION_STATUS),
    AI_CONTEXT_OP(WspNative.MSG_AI_CONTEXT_OP),
    AI_INVOKE(WspNative.MSG_AI_INVOKE),
    AI_EVENT(WspNative.MSG_AI_EVENT),
    AI_CANCEL(WspNative.MSG_AI_CANCEL),
    CURSOR_ACK(WspNative.MSG_CURSOR_ACK),
    ERROR(WspNative.MSG_ERROR),
    HEARTBEAT(WspNative.MSG_HEARTBEAT),
    FLOW_CREDIT(WspNative.MSG_FLOW_CREDIT),
    SESSION_RESUME(WspNative.MSG_SESSION_RESUME),
    SNAPSHOT_CHUNK(WspNative.MSG_SNAPSHOT_CHUNK);

    companion object {
        fun fromCode(code: Byte): WspMsgType =
            entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown wsp/1 message type: 0x${(code.toInt() and 0xFF).toString(16)}")
    }
}

enum class WspMacDirection(val code: Byte) {
    CLIENT_TO_SERVER(WspNative.DIR_CLIENT_TO_SERVER),
    SERVER_TO_CLIENT(WspNative.DIR_SERVER_TO_CLIENT)
}

data class WspFrame(
    val msgType: Byte,
    val flags: Byte = 0,
    val streamOpId: Long = 0L,
    val epochSeq: Long = 0L,
    val payload: ByteArray = ByteArray(0)
) {
    fun encode(): ByteArray =
        WspNative.encodeFrameV1(msgType, flags, streamOpId, epochSeq, payload)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WspFrame) return false
        return msgType == other.msgType &&
            flags == other.flags &&
            streamOpId == other.streamOpId &&
            epochSeq == other.epochSeq &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = msgType.toInt()
        result = 31 * result + flags.toInt()
        result = 31 * result + streamOpId.hashCode()
        result = 31 * result + epochSeq.hashCode()
        result = 31 * result + payload.contentHashCode()
        return result
    }
}

data class QuoteState(
    val bid: Long,
    val ask: Long,
    val last: Long,
    val vol: Long,
    val ts: Long,
    val seq: Long
) {
    fun toNativeQuote(): WspNative.Quote = WspNative.Quote(bid, ask, last, vol, ts, seq)

    fun deltaTo(next: QuoteState): QuoteDelta =
        QuoteDelta(WspNative.encodeQuoteDelta(toNativeQuote(), next.toNativeQuote()))

    companion object {
        fun fromNativeQuote(q: WspNative.Quote): QuoteState =
            QuoteState(q.bid(), q.ask(), q.last(), q.vol(), q.ts(), q.seq())
    }
}

data class QuoteDelta(val bytes: ByteArray) {
    fun applyTo(prev: QuoteState): QuoteState =
        QuoteState.fromNativeQuote(WspNative.decodeQuoteDelta(bytes, prev.toNativeQuote()))

    override fun equals(other: Any?): Boolean =
        this === other || (other is QuoteDelta && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = bytes.contentHashCode()
}

data class CompressedPayload(val bytes: ByteArray, val compressed: Boolean) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is CompressedPayload && compressed == other.compressed && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = 31 * bytes.contentHashCode() + compressed.hashCode()
}

enum class WspSuperCodecMode(val code: Byte) {
    RAW_BYPASS(0),
    ORDER0_RANS(1),
    DELTA_ZIGZAG_RANS(2),
    LZ77_MULTI_RANS(3);

    companion object {
        fun fromCode(code: Byte): WspSuperCodecMode =
            entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown LzRansSuperCodec mode: ${code.toInt() and 0xFF}")
    }
}

data class SuperCodecEncoded(val bytes: ByteArray, val mode: WspSuperCodecMode) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is SuperCodecEncoded && mode == other.mode && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = 31 * bytes.contentHashCode() + mode.hashCode()
}

enum class WspAiLane(val code: Byte) {
    CRITICAL_CONTROL(0),
    TOKEN_STREAM(1),
    AGENT_RPC(2),
    BULK_TENSOR(3);

    companion object {
        fun fromCode(code: Byte): WspAiLane =
            entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown AI scheduling lane: ${code.toInt() and 0xFF}")
    }
}

enum class WspAiFinishReason(val code: Byte) {
    NONE(0),
    STOP(1),
    LENGTH(2),
    TOOL_CALL(3),
    CANCELLED(4),
    ERROR(5);

    companion object {
        fun fromCode(code: Byte): WspAiFinishReason =
            entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown AI finish reason: ${code.toInt() and 0xFF}")
    }
}

data class AiTokenFrame(
    val streamId: Int,
    val tokenSeq: Int,
    val tokenId: Int,
    val lane: WspAiLane,
    val finish: WspAiFinishReason,
    val text: String
)

/**
 * Panama FFM downcalls for the 8 Hyper-Frontier C-ABI v1.3 exports (symbols 25..=32).
 */
private object WspFrontierFfm {
    private const val DEFAULT_MAX_BUFFER_BYTES = 16 * 1024 * 1024

    private val linker: Linker = Linker.nativeLinker()
    private val libraryArena: Arena = Arena.ofAuto()
    private val lookup: SymbolLookup = loadLibraryLookup()

    private val mhSupercodecEncode: MethodHandle? = downcallOptional(
        "wsp_supercodec_encode",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS
        )
    )
    private val mhSupercodecDecode: MethodHandle? = downcallOptional(
        "wsp_supercodec_decode",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    )
    private val mhPrivacyQuantizeLen: MethodHandle? = downcallOptional(
        "wsp_privacy_quantize_len",
        FunctionDescriptor.of(
            ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT
        )
    )
    private val mhPrivacyPadFrame: MethodHandle? = downcallOptional(
        "wsp_privacy_pad_frame",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    )
    private val mhPrivacyUnpadFrame: MethodHandle? = downcallOptional(
        "wsp_privacy_unpad_frame",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    )
    private val mhAiEncodeToken: MethodHandle? = downcallOptional(
        "wsp_ai_encode_token",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
            ValueLayout.JAVA_BYTE, ValueLayout.JAVA_BYTE,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    )
    private val mhAiDecodeToken: MethodHandle? = downcallOptional(
        "wsp_ai_decode_token",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.ADDRESS,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    )
    private val mhPqRatchetSelfTest: MethodHandle? = downcallOptional(
        "wsp_pq_ratchet_self_test",
        FunctionDescriptor.of(
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
        )
    )

    private fun loadLibraryLookup(): SymbolLookup {
        val propPath = System.getProperty("wsp.library.path")
        if (!propPath.isNullOrBlank()) {
            return SymbolLookup.libraryLookup(Path.of(propPath).toAbsolutePath(), libraryArena)
        }
        val envPath = System.getenv("WSP_LIB_PATH")
        if (!envPath.isNullOrBlank()) {
            return SymbolLookup.libraryLookup(Path.of(envPath).toAbsolutePath(), libraryArena)
        }
        val os = System.getProperty("os.name", "").lowercase(Locale.ROOT)
        val libFile = when {
            os.contains("win") -> "wsp.dll"
            os.contains("mac") || os.contains("darwin") -> "libwsp.dylib"
            else -> "libwsp.so"
        }
        val candidates = listOf(
            Path.of(libFile),
            Path.of("target", "release", libFile),
            Path.of("target", "debug", libFile),
            Path.of("..", "..", "target", "release", libFile),
            Path.of("..", "..", "target", "debug", libFile)
        )
        for (candidate in candidates) {
            if (Files.isRegularFile(candidate)) {
                return SymbolLookup.libraryLookup(candidate.toAbsolutePath(), libraryArena)
            }
        }
        return SymbolLookup.libraryLookup(libFile, libraryArena)
    }

    private fun downcallOptional(name: String, descriptor: FunctionDescriptor): MethodHandle? =
        lookup.find(name).map { seg -> linker.downcallHandle(seg, descriptor) }.orElse(null)

    private fun require(mh: MethodHandle?, name: String): MethodHandle =
        mh ?: throw UnsatisfiedLinkError("Native WSP library does not export `$name` (requires ABI v1.3).")

    private fun copyOrSentinel(arena: Arena, data: ByteArray): MemorySegment =
        if (data.isEmpty()) arena.allocate(1) else arena.allocateFrom(ValueLayout.JAVA_BYTE, *data)

    private fun growCap(current: Int, maxCap: Int): Int =
        if (current > maxCap / 2) maxCap else current * 2

    private fun checkRc(rc: Int, fnName: String) {
        if (rc < 0) {
            throw WspNative.WspException(rc, "$fnName failed with native rc=$rc")
        }
    }

    fun supercodecEncode(input: ByteArray): SuperCodecEncoded {
        val mh = require(mhSupercodecEncode, "wsp_supercodec_encode")
        var cap = maxOf(input.size + 64, 256)
        while (true) {
            Arena.ofConfined().use { arena ->
                val inSeg = copyOrSentinel(arena, input)
                val outSeg = arena.allocate(cap.toLong())
                val modeSeg = arena.allocate(ValueLayout.JAVA_BYTE)
                val rc = (mh.invokeWithArguments(
                    inSeg, input.size.toLong(), outSeg, cap.toLong(), modeSeg
                ) as Number).toInt()
                if (rc >= 0) {
                    val bytes = outSeg.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
                    val mode = WspSuperCodecMode.fromCode(modeSeg.get(ValueLayout.JAVA_BYTE, 0))
                    return SuperCodecEncoded(bytes, mode)
                }
                if (rc == WspNative.ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES)
                } else {
                    checkRc(rc, "wsp_supercodec_encode")
                }
            }
        }
    }

    fun supercodecDecode(wire: ByteArray, maxOutLen: Int): ByteArray {
        val mh = require(mhSupercodecDecode, "wsp_supercodec_decode")
        var cap = minOf(maxOf(wire.size * 4, 256), maxOutLen)
        while (true) {
            Arena.ofConfined().use { arena ->
                val inSeg = copyOrSentinel(arena, wire)
                val outSeg = arena.allocate(cap.toLong())
                val rc = (mh.invokeWithArguments(
                    inSeg, wire.size.toLong(), maxOutLen.toLong(), outSeg, cap.toLong()
                ) as Number).toInt()
                if (rc >= 0) {
                    return outSeg.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
                }
                if (rc == WspNative.ERR_CAP_TOO_SMALL && cap < maxOutLen) {
                    cap = growCap(cap, maxOutLen)
                } else {
                    checkRc(rc, "wsp_supercodec_decode")
                }
            }
        }
    }

    fun privacyQuantizeLen(rawLen: Long, kMinShift: Int, sigBits: Int): Long {
        val mh = require(mhPrivacyQuantizeLen, "wsp_privacy_quantize_len")
        return (mh.invokeWithArguments(rawLen, kMinShift, sigBits) as Number).toLong()
    }

    fun privacyPadFrame(payload: ByteArray, kMinShift: Int, sigBits: Int): ByteArray {
        val mh = require(mhPrivacyPadFrame, "wsp_privacy_pad_frame")
        val target = privacyQuantizeLen(payload.size.toLong() + 2L, kMinShift, sigBits)
        val cap = maxOf(target.toInt(), 64)
        Arena.ofConfined().use { arena ->
            val inSeg = copyOrSentinel(arena, payload)
            val outSeg = arena.allocate(cap.toLong())
            val rc = (mh.invokeWithArguments(
                inSeg, payload.size.toLong(), kMinShift, sigBits, outSeg, cap.toLong()
            ) as Number).toInt()
            checkRc(rc, "wsp_privacy_pad_frame")
            return outSeg.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
        }
    }

    fun privacyUnpadFrame(frame: ByteArray): ByteArray {
        val mh = require(mhPrivacyUnpadFrame, "wsp_privacy_unpad_frame")
        val cap = maxOf(frame.size, 64)
        Arena.ofConfined().use { arena ->
            val inSeg = copyOrSentinel(arena, frame)
            val outSeg = arena.allocate(cap.toLong())
            val rc = (mh.invokeWithArguments(
                inSeg, frame.size.toLong(), outSeg, cap.toLong()
            ) as Number).toInt()
            checkRc(rc, "wsp_privacy_unpad_frame")
            return outSeg.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
        }
    }

    fun aiEncodeToken(
        streamId: Int,
        tokenSeq: Int,
        tokenId: Int,
        lane: WspAiLane,
        finish: WspAiFinishReason,
        text: String
    ): ByteArray {
        val mh = require(mhAiEncodeToken, "wsp_ai_encode_token")
        val textBytes = text.toByteArray(StandardCharsets.UTF_8)
        var cap = maxOf(textBytes.size + 32, 64)
        while (true) {
            Arena.ofConfined().use { arena ->
                val textSeg = copyOrSentinel(arena, textBytes)
                val outSeg = arena.allocate(cap.toLong())
                val rc = (mh.invokeWithArguments(
                    streamId, tokenSeq, tokenId, lane.code, finish.code,
                    textSeg, textBytes.size.toLong(), outSeg, cap.toLong()
                ) as Number).toInt()
                if (rc >= 0) {
                    return outSeg.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
                }
                if (rc == WspNative.ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES)
                } else {
                    checkRc(rc, "wsp_ai_encode_token")
                }
            }
        }
    }

    fun aiDecodeToken(wire: ByteArray): AiTokenFrame {
        val mh = require(mhAiDecodeToken, "wsp_ai_decode_token")
        var cap = maxOf(wire.size, 64)
        while (true) {
            Arena.ofConfined().use { arena ->
                val wireSeg = copyOrSentinel(arena, wire)
                val outStreamId = arena.allocate(ValueLayout.JAVA_INT)
                val outTokenSeq = arena.allocate(ValueLayout.JAVA_INT)
                val outTokenId = arena.allocate(ValueLayout.JAVA_INT)
                val outLane = arena.allocate(ValueLayout.JAVA_BYTE)
                val outFlags = arena.allocate(ValueLayout.JAVA_BYTE)
                val outText = arena.allocate(cap.toLong())
                val rc = (mh.invokeWithArguments(
                    wireSeg, wire.size.toLong(),
                    outStreamId, outTokenSeq, outTokenId, outLane, outFlags,
                    outText, cap.toLong()
                ) as Number).toInt()
                if (rc >= 0) {
                    val textBytes = outText.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
                    return AiTokenFrame(
                        streamId = outStreamId.get(ValueLayout.JAVA_INT, 0),
                        tokenSeq = outTokenSeq.get(ValueLayout.JAVA_INT, 0),
                        tokenId = outTokenId.get(ValueLayout.JAVA_INT, 0),
                        lane = WspAiLane.fromCode(outLane.get(ValueLayout.JAVA_BYTE, 0)),
                        finish = WspAiFinishReason.fromCode(outFlags.get(ValueLayout.JAVA_BYTE, 0)),
                        text = String(textBytes, StandardCharsets.UTF_8)
                    )
                }
                if (rc == WspNative.ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES)
                } else {
                    checkRc(rc, "wsp_ai_decode_token")
                }
            }
        }
    }

    fun pqRatchetSelfTestJson(): String {
        val mh = require(mhPqRatchetSelfTest, "wsp_pq_ratchet_self_test")
        var cap = 4096
        while (true) {
            Arena.ofConfined().use { arena ->
                val outSeg = arena.allocate(cap.toLong())
                val rc = (mh.invokeWithArguments(outSeg, cap.toLong()) as Number).toInt()
                if (rc >= 0) {
                    val bytes = outSeg.asSlice(0, rc.toLong()).toArray(ValueLayout.JAVA_BYTE)
                    return String(bytes, StandardCharsets.UTF_8)
                }
                if (rc == WspNative.ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES)
                } else {
                    checkRc(rc, "wsp_pq_ratchet_self_test")
                }
            }
        }
    }
}

/** Codec, compression, HKDF/HMAC frame MAC, ML-DSA-65 PQ self-check, and Hyper-Frontier v1.3 helpers. */
object WspCodec {
    const val ABI_VERSION: Int = 0x0001_0003
    const val CAP_CODEC: Long = 1L shl 0
    const val CAP_PQ_TOKENS: Long = 1L shl 1
    const val CAP_QUIC_CLIENT: Long = 1L shl 2
    const val CAP_BATCH_DELTA: Long = 1L shl 3
    const val CAP_WSP_TP: Long = 1L shl 4
    const val CAP_HYPER_FRONTIER: Long = 1L shl 5
    const val CAP_ALL_V1_3: Long = 0x3FL

    fun abiVersion(): Int = WspNative.abiVersion()

    fun abiCapabilities(): Long = WspNative.abiCapabilities()

    fun pqSelfcheck(): Boolean = WspNative.pqSelfcheck()

    fun encodeFrame(
        msgType: WspMsgType,
        flags: Byte = WspNative.FLAG_BINARY_PAYLOAD,
        streamOpId: Long = 0L,
        epochSeq: Long = 0L,
        payload: ByteArray = ByteArray(0)
    ): ByteArray = WspNative.encodeFrameV1(msgType.code, flags, streamOpId, epochSeq, payload)

    fun decodeFrame(frameBytes: ByteArray): WspFrame {
        val decoded = WspNative.decodeFrameV1(frameBytes)
        return WspFrame(
            msgType = decoded.msgType(),
            flags = decoded.flags(),
            streamOpId = decoded.streamOpId(),
            epochSeq = decoded.epochSeq(),
            payload = decoded.payload()
        )
    }

    fun encodeQuoteDelta(prev: QuoteState, curr: QuoteState): QuoteDelta = prev.deltaTo(curr)

    fun decodeQuoteDelta(delta: QuoteDelta, prev: QuoteState): QuoteState = delta.applyTo(prev)

    fun deflateCompress(msgType: WspMsgType, input: ByteArray): CompressedPayload {
        val result = WspNative.deflateCompress(msgType.code, input)
        return CompressedPayload(result.bytes(), result.compressed())
    }

    fun deflateDecompress(input: ByteArray, maxOutputCap: Int = 16 * 1024 * 1024): ByteArray =
        WspNative.deflateDecompress(input, maxOutputCap)

    fun deriveFrameMacKey(ikm: ByteArray, sessionId: ByteArray, authEpoch: Long): ByteArray =
        WspNative.deriveFrameMacKey(ikm, sessionId, authEpoch)

    fun frameMacTag(
        key32: ByteArray,
        sessionId: ByteArray,
        authEpoch: Long,
        direction: WspMacDirection,
        headerAndPayload: ByteArray
    ): ByteArray = WspNative.frameMacTag(key32, sessionId, authEpoch, direction.code, headerAndPayload)

    fun frameMacVerify(
        key32: ByteArray,
        sessionId: ByteArray,
        authEpoch: Long,
        direction: WspMacDirection,
        headerAndPayload: ByteArray,
        tag16: ByteArray
    ): Boolean = WspNative.frameMacVerify(key32, sessionId, authEpoch, direction.code, headerAndPayload, tag16)

    // Hyper-Frontier ABI v1.3 exports (25..=32)

    fun supercodecEncode(input: ByteArray): SuperCodecEncoded =
        WspFrontierFfm.supercodecEncode(input)

    fun supercodecDecode(wire: ByteArray, maxOutLen: Int = 16 * 1024 * 1024): ByteArray =
        WspFrontierFfm.supercodecDecode(wire, maxOutLen)

    fun privacyQuantizeLen(rawLen: Long, kMinShift: Int = 4, sigBits: Int = 0): Long =
        WspFrontierFfm.privacyQuantizeLen(rawLen, kMinShift, sigBits)

    fun privacyPadFrame(payload: ByteArray, kMinShift: Int = 4, sigBits: Int = 0): ByteArray =
        WspFrontierFfm.privacyPadFrame(payload, kMinShift, sigBits)

    fun privacyUnpadFrame(frame: ByteArray): ByteArray =
        WspFrontierFfm.privacyUnpadFrame(frame)

    fun aiEncodeToken(
        streamId: Int,
        tokenSeq: Int,
        tokenId: Int,
        lane: WspAiLane = WspAiLane.TOKEN_STREAM,
        finish: WspAiFinishReason = WspAiFinishReason.NONE,
        text: String = ""
    ): ByteArray = WspFrontierFfm.aiEncodeToken(streamId, tokenSeq, tokenId, lane, finish, text)

    fun aiDecodeToken(wire: ByteArray): AiTokenFrame =
        WspFrontierFfm.aiDecodeToken(wire)

    fun pqRatchetSelfTestJson(): String =
        WspFrontierFfm.pqRatchetSelfTestJson()
}

/**
 * Idiomatic Kotlin [Closeable] wrapper around [WspQuicClient].
 *
 * Example:
 * ```kotlin
 * WspClient.connectQuic("127.0.0.1:4433", bearerToken, caPemBytes).use { client ->
 *     println(client.tlsInfoJson())
 *     println(client.snapshotQuotes())
 *     println(client.invokeAction("op-1", "ping", """{"client":"kotlin"}"""))
 * }
 * ```
 */
class WspClient private constructor(
    private val delegate: WspQuicClient
) : Closeable {

    val isOpen: Boolean
        get() = delegate.isOpen()

    fun tlsInfoJson(): String = delegate.tlsInfoJson()

    fun invokeAction(opId: String, action: String, payloadJson: String = "{}"): String =
        delegate.invokeAction(opId, action, payloadJson)

    fun snapshotQuotes(): String = delegate.snapshotQuotes()

    override fun close() {
        delegate.close()
    }

    companion object {
        @JvmStatic
        @JvmOverloads
        fun connectQuic(
            addr: String,
            token: String,
            caDerOrPem: ByteArray? = null,
            timeoutMs: Int = 5_000
        ): WspClient = WspClient(WspQuicClient.connectQuic(addr, token, caDerOrPem, timeoutMs))

        @JvmStatic
        fun connectQuic(
            addr: String,
            token: String,
            caDerOrPem: ByteArray? = null,
            timeout: Duration
        ): WspClient = WspClient(WspQuicClient.connectQuic(addr, token, caDerOrPem, timeout))
    }
}

/**
 * Idiomatic Kotlin [Closeable] live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768`
 * + Adaptive Cauchy GF(256) FEC + GDVC). Wraps C-ABI exports `18..=20`.
 */
class WspTpServer private constructor(
    private var handle: MemorySegment?
) : Closeable {

    val isOpen: Boolean
        get() = handle != null && handle != MemorySegment.NULL

    fun localAddr(): String {
        val h = requireOpen()
        return WspNative.tpServerLocalAddr(h)
    }

    override fun close() {
        val h = handle
        if (h != null && h != MemorySegment.NULL) {
            handle = null
            WspNative.tpServerClose(h)
        }
    }

    private fun requireOpen(): MemorySegment =
        handle?.takeIf { it != MemorySegment.NULL }
            ?: throw IllegalStateException("WspTpServer is already closed")

    companion object {
        @JvmStatic
        @JvmOverloads
        fun start(
            bindAddr: String = "127.0.0.1:0",
            fecEnabled: Boolean = true,
            coalescing: Boolean = true
        ): WspTpServer {
            val seg = WspNative.tpServerStart(bindAddr, fecEnabled, coalescing)
            if (seg == null || seg == MemorySegment.NULL) {
                throw WspNative.WspException(
                    WspNative.ERR_NETWORK,
                    "wsp_tp_server_start failed for bindAddr=$bindAddr"
                )
            }
            return WspTpServer(seg)
        }
    }
}

/**
 * Idiomatic Kotlin [Closeable] live greenfield `WSP-TP` UDP client (`X25519 + ML-KEM-768`
 * 1-RTT 2,484-byte handshake + Cauchy GF(256) FEC + GDVC). Wraps C-ABI exports `21..=24`.
 */
class WspTpClient private constructor(
    private var handle: MemorySegment?
) : Closeable {

    val isOpen: Boolean
        get() = handle != null && handle != MemorySegment.NULL

    fun diagnosticsJson(): String {
        val h = requireOpen()
        return WspNative.tpClientDiagnostics(h)
    }

    fun echo(msg: ByteArray): ByteArray {
        val h = requireOpen()
        return WspNative.tpClientEcho(h, msg)
    }

    fun echo(msg: String): String =
        String(echo(msg.toByteArray(StandardCharsets.UTF_8)), StandardCharsets.UTF_8)

    override fun close() {
        val h = handle
        if (h != null && h != MemorySegment.NULL) {
            handle = null
            WspNative.tpClientClose(h)
        }
    }

    private fun requireOpen(): MemorySegment =
        handle?.takeIf { it != MemorySegment.NULL }
            ?: throw IllegalStateException("WspTpClient is already closed")

    companion object {
        @JvmStatic
        @JvmOverloads
        fun connect(
            addr: String,
            fecEnabled: Boolean = true,
            coalescing: Boolean = true,
            timeoutMs: Int = 5_000
        ): WspTpClient {
            val seg = WspNative.tpClientConnect(addr, fecEnabled, coalescing, timeoutMs)
            if (seg == null || seg == MemorySegment.NULL) {
                throw WspNative.WspException(
                    WspNative.ERR_NETWORK,
                    "wsp_tp_client_connect failed for addr=$addr"
                )
            }
            return WspTpClient(seg)
        }
    }
}
