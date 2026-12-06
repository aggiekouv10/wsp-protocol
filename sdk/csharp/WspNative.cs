// Zero-dependency C# / .NET 8 P/Invoke bindings for the native WSP (`wsp/1`) C-ABI (`wsp.dll` / `libwsp.so` / `libwsp.dylib`).
// Safe for Unity, ASP.NET Core, and Windows desktop applications (no `unsafe` blocks required).

#nullable enable

using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WspProtocol;

/// <summary>All 19 <c>wsp/1</c> wire message types (<c>0x01..0x13</c>).</summary>
public enum WspMsgType : byte
{
    Auth = 0x01,
    AuthOk = 0x02,
    Subscribe = 0x03,
    Snapshot = 0x04,
    Patch = 0x05,
    Reset = 0x06,
    Unsubscribe = 0x07,
    Invoke = 0x08,
    ActionStatus = 0x09,
    AiContextOp = 0x0A,
    AiInvoke = 0x0B,
    AiEvent = 0x0C,
    AiCancel = 0x0D,
    CursorAck = 0x0E,
    Error = 0x0F,
    Heartbeat = 0x10,
    FlowCredit = 0x11,
    SessionResume = 0x12,
    SnapshotChunk = 0x13,
}

/// <summary>Bit flags for <c>wsp/1</c> frame headers.</summary>
[Flags]
public enum WspFlags : byte
{
    None = 0x00,
    HasExtensions = 0x01,
    BinaryPayload = 0x02,
    Compressed = 0x04,
    DeltaRecord = 0x08,
    InteractivePriority = 0x10,
    AuthenticatedMac = 0x20,
}

/// <summary>Direction domain separator for 16-byte frame MAC tags (prevents reflection).</summary>
public enum WspMacDirection : byte
{
    ClientToServer = 0x01,
    ServerToClient = 0x02,
}

/// <summary>Hyper-Frontier <c>LzRansSuperCodec</c> MDL-selected compression modes.</summary>
public enum WspSuperCodecMode : byte
{
    RawBypass = 0,
    Order0Rans = 1,
    DeltaZigZagRans = 2,
    Lz77MultiRans = 3,
}

/// <summary>Hyper-Frontier AI priority scheduling lanes.</summary>
public enum WspAiLane : byte
{
    CriticalControl = 0,
    TokenStream = 1,
    AgentRpc = 2,
    BulkTensor = 3,
}

/// <summary>Hyper-Frontier AI token finish reasons.</summary>
public enum WspAiFinishReason : byte
{
    None = 0,
    Stop = 1,
    Length = 2,
    ToolCall = 3,
    Cancelled = 4,
    Error = 5,
}

/// <summary>Output of <c>LzRansSuperCodec</c> encoding (selected mode + wire bytes).</summary>
public readonly record struct WspSuperCodecResult(
    WspSuperCodecMode Mode,
    byte[] Wire);

/// <summary>Decoded compact binary <c>AiTokenFrame</c>.</summary>
public readonly record struct WspAiTokenFrame(
    uint StreamId,
    uint TokenSeq,
    uint TokenId,
    WspAiLane Lane,
    WspAiFinishReason Flags,
    string Text);

/// <summary>Decoded <c>wsp/1</c> frame metadata and payload bytes.</summary>
public readonly record struct WspFrame(
    WspMsgType MsgType,
    WspFlags Flags,
    ulong StreamOpId,
    ulong EpochSeq,
    byte[] Payload);

/// <summary>Numeric quote record fields for delta compression.</summary>
public readonly record struct WspQuoteFields(
    long Bid,
    long Ask,
    long Last,
    ulong Volume,
    ulong TimestampMs,
    ulong Seq);

/// <summary>Exception thrown when a native <c>wsp</c> C-ABI call returns a negative error code.</summary>
public sealed class WspNativeException : Exception
{
    public int ErrorCode { get; }

    public WspNativeException(int errorCode, string message)
        : base($"WSP native error ({errorCode}): {message}")
    {
        ErrorCode = errorCode;
    }
}

/// <summary>
/// P/Invoke declarations and safe <see cref="Span{T}"/> / <see cref="byte"/>[] wrappers
/// matching <c>sdk/c/wsp.h</c> (<c>ABI_VERSION = 0x00010003</c>, 32 exports).
/// </summary>
public static class WspNative
{
    public const string LibraryName = "wsp";
    public const uint ExpectedAbiVersion = 0x00010003u;
    public const uint WSP_ABI_VERSION = 0x00010003u;
    public const int FrameMacKeyLength = 32;
    public const int FrameMacTagLength = 16;
    public const int DefaultMaxFrameBytes = 262_144;
    public const int ErrNullPtr = -1;
    public const int ErrCapTooSmall = -2;
    public const int ErrInvalidInput = -3;
    public const int MacErrorForged = -4;
    public const int ErrNetwork = -5;

    public const ulong CapCodec = 1UL << 0;
    public const ulong CapPqTokens = 1UL << 1;
    public const ulong CapQuicClient = 1UL << 2;
    public const ulong CapBatchDelta = 1UL << 3;
    public const ulong CapWspTp = 1UL << 4;
    public const ulong CapHyperFrontier = 1UL << 5;
    public const ulong WSP_CAP_HYPER_FRONTIER = 1UL << 5;

    private static readonly byte[] EmptySentinel = new byte[1];

    internal static ref byte PinOrSentinel(ReadOnlySpan<byte> span)
    {
        return ref span.IsEmpty
            ? ref MemoryMarshal.GetArrayDataReference(EmptySentinel)
            : ref MemoryMarshal.GetReference(span);
    }

    internal static ref byte PinOrSentinel(Span<byte> span)
    {
        return ref span.IsEmpty
            ? ref MemoryMarshal.GetArrayDataReference(EmptySentinel)
            : ref MemoryMarshal.GetReference(span);
    }

    // =========================================================================
    // Raw C-ABI Imports (`sdk/c/wsp.h`)
    // =========================================================================

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern uint wsp_abi_version();

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_encode_frame_v1(
        byte msg_type,
        byte flags,
        ulong stream_op_id,
        ulong epoch_seq,
        in byte payload,
        nuint payload_len,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_decode_frame_v1(
        in byte frame_bytes,
        nuint frame_len,
        out byte out_msg_type,
        out byte out_flags,
        out ulong out_stream_op_id,
        out ulong out_epoch_seq,
        ref byte out_payload,
        nuint out_payload_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_encode_quote_delta(
        long prev_bid,
        long prev_ask,
        long prev_last,
        ulong prev_vol,
        ulong prev_ts,
        ulong prev_seq,
        long bid,
        long ask,
        long last,
        ulong vol,
        ulong ts,
        ulong seq,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_decode_quote_delta(
        in byte delta_bytes,
        nuint delta_len,
        long prev_bid,
        long prev_ask,
        long prev_last,
        ulong prev_vol,
        ulong prev_ts,
        ulong prev_seq,
        out long out_bid,
        out long out_ask,
        out long out_last,
        out ulong out_vol,
        out ulong out_ts,
        out ulong out_seq);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_deflate_compress(
        byte msg_type,
        in byte input,
        nuint input_len,
        ref byte out_buf,
        nuint out_cap,
        out byte out_compressed_flag);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_deflate_decompress(
        in byte input,
        nuint input_len,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_derive_frame_mac_key(
        in byte ikm,
        nuint ikm_len,
        in byte session_id,
        nuint session_id_len,
        ulong auth_epoch,
        ref byte out_key32);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_frame_mac_tag(
        in byte key32,
        in byte session_id,
        nuint session_id_len,
        ulong auth_epoch,
        byte direction,
        in byte header_and_payload,
        nuint len,
        ref byte out_tag16);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_frame_mac_verify(
        in byte key32,
        in byte session_id,
        nuint session_id_len,
        ulong auth_epoch,
        byte direction,
        in byte header_and_payload,
        nuint len,
        in byte tag16);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_pq_selfcheck();

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern ulong wsp_abi_capabilities();

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr wsp_client_connect_quic(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string addr_utf8,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string token_utf8,
        in byte ca_der_or_pem,
        nuint ca_len,
        uint timeout_ms);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_client_tls_info(
        IntPtr client,
        ref byte out_json_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_client_invoke_action(
        IntPtr client,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string op_id_utf8,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string action_utf8,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string payload_json_utf8,
        ref byte out_json_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_client_snapshot_quotes(
        IntPtr client,
        ref byte out_json_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void wsp_client_close(IntPtr client);

    // Greenfield WSP-TP UDP Transport (`X25519 + ML-KEM-768` + Cauchy GF(256) FEC + GDVC)

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr wsp_tp_server_start(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string? bind_addr_utf8,
        byte fec_enabled,
        byte coalescing);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_tp_server_local_addr(
        IntPtr server,
        ref byte out_utf8,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void wsp_tp_server_close(IntPtr server);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern IntPtr wsp_tp_client_connect(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string addr_utf8,
        byte fec_enabled,
        byte coalescing,
        uint timeout_ms);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_tp_client_diagnostics(
        IntPtr client,
        ref byte out_json,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_tp_client_echo(
        IntPtr client,
        in byte msg_ptr,
        nuint msg_len,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern void wsp_tp_client_close(IntPtr client);

    // Hyper-Frontier ABI v1.3 (`LzRansSuperCodec`, `PrivacyShaper`, `AiTokenFrame`, `PqDoubleRatchetPeer`)

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_supercodec_encode(
        in byte in_ptr,
        nuint in_len,
        ref byte out_buf,
        nuint out_cap,
        out byte out_mode);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_supercodec_decode(
        in byte wire_ptr,
        nuint wire_len,
        nuint max_out_len,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern nuint wsp_privacy_quantize_len(
        nuint raw_len,
        uint k_min_shift,
        uint sig_bits);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_privacy_pad_frame(
        in byte payload_ptr,
        nuint payload_len,
        uint k_min_shift,
        uint sig_bits,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_privacy_unpad_frame(
        in byte frame_ptr,
        nuint frame_len,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_ai_encode_token(
        uint stream_id,
        uint token_seq,
        uint token_id,
        byte lane,
        byte flags,
        in byte text_ptr,
        nuint text_len,
        ref byte out_buf,
        nuint out_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_ai_decode_token(
        in byte wire_ptr,
        nuint wire_len,
        out uint out_stream_id,
        out uint out_token_seq,
        out uint out_token_id,
        out byte out_lane,
        out byte out_flags,
        ref byte out_text,
        nuint out_text_cap);

    [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    public static extern int wsp_pq_ratchet_self_test(
        ref byte out_json,
        nuint out_cap);

    // =========================================================================
    // Safe Managed Span<byte> / byte[] Helpers
    // =========================================================================

    public static uint AbiVersion() => wsp_abi_version();

    public static ulong AbiCapabilities() => wsp_abi_capabilities();

    public static bool PqSelfCheck() => wsp_pq_selfcheck() == 1;

    /// <summary>Encode a <c>wsp/1</c> frame into <paramref name="destination"/> and return bytes written.</summary>
    public static int EncodeFrameV1(
        WspMsgType msgType,
        WspFlags flags,
        ulong streamOpId,
        ulong epochSeq,
        ReadOnlySpan<byte> payload,
        Span<byte> destination)
    {
        int rc = wsp_encode_frame_v1(
            (byte)msgType,
            (byte)flags,
            streamOpId,
            epochSeq,
            in PinOrSentinel(payload),
            (nuint)payload.Length,
            ref PinOrSentinel(destination),
            (nuint)destination.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_encode_frame_v1));
        return rc;
    }

    /// <summary>Encode a <c>wsp/1</c> frame and return a newly allocated wire byte array.</summary>
    public static byte[] EncodeFrameV1(
        WspMsgType msgType,
        WspFlags flags,
        ulong streamOpId,
        ulong epochSeq,
        ReadOnlySpan<byte> payload)
    {
        int cap = Math.Min(Math.Max(payload.Length + 64, 256), DefaultMaxFrameBytes);
        byte[] buf = new byte[cap];
        int written = EncodeFrameV1(msgType, flags, streamOpId, epochSeq, payload, buf);
        return written == buf.Length ? buf : buf.AsSpan(0, written).ToArray();
    }

    /// <summary>Decode a <c>wsp/1</c> wire frame into a <see cref="WspFrame"/>.</summary>
    public static WspFrame DecodeFrameV1(
        ReadOnlySpan<byte> frameBytes,
        int maxPayloadCap = DefaultMaxFrameBytes)
    {
        byte[] payloadBuf = new byte[Math.Max(maxPayloadCap, 1)];
        int rc = wsp_decode_frame_v1(
            in PinOrSentinel(frameBytes),
            (nuint)frameBytes.Length,
            out byte msgType,
            out byte flags,
            out ulong opId,
            out ulong epochSeq,
            ref MemoryMarshal.GetArrayDataReference(payloadBuf),
            (nuint)payloadBuf.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_decode_frame_v1));

        byte[] payload = rc == 0 ? Array.Empty<byte>() : payloadBuf.AsSpan(0, rc).ToArray();
        return new WspFrame((WspMsgType)msgType, (WspFlags)flags, opId, epochSeq, payload);
    }

    /// <summary>Encode a compact binary quote delta into <paramref name="destination"/> and return bytes written.</summary>
    public static int EncodeQuoteDelta(
        in WspQuoteFields prev,
        in WspQuoteFields curr,
        Span<byte> destination)
    {
        int rc = wsp_encode_quote_delta(
            prev.Bid, prev.Ask, prev.Last, prev.Volume, prev.TimestampMs, prev.Seq,
            curr.Bid, curr.Ask, curr.Last, curr.Volume, curr.TimestampMs, curr.Seq,
            ref PinOrSentinel(destination),
            (nuint)destination.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_encode_quote_delta));
        return rc;
    }

    /// <summary>Encode a compact binary quote delta and return the delta bytes.</summary>
    public static byte[] EncodeQuoteDelta(in WspQuoteFields prev, in WspQuoteFields curr)
    {
        Span<byte> stackBuf = stackalloc byte[128];
        int written = EncodeQuoteDelta(in prev, in curr, stackBuf);
        return stackBuf[..written].ToArray();
    }

    /// <summary>Decode a compact binary quote delta against <paramref name="prev"/>.</summary>
    public static WspQuoteFields DecodeQuoteDelta(
        ReadOnlySpan<byte> deltaBytes,
        in WspQuoteFields prev)
    {
        int rc = wsp_decode_quote_delta(
            in PinOrSentinel(deltaBytes),
            (nuint)deltaBytes.Length,
            prev.Bid, prev.Ask, prev.Last, prev.Volume, prev.TimestampMs, prev.Seq,
            out long bid, out long ask, out long last,
            out ulong vol, out ulong ts, out ulong seq);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_decode_quote_delta));
        return new WspQuoteFields(bid, ask, last, vol, ts, seq);
    }

    /// <summary>Compress payload bytes using RFC 1951 raw deflate (never compresses <see cref="WspMsgType.Auth"/>).</summary>
    public static (byte[] Data, bool Compressed) DeflateCompress(
        WspMsgType msgType,
        ReadOnlySpan<byte> input)
    {
        int cap = Math.Max(input.Length + 128, 1024);
        byte[] buf = new byte[cap];
        int rc = wsp_deflate_compress(
            (byte)msgType,
            in PinOrSentinel(input),
            (nuint)input.Length,
            ref MemoryMarshal.GetArrayDataReference(buf),
            (nuint)buf.Length,
            out byte compressedFlag);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_deflate_compress));
        return (buf.AsSpan(0, rc).ToArray(), compressedFlag != 0);
    }

    /// <summary>Decompress RFC 1951 raw deflate bytes with bounded output length.</summary>
    public static byte[] DeflateDecompress(
        ReadOnlySpan<byte> input,
        int maxOutputBytes = DefaultMaxFrameBytes)
    {
        byte[] buf = new byte[Math.Max(maxOutputBytes, 1)];
        int rc = wsp_deflate_decompress(
            in PinOrSentinel(input),
            (nuint)input.Length,
            ref MemoryMarshal.GetArrayDataReference(buf),
            (nuint)buf.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_deflate_decompress));
        return buf.AsSpan(0, rc).ToArray();
    }

    /// <summary>Derive a 32-byte HKDF-SHA256 frame MAC key into <paramref name="keyOut32"/>.</summary>
    public static void DeriveFrameMacKey(
        ReadOnlySpan<byte> ikm,
        ReadOnlySpan<byte> sessionId,
        ulong authEpoch,
        Span<byte> keyOut32)
    {
        if (keyOut32.Length < FrameMacKeyLength)
            throw new ArgumentException($"Output key span must be at least {FrameMacKeyLength} bytes.", nameof(keyOut32));
        int rc = wsp_derive_frame_mac_key(
            in PinOrSentinel(ikm),
            (nuint)ikm.Length,
            in PinOrSentinel(sessionId),
            (nuint)sessionId.Length,
            authEpoch,
            ref MemoryMarshal.GetReference(keyOut32));
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_derive_frame_mac_key));
    }

    public static byte[] DeriveFrameMacKey(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> sessionId, ulong authEpoch)
    {
        byte[] key = new byte[FrameMacKeyLength];
        DeriveFrameMacKey(ikm, sessionId, authEpoch, key);
        return key;
    }

    public static byte[] DeriveFrameMacKey(ReadOnlySpan<byte> ikm, string sessionId, ulong authEpoch) =>
        DeriveFrameMacKey(ikm, Encoding.UTF8.GetBytes(sessionId), authEpoch);

    /// <summary>Compute the 16-byte direction-bound HMAC-SHA256 frame MAC tag into <paramref name="tagOut16"/>.</summary>
    public static void ComputeFrameMacTag(
        ReadOnlySpan<byte> key32,
        ReadOnlySpan<byte> sessionId,
        ulong authEpoch,
        WspMacDirection direction,
        ReadOnlySpan<byte> headerAndPayload,
        Span<byte> tagOut16)
    {
        if (key32.Length != FrameMacKeyLength)
            throw new ArgumentException($"Key must be exactly {FrameMacKeyLength} bytes.", nameof(key32));
        if (tagOut16.Length < FrameMacTagLength)
            throw new ArgumentException($"Tag span must be at least {FrameMacTagLength} bytes.", nameof(tagOut16));

        int rc = wsp_frame_mac_tag(
            in MemoryMarshal.GetReference(key32),
            in PinOrSentinel(sessionId),
            (nuint)sessionId.Length,
            authEpoch,
            (byte)direction,
            in PinOrSentinel(headerAndPayload),
            (nuint)headerAndPayload.Length,
            ref MemoryMarshal.GetReference(tagOut16));
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_frame_mac_tag));
    }

    public static byte[] ComputeFrameMacTag(
        ReadOnlySpan<byte> key32,
        ReadOnlySpan<byte> sessionId,
        ulong authEpoch,
        WspMacDirection direction,
        ReadOnlySpan<byte> headerAndPayload)
    {
        byte[] tag = new byte[FrameMacTagLength];
        ComputeFrameMacTag(key32, sessionId, authEpoch, direction, headerAndPayload, tag);
        return tag;
    }

    /// <summary>Verify a 16-byte direction-bound frame MAC tag. Returns <c>true</c> if valid, <c>false</c> if forged (<c>-4</c>).</summary>
    public static bool VerifyFrameMac(
        ReadOnlySpan<byte> key32,
        ReadOnlySpan<byte> sessionId,
        ulong authEpoch,
        WspMacDirection direction,
        ReadOnlySpan<byte> headerAndPayload,
        ReadOnlySpan<byte> tag16)
    {
        if (key32.Length != FrameMacKeyLength)
            throw new ArgumentException($"Key must be exactly {FrameMacKeyLength} bytes.", nameof(key32));
        if (tag16.Length != FrameMacTagLength)
            return false;

        int rc = wsp_frame_mac_verify(
            in MemoryMarshal.GetReference(key32),
            in PinOrSentinel(sessionId),
            (nuint)sessionId.Length,
            authEpoch,
            (byte)direction,
            in PinOrSentinel(headerAndPayload),
            (nuint)headerAndPayload.Length,
            in MemoryMarshal.GetReference(tag16));
        if (rc == 1)
            return true;
        if (rc == MacErrorForged)
            return false;
        throw new WspNativeException(rc, nameof(wsp_frame_mac_verify));
    }

    // =========================================================================
    // Hyper-Frontier ABI v1.3 Managed Wrappers (Zero-Alloc Span + Array Helpers)
    // =========================================================================

    /// <summary>Zero-allocation encode with <c>LzRansSuperCodec</c> into <paramref name="destination"/>.</summary>
    public static int SuperCodecEncode(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        out WspSuperCodecMode mode)
    {
        int rc = wsp_supercodec_encode(
            in PinOrSentinel(input),
            (nuint)input.Length,
            ref PinOrSentinel(destination),
            (nuint)destination.Length,
            out byte modeRaw);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_supercodec_encode));
        mode = (WspSuperCodecMode)modeRaw;
        return rc;
    }

    /// <summary>Encode bytes with <c>LzRansSuperCodec</c> (MDL-optimal across modes 0..3).</summary>
    public static WspSuperCodecResult SuperCodecEncode(ReadOnlySpan<byte> input)
    {
        int cap = Math.Max(input.Length + 64, 256);
        const int maxCap = 16 * 1024 * 1024;
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = wsp_supercodec_encode(
                in PinOrSentinel(input),
                (nuint)input.Length,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length,
                out byte modeRaw);
            if (rc == ErrCapTooSmall && cap < maxCap)
            {
                cap = Math.Min(cap * 2, maxCap);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, nameof(wsp_supercodec_encode));
            byte[] wire = rc == 0 ? Array.Empty<byte>() : buf.AsSpan(0, rc).ToArray();
            return new WspSuperCodecResult((WspSuperCodecMode)modeRaw, wire);
        }
    }

    /// <summary>Zero-allocation fail-closed decode of an <c>LzRansSuperCodec</c> payload into <paramref name="destination"/>.</summary>
    public static int SuperCodecDecode(
        ReadOnlySpan<byte> wire,
        int maxOutLen,
        Span<byte> destination)
    {
        if (maxOutLen < 0)
            throw new ArgumentOutOfRangeException(nameof(maxOutLen));
        int rc = wsp_supercodec_decode(
            in PinOrSentinel(wire),
            (nuint)wire.Length,
            (nuint)maxOutLen,
            ref PinOrSentinel(destination),
            (nuint)destination.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_supercodec_decode));
        return rc;
    }

    /// <summary>Fail-closed, decompression-bomb-proof decode of an <c>LzRansSuperCodec</c> wire payload.</summary>
    public static byte[] SuperCodecDecode(
        ReadOnlySpan<byte> wire,
        int maxOutLen = DefaultMaxFrameBytes)
    {
        if (maxOutLen < 0)
            throw new ArgumentOutOfRangeException(nameof(maxOutLen));
        int cap = Math.Min(Math.Max(wire.Length * 4, 256), Math.Max(maxOutLen, 1));
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = wsp_supercodec_decode(
                in PinOrSentinel(wire),
                (nuint)wire.Length,
                (nuint)maxOutLen,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length);
            if (rc == ErrCapTooSmall && cap < maxOutLen)
            {
                cap = Math.Min(cap * 2, maxOutLen);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, nameof(wsp_supercodec_decode));
            return rc == 0 ? Array.Empty<byte>() : buf.AsSpan(0, rc).ToArray();
        }
    }

    /// <summary>Compute the exact Padmé-Geodesic quantized bucket length for <paramref name="rawLen"/>.</summary>
    public static int PrivacyQuantizeLen(int rawLen, uint kMinShift = 4, uint sigBits = 0)
    {
        if (rawLen < 0)
            throw new ArgumentOutOfRangeException(nameof(rawLen));
        return checked((int)wsp_privacy_quantize_len((nuint)rawLen, kMinShift, sigBits));
    }

    /// <summary>Zero-allocation Padmé-Geodesic privacy framing into <paramref name="destination"/>.</summary>
    public static int PrivacyPadFrame(
        ReadOnlySpan<byte> payload,
        Span<byte> destination,
        uint kMinShift = 4,
        uint sigBits = 0)
    {
        int rc = wsp_privacy_pad_frame(
            in PinOrSentinel(payload),
            (nuint)payload.Length,
            kMinShift,
            sigBits,
            ref PinOrSentinel(destination),
            (nuint)destination.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_privacy_pad_frame));
        return rc;
    }

    /// <summary>Pad <paramref name="payload"/> into a Padmé-Geodesic privacy frame.</summary>
    public static byte[] PrivacyPadFrame(
        ReadOnlySpan<byte> payload,
        uint kMinShift = 4,
        uint sigBits = 0)
    {
        int targetLen = PrivacyQuantizeLen(payload.Length + 2, kMinShift, sigBits);
        byte[] buf = new byte[Math.Max(targetLen, 16)];
        int written = PrivacyPadFrame(payload, buf, kMinShift, sigBits);
        return written == buf.Length ? buf : buf.AsSpan(0, written).ToArray();
    }

    /// <summary>Zero-allocation fail-closed unpadding of a Padmé-Geodesic privacy frame into <paramref name="destination"/>.</summary>
    public static int PrivacyUnpadFrame(ReadOnlySpan<byte> frame, Span<byte> destination)
    {
        int rc = wsp_privacy_unpad_frame(
            in PinOrSentinel(frame),
            (nuint)frame.Length,
            ref PinOrSentinel(destination),
            (nuint)destination.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_privacy_unpad_frame));
        return rc;
    }

    /// <summary>Fail-closed unpadding of a Padmé-Geodesic privacy frame (rejects non-zero tamper).</summary>
    public static byte[] PrivacyUnpadFrame(ReadOnlySpan<byte> frame)
    {
        byte[] buf = new byte[Math.Max(frame.Length, 1)];
        int written = PrivacyUnpadFrame(frame, buf);
        return written == 0 ? Array.Empty<byte>() : buf.AsSpan(0, written).ToArray();
    }

    /// <summary>Zero-allocation encode of a compact binary <c>AiTokenFrame</c> into <paramref name="destination"/>.</summary>
    public static int AiEncodeToken(
        uint streamId,
        uint tokenSeq,
        uint tokenId,
        WspAiLane lane,
        WspAiFinishReason flags,
        ReadOnlySpan<byte> textUtf8,
        Span<byte> destination)
    {
        int rc = wsp_ai_encode_token(
            streamId,
            tokenSeq,
            tokenId,
            (byte)lane,
            (byte)flags,
            in PinOrSentinel(textUtf8),
            (nuint)textUtf8.Length,
            ref PinOrSentinel(destination),
            (nuint)destination.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_ai_encode_token));
        return rc;
    }

    /// <summary>Encode a compact binary <c>AiTokenFrame</c> from a UTF-8 string.</summary>
    public static byte[] AiEncodeToken(
        uint streamId,
        uint tokenSeq,
        uint tokenId,
        WspAiLane lane,
        WspAiFinishReason flags,
        string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] utf8 = Encoding.UTF8.GetBytes(text);
        byte[] buf = new byte[utf8.Length + 32];
        int written = AiEncodeToken(streamId, tokenSeq, tokenId, lane, flags, utf8, buf);
        return buf.AsSpan(0, written).ToArray();
    }

    /// <summary>Zero-allocation fail-closed decode of a binary <c>AiTokenFrame</c> into <paramref name="textOutUtf8"/>.</summary>
    public static int AiDecodeToken(
        ReadOnlySpan<byte> wire,
        out uint streamId,
        out uint tokenSeq,
        out uint tokenId,
        out WspAiLane lane,
        out WspAiFinishReason flags,
        Span<byte> textOutUtf8)
    {
        int rc = wsp_ai_decode_token(
            in PinOrSentinel(wire),
            (nuint)wire.Length,
            out streamId,
            out tokenSeq,
            out tokenId,
            out byte laneRaw,
            out byte flagsRaw,
            ref PinOrSentinel(textOutUtf8),
            (nuint)textOutUtf8.Length);
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_ai_decode_token));
        lane = (WspAiLane)laneRaw;
        flags = (WspAiFinishReason)flagsRaw;
        return rc;
    }

    /// <summary>Fail-closed decode of a binary <c>AiTokenFrame</c>.</summary>
    public static WspAiTokenFrame AiDecodeToken(ReadOnlySpan<byte> wire)
    {
        byte[] textBuf = new byte[Math.Max(wire.Length, 64)];
        int rc = wsp_ai_decode_token(
            in PinOrSentinel(wire),
            (nuint)wire.Length,
            out uint streamId,
            out uint tokenSeq,
            out uint tokenId,
            out byte laneRaw,
            out byte flagsRaw,
            ref MemoryMarshal.GetArrayDataReference(textBuf),
            (nuint)textBuf.Length);
        if (rc == ErrCapTooSmall)
        {
            textBuf = new byte[65_536 + 64];
            rc = wsp_ai_decode_token(
                in PinOrSentinel(wire),
                (nuint)wire.Length,
                out streamId,
                out tokenSeq,
                out tokenId,
                out laneRaw,
                out flagsRaw,
                ref MemoryMarshal.GetArrayDataReference(textBuf),
                (nuint)textBuf.Length);
        }
        if (rc < 0)
            throw new WspNativeException(rc, nameof(wsp_ai_decode_token));
        string text = rc == 0 ? string.Empty : Encoding.UTF8.GetString(textBuf, 0, rc);
        return new WspAiTokenFrame(
            streamId,
            tokenSeq,
            tokenId,
            (WspAiLane)laneRaw,
            (WspAiFinishReason)flagsRaw,
            text);
    }

    /// <summary>Run the live 3-epoch <c>PqDoubleRatchetPeer</c> (<c>X25519 + ML-KEM-768</c>) self-test and return JSON diagnostics.</summary>
    public static string PqRatchetSelfTestJson()
    {
        int cap = 2_048;
        const int maxCap = 65_536;
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = wsp_pq_ratchet_self_test(
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length);
            if (rc == ErrCapTooSmall && cap < maxCap)
            {
                cap = Math.Min(cap * 2, maxCap);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, nameof(wsp_pq_ratchet_self_test));
            return Encoding.UTF8.GetString(buf, 0, rc);
        }
    }
}

/// <summary>
/// Managed <see cref="IDisposable"/> client for a live Post-Quantum QUIC <c>wsp/1</c> connection
/// backed by the native C-ABI (<c>wsp_client_connect_quic</c> et al.).
/// </summary>
public sealed class WspQuicClient : IDisposable
{
    private const int MaxJsonBufferBytes = 4_194_304;
    private IntPtr _handle;

    private WspQuicClient(IntPtr handle)
    {
        _handle = handle;
    }

    ~WspQuicClient()
    {
        ReleaseHandle();
    }

    /// <summary>Connect to a live Post-Quantum QUIC <c>wsp/1</c> server.</summary>
    public static WspQuicClient Connect(
        string addr,
        string token,
        ReadOnlySpan<byte> caDerOrPem = default,
        uint timeoutMs = 5000)
    {
        ArgumentNullException.ThrowIfNull(addr);
        ArgumentNullException.ThrowIfNull(token);

        IntPtr handle = WspNative.wsp_client_connect_quic(
            addr,
            token,
            in WspNative.PinOrSentinel(caDerOrPem),
            (nuint)caDerOrPem.Length,
            timeoutMs);
        if (handle == IntPtr.Zero)
            throw new WspNativeException(WspNative.MacErrorForged, $"wsp_client_connect_quic failed for '{addr}'");

        return new WspQuicClient(handle);
    }

    /// <summary>Connect to a live Post-Quantum QUIC <c>wsp/1</c> server using a PEM CA certificate string.</summary>
    public static WspQuicClient Connect(
        string addr,
        string token,
        string caPem,
        uint timeoutMs = 5000)
    {
        ArgumentNullException.ThrowIfNull(caPem);
        return Connect(addr, token, Encoding.UTF8.GetBytes(caPem), timeoutMs);
    }

    /// <summary>Return live Post-Quantum TLS 1.3 handshake diagnostics as UTF-8 JSON.</summary>
    public string GetTlsInfoJson()
    {
        IntPtr handle = RequireOpenHandle();
        return InvokeJsonOut(
            nameof(WspNative.wsp_client_tls_info),
            initialCap: 8_192,
            (byte[] buf) => WspNative.wsp_client_tls_info(
                handle,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length));
    }

    /// <summary>Invoke a durable idempotent action over QUIC <c>wsp/1</c> and return the ActionRecord JSON.</summary>
    public string InvokeActionJson(string operationId, string action, string payloadJson)
    {
        ArgumentNullException.ThrowIfNull(operationId);
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(payloadJson);

        IntPtr handle = RequireOpenHandle();
        return InvokeJsonOut(
            nameof(WspNative.wsp_client_invoke_action),
            initialCap: 32_768,
            (byte[] buf) => WspNative.wsp_client_invoke_action(
                handle,
                operationId,
                action,
                payloadJson,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length));
    }

    /// <summary>Fetch a live quotes snapshot over QUIC <c>wsp/1</c> and return the SnapshotMsg JSON.</summary>
    public string SnapshotQuotesJson()
    {
        IntPtr handle = RequireOpenHandle();
        return InvokeJsonOut(
            nameof(WspNative.wsp_client_snapshot_quotes),
            initialCap: 131_072,
            (byte[] buf) => WspNative.wsp_client_snapshot_quotes(
                handle,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length));
    }

    /// <summary>Close the native QUIC connection and release its handle (idempotent).</summary>
    public void Dispose()
    {
        ReleaseHandle();
        GC.SuppressFinalize(this);
    }

    private IntPtr RequireOpenHandle()
    {
        IntPtr h = Volatile.Read(ref _handle);
        if (h == IntPtr.Zero)
            throw new ObjectDisposedException(nameof(WspQuicClient));
        return h;
    }

    private void ReleaseHandle()
    {
        IntPtr h = Interlocked.Exchange(ref _handle, IntPtr.Zero);
        if (h != IntPtr.Zero)
            WspNative.wsp_client_close(h);
    }

    private static string InvokeJsonOut(string fnName, int initialCap, Func<byte[], int> nativeCall)
    {
        int cap = initialCap;
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = nativeCall(buf);
            if (rc == WspNative.ErrCapTooSmall && cap < MaxJsonBufferBytes)
            {
                cap = Math.Min(cap * 2, MaxJsonBufferBytes);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, fnName);
            return Encoding.UTF8.GetString(buf, 0, rc);
        }
    }
}

/// <summary>
/// Managed <see cref="IDisposable"/> server for live greenfield <c>WSP-TP</c> UDP transport
/// (<c>X25519 + ML-KEM-768</c> + Adaptive Cauchy GF(256) FEC + GDVC).
/// </summary>
public sealed class WspTpServer : IDisposable
{
    private const int MaxAddrBufferBytes = 4_096;
    private IntPtr _handle;

    private WspTpServer(IntPtr handle)
    {
        _handle = handle;
    }

    ~WspTpServer()
    {
        ReleaseHandle();
    }

    /// <summary>Start a live <c>WSP-TP</c> UDP server bound to <paramref name="bindAddr"/> (defaults to <c>127.0.0.1:0</c>).</summary>
    public static WspTpServer Start(
        string? bindAddr = "127.0.0.1:0",
        bool fecEnabled = true,
        bool coalescing = true)
    {
        IntPtr handle = WspNative.wsp_tp_server_start(
            bindAddr,
            fecEnabled ? (byte)1 : (byte)0,
            coalescing ? (byte)1 : (byte)0);
        if (handle == IntPtr.Zero)
            throw new WspNativeException(
                WspNative.ErrNetwork,
                $"wsp_tp_server_start failed for '{bindAddr ?? "127.0.0.1:0"}'");

        return new WspTpServer(handle);
    }

    /// <summary>Return the bound UTF-8 <c>ip:port</c> address of this <c>WSP-TP</c> server.</summary>
    public string LocalAddr()
    {
        IntPtr handle = RequireOpenHandle();
        int cap = 128;
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = WspNative.wsp_tp_server_local_addr(
                handle,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length);
            if (rc == WspNative.ErrCapTooSmall && cap < MaxAddrBufferBytes)
            {
                cap = Math.Min(cap * 2, MaxAddrBufferBytes);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, nameof(WspNative.wsp_tp_server_local_addr));
            return Encoding.UTF8.GetString(buf, 0, rc);
        }
    }

    /// <summary>Shut down the live <c>WSP-TP</c> server and release its native handle (idempotent).</summary>
    public void Dispose()
    {
        ReleaseHandle();
        GC.SuppressFinalize(this);
    }

    private IntPtr RequireOpenHandle()
    {
        IntPtr h = Volatile.Read(ref _handle);
        if (h == IntPtr.Zero)
            throw new ObjectDisposedException(nameof(WspTpServer));
        return h;
    }

    private void ReleaseHandle()
    {
        IntPtr h = Interlocked.Exchange(ref _handle, IntPtr.Zero);
        if (h != IntPtr.Zero)
            WspNative.wsp_tp_server_close(h);
    }
}

/// <summary>
/// Managed <see cref="IDisposable"/> client for a live greenfield <c>WSP-TP</c> UDP session
/// (<c>X25519 + ML-KEM-768</c> 1-RTT PQ handshake + Adaptive Cauchy GF(256) FEC + GDVC).
/// </summary>
public sealed class WspTpClient : IDisposable
{
    private const int MaxBufferBytes = 4_194_304;
    private IntPtr _handle;

    private WspTpClient(IntPtr handle)
    {
        _handle = handle;
    }

    ~WspTpClient()
    {
        ReleaseHandle();
    }

    /// <summary>Connect to a live <c>WSP-TP</c> UDP server via 1-RTT <c>X25519 + ML-KEM-768</c> handshake.</summary>
    public static WspTpClient Connect(
        string addr,
        bool fecEnabled = true,
        bool coalescing = true,
        uint timeoutMs = 5000)
    {
        ArgumentNullException.ThrowIfNull(addr);

        IntPtr handle = WspNative.wsp_tp_client_connect(
            addr,
            fecEnabled ? (byte)1 : (byte)0,
            coalescing ? (byte)1 : (byte)0,
            timeoutMs);
        if (handle == IntPtr.Zero)
            throw new WspNativeException(
                WspNative.ErrNetwork,
                $"wsp_tp_client_connect failed for '{addr}'");

        return new WspTpClient(handle);
    }

    /// <summary>Return live <c>WSP-TP</c> PQ handshake diagnostics and transport stats as UTF-8 JSON.</summary>
    public string DiagnosticsJson()
    {
        IntPtr handle = RequireOpenHandle();
        int cap = 4_096;
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = WspNative.wsp_tp_client_diagnostics(
                handle,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length);
            if (rc == WspNative.ErrCapTooSmall && cap < MaxBufferBytes)
            {
                cap = Math.Min(cap * 2, MaxBufferBytes);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, nameof(WspNative.wsp_tp_client_diagnostics));
            return Encoding.UTF8.GetString(buf, 0, rc);
        }
    }

    /// <summary>Perform a live <c>WSP-TP</c> UDP echo roundtrip and return the exact echoed bytes.</summary>
    public byte[] Echo(ReadOnlySpan<byte> message)
    {
        IntPtr handle = RequireOpenHandle();
        int cap = Math.Max(message.Length + 64, 4_096);
        while (true)
        {
            byte[] buf = new byte[cap];
            int rc = WspNative.wsp_tp_client_echo(
                handle,
                in WspNative.PinOrSentinel(message),
                (nuint)message.Length,
                ref MemoryMarshal.GetArrayDataReference(buf),
                (nuint)buf.Length);
            if (rc == WspNative.ErrCapTooSmall && cap < MaxBufferBytes)
            {
                cap = Math.Min(cap * 2, MaxBufferBytes);
                continue;
            }
            if (rc < 0)
                throw new WspNativeException(rc, nameof(WspNative.wsp_tp_client_echo));
            return rc == 0 ? Array.Empty<byte>() : buf.AsSpan(0, rc).ToArray();
        }
    }

    /// <summary>Perform a live <c>WSP-TP</c> UDP echo roundtrip on a UTF-8 string.</summary>
    public string Echo(string message)
    {
        ArgumentNullException.ThrowIfNull(message);
        byte[] echoed = Echo(Encoding.UTF8.GetBytes(message));
        return Encoding.UTF8.GetString(echoed);
    }

    /// <summary>Close the live <c>WSP-TP</c> client session and release its native handle (idempotent).</summary>
    public void Dispose()
    {
        ReleaseHandle();
        GC.SuppressFinalize(this);
    }

    private IntPtr RequireOpenHandle()
    {
        IntPtr h = Volatile.Read(ref _handle);
        if (h == IntPtr.Zero)
            throw new ObjectDisposedException(nameof(WspTpClient));
        return h;
    }

    private void ReleaseHandle()
    {
        IntPtr h = Interlocked.Exchange(ref _handle, IntPtr.Zero);
        if (h != IntPtr.Zero)
            WspNative.wsp_tp_client_close(h);
    }
}
