//! WSP v1 (wsp/1) & WSP-TP Zero-Overhead Idiomatic Zig SDK — Universal C-ABI v1.3
//! (`32` exports, `0x00010003`, `caps = 0x3F`).
//!
//! Uses `@cImport("wsp.h")` and direct `extern "c"` bindings for all 32 exports:
//! wire framing, QuoteDelta, RFC 1951 deflate, HKDF/HMAC MAC, PQ QUIC `wsp/1`,
//! live `WSP-TP` UDP (`X25519 + ML-KEM-768` + Cauchy FEC + GDVC), `LzRansSuperCodec`,
//! Padme-Geodesic `PrivacyShaper`, `AiTokenFrame`, and `PqDoubleRatchet`.

const std = @import("std");

pub const c = @cImport({
    @cInclude("wsp.h");
});

pub const ABI_VERSION: u32 = 0x00010003;
pub const abi_version_expected: u32 = ABI_VERSION;
pub const cap_codec: u64 = c.WSP_CAP_CODEC;
pub const cap_pq_tokens: u64 = c.WSP_CAP_PQ_TOKENS;
pub const cap_quic_client: u64 = c.WSP_CAP_QUIC_CLIENT;
pub const cap_batch_delta: u64 = c.WSP_CAP_BATCH_DELTA;
pub const cap_wsp_tp: u64 = 1 << 4;
pub const cap_hyper_frontier: u64 = 1 << 5;
pub const cap_all_v1_3: u64 = 0x3F;
pub const wire_version_v1: u8 = c.WSP_WIRE_VERSION_V1;
pub const frame_mac_tag_len: usize = c.WSP_FRAME_MAC_TAG_LEN;
pub const frame_mac_key_len: usize = c.WSP_FRAME_MAC_KEY_LEN;
pub const quote_delta_max_len: usize = c.WSP_QUOTE_DELTA_MAX_LEN;
pub const default_max_buffer_bytes: usize = 16 * 1024 * 1024;

/// Direct zero-overhead `extern "c"` bindings for `WSP-TP` (18..=24) & Hyper-Frontier v1.3 (25..=32).
pub const extern_abi = struct {
    pub const TpServerHandle = opaque {};
    pub const TpClientHandle = opaque {};

    // 18..=24: Live Greenfield WSP-TP UDP Transport
    pub extern "c" fn wsp_tp_server_start(
        bind_addr_utf8: ?[*:0]const u8,
        fec_enabled: u8,
        coalescing: u8,
    ) ?*TpServerHandle;
    pub extern "c" fn wsp_tp_server_local_addr(
        server: *const TpServerHandle,
        out_utf8: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_tp_server_close(server: ?*TpServerHandle) void;
    pub extern "c" fn wsp_tp_client_connect(
        addr_utf8: [*:0]const u8,
        fec_enabled: u8,
        coalescing: u8,
        timeout_ms: u32,
    ) ?*TpClientHandle;
    pub extern "c" fn wsp_tp_client_diagnostics(
        client: *const TpClientHandle,
        out_json: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_tp_client_echo(
        client: *TpClientHandle,
        msg_ptr: [*]const u8,
        msg_len: usize,
        out_buf: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_tp_client_close(client: ?*TpClientHandle) void;

    // 25..=32: Hyper-Frontier ABI v1.3
    pub extern "c" fn wsp_supercodec_encode(
        in_ptr: [*]const u8,
        in_len: usize,
        out_buf: [*]u8,
        out_cap: usize,
        out_mode: ?*u8,
    ) i32;
    pub extern "c" fn wsp_supercodec_decode(
        wire_ptr: [*]const u8,
        wire_len: usize,
        max_out_len: usize,
        out_buf: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_privacy_quantize_len(
        raw_len: usize,
        k_min_shift: u32,
        sig_bits: u32,
    ) usize;
    pub extern "c" fn wsp_privacy_pad_frame(
        payload_ptr: [*]const u8,
        payload_len: usize,
        k_min_shift: u32,
        sig_bits: u32,
        out_buf: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_privacy_unpad_frame(
        frame_ptr: [*]const u8,
        frame_len: usize,
        out_buf: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_ai_encode_token(
        stream_id: u32,
        token_seq: u32,
        token_id: u32,
        lane: u8,
        flags: u8,
        text_ptr: [*]const u8,
        text_len: usize,
        out_buf: [*]u8,
        out_cap: usize,
    ) i32;
    pub extern "c" fn wsp_ai_decode_token(
        wire_ptr: [*]const u8,
        wire_len: usize,
        out_stream_id: ?*u32,
        out_token_seq: ?*u32,
        out_token_id: ?*u32,
        out_lane: ?*u8,
        out_flags: ?*u8,
        out_text: [*]u8,
        out_text_cap: usize,
    ) i32;
    pub extern "c" fn wsp_pq_ratchet_self_test(
        out_json: [*]u8,
        out_cap: usize,
    ) i32;
};

pub const MacKey = [frame_mac_key_len]u8;
pub const MacTag = [frame_mac_tag_len]u8;

pub const WspError = error{
    NullPointer,
    CapacityTooSmall,
    InvalidInput,
    AuthFailed,
    NetworkError,
    ConnectFailed,
    ClientClosed,
    UnknownNativeError,
    OutOfMemory,
};

pub const MsgType = enum(u8) {
    auth = c.WSP_MSG_AUTH,
    auth_ok = c.WSP_MSG_AUTH_OK,
    subscribe = c.WSP_MSG_SUBSCRIBE,
    snapshot = c.WSP_MSG_SNAPSHOT,
    patch = c.WSP_MSG_PATCH,
    reset = c.WSP_MSG_RESET,
    unsubscribe = c.WSP_MSG_UNSUBSCRIBE,
    invoke = c.WSP_MSG_INVOKE,
    action_status = c.WSP_MSG_ACTION_STATUS,
    ai_context_op = c.WSP_MSG_AI_CONTEXT_OP,
    ai_invoke = c.WSP_MSG_AI_INVOKE,
    ai_event = c.WSP_MSG_AI_EVENT,
    ai_cancel = c.WSP_MSG_AI_CANCEL,
    cursor_ack = c.WSP_MSG_CURSOR_ACK,
    err = c.WSP_MSG_ERROR,
    heartbeat = c.WSP_MSG_HEARTBEAT,
    flow_credit = c.WSP_MSG_FLOW_CREDIT,
    session_resume = c.WSP_MSG_SESSION_RESUME,
    snapshot_chunk = c.WSP_MSG_SNAPSHOT_CHUNK,
};

pub const FrameFlags = struct {
    pub const none: u8 = 0x00;
    pub const has_extensions: u8 = c.WSP_FLAG_HAS_EXTENSIONS;
    pub const binary_payload: u8 = c.WSP_FLAG_BINARY_PAYLOAD;
    pub const compressed: u8 = c.WSP_FLAG_COMPRESSED;
    pub const delta_record: u8 = c.WSP_FLAG_DELTA_RECORD;
    pub const interactive_priority: u8 = c.WSP_FLAG_INTERACTIVE_PRIORITY;
    pub const authenticated_mac: u8 = c.WSP_FLAG_AUTHENTICATED_MAC;
};

pub const MacDirection = enum(u8) {
    client_to_server = c.WSP_DIR_CLIENT_TO_SERVER,
    server_to_client = c.WSP_DIR_SERVER_TO_CLIENT,
};

pub const Frame = struct {
    msg_type: u8,
    flags: u8,
    stream_op_id: u64,
    epoch_seq: u64,
    payload: []u8,

    pub fn deinit(self: *Frame, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.payload = &.{};
    }
};

pub const Quote = struct {
    bid: i64,
    ask: i64,
    last: i64,
    vol: u64,
    ts: u64,
    seq: u64,
};

pub const CompressedPayload = struct {
    bytes: []u8,
    compressed: bool,

    pub fn deinit(self: *CompressedPayload, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.bytes = &.{};
    }
};

pub const SuperCodecMode = enum(u8) {
    raw_bypass = 0,
    order0_rans = 1,
    delta_zigzag_rans = 2,
    lz77_multi_rans = 3,
};

pub const SuperCodecEncoded = struct {
    bytes: []u8,
    mode: SuperCodecMode,

    pub fn deinit(self: *SuperCodecEncoded, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.bytes = &.{};
    }
};

pub const AiLane = enum(u8) {
    critical_control = 0,
    token_stream = 1,
    agent_rpc = 2,
    bulk_tensor = 3,
};

pub const AiFinishReason = enum(u8) {
    none = 0,
    stop = 1,
    length = 2,
    tool_call = 3,
    cancelled = 4,
    err = 5,
};

pub const AiToken = struct {
    stream_id: u32,
    token_seq: u32,
    token_id: u32,
    lane: AiLane,
    finish: AiFinishReason,
    text: []u8,

    pub fn deinit(self: *AiToken, allocator: std.mem.Allocator) void {
        allocator.free(self.text);
        self.text = &.{};
    }
};

fn mapNativeRc(rc: i32) WspError {
    return switch (rc) {
        c.WSP_ERR_NULL_PTR => error.NullPointer,
        c.WSP_ERR_CAP_TOO_SMALL => error.CapacityTooSmall,
        c.WSP_ERR_INVALID_INPUT => error.InvalidInput,
        c.WSP_ERR_AUTH_FAILED => error.AuthFailed,
        c.WSP_ERR_NETWORK => error.NetworkError,
        else => error.UnknownNativeError,
    };
}

var empty_sentinel: [1]u8 = .{0};

inline fn safePtr(slice: []const u8) [*]const u8 {
    return if (slice.len == 0) &empty_sentinel else slice.ptr;
}

pub fn abiVersion() u32 {
    return c.wsp_abi_version();
}

pub fn abiCapabilities() u64 {
    return c.wsp_abi_capabilities();
}

pub fn pqSelfcheck() WspError!bool {
    const rc = c.wsp_pq_selfcheck();
    if (rc == 1) return true;
    if (rc == c.WSP_ERR_AUTH_FAILED) return false;
    return mapNativeRc(rc);
}

/// Zero-allocation frame encoder into caller-provided `out_buf`.
pub fn encodeFrameBuf(
    msg_type: MsgType,
    flags: u8,
    stream_op_id: u64,
    epoch_seq: u64,
    payload: []const u8,
    out_buf: []u8,
) WspError![]u8 {
    const rc = c.wsp_encode_frame_v1(
        @intFromEnum(msg_type),
        flags,
        stream_op_id,
        epoch_seq,
        safePtr(payload),
        payload.len,
        out_buf.ptr,
        out_buf.len,
    );
    if (rc < 0) return mapNativeRc(rc);
    return out_buf[0..@intCast(rc)];
}

pub fn encodeFrame(
    allocator: std.mem.Allocator,
    msg_type: MsgType,
    flags: u8,
    stream_op_id: u64,
    epoch_seq: u64,
    payload: []const u8,
) WspError![]u8 {
    var cap: usize = @max(payload.len + 48, 64);
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = c.wsp_encode_frame_v1(
            @intFromEnum(msg_type),
            flags,
            stream_op_id,
            epoch_seq,
            safePtr(payload),
            payload.len,
            buf.ptr,
            buf.len,
        );
        if (rc >= 0) {
            const written: usize = @intCast(rc);
            return allocator.realloc(buf, written);
        }
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

pub fn decodeFrame(allocator: std.mem.Allocator, frame_bytes: []const u8) WspError!Frame {
    var msg_type: u8 = 0;
    var flags: u8 = 0;
    var stream_op_id: u64 = 0;
    var epoch_seq: u64 = 0;

    var cap: usize = @max(frame_bytes.len, 64);
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = c.wsp_decode_frame_v1(
            safePtr(frame_bytes),
            frame_bytes.len,
            &msg_type,
            &flags,
            &stream_op_id,
            &epoch_seq,
            buf.ptr,
            buf.len,
        );
        if (rc >= 0) {
            const written: usize = @intCast(rc);
            const payload = try allocator.realloc(buf, written);
            return Frame{
                .msg_type = msg_type,
                .flags = flags,
                .stream_op_id = stream_op_id,
                .epoch_seq = epoch_seq,
                .payload = payload,
            };
        }
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

/// Zero-allocation quote delta encoder into caller-provided `out_buf` (at least 61 bytes).
pub fn encodeQuoteDeltaBuf(prev: Quote, curr: Quote, out_buf: []u8) WspError![]u8 {
    const rc = c.wsp_encode_quote_delta(
        prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
        curr.bid, curr.ask, curr.last, curr.vol, curr.ts, curr.seq,
        out_buf.ptr, out_buf.len,
    );
    if (rc < 0) return mapNativeRc(rc);
    return out_buf[0..@intCast(rc)];
}

pub fn encodeQuoteDelta(allocator: std.mem.Allocator, prev: Quote, curr: Quote) WspError![]u8 {
    var stack_buf: [quote_delta_max_len]u8 = undefined;
    const encoded = try encodeQuoteDeltaBuf(prev, curr, &stack_buf);
    return allocator.dupe(u8, encoded);
}

pub fn decodeQuoteDelta(delta_bytes: []const u8, prev: Quote) WspError!Quote {
    var out: Quote = undefined;
    const rc = c.wsp_decode_quote_delta(
        safePtr(delta_bytes),
        delta_bytes.len,
        prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
        &out.bid, &out.ask, &out.last, &out.vol, &out.ts, &out.seq,
    );
    if (rc < 0) return mapNativeRc(rc);
    return out;
}

pub fn deflateCompress(
    allocator: std.mem.Allocator,
    msg_type: MsgType,
    input: []const u8,
) WspError!CompressedPayload {
    var cap: usize = @max(input.len + 64, 256);
    var comp_flag: u8 = 0;
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = c.wsp_deflate_compress(
            @intFromEnum(msg_type),
            safePtr(input),
            input.len,
            buf.ptr,
            buf.len,
            &comp_flag,
        );
        if (rc >= 0) {
            const written: usize = @intCast(rc);
            return CompressedPayload{
                .bytes = try allocator.realloc(buf, written),
                .compressed = comp_flag != 0,
            };
        }
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

pub fn deflateDecompress(
    allocator: std.mem.Allocator,
    input: []const u8,
    max_output_cap: usize,
) WspError![]u8 {
    var cap: usize = @min(@max(input.len * 4, 256), max_output_cap);
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = c.wsp_deflate_decompress(
            safePtr(input),
            input.len,
            buf.ptr,
            buf.len,
        );
        if (rc >= 0) {
            const written: usize = @intCast(rc);
            return allocator.realloc(buf, written);
        }
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < max_output_cap) {
            cap = @min(cap * 2, max_output_cap);
            continue;
        }
        return mapNativeRc(rc);
    }
}

pub fn deriveFrameMacKey(ikm: []const u8, session_id: []const u8, auth_epoch: u64) WspError!MacKey {
    var key: MacKey = undefined;
    const rc = c.wsp_derive_frame_mac_key(
        safePtr(ikm),
        ikm.len,
        safePtr(session_id),
        session_id.len,
        auth_epoch,
        &key,
    );
    if (rc < 0) return mapNativeRc(rc);
    return key;
}

pub fn frameMacTag(
    key: MacKey,
    session_id: []const u8,
    auth_epoch: u64,
    direction: MacDirection,
    header_and_payload: []const u8,
) WspError!MacTag {
    var tag: MacTag = undefined;
    const rc = c.wsp_frame_mac_tag(
        &key,
        safePtr(session_id),
        session_id.len,
        auth_epoch,
        @intFromEnum(direction),
        safePtr(header_and_payload),
        header_and_payload.len,
        &tag,
    );
    if (rc < 0) return mapNativeRc(rc);
    return tag;
}

pub fn frameMacVerify(
    key: MacKey,
    session_id: []const u8,
    auth_epoch: u64,
    direction: MacDirection,
    header_and_payload: []const u8,
    tag: MacTag,
) WspError!bool {
    const rc = c.wsp_frame_mac_verify(
        &key,
        safePtr(session_id),
        session_id.len,
        auth_epoch,
        @intFromEnum(direction),
        safePtr(header_and_payload),
        header_and_payload.len,
        &tag,
    );
    if (rc == 1) return true;
    if (rc == c.WSP_ERR_AUTH_FAILED) return false;
    return mapNativeRc(rc);
}

/// Idiomatic Zig Post-Quantum QUIC `wsp/1` client (`defer client.deinit();`).
pub const QuicClient = struct {
    handle: ?*c.WspClientHandle = null,

    pub fn connect(
        addr_utf8: [:0]const u8,
        token_utf8: [:0]const u8,
        ca_der_or_pem: ?[]const u8,
        timeout_ms: u32,
    ) WspError!QuicClient {
        const ca_ptr: ?[*]const u8 = if (ca_der_or_pem) |ca| (if (ca.len > 0) ca.ptr else null) else null;
        const ca_len: usize = if (ca_der_or_pem) |ca| ca.len else 0;
        const raw = c.wsp_client_connect_quic(addr_utf8.ptr, token_utf8.ptr, ca_ptr, ca_len, timeout_ms);
        if (raw == null) return error.ConnectFailed;
        return QuicClient{ .handle = raw };
    }

    pub fn deinit(self: *QuicClient) void {
        if (self.handle) |h| {
            c.wsp_client_close(h);
            self.handle = null;
        }
    }

    pub fn isOpen(self: *const QuicClient) bool {
        return self.handle != null;
    }

    pub fn tlsInfoJson(self: *const QuicClient, allocator: std.mem.Allocator) WspError![]u8 {
        const h = self.handle orelse return error.ClientClosed;
        var cap: usize = 1024;
        while (true) {
            const buf = try allocator.alloc(u8, cap);
            const rc = c.wsp_client_tls_info(h, buf.ptr, buf.len);
            if (rc >= 0) {
                return allocator.realloc(buf, @intCast(rc));
            }
            allocator.free(buf);
            if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
                cap = @min(cap * 2, default_max_buffer_bytes);
                continue;
            }
            return mapNativeRc(rc);
        }
    }

    pub fn invokeAction(
        self: *const QuicClient,
        allocator: std.mem.Allocator,
        op_id_utf8: [:0]const u8,
        action_utf8: [:0]const u8,
        payload_json_utf8: [:0]const u8,
    ) WspError![]u8 {
        const h = self.handle orelse return error.ClientClosed;
        var cap: usize = 4096;
        while (true) {
            const buf = try allocator.alloc(u8, cap);
            const rc = c.wsp_client_invoke_action(
                h,
                op_id_utf8.ptr,
                action_utf8.ptr,
                payload_json_utf8.ptr,
                buf.ptr,
                buf.len,
            );
            if (rc >= 0) {
                return allocator.realloc(buf, @intCast(rc));
            }
            allocator.free(buf);
            if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
                cap = @min(cap * 2, default_max_buffer_bytes);
                continue;
            }
            return mapNativeRc(rc);
        }
    }

    pub fn snapshotQuotesJson(self: *const QuicClient, allocator: std.mem.Allocator) WspError![]u8 {
        const h = self.handle orelse return error.ClientClosed;
        var cap: usize = 8192;
        while (true) {
            const buf = try allocator.alloc(u8, cap);
            const rc = c.wsp_client_snapshot_quotes(h, buf.ptr, buf.len);
            if (rc >= 0) {
                return allocator.realloc(buf, @intCast(rc));
            }
            allocator.free(buf);
            if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
                cap = @min(cap * 2, default_max_buffer_bytes);
                continue;
            }
            return mapNativeRc(rc);
        }
    }
};

// ============================================================================
// Live Greenfield WSP-TP UDP Transport (Exports 18..=24)
// ============================================================================

pub const TpServer = struct {
    handle: ?*extern_abi.TpServerHandle = null,

    pub fn start(bind_addr_utf8: ?[:0]const u8, fec_enabled: bool, coalescing: bool) WspError!TpServer {
        const addr_ptr: ?[*:0]const u8 = if (bind_addr_utf8) |a| a.ptr else null;
        const raw = extern_abi.wsp_tp_server_start(
            addr_ptr,
            if (fec_enabled) 1 else 0,
            if (coalescing) 1 else 0,
        );
        if (raw == null) return error.NetworkError;
        return TpServer{ .handle = raw };
    }

    pub fn deinit(self: *TpServer) void {
        if (self.handle) |h| {
            extern_abi.wsp_tp_server_close(h);
            self.handle = null;
        }
    }

    pub fn isOpen(self: *const TpServer) bool {
        return self.handle != null;
    }

    pub fn localAddr(self: *const TpServer, allocator: std.mem.Allocator) WspError![]u8 {
        const h = self.handle orelse return error.ClientClosed;
        var cap: usize = 128;
        while (true) {
            const buf = try allocator.alloc(u8, cap);
            const rc = extern_abi.wsp_tp_server_local_addr(h, buf.ptr, buf.len);
            if (rc >= 0) return allocator.realloc(buf, @intCast(rc));
            allocator.free(buf);
            if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
                cap = @min(cap * 2, default_max_buffer_bytes);
                continue;
            }
            return mapNativeRc(rc);
        }
    }
};

pub const TpClient = struct {
    handle: ?*extern_abi.TpClientHandle = null,

    pub fn connect(
        addr_utf8: [:0]const u8,
        fec_enabled: bool,
        coalescing: bool,
        timeout_ms: u32,
    ) WspError!TpClient {
        const raw = extern_abi.wsp_tp_client_connect(
            addr_utf8.ptr,
            if (fec_enabled) 1 else 0,
            if (coalescing) 1 else 0,
            timeout_ms,
        );
        if (raw == null) return error.ConnectFailed;
        return TpClient{ .handle = raw };
    }

    pub fn deinit(self: *TpClient) void {
        if (self.handle) |h| {
            extern_abi.wsp_tp_client_close(h);
            self.handle = null;
        }
    }

    pub fn isOpen(self: *const TpClient) bool {
        return self.handle != null;
    }

    pub fn diagnosticsJson(self: *const TpClient, allocator: std.mem.Allocator) WspError![]u8 {
        const h = self.handle orelse return error.ClientClosed;
        var cap: usize = 4096;
        while (true) {
            const buf = try allocator.alloc(u8, cap);
            const rc = extern_abi.wsp_tp_client_diagnostics(h, buf.ptr, buf.len);
            if (rc >= 0) return allocator.realloc(buf, @intCast(rc));
            allocator.free(buf);
            if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
                cap = @min(cap * 2, default_max_buffer_bytes);
                continue;
            }
            return mapNativeRc(rc);
        }
    }

    pub fn echo(self: *TpClient, allocator: std.mem.Allocator, msg: []const u8) WspError![]u8 {
        const h = self.handle orelse return error.ClientClosed;
        var cap: usize = @max(msg.len + 64, 4096);
        while (true) {
            const buf = try allocator.alloc(u8, cap);
            const rc = extern_abi.wsp_tp_client_echo(h, safePtr(msg), msg.len, buf.ptr, buf.len);
            if (rc >= 0) return allocator.realloc(buf, @intCast(rc));
            allocator.free(buf);
            if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
                cap = @min(cap * 2, default_max_buffer_bytes);
                continue;
            }
            return mapNativeRc(rc);
        }
    }
};

// ============================================================================
// Hyper-Frontier ABI v1.3 Zero-Overhead Slice Wrappers (Exports 25..=32)
// ============================================================================

/// 25. Zero-allocation `LzRansSuperCodec` encode into caller-provided `out_buf`.
pub fn supercodecEncodeBuf(input: []const u8, out_buf: []u8, out_mode: ?*SuperCodecMode) WspError![]u8 {
    var mode_raw: u8 = 0;
    const rc = extern_abi.wsp_supercodec_encode(
        safePtr(input),
        input.len,
        out_buf.ptr,
        out_buf.len,
        &mode_raw,
    );
    if (rc < 0) return mapNativeRc(rc);
    if (out_mode) |m| {
        m.* = std.meta.intToEnum(SuperCodecMode, mode_raw) catch return error.InvalidInput;
    }
    return out_buf[0..@intCast(rc)];
}

pub fn supercodecEncode(allocator: std.mem.Allocator, input: []const u8) WspError!SuperCodecEncoded {
    var cap: usize = @max(input.len + 64, 256);
    var mode_raw: u8 = 0;
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = extern_abi.wsp_supercodec_encode(safePtr(input), input.len, buf.ptr, buf.len, &mode_raw);
        if (rc >= 0) {
            const mode = std.meta.intToEnum(SuperCodecMode, mode_raw) catch {
                allocator.free(buf);
                return error.InvalidInput;
            };
            return SuperCodecEncoded{
                .bytes = try allocator.realloc(buf, @intCast(rc)),
                .mode = mode,
            };
        }
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

/// 26. Fail-closed, decompression-bomb-proof decode of an `LzRansSuperCodec` wire payload.
pub fn supercodecDecode(
    allocator: std.mem.Allocator,
    wire: []const u8,
    max_out_len: usize,
) WspError![]u8 {
    var cap: usize = @min(@max(wire.len * 4, 256), max_out_len);
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = extern_abi.wsp_supercodec_decode(safePtr(wire), wire.len, max_out_len, buf.ptr, buf.len);
        if (rc >= 0) return allocator.realloc(buf, @intCast(rc));
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < max_out_len) {
            cap = @min(cap * 2, max_out_len);
            continue;
        }
        return mapNativeRc(rc);
    }
}

/// 27. Compute the exact Padme-Geodesic quantized length bucket for `raw_len`.
pub fn privacyQuantizeLen(raw_len: usize, k_min_shift: u32, sig_bits: u32) usize {
    return extern_abi.wsp_privacy_quantize_len(raw_len, k_min_shift, sig_bits);
}

/// 28. Zero-allocation Padme-Geodesic privacy frame padding into `out_buf`.
pub fn privacyPadFrameBuf(
    payload: []const u8,
    k_min_shift: u32,
    sig_bits: u32,
    out_buf: []u8,
) WspError![]u8 {
    const rc = extern_abi.wsp_privacy_pad_frame(
        safePtr(payload),
        payload.len,
        k_min_shift,
        sig_bits,
        out_buf.ptr,
        out_buf.len,
    );
    if (rc < 0) return mapNativeRc(rc);
    return out_buf[0..@intCast(rc)];
}

pub fn privacyPadFrame(
    allocator: std.mem.Allocator,
    payload: []const u8,
    k_min_shift: u32,
    sig_bits: u32,
) WspError![]u8 {
    const target = @max(privacyQuantizeLen(payload.len + 2, k_min_shift, sig_bits), 64);
    const buf = try allocator.alloc(u8, target);
    const rc = extern_abi.wsp_privacy_pad_frame(
        safePtr(payload),
        payload.len,
        k_min_shift,
        sig_bits,
        buf.ptr,
        buf.len,
    );
    if (rc < 0) {
        allocator.free(buf);
        return mapNativeRc(rc);
    }
    return allocator.realloc(buf, @intCast(rc));
}

/// 29. Zero-allocation fail-closed Padme-Geodesic privacy frame unpadding into `out_buf`.
pub fn privacyUnpadFrameBuf(frame: []const u8, out_buf: []u8) WspError![]u8 {
    const rc = extern_abi.wsp_privacy_unpad_frame(safePtr(frame), frame.len, out_buf.ptr, out_buf.len);
    if (rc < 0) return mapNativeRc(rc);
    return out_buf[0..@intCast(rc)];
}

pub fn privacyUnpadFrame(allocator: std.mem.Allocator, frame: []const u8) WspError![]u8 {
    const cap: usize = @max(frame.len, 64);
    const buf = try allocator.alloc(u8, cap);
    const rc = extern_abi.wsp_privacy_unpad_frame(safePtr(frame), frame.len, buf.ptr, buf.len);
    if (rc < 0) {
        allocator.free(buf);
        return mapNativeRc(rc);
    }
    return allocator.realloc(buf, @intCast(rc));
}

/// 30. Zero-allocation `AiTokenFrame` encoder into `out_buf`.
pub fn aiEncodeTokenBuf(
    stream_id: u32,
    token_seq: u32,
    token_id: u32,
    lane: AiLane,
    finish: AiFinishReason,
    text: []const u8,
    out_buf: []u8,
) WspError![]u8 {
    const rc = extern_abi.wsp_ai_encode_token(
        stream_id,
        token_seq,
        token_id,
        @intFromEnum(lane),
        @intFromEnum(finish),
        safePtr(text),
        text.len,
        out_buf.ptr,
        out_buf.len,
    );
    if (rc < 0) return mapNativeRc(rc);
    return out_buf[0..@intCast(rc)];
}

pub fn aiEncodeToken(
    allocator: std.mem.Allocator,
    stream_id: u32,
    token_seq: u32,
    token_id: u32,
    lane: AiLane,
    finish: AiFinishReason,
    text: []const u8,
) WspError![]u8 {
    var cap: usize = @max(text.len + 32, 64);
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = extern_abi.wsp_ai_encode_token(
            stream_id,
            token_seq,
            token_id,
            @intFromEnum(lane),
            @intFromEnum(finish),
            safePtr(text),
            text.len,
            buf.ptr,
            buf.len,
        );
        if (rc >= 0) return allocator.realloc(buf, @intCast(rc));
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

/// 31. Fail-closed decode of a binary `AiTokenFrame`.
pub fn aiDecodeToken(allocator: std.mem.Allocator, wire: []const u8) WspError!AiToken {
    var stream_id: u32 = 0;
    var token_seq: u32 = 0;
    var token_id: u32 = 0;
    var lane_raw: u8 = 0;
    var flags_raw: u8 = 0;
    var cap: usize = @max(wire.len, 64);
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = extern_abi.wsp_ai_decode_token(
            safePtr(wire),
            wire.len,
            &stream_id,
            &token_seq,
            &token_id,
            &lane_raw,
            &flags_raw,
            buf.ptr,
            buf.len,
        );
        if (rc >= 0) {
            const lane = std.meta.intToEnum(AiLane, lane_raw) catch {
                allocator.free(buf);
                return error.InvalidInput;
            };
            const finish = std.meta.intToEnum(AiFinishReason, flags_raw) catch {
                allocator.free(buf);
                return error.InvalidInput;
            };
            return AiToken{
                .stream_id = stream_id,
                .token_seq = token_seq,
                .token_id = token_id,
                .lane = lane,
                .finish = finish,
                .text = try allocator.realloc(buf, @intCast(rc)),
            };
        }
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

/// 32. Run live 3-epoch `PqDoubleRatchetPeer` (`X25519 + ML-KEM-768` + AES-256-GCM) self-test.
pub fn pqRatchetSelfTestJson(allocator: std.mem.Allocator) WspError![]u8 {
    var cap: usize = 4096;
    while (true) {
        const buf = try allocator.alloc(u8, cap);
        const rc = extern_abi.wsp_pq_ratchet_self_test(buf.ptr, buf.len);
        if (rc >= 0) return allocator.realloc(buf, @intCast(rc));
        allocator.free(buf);
        if (rc == c.WSP_ERR_CAP_TOO_SMALL and cap < default_max_buffer_bytes) {
            cap = @min(cap * 2, default_max_buffer_bytes);
            continue;
        }
        return mapNativeRc(rc);
    }
}

test "wsp/1 ABI v1.3 Hyper-Frontier & WSP-TP bindings" {
    const alloc = std.testing.allocator;
    try std.testing.expectEqual(ABI_VERSION, abiVersion());
    try std.testing.expectEqual(cap_all_v1_3, abiCapabilities());

    const raw = "WSP Hyper-Frontier Zig LzRansSuperCodec test payload repeated repeated repeated!";
    var enc = try supercodecEncode(alloc, raw);
    defer enc.deinit(alloc);
    const dec = try supercodecDecode(alloc, enc.bytes, 4096);
    defer alloc.free(dec);
    try std.testing.expectEqualStrings(raw, dec);

    const padded = try privacyPadFrame(alloc, "secret-token", 4, 0);
    defer alloc.free(padded);
    const unpadded = try privacyUnpadFrame(alloc, padded);
    defer alloc.free(unpadded);
    try std.testing.expectEqualStrings("secret-token", unpadded);

    const tok_wire = try aiEncodeToken(alloc, 1, 0, 42, .token_stream, .stop, "hello zig");
    defer alloc.free(tok_wire);
    var tok = try aiDecodeToken(alloc, tok_wire);
    defer tok.deinit(alloc);
    try std.testing.expectEqualStrings("hello zig", tok.text);

    const ratchet_json = try pqRatchetSelfTestJson(alloc);
    defer alloc.free(ratchet_json);
    try std.testing.expect(std.mem.indexOf(u8, ratchet_json, "\"passed\":true") != null);
}

test "wsp/1 codec, quote delta, deflate, MAC, and PQ self-check" {
    const alloc = std.testing.allocator;
    try std.testing.expectEqual(abi_version_expected, abiVersion());

    const payload = "hello-wsp1-zig";
    const wire = try encodeFrame(alloc, .heartbeat, FrameFlags.binary_payload, 42, 7, payload);
    defer alloc.free(wire);

    var decoded = try decodeFrame(alloc, wire);
    defer decoded.deinit(alloc);
    try std.testing.expectEqual(@intFromEnum(MsgType.heartbeat), decoded.msg_type);
    try std.testing.expectEqual(@as(u64, 42), decoded.stream_op_id);
    try std.testing.expectEqualStrings(payload, decoded.payload);

    const prev = Quote{ .bid = 10000, .ask = 10004, .last = 10002, .vol = 1000, .ts = 1700000000000, .seq = 100 };
    const curr = Quote{ .bid = 10003, .ask = 10007, .last = 10005, .vol = 1050, .ts = 1700000000050, .seq = 101 };
    const delta = try encodeQuoteDelta(alloc, prev, curr);
    defer alloc.free(delta);
    const restored = try decodeQuoteDelta(delta, prev);
    try std.testing.expectEqual(curr, restored);

    const key = try deriveFrameMacKey("wsp1-session-master-ikm-material", "00112233445566778899aabbccddeeff", 7);
    const tag = try frameMacTag(key, "00112233445566778899aabbccddeeff", 7, .client_to_server, wire);
    try std.testing.expect(try frameMacVerify(key, "00112233445566778899aabbccddeeff", 7, .client_to_server, wire, tag));
    try std.testing.expect(try pqSelfcheck());
}
