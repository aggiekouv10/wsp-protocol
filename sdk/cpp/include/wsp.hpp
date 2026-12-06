/**
 * WSP v1 (wsp/1) Modern C++20 Header-Only RAII SDK
 *
 * Wraps the universal C99 ABI (`wsp.h` -> `wsp.dll` / `libwsp.so` / `libwsp.dylib`)
 * with zero manual pointers, `std::span` / `std::vector` codec helpers, typed
 * `wsp::Error` exceptions, and RAII `wsp::QuicClient` lifecycle management.
 */

#pragma once

#include "wsp.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <span>
#include <utility>
#include <vector>

namespace wsp {

inline constexpr uint32_t kAbiVersion = WSP_ABI_VERSION;
inline constexpr uint64_t kCapCodec = WSP_CAP_CODEC;
inline constexpr uint64_t kCapPqTokens = WSP_CAP_PQ_TOKENS;
inline constexpr uint64_t kCapQuicClient = WSP_CAP_QUIC_CLIENT;
inline constexpr uint64_t kCapBatchDelta = WSP_CAP_BATCH_DELTA;
inline constexpr uint64_t kCapWspTp = WSP_CAP_WSP_TP;
inline constexpr uint64_t kCapHyperFrontier = WSP_CAP_HYPER_FRONTIER;
inline constexpr uint8_t kWireVersionV1 = WSP_WIRE_VERSION_V1;
inline constexpr size_t kFrameMacTagLen = WSP_FRAME_MAC_TAG_LEN;
inline constexpr size_t kFrameMacKeyLen = WSP_FRAME_MAC_KEY_LEN;
inline constexpr size_t kQuoteDeltaMaxLen = WSP_QUOTE_DELTA_MAX_LEN;
inline constexpr size_t kDefaultMaxBufferBytes = 16u * 1024u * 1024u;

using MacKey = std::array<uint8_t, kFrameMacKeyLen>;
using MacTag = std::array<uint8_t, kFrameMacTagLen>;

enum class MsgType : uint8_t {
    Auth = WSP_MSG_AUTH,
    AuthOk = WSP_MSG_AUTH_OK,
    Subscribe = WSP_MSG_SUBSCRIBE,
    Snapshot = WSP_MSG_SNAPSHOT,
    Patch = WSP_MSG_PATCH,
    Reset = WSP_MSG_RESET,
    Unsubscribe = WSP_MSG_UNSUBSCRIBE,
    Invoke = WSP_MSG_INVOKE,
    ActionStatus = WSP_MSG_ACTION_STATUS,
    AiContextOp = WSP_MSG_AI_CONTEXT_OP,
    AiInvoke = WSP_MSG_AI_INVOKE,
    AiEvent = WSP_MSG_AI_EVENT,
    AiCancel = WSP_MSG_AI_CANCEL,
    CursorAck = WSP_MSG_CURSOR_ACK,
    Error = WSP_MSG_ERROR,
    Heartbeat = WSP_MSG_HEARTBEAT,
    FlowCredit = WSP_MSG_FLOW_CREDIT,
    SessionResume = WSP_MSG_SESSION_RESUME,
    SnapshotChunk = WSP_MSG_SNAPSHOT_CHUNK,
};

enum class FrameFlag : uint8_t {
    None = 0x00u,
    HasExtensions = WSP_FLAG_HAS_EXTENSIONS,
    BinaryPayload = WSP_FLAG_BINARY_PAYLOAD,
    Compressed = WSP_FLAG_COMPRESSED,
    DeltaRecord = WSP_FLAG_DELTA_RECORD,
    InteractivePriority = WSP_FLAG_INTERACTIVE_PRIORITY,
    AuthenticatedMac = WSP_FLAG_AUTHENTICATED_MAC,
};

[[nodiscard]] constexpr uint8_t operator|(FrameFlag lhs, FrameFlag rhs) noexcept {
    return static_cast<uint8_t>(lhs) | static_cast<uint8_t>(rhs);
}

[[nodiscard]] constexpr uint8_t operator|(uint8_t lhs, FrameFlag rhs) noexcept {
    return lhs | static_cast<uint8_t>(rhs);
}

[[nodiscard]] constexpr uint8_t operator&(uint8_t lhs, FrameFlag rhs) noexcept {
    return lhs & static_cast<uint8_t>(rhs);
}

enum class MacDirection : uint8_t {
    ClientToServer = WSP_DIR_CLIENT_TO_SERVER,
    ServerToClient = WSP_DIR_SERVER_TO_CLIENT,
};

enum class SuperCodecMode : uint8_t {
    RawBypass = WSP_SUPERCODEC_RAW_BYPASS,
    Order0Rans = WSP_SUPERCODEC_ORDER0_RANS,
    DeltaZigZagRans = WSP_SUPERCODEC_DELTA_ZIGZAG_RANS,
    Lz77MultiRans = WSP_SUPERCODEC_LZ77_MULTI_RANS,
};

enum class AiLane : uint8_t {
    CriticalControl = WSP_AI_LANE_CRITICAL_CONTROL,
    TokenStream = WSP_AI_LANE_TOKEN_STREAM,
    AgentRpc = WSP_AI_LANE_AGENT_RPC,
    BulkTensor = WSP_AI_LANE_BULK_TENSOR,
};

enum class AiFinishReason : uint8_t {
    None = WSP_AI_FINISH_NONE,
    Stop = WSP_AI_FINISH_STOP,
    Length = WSP_AI_FINISH_LENGTH,
    ToolCall = WSP_AI_FINISH_TOOL_CALL,
    Cancelled = WSP_AI_FINISH_CANCELLED,
    Error = WSP_AI_FINISH_ERROR,
};

enum class ErrorCode : int32_t {
    NullPtr = WSP_ERR_NULL_PTR,
    CapTooSmall = WSP_ERR_CAP_TOO_SMALL,
    InvalidInput = WSP_ERR_INVALID_INPUT,
    AuthFailed = WSP_ERR_AUTH_FAILED,
    Network = WSP_ERR_NETWORK,
    ConnectFailed = -100,
    ClientClosed = -101,
    Unknown = -999,
};

class Error final : public std::runtime_error {
public:
    Error(ErrorCode code, std::string message)
        : std::runtime_error(std::move(message)), code_(code) {}

    [[nodiscard]] ErrorCode code() const noexcept { return code_; }

    static Error from_rc(int32_t rc, std::string_view context) {
        switch (rc) {
            case WSP_ERR_NULL_PTR:
                return Error(ErrorCode::NullPtr, std::string(context) + ": null pointer (-1)");
            case WSP_ERR_CAP_TOO_SMALL:
                return Error(ErrorCode::CapTooSmall, std::string(context) + ": output buffer capacity too small (-2)");
            case WSP_ERR_INVALID_INPUT:
                return Error(ErrorCode::InvalidInput, std::string(context) + ": invalid input or protocol error (-3)");
            case WSP_ERR_AUTH_FAILED:
                return Error(ErrorCode::AuthFailed, std::string(context) + ": authentication/MAC verification failed (-4)");
            case WSP_ERR_NETWORK:
                return Error(ErrorCode::Network, std::string(context) + ": QUIC network/transport error (-5)");
            default:
                return Error(ErrorCode::Unknown, std::string(context) + ": native error (" + std::to_string(rc) + ")");
        }
    }

private:
    ErrorCode code_;
};

struct Frame {
    MsgType msg_type{MsgType::Heartbeat};
    uint8_t flags{0};
    uint64_t stream_op_id{0};
    uint64_t epoch_seq{0};
    std::vector<uint8_t> payload{};
};

struct Quote {
    int64_t bid{0};
    int64_t ask{0};
    int64_t last{0};
    uint64_t vol{0};
    uint64_t ts{0};
    uint64_t seq{0};

    [[nodiscard]] bool operator==(const Quote&) const noexcept = default;
};

struct CompressedPayload {
    std::vector<uint8_t> bytes{};
    bool compressed{false};
};

struct SuperCodecResult {
    SuperCodecMode mode{SuperCodecMode::RawBypass};
    std::vector<uint8_t> wire{};
};

struct AiToken {
    uint32_t stream_id{0};
    uint32_t token_seq{0};
    uint32_t token_id{0};
    AiLane lane{AiLane::TokenStream};
    AiFinishReason flags{AiFinishReason::None};
    std::string text{};

    [[nodiscard]] bool operator==(const AiToken&) const noexcept = default;
};

namespace detail {

inline const uint8_t* safe_data(std::span<const uint8_t> data) noexcept {
    static constexpr uint8_t kEmptySentinel = 0;
    return data.empty() ? &kEmptySentinel : data.data();
}

inline uint8_t* safe_mut_data(std::span<uint8_t> data) noexcept {
    static thread_local uint8_t kMutSentinel = 0;
    return data.empty() ? &kMutSentinel : data.data();
}

template <typename Fn>
std::vector<uint8_t> call_growing_buffer(
    std::string_view op_name,
    size_t initial_cap,
    size_t max_cap,
    Fn&& fn
) {
    size_t cap = initial_cap == 0 ? 256u : initial_cap;
    for (;;) {
        std::vector<uint8_t> out(cap);
        const int32_t rc = fn(out.data(), out.size());
        if (rc >= 0) {
            out.resize(static_cast<size_t>(rc));
            return out;
        }
        if (rc == WSP_ERR_CAP_TOO_SMALL && cap < max_cap) {
            const size_t next_cap = (cap > max_cap / 2u) ? max_cap : (cap * 2u);
            if (next_cap > cap) {
                cap = next_cap;
                continue;
            }
        }
        throw Error::from_rc(rc, op_name);
    }
}

}  // namespace detail

class Codec final {
public:
    Codec() = delete;

    [[nodiscard]] static uint32_t abi_version() noexcept {
        return ::wsp_abi_version();
    }

    [[nodiscard]] static uint64_t abi_capabilities() noexcept {
        return ::wsp_abi_capabilities();
    }

    [[nodiscard]] static bool pq_selfcheck() {
        const int32_t rc = ::wsp_pq_selfcheck();
        if (rc == 1) {
            return true;
        }
        if (rc == WSP_ERR_AUTH_FAILED) {
            return false;
        }
        throw Error::from_rc(rc, "wsp_pq_selfcheck");
    }

    [[nodiscard]] static std::vector<uint8_t> encode_frame(
        MsgType msg_type,
        uint8_t flags,
        uint64_t stream_op_id,
        uint64_t epoch_seq,
        std::span<const uint8_t> payload
    ) {
        const size_t initial_cap = payload.size() + 48u;
        return detail::call_growing_buffer(
            "wsp_encode_frame_v1",
            initial_cap,
            std::max(initial_cap * 2u, kDefaultMaxBufferBytes),
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_encode_frame_v1(
                    static_cast<uint8_t>(msg_type),
                    flags,
                    stream_op_id,
                    epoch_seq,
                    detail::safe_data(payload),
                    payload.size(),
                    out_buf,
                    out_cap
                );
            }
        );
    }

    [[nodiscard]] static std::vector<uint8_t> encode_frame(
        MsgType msg_type,
        FrameFlag flags,
        uint64_t stream_op_id,
        uint64_t epoch_seq,
        std::span<const uint8_t> payload
    ) {
        return encode_frame(msg_type, static_cast<uint8_t>(flags), stream_op_id, epoch_seq, payload);
    }

    [[nodiscard]] static Frame decode_frame(std::span<const uint8_t> frame_bytes) {
        uint8_t msg_type = 0;
        uint8_t flags = 0;
        uint64_t stream_op_id = 0;
        uint64_t epoch_seq = 0;

        auto payload = detail::call_growing_buffer(
            "wsp_decode_frame_v1",
            std::max<size_t>(frame_bytes.size(), 64u),
            std::max(frame_bytes.size() * 2u, kDefaultMaxBufferBytes),
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_decode_frame_v1(
                    detail::safe_data(frame_bytes),
                    frame_bytes.size(),
                    &msg_type,
                    &flags,
                    &stream_op_id,
                    &epoch_seq,
                    out_buf,
                    out_cap
                );
            }
        );

        return Frame{
            .msg_type = static_cast<MsgType>(msg_type),
            .flags = flags,
            .stream_op_id = stream_op_id,
            .epoch_seq = epoch_seq,
            .payload = std::move(payload),
        };
    }

    [[nodiscard]] static std::vector<uint8_t> encode_quote_delta(
        const Quote& prev,
        const Quote& curr
    ) {
        std::vector<uint8_t> out(kQuoteDeltaMaxLen);
        const int32_t rc = ::wsp_encode_quote_delta(
            prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
            curr.bid, curr.ask, curr.last, curr.vol, curr.ts, curr.seq,
            out.data(), out.size()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_encode_quote_delta");
        }
        out.resize(static_cast<size_t>(rc));
        return out;
    }

    [[nodiscard]] static Quote decode_quote_delta(
        std::span<const uint8_t> delta_bytes,
        const Quote& prev
    ) {
        Quote out{};
        const int32_t rc = ::wsp_decode_quote_delta(
            detail::safe_data(delta_bytes),
            delta_bytes.size(),
            prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
            &out.bid, &out.ask, &out.last, &out.vol, &out.ts, &out.seq
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_decode_quote_delta");
        }
        return out;
    }

    [[nodiscard]] static CompressedPayload deflate_compress(
        MsgType msg_type,
        std::span<const uint8_t> input
    ) {
        uint8_t compressed_flag = 0;
        const size_t initial_cap = std::max<size_t>(input.size() + 64u, 256u);
        auto bytes = detail::call_growing_buffer(
            "wsp_deflate_compress",
            initial_cap,
            std::max(initial_cap * 4u, kDefaultMaxBufferBytes),
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_deflate_compress(
                    static_cast<uint8_t>(msg_type),
                    detail::safe_data(input),
                    input.size(),
                    out_buf,
                    out_cap,
                    &compressed_flag
                );
            }
        );
        return CompressedPayload{
            .bytes = std::move(bytes),
            .compressed = compressed_flag != 0u,
        };
    }

    [[nodiscard]] static std::vector<uint8_t> deflate_decompress(
        std::span<const uint8_t> input,
        size_t max_output_cap = kDefaultMaxBufferBytes
    ) {
        const size_t initial_cap = std::min(std::max<size_t>(input.size() * 4u, 256u), max_output_cap);
        return detail::call_growing_buffer(
            "wsp_deflate_decompress",
            initial_cap,
            max_output_cap,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_deflate_decompress(
                    detail::safe_data(input),
                    input.size(),
                    out_buf,
                    out_cap
                );
            }
        );
    }

    [[nodiscard]] static MacKey derive_frame_mac_key(
        std::span<const uint8_t> ikm,
        std::span<const uint8_t> session_id,
        uint64_t auth_epoch
    ) {
        MacKey key{};
        const int32_t rc = ::wsp_derive_frame_mac_key(
            detail::safe_data(ikm),
            ikm.size(),
            detail::safe_data(session_id),
            session_id.size(),
            auth_epoch,
            key.data()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_derive_frame_mac_key");
        }
        return key;
    }

    [[nodiscard]] static MacTag frame_mac_tag(
        const MacKey& key,
        std::span<const uint8_t> session_id,
        uint64_t auth_epoch,
        MacDirection direction,
        std::span<const uint8_t> header_and_payload
    ) {
        MacTag tag{};
        const int32_t rc = ::wsp_frame_mac_tag(
            key.data(),
            detail::safe_data(session_id),
            session_id.size(),
            auth_epoch,
            static_cast<uint8_t>(direction),
            detail::safe_data(header_and_payload),
            header_and_payload.size(),
            tag.data()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_frame_mac_tag");
        }
        return tag;
    }

    [[nodiscard]] static bool frame_mac_verify(
        const MacKey& key,
        std::span<const uint8_t> session_id,
        uint64_t auth_epoch,
        MacDirection direction,
        std::span<const uint8_t> header_and_payload,
        const MacTag& tag
    ) {
        const int32_t rc = ::wsp_frame_mac_verify(
            key.data(),
            detail::safe_data(session_id),
            session_id.size(),
            auth_epoch,
            static_cast<uint8_t>(direction),
            detail::safe_data(header_and_payload),
            header_and_payload.size(),
            tag.data()
        );
        if (rc == 1) {
            return true;
        }
        if (rc == WSP_ERR_AUTH_FAILED) {
            return false;
        }
        throw Error::from_rc(rc, "wsp_frame_mac_verify");
    }

    // -------------------------------------------------------------------------
    // Hyper-Frontier ABI v1.3 (`LzRansSuperCodec`, `PrivacyShaper`,
    //                           `AiTokenFrame`, `PqDoubleRatchetPeer`)
    // -------------------------------------------------------------------------

    [[nodiscard]] static size_t supercodec_encode_into(
        std::span<const uint8_t> input,
        std::span<uint8_t> out,
        SuperCodecMode* out_mode = nullptr
    ) {
        uint8_t mode_raw = 0;
        const int32_t rc = ::wsp_supercodec_encode(
            detail::safe_data(input),
            input.size(),
            detail::safe_mut_data(out),
            out.size(),
            out_mode != nullptr ? &mode_raw : nullptr
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_supercodec_encode");
        }
        if (out_mode != nullptr) {
            *out_mode = static_cast<SuperCodecMode>(mode_raw);
        }
        return static_cast<size_t>(rc);
    }

    [[nodiscard]] static SuperCodecResult supercodec_encode(std::span<const uint8_t> input) {
        uint8_t mode_raw = 0;
        const size_t initial_cap = std::max<size_t>(input.size() + 64u, 256u);
        auto wire = detail::call_growing_buffer(
            "wsp_supercodec_encode",
            initial_cap,
            std::max(initial_cap * 4u, kDefaultMaxBufferBytes),
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_supercodec_encode(
                    detail::safe_data(input),
                    input.size(),
                    out_buf,
                    out_cap,
                    &mode_raw
                );
            }
        );
        return SuperCodecResult{
            .mode = static_cast<SuperCodecMode>(mode_raw),
            .wire = std::move(wire),
        };
    }

    [[nodiscard]] static size_t supercodec_decode_into(
        std::span<const uint8_t> wire,
        size_t max_out_len,
        std::span<uint8_t> out
    ) {
        const int32_t rc = ::wsp_supercodec_decode(
            detail::safe_data(wire),
            wire.size(),
            max_out_len,
            detail::safe_mut_data(out),
            out.size()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_supercodec_decode");
        }
        return static_cast<size_t>(rc);
    }

    [[nodiscard]] static std::vector<uint8_t> supercodec_decode(
        std::span<const uint8_t> wire,
        size_t max_out_len = kDefaultMaxBufferBytes
    ) {
        const size_t initial_cap = std::min(std::max<size_t>(wire.size() * 4u, 256u), max_out_len);
        return detail::call_growing_buffer(
            "wsp_supercodec_decode",
            initial_cap,
            max_out_len,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_supercodec_decode(
                    detail::safe_data(wire),
                    wire.size(),
                    max_out_len,
                    out_buf,
                    out_cap
                );
            }
        );
    }

    [[nodiscard]] static size_t privacy_quantize_len(
        size_t raw_len,
        uint32_t k_min_shift = 4u,
        uint32_t sig_bits = 0u
    ) noexcept {
        return ::wsp_privacy_quantize_len(raw_len, k_min_shift, sig_bits);
    }

    [[nodiscard]] static size_t privacy_pad_frame_into(
        std::span<const uint8_t> payload,
        std::span<uint8_t> out,
        uint32_t k_min_shift = 4u,
        uint32_t sig_bits = 0u
    ) {
        const int32_t rc = ::wsp_privacy_pad_frame(
            detail::safe_data(payload),
            payload.size(),
            k_min_shift,
            sig_bits,
            detail::safe_mut_data(out),
            out.size()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_privacy_pad_frame");
        }
        return static_cast<size_t>(rc);
    }

    [[nodiscard]] static std::vector<uint8_t> privacy_pad_frame(
        std::span<const uint8_t> payload,
        uint32_t k_min_shift = 4u,
        uint32_t sig_bits = 0u
    ) {
        const size_t target_len = privacy_quantize_len(payload.size() + 2u, k_min_shift, sig_bits);
        std::vector<uint8_t> out(std::max<size_t>(target_len, 16u));
        const size_t written = privacy_pad_frame_into(payload, out, k_min_shift, sig_bits);
        out.resize(written);
        return out;
    }

    [[nodiscard]] static size_t privacy_unpad_frame_into(
        std::span<const uint8_t> frame,
        std::span<uint8_t> out
    ) {
        const int32_t rc = ::wsp_privacy_unpad_frame(
            detail::safe_data(frame),
            frame.size(),
            detail::safe_mut_data(out),
            out.size()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_privacy_unpad_frame");
        }
        return static_cast<size_t>(rc);
    }

    [[nodiscard]] static std::vector<uint8_t> privacy_unpad_frame(std::span<const uint8_t> frame) {
        std::vector<uint8_t> out(std::max<size_t>(frame.size(), 1u));
        const size_t written = privacy_unpad_frame_into(frame, out);
        out.resize(written);
        return out;
    }

    [[nodiscard]] static size_t ai_encode_token_into(
        uint32_t stream_id,
        uint32_t token_seq,
        uint32_t token_id,
        AiLane lane,
        AiFinishReason flags,
        std::string_view text,
        std::span<uint8_t> out
    ) {
        const std::span<const uint8_t> text_bytes(
            reinterpret_cast<const uint8_t*>(text.data()),
            text.size()
        );
        const int32_t rc = ::wsp_ai_encode_token(
            stream_id,
            token_seq,
            token_id,
            static_cast<uint8_t>(lane),
            static_cast<uint8_t>(flags),
            detail::safe_data(text_bytes),
            text_bytes.size(),
            detail::safe_mut_data(out),
            out.size()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_ai_encode_token");
        }
        return static_cast<size_t>(rc);
    }

    [[nodiscard]] static std::vector<uint8_t> ai_encode_token(
        uint32_t stream_id,
        uint32_t token_seq,
        uint32_t token_id,
        AiLane lane,
        AiFinishReason flags,
        std::string_view text
    ) {
        std::vector<uint8_t> out(text.size() + 32u);
        const size_t written = ai_encode_token_into(
            stream_id, token_seq, token_id, lane, flags, text, out
        );
        out.resize(written);
        return out;
    }

    [[nodiscard]] static size_t ai_decode_token_into(
        std::span<const uint8_t> wire,
        uint32_t& out_stream_id,
        uint32_t& out_token_seq,
        uint32_t& out_token_id,
        AiLane& out_lane,
        AiFinishReason& out_flags,
        std::span<uint8_t> out_text
    ) {
        uint8_t lane_raw = 0;
        uint8_t flags_raw = 0;
        const int32_t rc = ::wsp_ai_decode_token(
            detail::safe_data(wire),
            wire.size(),
            &out_stream_id,
            &out_token_seq,
            &out_token_id,
            &lane_raw,
            &flags_raw,
            detail::safe_mut_data(out_text),
            out_text.size()
        );
        if (rc < 0) {
            throw Error::from_rc(rc, "wsp_ai_decode_token");
        }
        out_lane = static_cast<AiLane>(lane_raw);
        out_flags = static_cast<AiFinishReason>(flags_raw);
        return static_cast<size_t>(rc);
    }

    [[nodiscard]] static AiToken ai_decode_token(std::span<const uint8_t> wire) {
        AiToken tok{};
        uint8_t lane_raw = 0;
        uint8_t flags_raw = 0;
        auto text_bytes = detail::call_growing_buffer(
            "wsp_ai_decode_token",
            std::max<size_t>(wire.size(), 64u),
            65536u + 64u,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_ai_decode_token(
                    detail::safe_data(wire),
                    wire.size(),
                    &tok.stream_id,
                    &tok.token_seq,
                    &tok.token_id,
                    &lane_raw,
                    &flags_raw,
                    out_buf,
                    out_cap
                );
            }
        );
        tok.lane = static_cast<AiLane>(lane_raw);
        tok.flags = static_cast<AiFinishReason>(flags_raw);
        tok.text.assign(reinterpret_cast<const char*>(text_bytes.data()), text_bytes.size());
        return tok;
    }

    [[nodiscard]] static std::string pq_ratchet_self_test() {
        auto bytes = detail::call_growing_buffer(
            "wsp_pq_ratchet_self_test",
            2048u,
            65536u,
            [](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_pq_ratchet_self_test(out_buf, out_cap);
            }
        );
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
};

class QuicClient final {
public:
    QuicClient() noexcept = default;

    ~QuicClient() noexcept {
        close();
    }

    QuicClient(const QuicClient&) = delete;
    QuicClient& operator=(const QuicClient&) = delete;

    QuicClient(QuicClient&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    QuicClient& operator=(QuicClient&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] static QuicClient connect(
        std::string_view addr,
        std::string_view token,
        std::span<const uint8_t> ca_der_or_pem = {},
        std::chrono::milliseconds timeout = std::chrono::milliseconds{5000}
    ) {
        const std::string addr_z(addr);
        const std::string token_z(token);
        const uint32_t timeout_ms = timeout.count() > 0
            ? static_cast<uint32_t>(timeout.count())
            : 5000u;

        ::WspClientHandle* raw = ::wsp_client_connect_quic(
            addr_z.c_str(),
            token_z.c_str(),
            ca_der_or_pem.empty() ? nullptr : ca_der_or_pem.data(),
            ca_der_or_pem.size(),
            timeout_ms
        );
        if (raw == nullptr) {
            throw Error(
                ErrorCode::ConnectFailed,
                "wsp_client_connect_quic failed for address: " + addr_z
            );
        }
        return QuicClient(raw);
    }

    [[nodiscard]] std::string tls_info_json() const {
        ensure_open();
        auto bytes = detail::call_growing_buffer(
            "wsp_client_tls_info",
            1024u,
            kDefaultMaxBufferBytes,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_client_tls_info(handle_, out_buf, out_cap);
            }
        );
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    [[nodiscard]] std::string invoke_action(
        std::string_view op_id,
        std::string_view action,
        std::string_view payload_json = "{}"
    ) const {
        ensure_open();
        const std::string op_id_z(op_id);
        const std::string action_z(action);
        const std::string payload_z(payload_json);

        auto bytes = detail::call_growing_buffer(
            "wsp_client_invoke_action",
            4096u,
            kDefaultMaxBufferBytes,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_client_invoke_action(
                    handle_,
                    op_id_z.c_str(),
                    action_z.c_str(),
                    payload_z.c_str(),
                    out_buf,
                    out_cap
                );
            }
        );
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    [[nodiscard]] std::string snapshot_quotes_json() const {
        ensure_open();
        auto bytes = detail::call_growing_buffer(
            "wsp_client_snapshot_quotes",
            8192u,
            kDefaultMaxBufferBytes,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_client_snapshot_quotes(handle_, out_buf, out_cap);
            }
        );
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    void close() noexcept {
        if (handle_ != nullptr) {
            ::wsp_client_close(handle_);
            handle_ = nullptr;
        }
    }

    [[nodiscard]] bool is_open() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }

private:
    explicit QuicClient(::WspClientHandle* handle) noexcept : handle_(handle) {}

    void ensure_open() const {
        if (handle_ == nullptr) {
            throw Error(ErrorCode::ClientClosed, "wsp::QuicClient handle is closed");
        }
    }

    ::WspClientHandle* handle_{nullptr};
};

class TpServer final {
public:
    TpServer() noexcept = default;

    ~TpServer() noexcept {
        close();
    }

    TpServer(const TpServer&) = delete;
    TpServer& operator=(const TpServer&) = delete;

    TpServer(TpServer&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    TpServer& operator=(TpServer&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] static TpServer start(
        std::string_view bind_addr = "127.0.0.1:0",
        bool fec_enabled = true,
        bool coalescing = true
    ) {
        const std::string addr_z(bind_addr);
        ::WspTpServerHandle* raw = ::wsp_tp_server_start(
            addr_z.empty() ? nullptr : addr_z.c_str(),
            static_cast<uint8_t>(fec_enabled ? 1u : 0u),
            static_cast<uint8_t>(coalescing ? 1u : 0u)
        );
        if (raw == nullptr) {
            throw Error(
                ErrorCode::Network,
                "wsp_tp_server_start failed for address: " + (addr_z.empty() ? std::string("127.0.0.1:0") : addr_z)
            );
        }
        return TpServer(raw);
    }

    [[nodiscard]] std::string local_addr() const {
        ensure_open();
        auto bytes = detail::call_growing_buffer(
            "wsp_tp_server_local_addr",
            128u,
            4096u,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_tp_server_local_addr(handle_, out_buf, out_cap);
            }
        );
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    void close() noexcept {
        if (handle_ != nullptr) {
            ::wsp_tp_server_close(handle_);
            handle_ = nullptr;
        }
    }

    [[nodiscard]] bool is_open() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }

private:
    explicit TpServer(::WspTpServerHandle* handle) noexcept : handle_(handle) {}

    void ensure_open() const {
        if (handle_ == nullptr) {
            throw Error(ErrorCode::ClientClosed, "wsp::TpServer handle is closed");
        }
    }

    ::WspTpServerHandle* handle_{nullptr};
};

class TpClient final {
public:
    TpClient() noexcept = default;

    ~TpClient() noexcept {
        close();
    }

    TpClient(const TpClient&) = delete;
    TpClient& operator=(const TpClient&) = delete;

    TpClient(TpClient&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    TpClient& operator=(TpClient&& other) noexcept {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] static TpClient connect(
        std::string_view addr,
        bool fec_enabled = true,
        bool coalescing = true,
        std::chrono::milliseconds timeout = std::chrono::milliseconds{5000}
    ) {
        const std::string addr_z(addr);
        const uint32_t timeout_ms = timeout.count() > 0
            ? static_cast<uint32_t>(timeout.count())
            : 5000u;

        ::WspTpClientHandle* raw = ::wsp_tp_client_connect(
            addr_z.c_str(),
            static_cast<uint8_t>(fec_enabled ? 1u : 0u),
            static_cast<uint8_t>(coalescing ? 1u : 0u),
            timeout_ms
        );
        if (raw == nullptr) {
            throw Error(
                ErrorCode::ConnectFailed,
                "wsp_tp_client_connect failed for address: " + addr_z
            );
        }
        return TpClient(raw);
    }

    [[nodiscard]] std::string diagnostics_json() const {
        ensure_open();
        auto bytes = detail::call_growing_buffer(
            "wsp_tp_client_diagnostics",
            1024u,
            kDefaultMaxBufferBytes,
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_tp_client_diagnostics(handle_, out_buf, out_cap);
            }
        );
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    [[nodiscard]] std::vector<uint8_t> echo(std::span<const uint8_t> msg) {
        ensure_open();
        const size_t initial_cap = std::max<size_t>(msg.size() + 64u, 4096u);
        return detail::call_growing_buffer(
            "wsp_tp_client_echo",
            initial_cap,
            std::max(initial_cap * 2u, kDefaultMaxBufferBytes),
            [&](uint8_t* out_buf, size_t out_cap) {
                return ::wsp_tp_client_echo(
                    handle_,
                    detail::safe_data(msg),
                    msg.size(),
                    out_buf,
                    out_cap
                );
            }
        );
    }

    [[nodiscard]] std::string echo(std::string_view msg) {
        const std::span<const uint8_t> view(
            reinterpret_cast<const uint8_t*>(msg.data()),
            msg.size()
        );
        auto reply = echo(view);
        return std::string(reinterpret_cast<const char*>(reply.data()), reply.size());
    }

    void close() noexcept {
        if (handle_ != nullptr) {
            ::wsp_tp_client_close(handle_);
            handle_ = nullptr;
        }
    }

    [[nodiscard]] bool is_open() const noexcept { return handle_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }

private:
    explicit TpClient(::WspTpClientHandle* handle) noexcept : handle_(handle) {}

    void ensure_open() const {
        if (handle_ == nullptr) {
            throw Error(ErrorCode::ClientClosed, "wsp::TpClient handle is closed");
        }
    }

    ::WspTpClientHandle* handle_{nullptr};
};

using WspTpServer = TpServer;
using WspTpClient = TpClient;

}  // namespace wsp
