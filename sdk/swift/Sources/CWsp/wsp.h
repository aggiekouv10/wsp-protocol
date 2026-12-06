/**
 * WSP v1 (wsp/1) Universal C99 ABI Header
 *
 * Links against native `wsp.dll` (Windows), `libwsp.so` (Linux), or `libwsp.dylib` (macOS).
 * Zero-allocation wire framing, spread-coupled QuoteDelta codec, RFC 1951 deflate,
 * HKDF-SHA256 + HMAC-SHA256 per-frame MAC authentication, and NIST FIPS 204 ML-DSA-65
 * post-quantum self-check.
 */

#ifndef WSP_H
#define WSP_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) || defined(__CYGWIN__)
  #if defined(WSP_BUILDING_DLL)
    #define WSP_API __declspec(dllexport)
  #elif defined(WSP_STATIC)
    #define WSP_API
  #else
    #define WSP_API __declspec(dllimport)
  #endif
#else
  #define WSP_API __attribute__((visibility("default")))
#endif

/* ABI Version, Capability Flags & Return Codes */
#define WSP_ABI_VERSION          0x00010003u
#define WSP_ERR_NULL_PTR         (-1)
#define WSP_ERR_CAP_TOO_SMALL    (-2)
#define WSP_ERR_INVALID_INPUT    (-3)
#define WSP_ERR_AUTH_FAILED      (-4)
#define WSP_ERR_NETWORK          (-5)

/* ABI Capability Bitflags (returned by wsp_abi_capabilities) */
#define WSP_CAP_CODEC            (1ULL << 0)
#define WSP_CAP_PQ_TOKENS        (1ULL << 1)
#define WSP_CAP_QUIC_CLIENT      (1ULL << 2)
#define WSP_CAP_BATCH_DELTA      (1ULL << 3)
#define WSP_CAP_WSP_TP           (1ULL << 4)
#define WSP_CAP_HYPER_FRONTIER   (1ULL << 5)

/* Hyper-Frontier LzRansSuperCodec Modes */
#define WSP_SUPERCODEC_RAW_BYPASS       0u
#define WSP_SUPERCODEC_ORDER0_RANS      1u
#define WSP_SUPERCODEC_DELTA_ZIGZAG_RANS 2u
#define WSP_SUPERCODEC_LZ77_MULTI_RANS  3u

/* Hyper-Frontier AI Scheduling Lanes */
#define WSP_AI_LANE_CRITICAL_CONTROL    0u
#define WSP_AI_LANE_TOKEN_STREAM        1u
#define WSP_AI_LANE_AGENT_RPC           2u
#define WSP_AI_LANE_BULK_TENSOR         3u

/* Hyper-Frontier AI Token Finish Reasons (flags) */
#define WSP_AI_FINISH_NONE              0u
#define WSP_AI_FINISH_STOP              1u
#define WSP_AI_FINISH_LENGTH            2u
#define WSP_AI_FINISH_TOOL_CALL         3u
#define WSP_AI_FINISH_CANCELLED         4u
#define WSP_AI_FINISH_ERROR             5u

/* Wire Protocol Constants (wsp/1) */
#define WSP_WIRE_VERSION_V1      0x02u
#define WSP_FRAME_MAC_TAG_LEN    16u
#define WSP_FRAME_MAC_KEY_LEN    32u
#define WSP_QUOTE_DELTA_MAX_LEN  61u

/* Frame Header Flags */
#define WSP_FLAG_HAS_EXTENSIONS       0x01u
#define WSP_FLAG_BINARY_PAYLOAD       0x02u
#define WSP_FLAG_COMPRESSED           0x04u
#define WSP_FLAG_DELTA_RECORD         0x08u
#define WSP_FLAG_INTERACTIVE_PRIORITY 0x10u
#define WSP_FLAG_AUTHENTICATED_MAC    0x20u

/* Message Types */
#define WSP_MSG_AUTH             0x01u
#define WSP_MSG_AUTH_OK          0x02u
#define WSP_MSG_SUBSCRIBE        0x03u
#define WSP_MSG_SNAPSHOT         0x04u
#define WSP_MSG_PATCH            0x05u
#define WSP_MSG_RESET            0x06u
#define WSP_MSG_UNSUBSCRIBE      0x07u
#define WSP_MSG_INVOKE           0x08u
#define WSP_MSG_ACTION_STATUS    0x09u
#define WSP_MSG_AI_CONTEXT_OP    0x0Au
#define WSP_MSG_AI_INVOKE        0x0Bu
#define WSP_MSG_AI_EVENT         0x0Cu
#define WSP_MSG_AI_CANCEL        0x0Du
#define WSP_MSG_CURSOR_ACK       0x0Eu
#define WSP_MSG_ERROR            0x0Fu
#define WSP_MSG_HEARTBEAT        0x10u
#define WSP_MSG_FLOW_CREDIT      0x11u
#define WSP_MSG_SESSION_RESUME   0x12u
#define WSP_MSG_SNAPSHOT_CHUNK   0x13u

/* Frame MAC Directions */
#define WSP_DIR_CLIENT_TO_SERVER 0x01u
#define WSP_DIR_SERVER_TO_CLIENT 0x02u

#ifdef __cplusplus
extern "C" {
#endif

/** 1. Return the WSP C-ABI version (`0x00010003`). */
WSP_API uint32_t wsp_abi_version(void);

/**
 * 2. Encode a `wsp/1` binary frame directly into `out_buf` (zero heap allocations).
 * Returns bytes written (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_encode_frame_v1(
    uint8_t msg_type,
    uint8_t flags,
    uint64_t stream_op_id,
    uint64_t epoch_seq,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 3. Decode a `wsp/1` binary frame into caller-provided output pointers.
 * Returns decoded payload length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_decode_frame_v1(
    const uint8_t *frame_bytes,
    size_t frame_len,
    uint8_t *out_msg_type,
    uint8_t *out_flags,
    uint64_t *out_stream_op_id,
    uint64_t *out_epoch_seq,
    uint8_t *out_payload,
    size_t out_payload_cap
);

/**
 * 4. Encode a spread-coupled zero-allocation quote delta into `out_buf`.
 * Bitmask: bit0=bid, bit1=(ask_delta-bid_delta), bit2=last, bit3=vol, bit4=ts, bit5=seq.
 * Returns bytes written (1..=61), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_encode_quote_delta(
    int64_t prev_bid,
    int64_t prev_ask,
    int64_t prev_last,
    uint64_t prev_vol,
    uint64_t prev_ts,
    uint64_t prev_seq,
    int64_t bid,
    int64_t ask,
    int64_t last,
    uint64_t vol,
    uint64_t ts,
    uint64_t seq,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 5. Decode a spread-coupled zero-allocation quote delta from `delta_bytes`.
 * Returns bytes consumed (1..=61), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_decode_quote_delta(
    const uint8_t *delta_bytes,
    size_t delta_len,
    int64_t prev_bid,
    int64_t prev_ask,
    int64_t prev_last,
    uint64_t prev_vol,
    uint64_t prev_ts,
    uint64_t prev_seq,
    int64_t *out_bid,
    int64_t *out_ask,
    int64_t *out_last,
    uint64_t *out_vol,
    uint64_t *out_ts,
    uint64_t *out_seq
);

/**
 * 6. Stateless RFC 1951 (deflate-raw) compression with CRIME/BREACH Auth bypass.
 * Sets `*out_compressed_flag` to 1 if compressed or 0 if bypassed.
 * Returns bytes written (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_deflate_compress(
    uint8_t msg_type,
    const uint8_t *input,
    size_t input_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint8_t *out_compressed_flag
);

/**
 * 7. Stateless RFC 1951 (deflate-raw) decompression with bomb guard.
 * Returns decompressed bytes written (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_deflate_decompress(
    const uint8_t *input,
    size_t input_len,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 8. Derive a 32-byte HKDF-SHA256 frame MAC key bound to session_id and auth_epoch.
 * Returns 32 on success, or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_derive_frame_mac_key(
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *session_id,
    size_t session_id_len,
    uint64_t auth_epoch,
    uint8_t *out_key32
);

/**
 * 9. Compute a 16-byte truncated HMAC-SHA256 frame MAC tag.
 * Returns 16 on success, or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_frame_mac_tag(
    const uint8_t *key32,
    const uint8_t *session_id,
    size_t session_id_len,
    uint64_t auth_epoch,
    uint8_t direction,
    const uint8_t *header_and_payload,
    size_t len,
    uint8_t *out_tag16
);

/**
 * 10. Constant-time verify a 16-byte frame MAC tag.
 * Returns 1 if valid, WSP_ERR_AUTH_FAILED (-4) if forged, or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_frame_mac_verify(
    const uint8_t *key32,
    const uint8_t *session_id,
    size_t session_id_len,
    uint64_t auth_epoch,
    uint8_t direction,
    const uint8_t *header_and_payload,
    size_t len,
    const uint8_t *tag16
);

/**
 * 11. Run NIST FIPS 204 ML-DSA-65 + Hybrid-Ed25519-ML-DSA-65 post-quantum self-check.
 * Returns 1 on pass, WSP_ERR_AUTH_FAILED (-4) on failure.
 */
WSP_API int32_t wsp_pq_selfcheck(void);

/** Opaque handle for a live Post-Quantum QUIC `wsp/1` client session. */
typedef struct WspClientHandle WspClientHandle;

/**
 * 12. Return the WSP C-ABI capability bitflags:
 *     WSP_CAP_CODEC | WSP_CAP_PQ_TOKENS | WSP_CAP_QUIC_CLIENT | WSP_CAP_BATCH_DELTA
 *     | WSP_CAP_WSP_TP | WSP_CAP_HYPER_FRONTIER (0x3F).
 */
WSP_API uint64_t wsp_abi_capabilities(void);

/**
 * 13. Connect to a live Post-Quantum QUIC `wsp/1` server (`X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384`).
 *     `ca_der_or_pem` accepts either raw DER bytes or PEM bytes (`-----BEGIN CERTIFICATE-----`).
 *     Fail-closed: returns NULL if `ca_der_or_pem` is NULL or `ca_len == 0`, or on any error.
 */
WSP_API WspClientHandle *wsp_client_connect_quic(
    const char *addr_utf8,
    const char *token_utf8,
    const uint8_t *ca_der_or_pem,
    size_t ca_len,
    uint32_t timeout_ms
);

/**
 * 14. Serialize the live observed TLS diagnostics and negotiated `wsp/1` capabilities as JSON.
 *     Returns bytes written (>= 0), or negative WSP_ERR_* code (-1 null, -2 cap too small).
 */
WSP_API int32_t wsp_client_tls_info(
    const WspClientHandle *client,
    uint8_t *out_json_buf,
    size_t out_cap
);

/**
 * 15. Invoke a durable idempotent action over the live Post-Quantum QUIC `wsp/1` connection.
 *     Serializes the resulting ActionRecord JSON into `out_json_buf`.
 *     Returns bytes written (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_client_invoke_action(
    const WspClientHandle *client,
    const char *op_id_utf8,
    const char *action_utf8,
    const char *payload_json_utf8,
    uint8_t *out_json_buf,
    size_t out_cap
);

/**
 * 16. Subscribe to `quotes` on the live Post-Quantum QUIC `wsp/1` connection, receive/reassemble
 *     the initial Snapshot, and serialize SnapshotMsg JSON into `out_json_buf`.
 *     Returns bytes written (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_client_snapshot_quotes(
    const WspClientHandle *client,
    uint8_t *out_json_buf,
    size_t out_cap
);

/**
 * 17. Gracefully close the live QUIC connection and free the `WspClientHandle` (no-op if NULL).
 */
WSP_API void wsp_client_close(WspClientHandle *client);

/* ============================================================================
 * Live Greenfield `WSP-TP` UDP Transport (`X25519 + ML-KEM-768` + Cauchy FEC + GDVC)
 * ============================================================================ */

/** Opaque handle for a live greenfield `WSP-TP` UDP server. */
typedef struct WspTpServerHandle WspTpServerHandle;

/** Opaque handle for a live greenfield `WSP-TP` UDP client session. */
typedef struct WspTpClientHandle WspTpClientHandle;

/**
 * 18. Start a live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Adaptive Cauchy GF(256) FEC + GDVC).
 *     Defaults to `"127.0.0.1:0"` if `bind_addr_utf8` is NULL or empty.
 *     Returns NULL on invalid address or bind failure.
 */
WSP_API WspTpServerHandle *wsp_tp_server_start(
    const char *bind_addr_utf8,
    uint8_t fec_enabled,
    uint8_t coalescing
);

/**
 * 19. Write the bound UTF-8 `"ip:port"` address of a `WSP-TP` server into `out_utf8` (NOT null-terminated).
 *     Returns byte length (>= 0), WSP_ERR_NULL_PTR (-1), or WSP_ERR_CAP_TOO_SMALL (-2).
 */
WSP_API int32_t wsp_tp_server_local_addr(
    const WspTpServerHandle *server,
    uint8_t *out_utf8,
    size_t out_cap
);

/**
 * 20. Cleanly shut down a live `WSP-TP` server and free the `WspTpServerHandle` (no-op if NULL).
 */
WSP_API void wsp_tp_server_close(WspTpServerHandle *server);

/**
 * 21. Connect a live greenfield `WSP-TP` UDP client via 1-RTT `X25519 + ML-KEM-768` handshake.
 *     Returns NULL on invalid address, handshake error, or timeout.
 */
WSP_API WspTpClientHandle *wsp_tp_client_connect(
    const char *addr_utf8,
    uint8_t fec_enabled,
    uint8_t coalescing,
    uint32_t timeout_ms
);

/**
 * 22. Serialize live `WSP-TP` PQ handshake diagnostics (`pq_kem`, `cipher`, `is_0rtt`,
 *     `handshake_wire_bytes`, `handshake_us`) and transport stats (`wire_bytes_tx`, `wire_bytes_rx`,
 *     `fec_repair_sent`, `fec_recovered`, `arq_retransmits`) as UTF-8 JSON into `out_json`.
 *     Returns bytes written (>= 0), or negative WSP_ERR_* code (-2 if `out_cap` too small).
 */
WSP_API int32_t wsp_tp_client_diagnostics(
    const WspTpClientHandle *client,
    uint8_t *out_json,
    size_t out_cap
);

/**
 * 23. Perform a live `WSP-TP` UDP echo roundtrip and write the echoed bytes into `out_buf`.
 *     Returns echoed byte length (>= 0), or negative WSP_ERR_* code (-2 if `out_cap` too small).
 */
WSP_API int32_t wsp_tp_client_echo(
    WspTpClientHandle *client,
    const uint8_t *msg_ptr,
    size_t msg_len,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 24. Gracefully close a live `WSP-TP` client session and free the `WspTpClientHandle` (no-op if NULL).
 */
WSP_API void wsp_tp_client_close(WspTpClientHandle *client);

/* ============================================================================
 * Hyper-Frontier ABI v1.3 (`LzRansSuperCodec`, `PrivacyShaper`, `AiTokenFrame`,
 *                           `PqDoubleRatchetPeer`)
 * ============================================================================ */

/**
 * 25. Encode bytes with `LzRansSuperCodec` (MDL-optimal selection across modes 0..=3).
 *     Writes selected mode (0=RawBypass, 1=Order0Rans, 2=DeltaZigZagRans, 3=Lz77MultiRans)
 *     into `*out_mode` if `out_mode` is non-NULL.
 *     Returns wire byte length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_supercodec_encode(
    const uint8_t *in_ptr,
    size_t in_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint8_t *out_mode
);

/**
 * 26. Fail-closed, decompression-bomb-proof decode of an `LzRansSuperCodec` wire payload.
 *     Enforces `orig_len <= min(max_out_len, out_cap)` before allocation.
 *     Returns decoded byte length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_supercodec_decode(
    const uint8_t *wire_ptr,
    size_t wire_len,
    size_t max_out_len,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 27. Compute the exact Padme-Geodesic quantized length bucket for `raw_len`.
 *     Guaranteed monotonic non-decreasing and `>= raw_len`.
 */
WSP_API size_t wsp_privacy_quantize_len(
    size_t raw_len,
    uint32_t k_min_shift,
    uint32_t sig_bits
);

/**
 * 28. Pad `payload` into a Padme-Geodesic privacy frame `[u16 LE orig_len][payload][0x00 padding]`
 *     of exact quantized length `wsp_privacy_quantize_len(payload_len + 2, k_min_shift, sig_bits)`.
 *     Returns padded byte length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_privacy_pad_frame(
    const uint8_t *payload_ptr,
    size_t payload_len,
    uint32_t k_min_shift,
    uint32_t sig_bits,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 29. Fail-closed unpadding of a Padme-Geodesic privacy frame (rejects non-zero padding tamper).
 *     Returns unpadded payload byte length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_privacy_unpad_frame(
    const uint8_t *frame_ptr,
    size_t frame_len,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 30. Encode an ultra-compact binary `AiTokenFrame` into `out_buf`.
 *     `lane`: AiLane (0..=3); `flags`: FinishReason (0..=5); `text_ptr`/`text_len`: valid UTF-8.
 *     Returns wire byte length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_ai_encode_token(
    uint32_t stream_id,
    uint32_t token_seq,
    uint32_t token_id,
    uint8_t lane,
    uint8_t flags,
    const uint8_t *text_ptr,
    size_t text_len,
    uint8_t *out_buf,
    size_t out_cap
);

/**
 * 31. Fail-closed decode of a binary `AiTokenFrame`, writing UTF-8 text into `out_text`.
 *     Scalar out-pointers are optional (written if non-NULL; `*out_lane` reports TokenStream=1).
 *     Returns UTF-8 text byte length (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_ai_decode_token(
    const uint8_t *wire_ptr,
    size_t wire_len,
    uint32_t *out_stream_id,
    uint32_t *out_token_seq,
    uint32_t *out_token_id,
    uint8_t *out_lane,
    uint8_t *out_flags,
    uint8_t *out_text,
    size_t out_text_cap
);

/**
 * 32. Run a live 3-epoch `PqDoubleRatchetPeer` (`X25519 + ML-KEM-768` + AES-256-GCM) Alice<->Bob
 *     self-test with stolen Epoch-1 `CompromisedStateSnapshot`, proving Forward Secrecy (Epoch 0
 *     unbreakable) and 1-Step Post-Compromise Quantum Self-Healing (Epoch 2 unbreakable).
 *     Writes UTF-8 JSON diagnostics into `out_json`.
 *     Returns bytes written (>= 0), or negative WSP_ERR_* code.
 */
WSP_API int32_t wsp_pq_ratchet_self_test(
    uint8_t *out_json,
    size_t out_cap
);

#ifdef __cplusplus
}
#endif

#endif /* WSP_H */
