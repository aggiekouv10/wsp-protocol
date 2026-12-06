/*
 * Minimal C99 example for the WSP (`wsp/1`) native C-ABI (`wsp.h`).
 *
 * Build & run examples:
 *   Windows (MSVC):
 *     cl /W4 /std:c11 sdk\c\example.c /I sdk\c /link target\release\wsp.dll.lib
 *     copy target\release\wsp.dll . && example.exe
 *
 *   Linux / macOS (GCC / Clang):
 *     cc -std=c99 -Wall -Wextra sdk/c/example.c -I sdk/c -L target/release -lwsp -Wl,-rpath,target/release -o wsp_example
 *     ./wsp_example
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "wsp.h"

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", buf[i]);
    }
}

int main(void) {
    /* 1. Verify C-ABI version & v1.3 capability bitmask */
    uint32_t abi = wsp_abi_version();
    if (abi != WSP_ABI_VERSION) {
        fprintf(stderr, "ABI mismatch: expected 0x%08x, got 0x%08x\n",
                WSP_ABI_VERSION, abi);
        return 1;
    }
    uint64_t caps = wsp_abi_capabilities();
    uint64_t expected_caps = WSP_CAP_CODEC | WSP_CAP_PQ_TOKENS | WSP_CAP_QUIC_CLIENT
                           | WSP_CAP_BATCH_DELTA | WSP_CAP_WSP_TP | WSP_CAP_HYPER_FRONTIER;
    if (caps != expected_caps || caps != 0x3FULL || (caps & WSP_CAP_HYPER_FRONTIER) == 0ULL) {
        fprintf(stderr, "Capabilities mismatch: expected 0x%016" PRIx64 ", got 0x%016" PRIx64 "\n",
                expected_caps, caps);
        return 1;
    }
    printf("[OK] wsp_abi_version() = 0x%08x, wsp_abi_capabilities() = 0x%02" PRIx64 "\n",
           abi, caps);

    /* 2. Encode & decode a wsp/1 frame */
    const uint8_t payload[] = { 'h', 'e', 'l', 'l', 'o', '-', 'w', 's', 'p', '1' };
    uint8_t frame_buf[256];
    int32_t frame_len = wsp_encode_frame_v1(
        WSP_MSG_HEARTBEAT,
        WSP_FLAG_BINARY_PAYLOAD,
        42u,
        7u,
        payload,
        sizeof(payload),
        frame_buf,
        sizeof(frame_buf)
    );
    if (frame_len <= 0) {
        fprintf(stderr, "wsp_encode_frame_v1 failed: %d\n", frame_len);
        return 2;
    }

    uint8_t dec_type = 0, dec_flags = 0;
    uint64_t dec_op_id = 0, dec_epoch_seq = 0;
    uint8_t dec_payload[256];
    int32_t dec_len = wsp_decode_frame_v1(
        frame_buf,
        (size_t)frame_len,
        &dec_type,
        &dec_flags,
        &dec_op_id,
        &dec_epoch_seq,
        dec_payload,
        sizeof(dec_payload)
    );
    if (dec_len != (int32_t)sizeof(payload) ||
        dec_type != WSP_MSG_HEARTBEAT ||
        dec_flags != WSP_FLAG_BINARY_PAYLOAD ||
        dec_op_id != 42u ||
        dec_epoch_seq != 7u ||
        memcmp(dec_payload, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "wsp_decode_frame_v1 mismatch (rc=%d)\n", dec_len);
        return 3;
    }
    printf("[OK] Frame v1 round-trip: %d wire bytes (op=%" PRIu64 ", seq=%" PRIu64 ")\n",
           frame_len, dec_op_id, dec_epoch_seq);

    /* 3. Field-level quote delta compression */
    const int64_t  prev_bid = 10000, prev_ask = 10004, prev_last = 10002;
    const uint64_t prev_vol = 1000u, prev_ts = 1700000000000ULL, prev_seq = 100u;
    const int64_t  curr_bid = 10003, curr_ask = 10007, curr_last = 10005;
    const uint64_t curr_vol = 1050u, curr_ts = 1700000000050ULL, curr_seq = 101u;

    uint8_t delta_buf[128];
    int32_t delta_len = wsp_encode_quote_delta(
        prev_bid, prev_ask, prev_last, prev_vol, prev_ts, prev_seq,
        curr_bid, curr_ask, curr_last, curr_vol, curr_ts, curr_seq,
        delta_buf, sizeof(delta_buf)
    );
    if (delta_len <= 0) {
        fprintf(stderr, "wsp_encode_quote_delta failed: %d\n", delta_len);
        return 4;
    }

    int64_t  out_bid = 0, out_ask = 0, out_last = 0;
    uint64_t out_vol = 0, out_ts = 0, out_seq = 0;
    int32_t qd_rc = wsp_decode_quote_delta(
        delta_buf, (size_t)delta_len,
        prev_bid, prev_ask, prev_last, prev_vol, prev_ts, prev_seq,
        &out_bid, &out_ask, &out_last, &out_vol, &out_ts, &out_seq
    );
    if (qd_rc < 0 || out_bid != curr_bid || out_ask != curr_ask ||
        out_last != curr_last || out_vol != curr_vol ||
        out_ts != curr_ts || out_seq != curr_seq) {
        fprintf(stderr, "wsp_decode_quote_delta mismatch (rc=%d)\n", qd_rc);
        return 5;
    }
    printf("[OK] Quote delta round-trip: %d bytes (vs ~184 bytes JSON) bid=%" PRId64 " seq=%" PRIu64 "\n",
           delta_len, out_bid, out_seq);

    /* 4. Deflate compression & decompression */
    const char *sample =
        "{\"symbol\":\"SYM000\",\"bid\":10003,\"ask\":10007,\"pad\":\"WSP_QUOTE_PAD\"}"
        "{\"symbol\":\"SYM001\",\"bid\":10025,\"ask\":10029,\"pad\":\"WSP_QUOTE_PAD\"}"
        "{\"symbol\":\"SYM002\",\"bid\":10050,\"ask\":10054,\"pad\":\"WSP_QUOTE_PAD\"}";
    size_t sample_len = strlen(sample);
    uint8_t comp_buf[512];
    uint8_t comp_flag = 0;
    int32_t comp_len = wsp_deflate_compress(
        WSP_MSG_SNAPSHOT,
        (const uint8_t *)sample,
        sample_len,
        comp_buf,
        sizeof(comp_buf),
        &comp_flag
    );
    if (comp_len <= 0) {
        fprintf(stderr, "wsp_deflate_compress failed: %d\n", comp_len);
        return 6;
    }
    if (comp_flag) {
        uint8_t decomp_buf[512];
        int32_t decomp_len = wsp_deflate_decompress(
            comp_buf, (size_t)comp_len, decomp_buf, sizeof(decomp_buf)
        );
        if (decomp_len != (int32_t)sample_len || memcmp(decomp_buf, sample, sample_len) != 0) {
            fprintf(stderr, "wsp_deflate_decompress mismatch (rc=%d)\n", decomp_len);
            return 7;
        }
        printf("[OK] Deflate round-trip: %zuB -> %dB\n", sample_len, comp_len);
    }

    /* 5. HKDF-SHA256 frame MAC key derivation, 16-byte HMAC-SHA256 tag & tamper rejection */
    const uint8_t ikm[] = "wsp1-session-master-ikm-material";
    const uint8_t session_id[] = "00112233445566778899aabbccddeeff";
    const uint64_t auth_epoch = 7u;
    uint8_t mac_key[WSP_FRAME_MAC_KEY_LEN];
    uint8_t tag[WSP_FRAME_MAC_TAG_LEN];

    if (wsp_derive_frame_mac_key(ikm, sizeof(ikm) - 1,
                                 session_id, sizeof(session_id) - 1,
                                 auth_epoch, mac_key) < 0) {
        fprintf(stderr, "wsp_derive_frame_mac_key failed\n");
        return 8;
    }
    if (wsp_frame_mac_tag(mac_key, session_id, sizeof(session_id) - 1,
                          auth_epoch, WSP_DIR_CLIENT_TO_SERVER,
                          frame_buf, (size_t)frame_len, tag) < 0) {
        fprintf(stderr, "wsp_frame_mac_tag failed\n");
        return 9;
    }

    int32_t v_ok = wsp_frame_mac_verify(
        mac_key, session_id, sizeof(session_id) - 1,
        auth_epoch, WSP_DIR_CLIENT_TO_SERVER,
        frame_buf, (size_t)frame_len, tag
    );
    if (v_ok != 1) {
        fprintf(stderr, "Expected valid MAC (1), got %d\n", v_ok);
        return 10;
    }

    /* Flip 1 bit in the frame and verify forged rejection (-4) */
    frame_buf[frame_len - 1] ^= 0x01u;
    int32_t v_tampered = wsp_frame_mac_verify(
        mac_key, session_id, sizeof(session_id) - 1,
        auth_epoch, WSP_DIR_CLIENT_TO_SERVER,
        frame_buf, (size_t)frame_len, tag
    );
    frame_buf[frame_len - 1] ^= 0x01u; /* restore */
    if (v_tampered != WSP_ERR_AUTH_FAILED) {
        fprintf(stderr, "Expected forged MAC (%d), got %d\n", WSP_ERR_AUTH_FAILED, v_tampered);
        return 11;
    }

    /* Cross-direction reflection must also fail (-4) */
    int32_t v_reflected = wsp_frame_mac_verify(
        mac_key, session_id, sizeof(session_id) - 1,
        auth_epoch, WSP_DIR_SERVER_TO_CLIENT,
        frame_buf, (size_t)frame_len, tag
    );
    if (v_reflected != WSP_ERR_AUTH_FAILED) {
        fprintf(stderr, "Expected cross-direction rejection (%d), got %d\n",
                WSP_ERR_AUTH_FAILED, v_reflected);
        return 12;
    }

    printf("[OK] HKDF/HMAC-SHA256 frame MAC verified (tag=");
    print_hex(tag, sizeof(tag));
    printf("), bit-flip & reflection rejected (-4)\n");

    /* 6. Post-Quantum NIST FIPS 204 ML-DSA-65 + Hybrid self-check */
    int32_t pq_rc = wsp_pq_selfcheck();
    if (pq_rc != 1) {
        fprintf(stderr, "wsp_pq_selfcheck failed: %d\n", pq_rc);
        return 13;
    }
    printf("[OK] wsp_pq_selfcheck() = 1 (NIST FIPS 204 ML-DSA-65 + Hybrid)\n");

    /* 7. Hyper-Frontier ABI v1.3: LzRansSuperCodec, PrivacyShaper, AiTokenFrame, PqDoubleRatchet */
    uint8_t sc_wire[512];
    uint8_t sc_mode = 0;
    int32_t sc_len = wsp_supercodec_encode(
        (const uint8_t *)sample, sample_len, sc_wire, sizeof(sc_wire), &sc_mode
    );
    if (sc_len <= 0) {
        fprintf(stderr, "wsp_supercodec_encode failed: %d\n", sc_len);
        return 14;
    }
    uint8_t sc_dec[512];
    int32_t sc_dec_len = wsp_supercodec_decode(
        sc_wire, (size_t)sc_len, sizeof(sc_dec), sc_dec, sizeof(sc_dec)
    );
    if (sc_dec_len != (int32_t)sample_len || memcmp(sc_dec, sample, sample_len) != 0) {
        fprintf(stderr, "wsp_supercodec_decode mismatch (rc=%d)\n", sc_dec_len);
        return 15;
    }
    printf("[OK] LzRansSuperCodec round-trip: %zuB -> %dB (mode=%u)\n",
           sample_len, sc_len, (unsigned)sc_mode);

    size_t qlen = wsp_privacy_quantize_len(sizeof(payload) + 2u, 4u, 0u);
    if (qlen < sizeof(payload) + 2u) {
        fprintf(stderr, "wsp_privacy_quantize_len invalid: %zu\n", qlen);
        return 16;
    }
    uint8_t priv_buf[128];
    int32_t priv_len = wsp_privacy_pad_frame(
        payload, sizeof(payload), 4u, 0u, priv_buf, sizeof(priv_buf)
    );
    if (priv_len != (int32_t)qlen) {
        fprintf(stderr, "wsp_privacy_pad_frame mismatch: %d != %zu\n", priv_len, qlen);
        return 17;
    }
    uint8_t unpad_buf[128];
    int32_t unpad_len = wsp_privacy_unpad_frame(
        priv_buf, (size_t)priv_len, unpad_buf, sizeof(unpad_buf)
    );
    if (unpad_len != (int32_t)sizeof(payload) || memcmp(unpad_buf, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "wsp_privacy_unpad_frame mismatch (rc=%d)\n", unpad_len);
        return 18;
    }
    printf("[OK] PrivacyShaper Padme-Geodesic pad/unpad: %zuB -> %dB\n",
           sizeof(payload), priv_len);

    const uint8_t ai_tok[] = " the";
    uint8_t ai_wire[64];
    int32_t ai_len = wsp_ai_encode_token(
        1u, 42u, 99u, WSP_AI_LANE_TOKEN_STREAM, WSP_AI_FINISH_NONE,
        ai_tok, sizeof(ai_tok) - 1u, ai_wire, sizeof(ai_wire)
    );
    if (ai_len <= 0) {
        fprintf(stderr, "wsp_ai_encode_token failed: %d\n", ai_len);
        return 19;
    }
    uint32_t out_sid = 0, out_tseq = 0, out_tid = 0;
    uint8_t out_lane = 0, out_flags = 0;
    uint8_t out_txt[64];
    int32_t ai_dec_len = wsp_ai_decode_token(
        ai_wire, (size_t)ai_len, &out_sid, &out_tseq, &out_tid,
        &out_lane, &out_flags, out_txt, sizeof(out_txt)
    );
    if (ai_dec_len != (int32_t)(sizeof(ai_tok) - 1u) ||
        out_sid != 1u || out_tseq != 42u || out_tid != 99u ||
        out_lane != WSP_AI_LANE_TOKEN_STREAM || out_flags != WSP_AI_FINISH_NONE ||
        memcmp(out_txt, ai_tok, sizeof(ai_tok) - 1u) != 0) {
        fprintf(stderr, "wsp_ai_decode_token mismatch (rc=%d)\n", ai_dec_len);
        return 20;
    }
    printf("[OK] AiTokenFrame round-trip: %d wire bytes (seq=%" PRIu32 ", id=%" PRIu32 ")\n",
           ai_len, out_tseq, out_tid);

    uint8_t ratchet_json[1024];
    int32_t ratchet_len = wsp_pq_ratchet_self_test(ratchet_json, sizeof(ratchet_json) - 1u);
    if (ratchet_len <= 0) {
        fprintf(stderr, "wsp_pq_ratchet_self_test failed: %d\n", ratchet_len);
        return 21;
    }
    ratchet_json[ratchet_len] = '\0';
    if (strstr((const char *)ratchet_json, "\"passed\":true") == NULL) {
        fprintf(stderr, "wsp_pq_ratchet_self_test unexpected payload: %s\n", (const char *)ratchet_json);
        return 22;
    }
    printf("[OK] wsp_pq_ratchet_self_test() passed (%dB JSON)\n", ratchet_len);

    return 0;
}
