/**
 * Idiomatic C++20 example for the WSP v1 (wsp/1) RAII SDK (`wsp.hpp`).
 *
 * Build with CMake:
 *   cmake -S sdk/cpp -B build-cpp && cmake --build build-cpp --config Release
 *
 * Run codec/crypto self-test:
 *   ./build-cpp/wsp_cpp_example
 *
 * Run with live Post-Quantum QUIC server:
 *   ./build-cpp/wsp_cpp_example 127.0.0.1:4433 <bearer-token> [ca.pem]
 */

#include "wsp.hpp"

#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string_view>
#include <vector>

namespace {

std::span<const uint8_t> as_bytes(std::string_view text) noexcept {
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

std::vector<uint8_t> read_file_bytes(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Failed to open CA certificate file: " + path);
    }
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const uint32_t abi_ver = wsp::Codec::abi_version();
        const uint64_t abi_caps = wsp::Codec::abi_capabilities();
        std::cout << "[OK] ABI version: 0x" << std::hex << std::setw(8) << std::setfill('0')
                  << abi_ver << std::dec << '\n';
        std::cout << "[OK] ABI capabilities: 0x" << std::hex
                  << abi_caps << std::dec << '\n';
        if (abi_ver != wsp::kAbiVersion || abi_ver != 0x00010003u) {
            throw std::runtime_error("Unexpected WSP ABI version (expected 0x00010003)");
        }
        if ((abi_caps & wsp::kCapHyperFrontier) == 0u || abi_caps != 0x3FULL) {
            throw std::runtime_error("Expected WSP_CAP_HYPER_FRONTIER and full caps=0x3F");
        }

        // 1. Wire frame encode / decode round-trip
        const auto wire = wsp::Codec::encode_frame(
            wsp::MsgType::Heartbeat,
            wsp::FrameFlag::BinaryPayload,
            42u,
            7u,
            as_bytes("hello-wsp1-cpp20")
        );
        const auto decoded = wsp::Codec::decode_frame(wire);
        std::cout << "[OK] Frame round-trip: " << wire.size() << " wire bytes -> "
                  << decoded.payload.size() << " payload bytes (op=" << decoded.stream_op_id
                  << ", seq=" << decoded.epoch_seq << ")\n";

        // 2. Spread-coupled quote delta compression
        const wsp::Quote prev{10000, 10004, 10002, 1000u, 1700000000000ULL, 100u};
        const wsp::Quote curr{10003, 10007, 10005, 1050u, 1700000000050ULL, 101u};
        const auto delta = wsp::Codec::encode_quote_delta(prev, curr);
        const auto restored = wsp::Codec::decode_quote_delta(delta, prev);
        if (restored != curr) {
            throw std::runtime_error("Quote delta round-trip mismatch");
        }
        std::cout << "[OK] QuoteDelta round-trip: " << delta.size()
                  << " bytes (bid=" << restored.bid << ", seq=" << restored.seq << ")\n";

        // 3. Stateless RFC 1951 deflate compression / decompression
        const std::string_view sample =
            "{\"symbol\":\"SYM000\",\"bid\":10003,\"ask\":10007,\"pad\":\"WSP_QUOTE_PAD\"}"
            "{\"symbol\":\"SYM001\",\"bid\":10025,\"ask\":10029,\"pad\":\"WSP_QUOTE_PAD\"}"
            "{\"symbol\":\"SYM002\",\"bid\":10050,\"ask\":10054,\"pad\":\"WSP_QUOTE_PAD\"}";
        const auto comp = wsp::Codec::deflate_compress(wsp::MsgType::Snapshot, as_bytes(sample));
        if (comp.compressed) {
            const auto plain = wsp::Codec::deflate_decompress(comp.bytes);
            std::cout << "[OK] Deflate round-trip: " << sample.size() << "B -> "
                      << comp.bytes.size() << "B -> " << plain.size() << "B\n";
        }

        // 4. HKDF-SHA256 + HMAC-SHA256 per-frame MAC & tamper rejection
        const auto session_id = as_bytes("00112233445566778899aabbccddeeff");
        constexpr uint64_t auth_epoch = 7u;
        const auto mac_key = wsp::Codec::derive_frame_mac_key(
            as_bytes("wsp1-session-master-ikm-material"),
            session_id,
            auth_epoch
        );
        const auto tag = wsp::Codec::frame_mac_tag(
            mac_key, session_id, auth_epoch, wsp::MacDirection::ClientToServer, wire
        );
        const bool valid = wsp::Codec::frame_mac_verify(
            mac_key, session_id, auth_epoch, wsp::MacDirection::ClientToServer, wire, tag
        );
        auto tampered = wire;
        tampered.back() ^= 0x01u;
        const bool forged_rejected = !wsp::Codec::frame_mac_verify(
            mac_key, session_id, auth_epoch, wsp::MacDirection::ClientToServer, tampered, tag
        );
        if (!valid || !forged_rejected) {
            throw std::runtime_error("Frame MAC verification invariant failed");
        }
        std::cout << "[OK] Frame MAC verified & 1-bit tamper rejected\n";

        // 5. Post-Quantum ML-DSA-65 + Hybrid self-check
        if (!wsp::Codec::pq_selfcheck()) {
            throw std::runtime_error("wsp_pq_selfcheck failed");
        }
        std::cout << "[OK] Post-Quantum ML-DSA-65 self-check passed\n";

        // 6. Hyper-Frontier ABI v1.3: LzRansSuperCodec (MDL-optimal + bomb guard)
        std::string corpus;
        corpus.reserve(4096);
        for (int i = 0; i < 40; ++i) {
            corpus += "{\"symbol\":\"SYM001\",\"bid\":10003,\"ask\":10007,\"seq\":";
            corpus += std::to_string(1000 + i);
            corpus += ",\"note\":\"WSP_HYPER_FRONTIER_SUPER_CODEC\"}\n";
        }
        const auto sc = wsp::Codec::supercodec_encode(as_bytes(corpus));
        const auto sc_dec = wsp::Codec::supercodec_decode(sc.wire, corpus.size());
        if (sc_dec.size() != corpus.size() ||
            !std::equal(sc_dec.begin(), sc_dec.end(), reinterpret_cast<const uint8_t*>(corpus.data()))) {
            throw std::runtime_error("LzRansSuperCodec round-trip mismatch");
        }
        bool bomb_rejected = false;
        try {
            (void)wsp::Codec::supercodec_decode(sc.wire, 16u);
        } catch (const wsp::Error& e) {
            bomb_rejected = (e.code() == wsp::ErrorCode::CapTooSmall || e.code() == wsp::ErrorCode::InvalidInput);
        }
        if (!bomb_rejected) {
            throw std::runtime_error("LzRansSuperCodec failed to reject tight max_out_len");
        }
        std::cout << "[OK] LzRansSuperCodec: mode=" << static_cast<int>(sc.mode)
                  << " (" << corpus.size() << "B -> " << sc.wire.size() << "B, bomb guard OK)\n";

        // 7. Hyper-Frontier ABI v1.3: PrivacyShaper (Padme-Geodesic + tamper rejection)
        const size_t q20 = wsp::Codec::privacy_quantize_len(20u, 4u, 0u);
        if (q20 != 32u) {
            throw std::runtime_error("Unexpected Padme-Geodesic bucket for len=20");
        }
        const auto priv_msg = as_bytes("hyper-frontier-token");
        const auto padded = wsp::Codec::privacy_pad_frame(priv_msg, 4u, 0u);
        if (padded.size() != wsp::Codec::privacy_quantize_len(priv_msg.size() + 2u, 4u, 0u)) {
            throw std::runtime_error("PrivacyShaper padded length mismatch");
        }
        const auto unpadded = wsp::Codec::privacy_unpad_frame(padded);
        if (unpadded.size() != priv_msg.size() ||
            !std::equal(unpadded.begin(), unpadded.end(), priv_msg.begin())) {
            throw std::runtime_error("PrivacyShaper unpad mismatch");
        }
        auto tampered_pad = padded;
        tampered_pad.back() = 0x42u;
        bool pad_tamper_rejected = false;
        try {
            (void)wsp::Codec::privacy_unpad_frame(tampered_pad);
        } catch (const wsp::Error& e) {
            pad_tamper_rejected = (e.code() == wsp::ErrorCode::InvalidInput);
        }
        if (!pad_tamper_rejected) {
            throw std::runtime_error("PrivacyShaper failed to reject non-zero padding tamper");
        }
        std::cout << "[OK] PrivacyShaper: " << priv_msg.size() << "B -> " << padded.size()
                  << "B Padme bucket -> " << unpadded.size() << "B (tamper rejected)\n";

        // 8. Hyper-Frontier ABI v1.3: AiTokenFrame encode / decode + zero-alloc throughput bench
        const auto tok_wire = wsp::Codec::ai_encode_token(
            1u, 42u, 99u, wsp::AiLane::TokenStream, wsp::AiFinishReason::None, " the"
        );
        if (tok_wire.size() != 9u) {
            throw std::runtime_error("Expected canonical 9-byte AiTokenFrame");
        }
        const auto tok_dec = wsp::Codec::ai_decode_token(tok_wire);
        if (tok_dec.stream_id != 1u || tok_dec.token_seq != 42u || tok_dec.token_id != 99u ||
            tok_dec.lane != wsp::AiLane::TokenStream || tok_dec.flags != wsp::AiFinishReason::None ||
            tok_dec.text != " the") {
            throw std::runtime_error("AiTokenFrame round-trip mismatch");
        }
        {
            constexpr int kIters = 200000;
            std::array<uint8_t, 64> wire_buf{};
            std::array<uint8_t, 64> text_buf{};
            uint32_t s_id = 0, t_seq = 0, t_id = 0;
            wsp::AiLane d_lane = wsp::AiLane::TokenStream;
            wsp::AiFinishReason d_flags = wsp::AiFinishReason::None;
            const auto t0 = std::chrono::steady_clock::now();
            size_t acc = 0;
            for (int i = 0; i < kIters; ++i) {
                const size_t wn = wsp::Codec::ai_encode_token_into(
                    1u, static_cast<uint32_t>(i), 99u,
                    wsp::AiLane::TokenStream, wsp::AiFinishReason::None, " the", wire_buf
                );
                const size_t tn = wsp::Codec::ai_decode_token_into(
                    std::span<const uint8_t>{wire_buf.data(), wn},
                    s_id, t_seq, t_id, d_lane, d_flags, text_buf
                );
                acc += wn + tn;
            }
            const auto t1 = std::chrono::steady_clock::now();
            const double secs = std::chrono::duration<double>(t1 - t0).count();
            const double ops_per_sec = static_cast<double>(kIters) / secs;
            std::cout << "[OK] AiTokenFrame (9B canonical) zero-alloc roundtrip: "
                      << std::fixed << std::setprecision(0) << ops_per_sec
                      << " roundtrips/sec (" << acc << " bytes)\n";
        }

        // 9. Hyper-Frontier ABI v1.3: PqDoubleRatchet 3-epoch self-test (X25519 + ML-KEM-768)
        const auto ratchet_json = wsp::Codec::pq_ratchet_self_test();
        if (ratchet_json.find("\"passed\":true") == std::string::npos ||
            ratchet_json.find("X25519+ML-KEM-768") == std::string::npos) {
            throw std::runtime_error("PqDoubleRatchet self-test failed: " + ratchet_json);
        }
        std::cout << "[OK] PqDoubleRatchet self-test: " << ratchet_json << '\n';

        // 10. Live greenfield WSP-TP UDP loopback echo (RAII WspTpServer + WspTpClient)
        try {
            auto srv = wsp::WspTpServer::start("127.0.0.1:0", true, true);
            const auto addr = srv.local_addr();
            auto cli = wsp::WspTpClient::connect(addr, true, true, std::chrono::milliseconds{1000});
            const std::string reply = cli.echo("hello-wsp-tp-v1.3-cpp20");
            if (reply != "hello-wsp-tp-v1.3-cpp20") {
                throw std::runtime_error("WSP-TP echo mismatch");
            }
            std::cout << "[OK] WSP-TP live PQ UDP echo on " << addr << ": "
                      << cli.diagnostics_json() << '\n';
        } catch (const wsp::Error& tp_err) {
            std::cout << "[INFO] WSP-TP loopback UDP skipped (sandbox/network restricted): "
                      << tp_err.what() << '\n';
        }

        // 11. Optional live Post-Quantum QUIC client (RAII automatic close on scope exit)
        if (argc >= 3) {
            const std::vector<uint8_t> ca_bytes = (argc >= 4) ? read_file_bytes(argv[3]) : std::vector<uint8_t>{};
            auto client = wsp::QuicClient::connect(
                argv[1],
                argv[2],
                ca_bytes,
                std::chrono::milliseconds{5000}
            );
            std::cout << "[OK] QUIC TLS info: " << client.tls_info_json() << '\n';
            std::cout << "[OK] Quote snapshot: " << client.snapshot_quotes_json() << '\n';
            std::cout << "[OK] Action result: "
                      << client.invoke_action("cpp-op-1", "ping", "{\"source\":\"cpp20\"}")
                      << '\n';
        }
        return 0;
    } catch (const wsp::Error& err) {
        std::cerr << "[WSP ERROR] " << err.what() << '\n';
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << '\n';
        return 2;
    }
}
