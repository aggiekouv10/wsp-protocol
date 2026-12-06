# WSP (`wsp/1`) & `WSP-TP` Universal Platform Adoption Hub — ABI v1.3

Production-ready, zero-bloat SDKs for **WSP (`wsp/1`, wire version `0x02`)**, greenfield **`WSP-TP` (`X25519 + ML-KEM-768` + Adaptive Cauchy GF(256) FEC + GDVC UDP Transport)**, and **Hyper-Frontier v1.3 (`LzRansSuperCodec`, Padmé-Geodesic `PrivacyShaper`, `AiTokenFrame`, `CancelEpochFrame`, `PqDoubleRatchet`)** across **14 languages and platforms** — universal post-quantum transport & AI streaming just like HTTPS/OpenSSL via the **32-symbol Universal C-ABI** (`sdk/c/wsp.h`, ABI `0x00010003`, capabilities `0x3F`).

---

## Universal 14-Language Adoption Matrix (ABI v1.3 — `32` Exports, `0x00010003`, `caps = 0x3F`)

| # | Language / Platform | Binding / Runtime | `ABI v1.3` (`0x00010003`) | `WSP-TP` UDP (PQ + FEC) | `LzRansSuperCodec` | `PrivacyShaper` | `AiTokenFrame` | `PqDoubleRatchet` | Package Manifest | Entry Point |
| --: | --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- | --- |
| 1 | **Rust** | Native reference crate (`wsp` / `wsp-transport`) | Native (`0x3F`) | Native | Native | Native | Native + `CancelEpoch` | Native | `Cargo.toml` | `src/lib.rs` |
| 2 | **C99** | Universal C-ABI (`wsp.dll` / `libwsp.so` / `libwsp.dylib`) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/c/wsp.h` | `sdk/c/example.c` |
| 3 | **C++20** | Header-only RAII wrapper (`std::span`) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/cpp/CMakeLists.txt` | `sdk/cpp/include/wsp.hpp` |
| 4 | **Python 3.9+** | Stdlib `ctypes` (0 runtime deps) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/python/pyproject.toml` | `sdk/python/wsp_sdk.py` |
| 5 | **TypeScript / JS** | Pure ESM (Node 20+ & Browser, 0 deps, `147.7 KiB` min / `33.5 KiB` gz) | Pure ESM (`0x3F`) | WebTransport / `WSS-Bin` | Via C-ABI / Bridge | Pure JS/TS | Pure JS/TS + `CancelEpoch` | Via C-ABI / Bridge | `sdk/ts/package.json` | `sdk/ts/wsp.min.mjs` |
| 6 | **Go 1.21+** | Pure Go stdlib (`crypto/tls` + `X25519MLKEM768`) | Pure Go / C-ABI | TLS 1.3 / C-ABI | Native / C-ABI | Pure Go / C-ABI | Pure Go / C-ABI | Native / C-ABI | `sdk/go/go.mod` | `sdk/go/client.go` |
| 7 | **Java 22+** | Project Panama Foreign Function & Memory (FFM) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/java/pom.xml` | `sdk/java/src/main/java/io/wsp/WspNative.java` |
| 8 | **C# / .NET 8+** | Zero-`unsafe` P/Invoke (`Span<byte>`, Unity/ASP.NET) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/csharp/Wsp.Sdk.csproj` | `sdk/csharp/WspNative.cs` |
| 9 | **Kotlin / Android** | Idiomatic Kotlin / JVM 22+ Panama FFM & Android JNI | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/kotlin/build.gradle.kts` | `sdk/kotlin/src/main/kotlin/io/wsp/WspClient.kt` |
| 10 | **Swift (iOS / macOS)** | Swift Package Manager (`CWsp` zero-copy C interop) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/swift/Package.swift` | `sdk/swift/Sources/Wsp/WspClient.swift` |
| 11 | **Dart / Flutter** | `dart:ffi` + `Finalizable` / `NativeFinalizer` | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/dart/pubspec.yaml` | `sdk/dart/lib/wsp.dart` |
| 12 | **Zig** | `@cImport("wsp.h")` + `extern "c"` zero-overhead slices | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/zig/build.zig` | `sdk/zig/src/wsp.zig` |
| 13 | **Ruby 3.0+** | Stdlib `Fiddle` FFI (0 runtime deps) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/ruby/wsp.gemspec` | `sdk/ruby/lib/wsp.rb` |
| 14 | **PHP 8.1+** | Native `ext-ffi` (`FFI::cdef`, 0 third-party deps) | 32 exports (`0x3F`) | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | Native C-ABI | `sdk/php/composer.json` | `sdk/php/src/WspClient.php` |

---

## 3-Line Connection & Hyper-Frontier Quickstarts (All 14 Platforms)

### 1. Rust
```rust
let client = wsp::bindings::quic::connect_quic_v1("127.0.0.1:4433", &token, &ca_der).await?;
let tls = client.tls_diagnostics(); // alpn == "wsp/1", key_exchange_group == "X25519MLKEM768"
let snap = client.snapshot_quotes().await?;
```

### 2. C99 (`sdk/c/wsp.h`)
```c
WspTpServerHandle *srv = wsp_tp_server_start("127.0.0.1:0", 1, 1);
uint8_t tok[64]; int32_t n = wsp_ai_encode_token(1, 0, 42, WSP_AI_LANE_TOKEN_STREAM, WSP_AI_FINISH_NONE, (const uint8_t*)"hi", 2, tok, sizeof(tok));
uint8_t report[4096]; wsp_pq_ratchet_self_test(report, sizeof(report)); wsp_tp_server_close(srv);
```

### 3. C++20 (`sdk/cpp/include/wsp.hpp`)
```cpp
auto srv = wsp::TpServer::start("127.0.0.1:0");
auto cli = wsp::TpClient::connect(srv.local_addr());
std::string reply = cli.echo("hello wsp-tp"); // RAII closes client & server on scope exit
```

### 4. Python 3 (`sdk/python/wsp_sdk.py`)
```python
with WspTpServer.start("127.0.0.1:0") as srv, WspTpClient.connect(srv.local_addr()) as cli:
    assert cli.diagnostics()["handshake_wire_bytes"] == 2484  # X25519+ML-KEM-768
    assert cli.echo(b"hello wsp-tp") == b"hello wsp-tp"
```

### 5. TypeScript / JavaScript — Node & Browser (`sdk/ts/wsp.min.mjs`)
```ts
const tokenWire = encodeAiTokenFrame(1, 0, 42, AiFinishReason.None, "hi"); // 7B exact Rust parity (~1.3M ops/s)
const cancelWire = encodeCancelEpochFrame(1, 2, CANCEL_EPOCH_FLAG_PREEMPT_LANE0); // 12B Lane-0 preempt (~27M ops/s)
const shaped = padPrivacyFrame(tokenWire, 4, 0); // Padme-Geodesic length quantization
```

### 6. Go (`sdk/go/client.go`)
```go
conn, err := wsp.DialWspTLS(ctx, "127.0.0.1:4433", wsp.DefaultClientTLSConfig("127.0.0.1", rootCAs), wsp.DefaultLimits())
conn.SetMACSession(ikm, sessionID, authEpoch, true)
_ = conn.WriteFrame(wsp.FrameV1{MsgType: wsp.MsgHeartbeat, StreamOpID: 1, Payload: []byte("ping")})
```

### 7. Java 22 Panama FFM (`sdk/java/.../WspNative.java`)
```java
MemorySegment srv = WspNative.tpServerStart("127.0.0.1:0", true, true);
MemorySegment cli = WspNative.tpClientConnect(WspNative.tpServerLocalAddr(srv), true, true, 5000);
byte[] reply = WspNative.tpClientEcho(cli, "hello wsp-tp".getBytes(StandardCharsets.UTF_8));
```

### 8. C# / .NET 8 (`sdk/csharp/WspNative.cs`)
```csharp
using var srv = WspTpServer.Start("127.0.0.1:0");
using var cli = WspTpClient.Connect(srv.LocalAddr());
string reply = cli.Echo("hello wsp-tp"); // X25519+ML-KEM-768 + Cauchy GF(256) FEC
```

### 9. Kotlin / Android (`sdk/kotlin/.../WspClient.kt`)
```kotlin
WspTpServer.start("127.0.0.1:0").use { srv ->
    WspTpClient.connect(srv.localAddr()).use { cli -> println(cli.echo("hello wsp-tp")) }
}
val tok = WspCodec.aiDecodeToken(WspCodec.aiEncodeToken(1, 0, 42, text = "hi"))
```

### 10. Swift — iOS / macOS (`sdk/swift/Sources/Wsp/WspClient.swift`)
```swift
let srv = try WspTpServer.start(); let cli = try WspTpClient.connect(address: try srv.localAddress())
let echoed = try cli.echo(Data("hello wsp-tp".utf8))
let ratchetJSON = try WspCodec.pqRatchetSelfTestJSON()
```

### 11. Dart / Flutter (`sdk/dart/lib/wsp.dart`)
```dart
final srv = WspTpServer.start(); final cli = WspTpClient.connect(address: srv.localAddr());
final echoed = cli.echo(Uint8List.fromList(utf8.encode('hello wsp-tp')));
final tok = WspCodec().aiDecodeToken(WspCodec().aiEncodeToken(streamId: 1, tokenSeq: 0, tokenId: 42, text: 'hi'));
```

### 12. Zig (`sdk/zig/src/wsp.zig`)
```zig
var srv = try wsp.TpServer.start("127.0.0.1:0", true, true); defer srv.deinit();
const enc = try wsp.supercodecEncode(allocator, "hyper-frontier zig"); defer allocator.free(enc.bytes);
const ratchet_json = try wsp.pqRatchetSelfTestJson(allocator); defer allocator.free(ratchet_json);
```

### 13. Ruby (`sdk/ruby/lib/wsp.rb`)
```ruby
codec = Wsp::Codec.new
tok = codec.ai_decode_token(codec.ai_encode_token(stream_id: 1, token_seq: 0, token_id: 42, text: "hi"))
raise unless codec.pq_ratchet_self_test["passed"]
```

### 14. PHP 8.1+ (`sdk/php/src/WspClient.php`)
```php
$wsp = new WspProtocol\WspClient();
$tok = $wsp->aiDecodeToken($wsp->aiEncodeToken(1, 0, 42, 'hi'));
assert($wsp->pqRatchetSelfTest()['passed'] === true);
```

---

## Native C-ABI Surface (`sdk/c/wsp.h` — All 32 Exports, ABI v1.3 `0x00010003`, `caps = 0x3F`)

Build the native shared library from the repository root with `cargo build --release --lib` (`target/release/wsp.dll` on Windows, `target/release/libwsp.so` on Linux, `target/release/libwsp.dylib` on macOS).

### Core Wire Codec, Compression & Cryptographic Exports (`1..=11`)

| # | Symbol | Signature / Purpose |
| --: | --- | --- |
| 1 | `wsp_abi_version()` | Returns `0x00010003` |
| 2 | `wsp_encode_frame_v1(...)` | Zero-alloc `wsp/1` (`0x57 0x53 0x02`) binary frame encoder with ULEB128 headers |
| 3 | `wsp_decode_frame_v1(...)` | Pre-allocation bounded `wsp/1` frame decoder |
| 4 | `wsp_encode_quote_delta(...)` | Spread-coupled ZigZag/ULEB128 binary quote delta (>80% smaller than JSON) |
| 5 | `wsp_decode_quote_delta(...)` | Reconstructs quote fields from baseline + binary delta |
| 6 | `wsp_deflate_compress(...)` | RFC 1951 raw deflate with CRIME/BREACH `Auth` no-compress enforcement |
| 7 | `wsp_deflate_decompress(...)` | Bounded raw deflate decompression with decompression-bomb guard |
| 8 | `wsp_derive_frame_mac_key(...)` | HKDF-SHA256 (`salt = session_id \|\| be64(epoch)`, `info = "wsp1-frame-mac"`) |
| 9 | `wsp_frame_mac_tag(...)` | 16-byte direction-bound HMAC-SHA256 frame authentication tag |
| 10 | `wsp_frame_mac_verify(...)` | Constant-time verification (`1` = valid, `-4` = forged/invalid) |
| 11 | `wsp_pq_selfcheck()` | NIST FIPS 204 `ML-DSA-65` + `Hybrid-Ed25519-ML-DSA-65` self-check (`1` = pass) |

### Live Post-Quantum QUIC `wsp/1` Client Exports (`12..=17`)

| # | Symbol | Signature / Purpose |
| --: | --- | --- |
| 12 | `wsp_abi_capabilities()` | Returns `uint64_t` capability bitmask (`0x3F`: codec, PQ tokens, QUIC client, batch delta, `WSP-TP`, Hyper-Frontier) |
| 13 | `wsp_client_connect_quic(...)` | Opens a live PQ QUIC `wsp/1` (`X25519MLKEM768`) connection and authenticates with a capability token |
| 14 | `wsp_client_tls_info(...)` | Writes live TLS 1.3 handshake diagnostics JSON (`alpn`, `key_exchange_group`, `cipher_suite`) |
| 15 | `wsp_client_invoke_action(...)` | Invokes a durable idempotent action over QUIC `wsp/1` and writes the `ActionRecord` JSON |
| 16 | `wsp_client_snapshot_quotes(...)` | Fetches a live `quotes` snapshot over QUIC `wsp/1` and writes the `SnapshotMsg` JSON |
| 17 | `wsp_client_close(...)` | Closes the QUIC connection and frees the native client handle |

### Live Greenfield `WSP-TP` UDP Transport Exports (`18..=24`, `WSP_CAP_WSP_TP = 1 << 4`)

| # | Symbol | Signature / Purpose |
| --: | --- | --- |
| 18 | `wsp_tp_server_start(...)` | Starts a live `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Adaptive Cauchy GF(256) FEC + GDVC; defaults to `127.0.0.1:0`) |
| 19 | `wsp_tp_server_local_addr(...)` | Writes the bound UTF-8 `"ip:port"` address (not null-terminated; returns byte length or `-2`) |
| 20 | `wsp_tp_server_close(...)` | Cleanly shuts down the `WSP-TP` server and frees its handle (safe no-op on `NULL`) |
| 21 | `wsp_tp_client_connect(...)` | Connects a live `WSP-TP` UDP client via 1-RTT `X25519 + ML-KEM-768` handshake (`2,484` wire bytes) |
| 22 | `wsp_tp_client_diagnostics(...)` | Writes JSON combining PQ handshake diagnostics (`pq_kem`, `cipher`, `is_0rtt`, `handshake_wire_bytes`, `handshake_us`) and transport stats (`wire_bytes_tx`, `wire_bytes_rx`, `fec_repair_sent`, `fec_recovered`, `arq_retransmits`) |
| 23 | `wsp_tp_client_echo(...)` | Sends a payload over live `WSP-TP` UDP and writes exact echoed bytes into `out_buf` |
| 24 | `wsp_tp_client_close(...)` | Gracefully closes the `WSP-TP` client session and frees its handle (safe no-op on `NULL`) |

### Hyper-Frontier ABI v1.3 Exports (`25..=32`, `WSP_CAP_HYPER_FRONTIER = 1 << 5`)

| # | Symbol | Signature / Purpose |
| --: | --- | --- |
| 25 | `wsp_supercodec_encode(...)` | MDL-optimal `LzRansSuperCodec` encoder selecting across modes `0=RawBypass`, `1=Order0Rans`, `2=DeltaZigZagRans`, `3=Lz77MultiRans` |
| 26 | `wsp_supercodec_decode(...)` | Fail-closed, decompression-bomb-proof `LzRansSuperCodec` decoder enforcing `orig_len <= min(max_out_len, out_cap)` before allocation |
| 27 | `wsp_privacy_quantize_len(...)` | Computes the monotonic Padmé-Geodesic quantized length bucket `B(L) >= raw_len` |
| 28 | `wsp_privacy_pad_frame(...)` | Pads payload into `[u16 LE orig_len][payload][0x00 padding]` at exact Padmé-Geodesic bucket length |
| 29 | `wsp_privacy_unpad_frame(...)` | Fail-closed unpadding of a Padmé-Geodesic privacy frame (rejects truncated headers and any non-zero padding tamper byte) |
| 30 | `wsp_ai_encode_token(...)` | Encodes an ultra-compact binary `AiTokenFrame` (`0xA0` tag + canonical ULEB128 fields + UTF-8 token delta) |
| 31 | `wsp_ai_decode_token(...)` | Fail-closed binary `AiTokenFrame` decoder returning stream/seq/token/lane/finish metadata and UTF-8 delta text |
| 32 | `wsp_pq_ratchet_self_test(...)` | Executes a live 3-epoch `PqDoubleRatchetPeer` (`X25519 + ML-KEM-768` + AES-256-GCM) Alice<->Bob self-test proving Forward Secrecy and 1-Step Post-Compromise Quantum Self-Healing |

---

## Verification & Test Commands

```bash
# 0. Build the native C-ABI v1.3 library & demo server
cargo build --release --lib --bin wsp

# 1. Python 3 (unit tests + live Post-Quantum QUIC, WSP-TP & Hyper-Frontier v1.3 tests)
python -m py_compile sdk/python/wsp_sdk.py sdk/python/test_sdk.py sdk/python/test_live_quic.py sdk/python/test_live_wsp_tp.py
python sdk/python/test_sdk.py
python sdk/python/test_live_wsp_tp.py
# (with `wsp demo --dashboard-addr 127.0.0.1:8090 --quic-addr 127.0.0.1:4433` running):
python sdk/python/test_live_quic.py

# 2. TypeScript / ESM codec + minifier + Hyper-Frontier v1.3 benchmark (22/22 tests)
node sdk/ts/minify-sdk.mjs
node sdk/ts/test-codec.mjs

# 3. Pure-Go SDK (wire_vectors.json bit-for-bit parity + TLS 1.3 loopback & MAC test)
cd sdk/go && go test -v ./...

# 4. C# / .NET 8 (zero-warning Roslyn compilation)
dotnet build sdk/csharp/Wsp.Sdk.csproj

# 5. C++20 (CMake)
cmake -S sdk/cpp -B sdk/cpp/build && cmake --build sdk/cpp/build

# 6. Java 22 (Maven) & Kotlin (Gradle)
mvn -f sdk/java/pom.xml test-compile
./gradlew -p sdk/kotlin build

# 7. Swift, Dart, Ruby, PHP, Zig
swift build --package-path sdk/swift
dart analyze sdk/dart/lib/wsp.dart
ruby -c sdk/ruby/lib/wsp.rb
php -l sdk/php/src/WspClient.php
zig build --build-file sdk/zig/build.zig
```
