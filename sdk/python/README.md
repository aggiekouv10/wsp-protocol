# WSP Protocol Python SDK (`wsp-protocol`)

Zero-dependency Python 3.9+ `ctypes` bindings for the **WSP (`wsp/1`)** and **Hyper-Frontier ABI v1.3** (`0x00010003`, `32` exports, capabilities `0x3F`) native C-ABI (`wsp.dll` / `libwsp.so` / `libwsp.dylib`).

## Features

- **Wire Framing & Zero-Alloc Codecs**: `wsp_encode_frame_v1`, `wsp_decode_frame_v1`, spread-coupled `QuoteDelta`, and CRIME/BREACH-safe RFC 1951 deflate.
- **Per-Frame Cryptographic Auth**: HKDF-SHA256 key derivation + 16-byte HMAC-SHA256 frame MACs + NIST FIPS 204 `ML-DSA-65` & `Hybrid-Ed25519-ML-DSA-65` self-check.
- **Post-Quantum QUIC & Greenfield `WSP-TP` UDP**: `WspQuicClient`, `WspTpServer`, and `WspTpClient` (`X25519 + ML-KEM-768` + Adaptive Cauchy GF(256) FEC + GDVC).
- **Hyper-Frontier v1.3 (`WspNative`)**: `LzRansSuperCodec` (4-mode MDL), Padmé-Geodesic `PrivacyShaper`, binary `AiTokenFrame`, and `PqDoubleRatchetPeer` self-test.

## Quick Start

```python
from wsp_sdk import WspCodec, WspNative, WSP_ABI_VERSION

codec = WspCodec()
assert codec.abi_version() == WSP_ABI_VERSION  # 0x00010003

native = WspNative()
assert native.abi_capabilities() == 0x3F
```

## Verification

```bash
python sdk/python/test_sdk.py
python sdk/python/test_live_wsp_tp.py
python sdk/python/test_hyper_frontier_abi.py
```
