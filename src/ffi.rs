//! Universal C-ABI FFI surface for `wsp/1` (`wsp.dll` / `libwsp.so` / `libwsp.dylib`).
//!
//! Error return convention across all `i32`-returning functions:
//! - `>= 0`: bytes written / bytes consumed / `1` (valid / self-check passed)
//! - `-1`: null pointer passed
//! - `-2`: caller output buffer capacity too small
//! - `-3`: invalid input / decode error / limit exceeded
//! - `-4`: MAC verification or post-quantum cryptographic authentication failed
//! - `-5`: network / QUIC transport / timeout error
//!
//! Every entry point is wrapped in `std::panic::catch_unwind` so Rust panics NEVER
//! unwind across the C ABI boundary.

#![allow(clippy::not_unsafe_ptr_arg_deref)]

use crate::auth::{derive_frame_mac_key, AuthManager, TokenAlg};
use crate::bindings::quic::QuicWspClient;
use crate::bindings::ClientStreamItem;
use crate::codec::deflate::{deflate_frame_compress, deflate_frame_decompress};
use crate::codec::fast_path::{
    decode_frame_v1_borrowed, decode_quote_delta_slice, encode_frame_v1_into,
    encode_quote_delta_into, uleb128_len_fast, QuoteDeltaFields, QUOTE_DELTA_MAX_BYTES,
};
use crate::contract::{
    Capabilities, ErrorCode, InvokeReq, Limits, MacDirection, MsgType, NegotiatedCapabilities,
    ResourceKind, SubscribeReq, WspError, ALPN_WSP_V1, FLAG_AUTHENTICATED_MAC, FLAG_COMPRESSED,
    FLAG_HAS_EXTENSIONS, FRAME_MAC_TAG_LEN, V1_RESERVED_FLAGS_MASK,
};
use crate::tls::pq_hybrid_crypto_provider;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use std::ffi::{c_char, CStr};
use std::net::{SocketAddr, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use wsp_transport::ai_stream::{AiLane, AiTokenFrame, FinishReason, MAX_AI_PAYLOAD_BYTES};
use wsp_transport::frontier::FrontierError;
use wsp_transport::hyper_frontier::{
    LzRansSuperCodec, PqDoubleRatchetPeer, PrivacyShaper, PrivacyShaperConfig,
};
use wsp_transport::transport::{WspTpClient, WspTpConfig, WspTpServer};

pub const WSP_ABI_VERSION: u32 = 0x0001_0003;
pub const WSP_ERR_NULL_PTR: i32 = -1;
pub const WSP_ERR_CAP_TOO_SMALL: i32 = -2;
pub const WSP_ERR_INVALID_INPUT: i32 = -3;
pub const WSP_ERR_AUTH_FAILED: i32 = -4;
pub const WSP_ERR_NETWORK: i32 = -5;

pub const WSP_CAP_CODEC: u64 = 1 << 0;
pub const WSP_CAP_PQ_TOKENS: u64 = 1 << 1;
pub const WSP_CAP_QUIC_CLIENT: u64 = 1 << 2;
pub const WSP_CAP_BATCH_DELTA: u64 = 1 << 3;
pub const WSP_CAP_WSP_TP: u64 = 1 << 4;
pub const WSP_CAP_HYPER_FRONTIER: u64 = 1 << 5;

#[inline]
fn ffi_guard<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(WSP_ERR_INVALID_INPUT)
}

#[inline]
fn parse_direction(direction: u8) -> Option<MacDirection> {
    match direction {
        0x01 => Some(MacDirection::ClientToServer),
        0x02 => Some(MacDirection::ServerToClient),
        _ => None,
    }
}

/// Compute 16-byte truncated HMAC-SHA256 frame MAC tag with zero heap allocations.
#[inline]
fn compute_frame_mac_zero_alloc(
    key32: &[u8; 32],
    session_id: &[u8],
    auth_epoch: u64,
    direction: MacDirection,
    header_and_payload: &[u8],
) -> [u8; FRAME_MAC_TAG_LEN] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key32);
    let mut ctx = ring::hmac::Context::with_key(&k);
    ctx.update(&[direction as u8]);
    ctx.update(header_and_payload);
    ctx.update(session_id);
    ctx.update(&auth_epoch.to_be_bytes());
    let full = ctx.sign();
    let mut out = [0u8; FRAME_MAC_TAG_LEN];
    out.copy_from_slice(&full.as_ref()[..FRAME_MAC_TAG_LEN]);
    out
}

/// 1. Return the WSP C-ABI version (`0x00010003`).
#[no_mangle]
pub extern "C" fn wsp_abi_version() -> u32 {
    WSP_ABI_VERSION
}

/// 2. Encode a `wsp/1` binary frame directly into `out_buf` (zero heap allocations).
///
/// Returns bytes written (`>= 0`), or `-1` (null ptr), `-2` (cap too small), `-3` (invalid input).
#[no_mangle]
pub extern "C" fn wsp_encode_frame_v1(
    msg_type: u8,
    flags: u8,
    stream_op_id: u64,
    epoch_seq: u64,
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() || (payload_len > 0 && payload.is_null()) {
            return WSP_ERR_NULL_PTR;
        }
        let Ok(mt) = MsgType::try_from(msg_type) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if (flags & V1_RESERVED_FLAGS_MASK) != 0
            || (flags & FLAG_HAS_EXTENSIONS) != 0
            || (flags & FLAG_AUTHENTICATED_MAC) != 0
            || (mt == MsgType::Auth && (flags & FLAG_COMPRESSED) != 0)
        {
            return WSP_ERR_INVALID_INPUT;
        }
        let limits = Limits::default();
        if payload_len > limits.max_decoded_bytes {
            return WSP_ERR_INVALID_INPUT;
        }
        let needed = 5
            + uleb128_len_fast(stream_op_id)
            + uleb128_len_fast(epoch_seq)
            + uleb128_len_fast(payload_len as u64)
            + payload_len;
        if needed > limits.max_frame_bytes || needed > i32::MAX as usize {
            return WSP_ERR_INVALID_INPUT;
        }
        if needed > out_cap {
            return WSP_ERR_CAP_TOO_SMALL;
        }

        let payload_slice: &[u8] = if payload_len == 0 {
            &[]
        } else {
            // SAFETY: caller passed non-null pointer with `payload_len` readable bytes.
            unsafe { std::slice::from_raw_parts(payload, payload_len) }
        };
        // SAFETY: `out_buf` is non-null and `out_cap >= needed`.
        let out_slice: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(out_buf, out_cap) };

        match encode_frame_v1_into(mt, flags, stream_op_id, epoch_seq, payload_slice, None, out_slice)
        {
            Ok(written) => written as i32,
            Err(_) => WSP_ERR_INVALID_INPUT,
        }
    })
}

/// 3. Decode a `wsp/1` binary frame directly into caller-provided output pointers (zero heap allocs).
///
/// Returns decoded payload length (`>= 0`), or `-1` (null ptr), `-2` (payload cap too small),
/// `-3` (invalid/malformed frame).
#[no_mangle]
pub extern "C" fn wsp_decode_frame_v1(
    frame_bytes: *const u8,
    frame_len: usize,
    out_msg_type: *mut u8,
    out_flags: *mut u8,
    out_stream_op_id: *mut u64,
    out_epoch_seq: *mut u64,
    out_payload: *mut u8,
    out_payload_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if frame_bytes.is_null()
            || out_msg_type.is_null()
            || out_flags.is_null()
            || out_stream_op_id.is_null()
            || out_epoch_seq.is_null()
            || (out_payload_cap > 0 && out_payload.is_null())
        {
            return WSP_ERR_NULL_PTR;
        }
        // SAFETY: `frame_bytes` is non-null with `frame_len` readable bytes.
        let src = unsafe { std::slice::from_raw_parts(frame_bytes, frame_len) };
        let limits = Limits::default();
        let Ok(frame) = decode_frame_v1_borrowed(src, &limits, None) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if frame.payload.len() > i32::MAX as usize {
            return WSP_ERR_INVALID_INPUT;
        }
        if frame.payload.len() > out_payload_cap {
            return WSP_ERR_CAP_TOO_SMALL;
        }
        if !frame.payload.is_empty() && out_payload.is_null() {
            return WSP_ERR_NULL_PTR;
        }

        // SAFETY: all non-null output pointers validated above.
        unsafe {
            *out_msg_type = frame.msg_type as u8;
            *out_flags = frame.flags;
            *out_stream_op_id = frame.stream_op_id;
            *out_epoch_seq = frame.epoch_seq;
            if !frame.payload.is_empty() {
                std::ptr::copy_nonoverlapping(
                    frame.payload.as_ptr(),
                    out_payload,
                    frame.payload.len(),
                );
            }
        }
        frame.payload.len() as i32
    })
}

/// 4. Encode a zero-allocation spread-coupled quote delta directly into `out_buf`.
///
/// Returns bytes written (`1..=61`), or `-1` (null ptr), `-2` (cap too small).
#[no_mangle]
pub extern "C" fn wsp_encode_quote_delta(
    prev_bid: i64,
    prev_ask: i64,
    prev_last: i64,
    prev_vol: u64,
    prev_ts: u64,
    prev_seq: u64,
    bid: i64,
    ask: i64,
    last: i64,
    vol: u64,
    ts: u64,
    seq: u64,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        let prev = QuoteDeltaFields {
            bid_cents: prev_bid,
            ask_cents: prev_ask,
            last_cents: prev_last,
            volume: prev_vol,
            ts_ms: prev_ts,
            seq: prev_seq,
        };
        let next = QuoteDeltaFields {
            bid_cents: bid,
            ask_cents: ask,
            last_cents: last,
            volume: vol,
            ts_ms: ts,
            seq,
        };
        let mut stack_buf = [0u8; QUOTE_DELTA_MAX_BYTES];
        let Ok(written) = encode_quote_delta_into(&prev, &next, &mut stack_buf) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if written > out_cap {
            return WSP_ERR_CAP_TOO_SMALL;
        }
        // SAFETY: `out_buf` is non-null and `out_cap >= written`.
        unsafe {
            std::ptr::copy_nonoverlapping(stack_buf.as_ptr(), out_buf, written);
        }
        written as i32
    })
}

/// 5. Decode a zero-allocation spread-coupled quote delta from `delta_bytes`.
///
/// Returns bytes consumed (`1..=61`), or `-1` (null ptr), `-3` (invalid delta).
#[no_mangle]
pub extern "C" fn wsp_decode_quote_delta(
    delta_bytes: *const u8,
    delta_len: usize,
    prev_bid: i64,
    prev_ask: i64,
    prev_last: i64,
    prev_vol: u64,
    prev_ts: u64,
    prev_seq: u64,
    out_bid: *mut i64,
    out_ask: *mut i64,
    out_last: *mut i64,
    out_vol: *mut u64,
    out_ts: *mut u64,
    out_seq: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if delta_bytes.is_null()
            || out_bid.is_null()
            || out_ask.is_null()
            || out_last.is_null()
            || out_vol.is_null()
            || out_ts.is_null()
            || out_seq.is_null()
        {
            return WSP_ERR_NULL_PTR;
        }
        let prev = QuoteDeltaFields {
            bid_cents: prev_bid,
            ask_cents: prev_ask,
            last_cents: prev_last,
            volume: prev_vol,
            ts_ms: prev_ts,
            seq: prev_seq,
        };
        // SAFETY: `delta_bytes` is non-null with `delta_len` readable bytes.
        let src = unsafe { std::slice::from_raw_parts(delta_bytes, delta_len) };
        let Ok((decoded, consumed)) = decode_quote_delta_slice(&prev, src) else {
            return WSP_ERR_INVALID_INPUT;
        };
        // SAFETY: all 6 output pointers validated non-null above.
        unsafe {
            *out_bid = decoded.bid_cents;
            *out_ask = decoded.ask_cents;
            *out_last = decoded.last_cents;
            *out_vol = decoded.volume;
            *out_ts = decoded.ts_ms;
            *out_seq = decoded.seq;
        }
        consumed as i32
    })
}

/// 6. Stateless RFC 1951 (`deflate-raw`) compression with CRIME/BREACH `Auth` bypass.
///
/// Writes `1` to `*out_compressed_flag` if compressed, `0` if bypassed/uncompressed.
/// Returns bytes written (`>= 0`), or `-1` (null ptr), `-2` (cap too small), `-3` (invalid input).
#[no_mangle]
pub extern "C" fn wsp_deflate_compress(
    msg_type: u8,
    input: *const u8,
    input_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_compressed_flag: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() || out_compressed_flag.is_null() || (input_len > 0 && input.is_null())
        {
            return WSP_ERR_NULL_PTR;
        }
        let Ok(mt) = MsgType::try_from(msg_type) else {
            return WSP_ERR_INVALID_INPUT;
        };
        let limits = Limits::default();
        if input_len > limits.max_decoded_bytes {
            return WSP_ERR_INVALID_INPUT;
        }
        let in_slice: &[u8] = if input_len == 0 {
            &[]
        } else {
            // SAFETY: non-null pointer with `input_len` readable bytes.
            unsafe { std::slice::from_raw_parts(input, input_len) }
        };
        let (out_vec, compressed) = deflate_frame_compress(mt, in_slice);
        if out_vec.len() > i32::MAX as usize {
            return WSP_ERR_INVALID_INPUT;
        }
        if out_vec.len() > out_cap {
            return WSP_ERR_CAP_TOO_SMALL;
        }
        // SAFETY: `out_buf` and `out_compressed_flag` are non-null and `out_cap >= out_vec.len()`.
        unsafe {
            if !out_vec.is_empty() {
                std::ptr::copy_nonoverlapping(out_vec.as_ptr(), out_buf, out_vec.len());
            }
            *out_compressed_flag = u8::from(compressed);
        }
        out_vec.len() as i32
    })
}

/// 7. Stateless RFC 1951 (`deflate-raw`) decompression with continuous bomb guard.
///
/// Returns decompressed bytes written (`>= 0`), or `-1` (null ptr), `-2` (cap too small),
/// `-3` (invalid stream or decompression bomb exceeding `Limits::default().max_decoded_bytes`).
#[no_mangle]
pub extern "C" fn wsp_deflate_decompress(
    input: *const u8,
    input_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if input.is_null() || out_buf.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        let limits = Limits::default();
        // SAFETY: `input` is non-null with `input_len` readable bytes.
        let in_slice = unsafe { std::slice::from_raw_parts(input, input_len) };
        let Ok(decoded) = deflate_frame_decompress(in_slice, limits.max_decoded_bytes) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if decoded.len() > i32::MAX as usize {
            return WSP_ERR_INVALID_INPUT;
        }
        if decoded.len() > out_cap {
            return WSP_ERR_CAP_TOO_SMALL;
        }
        // SAFETY: `out_buf` is non-null and `out_cap >= decoded.len()`.
        unsafe {
            if !decoded.is_empty() {
                std::ptr::copy_nonoverlapping(decoded.as_ptr(), out_buf, decoded.len());
            }
        }
        decoded.len() as i32
    })
}

/// 8. Derive a 32-byte `wsp/1` per-session frame MAC key via HKDF-SHA256.
///
/// Returns `32` on success, or `-1` (null ptr).
#[no_mangle]
pub extern "C" fn wsp_derive_frame_mac_key(
    ikm: *const u8,
    ikm_len: usize,
    session_id: *const u8,
    session_id_len: usize,
    auth_epoch: u64,
    out_key32: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if out_key32.is_null()
            || (ikm_len > 0 && ikm.is_null())
            || (session_id_len > 0 && session_id.is_null())
        {
            return WSP_ERR_NULL_PTR;
        }
        let ikm_slice: &[u8] = if ikm_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ikm, ikm_len) }
        };
        let sid_slice: &[u8] = if session_id_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(session_id, session_id_len) }
        };
        let key = derive_frame_mac_key(ikm_slice, sid_slice, auth_epoch);
        // SAFETY: `out_key32` points to at least 32 writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(key.as_ptr(), out_key32, 32);
        }
        32
    })
}

/// 9. Compute a 16-byte truncated HMAC-SHA256 frame MAC tag bound to direction, session_id, and epoch.
///
/// `direction`: `1` = ClientToServer, `2` = ServerToClient.
/// Returns `16` on success, `-1` (null ptr), or `-3` (invalid direction).
#[no_mangle]
pub extern "C" fn wsp_frame_mac_tag(
    key32: *const u8,
    session_id: *const u8,
    session_id_len: usize,
    auth_epoch: u64,
    direction: u8,
    header_and_payload: *const u8,
    len: usize,
    out_tag16: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if key32.is_null()
            || out_tag16.is_null()
            || (session_id_len > 0 && session_id.is_null())
            || (len > 0 && header_and_payload.is_null())
        {
            return WSP_ERR_NULL_PTR;
        }
        let Some(dir) = parse_direction(direction) else {
            return WSP_ERR_INVALID_INPUT;
        };
        let mut key_arr = [0u8; 32];
        // SAFETY: `key32` points to 32 readable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(key32, key_arr.as_mut_ptr(), 32);
        }
        let sid_slice: &[u8] = if session_id_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(session_id, session_id_len) }
        };
        let hp_slice: &[u8] = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(header_and_payload, len) }
        };
        let tag = compute_frame_mac_zero_alloc(&key_arr, sid_slice, auth_epoch, dir, hp_slice);
        // SAFETY: `out_tag16` points to at least 16 writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(tag.as_ptr(), out_tag16, FRAME_MAC_TAG_LEN);
        }
        FRAME_MAC_TAG_LEN as i32
    })
}

/// 10. Constant-time verify a 16-byte frame MAC tag.
///
/// Returns `1` if valid, `-1` (null ptr), `-3` (invalid direction), or `-4` (MAC verification failed).
#[allow(deprecated)]
#[no_mangle]
pub extern "C" fn wsp_frame_mac_verify(
    key32: *const u8,
    session_id: *const u8,
    session_id_len: usize,
    auth_epoch: u64,
    direction: u8,
    header_and_payload: *const u8,
    len: usize,
    tag16: *const u8,
) -> i32 {
    ffi_guard(|| {
        if key32.is_null()
            || tag16.is_null()
            || (session_id_len > 0 && session_id.is_null())
            || (len > 0 && header_and_payload.is_null())
        {
            return WSP_ERR_NULL_PTR;
        }
        let Some(dir) = parse_direction(direction) else {
            return WSP_ERR_INVALID_INPUT;
        };
        let mut key_arr = [0u8; 32];
        // SAFETY: `key32` points to 32 readable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(key32, key_arr.as_mut_ptr(), 32);
        }
        let sid_slice: &[u8] = if session_id_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(session_id, session_id_len) }
        };
        let hp_slice: &[u8] = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(header_and_payload, len) }
        };
        let tag_slice = unsafe { std::slice::from_raw_parts(tag16, FRAME_MAC_TAG_LEN) };

        let expected = compute_frame_mac_zero_alloc(&key_arr, sid_slice, auth_epoch, dir, hp_slice);
        if ring::constant_time::verify_slices_are_equal(&expected, tag_slice).is_ok() {
            1
        } else {
            WSP_ERR_AUTH_FAILED
        }
    })
}

/// 11. Run a real post-quantum cryptographic self-check:
///     mints & verifies BOTH a FIPS 204 `ML-DSA-65` capability token AND a
///     `Hybrid-Ed25519-ML-DSA-65` capability token (plus verifies tamper rejection).
///
/// Returns `1` on pass, `-4` on cryptographic failure.
#[no_mangle]
pub extern "C" fn wsp_pq_selfcheck() -> i32 {
    ffi_guard(|| {
        let auth = AuthManager::new_phase0_fixture();
        let p0 = AuthManager::principal_for(0);
        let scopes = vec!["quotes:read".to_string(), "actions:write".to_string()];

        let Ok(mldsa_tok) = auth.mint_mldsa65_token(&p0, scopes.clone(), 60_000) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if auth
            .verify_capability_token_pinned(&mldsa_tok, Some(TokenAlg::MlDsa65), Some("quotes:read"))
            .is_err()
        {
            return WSP_ERR_AUTH_FAILED;
        }

        let Ok(hybrid_tok) = auth.mint_hybrid_pq_token(&p0, scopes, 60_000) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if auth
            .verify_capability_token_pinned(
                &hybrid_tok,
                Some(TokenAlg::HybridEdMlDsa65),
                Some("actions:write"),
            )
            .is_err()
        {
            return WSP_ERR_AUTH_FAILED;
        }

        // Fail-closed replay rejection sanity check
        if auth.verify_capability_token(&hybrid_tok, None).is_ok() {
            return WSP_ERR_AUTH_FAILED;
        }

        1
    })
}

// ============================================================================
// Live Post-Quantum QUIC `wsp/1` C-ABI Client (`X25519MLKEM768` + TLS 1.3)
// ============================================================================

const MAX_CA_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_QUIC_TIMEOUT_MS: u32 = 5_000;

static FFI_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, ()>> = OnceLock::new();

fn ffi_runtime() -> Option<&'static tokio::runtime::Runtime> {
    FFI_RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("wsp-ffi-quic")
                .enable_all()
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .ok()
}

fn block_on_ffi<F, T>(fut: F) -> Option<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let rt = ffi_runtime()?;
    if tokio::runtime::Handle::try_current().is_ok() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        rt.spawn(async move {
            let out = fut.await;
            let _ = tx.send(out);
        });
        rx.recv().ok()
    } else {
        Some(rt.block_on(fut))
    }
}

/// Opaque handle owning a live Post-Quantum QUIC `wsp/1` client session.
pub struct WspClientHandle {
    client: Arc<QuicWspClient>,
    timeout: Duration,
}

fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller passed a valid null-terminated C string pointer.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

fn decode_std_base64(input: &[u8]) -> Option<Vec<u8>> {
    #[inline]
    fn b64_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _rem) = clean.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = b64_val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(chunk[2])?;
            let d = b64_val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn parse_ca_certs_der_or_pem(input: &[u8]) -> Option<Vec<CertificateDer<'static>>> {
    if input.is_empty() || input.len() > MAX_CA_BUNDLE_BYTES {
        return None;
    }
    const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
    const END_MARKER: &str = "-----END CERTIFICATE-----";

    if let Ok(text) = std::str::from_utf8(input) {
        if text.contains(BEGIN_MARKER) {
            let mut certs = Vec::new();
            let mut rest = text;
            while let Some(start) = rest.find(BEGIN_MARKER) {
                let after_begin = &rest[start + BEGIN_MARKER.len()..];
                let end = after_begin.find(END_MARKER)?;
                let der = decode_std_base64(&after_begin.as_bytes()[..end])?;
                if der.is_empty() {
                    return None;
                }
                certs.push(CertificateDer::from(der));
                rest = &after_begin[end + END_MARKER.len()..];
            }
            return if certs.is_empty() { None } else { Some(certs) };
        }
    }
    Some(vec![CertificateDer::from(input.to_vec())])
}

fn build_pq_quic_client_config(ca_bytes: &[u8]) -> Option<Arc<rustls::ClientConfig>> {
    let certs = parse_ca_certs_der_or_pem(ca_bytes)?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).ok()?;
    }
    if roots.is_empty() {
        return None;
    }
    let _ = pq_hybrid_crypto_provider().install_default();
    let provider = Arc::new(pq_hybrid_crypto_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_WSP_V1.to_vec()];
    cfg.enable_early_data = false;
    Some(Arc::new(cfg))
}

fn parse_quic_addr(addr: &str) -> Option<(SocketAddr, String)> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        let server_name = if sa.ip().is_loopback() {
            "localhost".to_string()
        } else {
            sa.ip().to_string()
        };
        return Some((sa, server_name));
    }
    let colon = trimmed.rfind(':')?;
    let host_part = trimmed[..colon].trim();
    let host = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_part);
    if host.is_empty() {
        return None;
    }
    let resolved: Vec<SocketAddr> = trimmed.to_socket_addrs().ok()?.collect();
    let sa = resolved
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| resolved.first().copied())?;
    Some((sa, host.to_string()))
}

fn map_wsp_err(err: &WspError) -> i32 {
    match err.code {
        ErrorCode::Unauthorized | ErrorCode::Revoked => WSP_ERR_AUTH_FAILED,
        ErrorCode::InvalidFrame
        | ErrorCode::OperationConflict
        | ErrorCode::PayloadTooLarge
        | ErrorCode::FrameTooLarge
        | ErrorCode::JsonDepthExceeded
        | ErrorCode::ExtensionLimitExceeded
        | ErrorCode::UnsupportedRequiredFeature => WSP_ERR_INVALID_INPUT,
        _ => WSP_ERR_NETWORK,
    }
}

fn write_bytes_to_out(src: &[u8], out_buf: *mut u8, out_cap: usize) -> i32 {
    if src.len() > i32::MAX as usize {
        return WSP_ERR_INVALID_INPUT;
    }
    if src.len() > out_cap {
        return WSP_ERR_CAP_TOO_SMALL;
    }
    if !src.is_empty() {
        // SAFETY: caller validated `out_buf` non-null and `out_cap >= src.len()`.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), out_buf, src.len());
        }
    }
    src.len() as i32
}

#[derive(serde::Serialize)]
struct FfiClientTlsInfo<'a> {
    binding: &'a str,
    alpn: &'a str,
    tls_version: &'a str,
    cipher_suite: &'a str,
    key_exchange_group: &'a str,
    key_exchange_detail: &'a str,
    early_data_enabled: bool,
    hybrid_pq_observed: bool,
    evidence_source: &'a str,
    principal_id: &'a str,
    tenant_id: &'a str,
    auth_epoch: u64,
    session_id: Option<&'a str>,
    negotiated: Option<&'a NegotiatedCapabilities>,
}

/// 12. Return the WSP C-ABI capability bitflags (`0x3F`):
///     `WSP_CAP_CODEC | WSP_CAP_PQ_TOKENS | WSP_CAP_QUIC_CLIENT | WSP_CAP_BATCH_DELTA | WSP_CAP_WSP_TP | WSP_CAP_HYPER_FRONTIER`.
#[no_mangle]
pub extern "C" fn wsp_abi_capabilities() -> u64 {
    WSP_CAP_CODEC
        | WSP_CAP_PQ_TOKENS
        | WSP_CAP_QUIC_CLIENT
        | WSP_CAP_BATCH_DELTA
        | WSP_CAP_WSP_TP
        | WSP_CAP_HYPER_FRONTIER
}

/// 13. Connect to a live Post-Quantum QUIC `wsp/1` server (`X25519MLKEM768` + TLS 1.3).
///
/// `ca_der_or_pem` accepts either raw DER bytes or PEM bytes (`-----BEGIN CERTIFICATE-----`).
/// Fail-closed: returns NULL if `ca_der_or_pem` is NULL or `ca_len == 0`, or on any error.
#[no_mangle]
pub extern "C" fn wsp_client_connect_quic(
    addr_utf8: *const c_char,
    token_utf8: *const c_char,
    ca_der_or_pem: *const u8,
    ca_len: usize,
    timeout_ms: u32,
) -> *mut WspClientHandle {
    catch_unwind(AssertUnwindSafe(|| {
        if addr_utf8.is_null()
            || token_utf8.is_null()
            || ca_der_or_pem.is_null()
            || ca_len == 0
        {
            return std::ptr::null_mut();
        }
        let Some(addr_str) = cstr_to_str(addr_utf8) else {
            return std::ptr::null_mut();
        };
        let Some(token_str) = cstr_to_str(token_utf8) else {
            return std::ptr::null_mut();
        };
        if token_str.is_empty() {
            return std::ptr::null_mut();
        }
        let Some((server_addr, server_name)) = parse_quic_addr(addr_str) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `ca_der_or_pem` is non-null with `ca_len` readable bytes.
        let ca_slice = unsafe { std::slice::from_raw_parts(ca_der_or_pem, ca_len) };
        let Some(rustls_cfg) = build_pq_quic_client_config(ca_slice) else {
            return std::ptr::null_mut();
        };

        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_QUIC_TIMEOUT_MS
        } else {
            timeout_ms
        };
        let timeout = Duration::from_millis(effective_timeout_ms as u64);
        let token = token_str.to_string();

        let mut caps = Capabilities::full_v1();
        caps.auth_mac = false;

        let res = block_on_ffi(async move {
            tokio::time::timeout(
                timeout,
                QuicWspClient::connect_v1_with_client_config(
                    server_addr,
                    &server_name,
                    &token,
                    rustls_cfg,
                    Limits::default(),
                    timeout,
                    caps,
                ),
            )
            .await
        });

        match res {
            Some(Ok(Ok(client))) => Box::into_raw(Box::new(WspClientHandle {
                client: Arc::new(client),
                timeout,
            })),
            _ => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// 14. Serialize the live observed `TlsDiagnostics` and negotiated `wsp/1` capabilities to JSON.
///
/// Returns bytes written (`>= 0`), or `-1` (null ptr), `-2` (cap too small).
#[no_mangle]
pub extern "C" fn wsp_client_tls_info(
    client: *const WspClientHandle,
    out_json_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if client.is_null() || out_json_buf.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        // SAFETY: `client` is non-null and points to a valid `WspClientHandle`.
        let handle = unsafe { &*client };
        let tls = &handle.client.auth_ok.tls;
        let normalized_kx = if tls.key_exchange_group.starts_with("X25519MLKEM768") {
            "X25519MLKEM768"
        } else {
            tls.key_exchange_group.as_str()
        };
        let info = FfiClientTlsInfo {
            binding: &tls.binding,
            alpn: &tls.alpn,
            tls_version: &tls.tls_version,
            cipher_suite: &tls.cipher_suite,
            key_exchange_group: normalized_kx,
            key_exchange_detail: &tls.key_exchange_group,
            early_data_enabled: tls.early_data_enabled,
            hybrid_pq_observed: tls.hybrid_pq_observed,
            evidence_source: &tls.evidence_source,
            principal_id: &handle.client.auth_ok.principal_id,
            tenant_id: &handle.client.auth_ok.tenant_id,
            auth_epoch: handle.client.auth_ok.auth_epoch,
            session_id: handle
                .client
                .v1
                .as_ref()
                .map(|v| v.auth_ok_v1.session_id.as_str()),
            negotiated: handle.client.v1.as_ref().map(|v| &v.negotiated),
        };
        let Ok(json_bytes) = serde_json::to_vec(&info) else {
            return WSP_ERR_INVALID_INPUT;
        };
        write_bytes_to_out(&json_bytes, out_json_buf, out_cap)
    })
}

/// 15. Run a durable idempotent `InvokeReq` over the live Post-Quantum QUIC `wsp/1` connection.
///
/// Serializes the resulting `ActionRecord` JSON into `out_json_buf`.
/// Returns bytes written (`>= 0`), or negative `WSP_ERR_*` code.
#[no_mangle]
pub extern "C" fn wsp_client_invoke_action(
    client: *const WspClientHandle,
    op_id_utf8: *const c_char,
    action_utf8: *const c_char,
    payload_json_utf8: *const c_char,
    out_json_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if client.is_null()
            || op_id_utf8.is_null()
            || action_utf8.is_null()
            || payload_json_utf8.is_null()
            || out_json_buf.is_null()
        {
            return WSP_ERR_NULL_PTR;
        }
        let Some(op_id) = cstr_to_str(op_id_utf8) else {
            return WSP_ERR_INVALID_INPUT;
        };
        let Some(action) = cstr_to_str(action_utf8) else {
            return WSP_ERR_INVALID_INPUT;
        };
        let Some(payload_str) = cstr_to_str(payload_json_utf8) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if op_id.is_empty() || action.is_empty() {
            return WSP_ERR_INVALID_INPUT;
        }
        let Ok(payload_val) = serde_json::from_str::<serde_json::Value>(payload_str) else {
            return WSP_ERR_INVALID_INPUT;
        };

        // SAFETY: `client` is non-null and points to a valid `WspClientHandle`.
        let handle = unsafe { &*client };
        let quic = Arc::clone(&handle.client);
        let timeout = handle.timeout;
        let req = InvokeReq {
            operation_id: op_id.to_string(),
            action: action.to_string(),
            payload: payload_val,
            inject_fault: None,
        };

        let res = block_on_ffi(async move {
            tokio::time::timeout(timeout, quic.invoke_action(&req, Vec::new())).await
        });

        let record = match res {
            Some(Ok(Ok(r))) => r,
            Some(Ok(Err(e))) => return map_wsp_err(&e),
            Some(Err(_)) | None => return WSP_ERR_NETWORK,
        };

        let Ok(json_bytes) = serde_json::to_vec(&record) else {
            return WSP_ERR_INVALID_INPUT;
        };
        write_bytes_to_out(&json_bytes, out_json_buf, out_cap)
    })
}

/// 16. Subscribe to `quotes` on the live `wsp/1` QUIC connection, receive/reassemble the
///     initial `Snapshot`, and serialize `SnapshotMsg` JSON into `out_json_buf`.
///
/// Returns bytes written (`>= 0`), or negative `WSP_ERR_*` code.
#[no_mangle]
pub extern "C" fn wsp_client_snapshot_quotes(
    client: *const WspClientHandle,
    out_json_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if client.is_null() || out_json_buf.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        // SAFETY: `client` is non-null and points to a valid `WspClientHandle`.
        let handle = unsafe { &*client };
        let quic = Arc::clone(&handle.client);
        let timeout = handle.timeout;

        let res = block_on_ffi(async move {
            tokio::time::timeout(timeout, async move {
                let req = SubscribeReq {
                    resource: ResourceKind::Quotes,
                    since_revision: None,
                    epoch: None,
                };
                let mut sub = quic.subscribe(&req, Vec::new()).await?;
                loop {
                    match sub.next_item().await? {
                        Some(ClientStreamItem::Snapshot(snap)) => {
                            let _ = sub.recv.stop(0u32.into());
                            return Ok(snap);
                        }
                        Some(ClientStreamItem::Error(err)) => {
                            let _ = sub.recv.stop(0u32.into());
                            return Err(WspError::new(err.code, err.message));
                        }
                        Some(ClientStreamItem::Patch(_)) | Some(ClientStreamItem::Reset(_)) => {}
                        None => {
                            return Err(WspError::new(
                                ErrorCode::InvalidFrame,
                                "stream closed before initial quotes snapshot",
                            ));
                        }
                    }
                }
            })
            .await
        });

        let snap = match res {
            Some(Ok(Ok(s))) => s,
            Some(Ok(Err(e))) => return map_wsp_err(&e),
            Some(Err(_)) | None => return WSP_ERR_NETWORK,
        };

        let Ok(json_bytes) = serde_json::to_vec(&snap) else {
            return WSP_ERR_INVALID_INPUT;
        };
        write_bytes_to_out(&json_bytes, out_json_buf, out_cap)
    })
}

/// 17. Gracefully close the live QUIC connection and free the `WspClientHandle` (no-op if NULL).
#[no_mangle]
pub extern "C" fn wsp_client_close(client: *mut WspClientHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if client.is_null() {
            return;
        }
        // SAFETY: `client` was allocated via `Box::into_raw` by `wsp_client_connect_quic`.
        let handle = unsafe { Box::from_raw(client) };
        handle.client.close();
        drop(handle);
    }));
}

// ============================================================================
// Live Greenfield `WSP-TP` C-ABI Server & Client
// (`X25519 + ML-KEM-768` + Adaptive Cauchy GF(256) FEC + GDVC UDP Transport)
// ============================================================================

const DEFAULT_TP_BIND_ADDR: &str = "127.0.0.1:0";
const MAX_TP_ECHO_PAYLOAD_BYTES: usize = 60_000;

/// Opaque handle owning a live greenfield `WSP-TP` UDP server.
pub struct WspTpServerHandle {
    server: Option<WspTpServer>,
    local_addr: String,
}

/// Opaque handle owning a live greenfield `WSP-TP` UDP client session.
pub struct WspTpClientHandle {
    client: Arc<tokio::sync::Mutex<WspTpClient>>,
    timeout: Duration,
}

#[derive(serde::Serialize)]
struct FfiTpClientDiagnostics {
    pq_kem: String,
    cipher: String,
    is_0rtt: bool,
    handshake_wire_bytes: usize,
    handshake_us: u64,
    wire_bytes_tx: u64,
    wire_bytes_rx: u64,
    app_bytes_tx: u64,
    app_bytes_rx: u64,
    fec_repair_sent: u64,
    fec_recovered: u64,
    arq_retransmits: u64,
    acks_sent: u64,
}

fn parse_tp_socket_addr(addr: &str) -> Option<SocketAddr> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa);
    }
    let resolved: Vec<SocketAddr> = trimmed.to_socket_addrs().ok()?.collect();
    resolved
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .or_else(|| resolved.first().copied())
}

/// 18. Start a live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Cauchy GF(256) FEC + GDVC).
///
/// Defaults to `"127.0.0.1:0"` if `bind_addr_utf8` is NULL or empty.
/// Returns a non-null `WspTpServerHandle` on success, or NULL on invalid address / bind failure.
#[no_mangle]
pub extern "C" fn wsp_tp_server_start(
    bind_addr_utf8: *const c_char,
    fec_enabled: u8,
    coalescing: u8,
) -> *mut WspTpServerHandle {
    catch_unwind(AssertUnwindSafe(|| {
        let addr_str = if bind_addr_utf8.is_null() {
            DEFAULT_TP_BIND_ADDR
        } else {
            let Some(s) = cstr_to_str(bind_addr_utf8) else {
                return std::ptr::null_mut();
            };
            let trimmed = s.trim();
            if trimmed.is_empty() {
                DEFAULT_TP_BIND_ADDR
            } else {
                trimmed
            }
        };

        let Some(bind_sa) = parse_tp_socket_addr(addr_str) else {
            return std::ptr::null_mut();
        };

        let cfg = WspTpConfig {
            fec_enabled: fec_enabled != 0,
            coalescing: coalescing != 0,
            ..Default::default()
        };

        // Bind and spawn server background tasks directly on the shared `FFI_RUNTIME`
        // so the UDP listener stays alive across all subsequent FFI calls.
        let res = block_on_ffi(async move { WspTpServer::bind(bind_sa, cfg).await });
        match res {
            Some(Ok(server)) => {
                let local_addr = server.local_addr().to_string();
                Box::into_raw(Box::new(WspTpServerHandle {
                    server: Some(server),
                    local_addr,
                }))
            }
            _ => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// 19. Write the bound UTF-8 `"ip:port"` address of a live `WSP-TP` server into `out_utf8`
///     (NOT null-terminated).
///
/// Returns byte length written (`>= 0`), `-1` (null ptr), or `-2` (`out_cap` too small).
#[no_mangle]
pub extern "C" fn wsp_tp_server_local_addr(
    server: *const WspTpServerHandle,
    out_utf8: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if server.is_null() || out_utf8.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        // SAFETY: `server` is non-null and points to a valid `WspTpServerHandle`.
        let handle = unsafe { &*server };
        write_bytes_to_out(handle.local_addr.as_bytes(), out_utf8, out_cap)
    })
}

/// 20. Cleanly shut down a live `WSP-TP` server and free its `WspTpServerHandle` (no-op if NULL).
#[no_mangle]
pub extern "C" fn wsp_tp_server_close(server: *mut WspTpServerHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if server.is_null() {
            return;
        }
        // SAFETY: `server` was allocated via `Box::into_raw` by `wsp_tp_server_start`.
        let mut handle = unsafe { Box::from_raw(server) };
        if let Some(srv) = handle.server.take() {
            let _ = block_on_ffi(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), srv.shutdown()).await;
            });
        }
        drop(handle);
    }));
}

/// 21. Connect a live greenfield `WSP-TP` UDP client via 1-RTT `X25519 + ML-KEM-768` handshake.
///
/// Returns a non-null `WspTpClientHandle` on success, or NULL on invalid address / timeout / error.
#[no_mangle]
pub extern "C" fn wsp_tp_client_connect(
    addr_utf8: *const c_char,
    fec_enabled: u8,
    coalescing: u8,
    timeout_ms: u32,
) -> *mut WspTpClientHandle {
    catch_unwind(AssertUnwindSafe(|| {
        if addr_utf8.is_null() {
            return std::ptr::null_mut();
        }
        let Some(addr_str) = cstr_to_str(addr_utf8) else {
            return std::ptr::null_mut();
        };
        let Some(server_sa) = parse_tp_socket_addr(addr_str) else {
            return std::ptr::null_mut();
        };

        let effective_timeout_ms = if timeout_ms == 0 {
            DEFAULT_QUIC_TIMEOUT_MS
        } else {
            timeout_ms
        };
        let timeout = Duration::from_millis(effective_timeout_ms as u64);

        let cfg = WspTpConfig {
            fec_enabled: fec_enabled != 0,
            coalescing: coalescing != 0,
            handshake_timeout_ms: effective_timeout_ms as u64,
            op_timeout_ms: effective_timeout_ms as u64,
            ..Default::default()
        };

        let res = block_on_ffi(async move {
            tokio::time::timeout(timeout, WspTpClient::connect(server_sa, cfg)).await
        });

        match res {
            Some(Ok(Ok(client))) => Box::into_raw(Box::new(WspTpClientHandle {
                client: Arc::new(tokio::sync::Mutex::new(client)),
                timeout,
            })),
            _ => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// 22. Serialize live `WSP-TP` PQ handshake diagnostics and transport stats as UTF-8 JSON.
///
/// Returns bytes written (`>= 0`), `-1` (null ptr), `-2` (`out_cap` too small), or `-5` (error).
#[no_mangle]
pub extern "C" fn wsp_tp_client_diagnostics(
    client: *const WspTpClientHandle,
    out_json: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if client.is_null() || out_json.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        // SAFETY: `client` is non-null and points to a valid `WspTpClientHandle`.
        let handle = unsafe { &*client };
        let cli = Arc::clone(&handle.client);
        let Some((diag, stats)) = block_on_ffi(async move {
            let guard = cli.lock().await;
            (guard.diagnostics(), guard.stats())
        }) else {
            return WSP_ERR_NETWORK;
        };

        let combined = FfiTpClientDiagnostics {
            pq_kem: diag.pq_kem,
            cipher: diag.cipher,
            is_0rtt: diag.is_0rtt,
            handshake_wire_bytes: diag.handshake_wire_bytes,
            handshake_us: diag.handshake_us,
            wire_bytes_tx: stats.wire_bytes_tx,
            wire_bytes_rx: stats.wire_bytes_rx,
            app_bytes_tx: stats.app_bytes_tx,
            app_bytes_rx: stats.app_bytes_rx,
            fec_repair_sent: stats.fec_repair_sent,
            fec_recovered: stats.fec_recovered,
            arq_retransmits: stats.arq_retransmits,
            acks_sent: stats.acks_sent,
        };
        let Ok(json_bytes) = serde_json::to_vec(&combined) else {
            return WSP_ERR_INVALID_INPUT;
        };
        write_bytes_to_out(&json_bytes, out_json, out_cap)
    })
}

/// 23. Perform a live `WSP-TP` UDP echo roundtrip and write the echoed payload bytes into `out_buf`.
///
/// Returns echoed byte length (`>= 0`), `-1` (null ptr), `-2` (`out_cap` too small),
/// `-3` (invalid input), or `-5` (transport/timeout error).
#[no_mangle]
pub extern "C" fn wsp_tp_client_echo(
    client: *mut WspTpClientHandle,
    msg_ptr: *const u8,
    msg_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if client.is_null() || out_buf.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
            return WSP_ERR_NULL_PTR;
        }
        if msg_len > MAX_TP_ECHO_PAYLOAD_BYTES {
            return WSP_ERR_INVALID_INPUT;
        }
        let msg_vec: Vec<u8> = if msg_len == 0 {
            Vec::new()
        } else {
            // SAFETY: `msg_ptr` is non-null with `msg_len` readable bytes.
            unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) }.to_vec()
        };

        // SAFETY: `client` is non-null and points to a valid `WspTpClientHandle`.
        let handle = unsafe { &mut *client };
        let cli = Arc::clone(&handle.client);
        let timeout = handle.timeout;

        let res = block_on_ffi(async move {
            let mut guard = cli.lock().await;
            tokio::time::timeout(timeout, guard.echo_roundtrip(&msg_vec)).await
        });

        let reply = match res {
            Some(Ok(Ok((bytes, _rtt_us)))) => bytes,
            _ => return WSP_ERR_NETWORK,
        };
        write_bytes_to_out(&reply, out_buf, out_cap)
    })
}

/// 24. Gracefully close a live `WSP-TP` client session and free its `WspTpClientHandle` (no-op if NULL).
#[no_mangle]
pub extern "C" fn wsp_tp_client_close(client: *mut WspTpClientHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if client.is_null() {
            return;
        }
        // SAFETY: `client` was allocated via `Box::into_raw` by `wsp_tp_client_connect`.
        let handle = unsafe { Box::from_raw(client) };
        let cli = Arc::clone(&handle.client);
        let _ = block_on_ffi(async move {
            let mut guard = cli.lock().await;
            let _ = tokio::time::timeout(Duration::from_millis(250), guard.close()).await;
        });
        drop(handle);
    }));
}

// ============================================================================
// Hyper-Frontier ABI v1.3 (`LzRansSuperCodec`, `PrivacyShaper`, `AiTokenFrame`,
//                           `PqDoubleRatchetPeer`)
// ============================================================================

#[inline]
fn privacy_cfg_from_ffi(k_min_shift: u32, sig_bits: u32) -> PrivacyShaperConfig {
    PrivacyShaperConfig {
        k_min_shift: k_min_shift.min(u8::MAX as u32) as u8,
        sig_bits: sig_bits.min(u8::MAX as u32) as u8,
        ..PrivacyShaperConfig::default()
    }
}

#[derive(serde::Serialize)]
struct FfiPqRatchetSelfTest {
    passed: bool,
    kem: &'static str,
    aead: &'static str,
    epochs_completed: u32,
    compromised_epoch: u32,
    mlkem768_ct_bytes: usize,
    mlkem768_ek_bytes: usize,
    forward_secrecy_epoch0_unbreakable: bool,
    forward_secrecy_epoch1_past_unbreakable: bool,
    compromise_reality_epoch1_unhealed_exposed: bool,
    post_compromise_epoch2_healed_unbreakable: bool,
    post_compromise_epoch2_followup_unbreakable: bool,
    tamper_rejected: bool,
    elapsed_us: u64,
}

/// 25. Encode bytes with `LzRansSuperCodec` (MDL-optimal selection across `RawBypass=0`,
///     `Order0Rans=1`, `DeltaZigZagRans=2`, `Lz77MultiRans=3`).
///
/// Writes the selected mode (`0..=3`) to `*out_mode` if `out_mode` is non-null.
/// Returns wire byte length (`>= 0`), or `-1` (null ptr), `-2` (cap too small), `-3` (invalid input).
#[no_mangle]
pub extern "C" fn wsp_supercodec_encode(
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_mode: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() || (in_len > 0 && in_ptr.is_null()) {
            return WSP_ERR_NULL_PTR;
        }
        if in_len > (i32::MAX as usize) - 1 {
            return WSP_ERR_INVALID_INPUT;
        }
        let input: &[u8] = if in_len == 0 {
            &[]
        } else {
            // SAFETY: `in_ptr` is non-null with `in_len` readable bytes.
            unsafe { std::slice::from_raw_parts(in_ptr, in_len) }
        };
        let res = LzRansSuperCodec::encode(input);
        let written = write_bytes_to_out(&res.wire, out_buf, out_cap);
        if written < 0 {
            return written;
        }
        if !out_mode.is_null() {
            // SAFETY: `out_mode` validated non-null above.
            unsafe {
                *out_mode = res.mode as u8;
            }
        }
        written
    })
}

/// 26. Fail-closed, decompression-bomb-proof decode of an `LzRansSuperCodec` wire payload.
///
/// Enforces `orig_len <= min(max_out_len, out_cap)` BEFORE heap allocation.
/// Returns decoded byte length (`>= 0`), or `-1` (null ptr), `-2` (cap/limit exceeded),
/// `-3` (corrupt/invalid input).
#[no_mangle]
pub extern "C" fn wsp_supercodec_decode(
    wire_ptr: *const u8,
    wire_len: usize,
    max_out_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if wire_ptr.is_null() || out_buf.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        let wire: &[u8] = if wire_len == 0 {
            &[]
        } else {
            // SAFETY: `wire_ptr` is non-null with `wire_len` readable bytes.
            unsafe { std::slice::from_raw_parts(wire_ptr, wire_len) }
        };
        let bound = max_out_len.min(out_cap).min(i32::MAX as usize);
        match LzRansSuperCodec::decode(wire, bound) {
            Ok(decoded) => write_bytes_to_out(&decoded, out_buf, out_cap),
            Err(FrontierError::BufferTooSmall) => WSP_ERR_CAP_TOO_SMALL,
            Err(_) => WSP_ERR_INVALID_INPUT,
        }
    })
}

/// 27. Compute the exact Padmé-Geodesic quantized length bucket for `raw_len`.
///
/// Guaranteed monotonic non-decreasing and `>= raw_len`.
#[no_mangle]
pub extern "C" fn wsp_privacy_quantize_len(
    raw_len: usize,
    k_min_shift: u32,
    sig_bits: u32,
) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        PrivacyShaper::quantize_length(raw_len, privacy_cfg_from_ffi(k_min_shift, sig_bits))
    }))
    .unwrap_or(0)
}

/// 28. Pad `payload` into a Padmé-Geodesic privacy frame `[u16 LE orig_len][payload][0x00 padding]`
///     of exact quantized length `wsp_privacy_quantize_len(payload_len + 2, k_min_shift, sig_bits)`.
///
/// Returns padded byte length (`>= 0`), or `-1` (null ptr), `-2` (cap too small),
/// `-3` (payload > 65535 bytes or invalid length).
#[no_mangle]
pub extern "C" fn wsp_privacy_pad_frame(
    payload_ptr: *const u8,
    payload_len: usize,
    k_min_shift: u32,
    sig_bits: u32,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() || (payload_len > 0 && payload_ptr.is_null()) {
            return WSP_ERR_NULL_PTR;
        }
        if payload_len > u16::MAX as usize {
            return WSP_ERR_INVALID_INPUT;
        }
        let cfg = privacy_cfg_from_ffi(k_min_shift, sig_bits);
        let target_len = PrivacyShaper::quantize_length(payload_len + 2, cfg);
        if target_len > i32::MAX as usize {
            return WSP_ERR_INVALID_INPUT;
        }
        if target_len > out_cap {
            return WSP_ERR_CAP_TOO_SMALL;
        }
        let payload: &[u8] = if payload_len == 0 {
            &[]
        } else {
            // SAFETY: `payload_ptr` is non-null with `payload_len` readable bytes.
            unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) }
        };
        let padded = PrivacyShaper::pad_frame(payload, cfg);
        write_bytes_to_out(&padded, out_buf, out_cap)
    })
}

/// 29. Fail-closed unpadding of a Padmé-Geodesic privacy frame.
///
/// Rejects truncated headers, out-of-bounds lengths, and any non-zero padding tamper byte.
/// Returns unpadded payload byte length (`>= 0`), or `-1` (null ptr), `-2` (cap too small),
/// `-3` (corrupt/tampered frame).
#[no_mangle]
pub extern "C" fn wsp_privacy_unpad_frame(
    frame_ptr: *const u8,
    frame_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if frame_ptr.is_null() || out_buf.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        let frame: &[u8] = if frame_len == 0 {
            &[]
        } else {
            // SAFETY: `frame_ptr` is non-null with `frame_len` readable bytes.
            unsafe { std::slice::from_raw_parts(frame_ptr, frame_len) }
        };
        match PrivacyShaper::unpad_frame(frame) {
            Ok(unpadded) => write_bytes_to_out(&unpadded, out_buf, out_cap),
            Err(_) => WSP_ERR_INVALID_INPUT,
        }
    })
}

/// 30. Encode an ultra-compact binary `AiTokenFrame` into `out_buf`.
///
/// - `lane`: validated `AiLane` (`0`=CriticalControl, `1`=TokenStream, `2`=AgentRpc, `3`=BulkTensor).
/// - `flags`: `FinishReason` (`0`=None, `1`=Stop, `2`=Length, `3`=ToolCall, `4`=Cancelled, `5`=Error).
/// - `text_ptr`/`text_len`: valid UTF-8 token delta bytes (`<= 64 KiB`).
///
/// Returns wire byte length (`>= 0`), or `-1` (null ptr), `-2` (cap too small), `-3` (invalid input).
#[no_mangle]
pub extern "C" fn wsp_ai_encode_token(
    stream_id: u32,
    token_seq: u32,
    token_id: u32,
    lane: u8,
    flags: u8,
    text_ptr: *const u8,
    text_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if out_buf.is_null() || (text_len > 0 && text_ptr.is_null()) {
            return WSP_ERR_NULL_PTR;
        }
        if AiLane::try_from(lane).is_err() {
            return WSP_ERR_INVALID_INPUT;
        }
        let Ok(finish) = FinishReason::try_from(flags) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if text_len > MAX_AI_PAYLOAD_BYTES {
            return WSP_ERR_INVALID_INPUT;
        }
        let text_slice: &[u8] = if text_len == 0 {
            &[]
        } else {
            // SAFETY: `text_ptr` is non-null with `text_len` readable bytes.
            unsafe { std::slice::from_raw_parts(text_ptr, text_len) }
        };
        if std::str::from_utf8(text_slice).is_err() {
            return WSP_ERR_INVALID_INPUT;
        }
        let frame = AiTokenFrame {
            stream_id,
            seq: token_seq,
            token_id,
            logprob_q16: 0,
            finish,
            delta_utf8: text_slice.to_vec(),
        };
        let mut wire = Vec::with_capacity(16 + text_len);
        frame.encode_into(&mut wire);
        write_bytes_to_out(&wire, out_buf, out_cap)
    })
}

/// 31. Fail-closed decode of a binary `AiTokenFrame` into caller output pointers and `out_text`.
///
/// Scalar out-pointers (`out_stream_id`, `out_token_seq`, `out_token_id`, `out_lane`, `out_flags`)
/// are written when non-null (`*out_lane` reports `AiLane::TokenStream = 1`; `*out_flags` reports
/// `FinishReason` `0..=5`).
/// Returns UTF-8 text byte length (`>= 0`), or `-1` (null ptr), `-2` (cap too small),
/// `-3` (corrupt/invalid frame).
#[no_mangle]
pub extern "C" fn wsp_ai_decode_token(
    wire_ptr: *const u8,
    wire_len: usize,
    out_stream_id: *mut u32,
    out_token_seq: *mut u32,
    out_token_id: *mut u32,
    out_lane: *mut u8,
    out_flags: *mut u8,
    out_text: *mut u8,
    out_text_cap: usize,
) -> i32 {
    ffi_guard(|| {
        if wire_ptr.is_null() || out_text.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        let wire: &[u8] = if wire_len == 0 {
            &[]
        } else {
            // SAFETY: `wire_ptr` is non-null with `wire_len` readable bytes.
            unsafe { std::slice::from_raw_parts(wire_ptr, wire_len) }
        };
        let Ok((frame, consumed)) = AiTokenFrame::decode(wire) else {
            return WSP_ERR_INVALID_INPUT;
        };
        if consumed != wire.len() {
            return WSP_ERR_INVALID_INPUT;
        }
        let written = write_bytes_to_out(&frame.delta_utf8, out_text, out_text_cap);
        if written < 0 {
            return written;
        }
        // SAFETY: each scalar out-pointer is checked for non-null before writing.
        unsafe {
            if !out_stream_id.is_null() {
                *out_stream_id = frame.stream_id;
            }
            if !out_token_seq.is_null() {
                *out_token_seq = frame.seq;
            }
            if !out_token_id.is_null() {
                *out_token_id = frame.token_id;
            }
            if !out_lane.is_null() {
                *out_lane = AiLane::TokenStream as u8;
            }
            if !out_flags.is_null() {
                *out_flags = frame.finish as u8;
            }
        }
        written
    })
}

/// 32. Run a live 3-epoch `PqDoubleRatchetPeer` (`X25519 + NIST FIPS 203 ML-KEM-768` + AES-256-GCM)
///     Alice<->Bob self-test with active Epoch-1 `CompromisedStateSnapshot` exfiltration, proving:
/// - Forward Secrecy (Epoch 0 and past Epoch 1 ciphertexts remain unbreakable),
/// - Compromise Reality (unhealed Epoch 1 symmetric-only message is exposed to stolen state),
/// - 1-Step Post-Compromise Quantum Self-Healing (Epoch 2 PQ ratchet & follow-up are unbreakable),
/// - Fail-closed AEAD tamper rejection.
///
/// Writes UTF-8 JSON diagnostics into `out_json`.
/// Returns bytes written (`>= 0`), or `-1` (null ptr), `-2` (cap too small), `-4` (crypto failure).
#[no_mangle]
pub extern "C" fn wsp_pq_ratchet_self_test(out_json: *mut u8, out_cap: usize) -> i32 {
    ffi_guard(|| {
        if out_json.is_null() {
            return WSP_ERR_NULL_PTR;
        }
        let started = Instant::now();

        let Ok((mut alice, mut bob)) = PqDoubleRatchetPeer::new_pair() else {
            return WSP_ERR_AUTH_FAILED;
        };

        // Epoch 0: symmetric-only exchange before compromise.
        let msg_e0 = b"wsp-epoch0-pre-compromise-secret";
        let Ok(pkt_e0) = alice.encrypt_message(msg_e0, false) else {
            return WSP_ERR_AUTH_FAILED;
        };
        let Ok(pt_e0) = bob.decrypt_message(&pkt_e0) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if pt_e0.as_slice() != msg_e0 {
            return WSP_ERR_AUTH_FAILED;
        }

        // Epoch 1: Alice executes live hybrid X25519 + ML-KEM-768 asymmetric ratchet.
        let msg_e1 = b"wsp-epoch1-pq-ratchet-step";
        let Ok(pkt_e1) = alice.encrypt_message(msg_e1, true) else {
            return WSP_ERR_AUTH_FAILED;
        };
        let (ct_bytes, ek_bytes) = match pkt_e1.kem_update.as_ref() {
            Some(step) => (step.mlkem_ct.len(), step.next_mlkem_ek.len()),
            None => return WSP_ERR_AUTH_FAILED,
        };
        let Ok(pt_e1) = bob.decrypt_message(&pkt_e1) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if pt_e1.as_slice() != msg_e1 || alice.epoch() != 1 || bob.epoch() != 1 {
            return WSP_ERR_AUTH_FAILED;
        }

        // Active Compromise at Epoch 1: adversary exfiltrates Alice's live symmetric state.
        let stolen_snap = alice.export_compromised_snapshot();
        if stolen_snap.epoch != 1 {
            return WSP_ERR_AUTH_FAILED;
        }

        // Forward Secrecy: stolen Epoch-1 state cannot decrypt Epoch-0 or past Epoch-1 packets.
        let epoch0_unbreakable =
            !PqDoubleRatchetPeer::try_decrypt_with_stolen_snapshot(&stolen_snap, &pkt_e0);
        let epoch1_past_unbreakable =
            !PqDoubleRatchetPeer::try_decrypt_with_stolen_snapshot(&stolen_snap, &pkt_e1);

        // Compromise Reality: without a PQ ratchet, the next symmetric-only Epoch-1 message IS exposed.
        let msg_e1_unhealed = b"wsp-epoch1-unhealed-symmetric";
        let Ok(pkt_e1_unhealed) = alice.encrypt_message(msg_e1_unhealed, false) else {
            return WSP_ERR_AUTH_FAILED;
        };
        let epoch1_unhealed_exposed =
            PqDoubleRatchetPeer::try_decrypt_with_stolen_snapshot(&stolen_snap, &pkt_e1_unhealed);
        let Ok(pt_e1_unhealed) = bob.decrypt_message(&pkt_e1_unhealed) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if pt_e1_unhealed.as_slice() != msg_e1_unhealed {
            return WSP_ERR_AUTH_FAILED;
        }

        // Epoch 2: Bob executes 1-step reverse hybrid X25519 + ML-KEM-768 ratchet -> Quantum Self-Healing!
        let msg_e2 = b"wsp-epoch2-post-compromise-quantum-healed";
        let Ok(pkt_e2) = bob.encrypt_message(msg_e2, true) else {
            return WSP_ERR_AUTH_FAILED;
        };

        // Fail-closed AEAD tamper rejection before genuine decryption (must leave state atomic).
        let mut tampered_e2 = pkt_e2.clone();
        if let Some(first_byte) = tampered_e2.ciphertext.first_mut() {
            *first_byte ^= 0xFF;
        }
        let tamper_rejected = alice.decrypt_message(&tampered_e2).is_err();

        let Ok(pt_e2) = alice.decrypt_message(&pkt_e2) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if pt_e2.as_slice() != msg_e2 || alice.epoch() != 2 || bob.epoch() != 2 {
            return WSP_ERR_AUTH_FAILED;
        }
        let epoch2_healed_unbreakable =
            !PqDoubleRatchetPeer::try_decrypt_with_stolen_snapshot(&stolen_snap, &pkt_e2);

        // Epoch 2 follow-up symmetric message also remains completely unbreakable.
        let msg_e2_follow = b"wsp-epoch2-healed-followup";
        let Ok(pkt_e2_follow) = bob.encrypt_message(msg_e2_follow, false) else {
            return WSP_ERR_AUTH_FAILED;
        };
        let Ok(pt_e2_follow) = alice.decrypt_message(&pkt_e2_follow) else {
            return WSP_ERR_AUTH_FAILED;
        };
        if pt_e2_follow.as_slice() != msg_e2_follow {
            return WSP_ERR_AUTH_FAILED;
        }
        let epoch2_followup_unbreakable =
            !PqDoubleRatchetPeer::try_decrypt_with_stolen_snapshot(&stolen_snap, &pkt_e2_follow);

        let passed = epoch0_unbreakable
            && epoch1_past_unbreakable
            && epoch1_unhealed_exposed
            && epoch2_healed_unbreakable
            && epoch2_followup_unbreakable
            && tamper_rejected;

        if !passed {
            return WSP_ERR_AUTH_FAILED;
        }

        let report = FfiPqRatchetSelfTest {
            passed,
            kem: "X25519+ML-KEM-768",
            aead: "AES-256-GCM",
            epochs_completed: alice.epoch(),
            compromised_epoch: stolen_snap.epoch,
            mlkem768_ct_bytes: ct_bytes,
            mlkem768_ek_bytes: ek_bytes,
            forward_secrecy_epoch0_unbreakable: epoch0_unbreakable,
            forward_secrecy_epoch1_past_unbreakable: epoch1_past_unbreakable,
            compromise_reality_epoch1_unhealed_exposed: epoch1_unhealed_exposed,
            post_compromise_epoch2_healed_unbreakable: epoch2_healed_unbreakable,
            post_compromise_epoch2_followup_unbreakable: epoch2_followup_unbreakable,
            tamper_rejected,
            elapsed_us: started.elapsed().as_micros() as u64,
        };
        let Ok(json_bytes) = serde_json::to_vec(&report) else {
            return WSP_ERR_INVALID_INPUT;
        };
        write_bytes_to_out(&json_bytes, out_json, out_cap)
    })
}
