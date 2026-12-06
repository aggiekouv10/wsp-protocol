"""Zero-dependency Python 3 ctypes SDK for the WSP (`wsp/1`) native C-ABI (`wsp.dll` / `libwsp.so` / `libwsp.dylib`).

Matches the exact C-ABI exported by `sdk/c/wsp.h` (`ABI_VERSION = 0x00010003`, 32 exports).
"""

from __future__ import annotations

import ctypes
from ctypes import (
    CDLL,
    POINTER,
    byref,
    c_char_p,
    c_int32,
    c_int64,
    c_size_t,
    c_uint8,
    c_uint32,
    c_uint64,
    c_void_p,
)
from enum import IntEnum
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, NamedTuple, Optional, Tuple, Union

__all__ = [
    "WSP_ABI_VERSION",
    "WSP_ERR_NULL_PTR",
    "WSP_ERR_CAP_TOO_SMALL",
    "WSP_ERR_INVALID_INPUT",
    "WSP_ERR_AUTH_FAILED",
    "WSP_ERR_NETWORK",
    "WSP_CAP_CODEC",
    "WSP_CAP_PQ_TOKENS",
    "WSP_CAP_QUIC_CLIENT",
    "WSP_CAP_BATCH_DELTA",
    "WSP_CAP_WSP_TP",
    "WSP_CAP_HYPER_FRONTIER",
    "ENVELOPE_MAGIC",
    "WIRE_VERSION_V1",
    "FRAME_MAC_TAG_LEN",
    "FRAME_MAC_KEY_LEN",
    "DEFAULT_MAX_FRAME_BYTES",
    "DEFAULT_MAX_DECODED_BYTES",
    "FLAG_HAS_EXTENSIONS",
    "FLAG_BINARY_PAYLOAD",
    "FLAG_COMPRESSED",
    "FLAG_DELTA_RECORD",
    "FLAG_INTERACTIVE_PRIORITY",
    "FLAG_AUTHENTICATED_MAC",
    "MAC_DIR_CLIENT_TO_SERVER",
    "MAC_DIR_SERVER_TO_CLIENT",
    "MAC_ERR_FORGED",
    "MsgType",
    "SuperCodecMode",
    "AiLane",
    "AiFinishReason",
    "DecodedFrame",
    "DecodedAiToken",
    "QuoteFields",
    "WspError",
    "find_wsp_library",
    "WspCodec",
    "WspNative",
    "WspQuicClient",
    "WspTpServer",
    "WspTpClient",
]

WSP_ABI_VERSION: int = 0x00010003
WSP_ERR_NULL_PTR: int = -1
WSP_ERR_CAP_TOO_SMALL: int = -2
WSP_ERR_INVALID_INPUT: int = -3
WSP_ERR_AUTH_FAILED: int = -4
WSP_ERR_NETWORK: int = -5

WSP_CAP_CODEC: int = 1 << 0
WSP_CAP_PQ_TOKENS: int = 1 << 1
WSP_CAP_QUIC_CLIENT: int = 1 << 2
WSP_CAP_BATCH_DELTA: int = 1 << 3
WSP_CAP_WSP_TP: int = 1 << 4
WSP_CAP_HYPER_FRONTIER: int = 1 << 5
ENVELOPE_MAGIC: bytes = b"WS"
WIRE_VERSION_V1: int = 0x02
FRAME_MAC_TAG_LEN: int = 16
FRAME_MAC_KEY_LEN: int = 32
DEFAULT_MAX_FRAME_BYTES: int = 262_144
DEFAULT_MAX_DECODED_BYTES: int = 262_144

FLAG_HAS_EXTENSIONS: int = 0x01
FLAG_BINARY_PAYLOAD: int = 0x02
FLAG_COMPRESSED: int = 0x04
FLAG_DELTA_RECORD: int = 0x08
FLAG_INTERACTIVE_PRIORITY: int = 0x10
FLAG_AUTHENTICATED_MAC: int = 0x20

MAC_DIR_CLIENT_TO_SERVER: int = 0x01
MAC_DIR_SERVER_TO_CLIENT: int = 0x02
MAC_ERR_FORGED: int = -4

BytesLike = Union[bytes, bytearray, memoryview, str]

_U8_PTR = POINTER(c_uint8)
_EMPTY_U8 = (c_uint8 * 1)(0)


class MsgType(IntEnum):
    """All 19 `wsp/1` wire message types (`0x01..0x13`)."""

    AUTH = 0x01
    AUTH_OK = 0x02
    SUBSCRIBE = 0x03
    SNAPSHOT = 0x04
    PATCH = 0x05
    RESET = 0x06
    UNSUBSCRIBE = 0x07
    INVOKE = 0x08
    ACTION_STATUS = 0x09
    AI_CONTEXT_OP = 0x0A
    AI_INVOKE = 0x0B
    AI_EVENT = 0x0C
    AI_CANCEL = 0x0D
    CURSOR_ACK = 0x0E
    ERROR = 0x0F
    HEARTBEAT = 0x10
    FLOW_CREDIT = 0x11
    SESSION_RESUME = 0x12
    SNAPSHOT_CHUNK = 0x13


class SuperCodecMode(IntEnum):
    """Wire modes selected by `LzRansSuperCodec` under Minimum Description Length (MDL)."""

    RAW_BYPASS = 0
    ORDER0_RANS = 1
    DELTA_ZIGZAG_RANS = 2
    LZ77_MULTI_RANS = 3


class AiLane(IntEnum):
    """Priority scheduling lanes for universal WSP-TP AI & agent multiplexing."""

    CRITICAL_CONTROL = 0
    TOKEN_STREAM = 1
    AGENT_RPC = 2
    BULK_TENSOR = 3


class AiFinishReason(IntEnum):
    """Terminal or continuation finish reason encoded in `AiTokenFrame` flags."""

    NONE = 0
    STOP = 1
    LENGTH = 2
    TOOL_CALL = 3
    CANCELLED = 4
    ERROR = 5


class DecodedFrame(NamedTuple):
    """Decoded `wsp/1` frame header fields and payload bytes."""

    msg_type: int
    flags: int
    stream_op_id: int
    epoch_seq: int
    payload: bytes


class DecodedAiToken(NamedTuple):
    """Decoded binary `AiTokenFrame` fields produced by `ai_decode_token`."""

    stream_id: int
    token_seq: int
    token_id: int
    lane: int
    flags: int
    text: bytes


class QuoteFields(NamedTuple):
    """Decoded numeric quote fields produced by `decode_quote_delta`."""

    bid: int
    ask: int
    last: int
    vol: int
    ts: int
    seq: int


class WspError(RuntimeError):
    """Raised when a native `wsp` C-ABI call returns a negative status code."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"WSP error ({code}): {message}")
        self.code = code


def _to_bytes(data: BytesLike, name: str = "data") -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"{name} must be bytes-like or str, got {type(data).__name__}")


def _as_u8_array(data: bytes) -> Tuple[_U8_PTR, int, ctypes.Array]:
    """Return `(ptr, length, backing_array)` with a guaranteed non-null pointer for len == 0."""
    n = len(data)
    if n == 0:
        return ctypes.cast(_EMPTY_U8, _U8_PTR), 0, _EMPTY_U8
    arr = (c_uint8 * n).from_buffer_copy(data)
    return ctypes.cast(arr, _U8_PTR), n, arr


def _platform_lib_names() -> Tuple[str, ...]:
    if sys.platform.startswith("win"):
        return ("wsp.dll", "libwsp.dll")
    if sys.platform == "darwin":
        return ("libwsp.dylib", "wsp.dylib")
    return ("libwsp.so", "wsp.so")


def find_wsp_library(lib_path: Optional[Union[str, os.PathLike[str]]] = None) -> str:
    """Locate the native `wsp` shared library.

    Search order:
      1. Explicit `lib_path` argument
      2. `WSP_LIB_PATH` environment variable
      3. Repo `target/release/` and `target/debug/` relative to this module and CWD
      4. Same directory as `wsp_sdk.py`
      5. OS dynamic loader default search path
    """
    if lib_path is not None:
        p = Path(lib_path)
        if not p.exists():
            raise FileNotFoundError(f"Explicit WSP library not found: {p}")
        return str(p)

    env_path = os.environ.get("WSP_LIB_PATH")
    if env_path:
        p = Path(env_path)
        if not p.exists():
            raise FileNotFoundError(f"WSP_LIB_PATH points to missing file: {p}")
        return str(p)

    here = Path(__file__).resolve().parent
    repo_root = here.parent.parent
    names = _platform_lib_names()

    search_dirs = [
        repo_root / "target" / "release",
        repo_root / "target" / "debug",
        Path.cwd() / "target" / "release",
        Path.cwd() / "target" / "debug",
        here,
        here.parent / "c",
    ]
    for directory in search_dirs:
        for name in names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)

    # Fallback to system loader name
    return names[0]


class WspCodec:
    """High-level Pythonic wrapper over the native `wsp/1` C-ABI library."""

    def __init__(self, lib_path: Optional[Union[str, os.PathLike[str]]] = None) -> None:
        self.lib_path: str = find_wsp_library(lib_path)
        try:
            self._lib: CDLL = ctypes.CDLL(self.lib_path)
        except OSError as exc:
            raise OSError(
                f"Failed to load native WSP library '{self.lib_path}'. "
                "Build it with `cargo build --release --lib` or set WSP_LIB_PATH."
            ) from exc
        self._bind_symbols()

    def _bind_symbols(self) -> None:
        lib = self._lib

        lib.wsp_abi_version.argtypes = []
        lib.wsp_abi_version.restype = c_uint32

        lib.wsp_encode_frame_v1.argtypes = [
            c_uint8,
            c_uint8,
            c_uint64,
            c_uint64,
            _U8_PTR,
            c_size_t,
            _U8_PTR,
            c_size_t,
        ]
        lib.wsp_encode_frame_v1.restype = c_int32

        lib.wsp_decode_frame_v1.argtypes = [
            _U8_PTR,
            c_size_t,
            POINTER(c_uint8),
            POINTER(c_uint8),
            POINTER(c_uint64),
            POINTER(c_uint64),
            _U8_PTR,
            c_size_t,
        ]
        lib.wsp_decode_frame_v1.restype = c_int32

        lib.wsp_encode_quote_delta.argtypes = [
            c_int64,
            c_int64,
            c_int64,
            c_uint64,
            c_uint64,
            c_uint64,
            c_int64,
            c_int64,
            c_int64,
            c_uint64,
            c_uint64,
            c_uint64,
            _U8_PTR,
            c_size_t,
        ]
        lib.wsp_encode_quote_delta.restype = c_int32

        lib.wsp_decode_quote_delta.argtypes = [
            _U8_PTR,
            c_size_t,
            c_int64,
            c_int64,
            c_int64,
            c_uint64,
            c_uint64,
            c_uint64,
            POINTER(c_int64),
            POINTER(c_int64),
            POINTER(c_int64),
            POINTER(c_uint64),
            POINTER(c_uint64),
            POINTER(c_uint64),
        ]
        lib.wsp_decode_quote_delta.restype = c_int32

        lib.wsp_deflate_compress.argtypes = [
            c_uint8,
            _U8_PTR,
            c_size_t,
            _U8_PTR,
            c_size_t,
            POINTER(c_uint8),
        ]
        lib.wsp_deflate_compress.restype = c_int32

        lib.wsp_deflate_decompress.argtypes = [
            _U8_PTR,
            c_size_t,
            _U8_PTR,
            c_size_t,
        ]
        lib.wsp_deflate_decompress.restype = c_int32

        lib.wsp_derive_frame_mac_key.argtypes = [
            _U8_PTR,
            c_size_t,
            _U8_PTR,
            c_size_t,
            c_uint64,
            _U8_PTR,
        ]
        lib.wsp_derive_frame_mac_key.restype = c_int32

        lib.wsp_frame_mac_tag.argtypes = [
            _U8_PTR,
            _U8_PTR,
            c_size_t,
            c_uint64,
            c_uint8,
            _U8_PTR,
            c_size_t,
            _U8_PTR,
        ]
        lib.wsp_frame_mac_tag.restype = c_int32

        lib.wsp_frame_mac_verify.argtypes = [
            _U8_PTR,
            _U8_PTR,
            c_size_t,
            c_uint64,
            c_uint8,
            _U8_PTR,
            c_size_t,
            _U8_PTR,
        ]
        lib.wsp_frame_mac_verify.restype = c_int32

        lib.wsp_pq_selfcheck.argtypes = []
        lib.wsp_pq_selfcheck.restype = c_int32

        # Optional Post-Quantum QUIC client & capability exports (gracefully bound if present)
        cap_fn = getattr(lib, "wsp_abi_capabilities", None)
        if cap_fn is not None:
            cap_fn.argtypes = []
            cap_fn.restype = c_uint64
        self._fn_abi_capabilities = cap_fn

        connect_fn = getattr(lib, "wsp_client_connect_quic", None)
        tls_info_fn = getattr(lib, "wsp_client_tls_info", None)
        invoke_fn = getattr(lib, "wsp_client_invoke_action", None)
        snapshot_fn = getattr(lib, "wsp_client_snapshot_quotes", None)
        close_fn = getattr(lib, "wsp_client_close", None)

        if all(
            fn is not None
            for fn in (connect_fn, tls_info_fn, invoke_fn, snapshot_fn, close_fn)
        ):
            connect_fn.argtypes = [c_char_p, c_char_p, _U8_PTR, c_size_t, c_uint32]
            connect_fn.restype = c_void_p

            tls_info_fn.argtypes = [c_void_p, _U8_PTR, c_size_t]
            tls_info_fn.restype = c_int32

            invoke_fn.argtypes = [c_void_p, c_char_p, c_char_p, c_char_p, _U8_PTR, c_size_t]
            invoke_fn.restype = c_int32

            snapshot_fn.argtypes = [c_void_p, _U8_PTR, c_size_t]
            snapshot_fn.restype = c_int32

            close_fn.argtypes = [c_void_p]
            close_fn.restype = None

            self._fn_client_connect_quic = connect_fn
            self._fn_client_tls_info = tls_info_fn
            self._fn_client_invoke_action = invoke_fn
            self._fn_client_snapshot_quotes = snapshot_fn
            self._fn_client_close = close_fn
            self._has_quic_client = True
        else:
            self._fn_client_connect_quic = None
            self._fn_client_tls_info = None
            self._fn_client_invoke_action = None
            self._fn_client_snapshot_quotes = None
            self._fn_client_close = None
            self._has_quic_client = False

        # Optional greenfield WSP-TP UDP transport exports (gracefully bound if present)
        tp_srv_start_fn = getattr(lib, "wsp_tp_server_start", None)
        tp_srv_addr_fn = getattr(lib, "wsp_tp_server_local_addr", None)
        tp_srv_close_fn = getattr(lib, "wsp_tp_server_close", None)
        tp_cli_connect_fn = getattr(lib, "wsp_tp_client_connect", None)
        tp_cli_diag_fn = getattr(lib, "wsp_tp_client_diagnostics", None)
        tp_cli_echo_fn = getattr(lib, "wsp_tp_client_echo", None)
        tp_cli_close_fn = getattr(lib, "wsp_tp_client_close", None)

        if all(
            fn is not None
            for fn in (
                tp_srv_start_fn,
                tp_srv_addr_fn,
                tp_srv_close_fn,
                tp_cli_connect_fn,
                tp_cli_diag_fn,
                tp_cli_echo_fn,
                tp_cli_close_fn,
            )
        ):
            tp_srv_start_fn.argtypes = [c_char_p, c_uint8, c_uint8]
            tp_srv_start_fn.restype = c_void_p

            tp_srv_addr_fn.argtypes = [c_void_p, _U8_PTR, c_size_t]
            tp_srv_addr_fn.restype = c_int32

            tp_srv_close_fn.argtypes = [c_void_p]
            tp_srv_close_fn.restype = None

            tp_cli_connect_fn.argtypes = [c_char_p, c_uint8, c_uint8, c_uint32]
            tp_cli_connect_fn.restype = c_void_p

            tp_cli_diag_fn.argtypes = [c_void_p, _U8_PTR, c_size_t]
            tp_cli_diag_fn.restype = c_int32

            tp_cli_echo_fn.argtypes = [c_void_p, _U8_PTR, c_size_t, _U8_PTR, c_size_t]
            tp_cli_echo_fn.restype = c_int32

            tp_cli_close_fn.argtypes = [c_void_p]
            tp_cli_close_fn.restype = None

            self._fn_tp_server_start = tp_srv_start_fn
            self._fn_tp_server_local_addr = tp_srv_addr_fn
            self._fn_tp_server_close = tp_srv_close_fn
            self._fn_tp_client_connect = tp_cli_connect_fn
            self._fn_tp_client_diagnostics = tp_cli_diag_fn
            self._fn_tp_client_echo = tp_cli_echo_fn
            self._fn_tp_client_close = tp_cli_close_fn
            self._has_wsp_tp = True
        else:
            self._fn_tp_server_start = None
            self._fn_tp_server_local_addr = None
            self._fn_tp_server_close = None
            self._fn_tp_client_connect = None
            self._fn_tp_client_diagnostics = None
            self._fn_tp_client_echo = None
            self._fn_tp_client_close = None
            self._has_wsp_tp = False

        # Optional Hyper-Frontier ABI v1.3 exports (25..=32, gracefully bound if present)
        sc_enc_fn = getattr(lib, "wsp_supercodec_encode", None)
        sc_dec_fn = getattr(lib, "wsp_supercodec_decode", None)
        priv_q_fn = getattr(lib, "wsp_privacy_quantize_len", None)
        priv_pad_fn = getattr(lib, "wsp_privacy_pad_frame", None)
        priv_unpad_fn = getattr(lib, "wsp_privacy_unpad_frame", None)
        ai_enc_fn = getattr(lib, "wsp_ai_encode_token", None)
        ai_dec_fn = getattr(lib, "wsp_ai_decode_token", None)
        pq_ratchet_fn = getattr(lib, "wsp_pq_ratchet_self_test", None)

        if all(
            fn is not None
            for fn in (
                sc_enc_fn,
                sc_dec_fn,
                priv_q_fn,
                priv_pad_fn,
                priv_unpad_fn,
                ai_enc_fn,
                ai_dec_fn,
                pq_ratchet_fn,
            )
        ):
            sc_enc_fn.argtypes = [_U8_PTR, c_size_t, _U8_PTR, c_size_t, POINTER(c_uint8)]
            sc_enc_fn.restype = c_int32

            sc_dec_fn.argtypes = [_U8_PTR, c_size_t, c_size_t, _U8_PTR, c_size_t]
            sc_dec_fn.restype = c_int32

            priv_q_fn.argtypes = [c_size_t, c_uint32, c_uint32]
            priv_q_fn.restype = c_size_t

            priv_pad_fn.argtypes = [_U8_PTR, c_size_t, c_uint32, c_uint32, _U8_PTR, c_size_t]
            priv_pad_fn.restype = c_int32

            priv_unpad_fn.argtypes = [_U8_PTR, c_size_t, _U8_PTR, c_size_t]
            priv_unpad_fn.restype = c_int32

            ai_enc_fn.argtypes = [
                c_uint32,
                c_uint32,
                c_uint32,
                c_uint8,
                c_uint8,
                _U8_PTR,
                c_size_t,
                _U8_PTR,
                c_size_t,
            ]
            ai_enc_fn.restype = c_int32

            ai_dec_fn.argtypes = [
                _U8_PTR,
                c_size_t,
                POINTER(c_uint32),
                POINTER(c_uint32),
                POINTER(c_uint32),
                POINTER(c_uint8),
                POINTER(c_uint8),
                _U8_PTR,
                c_size_t,
            ]
            ai_dec_fn.restype = c_int32

            pq_ratchet_fn.argtypes = [_U8_PTR, c_size_t]
            pq_ratchet_fn.restype = c_int32

            self._fn_supercodec_encode = sc_enc_fn
            self._fn_supercodec_decode = sc_dec_fn
            self._fn_privacy_quantize_len = priv_q_fn
            self._fn_privacy_pad_frame = priv_pad_fn
            self._fn_privacy_unpad_frame = priv_unpad_fn
            self._fn_ai_encode_token = ai_enc_fn
            self._fn_ai_decode_token = ai_dec_fn
            self._fn_pq_ratchet_self_test = pq_ratchet_fn
            self._has_hyper_frontier = True
        else:
            self._fn_supercodec_encode = None
            self._fn_supercodec_decode = None
            self._fn_privacy_quantize_len = None
            self._fn_privacy_pad_frame = None
            self._fn_privacy_unpad_frame = None
            self._fn_ai_encode_token = None
            self._fn_ai_decode_token = None
            self._fn_pq_ratchet_self_test = None
            self._has_hyper_frontier = False

    def abi_version(self) -> int:
        """Return the C-ABI version (`0x00010003`)."""
        return int(self._lib.wsp_abi_version())

    def abi_capabilities(self) -> int:
        """Return the native C-ABI capability bitmask (`0` if not exported by this binary)."""
        if self._fn_abi_capabilities is None:
            return 0
        return int(self._fn_abi_capabilities())

    def supports_quic_client(self) -> bool:
        """Return `True` if the loaded native library exports the live QUIC `wsp/1` client API."""
        return self._has_quic_client

    def supports_wsp_tp(self) -> bool:
        """Return `True` if the loaded native library exports the greenfield `WSP-TP` UDP transport API."""
        return self._has_wsp_tp

    def supports_hyper_frontier(self) -> bool:
        """Return `True` if the loaded native library exports the Hyper-Frontier ABI v1.3 API."""
        return self._has_hyper_frontier

    def encode_frame_v1(
        self,
        msg_type: int,
        flags: int,
        stream_op_id: int,
        epoch_seq: int,
        payload: BytesLike = b"",
        out_cap: Optional[int] = None,
    ) -> bytes:
        """Encode a `wsp/1` binary frame and return the wire bytes."""
        payload_bytes = _to_bytes(payload, "payload")
        in_ptr, in_len, _keep = _as_u8_array(payload_bytes)
        cap = out_cap if out_cap is not None else min(max(in_len + 64, 256), DEFAULT_MAX_FRAME_BYTES)
        out_buf = (c_uint8 * cap)()
        rc = self._lib.wsp_encode_frame_v1(
            int(msg_type) & 0xFF,
            int(flags) & 0xFF,
            int(stream_op_id),
            int(epoch_seq),
            in_ptr,
            in_len,
            out_buf,
            cap,
        )
        if rc < 0:
            raise WspError(rc, "wsp_encode_frame_v1 failed")
        return bytes(out_buf[:rc])

    def decode_frame_v1(
        self,
        frame_bytes: BytesLike,
        max_payload_cap: int = DEFAULT_MAX_DECODED_BYTES,
    ) -> DecodedFrame:
        """Decode a `wsp/1` binary frame into `DecodedFrame(msg_type, flags, stream_op_id, epoch_seq, payload)`."""
        raw = _to_bytes(frame_bytes, "frame_bytes")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        out_msg_type = c_uint8(0)
        out_flags = c_uint8(0)
        out_stream_op_id = c_uint64(0)
        out_epoch_seq = c_uint64(0)
        cap = max(max_payload_cap, len(raw), 1)
        out_payload = (c_uint8 * cap)()
        rc = self._lib.wsp_decode_frame_v1(
            in_ptr,
            in_len,
            byref(out_msg_type),
            byref(out_flags),
            byref(out_stream_op_id),
            byref(out_epoch_seq),
            out_payload,
            cap,
        )
        if rc < 0:
            raise WspError(rc, "wsp_decode_frame_v1 failed")
        return DecodedFrame(
            msg_type=int(out_msg_type.value),
            flags=int(out_flags.value),
            stream_op_id=int(out_stream_op_id.value),
            epoch_seq=int(out_epoch_seq.value),
            payload=bytes(out_payload[:rc]),
        )

    def encode_quote_delta(
        self,
        prev_bid: int,
        prev_ask: int,
        prev_last: int,
        prev_vol: int,
        prev_ts: int,
        prev_seq: int,
        bid: int,
        ask: int,
        last: int,
        vol: int,
        ts: int,
        seq: int,
        out_cap: int = 256,
    ) -> bytes:
        """Encode a compact binary field-level quote delta against a previous baseline."""
        out_buf = (c_uint8 * out_cap)()
        rc = self._lib.wsp_encode_quote_delta(
            int(prev_bid),
            int(prev_ask),
            int(prev_last),
            int(prev_vol),
            int(prev_ts),
            int(prev_seq),
            int(bid),
            int(ask),
            int(last),
            int(vol),
            int(ts),
            int(seq),
            out_buf,
            out_cap,
        )
        if rc < 0:
            raise WspError(rc, "wsp_encode_quote_delta failed")
        return bytes(out_buf[:rc])

    def decode_quote_delta(
        self,
        delta_bytes: BytesLike,
        prev_bid: int,
        prev_ask: int,
        prev_last: int,
        prev_vol: int,
        prev_ts: int,
        prev_seq: int,
    ) -> QuoteFields:
        """Decode a compact binary quote delta against the previous baseline."""
        raw = _to_bytes(delta_bytes, "delta_bytes")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        out_bid = c_int64(0)
        out_ask = c_int64(0)
        out_last = c_int64(0)
        out_vol = c_uint64(0)
        out_ts = c_uint64(0)
        out_seq = c_uint64(0)
        rc = self._lib.wsp_decode_quote_delta(
            in_ptr,
            in_len,
            int(prev_bid),
            int(prev_ask),
            int(prev_last),
            int(prev_vol),
            int(prev_ts),
            int(prev_seq),
            byref(out_bid),
            byref(out_ask),
            byref(out_last),
            byref(out_vol),
            byref(out_ts),
            byref(out_seq),
        )
        if rc < 0:
            raise WspError(rc, "wsp_decode_quote_delta failed")
        return QuoteFields(
            bid=int(out_bid.value),
            ask=int(out_ask.value),
            last=int(out_last.value),
            vol=int(out_vol.value),
            ts=int(out_ts.value),
            seq=int(out_seq.value),
        )

    def deflate_compress(
        self,
        msg_type: int,
        data: BytesLike,
        out_cap: Optional[int] = None,
    ) -> Tuple[bytes, bool]:
        """Compress payload bytes with RFC 1951 raw deflate (respecting WSP no-compress Auth policy).

        Returns `(out_bytes, compressed_flag)`.
        """
        raw = _to_bytes(data, "data")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        cap = out_cap if out_cap is not None else max(in_len + 128, 1024)
        out_buf = (c_uint8 * cap)()
        compressed_flag = c_uint8(0)
        rc = self._lib.wsp_deflate_compress(
            int(msg_type) & 0xFF,
            in_ptr,
            in_len,
            out_buf,
            cap,
            byref(compressed_flag),
        )
        if rc < 0:
            raise WspError(rc, "wsp_deflate_compress failed")
        return bytes(out_buf[:rc]), bool(compressed_flag.value)

    def deflate_decompress(
        self,
        data: BytesLike,
        out_cap: int = DEFAULT_MAX_DECODED_BYTES,
    ) -> bytes:
        """Decompress RFC 1951 raw deflate bytes with bounded output protection."""
        raw = _to_bytes(data, "data")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        out_buf = (c_uint8 * out_cap)()
        rc = self._lib.wsp_deflate_decompress(in_ptr, in_len, out_buf, out_cap)
        if rc < 0:
            raise WspError(rc, "wsp_deflate_decompress failed")
        return bytes(out_buf[:rc])

    def derive_frame_mac_key(
        self,
        ikm: BytesLike,
        session_id: BytesLike,
        auth_epoch: int,
    ) -> bytes:
        """Derive a 32-byte HKDF-SHA256 frame MAC key bound to `(session_id, auth_epoch)`."""
        ikm_bytes = _to_bytes(ikm, "ikm")
        sid_bytes = _to_bytes(session_id, "session_id")
        ikm_ptr, ikm_len, _k1 = _as_u8_array(ikm_bytes)
        sid_ptr, sid_len, _k2 = _as_u8_array(sid_bytes)
        out_key = (c_uint8 * FRAME_MAC_KEY_LEN)()
        rc = self._lib.wsp_derive_frame_mac_key(
            ikm_ptr,
            ikm_len,
            sid_ptr,
            sid_len,
            int(auth_epoch),
            out_key,
        )
        if rc < 0:
            raise WspError(rc, "wsp_derive_frame_mac_key failed")
        return bytes(out_key)

    def frame_mac_tag(
        self,
        key32: BytesLike,
        session_id: BytesLike,
        auth_epoch: int,
        direction: int,
        header_and_payload: BytesLike,
    ) -> bytes:
        """Compute the 16-byte direction-bound HMAC-SHA256 frame MAC tag."""
        key_bytes = _to_bytes(key32, "key32")
        if len(key_bytes) != FRAME_MAC_KEY_LEN:
            raise ValueError(f"key32 must be exactly {FRAME_MAC_KEY_LEN} bytes, got {len(key_bytes)}")
        sid_bytes = _to_bytes(session_id, "session_id")
        hp_bytes = _to_bytes(header_and_payload, "header_and_payload")
        key_ptr, _, _k1 = _as_u8_array(key_bytes)
        sid_ptr, sid_len, _k2 = _as_u8_array(sid_bytes)
        hp_ptr, hp_len, _k3 = _as_u8_array(hp_bytes)
        out_tag = (c_uint8 * FRAME_MAC_TAG_LEN)()
        rc = self._lib.wsp_frame_mac_tag(
            key_ptr,
            sid_ptr,
            sid_len,
            int(auth_epoch),
            int(direction) & 0xFF,
            hp_ptr,
            hp_len,
            out_tag,
        )
        if rc < 0:
            raise WspError(rc, "wsp_frame_mac_tag failed")
        return bytes(out_tag)

    def frame_mac_verify_raw(
        self,
        key32: BytesLike,
        session_id: BytesLike,
        auth_epoch: int,
        direction: int,
        header_and_payload: BytesLike,
        tag16: BytesLike,
    ) -> int:
        """Verify a 16-byte frame MAC tag, returning the raw C-ABI status (`1` valid, `-4` forged/invalid)."""
        key_bytes = _to_bytes(key32, "key32")
        tag_bytes = _to_bytes(tag16, "tag16")
        if len(key_bytes) != FRAME_MAC_KEY_LEN:
            raise ValueError(f"key32 must be exactly {FRAME_MAC_KEY_LEN} bytes, got {len(key_bytes)}")
        if len(tag_bytes) != FRAME_MAC_TAG_LEN:
            raise ValueError(f"tag16 must be exactly {FRAME_MAC_TAG_LEN} bytes, got {len(tag_bytes)}")
        sid_bytes = _to_bytes(session_id, "session_id")
        hp_bytes = _to_bytes(header_and_payload, "header_and_payload")
        key_ptr, _, _k1 = _as_u8_array(key_bytes)
        sid_ptr, sid_len, _k2 = _as_u8_array(sid_bytes)
        hp_ptr, hp_len, _k3 = _as_u8_array(hp_bytes)
        tag_ptr, _, _k4 = _as_u8_array(tag_bytes)
        return int(
            self._lib.wsp_frame_mac_verify(
                key_ptr,
                sid_ptr,
                sid_len,
                int(auth_epoch),
                int(direction) & 0xFF,
                hp_ptr,
                hp_len,
                tag_ptr,
            )
        )

    def frame_mac_verify(
        self,
        key32: BytesLike,
        session_id: BytesLike,
        auth_epoch: int,
        direction: int,
        header_and_payload: BytesLike,
        tag16: BytesLike,
    ) -> bool:
        """Verify a 16-byte frame MAC tag (`True` if valid, `False` if forged/invalid `-4`)."""
        rc = self.frame_mac_verify_raw(
            key32, session_id, auth_epoch, direction, header_and_payload, tag16
        )
        if rc == 1:
            return True
        if rc == MAC_ERR_FORGED:
            return False
        raise WspError(rc, "wsp_frame_mac_verify failed")

    def pq_selfcheck(self) -> bool:
        """Run the native NIST FIPS 204 ML-DSA-65 + Hybrid Ed25519/ML-DSA-65 cryptographic self-check."""
        rc = int(self._lib.wsp_pq_selfcheck())
        return rc == 1

    def _require_hyper_frontier(self, fn_name: str) -> None:
        if not self._has_hyper_frontier:
            raise WspError(
                WSP_ERR_INVALID_INPUT,
                f"Native library '{self.lib_path}' does not export {fn_name} (ABI v1.3). "
                "Rebuild with `cargo build --release --lib`.",
            )

    def supercodec_encode(
        self,
        data: BytesLike,
        out_cap: Optional[int] = None,
    ) -> Tuple[bytes, int]:
        """Encode `data` with `LzRansSuperCodec`, returning `(wire_bytes, selected_mode)`."""
        self._require_hyper_frontier("wsp_supercodec_encode")
        raw = _to_bytes(data, "data")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        out_mode = c_uint8(0)
        if out_cap is not None:
            buf_alloc = max(int(out_cap), 1)
            out_buf = (c_uint8 * buf_alloc)()
            rc = int(
                self._fn_supercodec_encode(in_ptr, in_len, out_buf, int(out_cap), byref(out_mode))
            )
            if rc < 0:
                raise WspError(rc, "wsp_supercodec_encode failed")
            return bytes(out_buf[:rc]), int(out_mode.value)

        cap = max(in_len + 64, 256)
        max_cap = max(in_len * 2 + 1024, 4_194_304)
        while True:
            out_buf = (c_uint8 * cap)()
            rc = int(self._fn_supercodec_encode(in_ptr, in_len, out_buf, cap, byref(out_mode)))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < max_cap:
                cap = min(cap * 2, max_cap)
                continue
            if rc < 0:
                raise WspError(rc, "wsp_supercodec_encode failed")
            return bytes(out_buf[:rc]), int(out_mode.value)

    def supercodec_decode(
        self,
        wire: BytesLike,
        max_out_len: int = DEFAULT_MAX_DECODED_BYTES,
        out_cap: Optional[int] = None,
    ) -> bytes:
        """Fail-closed, bomb-proof decode of an `LzRansSuperCodec` wire payload."""
        self._require_hyper_frontier("wsp_supercodec_decode")
        raw = _to_bytes(wire, "wire")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        limit = max(int(max_out_len), 0)
        if out_cap is not None:
            cap_val = max(int(out_cap), 0)
            out_buf = (c_uint8 * max(cap_val, 1))()
            rc = int(self._fn_supercodec_decode(in_ptr, in_len, limit, out_buf, cap_val))
            if rc < 0:
                raise WspError(rc, "wsp_supercodec_decode failed")
            return bytes(out_buf[:rc])

        cap = 0 if limit == 0 else min(limit, max(in_len * 4, 4_096))
        while True:
            out_buf = (c_uint8 * max(cap, 1))()
            rc = int(self._fn_supercodec_decode(in_ptr, in_len, limit, out_buf, cap))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < limit:
                cap = min(max(cap * 2, 1), limit)
                continue
            if rc < 0:
                raise WspError(rc, "wsp_supercodec_decode failed")
            return bytes(out_buf[:rc])

    def privacy_quantize_len(
        self,
        raw_len: int,
        k_min_shift: int = 4,
        sig_bits: int = 0,
    ) -> int:
        """Compute the exact Padmé-Geodesic quantized length bucket for `raw_len`."""
        self._require_hyper_frontier("wsp_privacy_quantize_len")
        return int(self._fn_privacy_quantize_len(int(raw_len), int(k_min_shift), int(sig_bits)))

    def privacy_pad_frame(
        self,
        payload: BytesLike,
        k_min_shift: int = 4,
        sig_bits: int = 0,
        out_cap: Optional[int] = None,
    ) -> bytes:
        """Pad `payload` into a Padmé-Geodesic privacy frame."""
        self._require_hyper_frontier("wsp_privacy_pad_frame")
        raw = _to_bytes(payload, "payload")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        if out_cap is not None:
            cap = max(int(out_cap), 0)
        else:
            cap = max(self.privacy_quantize_len(in_len + 2, k_min_shift, sig_bits), 16)
        out_buf = (c_uint8 * max(cap, 1))()
        rc = int(
            self._fn_privacy_pad_frame(
                in_ptr,
                in_len,
                int(k_min_shift),
                int(sig_bits),
                out_buf,
                cap,
            )
        )
        if rc < 0:
            raise WspError(rc, "wsp_privacy_pad_frame failed")
        return bytes(out_buf[:rc])

    def privacy_unpad_frame(
        self,
        frame: BytesLike,
        out_cap: Optional[int] = None,
    ) -> bytes:
        """Fail-closed unpadding of a Padmé-Geodesic privacy frame."""
        self._require_hyper_frontier("wsp_privacy_unpad_frame")
        raw = _to_bytes(frame, "frame")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        cap = max(int(out_cap), 0) if out_cap is not None else max(in_len, 1)
        out_buf = (c_uint8 * max(cap, 1))()
        rc = int(self._fn_privacy_unpad_frame(in_ptr, in_len, out_buf, cap))
        if rc < 0:
            raise WspError(rc, "wsp_privacy_unpad_frame failed")
        return bytes(out_buf[:rc])

    def ai_encode_token(
        self,
        stream_id: int,
        token_seq: int,
        token_id: int,
        lane: int = AiLane.TOKEN_STREAM,
        flags: int = AiFinishReason.NONE,
        text: BytesLike = b"",
        out_cap: Optional[int] = None,
    ) -> bytes:
        """Encode an ultra-compact binary `AiTokenFrame`."""
        self._require_hyper_frontier("wsp_ai_encode_token")
        raw = _to_bytes(text, "text")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        cap = max(int(out_cap), 0) if out_cap is not None else max(in_len + 32, 64)
        out_buf = (c_uint8 * max(cap, 1))()
        rc = int(
            self._fn_ai_encode_token(
                int(stream_id),
                int(token_seq),
                int(token_id),
                int(lane) & 0xFF,
                int(flags) & 0xFF,
                in_ptr,
                in_len,
                out_buf,
                cap,
            )
        )
        if rc < 0:
            raise WspError(rc, "wsp_ai_encode_token failed")
        return bytes(out_buf[:rc])

    def ai_decode_token(
        self,
        wire: BytesLike,
        max_text_cap: int = 65_536,
    ) -> DecodedAiToken:
        """Fail-closed decode of a binary `AiTokenFrame`."""
        self._require_hyper_frontier("wsp_ai_decode_token")
        raw = _to_bytes(wire, "wire")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        out_stream_id = c_uint32(0)
        out_token_seq = c_uint32(0)
        out_token_id = c_uint32(0)
        out_lane = c_uint8(0)
        out_flags = c_uint8(0)
        cap = max(int(max_text_cap), 0)
        out_text = (c_uint8 * max(cap, 1))()
        rc = int(
            self._fn_ai_decode_token(
                in_ptr,
                in_len,
                byref(out_stream_id),
                byref(out_token_seq),
                byref(out_token_id),
                byref(out_lane),
                byref(out_flags),
                out_text,
                cap,
            )
        )
        if rc < 0:
            raise WspError(rc, "wsp_ai_decode_token failed")
        return DecodedAiToken(
            stream_id=int(out_stream_id.value),
            token_seq=int(out_token_seq.value),
            token_id=int(out_token_id.value),
            lane=int(out_lane.value),
            flags=int(out_flags.value),
            text=bytes(out_text[:rc]),
        )

    def pq_ratchet_self_test(self) -> Dict[str, Any]:
        """Run the live 3-epoch `PqDoubleRatchetPeer` (`X25519 + ML-KEM-768`) self-test and return JSON diagnostics."""
        self._require_hyper_frontier("wsp_pq_ratchet_self_test")
        cap = 4_096
        max_cap = 262_144
        while True:
            out_buf = (c_uint8 * cap)()
            rc = int(self._fn_pq_ratchet_self_test(out_buf, cap))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < max_cap:
                cap = min(cap * 2, max_cap)
                continue
            if rc < 0:
                raise WspError(rc, "wsp_pq_ratchet_self_test failed")
            return json.loads(bytes(out_buf[:rc]).decode("utf-8"))


WspNative = WspCodec


class WspQuicClient:
    """Context manager for a live Post-Quantum QUIC `wsp/1` connection over the native C-ABI."""

    def __init__(self, codec: WspCodec, handle: int) -> None:
        self._codec: WspCodec = codec
        self._handle: Optional[int] = int(handle)

    @classmethod
    def connect(
        cls,
        addr: str,
        token: str,
        ca_bytes: Optional[BytesLike] = None,
        timeout_ms: int = 5000,
        lib_path: Optional[Union[str, os.PathLike[str]]] = None,
        codec: Optional[WspCodec] = None,
    ) -> "WspQuicClient":
        """Connect to a live `wsp/1` Post-Quantum QUIC server (`X25519MLKEM768` + TLS 1.3)."""
        active_codec = codec if codec is not None else WspCodec(lib_path=lib_path)
        if not active_codec.supports_quic_client():
            raise WspError(
                WSP_ERR_INVALID_INPUT,
                f"Native library '{active_codec.lib_path}' does not export wsp_client_connect_quic. "
                "Rebuild with `cargo build --release --lib`.",
            )

        addr_bytes = addr.encode("utf-8")
        token_bytes = token.encode("utf-8")
        ca_raw = b"" if ca_bytes is None else _to_bytes(ca_bytes, "ca_bytes")
        ca_ptr, ca_len, _keep = _as_u8_array(ca_raw)

        handle = active_codec._fn_client_connect_quic(
            addr_bytes,
            token_bytes,
            ca_ptr,
            ca_len,
            int(timeout_ms),
        )
        if not handle:
            raise WspError(
                WSP_ERR_AUTH_FAILED,
                f"wsp_client_connect_quic failed for '{addr}' (timeout_ms={timeout_ms})",
            )
        return cls(active_codec, int(handle))

    def _require_open(self) -> c_void_p:
        if self._handle is None:
            raise WspError(WSP_ERR_NULL_PTR, "WspQuicClient is already closed")
        return c_void_p(self._handle)

    def _call_json_out(
        self,
        fn_name: str,
        invoker: Any,
        initial_cap: int = 65_536,
        max_cap: int = 4_194_304,
    ) -> Dict[str, Any]:
        cap = initial_cap
        while True:
            out_buf = (c_uint8 * cap)()
            rc = int(invoker(out_buf, cap))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < max_cap:
                cap = min(cap * 2, max_cap)
                continue
            if rc < 0:
                raise WspError(rc, f"{fn_name} failed")
            raw_json = bytes(out_buf[:rc]).decode("utf-8")
            return json.loads(raw_json)

    def tls_info(self) -> Dict[str, Any]:
        """Return live Post-Quantum TLS 1.3 handshake diagnostics JSON as a dict."""
        handle = self._require_open()
        fn = self._codec._fn_client_tls_info
        return self._call_json_out(
            "wsp_client_tls_info",
            lambda buf, cap: fn(handle, buf, cap),
            initial_cap=8_192,
        )

    def invoke_action(
        self,
        op_id: str,
        action: str,
        payload_dict: Union[Dict[str, Any], str, bytes],
    ) -> Dict[str, Any]:
        """Invoke a durable idempotent action over QUIC `wsp/1` and return the ActionRecord dict."""
        handle = self._require_open()
        fn = self._codec._fn_client_invoke_action
        op_id_b = op_id.encode("utf-8")
        action_b = action.encode("utf-8")
        if isinstance(payload_dict, bytes):
            payload_b = payload_dict
        elif isinstance(payload_dict, str):
            payload_b = payload_dict.encode("utf-8")
        else:
            payload_b = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        return self._call_json_out(
            "wsp_client_invoke_action",
            lambda buf, cap: fn(handle, op_id_b, action_b, payload_b, buf, cap),
            initial_cap=32_768,
        )

    def snapshot_quotes(self) -> Dict[str, Any]:
        """Fetch a live quotes snapshot over QUIC `wsp/1` and return the SnapshotMsg dict."""
        handle = self._require_open()
        fn = self._codec._fn_client_snapshot_quotes
        return self._call_json_out(
            "wsp_client_snapshot_quotes",
            lambda buf, cap: fn(handle, buf, cap),
            initial_cap=131_072,
        )

    def close(self) -> None:
        """Close the native QUIC connection and release its handle (idempotent)."""
        handle = self._handle
        if handle is not None:
            self._handle = None
            close_fn = getattr(self._codec, "_fn_client_close", None)
            if close_fn is not None:
                close_fn(c_void_p(handle))

    def __enter__(self) -> "WspQuicClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class WspTpServer:
    """Context manager for a live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Cauchy FEC + GDVC)."""

    def __init__(self, codec: WspCodec, handle: int) -> None:
        self._codec: WspCodec = codec
        self._handle: Optional[int] = int(handle)

    @classmethod
    def start(
        cls,
        bind_addr: Optional[str] = "127.0.0.1:0",
        fec_enabled: bool = True,
        coalescing: bool = True,
        lib_path: Optional[Union[str, os.PathLike[str]]] = None,
        codec: Optional[WspCodec] = None,
    ) -> "WspTpServer":
        """Start a live `WSP-TP` UDP server bound to `bind_addr` (defaults to `127.0.0.1:0`)."""
        active_codec = codec if codec is not None else WspCodec(lib_path=lib_path)
        if not active_codec.supports_wsp_tp():
            raise WspError(
                WSP_ERR_INVALID_INPUT,
                f"Native library '{active_codec.lib_path}' does not export wsp_tp_server_start. "
                "Rebuild with `cargo build --release --lib`.",
            )

        bind_bytes = None if bind_addr is None else bind_addr.encode("utf-8")
        handle = active_codec._fn_tp_server_start(
            bind_bytes,
            1 if fec_enabled else 0,
            1 if coalescing else 0,
        )
        if not handle:
            raise WspError(
                WSP_ERR_NETWORK,
                f"wsp_tp_server_start failed for '{bind_addr or '127.0.0.1:0'}'",
            )
        return cls(active_codec, int(handle))

    def _require_open(self) -> c_void_p:
        if self._handle is None:
            raise WspError(WSP_ERR_NULL_PTR, "WspTpServer is already closed")
        return c_void_p(self._handle)

    def local_addr(self) -> str:
        """Return the bound UTF-8 `ip:port` address of the live `WSP-TP` server."""
        handle = self._require_open()
        fn = self._codec._fn_tp_server_local_addr
        cap = 128
        max_cap = 4_096
        while True:
            out_buf = (c_uint8 * cap)()
            rc = int(fn(handle, out_buf, cap))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < max_cap:
                cap = min(cap * 2, max_cap)
                continue
            if rc < 0:
                raise WspError(rc, "wsp_tp_server_local_addr failed")
            return bytes(out_buf[:rc]).decode("utf-8")

    def close(self) -> None:
        """Shut down the live `WSP-TP` server and release its native handle (idempotent)."""
        handle = self._handle
        if handle is not None:
            self._handle = None
            close_fn = getattr(self._codec, "_fn_tp_server_close", None)
            if close_fn is not None:
                close_fn(c_void_p(handle))

    def __enter__(self) -> "WspTpServer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class WspTpClient:
    """Context manager for a live greenfield `WSP-TP` UDP client (`X25519 + ML-KEM-768` + Cauchy FEC + GDVC)."""

    def __init__(self, codec: WspCodec, handle: int) -> None:
        self._codec: WspCodec = codec
        self._handle: Optional[int] = int(handle)

    @classmethod
    def connect(
        cls,
        addr: str,
        fec_enabled: bool = True,
        coalescing: bool = True,
        timeout_ms: int = 5000,
        lib_path: Optional[Union[str, os.PathLike[str]]] = None,
        codec: Optional[WspCodec] = None,
    ) -> "WspTpClient":
        """Connect to a live `WSP-TP` UDP server via 1-RTT `X25519 + ML-KEM-768` handshake."""
        active_codec = codec if codec is not None else WspCodec(lib_path=lib_path)
        if not active_codec.supports_wsp_tp():
            raise WspError(
                WSP_ERR_INVALID_INPUT,
                f"Native library '{active_codec.lib_path}' does not export wsp_tp_client_connect. "
                "Rebuild with `cargo build --release --lib`.",
            )

        addr_bytes = addr.encode("utf-8")
        handle = active_codec._fn_tp_client_connect(
            addr_bytes,
            1 if fec_enabled else 0,
            1 if coalescing else 0,
            int(timeout_ms),
        )
        if not handle:
            raise WspError(
                WSP_ERR_NETWORK,
                f"wsp_tp_client_connect failed for '{addr}' (timeout_ms={timeout_ms})",
            )
        return cls(active_codec, int(handle))

    def _require_open(self) -> c_void_p:
        if self._handle is None:
            raise WspError(WSP_ERR_NULL_PTR, "WspTpClient is already closed")
        return c_void_p(self._handle)

    def diagnostics(self) -> Dict[str, Any]:
        """Return live `WSP-TP` PQ handshake diagnostics and transport stats as a dict."""
        handle = self._require_open()
        fn = self._codec._fn_tp_client_diagnostics
        cap = 4_096
        max_cap = 1_048_576
        while True:
            out_buf = (c_uint8 * cap)()
            rc = int(fn(handle, out_buf, cap))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < max_cap:
                cap = min(cap * 2, max_cap)
                continue
            if rc < 0:
                raise WspError(rc, "wsp_tp_client_diagnostics failed")
            return json.loads(bytes(out_buf[:rc]).decode("utf-8"))

    def echo(self, msg: BytesLike) -> bytes:
        """Send `msg` over live `WSP-TP` UDP and return the exact echoed bytes."""
        handle = self._require_open()
        fn = self._codec._fn_tp_client_echo
        raw = _to_bytes(msg, "msg")
        in_ptr, in_len, _keep = _as_u8_array(raw)
        cap = max(in_len + 64, 4_096)
        max_cap = 1_048_576
        while True:
            out_buf = (c_uint8 * cap)()
            rc = int(fn(handle, in_ptr, in_len, out_buf, cap))
            if rc == WSP_ERR_CAP_TOO_SMALL and cap < max_cap:
                cap = min(cap * 2, max_cap)
                continue
            if rc < 0:
                raise WspError(rc, "wsp_tp_client_echo failed")
            return bytes(out_buf[:rc])

    def close(self) -> None:
        """Close the live `WSP-TP` client session and release its native handle (idempotent)."""
        handle = self._handle
        if handle is not None:
            self._handle = None
            close_fn = getattr(self._codec, "_fn_tp_client_close", None)
            if close_fn is not None:
                close_fn(c_void_p(handle))

    def __enter__(self) -> "WspTpClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
