<?php

declare(strict_types=1);

namespace WspProtocol;

use FFI;
use FFI\CData;
use FFI\Exception as FfiException;
use InvalidArgumentException;
use RuntimeException;

/**
 * Exception raised when a native WSP C-ABI function returns a negative error code.
 */
final class WspException extends RuntimeException
{
    public function __construct(public readonly int $errorCode, string $message)
    {
        parent::__construct(sprintf('WSP native error (%d): %s', $errorCode, $message), $errorCode);
    }
}

/**
 * Decoded `wsp/1` binary wire frame.
 */
final class DecodedFrame
{
    public function __construct(
        public readonly int $msgType,
        public readonly int $flags,
        public readonly int $streamOpId,
        public readonly int $epochSeq,
        public readonly string $payload,
    ) {}
}

/**
 * Decoded quote delta fields.
 */
final class QuoteFields
{
    public function __construct(
        public readonly int $bid,
        public readonly int $ask,
        public readonly int $last,
        public readonly int $vol,
        public readonly int $ts,
        public readonly int $seq,
    ) {}
}

/**
 * Result of `LzRansSuperCodec` encoding (C-ABI v1.3).
 */
final class SuperCodecResult
{
    public function __construct(
        public readonly string $bytes,
        public readonly int $mode,
    ) {}
}

/**
 * Decoded ultra-compact binary `AiTokenFrame` (C-ABI v1.3).
 */
final class AiToken
{
    public function __construct(
        public readonly int $streamId,
        public readonly int $tokenSeq,
        public readonly int $tokenId,
        public readonly int $lane,
        public readonly int $finish,
        public readonly string $text,
    ) {}
}

/**
 * Zero-dependency PHP 8.1+ FFI wrapper for the native WSP (`wsp/1`) & `WSP-TP`
 * Universal C-ABI v1.3 (`32` exports, `0x00010003`, `caps = 0x3F`)
 * (`wsp.dll` / `libwsp.so` / `libwsp.dylib`).
 */
final class WspClient
{
    public const ABI_VERSION = 0x00010003;
    public const WIRE_VERSION_V1 = 0x02;
    public const FRAME_MAC_KEY_LEN = 32;
    public const FRAME_MAC_TAG_LEN = 16;
    public const DEFAULT_MAX_FRAME_BYTES = 262144;

    public const ERR_NULL_PTR = -1;
    public const ERR_CAP_TOO_SMALL = -2;
    public const ERR_INVALID_INPUT = -3;
    public const ERR_AUTH_FAILED = -4;
    public const ERR_NETWORK = -5;

    public const CAP_CODEC = 1 << 0;
    public const CAP_PQ_TOKENS = 1 << 1;
    public const CAP_QUIC_CLIENT = 1 << 2;
    public const CAP_BATCH_DELTA = 1 << 3;
    public const CAP_WSP_TP = 1 << 4;
    public const CAP_HYPER_FRONTIER = 1 << 5;
    public const CAP_ALL_V1_3 = 0x3F;

    public const SUPERCODEC_RAW_BYPASS = 0;
    public const SUPERCODEC_ORDER0_RANS = 1;
    public const SUPERCODEC_DELTA_ZIGZAG_RANS = 2;
    public const SUPERCODEC_LZ77_MULTI_RANS = 3;

    public const AI_LANE_CRITICAL_CONTROL = 0;
    public const AI_LANE_TOKEN_STREAM = 1;
    public const AI_LANE_AGENT_RPC = 2;
    public const AI_LANE_BULK_TENSOR = 3;

    public const AI_FINISH_NONE = 0;
    public const AI_FINISH_STOP = 1;
    public const AI_FINISH_LENGTH = 2;
    public const AI_FINISH_TOOL_CALL = 3;
    public const AI_FINISH_CANCELLED = 4;
    public const AI_FINISH_ERROR = 5;

    public const FLAG_HAS_EXTENSIONS = 0x01;
    public const FLAG_BINARY_PAYLOAD = 0x02;
    public const FLAG_COMPRESSED = 0x04;
    public const FLAG_DELTA_RECORD = 0x08;
    public const FLAG_INTERACTIVE_PRIORITY = 0x10;
    public const FLAG_AUTHENTICATED_MAC = 0x20;

    public const MSG_AUTH = 0x01;
    public const MSG_AUTH_OK = 0x02;
    public const MSG_SUBSCRIBE = 0x03;
    public const MSG_SNAPSHOT = 0x04;
    public const MSG_PATCH = 0x05;
    public const MSG_RESET = 0x06;
    public const MSG_UNSUBSCRIBE = 0x07;
    public const MSG_INVOKE = 0x08;
    public const MSG_ACTION_STATUS = 0x09;
    public const MSG_AI_CONTEXT_OP = 0x0A;
    public const MSG_AI_INVOKE = 0x0B;
    public const MSG_AI_EVENT = 0x0C;
    public const MSG_AI_CANCEL = 0x0D;
    public const MSG_CURSOR_ACK = 0x0E;
    public const MSG_ERROR = 0x0F;
    public const MSG_HEARTBEAT = 0x10;
    public const MSG_FLOW_CREDIT = 0x11;
    public const MSG_SESSION_RESUME = 0x12;
    public const MSG_SNAPSHOT_CHUNK = 0x13;

    public const MAC_DIR_CLIENT_TO_SERVER = 0x01;
    public const MAC_DIR_SERVER_TO_CLIENT = 0x02;

    private const CORE_CDEF = <<<'CDEF'
        uint32_t wsp_abi_version(void);
        int32_t wsp_encode_frame_v1(
            uint8_t msg_type, uint8_t flags, uint64_t stream_op_id, uint64_t epoch_seq,
            const uint8_t *payload, size_t payload_len, uint8_t *out_buf, size_t out_cap
        );
        int32_t wsp_decode_frame_v1(
            const uint8_t *frame_bytes, size_t frame_len,
            uint8_t *out_msg_type, uint8_t *out_flags,
            uint64_t *out_stream_op_id, uint64_t *out_epoch_seq,
            uint8_t *out_payload, size_t out_payload_cap
        );
        int32_t wsp_encode_quote_delta(
            int64_t prev_bid, int64_t prev_ask, int64_t prev_last,
            uint64_t prev_vol, uint64_t prev_ts, uint64_t prev_seq,
            int64_t bid, int64_t ask, int64_t last,
            uint64_t vol, uint64_t ts, uint64_t seq,
            uint8_t *out_buf, size_t out_cap
        );
        int32_t wsp_decode_quote_delta(
            const uint8_t *delta_bytes, size_t delta_len,
            int64_t prev_bid, int64_t prev_ask, int64_t prev_last,
            uint64_t prev_vol, uint64_t prev_ts, uint64_t prev_seq,
            int64_t *out_bid, int64_t *out_ask, int64_t *out_last,
            uint64_t *out_vol, uint64_t *out_ts, uint64_t *out_seq
        );
        int32_t wsp_deflate_compress(
            uint8_t msg_type, const uint8_t *input, size_t input_len,
            uint8_t *out_buf, size_t out_cap, uint8_t *out_compressed_flag
        );
        int32_t wsp_deflate_decompress(
            const uint8_t *input, size_t input_len, uint8_t *out_buf, size_t out_cap
        );
        int32_t wsp_derive_frame_mac_key(
            const uint8_t *ikm, size_t ikm_len,
            const uint8_t *session_id, size_t session_id_len,
            uint64_t auth_epoch, uint8_t *out_key32
        );
        int32_t wsp_frame_mac_tag(
            const uint8_t *key32, const uint8_t *session_id, size_t session_id_len,
            uint64_t auth_epoch, uint8_t direction,
            const uint8_t *header_and_payload, size_t len, uint8_t *out_tag16
        );
        int32_t wsp_frame_mac_verify(
            const uint8_t *key32, const uint8_t *session_id, size_t session_id_len,
            uint64_t auth_epoch, uint8_t direction,
            const uint8_t *header_and_payload, size_t len, const uint8_t *tag16
        );
        int32_t wsp_pq_selfcheck(void);
    CDEF;

    private const QUIC_CDEF = <<<'CDEF'
        uint64_t wsp_abi_capabilities(void);
        void* wsp_client_connect_quic(
            const char *addr_utf8, const char *token_utf8,
            const uint8_t *ca_der_or_pem, size_t ca_len, uint32_t timeout_ms
        );
        int32_t wsp_client_tls_info(const void *client, uint8_t *out_json_buf, size_t out_cap);
        int32_t wsp_client_invoke_action(
            const void *client, const char *op_id_utf8, const char *action_utf8,
            const char *payload_json_utf8, uint8_t *out_json_buf, size_t out_cap
        );
        int32_t wsp_client_snapshot_quotes(const void *client, uint8_t *out_json_buf, size_t out_cap);
        void wsp_client_close(void *client);
    CDEF;

    private const TP_CDEF = <<<'CDEF'
        void* wsp_tp_server_start(const char *bind_addr_utf8, uint8_t fec_enabled, uint8_t coalescing);
        int32_t wsp_tp_server_local_addr(const void *server, uint8_t *out_utf8, size_t out_cap);
        void wsp_tp_server_close(void *server);
        void* wsp_tp_client_connect(
            const char *addr_utf8, uint8_t fec_enabled, uint8_t coalescing, uint32_t timeout_ms
        );
        int32_t wsp_tp_client_diagnostics(const void *client, uint8_t *out_json, size_t out_cap);
        int32_t wsp_tp_client_echo(
            void *client, const uint8_t *msg_ptr, size_t msg_len, uint8_t *out_buf, size_t out_cap
        );
        void wsp_tp_client_close(void *client);
    CDEF;

    private const FRONTIER_CDEF = <<<'CDEF'
        int32_t wsp_supercodec_encode(
            const uint8_t *in_ptr, size_t in_len, uint8_t *out_buf, size_t out_cap, uint8_t *out_mode
        );
        int32_t wsp_supercodec_decode(
            const uint8_t *wire_ptr, size_t wire_len, size_t max_out_len, uint8_t *out_buf, size_t out_cap
        );
        size_t wsp_privacy_quantize_len(size_t raw_len, uint32_t k_min_shift, uint32_t sig_bits);
        int32_t wsp_privacy_pad_frame(
            const uint8_t *payload_ptr, size_t payload_len,
            uint32_t k_min_shift, uint32_t sig_bits, uint8_t *out_buf, size_t out_cap
        );
        int32_t wsp_privacy_unpad_frame(
            const uint8_t *frame_ptr, size_t frame_len, uint8_t *out_buf, size_t out_cap
        );
        int32_t wsp_ai_encode_token(
            uint32_t stream_id, uint32_t token_seq, uint32_t token_id,
            uint8_t lane, uint8_t flags,
            const uint8_t *text_ptr, size_t text_len, uint8_t *out_buf, size_t out_cap
        );
        int32_t wsp_ai_decode_token(
            const uint8_t *wire_ptr, size_t wire_len,
            uint32_t *out_stream_id, uint32_t *out_token_seq, uint32_t *out_token_id,
            uint8_t *out_lane, uint8_t *out_flags, uint8_t *out_text, size_t out_text_cap
        );
        int32_t wsp_pq_ratchet_self_test(uint8_t *out_json, size_t out_cap);
    CDEF;

    public readonly string $libPath;
    private FFI $ffi;
    private ?FFI $quicFfi = null;
    private ?FFI $tpFfi = null;
    private ?FFI $frontierFfi = null;
    private CData $emptySentinel;

    public function __construct(?string $libPath = null)
    {
        $this->libPath = self::findLibrary($libPath);
        $this->ffi = FFI::cdef(self::CORE_CDEF, $this->libPath);
        $this->emptySentinel = $this->ffi->new('uint8_t[1]');

        try {
            $this->quicFfi = FFI::cdef(self::QUIC_CDEF, $this->libPath);
        } catch (FfiException) {
            $this->quicFfi = null;
        }
        try {
            $this->tpFfi = FFI::cdef(self::TP_CDEF, $this->libPath);
        } catch (FfiException) {
            $this->tpFfi = null;
        }
        try {
            $this->frontierFfi = FFI::cdef(self::FRONTIER_CDEF, $this->libPath);
        } catch (FfiException) {
            $this->frontierFfi = null;
        }
    }

    public static function findLibrary(?string $libPath = null): string
    {
        if ($libPath !== null) {
            if (!is_file($libPath)) {
                throw new RuntimeException("Explicit WSP library not found: {$libPath}");
            }
            return realpath($libPath) ?: $libPath;
        }

        $envPath = getenv('WSP_LIB_PATH');
        if ($envPath !== false && $envPath !== '') {
            if (!is_file($envPath)) {
                throw new RuntimeException("WSP_LIB_PATH points to missing file: {$envPath}");
            }
            return realpath($envPath) ?: $envPath;
        }

        $names = match (PHP_OS_FAMILY) {
            'Windows' => ['wsp.dll', 'libwsp.dll'],
            'Darwin' => ['libwsp.dylib', 'wsp.dylib'],
            default => ['libwsp.so', 'wsp.so'],
        };

        $repoRoot = dirname(__DIR__, 3);
        $searchDirs = [
            $repoRoot . DIRECTORY_SEPARATOR . 'target' . DIRECTORY_SEPARATOR . 'release',
            $repoRoot . DIRECTORY_SEPARATOR . 'target' . DIRECTORY_SEPARATOR . 'debug',
            getcwd() . DIRECTORY_SEPARATOR . 'target' . DIRECTORY_SEPARATOR . 'release',
            getcwd() . DIRECTORY_SEPARATOR . 'target' . DIRECTORY_SEPARATOR . 'debug',
            __DIR__,
            dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'c',
        ];

        foreach ($searchDirs as $dir) {
            foreach ($names as $name) {
                $candidate = $dir . DIRECTORY_SEPARATOR . $name;
                if (is_file($candidate)) {
                    return realpath($candidate) ?: $candidate;
                }
            }
        }

        return $names[0];
    }

    private function toU8Buf(string $data): CData
    {
        $len = strlen($data);
        if ($len === 0) {
            return $this->emptySentinel;
        }
        $buf = $this->ffi->new("uint8_t[{$len}]");
        FFI::memcpy($buf, $data, $len);
        return $buf;
    }

    public function abiVersion(): int
    {
        return (int) $this->ffi->wsp_abi_version();
    }

    public function abiCapabilities(): int
    {
        if ($this->quicFfi === null) {
            return 0;
        }
        return (int) $this->quicFfi->wsp_abi_capabilities();
    }

    public function supportsQuicClient(): bool
    {
        return $this->quicFfi !== null;
    }

    public function supportsWspTp(): bool
    {
        return $this->tpFfi !== null;
    }

    public function supportsHyperFrontier(): bool
    {
        return $this->frontierFfi !== null;
    }

    public function pqSelfcheck(): bool
    {
        return (int) $this->ffi->wsp_pq_selfcheck() === 1;
    }

    public function encodeFrameV1(
        int $msgType,
        int $flags,
        int $streamOpId,
        int $epochSeq,
        string $payload = '',
    ): string {
        $len = strlen($payload);
        $cap = min(max($len + 64, 256), self::DEFAULT_MAX_FRAME_BYTES);
        $inBuf = $this->toU8Buf($payload);
        $outBuf = $this->ffi->new("uint8_t[{$cap}]");

        $rc = (int) $this->ffi->wsp_encode_frame_v1(
            $msgType & 0xFF,
            $flags & 0xFF,
            $streamOpId,
            $epochSeq,
            $inBuf,
            $len,
            $outBuf,
            $cap,
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_encode_frame_v1 failed');
        }
        return $rc === 0 ? '' : FFI::string($outBuf, $rc);
    }

    public function decodeFrameV1(string $frameBytes, int $maxPayloadCap = self::DEFAULT_MAX_FRAME_BYTES): DecodedFrame
    {
        $len = strlen($frameBytes);
        $inBuf = $this->toU8Buf($frameBytes);
        $outMt = $this->ffi->new('uint8_t');
        $outFl = $this->ffi->new('uint8_t');
        $outOp = $this->ffi->new('uint64_t');
        $outSeq = $this->ffi->new('uint64_t');
        $cap = max($maxPayloadCap, $len, 1);
        $outPayload = $this->ffi->new("uint8_t[{$cap}]");

        $rc = (int) $this->ffi->wsp_decode_frame_v1(
            $inBuf,
            $len,
            FFI::addr($outMt),
            FFI::addr($outFl),
            FFI::addr($outOp),
            FFI::addr($outSeq),
            $outPayload,
            $cap,
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_decode_frame_v1 failed');
        }

        return new DecodedFrame(
            msgType: (int) $outMt->cdata,
            flags: (int) $outFl->cdata,
            streamOpId: (int) $outOp->cdata,
            epochSeq: (int) $outSeq->cdata,
            payload: $rc === 0 ? '' : FFI::string($outPayload, $rc),
        );
    }

    public function encodeQuoteDelta(
        int $prevBid, int $prevAsk, int $prevLast, int $prevVol, int $prevTs, int $prevSeq,
        int $bid, int $ask, int $last, int $vol, int $ts, int $seq,
        int $outCap = 128,
    ): string {
        $outBuf = $this->ffi->new("uint8_t[{$outCap}]");
        $rc = (int) $this->ffi->wsp_encode_quote_delta(
            $prevBid, $prevAsk, $prevLast, $prevVol, $prevTs, $prevSeq,
            $bid, $ask, $last, $vol, $ts, $seq,
            $outBuf, $outCap,
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_encode_quote_delta failed');
        }
        return FFI::string($outBuf, $rc);
    }

    public function decodeQuoteDelta(
        string $deltaBytes,
        int $prevBid, int $prevAsk, int $prevLast, int $prevVol, int $prevTs, int $prevSeq,
    ): QuoteFields {
        $inBuf = $this->toU8Buf($deltaBytes);
        $oBid = $this->ffi->new('int64_t');
        $oAsk = $this->ffi->new('int64_t');
        $oLast = $this->ffi->new('int64_t');
        $oVol = $this->ffi->new('uint64_t');
        $oTs = $this->ffi->new('uint64_t');
        $oSeq = $this->ffi->new('uint64_t');

        $rc = (int) $this->ffi->wsp_decode_quote_delta(
            $inBuf, strlen($deltaBytes),
            $prevBid, $prevAsk, $prevLast, $prevVol, $prevTs, $prevSeq,
            FFI::addr($oBid), FFI::addr($oAsk), FFI::addr($oLast),
            FFI::addr($oVol), FFI::addr($oTs), FFI::addr($oSeq),
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_decode_quote_delta failed');
        }

        return new QuoteFields(
            bid: (int) $oBid->cdata,
            ask: (int) $oAsk->cdata,
            last: (int) $oLast->cdata,
            vol: (int) $oVol->cdata,
            ts: (int) $oTs->cdata,
            seq: (int) $oSeq->cdata,
        );
    }

    /** @return array{0: string, 1: bool} */
    public function deflateCompress(int $msgType, string $input): array
    {
        $len = strlen($input);
        $cap = max($len + 128, 1024);
        $inBuf = $this->toU8Buf($input);
        $outBuf = $this->ffi->new("uint8_t[{$cap}]");
        $flag = $this->ffi->new('uint8_t');

        $rc = (int) $this->ffi->wsp_deflate_compress(
            $msgType & 0xFF,
            $inBuf,
            $len,
            $outBuf,
            $cap,
            FFI::addr($flag),
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_deflate_compress failed');
        }

        return [$rc === 0 ? '' : FFI::string($outBuf, $rc), ((int) $flag->cdata) !== 0];
    }

    public function deflateDecompress(string $input, int $outCap = self::DEFAULT_MAX_FRAME_BYTES): string
    {
        $inBuf = $this->toU8Buf($input);
        $outBuf = $this->ffi->new("uint8_t[{$outCap}]");
        $rc = (int) $this->ffi->wsp_deflate_decompress($inBuf, strlen($input), $outBuf, $outCap);
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_deflate_decompress failed');
        }
        return $rc === 0 ? '' : FFI::string($outBuf, $rc);
    }

    public function deriveFrameMacKey(string $ikm, string $sessionId, int $authEpoch): string
    {
        $outKey = $this->ffi->new('uint8_t[32]');
        $rc = (int) $this->ffi->wsp_derive_frame_mac_key(
            $this->toU8Buf($ikm),
            strlen($ikm),
            $this->toU8Buf($sessionId),
            strlen($sessionId),
            $authEpoch,
            $outKey,
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_derive_frame_mac_key failed');
        }
        return FFI::string($outKey, self::FRAME_MAC_KEY_LEN);
    }

    public function frameMacTag(
        string $key32,
        string $sessionId,
        int $authEpoch,
        int $direction,
        string $headerAndPayload,
    ): string {
        if (strlen($key32) !== self::FRAME_MAC_KEY_LEN) {
            throw new InvalidArgumentException('key32 must be exactly 32 bytes');
        }
        $outTag = $this->ffi->new('uint8_t[16]');
        $rc = (int) $this->ffi->wsp_frame_mac_tag(
            $this->toU8Buf($key32),
            $this->toU8Buf($sessionId),
            strlen($sessionId),
            $authEpoch,
            $direction & 0xFF,
            $this->toU8Buf($headerAndPayload),
            strlen($headerAndPayload),
            $outTag,
        );
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_frame_mac_tag failed');
        }
        return FFI::string($outTag, self::FRAME_MAC_TAG_LEN);
    }

    public function frameMacVerify(
        string $key32,
        string $sessionId,
        int $authEpoch,
        int $direction,
        string $headerAndPayload,
        string $tag16,
    ): bool {
        if (strlen($key32) !== self::FRAME_MAC_KEY_LEN) {
            throw new InvalidArgumentException('key32 must be exactly 32 bytes');
        }
        if (strlen($tag16) !== self::FRAME_MAC_TAG_LEN) {
            return false;
        }
        $rc = (int) $this->ffi->wsp_frame_mac_verify(
            $this->toU8Buf($key32),
            $this->toU8Buf($sessionId),
            strlen($sessionId),
            $authEpoch,
            $direction & 0xFF,
            $this->toU8Buf($headerAndPayload),
            strlen($headerAndPayload),
            $this->toU8Buf($tag16),
        );
        if ($rc === 1) {
            return true;
        }
        if ($rc === self::ERR_AUTH_FAILED) {
            return false;
        }
        throw new WspException($rc, 'wsp_frame_mac_verify failed');
    }

    public function connectQuic(
        string $addr,
        string $token,
        string $caDerOrPem = '',
        int $timeoutMs = 5000,
    ): WspQuicClient {
        if ($this->quicFfi === null) {
            throw new WspException(
                self::ERR_INVALID_INPUT,
                "Loaded library '{$this->libPath}' does not export wsp_client_connect_quic",
            );
        }
        return WspQuicClient::connectWithFfi($this->quicFfi, $addr, $token, $caDerOrPem, $timeoutMs);
    }

    // -------------------------------------------------------------------------
    // Live Greenfield WSP-TP UDP Helpers (Exports 18..=24)
    // -------------------------------------------------------------------------

    public function startTpServer(
        string $bindAddr = '127.0.0.1:0',
        bool $fecEnabled = true,
        bool $coalescing = true,
    ): WspTpServer {
        if ($this->tpFfi === null) {
            throw new WspException(
                self::ERR_INVALID_INPUT,
                "Loaded library '{$this->libPath}' does not export WSP-TP symbols (18..=24)",
            );
        }
        return WspTpServer::startWithFfi($this->tpFfi, $bindAddr, $fecEnabled, $coalescing);
    }

    public function connectTpClient(
        string $addr,
        bool $fecEnabled = true,
        bool $coalescing = true,
        int $timeoutMs = 5000,
    ): WspTpClient {
        if ($this->tpFfi === null) {
            throw new WspException(
                self::ERR_INVALID_INPUT,
                "Loaded library '{$this->libPath}' does not export WSP-TP symbols (18..=24)",
            );
        }
        return WspTpClient::connectWithFfi($this->tpFfi, $addr, $fecEnabled, $coalescing, $timeoutMs);
    }

    // -------------------------------------------------------------------------
    // Hyper-Frontier ABI v1.3 Methods (Exports 25..=32)
    // -------------------------------------------------------------------------

    private function requireFrontier(): FFI
    {
        if ($this->frontierFfi === null) {
            throw new WspException(
                self::ERR_INVALID_INPUT,
                "Loaded library '{$this->libPath}' does not export ABI v1.3 Hyper-Frontier symbols (25..=32)",
            );
        }
        return $this->frontierFfi;
    }

    public function supercodecEncode(string $input): SuperCodecResult
    {
        $f = $this->requireFrontier();
        $len = strlen($input);
        $inBuf = $this->toU8Buf($input);
        $mode = $f->new('uint8_t');
        $cap = max($len + 64, 256);
        while (true) {
            $outBuf = $f->new("uint8_t[{$cap}]");
            $rc = (int) $f->wsp_supercodec_encode($inBuf, $len, $outBuf, $cap, FFI::addr($mode));
            if ($rc === self::ERR_CAP_TOO_SMALL && $cap < 16777216) {
                $cap = min($cap * 2, 16777216);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_supercodec_encode failed');
            }
            return new SuperCodecResult(
                bytes: $rc === 0 ? '' : FFI::string($outBuf, $rc),
                mode: (int) $mode->cdata,
            );
        }
    }

    public function supercodecDecode(string $wire, int $maxOutLen = self::DEFAULT_MAX_FRAME_BYTES): string
    {
        $f = $this->requireFrontier();
        $len = strlen($wire);
        $inBuf = $this->toU8Buf($wire);
        $cap = min(max($len * 4, 256), $maxOutLen);
        while (true) {
            $outBuf = $f->new("uint8_t[{$cap}]");
            $rc = (int) $f->wsp_supercodec_decode($inBuf, $len, $maxOutLen, $outBuf, $cap);
            if ($rc === self::ERR_CAP_TOO_SMALL && $cap < $maxOutLen) {
                $cap = min($cap * 2, $maxOutLen);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_supercodec_decode failed');
            }
            return $rc === 0 ? '' : FFI::string($outBuf, $rc);
        }
    }

    public function privacyQuantizeLen(int $rawLen, int $kMinShift = 4, int $sigBits = 0): int
    {
        $f = $this->requireFrontier();
        return (int) $f->wsp_privacy_quantize_len($rawLen, $kMinShift, $sigBits);
    }

    public function privacyPadFrame(string $payload, int $kMinShift = 4, int $sigBits = 0): string
    {
        $f = $this->requireFrontier();
        $len = strlen($payload);
        $cap = max($this->privacyQuantizeLen($len + 2, $kMinShift, $sigBits), 64);
        $inBuf = $this->toU8Buf($payload);
        $outBuf = $f->new("uint8_t[{$cap}]");
        $rc = (int) $f->wsp_privacy_pad_frame($inBuf, $len, $kMinShift, $sigBits, $outBuf, $cap);
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_privacy_pad_frame failed');
        }
        return $rc === 0 ? '' : FFI::string($outBuf, $rc);
    }

    public function privacyUnpadFrame(string $frame): string
    {
        $f = $this->requireFrontier();
        $len = strlen($frame);
        $cap = max($len, 64);
        $inBuf = $this->toU8Buf($frame);
        $outBuf = $f->new("uint8_t[{$cap}]");
        $rc = (int) $f->wsp_privacy_unpad_frame($inBuf, $len, $outBuf, $cap);
        if ($rc < 0) {
            throw new WspException($rc, 'wsp_privacy_unpad_frame failed');
        }
        return $rc === 0 ? '' : FFI::string($outBuf, $rc);
    }

    public function aiEncodeToken(
        int $streamId,
        int $tokenSeq,
        int $tokenId,
        string $text = '',
        int $lane = self::AI_LANE_TOKEN_STREAM,
        int $finish = self::AI_FINISH_NONE,
    ): string {
        $f = $this->requireFrontier();
        $len = strlen($text);
        $inBuf = $this->toU8Buf($text);
        $cap = max($len + 32, 64);
        while (true) {
            $outBuf = $f->new("uint8_t[{$cap}]");
            $rc = (int) $f->wsp_ai_encode_token(
                $streamId,
                $tokenSeq,
                $tokenId,
                $lane & 0xFF,
                $finish & 0xFF,
                $inBuf,
                $len,
                $outBuf,
                $cap,
            );
            if ($rc === self::ERR_CAP_TOO_SMALL && $cap < 16777216) {
                $cap = min($cap * 2, 16777216);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_ai_encode_token failed');
            }
            return $rc === 0 ? '' : FFI::string($outBuf, $rc);
        }
    }

    public function aiDecodeToken(string $wire): AiToken
    {
        $f = $this->requireFrontier();
        $len = strlen($wire);
        $inBuf = $this->toU8Buf($wire);
        $oSid = $f->new('uint32_t');
        $oSeq = $f->new('uint32_t');
        $oTid = $f->new('uint32_t');
        $oLane = $f->new('uint8_t');
        $oFlags = $f->new('uint8_t');
        $cap = max($len, 64);
        while (true) {
            $outText = $f->new("uint8_t[{$cap}]");
            $rc = (int) $f->wsp_ai_decode_token(
                $inBuf,
                $len,
                FFI::addr($oSid),
                FFI::addr($oSeq),
                FFI::addr($oTid),
                FFI::addr($oLane),
                FFI::addr($oFlags),
                $outText,
                $cap,
            );
            if ($rc === self::ERR_CAP_TOO_SMALL && $cap < 16777216) {
                $cap = min($cap * 2, 16777216);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_ai_decode_token failed');
            }
            return new AiToken(
                streamId: (int) $oSid->cdata,
                tokenSeq: (int) $oSeq->cdata,
                tokenId: (int) $oTid->cdata,
                lane: (int) $oLane->cdata,
                finish: (int) $oFlags->cdata,
                text: $rc === 0 ? '' : FFI::string($outText, $rc),
            );
        }
    }

    /** @return array<string, mixed> */
    public function pqRatchetSelfTest(): array
    {
        $f = $this->requireFrontier();
        $cap = 4096;
        while (true) {
            $outBuf = $f->new("uint8_t[{$cap}]");
            $rc = (int) $f->wsp_pq_ratchet_self_test($outBuf, $cap);
            if ($rc === self::ERR_CAP_TOO_SMALL && $cap < 4194304) {
                $cap = min($cap * 2, 4194304);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_pq_ratchet_self_test failed');
            }
            $json = $rc === 0 ? '{}' : FFI::string($outBuf, $rc);
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            return $decoded;
        }
    }
}

/**
 * Live Post-Quantum QUIC `wsp/1` client backed by PHP native FFI.
 */
final class WspQuicClient
{
    private const MAX_JSON_BUFFER_BYTES = 4194304;

    private ?CData $handle;

    private function __construct(
        private FFI $ffi,
        CData $handle,
    ) {
        $this->handle = $handle;
    }

    public function __destruct()
    {
        $this->close();
    }

    public static function connect(
        string $addr,
        string $token,
        string $caDerOrPem = '',
        int $timeoutMs = 5000,
        ?string $libPath = null,
    ): self {
        $client = new WspClient($libPath);
        return $client->connectQuic($addr, $token, $caDerOrPem, $timeoutMs);
    }

    /** @internal */
    public static function connectWithFfi(
        FFI $quicFfi,
        string $addr,
        string $token,
        string $caDerOrPem = '',
        int $timeoutMs = 5000,
    ): self {
        $caLen = strlen($caDerOrPem);
        if ($caLen === 0) {
            $caBuf = $quicFfi->new('uint8_t[1]');
        } else {
            $caBuf = $quicFfi->new("uint8_t[{$caLen}]");
            FFI::memcpy($caBuf, $caDerOrPem, $caLen);
        }

        $handle = $quicFfi->wsp_client_connect_quic($addr, $token, $caBuf, $caLen, $timeoutMs);
        if ($handle === null || FFI::isNull($handle)) {
            throw new WspException(WspClient::ERR_AUTH_FAILED, "wsp_client_connect_quic failed for '{$addr}'");
        }
        return new self($quicFfi, $handle);
    }

    /** @return array<string, mixed> */
    public function tlsInfo(): array
    {
        return $this->callJsonOut(
            'wsp_client_tls_info',
            8192,
            fn (CData $buf, int $cap): int => (int) $this->ffi->wsp_client_tls_info($this->handle, $buf, $cap),
        );
    }

    /**
     * @param array<string, mixed>|string $payload
     * @return array<string, mixed>
     */
    public function invokeAction(string $opId, string $action, array|string $payload): array
    {
        $payloadJson = is_string($payload) ? $payload : json_encode($payload, JSON_THROW_ON_ERROR);
        return $this->callJsonOut(
            'wsp_client_invoke_action',
            32768,
            fn (CData $buf, int $cap): int => (int) $this->ffi->wsp_client_invoke_action(
                $this->handle,
                $opId,
                $action,
                $payloadJson,
                $buf,
                $cap,
            ),
        );
    }

    /** @return array<string, mixed> */
    public function snapshotQuotes(): array
    {
        return $this->callJsonOut(
            'wsp_client_snapshot_quotes',
            131072,
            fn (CData $buf, int $cap): int => (int) $this->ffi->wsp_client_snapshot_quotes($this->handle, $buf, $cap),
        );
    }

    public function close(): void
    {
        if ($this->handle !== null && !FFI::isNull($this->handle)) {
            $h = $this->handle;
            $this->handle = null;
            $this->ffi->wsp_client_close($h);
        }
    }

    /**
     * @param callable(CData, int): int $invoker
     * @return array<string, mixed>
     */
    private function callJsonOut(string $fnName, int $initialCap, callable $invoker): array
    {
        if ($this->handle === null || FFI::isNull($this->handle)) {
            throw new WspException(WspClient::ERR_NULL_PTR, 'WspQuicClient is already closed');
        }
        $cap = $initialCap;
        while (true) {
            $buf = $this->ffi->new("uint8_t[{$cap}]");
            $rc = $invoker($buf, $cap);
            if ($rc === WspClient::ERR_CAP_TOO_SMALL && $cap < self::MAX_JSON_BUFFER_BYTES) {
                $cap = min($cap * 2, self::MAX_JSON_BUFFER_BYTES);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, "{$fnName} failed");
            }
            $json = $rc === 0 ? '{}' : FFI::string($buf, $rc);
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            return $decoded;
        }
    }
}

/**
 * Live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Cauchy FEC + GDVC).
 * Wraps C-ABI exports 18..=20.
 */
final class WspTpServer
{
    private ?CData $handle;

    private function __construct(
        private FFI $ffi,
        CData $handle,
    ) {
        $this->handle = $handle;
    }

    public function __destruct()
    {
        $this->close();
    }

    public static function start(
        string $bindAddr = '127.0.0.1:0',
        bool $fecEnabled = true,
        bool $coalescing = true,
        ?string $libPath = null,
    ): self {
        $client = new WspClient($libPath);
        return $client->startTpServer($bindAddr, $fecEnabled, $coalescing);
    }

    /** @internal */
    public static function startWithFfi(
        FFI $tpFfi,
        string $bindAddr = '127.0.0.1:0',
        bool $fecEnabled = true,
        bool $coalescing = true,
    ): self {
        $handle = $tpFfi->wsp_tp_server_start(
            $bindAddr === '' ? null : $bindAddr,
            $fecEnabled ? 1 : 0,
            $coalescing ? 1 : 0,
        );
        if ($handle === null || FFI::isNull($handle)) {
            throw new WspException(WspClient::ERR_NETWORK, "wsp_tp_server_start failed for '{$bindAddr}'");
        }
        return new self($tpFfi, $handle);
    }

    public function localAddr(): string
    {
        if ($this->handle === null || FFI::isNull($this->handle)) {
            throw new WspException(WspClient::ERR_NULL_PTR, 'WspTpServer is already closed');
        }
        $cap = 128;
        while (true) {
            $buf = $this->ffi->new("uint8_t[{$cap}]");
            $rc = (int) $this->ffi->wsp_tp_server_local_addr($this->handle, $buf, $cap);
            if ($rc === WspClient::ERR_CAP_TOO_SMALL && $cap < 4096) {
                $cap *= 2;
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_tp_server_local_addr failed');
            }
            return $rc === 0 ? '' : FFI::string($buf, $rc);
        }
    }

    public function close(): void
    {
        if ($this->handle !== null && !FFI::isNull($this->handle)) {
            $h = $this->handle;
            $this->handle = null;
            $this->ffi->wsp_tp_server_close($h);
        }
    }
}

/**
 * Live greenfield `WSP-TP` UDP client (`X25519 + ML-KEM-768` 1-RTT handshake + Cauchy FEC + GDVC).
 * Wraps C-ABI exports 21..=24.
 */
final class WspTpClient
{
    private const MAX_BUFFER_BYTES = 4194304;

    private ?CData $handle;

    private function __construct(
        private FFI $ffi,
        CData $handle,
    ) {
        $this->handle = $handle;
    }

    public function __destruct()
    {
        $this->close();
    }

    public static function connect(
        string $addr,
        bool $fecEnabled = true,
        bool $coalescing = true,
        int $timeoutMs = 5000,
        ?string $libPath = null,
    ): self {
        $client = new WspClient($libPath);
        return $client->connectTpClient($addr, $fecEnabled, $coalescing, $timeoutMs);
    }

    /** @internal */
    public static function connectWithFfi(
        FFI $tpFfi,
        string $addr,
        bool $fecEnabled = true,
        bool $coalescing = true,
        int $timeoutMs = 5000,
    ): self {
        $handle = $tpFfi->wsp_tp_client_connect(
            $addr,
            $fecEnabled ? 1 : 0,
            $coalescing ? 1 : 0,
            $timeoutMs,
        );
        if ($handle === null || FFI::isNull($handle)) {
            throw new WspException(WspClient::ERR_NETWORK, "wsp_tp_client_connect failed for '{$addr}'");
        }
        return new self($tpFfi, $handle);
    }

    /** @return array<string, mixed> */
    public function diagnostics(): array
    {
        if ($this->handle === null || FFI::isNull($this->handle)) {
            throw new WspException(WspClient::ERR_NULL_PTR, 'WspTpClient is already closed');
        }
        $cap = 4096;
        while (true) {
            $buf = $this->ffi->new("uint8_t[{$cap}]");
            $rc = (int) $this->ffi->wsp_tp_client_diagnostics($this->handle, $buf, $cap);
            if ($rc === WspClient::ERR_CAP_TOO_SMALL && $cap < self::MAX_BUFFER_BYTES) {
                $cap = min($cap * 2, self::MAX_BUFFER_BYTES);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_tp_client_diagnostics failed');
            }
            $json = $rc === 0 ? '{}' : FFI::string($buf, $rc);
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            return $decoded;
        }
    }

    public function echo(string $msg): string
    {
        if ($this->handle === null || FFI::isNull($this->handle)) {
            throw new WspException(WspClient::ERR_NULL_PTR, 'WspTpClient is already closed');
        }
        $len = strlen($msg);
        if ($len === 0) {
            $inBuf = $this->ffi->new('uint8_t[1]');
        } else {
            $inBuf = $this->ffi->new("uint8_t[{$len}]");
            FFI::memcpy($inBuf, $msg, $len);
        }
        $cap = max($len + 64, 4096);
        while (true) {
            $buf = $this->ffi->new("uint8_t[{$cap}]");
            $rc = (int) $this->ffi->wsp_tp_client_echo($this->handle, $inBuf, $len, $buf, $cap);
            if ($rc === WspClient::ERR_CAP_TOO_SMALL && $cap < self::MAX_BUFFER_BYTES) {
                $cap = min($cap * 2, self::MAX_BUFFER_BYTES);
                continue;
            }
            if ($rc < 0) {
                throw new WspException($rc, 'wsp_tp_client_echo failed');
            }
            return $rc === 0 ? '' : FFI::string($buf, $rc);
        }
    }

    public function close(): void
    {
        if ($this->handle !== null && !FFI::isNull($this->handle)) {
            $h = $this->handle;
            $this->handle = null;
            $this->ffi->wsp_tp_client_close($h);
        }
    }
}
