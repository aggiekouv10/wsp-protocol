package io.wsp;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Zero-JNI Java 22+ Panama Foreign Function &amp; Memory (FFM) bindings for all 32
 * {@code wsp/1}, {@code WSP-TP}, and Hyper-Frontier ABI v1.3 native C-ABI exports
 * ({@code wsp.dll} / {@code libwsp.so} / {@code libwsp.dylib}).
 *
 * <p>Run the JVM with {@code --enable-native-access=ALL-UNNAMED} (or your module name)
 * and optionally set {@code -Dwsp.library.path=/path/to/wsp.dll} or {@code WSP_LIB_PATH}.</p>
 */
public final class WspNative {

    // ABI Version, Capability Bitflags & Error Codes
    public static final int ABI_VERSION = 0x0001_0003;
    public static final int ERR_NULL_PTR = -1;
    public static final int ERR_CAP_TOO_SMALL = -2;
    public static final int ERR_INVALID_INPUT = -3;
    public static final int ERR_AUTH_FAILED = -4;
    public static final int ERR_NETWORK = -5;

    public static final long CAP_CODEC = 1L << 0;
    public static final long CAP_PQ_TOKENS = 1L << 1;
    public static final long CAP_QUIC_CLIENT = 1L << 2;
    public static final long CAP_BATCH_DELTA = 1L << 3;
    public static final long CAP_WSP_TP = 1L << 4;
    public static final long CAP_HYPER_FRONTIER = 1L << 5;

    // Hyper-Frontier LzRansSuperCodec Modes
    public static final byte SUPERCODEC_RAW_BYPASS = 0;
    public static final byte SUPERCODEC_ORDER0_RANS = 1;
    public static final byte SUPERCODEC_DELTA_ZIGZAG_RANS = 2;
    public static final byte SUPERCODEC_LZ77_MULTI_RANS = 3;

    // Hyper-Frontier AI Scheduling Lanes
    public static final byte AI_LANE_CRITICAL_CONTROL = 0;
    public static final byte AI_LANE_TOKEN_STREAM = 1;
    public static final byte AI_LANE_AGENT_RPC = 2;
    public static final byte AI_LANE_BULK_TENSOR = 3;

    // Hyper-Frontier AI Token Finish Reasons (flags)
    public static final byte AI_FINISH_NONE = 0;
    public static final byte AI_FINISH_STOP = 1;
    public static final byte AI_FINISH_LENGTH = 2;
    public static final byte AI_FINISH_TOOL_CALL = 3;
    public static final byte AI_FINISH_CANCELLED = 4;
    public static final byte AI_FINISH_ERROR = 5;

    // Protocol Constants
    public static final byte WIRE_VERSION_V1 = 0x02;
    public static final int FRAME_MAC_TAG_LEN = 16;
    public static final int FRAME_MAC_KEY_LEN = 32;
    public static final int QUOTE_DELTA_MAX_LEN = 61;

    // Frame Header Flags
    public static final byte FLAG_HAS_EXTENSIONS = 0x01;
    public static final byte FLAG_BINARY_PAYLOAD = 0x02;
    public static final byte FLAG_COMPRESSED = 0x04;
    public static final byte FLAG_DELTA_RECORD = 0x08;
    public static final byte FLAG_INTERACTIVE_PRIORITY = 0x10;
    public static final byte FLAG_AUTHENTICATED_MAC = 0x20;

    // Message Types
    public static final byte MSG_AUTH = 0x01;
    public static final byte MSG_AUTH_OK = 0x02;
    public static final byte MSG_SUBSCRIBE = 0x03;
    public static final byte MSG_SNAPSHOT = 0x04;
    public static final byte MSG_PATCH = 0x05;
    public static final byte MSG_RESET = 0x06;
    public static final byte MSG_UNSUBSCRIBE = 0x07;
    public static final byte MSG_INVOKE = 0x08;
    public static final byte MSG_ACTION_STATUS = 0x09;
    public static final byte MSG_AI_CONTEXT_OP = 0x0A;
    public static final byte MSG_AI_INVOKE = 0x0B;
    public static final byte MSG_AI_EVENT = 0x0C;
    public static final byte MSG_AI_CANCEL = 0x0D;
    public static final byte MSG_CURSOR_ACK = 0x0E;
    public static final byte MSG_ERROR = 0x0F;
    public static final byte MSG_HEARTBEAT = 0x10;
    public static final byte MSG_FLOW_CREDIT = 0x11;
    public static final byte MSG_SESSION_RESUME = 0x12;
    public static final byte MSG_SNAPSHOT_CHUNK = 0x13;

    // Frame MAC Directions
    public static final byte DIR_CLIENT_TO_SERVER = 0x01;
    public static final byte DIR_SERVER_TO_CLIENT = 0x02;

    static final int DEFAULT_MAX_BUFFER_BYTES = 16 * 1024 * 1024;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final Arena LIBRARY_ARENA = Arena.ofAuto();
    private static final SymbolLookup LOOKUP = loadLibraryLookup();

    // Original 11 C-ABI exports (codec, deflate, HKDF/HMAC MAC, ML-DSA-65 self-check)
    private static final MethodHandle MH_ABI_VERSION = downcallRequired(
            "wsp_abi_version",
            FunctionDescriptor.of(ValueLayout.JAVA_INT)
    );
    private static final MethodHandle MH_ENCODE_FRAME_V1 = downcallRequired(
            "wsp_encode_frame_v1",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_DECODE_FRAME_V1 = downcallRequired(
            "wsp_decode_frame_v1",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_ENCODE_QUOTE_DELTA = downcallRequired(
            "wsp_encode_quote_delta",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS, ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_DECODE_QUOTE_DELTA = downcallRequired(
            "wsp_decode_quote_delta",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS
            )
    );
    private static final MethodHandle MH_DEFLATE_COMPRESS = downcallRequired(
            "wsp_deflate_compress",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS
            )
    );
    private static final MethodHandle MH_DEFLATE_DECOMPRESS = downcallRequired(
            "wsp_deflate_decompress",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_DERIVE_FRAME_MAC_KEY = downcallRequired(
            "wsp_derive_frame_mac_key",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS
            )
    );
    private static final MethodHandle MH_FRAME_MAC_TAG = downcallRequired(
            "wsp_frame_mac_tag",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS
            )
    );
    private static final MethodHandle MH_FRAME_MAC_VERIFY = downcallRequired(
            "wsp_frame_mac_verify",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS
            )
    );
    private static final MethodHandle MH_PQ_SELFCHECK = downcallRequired(
            "wsp_pq_selfcheck",
            FunctionDescriptor.of(ValueLayout.JAVA_INT)
    );

    // New 6 live Post-Quantum QUIC client C-ABI exports (resolved softly so codec-only DLLs still load)
    private static final MethodHandle MH_ABI_CAPABILITIES = downcallOptional(
            "wsp_abi_capabilities",
            FunctionDescriptor.of(ValueLayout.JAVA_LONG)
    );
    private static final MethodHandle MH_CLIENT_CONNECT_QUIC = downcallOptional(
            "wsp_client_connect_quic",
            FunctionDescriptor.of(
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT
            )
    );
    private static final MethodHandle MH_CLIENT_TLS_INFO = downcallOptional(
            "wsp_client_tls_info",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_CLIENT_INVOKE_ACTION = downcallOptional(
            "wsp_client_invoke_action",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_CLIENT_SNAPSHOT_QUOTES = downcallOptional(
            "wsp_client_snapshot_quotes",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_CLIENT_CLOSE = downcallOptional(
            "wsp_client_close",
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS)
    );

    // New 7 live greenfield WSP-TP UDP transport C-ABI exports (resolved softly for backwards compatibility)
    private static final MethodHandle MH_TP_SERVER_START = downcallOptional(
            "wsp_tp_server_start",
            FunctionDescriptor.of(
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_BYTE
            )
    );
    private static final MethodHandle MH_TP_SERVER_LOCAL_ADDR = downcallOptional(
            "wsp_tp_server_local_addr",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_TP_SERVER_CLOSE = downcallOptional(
            "wsp_tp_server_close",
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS)
    );
    private static final MethodHandle MH_TP_CLIENT_CONNECT = downcallOptional(
            "wsp_tp_client_connect",
            FunctionDescriptor.of(
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_INT
            )
    );
    private static final MethodHandle MH_TP_CLIENT_DIAGNOSTICS = downcallOptional(
            "wsp_tp_client_diagnostics",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_TP_CLIENT_ECHO = downcallOptional(
            "wsp_tp_client_echo",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_TP_CLIENT_CLOSE = downcallOptional(
            "wsp_tp_client_close",
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS)
    );

    // Hyper-Frontier ABI v1.3 exports (25..=32)
    private static final MethodHandle MH_SUPERCODEC_ENCODE = downcallOptional(
            "wsp_supercodec_encode",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS
            )
    );
    private static final MethodHandle MH_SUPERCODEC_DECODE = downcallOptional(
            "wsp_supercodec_decode",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_PRIVACY_QUANTIZE_LEN = downcallOptional(
            "wsp_privacy_quantize_len",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT
            )
    );
    private static final MethodHandle MH_PRIVACY_PAD_FRAME = downcallOptional(
            "wsp_privacy_pad_frame",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_PRIVACY_UNPAD_FRAME = downcallOptional(
            "wsp_privacy_unpad_frame",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_AI_ENCODE_TOKEN = downcallOptional(
            "wsp_ai_encode_token",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_BYTE,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_AI_DECODE_TOKEN = downcallOptional(
            "wsp_ai_decode_token",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );
    private static final MethodHandle MH_PQ_RATCHET_SELF_TEST = downcallOptional(
            "wsp_pq_ratchet_self_test",
            FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG
            )
    );

    private WspNative() {}

    /** Exception raised for negative WSP C-ABI return codes or connection failures. */
    public static final class WspException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final int errorCode;

        public WspException(int errorCode, String message) {
            super(message);
            this.errorCode = errorCode;
        }

        public int errorCode() {
            return errorCode;
        }

        static WspException fromRc(int rc, String fnName) {
            return switch (rc) {
                case ERR_NULL_PTR -> new WspException(rc, fnName + " failed: null pointer (-1)");
                case ERR_CAP_TOO_SMALL -> new WspException(rc, fnName + " failed: buffer capacity too small (-2)");
                case ERR_INVALID_INPUT -> new WspException(rc, fnName + " failed: invalid input (-3)");
                case ERR_AUTH_FAILED -> new WspException(rc, fnName + " failed: auth/MAC verification failed (-4)");
                case ERR_NETWORK -> new WspException(rc, fnName + " failed: QUIC network/transport error (-5)");
                default -> new WspException(rc, fnName + " failed with native rc=" + rc);
            };
        }
    }

    /** Decoded {@code wsp/1} binary frame. */
    public record DecodedFrame(byte msgType, byte flags, long streamOpId, long epochSeq, byte[] payload) {
        public DecodedFrame {
            payload = payload == null ? new byte[0] : payload.clone();
        }

        @Override
        public byte[] payload() {
            return payload.clone();
        }
    }

    /** Spread-coupled quote state for delta encoding and decoding. */
    public record Quote(long bid, long ask, long last, long vol, long ts, long seq) {}

    /** Output of {@link #deflateCompress(byte, byte[])}. */
    public record DeflateResult(byte[] bytes, boolean compressed) {
        public DeflateResult {
            bytes = bytes == null ? new byte[0] : bytes.clone();
        }

        @Override
        public byte[] bytes() {
            return bytes.clone();
        }
    }

    /** Output of {@link #supercodecEncode(byte[])} carrying MDL-optimal mode and wire bytes. */
    public record SuperCodecResult(byte mode, byte[] wire) {
        public SuperCodecResult {
            wire = wire == null ? new byte[0] : wire.clone();
        }

        @Override
        public byte[] wire() {
            return wire.clone();
        }
    }

    /** Decoded Hyper-Frontier compact binary {@code AiTokenFrame}. */
    public record AiTokenFrame(
            int streamId,
            int tokenSeq,
            int tokenId,
            byte lane,
            byte flags,
            String text
    ) {}

    // -------------------------------------------------------------------------
    // Original 11 Codec / Crypto C-ABI Wrappers
    // -------------------------------------------------------------------------

    public static int abiVersion() {
        try {
            return (int) MH_ABI_VERSION.invokeExact();
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static byte[] encodeFrameV1(byte msgType, byte flags, long streamOpId, long epochSeq, byte[] payload) {
        Objects.requireNonNull(payload, "payload");
        int cap = Math.max(payload.length + 48, 64);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, payload);
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) MH_ENCODE_FRAME_V1.invokeExact(
                        msgType, flags, streamOpId, epochSeq,
                        inSeg, (long) payload.length,
                        outSeg, (long) cap
                );
                if (rc >= 0) {
                    return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_encode_frame_v1");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static DecodedFrame decodeFrameV1(byte[] frameBytes) {
        Objects.requireNonNull(frameBytes, "frameBytes");
        int cap = Math.max(frameBytes.length, 64);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, frameBytes);
                MemorySegment outType = arena.allocate(ValueLayout.JAVA_BYTE);
                MemorySegment outFlags = arena.allocate(ValueLayout.JAVA_BYTE);
                MemorySegment outOpId = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment outEpochSeq = arena.allocate(ValueLayout.JAVA_LONG);
                MemorySegment outPayload = arena.allocate(cap);

                int rc = (int) MH_DECODE_FRAME_V1.invokeExact(
                        inSeg, (long) frameBytes.length,
                        outType, outFlags, outOpId, outEpochSeq,
                        outPayload, (long) cap
                );
                if (rc >= 0) {
                    byte[] payload = outPayload.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
                    return new DecodedFrame(
                            outType.get(ValueLayout.JAVA_BYTE, 0),
                            outFlags.get(ValueLayout.JAVA_BYTE, 0),
                            outOpId.get(ValueLayout.JAVA_LONG, 0),
                            outEpochSeq.get(ValueLayout.JAVA_LONG, 0),
                            payload
                    );
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_decode_frame_v1");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static byte[] encodeQuoteDelta(Quote prev, Quote curr) {
        Objects.requireNonNull(prev, "prev");
        Objects.requireNonNull(curr, "curr");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outSeg = arena.allocate(QUOTE_DELTA_MAX_LEN);
            int rc = (int) MH_ENCODE_QUOTE_DELTA.invokeExact(
                    prev.bid(), prev.ask(), prev.last(), prev.vol(), prev.ts(), prev.seq(),
                    curr.bid(), curr.ask(), curr.last(), curr.vol(), curr.ts(), curr.seq(),
                    outSeg, (long) QUOTE_DELTA_MAX_LEN
            );
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_encode_quote_delta");
            }
            return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static Quote decodeQuoteDelta(byte[] deltaBytes, Quote prev) {
        Objects.requireNonNull(deltaBytes, "deltaBytes");
        Objects.requireNonNull(prev, "prev");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = copyBytesOrSentinel(arena, deltaBytes);
            MemorySegment outBid = arena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment outAsk = arena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment outLast = arena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment outVol = arena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment outTs = arena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment outSeq = arena.allocate(ValueLayout.JAVA_LONG);

            int rc = (int) MH_DECODE_QUOTE_DELTA.invokeExact(
                    inSeg, (long) deltaBytes.length,
                    prev.bid(), prev.ask(), prev.last(), prev.vol(), prev.ts(), prev.seq(),
                    outBid, outAsk, outLast, outVol, outTs, outSeq
            );
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_decode_quote_delta");
            }
            return new Quote(
                    outBid.get(ValueLayout.JAVA_LONG, 0),
                    outAsk.get(ValueLayout.JAVA_LONG, 0),
                    outLast.get(ValueLayout.JAVA_LONG, 0),
                    outVol.get(ValueLayout.JAVA_LONG, 0),
                    outTs.get(ValueLayout.JAVA_LONG, 0),
                    outSeq.get(ValueLayout.JAVA_LONG, 0)
            );
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static DeflateResult deflateCompress(byte msgType, byte[] input) {
        Objects.requireNonNull(input, "input");
        int cap = Math.max(input.length + 64, 256);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, input);
                MemorySegment outSeg = arena.allocate(cap);
                MemorySegment compFlag = arena.allocate(ValueLayout.JAVA_BYTE);
                int rc = (int) MH_DEFLATE_COMPRESS.invokeExact(
                        msgType, inSeg, (long) input.length, outSeg, (long) cap, compFlag
                );
                if (rc >= 0) {
                    return new DeflateResult(
                            outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE),
                            compFlag.get(ValueLayout.JAVA_BYTE, 0) != 0
                    );
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_deflate_compress");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static byte[] deflateDecompress(byte[] input) {
        return deflateDecompress(input, DEFAULT_MAX_BUFFER_BYTES);
    }

    public static byte[] deflateDecompress(byte[] input, int maxOutputCap) {
        Objects.requireNonNull(input, "input");
        int cap = Math.min(Math.max(input.length * 4, 256), maxOutputCap);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, input);
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) MH_DEFLATE_DECOMPRESS.invokeExact(
                        inSeg, (long) input.length, outSeg, (long) cap
                );
                if (rc >= 0) {
                    return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < maxOutputCap) {
                    cap = growCap(cap, maxOutputCap);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_deflate_decompress");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static byte[] deriveFrameMacKey(byte[] ikm, byte[] sessionId, long authEpoch) {
        Objects.requireNonNull(ikm, "ikm");
        Objects.requireNonNull(sessionId, "sessionId");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment ikmSeg = copyBytesOrSentinel(arena, ikm);
            MemorySegment sidSeg = copyBytesOrSentinel(arena, sessionId);
            MemorySegment outKey = arena.allocate(FRAME_MAC_KEY_LEN);
            int rc = (int) MH_DERIVE_FRAME_MAC_KEY.invokeExact(
                    ikmSeg, (long) ikm.length,
                    sidSeg, (long) sessionId.length,
                    authEpoch,
                    outKey
            );
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_derive_frame_mac_key");
            }
            return outKey.asSlice(0, FRAME_MAC_KEY_LEN).toArray(ValueLayout.JAVA_BYTE);
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static byte[] frameMacTag(
            byte[] key32,
            byte[] sessionId,
            long authEpoch,
            byte direction,
            byte[] headerAndPayload
    ) {
        Objects.requireNonNull(key32, "key32");
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(headerAndPayload, "headerAndPayload");
        if (key32.length != FRAME_MAC_KEY_LEN) {
            throw new IllegalArgumentException("key32 must be exactly " + FRAME_MAC_KEY_LEN + " bytes");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment keySeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, key32);
            MemorySegment sidSeg = copyBytesOrSentinel(arena, sessionId);
            MemorySegment dataSeg = copyBytesOrSentinel(arena, headerAndPayload);
            MemorySegment outTag = arena.allocate(FRAME_MAC_TAG_LEN);
            int rc = (int) MH_FRAME_MAC_TAG.invokeExact(
                    keySeg,
                    sidSeg, (long) sessionId.length,
                    authEpoch,
                    direction,
                    dataSeg, (long) headerAndPayload.length,
                    outTag
            );
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_frame_mac_tag");
            }
            return outTag.asSlice(0, FRAME_MAC_TAG_LEN).toArray(ValueLayout.JAVA_BYTE);
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static boolean frameMacVerify(
            byte[] key32,
            byte[] sessionId,
            long authEpoch,
            byte direction,
            byte[] headerAndPayload,
            byte[] tag16
    ) {
        Objects.requireNonNull(key32, "key32");
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(headerAndPayload, "headerAndPayload");
        Objects.requireNonNull(tag16, "tag16");
        if (key32.length != FRAME_MAC_KEY_LEN) {
            throw new IllegalArgumentException("key32 must be exactly " + FRAME_MAC_KEY_LEN + " bytes");
        }
        if (tag16.length != FRAME_MAC_TAG_LEN) {
            throw new IllegalArgumentException("tag16 must be exactly " + FRAME_MAC_TAG_LEN + " bytes");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment keySeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, key32);
            MemorySegment sidSeg = copyBytesOrSentinel(arena, sessionId);
            MemorySegment dataSeg = copyBytesOrSentinel(arena, headerAndPayload);
            MemorySegment tagSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, tag16);
            int rc = (int) MH_FRAME_MAC_VERIFY.invokeExact(
                    keySeg,
                    sidSeg, (long) sessionId.length,
                    authEpoch,
                    direction,
                    dataSeg, (long) headerAndPayload.length,
                    tagSeg
            );
            if (rc == 1) {
                return true;
            }
            if (rc == ERR_AUTH_FAILED) {
                return false;
            }
            throw WspException.fromRc(rc, "wsp_frame_mac_verify");
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static boolean pqSelfcheck() {
        try {
            int rc = (int) MH_PQ_SELFCHECK.invokeExact();
            if (rc == 1) {
                return true;
            }
            if (rc == ERR_AUTH_FAILED) {
                return false;
            }
            throw WspException.fromRc(rc, "wsp_pq_selfcheck");
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    // -------------------------------------------------------------------------
    // New 6 Live Post-Quantum QUIC Client C-ABI Wrappers
    // -------------------------------------------------------------------------

    public static long abiCapabilities() {
        MethodHandle mh = requireOptional(MH_ABI_CAPABILITIES, "wsp_abi_capabilities");
        try {
            return (long) mh.invokeExact();
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    static MemorySegment clientConnectQuic(String addrUtf8, String tokenUtf8, byte[] caDerOrPem, int timeoutMs) {
        Objects.requireNonNull(addrUtf8, "addrUtf8");
        Objects.requireNonNull(tokenUtf8, "tokenUtf8");
        MethodHandle mh = requireOptional(MH_CLIENT_CONNECT_QUIC, "wsp_client_connect_quic");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment addrSeg = arena.allocateFrom(addrUtf8, StandardCharsets.UTF_8);
            MemorySegment tokenSeg = arena.allocateFrom(tokenUtf8, StandardCharsets.UTF_8);
            MemorySegment caSeg = (caDerOrPem == null || caDerOrPem.length == 0)
                    ? MemorySegment.NULL
                    : arena.allocateFrom(ValueLayout.JAVA_BYTE, caDerOrPem);
            long caLen = (caDerOrPem == null) ? 0L : (long) caDerOrPem.length;
            return (MemorySegment) mh.invokeExact(addrSeg, tokenSeg, caSeg, caLen, timeoutMs);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    static String clientTlsInfo(MemorySegment client) {
        MethodHandle mh = requireOptional(MH_CLIENT_TLS_INFO, "wsp_client_tls_info");
        int cap = 1024;
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(client, outSeg, (long) cap);
                if (rc >= 0) {
                    return new String(outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_client_tls_info");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    static String clientInvokeAction(MemorySegment client, String opIdUtf8, String actionUtf8, String payloadJsonUtf8) {
        Objects.requireNonNull(opIdUtf8, "opIdUtf8");
        Objects.requireNonNull(actionUtf8, "actionUtf8");
        Objects.requireNonNull(payloadJsonUtf8, "payloadJsonUtf8");
        MethodHandle mh = requireOptional(MH_CLIENT_INVOKE_ACTION, "wsp_client_invoke_action");
        int cap = 4096;
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment opSeg = arena.allocateFrom(opIdUtf8, StandardCharsets.UTF_8);
                MemorySegment actSeg = arena.allocateFrom(actionUtf8, StandardCharsets.UTF_8);
                MemorySegment paySeg = arena.allocateFrom(payloadJsonUtf8, StandardCharsets.UTF_8);
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(client, opSeg, actSeg, paySeg, outSeg, (long) cap);
                if (rc >= 0) {
                    return new String(outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_client_invoke_action");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    static String clientSnapshotQuotes(MemorySegment client) {
        MethodHandle mh = requireOptional(MH_CLIENT_SNAPSHOT_QUOTES, "wsp_client_snapshot_quotes");
        int cap = 8192;
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(client, outSeg, (long) cap);
                if (rc >= 0) {
                    return new String(outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_client_snapshot_quotes");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    static void clientClose(MemorySegment client) {
        if (client == null || MemorySegment.NULL.equals(client)) {
            return;
        }
        MethodHandle mh = requireOptional(MH_CLIENT_CLOSE, "wsp_client_close");
        try {
            mh.invokeExact(client);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    // -------------------------------------------------------------------------
    // New 7 Live Greenfield WSP-TP UDP Transport C-ABI Wrappers
    // -------------------------------------------------------------------------

    public static MemorySegment tpServerStart(String bindAddrUtf8, boolean fecEnabled, boolean coalescing) {
        MethodHandle mh = requireOptional(MH_TP_SERVER_START, "wsp_tp_server_start");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment addrSeg = (bindAddrUtf8 == null || bindAddrUtf8.isEmpty())
                    ? MemorySegment.NULL
                    : arena.allocateFrom(bindAddrUtf8, StandardCharsets.UTF_8);
            byte fecByte = fecEnabled ? (byte) 1 : (byte) 0;
            byte coalByte = coalescing ? (byte) 1 : (byte) 0;
            return (MemorySegment) mh.invokeExact(addrSeg, fecByte, coalByte);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static String tpServerLocalAddr(MemorySegment server) {
        Objects.requireNonNull(server, "server");
        MethodHandle mh = requireOptional(MH_TP_SERVER_LOCAL_ADDR, "wsp_tp_server_local_addr");
        int cap = 128;
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(server, outSeg, (long) cap);
                if (rc >= 0) {
                    return new String(outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_tp_server_local_addr");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static void tpServerClose(MemorySegment server) {
        if (server == null || MemorySegment.NULL.equals(server)) {
            return;
        }
        MethodHandle mh = requireOptional(MH_TP_SERVER_CLOSE, "wsp_tp_server_close");
        try {
            mh.invokeExact(server);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static MemorySegment tpClientConnect(String addrUtf8, boolean fecEnabled, boolean coalescing, int timeoutMs) {
        Objects.requireNonNull(addrUtf8, "addrUtf8");
        MethodHandle mh = requireOptional(MH_TP_CLIENT_CONNECT, "wsp_tp_client_connect");
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment addrSeg = arena.allocateFrom(addrUtf8, StandardCharsets.UTF_8);
            byte fecByte = fecEnabled ? (byte) 1 : (byte) 0;
            byte coalByte = coalescing ? (byte) 1 : (byte) 0;
            return (MemorySegment) mh.invokeExact(addrSeg, fecByte, coalByte, timeoutMs);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static String tpClientDiagnostics(MemorySegment client) {
        Objects.requireNonNull(client, "client");
        MethodHandle mh = requireOptional(MH_TP_CLIENT_DIAGNOSTICS, "wsp_tp_client_diagnostics");
        int cap = 4096;
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(client, outSeg, (long) cap);
                if (rc >= 0) {
                    return new String(outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_tp_client_diagnostics");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static byte[] tpClientEcho(MemorySegment client, byte[] msg) {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(msg, "msg");
        MethodHandle mh = requireOptional(MH_TP_CLIENT_ECHO, "wsp_tp_client_echo");
        int cap = Math.max(msg.length + 64, 4096);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, msg);
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(client, inSeg, (long) msg.length, outSeg, (long) cap);
                if (rc >= 0) {
                    return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_tp_client_echo");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static void tpClientClose(MemorySegment client) {
        if (client == null || MemorySegment.NULL.equals(client)) {
            return;
        }
        MethodHandle mh = requireOptional(MH_TP_CLIENT_CLOSE, "wsp_tp_client_close");
        try {
            mh.invokeExact(client);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    // -------------------------------------------------------------------------
    // Hyper-Frontier ABI v1.3 Wrappers (Exports 25..=32 + Zero-Copy MemorySegment)
    // -------------------------------------------------------------------------

    /**
     * Zero-copy Panama FFM {@code wsp_supercodec_encode} directly operating on off-heap
     * {@link MemorySegment} buffers (zero allocations, zero copies).
     */
    public static int supercodecEncodeInto(
            MemorySegment inSeg,
            long inLen,
            MemorySegment outSeg,
            long outCap,
            MemorySegment outModeSeg
    ) {
        MethodHandle mh = requireOptional(MH_SUPERCODEC_ENCODE, "wsp_supercodec_encode");
        MemorySegment modeSeg = outModeSeg == null ? MemorySegment.NULL : outModeSeg;
        try {
            int rc = (int) mh.invokeExact(inSeg, inLen, outSeg, outCap, modeSeg);
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_supercodec_encode");
            }
            return rc;
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static SuperCodecResult supercodecEncode(byte[] input) {
        Objects.requireNonNull(input, "input");
        MethodHandle mh = requireOptional(MH_SUPERCODEC_ENCODE, "wsp_supercodec_encode");
        int cap = Math.max(input.length + 64, 256);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, input);
                MemorySegment outSeg = arena.allocate(cap);
                MemorySegment modeSeg = arena.allocate(ValueLayout.JAVA_BYTE);
                int rc = (int) mh.invokeExact(inSeg, (long) input.length, outSeg, (long) cap, modeSeg);
                if (rc >= 0) {
                    return new SuperCodecResult(
                            modeSeg.get(ValueLayout.JAVA_BYTE, 0),
                            outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE)
                    );
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < DEFAULT_MAX_BUFFER_BYTES) {
                    cap = growCap(cap, DEFAULT_MAX_BUFFER_BYTES);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_supercodec_encode");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    /** Zero-copy Panama FFM {@code wsp_supercodec_decode} into caller-owned {@link MemorySegment}. */
    public static int supercodecDecodeInto(
            MemorySegment wireSeg,
            long wireLen,
            long maxOutLen,
            MemorySegment outSeg,
            long outCap
    ) {
        MethodHandle mh = requireOptional(MH_SUPERCODEC_DECODE, "wsp_supercodec_decode");
        try {
            int rc = (int) mh.invokeExact(wireSeg, wireLen, maxOutLen, outSeg, outCap);
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_supercodec_decode");
            }
            return rc;
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static byte[] supercodecDecode(byte[] wire, int maxOutLen) {
        Objects.requireNonNull(wire, "wire");
        if (maxOutLen < 0) {
            throw new IllegalArgumentException("maxOutLen must be non-negative");
        }
        MethodHandle mh = requireOptional(MH_SUPERCODEC_DECODE, "wsp_supercodec_decode");
        int cap = Math.min(Math.max(wire.length * 4, 256), Math.max(maxOutLen, 1));
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inSeg = copyBytesOrSentinel(arena, wire);
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(inSeg, (long) wire.length, (long) maxOutLen, outSeg, (long) cap);
                if (rc >= 0) {
                    return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < maxOutLen) {
                    cap = growCap(cap, maxOutLen);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_supercodec_decode");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static long privacyQuantizeLen(long rawLen, int kMinShift, int sigBits) {
        MethodHandle mh = requireOptional(MH_PRIVACY_QUANTIZE_LEN, "wsp_privacy_quantize_len");
        try {
            return (long) mh.invokeExact(rawLen, kMinShift, sigBits);
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    /** Zero-copy Panama FFM {@code wsp_privacy_pad_frame} into caller-owned {@link MemorySegment}. */
    public static int privacyPadFrameInto(
            MemorySegment payloadSeg,
            long payloadLen,
            int kMinShift,
            int sigBits,
            MemorySegment outSeg,
            long outCap
    ) {
        MethodHandle mh = requireOptional(MH_PRIVACY_PAD_FRAME, "wsp_privacy_pad_frame");
        try {
            int rc = (int) mh.invokeExact(payloadSeg, payloadLen, kMinShift, sigBits, outSeg, outCap);
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_privacy_pad_frame");
            }
            return rc;
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static byte[] privacyPadFrame(byte[] payload, int kMinShift, int sigBits) {
        Objects.requireNonNull(payload, "payload");
        long targetLen = privacyQuantizeLen((long) payload.length + 2L, kMinShift, sigBits);
        int cap = (int) Math.max(targetLen, 16L);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = copyBytesOrSentinel(arena, payload);
            MemorySegment outSeg = arena.allocate(cap);
            int rc = privacyPadFrameInto(inSeg, payload.length, kMinShift, sigBits, outSeg, cap);
            return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /** Zero-copy Panama FFM {@code wsp_privacy_unpad_frame} into caller-owned {@link MemorySegment}. */
    public static int privacyUnpadFrameInto(
            MemorySegment frameSeg,
            long frameLen,
            MemorySegment outSeg,
            long outCap
    ) {
        MethodHandle mh = requireOptional(MH_PRIVACY_UNPAD_FRAME, "wsp_privacy_unpad_frame");
        try {
            int rc = (int) mh.invokeExact(frameSeg, frameLen, outSeg, outCap);
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_privacy_unpad_frame");
            }
            return rc;
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static byte[] privacyUnpadFrame(byte[] frame) {
        Objects.requireNonNull(frame, "frame");
        int cap = Math.max(frame.length, 1);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment inSeg = copyBytesOrSentinel(arena, frame);
            MemorySegment outSeg = arena.allocate(cap);
            int rc = privacyUnpadFrameInto(inSeg, frame.length, outSeg, cap);
            return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /** Zero-copy Panama FFM {@code wsp_ai_encode_token} directly between {@link MemorySegment} buffers. */
    public static int aiEncodeTokenInto(
            int streamId,
            int tokenSeq,
            int tokenId,
            byte lane,
            byte flags,
            MemorySegment textSeg,
            long textLen,
            MemorySegment outSeg,
            long outCap
    ) {
        MethodHandle mh = requireOptional(MH_AI_ENCODE_TOKEN, "wsp_ai_encode_token");
        try {
            int rc = (int) mh.invokeExact(
                    streamId, tokenSeq, tokenId, lane, flags, textSeg, textLen, outSeg, outCap
            );
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_ai_encode_token");
            }
            return rc;
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static byte[] aiEncodeToken(
            int streamId,
            int tokenSeq,
            int tokenId,
            byte lane,
            byte flags,
            String text
    ) {
        Objects.requireNonNull(text, "text");
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        int cap = utf8.length + 32;
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment textSeg = copyBytesOrSentinel(arena, utf8);
            MemorySegment outSeg = arena.allocate(cap);
            int rc = aiEncodeTokenInto(
                    streamId, tokenSeq, tokenId, lane, flags,
                    textSeg, utf8.length, outSeg, cap
            );
            return outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /** Zero-copy Panama FFM {@code wsp_ai_decode_token} directly between {@link MemorySegment} buffers. */
    public static int aiDecodeTokenInto(
            MemorySegment wireSeg,
            long wireLen,
            MemorySegment outStreamId,
            MemorySegment outTokenSeq,
            MemorySegment outTokenId,
            MemorySegment outLane,
            MemorySegment outFlags,
            MemorySegment outText,
            long outTextCap
    ) {
        MethodHandle mh = requireOptional(MH_AI_DECODE_TOKEN, "wsp_ai_decode_token");
        MemorySegment sidSeg = outStreamId == null ? MemorySegment.NULL : outStreamId;
        MemorySegment seqSeg = outTokenSeq == null ? MemorySegment.NULL : outTokenSeq;
        MemorySegment tidSeg = outTokenId == null ? MemorySegment.NULL : outTokenId;
        MemorySegment laneSeg = outLane == null ? MemorySegment.NULL : outLane;
        MemorySegment flagsSeg = outFlags == null ? MemorySegment.NULL : outFlags;
        try {
            int rc = (int) mh.invokeExact(
                    wireSeg, wireLen,
                    sidSeg, seqSeg, tidSeg, laneSeg, flagsSeg,
                    outText, outTextCap
            );
            if (rc < 0) {
                throw WspException.fromRc(rc, "wsp_ai_decode_token");
            }
            return rc;
        } catch (WspException e) {
            throw e;
        } catch (Throwable t) {
            throw propagate(t);
        }
    }

    public static AiTokenFrame aiDecodeToken(byte[] wire) {
        Objects.requireNonNull(wire, "wire");
        int cap = Math.max(wire.length, 64);
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment wireSeg = copyBytesOrSentinel(arena, wire);
                MemorySegment outStreamId = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment outTokenSeq = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment outTokenId = arena.allocate(ValueLayout.JAVA_INT);
                MemorySegment outLane = arena.allocate(ValueLayout.JAVA_BYTE);
                MemorySegment outFlags = arena.allocate(ValueLayout.JAVA_BYTE);
                MemorySegment outText = arena.allocate(cap);
                MethodHandle mh = requireOptional(MH_AI_DECODE_TOKEN, "wsp_ai_decode_token");
                int rc = (int) mh.invokeExact(
                        wireSeg, (long) wire.length,
                        outStreamId, outTokenSeq, outTokenId, outLane, outFlags,
                        outText, (long) cap
                );
                if (rc >= 0) {
                    String text = new String(
                            outText.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE),
                            StandardCharsets.UTF_8
                    );
                    return new AiTokenFrame(
                            outStreamId.get(ValueLayout.JAVA_INT, 0),
                            outTokenSeq.get(ValueLayout.JAVA_INT, 0),
                            outTokenId.get(ValueLayout.JAVA_INT, 0),
                            outLane.get(ValueLayout.JAVA_BYTE, 0),
                            outFlags.get(ValueLayout.JAVA_BYTE, 0),
                            text
                    );
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < 65536 + 64) {
                    cap = 65536 + 64;
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_ai_decode_token");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    public static String pqRatchetSelfTestJson() {
        MethodHandle mh = requireOptional(MH_PQ_RATCHET_SELF_TEST, "wsp_pq_ratchet_self_test");
        int cap = 2048;
        while (true) {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment outSeg = arena.allocate(cap);
                int rc = (int) mh.invokeExact(outSeg, (long) cap);
                if (rc >= 0) {
                    return new String(outSeg.asSlice(0, rc).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
                }
                if (rc == ERR_CAP_TOO_SMALL && cap < 65536) {
                    cap = growCap(cap, 65536);
                    continue;
                }
                throw WspException.fromRc(rc, "wsp_pq_ratchet_self_test");
            } catch (WspException e) {
                throw e;
            } catch (Throwable t) {
                throw propagate(t);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    private static SymbolLookup loadLibraryLookup() {
        String propPath = System.getProperty("wsp.library.path");
        if (propPath != null && !propPath.isBlank()) {
            return SymbolLookup.libraryLookup(Path.of(propPath).toAbsolutePath(), LIBRARY_ARENA);
        }
        String envPath = System.getenv("WSP_LIB_PATH");
        if (envPath != null && !envPath.isBlank()) {
            return SymbolLookup.libraryLookup(Path.of(envPath).toAbsolutePath(), LIBRARY_ARENA);
        }

        String libFile = platformLibraryFilename();
        List<Path> candidates = Arrays.asList(
                Path.of(libFile),
                Path.of("target", "release", libFile),
                Path.of("target", "debug", libFile),
                Path.of("..", "..", "target", "release", libFile),
                Path.of("..", "..", "target", "debug", libFile)
        );
        for (Path candidate : candidates) {
            if (Files.isRegularFile(candidate)) {
                return SymbolLookup.libraryLookup(candidate.toAbsolutePath(), LIBRARY_ARENA);
            }
        }
        return SymbolLookup.libraryLookup(libFile, LIBRARY_ARENA);
    }

    private static String platformLibraryFilename() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return "wsp.dll";
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return "libwsp.dylib";
        }
        return "libwsp.so";
    }

    private static MethodHandle downcallRequired(String symbolName, FunctionDescriptor descriptor) {
        MemorySegment symbol = LOOKUP.find(symbolName).orElseThrow(
                () -> new UnsatisfiedLinkError("Missing required WSP native symbol: " + symbolName)
        );
        return LINKER.downcallHandle(symbol, descriptor);
    }

    private static MethodHandle downcallOptional(String symbolName, FunctionDescriptor descriptor) {
        Optional<MemorySegment> symbol = LOOKUP.find(symbolName);
        return symbol.map(seg -> LINKER.downcallHandle(seg, descriptor)).orElse(null);
    }

    private static MethodHandle requireOptional(MethodHandle mh, String symbolName) {
        if (mh == null) {
            throw new UnsatisfiedLinkError(
                    "Native WSP library does not export `" + symbolName
                            + "`. Rebuild libwsp with full FFI support."
            );
        }
        return mh;
    }

    private static MemorySegment copyBytesOrSentinel(Arena arena, byte[] data) {
        if (data.length == 0) {
            return arena.allocate(1);
        }
        return arena.allocateFrom(ValueLayout.JAVA_BYTE, data);
    }

    private static int growCap(int current, int max) {
        return current > max / 2 ? max : current * 2;
    }

    private static RuntimeException propagate(Throwable t) {
        if (t instanceof RuntimeException re) {
            return re;
        }
        if (t instanceof Error err) {
            return new RuntimeException(err);
        }
        return new RuntimeException("Unexpected native FFM invocation failure", t);
    }
}
