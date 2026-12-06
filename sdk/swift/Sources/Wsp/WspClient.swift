import CWsp
import Foundation

/// Universal C-ABI v1.3 version constant (`0x0001_0003`, 32 exports, `caps = 0x3F`).
public let wspAbiVersion: UInt32 = 0x0001_0003

/// Typed error surface mapping negative `wsp/1` C-ABI return codes and lifecycle errors.
public enum WspError: Error, Equatable, CustomStringConvertible, Sendable {
    case nullPointer(context: String)
    case capacityTooSmall(context: String)
    case invalidInput(context: String)
    case authFailed(context: String)
    case network(context: String)
    case connectFailed(address: String)
    case clientClosed
    case tpServerStartFailed(bindAddress: String)
    case tpConnectFailed(address: String)
    case tpServerClosed
    case tpClientClosed
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidTagLength(expected: Int, actual: Int)
    case utf8DecodingFailed(context: String)
    case unknown(code: Int32, context: String)

    public var description: String {
        switch self {
        case .nullPointer(let ctx): return "\(ctx): null pointer (-1)"
        case .capacityTooSmall(let ctx): return "\(ctx): output buffer capacity too small (-2)"
        case .invalidInput(let ctx): return "\(ctx): invalid input or protocol error (-3)"
        case .authFailed(let ctx): return "\(ctx): authentication/MAC verification failed (-4)"
        case .network(let ctx): return "\(ctx): QUIC/WSP-TP network/transport error (-5)"
        case .connectFailed(let addr): return "wsp_client_connect_quic failed for address: \(addr)"
        case .clientClosed: return "WspQuicClient handle is already closed"
        case .tpServerStartFailed(let addr): return "wsp_tp_server_start failed for bind address: \(addr)"
        case .tpConnectFailed(let addr): return "wsp_tp_client_connect failed for address: \(addr)"
        case .tpServerClosed: return "WspTpServer handle is already closed"
        case .tpClientClosed: return "WspTpClient handle is already closed"
        case .invalidKeyLength(let e, let a): return "Invalid frame MAC key length: expected \(e), got \(a)"
        case .invalidTagLength(let e, let a): return "Invalid frame MAC tag length: expected \(e), got \(a)"
        case .utf8DecodingFailed(let ctx): return "\(ctx): native response was not valid UTF-8"
        case .unknown(let code, let ctx): return "\(ctx): native error (\(code))"
        }
    }

    static func from(rc: Int32, context: String) -> WspError {
        switch rc {
        case Int32(WSP_ERR_NULL_PTR): return .nullPointer(context: context)
        case Int32(WSP_ERR_CAP_TOO_SMALL): return .capacityTooSmall(context: context)
        case Int32(WSP_ERR_INVALID_INPUT): return .invalidInput(context: context)
        case Int32(WSP_ERR_AUTH_FAILED): return .authFailed(context: context)
        case Int32(WSP_ERR_NETWORK): return .network(context: context)
        default: return .unknown(code: rc, context: context)
        }
    }
}

/// `wsp/1` wire message types.
public enum WspMsgType: UInt8, Equatable, Hashable, Sendable {
    case auth = 0x01
    case authOk = 0x02
    case subscribe = 0x03
    case snapshot = 0x04
    case patch = 0x05
    case reset = 0x06
    case unsubscribe = 0x07
    case invoke = 0x08
    case actionStatus = 0x09
    case aiContextOp = 0x0A
    case aiInvoke = 0x0B
    case aiEvent = 0x0C
    case aiCancel = 0x0D
    case cursorAck = 0x0E
    case error = 0x0F
    case heartbeat = 0x10
    case flowCredit = 0x11
    case sessionResume = 0x12
    case snapshotChunk = 0x13
}

/// `wsp/1` frame header flags.
public struct WspFrameFlags: OptionSet, Equatable, Hashable, Sendable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let hasExtensions = WspFrameFlags(rawValue: UInt8(WSP_FLAG_HAS_EXTENSIONS))
    public static let binaryPayload = WspFrameFlags(rawValue: UInt8(WSP_FLAG_BINARY_PAYLOAD))
    public static let compressed = WspFrameFlags(rawValue: UInt8(WSP_FLAG_COMPRESSED))
    public static let deltaRecord = WspFrameFlags(rawValue: UInt8(WSP_FLAG_DELTA_RECORD))
    public static let interactivePriority = WspFrameFlags(rawValue: UInt8(WSP_FLAG_INTERACTIVE_PRIORITY))
    public static let authenticatedMac = WspFrameFlags(rawValue: UInt8(WSP_FLAG_AUTHENTICATED_MAC))
}

/// Per-frame HMAC direction binding.
public enum WspMacDirection: UInt8, Equatable, Hashable, Sendable {
    case clientToServer = 0x01
    case serverToClient = 0x02
}

/// Decoded `wsp/1` wire frame.
public struct WspFrame: Equatable, Sendable {
    public let msgType: UInt8
    public let flags: WspFrameFlags
    public let streamOpId: UInt64
    public let epochSeq: UInt64
    public let payload: Data

    public init(
        msgType: UInt8,
        flags: WspFrameFlags = [],
        streamOpId: UInt64 = 0,
        epochSeq: UInt64 = 0,
        payload: Data = Data()
    ) {
        self.msgType = msgType
        self.flags = flags
        self.streamOpId = streamOpId
        self.epochSeq = epochSeq
        self.payload = payload
    }
}

/// Spread-coupled quote state for delta encoding and decoding.
public struct WspQuote: Equatable, Sendable {
    public var bid: Int64
    public var ask: Int64
    public var last: Int64
    public var vol: UInt64
    public var ts: UInt64
    public var seq: UInt64

    public init(bid: Int64, ask: Int64, last: Int64, vol: UInt64, ts: UInt64, seq: UInt64) {
        self.bid = bid
        self.ask = ask
        self.last = last
        self.vol = vol
        self.ts = ts
        self.seq = seq
    }
}

/// Result of `WspCodec.deflateCompress`.
public struct WspCompressedPayload: Equatable, Sendable {
    public let bytes: Data
    public let compressed: Bool
}

/// MDL-selected compression mode for `LzRansSuperCodec` (C-ABI v1.3).
public enum WspSuperCodecMode: UInt8, Equatable, Hashable, Sendable {
    case rawBypass = 0
    case order0Rans = 1
    case deltaZigZagRans = 2
    case lz77MultiRans = 3
}

/// Result of `WspCodec.supercodecEncode`.
public struct WspSuperCodecResult: Equatable, Sendable {
    public let bytes: Data
    public let mode: WspSuperCodecMode
}

/// Hyper-Frontier AI priority scheduling lanes (`0..=3`).
public enum WspAiLane: UInt8, Equatable, Hashable, Sendable {
    case criticalControl = 0
    case tokenStream = 1
    case agentRpc = 2
    case bulkTensor = 3
}

/// Hyper-Frontier AI token terminal/continuation finish reasons (`0..=5`).
public enum WspAiFinishReason: UInt8, Equatable, Hashable, Sendable {
    case none = 0
    case stop = 1
    case length = 2
    case toolCall = 3
    case cancelled = 4
    case error = 5
}

/// Decoded ultra-compact binary `AiTokenFrame` (C-ABI v1.3).
public struct WspAiToken: Equatable, Sendable {
    public let streamId: UInt32
    public let tokenSeq: UInt32
    public let tokenId: UInt32
    public let lane: WspAiLane
    public let finish: WspAiFinishReason
    public let text: String
}

private let wspDefaultMaxBufferBytes = 16 * 1024 * 1024

private func withSafeBytePointer<R>(_ data: Data, _ body: (UnsafePointer<UInt8>, Int) throws -> R) rethrows -> R {
    if data.isEmpty {
        var sentinel: UInt8 = 0
        return try withUnsafePointer(to: &sentinel) { ptr in
            try body(ptr, 0)
        }
    }
    return try data.withUnsafeBytes { rawBuf in
        let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress!
        return try body(ptr, data.count)
    }
}

private func callGrowingBuffer(
    context: String,
    initialCapacity: Int,
    maxCapacity: Int = wspDefaultMaxBufferBytes,
    _ body: (UnsafeMutablePointer<UInt8>, Int) -> Int32
) throws -> Data {
    var cap = max(initialCapacity, 64)
    while true {
        var out = Data(count: cap)
        let rc: Int32 = out.withUnsafeMutableBytes { rawBuf in
            let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress!
            return body(ptr, cap)
        }
        if rc >= 0 {
            out.count = Int(rc)
            return out
        }
        if rc == Int32(WSP_ERR_CAP_TOO_SMALL) && cap < maxCapacity {
            cap = cap > maxCapacity / 2 ? maxCapacity : cap * 2
            continue
        }
        throw WspError.from(rc: rc, context: context)
    }
}

/// Zero-overhead Swift wrapper for the `wsp/1` codec, compression, HKDF/HMAC MAC, and PQ crypto C-ABI.
public enum WspCodec {
    public static func abiVersion() -> UInt32 {
        wsp_abi_version()
    }

    public static func abiCapabilities() -> UInt64 {
        wsp_abi_capabilities()
    }

    public static func pqSelfcheck() throws -> Bool {
        let rc = wsp_pq_selfcheck()
        if rc == 1 { return true }
        if rc == Int32(WSP_ERR_AUTH_FAILED) { return false }
        throw WspError.from(rc: rc, context: "wsp_pq_selfcheck")
    }

    public static func encodeFrame(
        msgType: WspMsgType,
        flags: WspFrameFlags = .binaryPayload,
        streamOpId: UInt64 = 0,
        epochSeq: UInt64 = 0,
        payload: Data = Data()
    ) throws -> Data {
        try encodeFrame(
            msgTypeRaw: msgType.rawValue,
            flags: flags,
            streamOpId: streamOpId,
            epochSeq: epochSeq,
            payload: payload
        )
    }

    public static func encodeFrame(
        msgTypeRaw: UInt8,
        flags: WspFrameFlags = .binaryPayload,
        streamOpId: UInt64 = 0,
        epochSeq: UInt64 = 0,
        payload: Data = Data()
    ) throws -> Data {
        try withSafeBytePointer(payload) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_encode_frame_v1", initialCapacity: inLen + 48) { outPtr, outCap in
                wsp_encode_frame_v1(
                    msgTypeRaw,
                    flags.rawValue,
                    streamOpId,
                    epochSeq,
                    inPtr,
                    inLen,
                    outPtr,
                    outCap
                )
            }
        }
    }

    public static func decodeFrame(_ frameBytes: Data) throws -> WspFrame {
        var msgType: UInt8 = 0
        var flags: UInt8 = 0
        var streamOpId: UInt64 = 0
        var epochSeq: UInt64 = 0

        let payload = try withSafeBytePointer(frameBytes) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_decode_frame_v1", initialCapacity: max(inLen, 64)) { outPtr, outCap in
                wsp_decode_frame_v1(
                    inPtr,
                    inLen,
                    &msgType,
                    &flags,
                    &streamOpId,
                    &epochSeq,
                    outPtr,
                    outCap
                )
            }
        }

        return WspFrame(
            msgType: msgType,
            flags: WspFrameFlags(rawValue: flags),
            streamOpId: streamOpId,
            epochSeq: epochSeq,
            payload: payload
        )
    }

    public static func encodeQuoteDelta(prev: WspQuote, curr: WspQuote) throws -> Data {
        let cap = Int(WSP_QUOTE_DELTA_MAX_LEN)
        var out = Data(count: cap)
        let rc: Int32 = out.withUnsafeMutableBytes { rawBuf in
            let ptr = rawBuf.bindMemory(to: UInt8.self).baseAddress!
            return wsp_encode_quote_delta(
                prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
                curr.bid, curr.ask, curr.last, curr.vol, curr.ts, curr.seq,
                ptr, cap
            )
        }
        guard rc >= 0 else {
            throw WspError.from(rc: rc, context: "wsp_encode_quote_delta")
        }
        out.count = Int(rc)
        return out
    }

    public static func decodeQuoteDelta(_ deltaBytes: Data, prev: WspQuote) throws -> WspQuote {
        var bid: Int64 = 0
        var ask: Int64 = 0
        var last: Int64 = 0
        var vol: UInt64 = 0
        var ts: UInt64 = 0
        var seq: UInt64 = 0

        let rc = withSafeBytePointer(deltaBytes) { inPtr, inLen in
            wsp_decode_quote_delta(
                inPtr, inLen,
                prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
                &bid, &ask, &last, &vol, &ts, &seq
            )
        }
        guard rc >= 0 else {
            throw WspError.from(rc: rc, context: "wsp_decode_quote_delta")
        }
        return WspQuote(bid: bid, ask: ask, last: last, vol: vol, ts: ts, seq: seq)
    }

    public static func deflateCompress(msgType: WspMsgType, input: Data) throws -> WspCompressedPayload {
        var compressedFlag: UInt8 = 0
        let bytes = try withSafeBytePointer(input) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_deflate_compress", initialCapacity: max(inLen + 64, 256)) { outPtr, outCap in
                wsp_deflate_compress(msgType.rawValue, inPtr, inLen, outPtr, outCap, &compressedFlag)
            }
        }
        return WspCompressedPayload(bytes: bytes, compressed: compressedFlag != 0)
    }

    public static func deflateDecompress(_ input: Data, maxOutputCap: Int = wspDefaultMaxBufferBytes) throws -> Data {
        try withSafeBytePointer(input) { inPtr, inLen in
            try callGrowingBuffer(
                context: "wsp_deflate_decompress",
                initialCapacity: min(max(inLen * 4, 256), maxOutputCap),
                maxCapacity: maxOutputCap
            ) { outPtr, outCap in
                wsp_deflate_decompress(inPtr, inLen, outPtr, outCap)
            }
        }
    }

    public static func deriveFrameMacKey(ikm: Data, sessionId: Data, authEpoch: UInt64) throws -> Data {
        let keyLen = Int(WSP_FRAME_MAC_KEY_LEN)
        var key = Data(count: keyLen)
        let rc: Int32 = withSafeBytePointer(ikm) { ikmPtr, ikmLen in
            withSafeBytePointer(sessionId) { sidPtr, sidLen in
                key.withUnsafeMutableBytes { outBuf in
                    wsp_derive_frame_mac_key(
                        ikmPtr, ikmLen,
                        sidPtr, sidLen,
                        authEpoch,
                        outBuf.bindMemory(to: UInt8.self).baseAddress!
                    )
                }
            }
        }
        guard rc >= 0 else {
            throw WspError.from(rc: rc, context: "wsp_derive_frame_mac_key")
        }
        return key
    }

    public static func frameMacTag(
        key32: Data,
        sessionId: Data,
        authEpoch: UInt64,
        direction: WspMacDirection,
        headerAndPayload: Data
    ) throws -> Data {
        let expectedKeyLen = Int(WSP_FRAME_MAC_KEY_LEN)
        guard key32.count == expectedKeyLen else {
            throw WspError.invalidKeyLength(expected: expectedKeyLen, actual: key32.count)
        }
        var tag = Data(count: Int(WSP_FRAME_MAC_TAG_LEN))
        let rc: Int32 = withSafeBytePointer(key32) { keyPtr, _ in
            withSafeBytePointer(sessionId) { sidPtr, sidLen in
                withSafeBytePointer(headerAndPayload) { dataPtr, dataLen in
                    tag.withUnsafeMutableBytes { tagBuf in
                        wsp_frame_mac_tag(
                            keyPtr,
                            sidPtr, sidLen,
                            authEpoch,
                            direction.rawValue,
                            dataPtr, dataLen,
                            tagBuf.bindMemory(to: UInt8.self).baseAddress!
                        )
                    }
                }
            }
        }
        guard rc >= 0 else {
            throw WspError.from(rc: rc, context: "wsp_frame_mac_tag")
        }
        return tag
    }

    public static func frameMacVerify(
        key32: Data,
        sessionId: Data,
        authEpoch: UInt64,
        direction: WspMacDirection,
        headerAndPayload: Data,
        tag16: Data
    ) throws -> Bool {
        let expectedKeyLen = Int(WSP_FRAME_MAC_KEY_LEN)
        guard key32.count == expectedKeyLen else {
            throw WspError.invalidKeyLength(expected: expectedKeyLen, actual: key32.count)
        }
        let expectedTagLen = Int(WSP_FRAME_MAC_TAG_LEN)
        guard tag16.count == expectedTagLen else {
            throw WspError.invalidTagLength(expected: expectedTagLen, actual: tag16.count)
        }
        let rc: Int32 = withSafeBytePointer(key32) { keyPtr, _ in
            withSafeBytePointer(sessionId) { sidPtr, sidLen in
                withSafeBytePointer(headerAndPayload) { dataPtr, dataLen in
                    withSafeBytePointer(tag16) { tagPtr, _ in
                        wsp_frame_mac_verify(
                            keyPtr,
                            sidPtr, sidLen,
                            authEpoch,
                            direction.rawValue,
                            dataPtr, dataLen,
                            tagPtr
                        )
                    }
                }
            }
        }
        if rc == 1 { return true }
        if rc == Int32(WSP_ERR_AUTH_FAILED) { return false }
        throw WspError.from(rc: rc, context: "wsp_frame_mac_verify")
    }

    // MARK: - Hyper-Frontier ABI v1.3 Exports (25..=32)

    /// 25. Encode bytes with `LzRansSuperCodec` (MDL-optimal across modes `0..=3`).
    public static func supercodecEncode(_ input: Data) throws -> WspSuperCodecResult {
        var modeRaw: UInt8 = 0
        let bytes = try withSafeBytePointer(input) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_supercodec_encode", initialCapacity: max(inLen + 64, 256)) { outPtr, outCap in
                wsp_supercodec_encode(inPtr, inLen, outPtr, outCap, &modeRaw)
            }
        }
        guard let mode = WspSuperCodecMode(rawValue: modeRaw) else {
            throw WspError.invalidInput(context: "wsp_supercodec_encode(mode=\(modeRaw))")
        }
        return WspSuperCodecResult(bytes: bytes, mode: mode)
    }

    /// 26. Fail-closed, decompression-bomb-proof decode of an `LzRansSuperCodec` wire payload.
    public static func supercodecDecode(_ wire: Data, maxOutLen: Int = wspDefaultMaxBufferBytes) throws -> Data {
        try withSafeBytePointer(wire) { inPtr, inLen in
            try callGrowingBuffer(
                context: "wsp_supercodec_decode",
                initialCapacity: min(max(inLen * 4, 256), maxOutLen),
                maxCapacity: maxOutLen
            ) { outPtr, outCap in
                wsp_supercodec_decode(inPtr, inLen, maxOutLen, outPtr, outCap)
            }
        }
    }

    /// 27. Compute the exact Padme-Geodesic quantized length bucket for `rawLen`.
    public static func privacyQuantizeLen(_ rawLen: Int, kMinShift: UInt32 = 4, sigBits: UInt32 = 0) -> Int {
        Int(wsp_privacy_quantize_len(max(0, rawLen), kMinShift, sigBits))
    }

    /// 28. Pad `payload` into a Padme-Geodesic privacy frame `[u16 LE orig_len][payload][0x00 padding]`.
    public static func privacyPadFrame(_ payload: Data, kMinShift: UInt32 = 4, sigBits: UInt32 = 0) throws -> Data {
        let target = privacyQuantizeLen(payload.count + 2, kMinShift: kMinShift, sigBits: sigBits)
        return try withSafeBytePointer(payload) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_privacy_pad_frame", initialCapacity: max(target, 64)) { outPtr, outCap in
                wsp_privacy_pad_frame(inPtr, inLen, kMinShift, sigBits, outPtr, outCap)
            }
        }
    }

    /// 29. Fail-closed unpadding of a Padme-Geodesic privacy frame (rejects non-zero padding tamper).
    public static func privacyUnpadFrame(_ frame: Data) throws -> Data {
        try withSafeBytePointer(frame) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_privacy_unpad_frame", initialCapacity: max(inLen, 64)) { outPtr, outCap in
                wsp_privacy_unpad_frame(inPtr, inLen, outPtr, outCap)
            }
        }
    }

    /// 30. Encode an ultra-compact binary `AiTokenFrame`.
    public static func aiEncodeToken(
        streamId: UInt32,
        tokenSeq: UInt32,
        tokenId: UInt32,
        lane: WspAiLane = .tokenStream,
        finish: WspAiFinishReason = .none,
        text: String
    ) throws -> Data {
        let textData = Data(text.utf8)
        return try withSafeBytePointer(textData) { textPtr, textLen in
            try callGrowingBuffer(context: "wsp_ai_encode_token", initialCapacity: max(textLen + 32, 64)) { outPtr, outCap in
                wsp_ai_encode_token(
                    streamId, tokenSeq, tokenId,
                    lane.rawValue, finish.rawValue,
                    textPtr, textLen,
                    outPtr, outCap
                )
            }
        }
    }

    /// 31. Fail-closed decode of a binary `AiTokenFrame`.
    public static func aiDecodeToken(_ wire: Data) throws -> WspAiToken {
        var streamId: UInt32 = 0
        var tokenSeq: UInt32 = 0
        var tokenId: UInt32 = 0
        var laneRaw: UInt8 = 0
        var flagsRaw: UInt8 = 0
        let textBytes = try withSafeBytePointer(wire) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_ai_decode_token", initialCapacity: max(inLen, 64)) { outPtr, outCap in
                wsp_ai_decode_token(
                    inPtr, inLen,
                    &streamId, &tokenSeq, &tokenId, &laneRaw, &flagsRaw,
                    outPtr, outCap
                )
            }
        }
        guard let lane = WspAiLane(rawValue: laneRaw),
              let finish = WspAiFinishReason(rawValue: flagsRaw) else {
            throw WspError.invalidInput(context: "wsp_ai_decode_token")
        }
        guard let text = String(data: textBytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_ai_decode_token")
        }
        return WspAiToken(
            streamId: streamId,
            tokenSeq: tokenSeq,
            tokenId: tokenId,
            lane: lane,
            finish: finish,
            text: text
        )
    }

    /// 32. Run live 3-epoch `PqDoubleRatchetPeer` (`X25519 + ML-KEM-768` + AES-256-GCM) self-test.
    public static func pqRatchetSelfTestJSON() throws -> String {
        let bytes = try callGrowingBuffer(context: "wsp_pq_ratchet_self_test", initialCapacity: 4096) { outPtr, outCap in
            wsp_pq_ratchet_self_test(outPtr, outCap)
        }
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_pq_ratchet_self_test")
        }
        return str
    }
}

public extension Data {
    /// Decode `self` as a `wsp/1` binary wire frame.
    func wspDecodeFrame() throws -> WspFrame {
        try WspCodec.decodeFrame(self)
    }

    /// Decompress `self` as an RFC 1951 deflate-raw `wsp/1` payload.
    func wspDeflateDecompress(maxOutputCap: Int = 16 * 1024 * 1024) throws -> Data {
        try WspCodec.deflateDecompress(self, maxOutputCap: maxOutputCap)
    }

    /// Compute the 16-byte truncated HMAC-SHA256 `wsp/1` frame MAC tag over `self`.
    func wspFrameMacTag(
        key32: Data,
        sessionId: Data,
        authEpoch: UInt64,
        direction: WspMacDirection
    ) throws -> Data {
        try WspCodec.frameMacTag(
            key32: key32,
            sessionId: sessionId,
            authEpoch: authEpoch,
            direction: direction,
            headerAndPayload: self
        )
    }

    /// Verify a 16-byte `wsp/1` frame MAC tag over `self` in constant time.
    func wspFrameMacVerify(
        key32: Data,
        sessionId: Data,
        authEpoch: UInt64,
        direction: WspMacDirection,
        tag16: Data
    ) throws -> Bool {
        try WspCodec.frameMacVerify(
            key32: key32,
            sessionId: sessionId,
            authEpoch: authEpoch,
            direction: direction,
            headerAndPayload: self,
            tag16: tag16
        )
    }
}

/// ABI capability bitflags returned by `WspCodec.abiCapabilities()`.
public struct WspCapabilities: OptionSet, Equatable, Hashable, Sendable {
    public let rawValue: UInt64

    public init(rawValue: UInt64) {
        self.rawValue = rawValue
    }

    public static let codec = WspCapabilities(rawValue: UInt64(WSP_CAP_CODEC))
    public static let pqTokens = WspCapabilities(rawValue: UInt64(WSP_CAP_PQ_TOKENS))
    public static let quicClient = WspCapabilities(rawValue: UInt64(WSP_CAP_QUIC_CLIENT))
    public static let batchDelta = WspCapabilities(rawValue: UInt64(WSP_CAP_BATCH_DELTA))
    public static let wspTp = WspCapabilities(rawValue: UInt64(WSP_CAP_WSP_TP))
    public static let hyperFrontier = WspCapabilities(rawValue: UInt64(WSP_CAP_HYPER_FRONTIER))
}

/// Idiomatic Swift Post-Quantum QUIC `wsp/1` client with deterministic `deinit` cleanup.
public final class WspQuicClient {
    private var handle: OpaquePointer?

    public var isOpen: Bool {
        handle != nil
    }

    public init(
        address: String,
        token: String,
        caDerOrPem: Data? = nil,
        timeoutMs: UInt32 = 5_000
    ) throws {
        let rawHandle: OpaquePointer? = address.withCString { addrPtr in
            token.withCString { tokenPtr in
                if let ca = caDerOrPem, !ca.isEmpty {
                    return ca.withUnsafeBytes { caBuf in
                        wsp_client_connect_quic(
                            addrPtr,
                            tokenPtr,
                            caBuf.bindMemory(to: UInt8.self).baseAddress,
                            ca.count,
                            timeoutMs
                        )
                    }
                }
                return wsp_client_connect_quic(addrPtr, tokenPtr, nil, 0, timeoutMs)
            }
        }
        guard let validHandle = rawHandle else {
            throw WspError.connectFailed(address: address)
        }
        self.handle = validHandle
    }

    public static func connect(
        address: String,
        token: String,
        caDerOrPem: Data? = nil,
        timeoutMs: UInt32 = 5_000
    ) throws -> WspQuicClient {
        try WspQuicClient(address: address, token: token, caDerOrPem: caDerOrPem, timeoutMs: timeoutMs)
    }

    /// Return UTF-8 JSON describing the negotiated Post-Quantum TLS 1.3 / QUIC session.
    public func tlsInfoJSON() throws -> String {
        guard let h = handle else { throw WspError.clientClosed }
        let bytes = try callGrowingBuffer(context: "wsp_client_tls_info", initialCapacity: 1024) { outPtr, outCap in
            wsp_client_tls_info(h, outPtr, outCap)
        }
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_client_tls_info")
        }
        return str
    }

    /// Invoke a `wsp/1` action over the live QUIC connection and return the UTF-8 JSON result.
    public func invokeAction(opId: String, action: String, payloadJSON: String = "{}") throws -> String {
        guard let h = handle else { throw WspError.clientClosed }
        let bytes = try opId.withCString { opPtr in
            try action.withCString { actPtr in
                try payloadJSON.withCString { payPtr in
                    try callGrowingBuffer(context: "wsp_client_invoke_action", initialCapacity: 4096) { outPtr, outCap in
                        wsp_client_invoke_action(h, opPtr, actPtr, payPtr, outPtr, outCap)
                    }
                }
            }
        }
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_client_invoke_action")
        }
        return str
    }

    /// Fetch the current quote snapshot as a UTF-8 JSON document.
    public func snapshotQuotesJSON() throws -> String {
        guard let h = handle else { throw WspError.clientClosed }
        let bytes = try callGrowingBuffer(context: "wsp_client_snapshot_quotes", initialCapacity: 8192) { outPtr, outCap in
            wsp_client_snapshot_quotes(h, outPtr, outCap)
        }
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_client_snapshot_quotes")
        }
        return str
    }

    /// Explicitly close the native QUIC client handle (idempotent).
    public func close() {
        if let h = handle {
            wsp_client_close(h)
            handle = nil
        }
    }

    deinit {
        if let h = handle {
            wsp_client_close(h)
            handle = nil
        }
    }
}

/// Live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Cauchy GF(256) FEC + GDVC).
/// Wraps C-ABI exports `18..=20` with deterministic `deinit` cleanup.
public final class WspTpServer {
    private var handle: OpaquePointer?

    public var isOpen: Bool {
        handle != nil
    }

    public init(bindAddress: String = "127.0.0.1:0", fecEnabled: Bool = true, coalescing: Bool = true) throws {
        let raw: OpaquePointer? = bindAddress.withCString { addrPtr in
            wsp_tp_server_start(addrPtr, fecEnabled ? 1 : 0, coalescing ? 1 : 0)
        }
        guard let valid = raw else {
            throw WspError.tpServerStartFailed(bindAddress: bindAddress)
        }
        self.handle = valid
    }

    public static func start(
        bindAddress: String = "127.0.0.1:0",
        fecEnabled: Bool = true,
        coalescing: Bool = true
    ) throws -> WspTpServer {
        try WspTpServer(bindAddress: bindAddress, fecEnabled: fecEnabled, coalescing: coalescing)
    }

    public func localAddress() throws -> String {
        guard let h = handle else { throw WspError.tpServerClosed }
        let bytes = try callGrowingBuffer(context: "wsp_tp_server_local_addr", initialCapacity: 128) { outPtr, outCap in
            wsp_tp_server_local_addr(h, outPtr, outCap)
        }
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_tp_server_local_addr")
        }
        return str
    }

    public func close() {
        if let h = handle {
            wsp_tp_server_close(h)
            handle = nil
        }
    }

    deinit {
        if let h = handle {
            wsp_tp_server_close(h)
            handle = nil
        }
    }
}

/// Live greenfield `WSP-TP` UDP client (`X25519 + ML-KEM-768` 1-RTT handshake + Cauchy FEC + GDVC).
/// Wraps C-ABI exports `21..=24` with deterministic `deinit` cleanup.
public final class WspTpClient {
    private var handle: OpaquePointer?

    public var isOpen: Bool {
        handle != nil
    }

    public init(
        address: String,
        fecEnabled: Bool = true,
        coalescing: Bool = true,
        timeoutMs: UInt32 = 5_000
    ) throws {
        let raw: OpaquePointer? = address.withCString { addrPtr in
            wsp_tp_client_connect(addrPtr, fecEnabled ? 1 : 0, coalescing ? 1 : 0, timeoutMs)
        }
        guard let valid = raw else {
            throw WspError.tpConnectFailed(address: address)
        }
        self.handle = valid
    }

    public static func connect(
        address: String,
        fecEnabled: Bool = true,
        coalescing: Bool = true,
        timeoutMs: UInt32 = 5_000
    ) throws -> WspTpClient {
        try WspTpClient(address: address, fecEnabled: fecEnabled, coalescing: coalescing, timeoutMs: timeoutMs)
    }

    public func diagnosticsJSON() throws -> String {
        guard let h = handle else { throw WspError.tpClientClosed }
        let bytes = try callGrowingBuffer(context: "wsp_tp_client_diagnostics", initialCapacity: 4096) { outPtr, outCap in
            wsp_tp_client_diagnostics(h, outPtr, outCap)
        }
        guard let str = String(data: bytes, encoding: .utf8) else {
            throw WspError.utf8DecodingFailed(context: "wsp_tp_client_diagnostics")
        }
        return str
    }

    public func echo(_ payload: Data) throws -> Data {
        guard let h = handle else { throw WspError.tpClientClosed }
        return try withSafeBytePointer(payload) { inPtr, inLen in
            try callGrowingBuffer(context: "wsp_tp_client_echo", initialCapacity: max(inLen + 64, 4096)) { outPtr, outCap in
                wsp_tp_client_echo(h, inPtr, inLen, outPtr, outCap)
            }
        }
    }

    public func close() {
        if let h = handle {
            wsp_tp_client_close(h)
            handle = nil
        }
    }

    deinit {
        if let h = handle {
            wsp_tp_client_close(h)
            handle = nil
        }
    }
}
