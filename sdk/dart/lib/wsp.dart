/// WSP v1 (wsp/1) & WSP-TP Native Dart & Flutter FFI SDK (`dart:ffi`).
///
/// Binds all 32 native C-ABI v1.3 exports (`0x00010003`, `caps = 0x3F`) from
/// `wsp.dll` (Windows), `libwsp.so` (Linux / Android), or `libwsp.dylib` /
/// `DynamicLibrary.process()` (macOS / iOS).
library wsp_sdk;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

// -----------------------------------------------------------------------------
// Protocol Constants & Error Codes
// -----------------------------------------------------------------------------

const int wspAbiVersion = 0x00010003;
const int wspErrNullPtr = -1;
const int wspErrCapTooSmall = -2;
const int wspErrInvalidInput = -3;
const int wspErrAuthFailed = -4;
const int wspErrNetwork = -5;

abstract final class WspCapabilities {
  static const int codec = 1 << 0;
  static const int pqTokens = 1 << 1;
  static const int quicClient = 1 << 2;
  static const int batchDelta = 1 << 3;
  static const int wspTp = 1 << 4;
  static const int hyperFrontier = 1 << 5;
  static const int allV1_3 = 0x3F;
}

abstract final class WspSuperCodecMode {
  static const int rawBypass = 0;
  static const int order0Rans = 1;
  static const int deltaZigZagRans = 2;
  static const int lz77MultiRans = 3;
}

abstract final class WspAiLane {
  static const int criticalControl = 0;
  static const int tokenStream = 1;
  static const int agentRpc = 2;
  static const int bulkTensor = 3;
}

abstract final class WspAiFinishReason {
  static const int none = 0;
  static const int stop = 1;
  static const int length = 2;
  static const int toolCall = 3;
  static const int cancelled = 4;
  static const int error = 5;
}

const int wspWireVersionV1 = 0x02;
const int wspFrameMacTagLen = 16;
const int wspFrameMacKeyLen = 32;
const int wspQuoteDeltaMaxLen = 61;

abstract final class WspFrameFlags {
  static const int none = 0x00;
  static const int hasExtensions = 0x01;
  static const int binaryPayload = 0x02;
  static const int compressed = 0x04;
  static const int deltaRecord = 0x08;
  static const int interactivePriority = 0x10;
  static const int authenticatedMac = 0x20;
}

abstract final class WspMsgType {
  static const int auth = 0x01;
  static const int authOk = 0x02;
  static const int subscribe = 0x03;
  static const int snapshot = 0x04;
  static const int patch = 0x05;
  static const int reset = 0x06;
  static const int unsubscribe = 0x07;
  static const int invoke = 0x08;
  static const int actionStatus = 0x09;
  static const int aiContextOp = 0x0A;
  static const int aiInvoke = 0x0B;
  static const int aiEvent = 0x0C;
  static const int aiCancel = 0x0D;
  static const int cursorAck = 0x0E;
  static const int error = 0x0F;
  static const int heartbeat = 0x10;
  static const int flowCredit = 0x11;
  static const int sessionResume = 0x12;
  static const int snapshotChunk = 0x13;
}

abstract final class WspMacDirection {
  static const int clientToServer = 0x01;
  static const int serverToClient = 0x02;
}

const int _defaultMaxBufferBytes = 16 * 1024 * 1024;

// -----------------------------------------------------------------------------
// Value Types & Exceptions
// -----------------------------------------------------------------------------

class WspException implements Exception {
  final int errorCode;
  final String message;

  const WspException(this.errorCode, this.message);

  factory WspException.fromRc(int rc, String fnName) {
    return switch (rc) {
      wspErrNullPtr => WspException(rc, '$fnName failed: null pointer (-1)'),
      wspErrCapTooSmall => WspException(rc, '$fnName failed: buffer capacity too small (-2)'),
      wspErrInvalidInput => WspException(rc, '$fnName failed: invalid input (-3)'),
      wspErrAuthFailed => WspException(rc, '$fnName failed: authentication/MAC failed (-4)'),
      wspErrNetwork => WspException(rc, '$fnName failed: QUIC network/transport error (-5)'),
      _ => WspException(rc, '$fnName failed with native rc=$rc'),
    };
  }

  @override
  String toString() => 'WspException($errorCode): $message';
}

class WspFrame {
  final int msgType;
  final int flags;
  final int streamOpId;
  final int epochSeq;
  final Uint8List payload;

  const WspFrame({
    required this.msgType,
    this.flags = 0,
    this.streamOpId = 0,
    this.epochSeq = 0,
    required this.payload,
  });
}

class WspQuote {
  final int bid;
  final int ask;
  final int last;
  final int vol;
  final int ts;
  final int seq;

  const WspQuote({
    required this.bid,
    required this.ask,
    required this.last,
    required this.vol,
    required this.ts,
    required this.seq,
  });

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is WspQuote &&
          bid == other.bid &&
          ask == other.ask &&
          last == other.last &&
          vol == other.vol &&
          ts == other.ts &&
          seq == other.seq;

  @override
  int get hashCode => Object.hash(bid, ask, last, vol, ts, seq);
}

class WspCompressedPayload {
  final Uint8List bytes;
  final bool compressed;

  const WspCompressedPayload({
    required this.bytes,
    required this.compressed,
  });
}

class WspSuperCodecResult {
  final Uint8List bytes;
  final int mode;

  const WspSuperCodecResult({
    required this.bytes,
    required this.mode,
  });
}

class WspAiToken {
  final int streamId;
  final int tokenSeq;
  final int tokenId;
  final int lane;
  final int finish;
  final String text;

  const WspAiToken({
    required this.streamId,
    required this.tokenSeq,
    required this.tokenId,
    required this.lane,
    required this.finish,
    required this.text,
  });
}

// -----------------------------------------------------------------------------
// Native C-ABI Typedefs (All 32 Exports — ABI v1.3)
// -----------------------------------------------------------------------------

typedef _AbiVersionNative = Uint32 Function();
typedef _AbiVersionDart = int Function();

typedef _EncodeFrameNative = Int32 Function(
  Uint8, Uint8, Uint64, Uint64, Pointer<Uint8>, Size, Pointer<Uint8>, Size,
);
typedef _EncodeFrameDart = int Function(
  int, int, int, int, Pointer<Uint8>, int, Pointer<Uint8>, int,
);

typedef _DecodeFrameNative = Int32 Function(
  Pointer<Uint8>, Size,
  Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint64>, Pointer<Uint64>,
  Pointer<Uint8>, Size,
);
typedef _DecodeFrameDart = int Function(
  Pointer<Uint8>, int,
  Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint64>, Pointer<Uint64>,
  Pointer<Uint8>, int,
);

typedef _EncodeQuoteDeltaNative = Int32 Function(
  Int64, Int64, Int64, Uint64, Uint64, Uint64,
  Int64, Int64, Int64, Uint64, Uint64, Uint64,
  Pointer<Uint8>, Size,
);
typedef _EncodeQuoteDeltaDart = int Function(
  int, int, int, int, int, int,
  int, int, int, int, int, int,
  Pointer<Uint8>, int,
);

typedef _DecodeQuoteDeltaNative = Int32 Function(
  Pointer<Uint8>, Size,
  Int64, Int64, Int64, Uint64, Uint64, Uint64,
  Pointer<Int64>, Pointer<Int64>, Pointer<Int64>,
  Pointer<Uint64>, Pointer<Uint64>, Pointer<Uint64>,
);
typedef _DecodeQuoteDeltaDart = int Function(
  Pointer<Uint8>, int,
  int, int, int, int, int, int,
  Pointer<Int64>, Pointer<Int64>, Pointer<Int64>,
  Pointer<Uint64>, Pointer<Uint64>, Pointer<Uint64>,
);

typedef _DeflateCompressNative = Int32 Function(
  Uint8, Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>,
);
typedef _DeflateCompressDart = int Function(
  int, Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>,
);

typedef _DeflateDecompressNative = Int32 Function(
  Pointer<Uint8>, Size, Pointer<Uint8>, Size,
);
typedef _DeflateDecompressDart = int Function(
  Pointer<Uint8>, int, Pointer<Uint8>, int,
);

typedef _DeriveFrameMacKeyNative = Int32 Function(
  Pointer<Uint8>, Size, Pointer<Uint8>, Size, Uint64, Pointer<Uint8>,
);
typedef _DeriveFrameMacKeyDart = int Function(
  Pointer<Uint8>, int, Pointer<Uint8>, int, int, Pointer<Uint8>,
);

typedef _FrameMacTagNative = Int32 Function(
  Pointer<Uint8>, Pointer<Uint8>, Size, Uint64, Uint8,
  Pointer<Uint8>, Size, Pointer<Uint8>,
);
typedef _FrameMacTagDart = int Function(
  Pointer<Uint8>, Pointer<Uint8>, int, int, int,
  Pointer<Uint8>, int, Pointer<Uint8>,
);

typedef _FrameMacVerifyNative = Int32 Function(
  Pointer<Uint8>, Pointer<Uint8>, Size, Uint64, Uint8,
  Pointer<Uint8>, Size, Pointer<Uint8>,
);
typedef _FrameMacVerifyDart = int Function(
  Pointer<Uint8>, Pointer<Uint8>, int, int, int,
  Pointer<Uint8>, int, Pointer<Uint8>,
);

typedef _PqSelfcheckNative = Int32 Function();
typedef _PqSelfcheckDart = int Function();

typedef _AbiCapabilitiesNative = Uint64 Function();
typedef _AbiCapabilitiesDart = int Function();

typedef _ClientConnectQuicNative = Pointer<Void> Function(
  Pointer<Utf8>, Pointer<Utf8>, Pointer<Uint8>, Size, Uint32,
);
typedef _ClientConnectQuicDart = Pointer<Void> Function(
  Pointer<Utf8>, Pointer<Utf8>, Pointer<Uint8>, int, int,
);

typedef _ClientTlsInfoNative = Int32 Function(
  Pointer<Void>, Pointer<Uint8>, Size,
);
typedef _ClientTlsInfoDart = int Function(
  Pointer<Void>, Pointer<Uint8>, int,
);

typedef _ClientInvokeActionNative = Int32 Function(
  Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
  Pointer<Uint8>, Size,
);
typedef _ClientInvokeActionDart = int Function(
  Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>,
  Pointer<Uint8>, int,
);

typedef _ClientSnapshotQuotesNative = Int32 Function(
  Pointer<Void>, Pointer<Uint8>, Size,
);
typedef _ClientSnapshotQuotesDart = int Function(
  Pointer<Void>, Pointer<Uint8>, int,
);

typedef _ClientCloseNative = Void Function(Pointer<Void>);
typedef _ClientCloseDart = void Function(Pointer<Void>);

// WSP-TP UDP Transport Typedefs (Exports 18..=24)
typedef _TpServerStartNative = Pointer<Void> Function(
  Pointer<Utf8>, Uint8, Uint8,
);
typedef _TpServerStartDart = Pointer<Void> Function(
  Pointer<Utf8>, int, int,
);

typedef _TpServerLocalAddrNative = Int32 Function(
  Pointer<Void>, Pointer<Uint8>, Size,
);
typedef _TpServerLocalAddrDart = int Function(
  Pointer<Void>, Pointer<Uint8>, int,
);

typedef _TpServerCloseNative = Void Function(Pointer<Void>);
typedef _TpServerCloseDart = void Function(Pointer<Void>);

typedef _TpClientConnectNative = Pointer<Void> Function(
  Pointer<Utf8>, Uint8, Uint8, Uint32,
);
typedef _TpClientConnectDart = Pointer<Void> Function(
  Pointer<Utf8>, int, int, int,
);

typedef _TpClientDiagnosticsNative = Int32 Function(
  Pointer<Void>, Pointer<Uint8>, Size,
);
typedef _TpClientDiagnosticsDart = int Function(
  Pointer<Void>, Pointer<Uint8>, int,
);

typedef _TpClientEchoNative = Int32 Function(
  Pointer<Void>, Pointer<Uint8>, Size, Pointer<Uint8>, Size,
);
typedef _TpClientEchoDart = int Function(
  Pointer<Void>, Pointer<Uint8>, int, Pointer<Uint8>, int,
);

typedef _TpClientCloseNative = Void Function(Pointer<Void>);
typedef _TpClientCloseDart = void Function(Pointer<Void>);

// Hyper-Frontier ABI v1.3 Typedefs (Exports 25..=32)
typedef _SupercodecEncodeNative = Int32 Function(
  Pointer<Uint8>, Size, Pointer<Uint8>, Size, Pointer<Uint8>,
);
typedef _SupercodecEncodeDart = int Function(
  Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>,
);

typedef _SupercodecDecodeNative = Int32 Function(
  Pointer<Uint8>, Size, Size, Pointer<Uint8>, Size,
);
typedef _SupercodecDecodeDart = int Function(
  Pointer<Uint8>, int, int, Pointer<Uint8>, int,
);

typedef _PrivacyQuantizeLenNative = Size Function(Size, Uint32, Uint32);
typedef _PrivacyQuantizeLenDart = int Function(int, int, int);

typedef _PrivacyPadFrameNative = Int32 Function(
  Pointer<Uint8>, Size, Uint32, Uint32, Pointer<Uint8>, Size,
);
typedef _PrivacyPadFrameDart = int Function(
  Pointer<Uint8>, int, int, int, Pointer<Uint8>, int,
);

typedef _PrivacyUnpadFrameNative = Int32 Function(
  Pointer<Uint8>, Size, Pointer<Uint8>, Size,
);
typedef _PrivacyUnpadFrameDart = int Function(
  Pointer<Uint8>, int, Pointer<Uint8>, int,
);

typedef _AiEncodeTokenNative = Int32 Function(
  Uint32, Uint32, Uint32, Uint8, Uint8,
  Pointer<Uint8>, Size, Pointer<Uint8>, Size,
);
typedef _AiEncodeTokenDart = int Function(
  int, int, int, int, int,
  Pointer<Uint8>, int, Pointer<Uint8>, int,
);

typedef _AiDecodeTokenNative = Int32 Function(
  Pointer<Uint8>, Size,
  Pointer<Uint32>, Pointer<Uint32>, Pointer<Uint32>,
  Pointer<Uint8>, Pointer<Uint8>,
  Pointer<Uint8>, Size,
);
typedef _AiDecodeTokenDart = int Function(
  Pointer<Uint8>, int,
  Pointer<Uint32>, Pointer<Uint32>, Pointer<Uint32>,
  Pointer<Uint8>, Pointer<Uint8>,
  Pointer<Uint8>, int,
);

typedef _PqRatchetSelfTestNative = Int32 Function(Pointer<Uint8>, Size);
typedef _PqRatchetSelfTestDart = int Function(Pointer<Uint8>, int);

// -----------------------------------------------------------------------------
// Native Library Bindings Loader
// -----------------------------------------------------------------------------

class WspBindings {
  final DynamicLibrary library;

  late final _AbiVersionDart abiVersion =
      library.lookupFunction<_AbiVersionNative, _AbiVersionDart>('wsp_abi_version');
  late final _EncodeFrameDart encodeFrameV1 =
      library.lookupFunction<_EncodeFrameNative, _EncodeFrameDart>('wsp_encode_frame_v1');
  late final _DecodeFrameDart decodeFrameV1 =
      library.lookupFunction<_DecodeFrameNative, _DecodeFrameDart>('wsp_decode_frame_v1');
  late final _EncodeQuoteDeltaDart encodeQuoteDelta =
      library.lookupFunction<_EncodeQuoteDeltaNative, _EncodeQuoteDeltaDart>('wsp_encode_quote_delta');
  late final _DecodeQuoteDeltaDart decodeQuoteDelta =
      library.lookupFunction<_DecodeQuoteDeltaNative, _DecodeQuoteDeltaDart>('wsp_decode_quote_delta');
  late final _DeflateCompressDart deflateCompress =
      library.lookupFunction<_DeflateCompressNative, _DeflateCompressDart>('wsp_deflate_compress');
  late final _DeflateDecompressDart deflateDecompress =
      library.lookupFunction<_DeflateDecompressNative, _DeflateDecompressDart>('wsp_deflate_decompress');
  late final _DeriveFrameMacKeyDart deriveFrameMacKey =
      library.lookupFunction<_DeriveFrameMacKeyNative, _DeriveFrameMacKeyDart>('wsp_derive_frame_mac_key');
  late final _FrameMacTagDart frameMacTag =
      library.lookupFunction<_FrameMacTagNative, _FrameMacTagDart>('wsp_frame_mac_tag');
  late final _FrameMacVerifyDart frameMacVerify =
      library.lookupFunction<_FrameMacVerifyNative, _FrameMacVerifyDart>('wsp_frame_mac_verify');
  late final _PqSelfcheckDart pqSelfcheck =
      library.lookupFunction<_PqSelfcheckNative, _PqSelfcheckDart>('wsp_pq_selfcheck');

  // Lazily resolved QUIC client exports (ABI >= 0x00010002 with QUIC transport)
  late final _AbiCapabilitiesDart abiCapabilities =
      library.lookupFunction<_AbiCapabilitiesNative, _AbiCapabilitiesDart>('wsp_abi_capabilities');
  late final _ClientConnectQuicDart clientConnectQuic =
      library.lookupFunction<_ClientConnectQuicNative, _ClientConnectQuicDart>('wsp_client_connect_quic');
  late final _ClientTlsInfoDart clientTlsInfo =
      library.lookupFunction<_ClientTlsInfoNative, _ClientTlsInfoDart>('wsp_client_tls_info');
  late final _ClientInvokeActionDart clientInvokeAction =
      library.lookupFunction<_ClientInvokeActionNative, _ClientInvokeActionDart>('wsp_client_invoke_action');
  late final _ClientSnapshotQuotesDart clientSnapshotQuotes =
      library.lookupFunction<_ClientSnapshotQuotesNative, _ClientSnapshotQuotesDart>('wsp_client_snapshot_quotes');
  late final Pointer<NativeFunction<_ClientCloseNative>> clientClosePtr =
      library.lookup<NativeFunction<_ClientCloseNative>>('wsp_client_close');
  late final _ClientCloseDart clientClose = clientClosePtr.asFunction<_ClientCloseDart>();

  // Lazily resolved WSP-TP UDP transport exports (18..=24)
  late final _TpServerStartDart tpServerStart =
      library.lookupFunction<_TpServerStartNative, _TpServerStartDart>('wsp_tp_server_start');
  late final _TpServerLocalAddrDart tpServerLocalAddr =
      library.lookupFunction<_TpServerLocalAddrNative, _TpServerLocalAddrDart>('wsp_tp_server_local_addr');
  late final Pointer<NativeFunction<_TpServerCloseNative>> tpServerClosePtr =
      library.lookup<NativeFunction<_TpServerCloseNative>>('wsp_tp_server_close');
  late final _TpServerCloseDart tpServerClose = tpServerClosePtr.asFunction<_TpServerCloseDart>();
  late final _TpClientConnectDart tpClientConnect =
      library.lookupFunction<_TpClientConnectNative, _TpClientConnectDart>('wsp_tp_client_connect');
  late final _TpClientDiagnosticsDart tpClientDiagnostics =
      library.lookupFunction<_TpClientDiagnosticsNative, _TpClientDiagnosticsDart>('wsp_tp_client_diagnostics');
  late final _TpClientEchoDart tpClientEcho =
      library.lookupFunction<_TpClientEchoNative, _TpClientEchoDart>('wsp_tp_client_echo');
  late final Pointer<NativeFunction<_TpClientCloseNative>> tpClientClosePtr =
      library.lookup<NativeFunction<_TpClientCloseNative>>('wsp_tp_client_close');
  late final _TpClientCloseDart tpClientClose = tpClientClosePtr.asFunction<_TpClientCloseDart>();

  // Lazily resolved Hyper-Frontier ABI v1.3 exports (25..=32)
  late final _SupercodecEncodeDart supercodecEncode =
      library.lookupFunction<_SupercodecEncodeNative, _SupercodecEncodeDart>('wsp_supercodec_encode');
  late final _SupercodecDecodeDart supercodecDecode =
      library.lookupFunction<_SupercodecDecodeNative, _SupercodecDecodeDart>('wsp_supercodec_decode');
  late final _PrivacyQuantizeLenDart privacyQuantizeLen =
      library.lookupFunction<_PrivacyQuantizeLenNative, _PrivacyQuantizeLenDart>('wsp_privacy_quantize_len');
  late final _PrivacyPadFrameDart privacyPadFrame =
      library.lookupFunction<_PrivacyPadFrameNative, _PrivacyPadFrameDart>('wsp_privacy_pad_frame');
  late final _PrivacyUnpadFrameDart privacyUnpadFrame =
      library.lookupFunction<_PrivacyUnpadFrameNative, _PrivacyUnpadFrameDart>('wsp_privacy_unpad_frame');
  late final _AiEncodeTokenDart aiEncodeToken =
      library.lookupFunction<_AiEncodeTokenNative, _AiEncodeTokenDart>('wsp_ai_encode_token');
  late final _AiDecodeTokenDart aiDecodeToken =
      library.lookupFunction<_AiDecodeTokenNative, _AiDecodeTokenDart>('wsp_ai_decode_token');
  late final _PqRatchetSelfTestDart pqRatchetSelfTest =
      library.lookupFunction<_PqRatchetSelfTestNative, _PqRatchetSelfTestDart>('wsp_pq_ratchet_self_test');

  WspBindings(this.library);

  static WspBindings? _defaultInstance;

  static WspBindings open({String? libraryPath}) {
    if (libraryPath != null && libraryPath.isNotEmpty) {
      return WspBindings(DynamicLibrary.open(libraryPath));
    }
    return _defaultInstance ??= WspBindings(_openDefaultLibrary());
  }

  static DynamicLibrary _openDefaultLibrary() {
    final envPath = Platform.environment['WSP_LIB_PATH'];
    if (envPath != null && envPath.isNotEmpty) {
      return DynamicLibrary.open(envPath);
    }
    if (Platform.isIOS) {
      return DynamicLibrary.process();
    }
    final libName = Platform.isWindows
        ? 'wsp.dll'
        : Platform.isMacOS
            ? 'libwsp.dylib'
            : 'libwsp.so';

    final candidates = <String>[
      libName,
      'target${Platform.pathSeparator}release${Platform.pathSeparator}$libName',
      'target${Platform.pathSeparator}debug${Platform.pathSeparator}$libName',
      '..${Platform.pathSeparator}..${Platform.pathSeparator}target${Platform.pathSeparator}release${Platform.pathSeparator}$libName',
    ];
    for (final candidate in candidates) {
      if (File(candidate).existsSync()) {
        return DynamicLibrary.open(candidate);
      }
    }
    return DynamicLibrary.open(libName);
  }
}

Pointer<Uint8> _allocBytesOrSentinel(Uint8List bytes) {
  final ptr = calloc<Uint8>(bytes.isEmpty ? 1 : bytes.length);
  if (bytes.isNotEmpty) {
    ptr.asTypedList(bytes.length).setAll(0, bytes);
  }
  return ptr;
}

Uint8List _callGrowingBuffer(
  String fnName,
  int initialCap,
  int Function(Pointer<Uint8> outBuf, int outCap) fn, {
  int maxCap = _defaultMaxBufferBytes,
}) {
  var cap = initialCap < 64 ? 64 : initialCap;
  while (true) {
    final outBuf = calloc<Uint8>(cap);
    try {
      final rc = fn(outBuf, cap);
      if (rc >= 0) {
        return Uint8List.fromList(outBuf.asTypedList(rc));
      }
      if (rc == wspErrCapTooSmall && cap < maxCap) {
        cap = cap > maxCap ~/ 2 ? maxCap : cap * 2;
        continue;
      }
      throw WspException.fromRc(rc, fnName);
    } finally {
      calloc.free(outBuf);
    }
  }
}

// -----------------------------------------------------------------------------
// Idiomatic Codec & Crypto API
// -----------------------------------------------------------------------------

class WspCodec {
  final WspBindings _bindings;

  WspCodec({WspBindings? bindings, String? libraryPath})
      : _bindings = bindings ?? WspBindings.open(libraryPath: libraryPath);

  int abiVersion() => _bindings.abiVersion();

  int abiCapabilities() => _bindings.abiCapabilities();

  bool pqSelfcheck() {
    final rc = _bindings.pqSelfcheck();
    if (rc == 1) return true;
    if (rc == wspErrAuthFailed) return false;
    throw WspException.fromRc(rc, 'wsp_pq_selfcheck');
  }

  Uint8List encodeFrame({
    required int msgType,
    int flags = WspFrameFlags.binaryPayload,
    int streamOpId = 0,
    int epochSeq = 0,
    Uint8List? payload,
  }) {
    final data = payload ?? Uint8List(0);
    final inPtr = _allocBytesOrSentinel(data);
    try {
      return _callGrowingBuffer(
        'wsp_encode_frame_v1',
        data.length + 48,
        (outBuf, outCap) => _bindings.encodeFrameV1(
          msgType,
          flags,
          streamOpId,
          epochSeq,
          inPtr,
          data.length,
          outBuf,
          outCap,
        ),
      );
    } finally {
      calloc.free(inPtr);
    }
  }

  WspFrame decodeFrame(Uint8List frameBytes) {
    final inPtr = _allocBytesOrSentinel(frameBytes);
    final outType = calloc<Uint8>();
    final outFlags = calloc<Uint8>();
    final outOpId = calloc<Uint64>();
    final outEpochSeq = calloc<Uint64>();
    try {
      final payload = _callGrowingBuffer(
        'wsp_decode_frame_v1',
        frameBytes.length < 64 ? 64 : frameBytes.length,
        (outBuf, outCap) => _bindings.decodeFrameV1(
          inPtr,
          frameBytes.length,
          outType,
          outFlags,
          outOpId,
          outEpochSeq,
          outBuf,
          outCap,
        ),
      );
      return WspFrame(
        msgType: outType.value,
        flags: outFlags.value,
        streamOpId: outOpId.value,
        epochSeq: outEpochSeq.value,
        payload: payload,
      );
    } finally {
      calloc.free(inPtr);
      calloc.free(outType);
      calloc.free(outFlags);
      calloc.free(outOpId);
      calloc.free(outEpochSeq);
    }
  }

  Uint8List encodeQuoteDelta(WspQuote prev, WspQuote curr) {
    final outBuf = calloc<Uint8>(wspQuoteDeltaMaxLen);
    try {
      final rc = _bindings.encodeQuoteDelta(
        prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
        curr.bid, curr.ask, curr.last, curr.vol, curr.ts, curr.seq,
        outBuf, wspQuoteDeltaMaxLen,
      );
      if (rc < 0) {
        throw WspException.fromRc(rc, 'wsp_encode_quote_delta');
      }
      return Uint8List.fromList(outBuf.asTypedList(rc));
    } finally {
      calloc.free(outBuf);
    }
  }

  WspQuote decodeQuoteDelta(Uint8List deltaBytes, WspQuote prev) {
    final inPtr = _allocBytesOrSentinel(deltaBytes);
    final outBid = calloc<Int64>();
    final outAsk = calloc<Int64>();
    final outLast = calloc<Int64>();
    final outVol = calloc<Uint64>();
    final outTs = calloc<Uint64>();
    final outSeq = calloc<Uint64>();
    try {
      final rc = _bindings.decodeQuoteDelta(
        inPtr, deltaBytes.length,
        prev.bid, prev.ask, prev.last, prev.vol, prev.ts, prev.seq,
        outBid, outAsk, outLast, outVol, outTs, outSeq,
      );
      if (rc < 0) {
        throw WspException.fromRc(rc, 'wsp_decode_quote_delta');
      }
      return WspQuote(
        bid: outBid.value,
        ask: outAsk.value,
        last: outLast.value,
        vol: outVol.value,
        ts: outTs.value,
        seq: outSeq.value,
      );
    } finally {
      calloc.free(inPtr);
      calloc.free(outBid);
      calloc.free(outAsk);
      calloc.free(outLast);
      calloc.free(outVol);
      calloc.free(outTs);
      calloc.free(outSeq);
    }
  }

  WspCompressedPayload deflateCompress(int msgType, Uint8List input) {
    final inPtr = _allocBytesOrSentinel(input);
    final compFlag = calloc<Uint8>();
    try {
      final bytes = _callGrowingBuffer(
        'wsp_deflate_compress',
        input.length + 64,
        (outBuf, outCap) => _bindings.deflateCompress(
          msgType,
          inPtr,
          input.length,
          outBuf,
          outCap,
          compFlag,
        ),
      );
      return WspCompressedPayload(bytes: bytes, compressed: compFlag.value != 0);
    } finally {
      calloc.free(inPtr);
      calloc.free(compFlag);
    }
  }

  Uint8List deflateDecompress(Uint8List input, {int maxOutputCap = _defaultMaxBufferBytes}) {
    final inPtr = _allocBytesOrSentinel(input);
    try {
      final initial = input.length * 4 < 256 ? 256 : input.length * 4;
      return _callGrowingBuffer(
        'wsp_deflate_decompress',
        initial > maxOutputCap ? maxOutputCap : initial,
        (outBuf, outCap) => _bindings.deflateDecompress(
          inPtr,
          input.length,
          outBuf,
          outCap,
        ),
        maxCap: maxOutputCap,
      );
    } finally {
      calloc.free(inPtr);
    }
  }

  Uint8List deriveFrameMacKey(Uint8List ikm, Uint8List sessionId, int authEpoch) {
    final ikmPtr = _allocBytesOrSentinel(ikm);
    final sidPtr = _allocBytesOrSentinel(sessionId);
    final outKey = calloc<Uint8>(wspFrameMacKeyLen);
    try {
      final rc = _bindings.deriveFrameMacKey(
        ikmPtr, ikm.length,
        sidPtr, sessionId.length,
        authEpoch,
        outKey,
      );
      if (rc < 0) {
        throw WspException.fromRc(rc, 'wsp_derive_frame_mac_key');
      }
      return Uint8List.fromList(outKey.asTypedList(wspFrameMacKeyLen));
    } finally {
      calloc.free(ikmPtr);
      calloc.free(sidPtr);
      calloc.free(outKey);
    }
  }

  Uint8List frameMacTag({
    required Uint8List key32,
    required Uint8List sessionId,
    required int authEpoch,
    required int direction,
    required Uint8List headerAndPayload,
  }) {
    if (key32.length != wspFrameMacKeyLen) {
      throw ArgumentError('key32 must be exactly $wspFrameMacKeyLen bytes');
    }
    final keyPtr = _allocBytesOrSentinel(key32);
    final sidPtr = _allocBytesOrSentinel(sessionId);
    final dataPtr = _allocBytesOrSentinel(headerAndPayload);
    final outTag = calloc<Uint8>(wspFrameMacTagLen);
    try {
      final rc = _bindings.frameMacTag(
        keyPtr,
        sidPtr, sessionId.length,
        authEpoch,
        direction,
        dataPtr, headerAndPayload.length,
        outTag,
      );
      if (rc < 0) {
        throw WspException.fromRc(rc, 'wsp_frame_mac_tag');
      }
      return Uint8List.fromList(outTag.asTypedList(wspFrameMacTagLen));
    } finally {
      calloc.free(keyPtr);
      calloc.free(sidPtr);
      calloc.free(dataPtr);
      calloc.free(outTag);
    }
  }

  bool frameMacVerify({
    required Uint8List key32,
    required Uint8List sessionId,
    required int authEpoch,
    required int direction,
    required Uint8List headerAndPayload,
    required Uint8List tag16,
  }) {
    if (key32.length != wspFrameMacKeyLen) {
      throw ArgumentError('key32 must be exactly $wspFrameMacKeyLen bytes');
    }
    if (tag16.length != wspFrameMacTagLen) {
      throw ArgumentError('tag16 must be exactly $wspFrameMacTagLen bytes');
    }
    final keyPtr = _allocBytesOrSentinel(key32);
    final sidPtr = _allocBytesOrSentinel(sessionId);
    final dataPtr = _allocBytesOrSentinel(headerAndPayload);
    final tagPtr = _allocBytesOrSentinel(tag16);
    try {
      final rc = _bindings.frameMacVerify(
        keyPtr,
        sidPtr, sessionId.length,
        authEpoch,
        direction,
        dataPtr, headerAndPayload.length,
        tagPtr,
      );
      if (rc == 1) return true;
      if (rc == wspErrAuthFailed) return false;
      throw WspException.fromRc(rc, 'wsp_frame_mac_verify');
    } finally {
      calloc.free(keyPtr);
      calloc.free(sidPtr);
      calloc.free(dataPtr);
      calloc.free(tagPtr);
    }
  }

  // Hyper-Frontier ABI v1.3 wrappers (25..=32)

  WspSuperCodecResult supercodecEncode(Uint8List input) {
    final inPtr = _allocBytesOrSentinel(input);
    final modePtr = calloc<Uint8>();
    try {
      final bytes = _callGrowingBuffer(
        'wsp_supercodec_encode',
        input.length + 64,
        (outBuf, outCap) => _bindings.supercodecEncode(
          inPtr,
          input.length,
          outBuf,
          outCap,
          modePtr,
        ),
      );
      return WspSuperCodecResult(bytes: bytes, mode: modePtr.value);
    } finally {
      calloc.free(inPtr);
      calloc.free(modePtr);
    }
  }

  Uint8List supercodecDecode(
    Uint8List wire, {
    int maxOutLen = _defaultMaxBufferBytes,
  }) {
    final inPtr = _allocBytesOrSentinel(wire);
    try {
      final initial = wire.length * 4 < 256 ? 256 : wire.length * 4;
      return _callGrowingBuffer(
        'wsp_supercodec_decode',
        initial > maxOutLen ? maxOutLen : initial,
        (outBuf, outCap) => _bindings.supercodecDecode(
          inPtr,
          wire.length,
          maxOutLen,
          outBuf,
          outCap,
        ),
        maxCap: maxOutLen,
      );
    } finally {
      calloc.free(inPtr);
    }
  }

  int privacyQuantizeLen(int rawLen, {int kMinShift = 4, int sigBits = 0}) =>
      _bindings.privacyQuantizeLen(rawLen, kMinShift, sigBits);

  Uint8List privacyPadFrame(
    Uint8List payload, {
    int kMinShift = 4,
    int sigBits = 0,
  }) {
    final target = privacyQuantizeLen(payload.length + 2, kMinShift: kMinShift, sigBits: sigBits);
    final inPtr = _allocBytesOrSentinel(payload);
    try {
      return _callGrowingBuffer(
        'wsp_privacy_pad_frame',
        target < 64 ? 64 : target,
        (outBuf, outCap) => _bindings.privacyPadFrame(
          inPtr,
          payload.length,
          kMinShift,
          sigBits,
          outBuf,
          outCap,
        ),
      );
    } finally {
      calloc.free(inPtr);
    }
  }

  Uint8List privacyUnpadFrame(Uint8List frame) {
    final inPtr = _allocBytesOrSentinel(frame);
    try {
      return _callGrowingBuffer(
        'wsp_privacy_unpad_frame',
        frame.length < 64 ? 64 : frame.length,
        (outBuf, outCap) => _bindings.privacyUnpadFrame(
          inPtr,
          frame.length,
          outBuf,
          outCap,
        ),
      );
    } finally {
      calloc.free(inPtr);
    }
  }

  Uint8List aiEncodeToken({
    required int streamId,
    required int tokenSeq,
    required int tokenId,
    int lane = WspAiLane.tokenStream,
    int finish = WspAiFinishReason.none,
    String text = '',
  }) {
    final textBytes = Uint8List.fromList(utf8.encode(text));
    final textPtr = _allocBytesOrSentinel(textBytes);
    try {
      return _callGrowingBuffer(
        'wsp_ai_encode_token',
        textBytes.length + 32,
        (outBuf, outCap) => _bindings.aiEncodeToken(
          streamId,
          tokenSeq,
          tokenId,
          lane,
          finish,
          textPtr,
          textBytes.length,
          outBuf,
          outCap,
        ),
      );
    } finally {
      calloc.free(textPtr);
    }
  }

  WspAiToken aiDecodeToken(Uint8List wire) {
    final wirePtr = _allocBytesOrSentinel(wire);
    final outStreamId = calloc<Uint32>();
    final outTokenSeq = calloc<Uint32>();
    final outTokenId = calloc<Uint32>();
    final outLane = calloc<Uint8>();
    final outFlags = calloc<Uint8>();
    try {
      final textBytes = _callGrowingBuffer(
        'wsp_ai_decode_token',
        wire.length < 64 ? 64 : wire.length,
        (outBuf, outCap) => _bindings.aiDecodeToken(
          wirePtr,
          wire.length,
          outStreamId,
          outTokenSeq,
          outTokenId,
          outLane,
          outFlags,
          outBuf,
          outCap,
        ),
      );
      return WspAiToken(
        streamId: outStreamId.value,
        tokenSeq: outTokenSeq.value,
        tokenId: outTokenId.value,
        lane: outLane.value,
        finish: outFlags.value,
        text: utf8.decode(textBytes),
      );
    } finally {
      calloc.free(wirePtr);
      calloc.free(outStreamId);
      calloc.free(outTokenSeq);
      calloc.free(outTokenId);
      calloc.free(outLane);
      calloc.free(outFlags);
    }
  }

  String pqRatchetSelfTestJson() {
    final bytes = _callGrowingBuffer(
      'wsp_pq_ratchet_self_test',
      4096,
      (outBuf, outCap) => _bindings.pqRatchetSelfTest(outBuf, outCap),
    );
    return utf8.decode(bytes);
  }
}

// -----------------------------------------------------------------------------
// Live Post-Quantum QUIC wsp/1 Client
// -----------------------------------------------------------------------------

class WspQuicClient implements Finalizable {
  final WspBindings _bindings;
  late final NativeFinalizer _finalizer;
  Pointer<Void> _handle;

  WspQuicClient._(this._bindings, this._handle) {
    _finalizer = NativeFinalizer(_bindings.clientClosePtr.cast());
    _finalizer.attach(this, _handle, detach: this);
  }

  /// Connect to a live Post-Quantum QUIC `wsp/1` server.
  static WspQuicClient connectQuic({
    required String address,
    required String token,
    Uint8List? caDerOrPem,
    int timeoutMs = 5000,
    WspBindings? bindings,
    String? libraryPath,
  }) {
    final b = bindings ?? WspBindings.open(libraryPath: libraryPath);
    final addrPtr = address.toNativeUtf8();
    final tokenPtr = token.toNativeUtf8();
    final Pointer<Uint8> caPtr = (caDerOrPem == null || caDerOrPem.isEmpty)
        ? nullptr
        : _allocBytesOrSentinel(caDerOrPem);
    try {
      final handle = b.clientConnectQuic(
        addrPtr,
        tokenPtr,
        caPtr,
        caDerOrPem?.length ?? 0,
        timeoutMs,
      );
      if (handle == nullptr) {
        throw WspException(-100, 'wsp_client_connect_quic failed for address: $address');
      }
      return WspQuicClient._(b, handle);
    } finally {
      calloc.free(addrPtr);
      calloc.free(tokenPtr);
      if (caPtr != nullptr) {
        calloc.free(caPtr);
      }
    }
  }

  bool get isOpen => _handle != nullptr;

  String tlsInfoJson() {
    final h = _requireHandle();
    final bytes = _callGrowingBuffer(
      'wsp_client_tls_info',
      1024,
      (outBuf, outCap) => _bindings.clientTlsInfo(h, outBuf, outCap),
    );
    return utf8.decode(bytes);
  }

  String invokeAction({
    required String opId,
    required String action,
    String payloadJson = '{}',
  }) {
    final h = _requireHandle();
    final opPtr = opId.toNativeUtf8();
    final actPtr = action.toNativeUtf8();
    final payPtr = payloadJson.toNativeUtf8();
    try {
      final bytes = _callGrowingBuffer(
        'wsp_client_invoke_action',
        4096,
        (outBuf, outCap) => _bindings.clientInvokeAction(h, opPtr, actPtr, payPtr, outBuf, outCap),
      );
      return utf8.decode(bytes);
    } finally {
      calloc.free(opPtr);
      calloc.free(actPtr);
      calloc.free(payPtr);
    }
  }

  String snapshotQuotes() {
    final h = _requireHandle();
    final bytes = _callGrowingBuffer(
      'wsp_client_snapshot_quotes',
      8192,
      (outBuf, outCap) => _bindings.clientSnapshotQuotes(h, outBuf, outCap),
    );
    return utf8.decode(bytes);
  }

  void close() {
    if (_handle != nullptr) {
      _finalizer.detach(this);
      _bindings.clientClose(_handle);
      _handle = nullptr;
    }
  }

  Pointer<Void> _requireHandle() {
    if (_handle == nullptr) {
      throw const WspException(-101, 'WspQuicClient handle is already closed');
    }
    return _handle;
  }
}

// -----------------------------------------------------------------------------
// Live Greenfield WSP-TP UDP Server & Client (Exports 18..=24)
// -----------------------------------------------------------------------------

class WspTpServer implements Finalizable {
  final WspBindings _bindings;
  late final NativeFinalizer _finalizer;
  Pointer<Void> _handle;

  WspTpServer._(this._bindings, this._handle) {
    _finalizer = NativeFinalizer(_bindings.tpServerClosePtr.cast());
    _finalizer.attach(this, _handle, detach: this);
  }

  static WspTpServer start({
    String bindAddress = '127.0.0.1:0',
    bool fecEnabled = true,
    bool coalescing = true,
    WspBindings? bindings,
    String? libraryPath,
  }) {
    final b = bindings ?? WspBindings.open(libraryPath: libraryPath);
    final addrPtr = bindAddress.toNativeUtf8();
    try {
      final handle = b.tpServerStart(
        addrPtr,
        fecEnabled ? 1 : 0,
        coalescing ? 1 : 0,
      );
      if (handle == nullptr) {
        throw WspException(wspErrNetwork, 'wsp_tp_server_start failed for $bindAddress');
      }
      return WspTpServer._(b, handle);
    } finally {
      calloc.free(addrPtr);
    }
  }

  bool get isOpen => _handle != nullptr;

  String localAddr() {
    final h = _requireHandle();
    final bytes = _callGrowingBuffer(
      'wsp_tp_server_local_addr',
      128,
      (outBuf, outCap) => _bindings.tpServerLocalAddr(h, outBuf, outCap),
    );
    return utf8.decode(bytes);
  }

  void close() {
    if (_handle != nullptr) {
      _finalizer.detach(this);
      _bindings.tpServerClose(_handle);
      _handle = nullptr;
    }
  }

  Pointer<Void> _requireHandle() {
    if (_handle == nullptr) {
      throw const WspException(-102, 'WspTpServer handle is already closed');
    }
    return _handle;
  }
}

class WspTpClient implements Finalizable {
  final WspBindings _bindings;
  late final NativeFinalizer _finalizer;
  Pointer<Void> _handle;

  WspTpClient._(this._bindings, this._handle) {
    _finalizer = NativeFinalizer(_bindings.tpClientClosePtr.cast());
    _finalizer.attach(this, _handle, detach: this);
  }

  static WspTpClient connect({
    required String address,
    bool fecEnabled = true,
    bool coalescing = true,
    int timeoutMs = 5000,
    WspBindings? bindings,
    String? libraryPath,
  }) {
    final b = bindings ?? WspBindings.open(libraryPath: libraryPath);
    final addrPtr = address.toNativeUtf8();
    try {
      final handle = b.tpClientConnect(
        addrPtr,
        fecEnabled ? 1 : 0,
        coalescing ? 1 : 0,
        timeoutMs,
      );
      if (handle == nullptr) {
        throw WspException(wspErrNetwork, 'wsp_tp_client_connect failed for $address');
      }
      return WspTpClient._(b, handle);
    } finally {
      calloc.free(addrPtr);
    }
  }

  bool get isOpen => _handle != nullptr;

  String diagnosticsJson() {
    final h = _requireHandle();
    final bytes = _callGrowingBuffer(
      'wsp_tp_client_diagnostics',
      4096,
      (outBuf, outCap) => _bindings.tpClientDiagnostics(h, outBuf, outCap),
    );
    return utf8.decode(bytes);
  }

  Uint8List echo(Uint8List msg) {
    final h = _requireHandle();
    final inPtr = _allocBytesOrSentinel(msg);
    try {
      return _callGrowingBuffer(
        'wsp_tp_client_echo',
        msg.length + 64 < 4096 ? 4096 : msg.length + 64,
        (outBuf, outCap) => _bindings.tpClientEcho(h, inPtr, msg.length, outBuf, outCap),
      );
    } finally {
      calloc.free(inPtr);
    }
  }

  void close() {
    if (_handle != nullptr) {
      _finalizer.detach(this);
      _bindings.tpClientClose(_handle);
      _handle = nullptr;
    }
  }

  Pointer<Void> _requireHandle() {
    if (_handle == nullptr) {
      throw const WspException(-103, 'WspTpClient handle is already closed');
    }
    return _handle;
  }
}
