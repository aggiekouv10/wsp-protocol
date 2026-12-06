# frozen_string_literal: true

require "fiddle"
require "fiddle/import"
require "json"
require "rbconfig"

# Zero-dependency Ruby stdlib Fiddle FFI bindings for the WSP (`wsp/1`) & `WSP-TP`
# Universal C-ABI v1.3 (`32` exports, `0x00010003`, `caps = 0x3F`)
# (`wsp.dll` / `libwsp.so` / `libwsp.dylib`), covering wire framing, QuoteDelta,
# RFC 1951 deflate, HKDF/HMAC-SHA256 frame MAC, FIPS 204 ML-DSA-65 PQ selfcheck,
# live Post-Quantum QUIC `wsp/1`, live `WSP-TP` UDP (`X25519 + ML-KEM-768` + Cauchy FEC),
# `LzRansSuperCodec`, Padme-Geodesic `PrivacyShaper`, `AiTokenFrame`, and `PqDoubleRatchet`.
module Wsp
  ABI_VERSION = 0x00010003
  WIRE_VERSION_V1 = 0x02
  FRAME_MAC_KEY_LEN = 32
  FRAME_MAC_TAG_LEN = 16
  DEFAULT_MAX_FRAME_BYTES = 262_144

  ERR_NULL_PTR = -1
  ERR_CAP_TOO_SMALL = -2
  ERR_INVALID_INPUT = -3
  ERR_AUTH_FAILED = -4
  ERR_NETWORK = -5

  module Capabilities
    CODEC = 1 << 0
    PQ_TOKENS = 1 << 1
    QUIC_CLIENT = 1 << 2
    BATCH_DELTA = 1 << 3
    WSP_TP = 1 << 4
    HYPER_FRONTIER = 1 << 5
    ALL_V1_3 = 0x3F
  end

  module SuperCodecMode
    RAW_BYPASS = 0
    ORDER0_RANS = 1
    DELTA_ZIGZAG_RANS = 2
    LZ77_MULTI_RANS = 3
  end

  module AiLane
    CRITICAL_CONTROL = 0
    TOKEN_STREAM = 1
    AGENT_RPC = 2
    BULK_TENSOR = 3
  end

  module AiFinishReason
    NONE = 0
    STOP = 1
    LENGTH = 2
    TOOL_CALL = 3
    CANCELLED = 4
    ERROR = 5
  end

  module Flags
    NONE = 0x00
    HAS_EXTENSIONS = 0x01
    BINARY_PAYLOAD = 0x02
    COMPRESSED = 0x04
    DELTA_RECORD = 0x08
    INTERACTIVE_PRIORITY = 0x10
    AUTHENTICATED_MAC = 0x20
  end

  module MsgType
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
  end

  module MacDirection
    CLIENT_TO_SERVER = 0x01
    SERVER_TO_CLIENT = 0x02
  end

  DecodedFrame = Struct.new(:msg_type, :flags, :stream_op_id, :epoch_seq, :payload, keyword_init: true)
  QuoteFields = Struct.new(:bid, :ask, :last, :vol, :ts, :seq, keyword_init: true)
  AiToken = Struct.new(:stream_id, :token_seq, :token_id, :lane, :finish, :text, keyword_init: true)

  class Error < StandardError
    attr_reader :code

    def initialize(code, message)
      @code = code
      super("WSP native error (#{code}): #{message}")
    end
  end

  def self.platform_lib_names
    case RbConfig::CONFIG["host_os"]
    when /mswin|mingw|cygwin/i
      ["wsp.dll", "libwsp.dll"]
    when /darwin/i
      ["libwsp.dylib", "wsp.dylib"]
    else
      ["libwsp.so", "wsp.so"]
    end
  end

  def self.find_library(lib_path = nil)
    if lib_path
      raise Errno::ENOENT, "Explicit WSP library not found: #{lib_path}" unless File.file?(lib_path)

      return File.expand_path(lib_path)
    end

    env_path = ENV["WSP_LIB_PATH"]
    if env_path && !env_path.empty?
      raise Errno::ENOENT, "WSP_LIB_PATH not found: #{env_path}" unless File.file?(env_path)

      return File.expand_path(env_path)
    end

    here = File.expand_path(__dir__)
    repo_root = File.expand_path("../../..", here)
    names = platform_lib_names
    search_dirs = [
      File.join(repo_root, "target", "release"),
      File.join(repo_root, "target", "debug"),
      File.join(Dir.pwd, "target", "release"),
      File.join(Dir.pwd, "target", "debug"),
      here,
      File.expand_path("../../c", here)
    ]

    search_dirs.each do |dir|
      names.each do |name|
        candidate = File.join(dir, name)
        return candidate if File.file?(candidate)
      end
    end

    names.first
  end

  # High-level wrapper over the native `wsp/1` C-ABI library.
  class Codec
    attr_reader :lib_path

    def initialize(lib_path: nil)
      @lib_path = Wsp.find_library(lib_path)
      @handle = Fiddle.dlopen(@lib_path)
      @empty_sentinel = Fiddle::Pointer.malloc(1, Fiddle::RUBY_FREE)
      bind_core_symbols
      bind_quic_symbols
      bind_tp_symbols
      bind_frontier_symbols
    end

    def abi_version
      @fn_abi_version.call
    end

    def abi_capabilities
      return 0 unless @fn_abi_capabilities

      @fn_abi_capabilities.call
    end

    def supports_quic_client?
      !@fn_client_connect_quic.nil?
    end

    def supports_wsp_tp?
      !@fn_tp_server_start.nil? && !@fn_tp_client_connect.nil?
    end

    def supports_hyper_frontier?
      !@fn_supercodec_encode.nil? && !@fn_pq_ratchet_self_test.nil?
    end

    def pq_selfcheck
      @fn_pq_selfcheck.call == 1
    end

    def encode_frame_v1(msg_type, flags, stream_op_id, epoch_seq, payload = "")
      raw = payload.to_s.b
      cap = [[raw.bytesize + 64, 256].max, DEFAULT_MAX_FRAME_BYTES].min
      out_buf = +"\0" * cap
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      rc = @fn_encode_frame_v1.call(
        msg_type & 0xFF,
        flags & 0xFF,
        stream_op_id,
        epoch_seq,
        in_ptr,
        raw.bytesize,
        Fiddle::Pointer[out_buf],
        cap
      )
      raise Error.new(rc, "wsp_encode_frame_v1 failed") if rc < 0

      out_buf.byteslice(0, rc)
    end

    def decode_frame_v1(frame_bytes, max_payload_cap = DEFAULT_MAX_FRAME_BYTES)
      raw = frame_bytes.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      out_mt = +"\0"
      out_fl = +"\0"
      out_op = +"\0" * 8
      out_seq = +"\0" * 8
      cap = [max_payload_cap, raw.bytesize, 1].max
      out_payload = +"\0" * cap

      rc = @fn_decode_frame_v1.call(
        in_ptr,
        raw.bytesize,
        Fiddle::Pointer[out_mt],
        Fiddle::Pointer[out_fl],
        Fiddle::Pointer[out_op],
        Fiddle::Pointer[out_seq],
        Fiddle::Pointer[out_payload],
        cap
      )
      raise Error.new(rc, "wsp_decode_frame_v1 failed") if rc < 0

      DecodedFrame.new(
        msg_type: out_mt.unpack1("C"),
        flags: out_fl.unpack1("C"),
        stream_op_id: out_op.unpack1("Q<"),
        epoch_seq: out_seq.unpack1("Q<"),
        payload: out_payload.byteslice(0, rc)
      )
    end

    def encode_quote_delta(prev_bid, prev_ask, prev_last, prev_vol, prev_ts, prev_seq,
                           bid, ask, last, vol, ts, seq, out_cap: 128)
      out_buf = +"\0" * out_cap
      rc = @fn_encode_quote_delta.call(
        prev_bid, prev_ask, prev_last, prev_vol, prev_ts, prev_seq,
        bid, ask, last, vol, ts, seq,
        Fiddle::Pointer[out_buf], out_cap
      )
      raise Error.new(rc, "wsp_encode_quote_delta failed") if rc < 0

      out_buf.byteslice(0, rc)
    end

    def decode_quote_delta(delta_bytes, prev_bid, prev_ask, prev_last, prev_vol, prev_ts, prev_seq)
      raw = delta_bytes.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      o_bid = +"\0" * 8
      o_ask = +"\0" * 8
      o_last = +"\0" * 8
      o_vol = +"\0" * 8
      o_ts = +"\0" * 8
      o_seq = +"\0" * 8

      rc = @fn_decode_quote_delta.call(
        in_ptr, raw.bytesize,
        prev_bid, prev_ask, prev_last, prev_vol, prev_ts, prev_seq,
        Fiddle::Pointer[o_bid], Fiddle::Pointer[o_ask], Fiddle::Pointer[o_last],
        Fiddle::Pointer[o_vol], Fiddle::Pointer[o_ts], Fiddle::Pointer[o_seq]
      )
      raise Error.new(rc, "wsp_decode_quote_delta failed") if rc < 0

      QuoteFields.new(
        bid: o_bid.unpack1("q<"),
        ask: o_ask.unpack1("q<"),
        last: o_last.unpack1("q<"),
        vol: o_vol.unpack1("Q<"),
        ts: o_ts.unpack1("Q<"),
        seq: o_seq.unpack1("Q<")
      )
    end

    def deflate_compress(msg_type, data)
      raw = data.to_s.b
      cap = [raw.bytesize + 128, 1024].max
      out_buf = +"\0" * cap
      flag_buf = +"\0"
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      rc = @fn_deflate_compress.call(
        msg_type & 0xFF,
        in_ptr,
        raw.bytesize,
        Fiddle::Pointer[out_buf],
        cap,
        Fiddle::Pointer[flag_buf]
      )
      raise Error.new(rc, "wsp_deflate_compress failed") if rc < 0

      [out_buf.byteslice(0, rc), flag_buf.unpack1("C") != 0]
    end

    def deflate_decompress(data, out_cap: DEFAULT_MAX_FRAME_BYTES)
      raw = data.to_s.b
      out_buf = +"\0" * out_cap
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      rc = @fn_deflate_decompress.call(in_ptr, raw.bytesize, Fiddle::Pointer[out_buf], out_cap)
      raise Error.new(rc, "wsp_deflate_decompress failed") if rc < 0

      out_buf.byteslice(0, rc)
    end

    def derive_frame_mac_key(ikm, session_id, auth_epoch)
      ikm_b = ikm.to_s.b
      sid_b = session_id.to_s.b
      out_key = +"\0" * FRAME_MAC_KEY_LEN
      rc = @fn_derive_frame_mac_key.call(
        ikm_b.empty? ? @empty_sentinel : Fiddle::Pointer[ikm_b],
        ikm_b.bytesize,
        sid_b.empty? ? @empty_sentinel : Fiddle::Pointer[sid_b],
        sid_b.bytesize,
        auth_epoch,
        Fiddle::Pointer[out_key]
      )
      raise Error.new(rc, "wsp_derive_frame_mac_key failed") if rc < 0

      out_key
    end

    def frame_mac_tag(key32, session_id, auth_epoch, direction, header_and_payload)
      key_b = key32.to_s.b
      raise ArgumentError, "key32 must be #{FRAME_MAC_KEY_LEN} bytes" unless key_b.bytesize == FRAME_MAC_KEY_LEN

      sid_b = session_id.to_s.b
      hp_b = header_and_payload.to_s.b
      out_tag = +"\0" * FRAME_MAC_TAG_LEN
      rc = @fn_frame_mac_tag.call(
        Fiddle::Pointer[key_b],
        sid_b.empty? ? @empty_sentinel : Fiddle::Pointer[sid_b],
        sid_b.bytesize,
        auth_epoch,
        direction & 0xFF,
        hp_b.empty? ? @empty_sentinel : Fiddle::Pointer[hp_b],
        hp_b.bytesize,
        Fiddle::Pointer[out_tag]
      )
      raise Error.new(rc, "wsp_frame_mac_tag failed") if rc < 0

      out_tag
    end

    def frame_mac_verify(key32, session_id, auth_epoch, direction, header_and_payload, tag16)
      key_b = key32.to_s.b
      tag_b = tag16.to_s.b
      raise ArgumentError, "key32 must be #{FRAME_MAC_KEY_LEN} bytes" unless key_b.bytesize == FRAME_MAC_KEY_LEN
      return false unless tag_b.bytesize == FRAME_MAC_TAG_LEN

      sid_b = session_id.to_s.b
      hp_b = header_and_payload.to_s.b
      rc = @fn_frame_mac_verify.call(
        Fiddle::Pointer[key_b],
        sid_b.empty? ? @empty_sentinel : Fiddle::Pointer[sid_b],
        sid_b.bytesize,
        auth_epoch,
        direction & 0xFF,
        hp_b.empty? ? @empty_sentinel : Fiddle::Pointer[hp_b],
        hp_b.bytesize,
        Fiddle::Pointer[tag_b]
      )
      return true if rc == 1
      return false if rc == ERR_AUTH_FAILED

      raise Error.new(rc, "wsp_frame_mac_verify failed")
    end

    # =========================================================================
    # Hyper-Frontier ABI v1.3 Wrappers (Exports 25..=32)
    # =========================================================================

    def supercodec_encode(data)
      require_frontier!
      raw = data.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      mode_buf = +"\0"
      cap = [raw.bytesize + 64, 256].max
      loop do
        out_buf = +"\0" * cap
        rc = @fn_supercodec_encode.call(in_ptr, raw.bytesize, Fiddle::Pointer[out_buf], cap, Fiddle::Pointer[mode_buf])
        if rc == ERR_CAP_TOO_SMALL && cap < 16_777_216
          cap = [cap * 2, 16_777_216].min
          next
        end
        raise Error.new(rc, "wsp_supercodec_encode failed") if rc < 0

        return [out_buf.byteslice(0, rc), mode_buf.unpack1("C")]
      end
    end

    def supercodec_decode(wire, max_out_len: DEFAULT_MAX_FRAME_BYTES)
      require_frontier!
      raw = wire.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      cap = [[raw.bytesize * 4, 256].max, max_out_len].min
      loop do
        out_buf = +"\0" * cap
        rc = @fn_supercodec_decode.call(in_ptr, raw.bytesize, max_out_len, Fiddle::Pointer[out_buf], cap)
        if rc == ERR_CAP_TOO_SMALL && cap < max_out_len
          cap = [cap * 2, max_out_len].min
          next
        end
        raise Error.new(rc, "wsp_supercodec_decode failed") if rc < 0

        return out_buf.byteslice(0, rc)
      end
    end

    def privacy_quantize_len(raw_len, k_min_shift: 4, sig_bits: 0)
      require_frontier!
      @fn_privacy_quantize_len.call(raw_len, k_min_shift, sig_bits)
    end

    def privacy_pad_frame(payload, k_min_shift: 4, sig_bits: 0)
      require_frontier!
      raw = payload.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      cap = [privacy_quantize_len(raw.bytesize + 2, k_min_shift: k_min_shift, sig_bits: sig_bits), 64].max
      out_buf = +"\0" * cap
      rc = @fn_privacy_pad_frame.call(in_ptr, raw.bytesize, k_min_shift, sig_bits, Fiddle::Pointer[out_buf], cap)
      raise Error.new(rc, "wsp_privacy_pad_frame failed") if rc < 0

      out_buf.byteslice(0, rc)
    end

    def privacy_unpad_frame(frame)
      require_frontier!
      raw = frame.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      cap = [raw.bytesize, 64].max
      out_buf = +"\0" * cap
      rc = @fn_privacy_unpad_frame.call(in_ptr, raw.bytesize, Fiddle::Pointer[out_buf], cap)
      raise Error.new(rc, "wsp_privacy_unpad_frame failed") if rc < 0

      out_buf.byteslice(0, rc)
    end

    def ai_encode_token(stream_id:, token_seq:, token_id:, text: "", lane: AiLane::TOKEN_STREAM, finish: AiFinishReason::NONE)
      require_frontier!
      raw = text.to_s.encode(Encoding::UTF_8).b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      cap = [raw.bytesize + 32, 64].max
      loop do
        out_buf = +"\0" * cap
        rc = @fn_ai_encode_token.call(
          stream_id, token_seq, token_id, lane & 0xFF, finish & 0xFF,
          in_ptr, raw.bytesize, Fiddle::Pointer[out_buf], cap
        )
        if rc == ERR_CAP_TOO_SMALL && cap < 16_777_216
          cap = [cap * 2, 16_777_216].min
          next
        end
        raise Error.new(rc, "wsp_ai_encode_token failed") if rc < 0

        return out_buf.byteslice(0, rc)
      end
    end

    def ai_decode_token(wire)
      require_frontier!
      raw = wire.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      o_sid = +"\0" * 4
      o_seq = +"\0" * 4
      o_tid = +"\0" * 4
      o_lane = +"\0"
      o_flags = +"\0"
      cap = [raw.bytesize, 64].max
      loop do
        out_text = +"\0" * cap
        rc = @fn_ai_decode_token.call(
          in_ptr, raw.bytesize,
          Fiddle::Pointer[o_sid], Fiddle::Pointer[o_seq], Fiddle::Pointer[o_tid],
          Fiddle::Pointer[o_lane], Fiddle::Pointer[o_flags],
          Fiddle::Pointer[out_text], cap
        )
        if rc == ERR_CAP_TOO_SMALL && cap < 16_777_216
          cap = [cap * 2, 16_777_216].min
          next
        end
        raise Error.new(rc, "wsp_ai_decode_token failed") if rc < 0

        return AiToken.new(
          stream_id: o_sid.unpack1("L<"),
          token_seq: o_seq.unpack1("L<"),
          token_id: o_tid.unpack1("L<"),
          lane: o_lane.unpack1("C"),
          finish: o_flags.unpack1("C"),
          text: out_text.byteslice(0, rc).force_encoding(Encoding::UTF_8)
        )
      end
    end

    def pq_ratchet_self_test
      require_frontier!
      cap = 4096
      loop do
        out_buf = +"\0" * cap
        rc = @fn_pq_ratchet_self_test.call(Fiddle::Pointer[out_buf], cap)
        if rc == ERR_CAP_TOO_SMALL && cap < 4_194_304
          cap = [cap * 2, 4_194_304].min
          next
        end
        raise Error.new(rc, "wsp_pq_ratchet_self_test failed") if rc < 0

        return JSON.parse(out_buf.byteslice(0, rc).force_encoding(Encoding::UTF_8))
      end
    end

    # @api private
    def _tp_server_start(bind_addr, fec_enabled, coalescing)
      require_tp!
      addr_arg = bind_addr.nil? || bind_addr.to_s.empty? ? Fiddle::NULL : bind_addr.to_s
      @fn_tp_server_start.call(addr_arg, fec_enabled ? 1 : 0, coalescing ? 1 : 0)
    end

    # @api private
    def _tp_server_local_addr(server_ptr, out_ptr, cap)
      @fn_tp_server_local_addr.call(server_ptr, out_ptr, cap)
    end

    # @api private
    def _tp_server_close(server_ptr)
      @fn_tp_server_close&.call(server_ptr)
    end

    # @api private
    def _tp_client_connect(addr, fec_enabled, coalescing, timeout_ms)
      require_tp!
      @fn_tp_client_connect.call(addr.to_s, fec_enabled ? 1 : 0, coalescing ? 1 : 0, timeout_ms)
    end

    # @api private
    def _tp_client_diagnostics(client_ptr, out_ptr, cap)
      @fn_tp_client_diagnostics.call(client_ptr, out_ptr, cap)
    end

    # @api private
    def _tp_client_echo(client_ptr, msg_bytes, out_ptr, cap)
      raw = msg_bytes.to_s.b
      in_ptr = raw.empty? ? @empty_sentinel : Fiddle::Pointer[raw]
      @fn_tp_client_echo.call(client_ptr, in_ptr, raw.bytesize, out_ptr, cap)
    end

    # @api private
    def _tp_client_close(client_ptr)
      @fn_tp_client_close&.call(client_ptr)
    end

    # @api private
    def _quic_connect(addr, token, ca_bytes, timeout_ms)
      unless supports_quic_client?
        raise Error.new(ERR_INVALID_INPUT, "Loaded library '#{@lib_path}' does not export wsp_client_connect_quic")
      end

      ca_b = ca_bytes.to_s.b
      ca_ptr = ca_b.empty? ? @empty_sentinel : Fiddle::Pointer[ca_b]
      @fn_client_connect_quic.call(addr.to_s, token.to_s, ca_ptr, ca_b.bytesize, timeout_ms)
    end

    # @api private
    def _quic_tls_info(client_ptr, out_ptr, cap)
      @fn_client_tls_info.call(client_ptr, out_ptr, cap)
    end

    # @api private
    def _quic_invoke_action(client_ptr, op_id, action, payload_json, out_ptr, cap)
      @fn_client_invoke_action.call(client_ptr, op_id.to_s, action.to_s, payload_json.to_s, out_ptr, cap)
    end

    # @api private
    def _quic_snapshot_quotes(client_ptr, out_ptr, cap)
      @fn_client_snapshot_quotes.call(client_ptr, out_ptr, cap)
    end

    # @api private
    def _quic_close(client_ptr)
      @fn_client_close&.call(client_ptr)
    end

    private

    def sym(name, args, ret)
      Fiddle::Function.new(@handle[name], args, ret)
    end

    def optional_sym(name, args, ret)
      Fiddle::Function.new(@handle[name], args, ret)
    rescue Fiddle::DLError
      nil
    end

    def bind_core_symbols
      t = Fiddle
      @fn_abi_version = sym("wsp_abi_version", [], t::TYPE_UINT32_T)
      @fn_encode_frame_v1 = sym(
        "wsp_encode_frame_v1",
        [t::TYPE_UINT8_T, t::TYPE_UINT8_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T,
         t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      @fn_decode_frame_v1 = sym(
        "wsp_decode_frame_v1",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_VOIDP,
         t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      @fn_encode_quote_delta = sym(
        "wsp_encode_quote_delta",
        [t::TYPE_INT64_T, t::TYPE_INT64_T, t::TYPE_INT64_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T,
         t::TYPE_INT64_T, t::TYPE_INT64_T, t::TYPE_INT64_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T,
         t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      @fn_decode_quote_delta = sym(
        "wsp_decode_quote_delta",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T,
         t::TYPE_INT64_T, t::TYPE_INT64_T, t::TYPE_INT64_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T, t::TYPE_UINT64_T,
         t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP],
        t::TYPE_INT32_T
      )
      @fn_deflate_compress = sym(
        "wsp_deflate_compress",
        [t::TYPE_UINT8_T, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP],
        t::TYPE_INT32_T
      )
      @fn_deflate_decompress = sym(
        "wsp_deflate_decompress",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      @fn_derive_frame_mac_key = sym(
        "wsp_derive_frame_mac_key",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_UINT64_T, t::TYPE_VOIDP],
        t::TYPE_INT32_T
      )
      @fn_frame_mac_tag = sym(
        "wsp_frame_mac_tag",
        [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_UINT64_T, t::TYPE_UINT8_T,
         t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP],
        t::TYPE_INT32_T
      )
      @fn_frame_mac_verify = sym(
        "wsp_frame_mac_verify",
        [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_UINT64_T, t::TYPE_UINT8_T,
         t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP],
        t::TYPE_INT32_T
      )
      @fn_pq_selfcheck = sym("wsp_pq_selfcheck", [], t::TYPE_INT32_T)
    end

    def bind_quic_symbols
      t = Fiddle
      @fn_abi_capabilities = optional_sym("wsp_abi_capabilities", [], t::TYPE_UINT64_T)
      c = optional_sym(
        "wsp_client_connect_quic",
        [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_UINT32_T],
        t::TYPE_VOIDP
      )
      ti = optional_sym("wsp_client_tls_info", [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T], t::TYPE_INT32_T)
      ia = optional_sym(
        "wsp_client_invoke_action",
        [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      sq = optional_sym("wsp_client_snapshot_quotes", [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T], t::TYPE_INT32_T)
      cl = optional_sym("wsp_client_close", [t::TYPE_VOIDP], t::TYPE_VOID)

      if c && ti && ia && sq && cl
        @fn_client_connect_quic = c
        @fn_client_tls_info = ti
        @fn_client_invoke_action = ia
        @fn_client_snapshot_quotes = sq
        @fn_client_close = cl
      end
    end

    def bind_tp_symbols
      t = Fiddle
      ss = optional_sym("wsp_tp_server_start", [t::TYPE_VOIDP, t::TYPE_UINT8_T, t::TYPE_UINT8_T], t::TYPE_VOIDP)
      sa = optional_sym("wsp_tp_server_local_addr", [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T], t::TYPE_INT32_T)
      sc = optional_sym("wsp_tp_server_close", [t::TYPE_VOIDP], t::TYPE_VOID)
      cc = optional_sym(
        "wsp_tp_client_connect",
        [t::TYPE_VOIDP, t::TYPE_UINT8_T, t::TYPE_UINT8_T, t::TYPE_UINT32_T],
        t::TYPE_VOIDP
      )
      cd = optional_sym("wsp_tp_client_diagnostics", [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T], t::TYPE_INT32_T)
      ce = optional_sym(
        "wsp_tp_client_echo",
        [t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      cl = optional_sym("wsp_tp_client_close", [t::TYPE_VOIDP], t::TYPE_VOID)

      if ss && sa && sc && cc && cd && ce && cl
        @fn_tp_server_start = ss
        @fn_tp_server_local_addr = sa
        @fn_tp_server_close = sc
        @fn_tp_client_connect = cc
        @fn_tp_client_diagnostics = cd
        @fn_tp_client_echo = ce
        @fn_tp_client_close = cl
      end
    end

    def bind_frontier_symbols
      t = Fiddle
      se = optional_sym(
        "wsp_supercodec_encode",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP],
        t::TYPE_INT32_T
      )
      sd = optional_sym(
        "wsp_supercodec_decode",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      pq = optional_sym(
        "wsp_privacy_quantize_len",
        [t::TYPE_SIZE_T, t::TYPE_UINT32_T, t::TYPE_UINT32_T],
        t::TYPE_SIZE_T
      )
      pp = optional_sym(
        "wsp_privacy_pad_frame",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_UINT32_T, t::TYPE_UINT32_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      pu = optional_sym(
        "wsp_privacy_unpad_frame",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      ae = optional_sym(
        "wsp_ai_encode_token",
        [t::TYPE_UINT32_T, t::TYPE_UINT32_T, t::TYPE_UINT32_T, t::TYPE_UINT8_T, t::TYPE_UINT8_T,
         t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      ad = optional_sym(
        "wsp_ai_decode_token",
        [t::TYPE_VOIDP, t::TYPE_SIZE_T, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP,
         t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_VOIDP, t::TYPE_SIZE_T],
        t::TYPE_INT32_T
      )
      pr = optional_sym("wsp_pq_ratchet_self_test", [t::TYPE_VOIDP, t::TYPE_SIZE_T], t::TYPE_INT32_T)

      if se && sd && pq && pp && pu && ae && ad && pr
        @fn_supercodec_encode = se
        @fn_supercodec_decode = sd
        @fn_privacy_quantize_len = pq
        @fn_privacy_pad_frame = pp
        @fn_privacy_unpad_frame = pu
        @fn_ai_encode_token = ae
        @fn_ai_decode_token = ad
        @fn_pq_ratchet_self_test = pr
      end
    end

    def require_tp!
      return if supports_wsp_tp?

      raise Error.new(ERR_INVALID_INPUT, "Loaded library '#{@lib_path}' does not export WSP-TP symbols (18..=24)")
    end

    def require_frontier!
      return if supports_hyper_frontier?

      raise Error.new(ERR_INVALID_INPUT, "Loaded library '#{@lib_path}' does not export ABI v1.3 Hyper-Frontier symbols (25..=32)")
    end
  end

  # Live Post-Quantum QUIC `wsp/1` client backed by the native C-ABI.
  class QuicClient
    MAX_JSON_BUFFER_BYTES = 4_194_304

    def initialize(codec, client_ptr)
      @codec = codec
      @client_ptr = client_ptr
    end

    def self.connect(addr:, token:, ca_bytes: "", timeout_ms: 5000, lib_path: nil, codec: nil)
      active_codec = codec || Codec.new(lib_path: lib_path)
      ptr = active_codec._quic_connect(addr, token, ca_bytes, timeout_ms)
      raise Error.new(ERR_AUTH_FAILED, "wsp_client_connect_quic failed for '#{addr}'") if ptr.nil? || ptr.null?

      client = new(active_codec, ptr)
      return client unless block_given?

      begin
        yield client
      ensure
        client.close
      end
    end

    def tls_info
      call_json_out("wsp_client_tls_info", 8_192) do |out_ptr, cap|
        @codec._quic_tls_info(@client_ptr, out_ptr, cap)
      end
    end

    def invoke_action(op_id, action, payload)
      payload_json = payload.is_a?(String) ? payload : JSON.generate(payload)
      call_json_out("wsp_client_invoke_action", 32_768) do |out_ptr, cap|
        @codec._quic_invoke_action(@client_ptr, op_id, action, payload_json, out_ptr, cap)
      end
    end

    def snapshot_quotes
      call_json_out("wsp_client_snapshot_quotes", 131_072) do |out_ptr, cap|
        @codec._quic_snapshot_quotes(@client_ptr, out_ptr, cap)
      end
    end

    def close
      return if @client_ptr.nil? || @client_ptr.null?

      ptr = @client_ptr
      @client_ptr = nil
      @codec._quic_close(ptr)
    end

    private

    def require_open!
      raise Error.new(ERR_NULL_PTR, "Wsp::QuicClient is already closed") if @client_ptr.nil? || @client_ptr.null?
    end

    def call_json_out(fn_name, initial_cap)
      require_open!
      cap = initial_cap
      loop do
        buf = +"\0" * cap
        rc = yield(Fiddle::Pointer[buf], cap)
        if rc == ERR_CAP_TOO_SMALL && cap < MAX_JSON_BUFFER_BYTES
          cap = [cap * 2, MAX_JSON_BUFFER_BYTES].min
          next
        end
        raise Error.new(rc, "#{fn_name} failed") if rc < 0

        return JSON.parse(buf.byteslice(0, rc).force_encoding(Encoding::UTF_8))
      end
    end
  end

  # Live greenfield `WSP-TP` UDP server (`X25519 + ML-KEM-768` + Cauchy FEC + GDVC).
  # Wraps C-ABI exports 18..=20.
  class TpServer
    def initialize(codec, server_ptr)
      @codec = codec
      @server_ptr = server_ptr
    end

    def self.start(bind_addr: "127.0.0.1:0", fec: true, coalescing: true, lib_path: nil, codec: nil)
      active_codec = codec || Codec.new(lib_path: lib_path)
      ptr = active_codec._tp_server_start(bind_addr, fec, coalescing)
      raise Error.new(ERR_NETWORK, "wsp_tp_server_start failed for '#{bind_addr}'") if ptr.nil? || ptr.null?

      server = new(active_codec, ptr)
      return server unless block_given?

      begin
        yield server
      ensure
        server.close
      end
    end

    def local_addr
      raise Error.new(ERR_NULL_PTR, "Wsp::TpServer is already closed") if @server_ptr.nil? || @server_ptr.null?

      cap = 128
      loop do
        buf = +"\0" * cap
        rc = @codec._tp_server_local_addr(@server_ptr, Fiddle::Pointer[buf], cap)
        if rc == ERR_CAP_TOO_SMALL && cap < 4096
          cap *= 2
          next
        end
        raise Error.new(rc, "wsp_tp_server_local_addr failed") if rc < 0

        return buf.byteslice(0, rc).force_encoding(Encoding::UTF_8)
      end
    end

    def close
      return if @server_ptr.nil? || @server_ptr.null?

      ptr = @server_ptr
      @server_ptr = nil
      @codec._tp_server_close(ptr)
    end
  end

  # Live greenfield `WSP-TP` UDP client (`X25519 + ML-KEM-768` 1-RTT handshake + Cauchy FEC + GDVC).
  # Wraps C-ABI exports 21..=24.
  class TpClient
    MAX_BUFFER_BYTES = 4_194_304

    def initialize(codec, client_ptr)
      @codec = codec
      @client_ptr = client_ptr
    end

    def self.connect(addr:, fec: true, coalescing: true, timeout_ms: 5000, lib_path: nil, codec: nil)
      active_codec = codec || Codec.new(lib_path: lib_path)
      ptr = active_codec._tp_client_connect(addr, fec, coalescing, timeout_ms)
      raise Error.new(ERR_NETWORK, "wsp_tp_client_connect failed for '#{addr}'") if ptr.nil? || ptr.null?

      client = new(active_codec, ptr)
      return client unless block_given?

      begin
        yield client
      ensure
        client.close
      end
    end

    def diagnostics
      require_open!
      cap = 4096
      loop do
        buf = +"\0" * cap
        rc = @codec._tp_client_diagnostics(@client_ptr, Fiddle::Pointer[buf], cap)
        if rc == ERR_CAP_TOO_SMALL && cap < MAX_BUFFER_BYTES
          cap = [cap * 2, MAX_BUFFER_BYTES].min
          next
        end
        raise Error.new(rc, "wsp_tp_client_diagnostics failed") if rc < 0

        return JSON.parse(buf.byteslice(0, rc).force_encoding(Encoding::UTF_8))
      end
    end

    def echo(payload)
      require_open!
      raw = payload.to_s.b
      cap = [raw.bytesize + 64, 4096].max
      loop do
        buf = +"\0" * cap
        rc = @codec._tp_client_echo(@client_ptr, raw, Fiddle::Pointer[buf], cap)
        if rc == ERR_CAP_TOO_SMALL && cap < MAX_BUFFER_BYTES
          cap = [cap * 2, MAX_BUFFER_BYTES].min
          next
        end
        raise Error.new(rc, "wsp_tp_client_echo failed") if rc < 0

        return buf.byteslice(0, rc)
      end
    end

    def close
      return if @client_ptr.nil? || @client_ptr.null?

      ptr = @client_ptr
      @client_ptr = nil
      @codec._tp_client_close(ptr)
    end

    private

    def require_open!
      raise Error.new(ERR_NULL_PTR, "Wsp::TpClient is already closed") if @client_ptr.nil? || @client_ptr.null?
    end
  end
end
