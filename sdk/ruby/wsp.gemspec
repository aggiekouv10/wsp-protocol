# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name          = "wsp-protocol"
  spec.version       = "1.0.0"
  spec.authors       = ["WSP Protocol Contributors"]
  spec.summary       = "Zero-dependency Ruby Fiddle FFI SDK for WSP (wsp/1) and Post-Quantum QUIC"
  spec.description   = "Native Fiddle bindings to wsp.dll / libwsp.so / libwsp.dylib supporting wsp/1 framing, QuoteDelta, RFC 1951 deflate, HKDF/HMAC-SHA256 frame MAC, NIST FIPS 204 ML-DSA-65 PQ selfcheck, and live Post-Quantum QUIC wsp/1 connections."
  spec.homepage      = "https://github.com/aggiekouv10/wsp-protocol"
  spec.license       = "MIT"
  spec.required_ruby_version = ">= 3.0.0"

  spec.files         = ["lib/wsp.rb", "wsp.gemspec"]
  spec.require_paths = ["lib"]
end
