//! # `wsp-compress`
//!
//! Ground-up, zero-dependency, `#![no_std]` (`alloc`), `#![forbid(unsafe_code)]` pure-Rust
//! RFC 1951 (`deflate-raw`) compression and decompression library.
//!
//! ## Security & Engineering Guarantees
//! - **`#![forbid(unsafe_code)]`**: Compiler-enforced memory safety — zero buffer overflows,
//!   zero C/zlib memory-corruption CVEs (such as CVE-2022-37434).
//! - **`#![no_std]` + `alloc`**: Runs seamlessly in WebAssembly, browsers, embedded targets,
//!   and native servers (optional `std` feature enabled by default).
//! - **Zero external dependencies**: Complete RFC 1951 encoder & decoder with zero crate
//!   dependencies.
//! - **Hard Decompression-Bomb Guard**: Every literal push, LZ77 match copy, and stored block
//!   checks `max_output_bytes` *before* allocating or writing bytes, rejecting 100 KB -> 10 GB
//!   bombs immediately with [`CompressError::DecompressionBomb`].
//! - **Built-in CRIME / BREACH Protection**: [`compress_frame_guarded`] and
//!   [`DeflateStreamEncoder::compress_frame`] never compress authentication/secret frames, and
//!   automatically bypass incompressible payloads so outputs never expand.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod bitstream;
mod error;
mod huffman;
mod inflate;
mod lz77;
mod tables;

pub use error::CompressError;
pub use inflate::{inflate_raw_bounded, DeflateStreamDecoder};
pub use lz77::{compress_frame_guarded, deflate_raw, try_compress_frame, DeflateStreamEncoder};
pub use tables::WINDOW_SIZE;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Deterministic PRNG (xorshift64*) with zero external dependencies.
    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn next_usize(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = (self.next_u64() >> 24) as u8;
            }
        }
    }

    #[test]
    fn test_empty_and_small_roundtrips() {
        let empty_compressed = deflate_raw(b"");
        assert_eq!(empty_compressed, &[0x03, 0x00]);
        assert_eq!(inflate_raw_bounded(&empty_compressed, 0).unwrap(), b"");

        for len in 1..=64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            let comp = deflate_raw(&data);
            let dec = inflate_raw_bounded(&comp, data.len()).unwrap();
            assert_eq!(dec, data);
        }

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let comp = deflate_raw(&all_bytes);
        assert_eq!(inflate_raw_bounded(&comp, 256).unwrap(), all_bytes);
    }

    #[test]
    fn test_stored_block_rfc1951_decode_and_validation() {
        // Hand-crafted RFC 1951 Stored block (BFINAL=1, BTYPE=00): "WSP-RFC1951"
        let payload = b"WSP-RFC1951";
        let len = payload.len() as u16;
        let nlen = !len;
        let mut stored = Vec::new();
        stored.push(0x01); // BFINAL=1, BTYPE=00
        stored.extend_from_slice(&len.to_le_bytes());
        stored.extend_from_slice(&nlen.to_le_bytes());
        stored.extend_from_slice(payload);

        let decoded = inflate_raw_bounded(&stored, 1024).unwrap();
        assert_eq!(decoded, payload);

        // Multi-block stored stream: BFINAL=0 followed by BFINAL=1
        let mut multi = Vec::new();
        multi.push(0x00); // BFINAL=0, BTYPE=00
        multi.extend_from_slice(&4u16.to_le_bytes());
        multi.extend_from_slice(&(!4u16).to_le_bytes());
        multi.extend_from_slice(b"ABCD");
        multi.push(0x01); // BFINAL=1, BTYPE=00
        multi.extend_from_slice(&3u16.to_le_bytes());
        multi.extend_from_slice(&(!3u16).to_le_bytes());
        multi.extend_from_slice(b"EFG");
        assert_eq!(inflate_raw_bounded(&multi, 16).unwrap(), b"ABCDEFG");

        // Invalid LEN/NLEN checksum -> InvalidStoredBlock
        let mut bad_nlen = stored.clone();
        bad_nlen[3] ^= 0x01;
        assert_eq!(
            inflate_raw_bounded(&bad_nlen, 1024),
            Err(CompressError::InvalidStoredBlock)
        );

        // Stored block exceeding max_output_bytes -> DecompressionBomb
        assert_eq!(
            inflate_raw_bounded(&stored, payload.len() - 1),
            Err(CompressError::DecompressionBomb)
        );

        // Truncated stored block -> UnexpectedEof
        assert_eq!(
            inflate_raw_bounded(&stored[..stored.len() - 1], 1024),
            Err(CompressError::UnexpectedEof)
        );
    }

    #[test]
    fn test_fixed_huffman_rfc1951_vectors() {
        // Canonical RFC 1951 Fixed Huffman encoding of "Hello, world!" (produced by zlib/deflate-raw)
        let zlib_hello_fixed: &[u8] = &[
            0xF3, 0x48, 0xCD, 0xC9, 0xC9, 0xD7, 0x51, 0x28, 0xCF, 0x2F, 0xCA, 0x49, 0x51, 0x04,
            0x00,
        ];
        assert_eq!(
            inflate_raw_bounded(zlib_hello_fixed, 64).unwrap(),
            b"Hello, world!"
        );

        // Verify Fixed Huffman encoding with overlapping RLE back-references (dist = 1, 2, 3)
        let rle_cases: [&[u8]; 3] = [
            b"aaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"abababababababababababababab",
            b"abcabcabcabcabcabcabcabcabcabc",
        ];
        for case in rle_cases {
            let comp = deflate_raw(case);
            assert!(comp.len() < case.len());
            assert_eq!(inflate_raw_bounded(&comp, case.len()).unwrap(), case);
        }
    }

    #[test]
    fn test_dynamic_huffman_rfc1951_encode_and_decode() {
        // Structured repetitive payload large enough to choose Dynamic Huffman (BTYPE=10).
        let mut payload = Vec::new();
        for i in 0..120 {
            payload.extend_from_slice(
                format!(
                    "{{\"seq\":{i},\"sym\":\"WSP\",\"price\":{:.2},\"qty\":{}}}",
                    100.0 + (i as f64) * 0.25,
                    (i % 7) * 10 + 5
                )
                .as_bytes(),
            );
        }
        let comp = deflate_raw(&payload);
        // Verify first block header has BTYPE == 2 (bits 1..=2 of byte 0 => (comp[0] >> 1) & 0x3 == 2)
        assert_eq!(
            (comp[0] >> 1) & 0x03,
            2,
            "expected Dynamic Huffman (BTYPE=10) for structured payload"
        );
        assert!(comp.len() * 5 < payload.len());
        assert_eq!(inflate_raw_bounded(&comp, payload.len()).unwrap(), payload);

        // Genuine external C-zlib / Node.js `deflateRawSync(..., { level: 9 })` Dynamic Huffman
        // (`BTYPE=10`) vector verifying 100% RFC 1951 wire-level interoperability.
        let external_zlib_dynamic: &[u8] = &[
            117, 211, 177, 106, 195, 64, 16, 132, 225, 62, 143, 113, 181, 8, 218, 149, 52, 115,
            114, 103, 112, 157, 50, 125, 130, 27, 19, 82, 185, 10, 198, 239, 30, 98, 114, 235, 105,
            166, 220, 225, 239, 62, 246, 214, 46, 231, 118, 152, 167, 118, 253, 249, 110, 135, 246,
            246, 126, 58, 182, 169, 125, 254, 141, 177, 230, 235, 54, 79, 237, 227, 250, 245, 127,
            228, 253, 229, 246, 232, 195, 246, 161, 253, 50, 250, 180, 125, 106, 191, 142, 126,
            177, 253, 162, 253, 54, 250, 213, 246, 171, 246, 24, 253, 102, 251, 77, 123, 142, 30,
            182, 135, 246, 125, 244, 180, 61, 181, 223, 71, 223, 109, 223, 165, 199, 60, 250, 221,
            246, 187, 246, 81, 94, 22, 24, 10, 140, 39, 176, 21, 134, 10, 163, 132, 195, 18, 67,
            137, 81, 196, 97, 141, 161, 198, 40, 227, 176, 200, 80, 100, 20, 114, 88, 101, 168, 50,
            74, 57, 44, 51, 148, 25, 197, 28, 214, 25, 234, 140, 114, 14, 11, 13, 133, 102, 65,
            135, 149, 134, 74, 179, 164, 211, 74, 83, 165, 89, 210, 105, 165, 169, 210, 124, 254,
            178, 149, 166, 74, 179, 164, 211, 74, 83, 165, 89, 210, 105, 165, 169, 210, 44, 233,
            180, 210, 84, 105, 150, 116, 90, 105, 170, 52, 75, 58, 173, 52, 85, 154, 37, 157, 86,
            154, 42, 221, 75, 58, 173, 52, 85, 186, 199, 253, 23,
        ];
        assert_eq!((external_zlib_dynamic[0] >> 1) & 0x03, 2);
        let mut expected_external = Vec::new();
        for i in 0..30usize {
            if i > 0 {
                expected_external.push(b'\n');
            }
            expected_external.extend_from_slice(
                format!(
                    "{{\"id\":{i},\"sym\":\"NVDA\",\"bid\":142.{},\"ask\":142.{}}}",
                    50 + i,
                    52 + i
                )
                .as_bytes(),
            );
        }
        assert_eq!(
            inflate_raw_bounded(external_zlib_dynamic, expected_external.len()).unwrap(),
            expected_external
        );

        let mut skewed = Vec::new();
        // Build skewed frequencies (Fibonacci-like) to force code lengths > 9 bits (10..=15 bits),
        // exercising both Kraft length-limiting in the encoder and the slow canonical decoder path!
        let mut count = 1usize;
        let mut prev = 1usize;
        for sym in 0u8..22 {
            for _ in 0..count {
                skewed.push(sym);
            }
            let next = count + prev;
            prev = count;
            count = next;
        }
        // Interleave with distinct literal bytes so LZ77 emits many distinct literal frequencies
        let mut interleaved = Vec::with_capacity(skewed.len());
        let mut rng = Rng::new(0xDEADBEEF);
        interleaved.extend_from_slice(&skewed);
        // Fisher-Yates shuffle so LZ77 cannot collapse all symbols into single matches
        for i in (1..interleaved.len()).rev() {
            let j = rng.next_usize(i + 1);
            interleaved.swap(i, j);
        }

        let comp_skewed = deflate_raw(&interleaved);
        assert_eq!((comp_skewed[0] >> 1) & 0x03, 2);
        let dec_skewed = inflate_raw_bounded(&comp_skewed, interleaved.len()).unwrap();
        assert_eq!(dec_skewed, interleaved);
    }

    #[test]
    fn test_streaming_sliding_window_structured_json_compression() {
        let mut enc = DeflateStreamEncoder::new();
        let mut dec = DeflateStreamDecoder::new();

        let mut total_raw = 0usize;
        let mut total_wire = 0usize;

        for seq in 0..200u64 {
            let msg = format!(
                "{{\"protocol\":\"wsp/1\",\"type\":\"market.quote\",\"venue\":\"WSP-CORE\",\
                \"region\":\"us-east-1\",\"channel\":\"l2.equities.top_of_book\",\
                \"symbol\":\"NVDA-USD\",\"currency\":\"USD\",\"status\":\"OPEN\",\
                \"bid\":{:.2},\"ask\":{:.2},\"bid_size\":{},\"ask_size\":{},\
                \"sequence\":{},\"flags\":\"L2_SNAPSHOT|STRICT_ORDER|LOW_LATENCY\",\
                \"schema_ver\":3,\"ts_ns\":{}}}",
                142.50 + ((seq % 9) as f64) * 0.01,
                142.52 + ((seq % 9) as f64) * 0.01,
                100 + (seq % 5) * 10,
                120 + (seq % 4) * 10,
                10_000 + seq,
                1_700_000_000_000_000_000u64 + seq * 1_000_000,
            );
            let raw = msg.as_bytes();
            let (wire, compressed) = enc.compress_frame(false, raw);
            assert!(compressed, "frame {seq} should compress");
            total_raw += raw.len();
            total_wire += wire.len();

            let decoded = dec.decompress_frame(&wire, 64 * 1024).unwrap();
            assert_eq!(decoded, raw);
        }

        let savings_pct = (1.0 - (total_wire as f64 / total_raw as f64)) * 100.0;
        assert!(
            savings_pct > 93.0,
            "expected >93% compression on repetitive JSON quote stream, got {savings_pct:.2}% ({total_wire}/{total_raw} bytes)"
        );

        // Verify reset() clears sliding windows on both sides and resumes cleanly
        enc.reset();
        dec.reset();
        assert_eq!(dec.history_len(), 0);
        let fresh = b"{\"type\":\"heartbeat\",\"status\":\"ok\",\"node\":\"edge-01\",\"status\":\"ok\"}";
        let (wire, compressed) = enc.compress_frame(false, fresh);
        assert!(compressed);
        assert_eq!(dec.decompress_frame(&wire, 4096).unwrap(), fresh);
    }

    #[test]
    fn test_streaming_window_safe_incompressible_bypass() {
        let mut enc = DeflateStreamEncoder::new();
        let mut dec = DeflateStreamDecoder::new();
        let mut rng = Rng::new(0x1234_5678_9ABC_DEF0);

        let template = b"{\"topic\":\"telemetry\",\"region\":\"us-west-2\",\"metric\":\"latency_us\",\"value\":42,\"host\":\"gw-01\"}";
        let (w1, c1) = enc.compress_frame(false, template);
        assert!(c1);
        assert_eq!(dec.decompress_frame(&w1, 4096).unwrap(), template);

        // Send several incompressible random frames (both < 8 KiB undo-log path and > 8 KiB snapshot path)
        for &len in &[32usize, 512, 10_000] {
            let mut noise = vec![0u8; len];
            rng.fill_bytes(&mut noise);
            let (w_noise, c_noise) = enc.compress_frame(false, &noise);
            assert!(!c_noise, "random {len}-byte payload must bypass compression");
            assert_eq!(w_noise, noise);
        }

        // Send an auth frame (must bypass without mutating window)
        let secret = b"{\"type\":\"auth\",\"token\":\"super-secret-session-token-super-secret-session-token\"}";
        let (w_auth, c_auth) = enc.compress_frame(true, secret);
        assert!(!c_auth);
        assert_eq!(w_auth, secret);

        // Subsequent compressible frame MUST still match against `template` cleanly with zero desync!
        let template2 = b"{\"topic\":\"telemetry\",\"region\":\"us-west-2\",\"metric\":\"latency_us\",\"value\":43,\"host\":\"gw-01\"}";
        let (w2, c2) = enc.compress_frame(false, template2);
        assert!(c2);
        assert!(
            w2.len() < 30,
            "expected sliding window match against frame 1 after bypass rollbacks, got {} bytes",
            w2.len()
        );
        assert_eq!(dec.decompress_frame(&w2, 4096).unwrap(), template2);
    }

    #[test]
    fn test_decompression_bomb_1mb_zeros_rejected_immediately() {
        let one_mb = 1024 * 1024;
        let zeros = vec![0u8; one_mb];
        let bomb = deflate_raw(&zeros);

        // 1 MiB of zeros compresses to ~1 KB with Dynamic Huffman (>500:1 expansion ratio!)
        assert!(
            bomb.len() < 2048,
            "expected 1 MiB zeros to compress to ~1 KB, got {} bytes",
            bomb.len()
        );

        // Hard 64 KiB cap MUST reject immediately with DecompressionBomb
        assert_eq!(
            inflate_raw_bounded(&bomb, 64 * 1024),
            Err(CompressError::DecompressionBomb)
        );

        // Exact boundary verification: 1 MiB - 1 fails, exact 1 MiB succeeds
        assert_eq!(
            inflate_raw_bounded(&bomb, one_mb - 1),
            Err(CompressError::DecompressionBomb)
        );
        let ok = inflate_raw_bounded(&bomb, one_mb).unwrap();
        assert_eq!(ok.len(), one_mb);
        assert!(ok.iter().all(|&b| b == 0));

        // Stateful decoder must NOT corrupt its sliding window history when rejecting a bomb
        let mut enc = DeflateStreamEncoder::new();
        let mut dec = DeflateStreamDecoder::new();
        let good_frame = b"{\"ok\":true,\"payload\":\"repeatable-repeatable-repeatable-repeatable\"}";
        let (good_wire, c) = enc.compress_frame(false, good_frame);
        assert!(c);
        assert_eq!(dec.decompress_frame(&good_wire, 4096).unwrap(), good_frame);
        let hist_before = dec.history_len();

        assert_eq!(
            dec.decompress_frame(&bomb, 64 * 1024),
            Err(CompressError::DecompressionBomb)
        );
        assert_eq!(dec.history_len(), hist_before);

        // Next valid frame still decodes cleanly after bomb rejection
        let (good_wire2, c2) = enc.compress_frame(false, good_frame);
        assert!(c2);
        assert_eq!(dec.decompress_frame(&good_wire2, 4096).unwrap(), good_frame);
    }

    #[test]
    fn test_crime_breach_auth_protection_and_no_expansion() {
        let repetitive_secret =
            b"Authorization: Bearer s3cr3t_tok3n_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        // Stateless guarded API: never compresses auth frames
        let (out, compressed) = compress_frame_guarded(true, repetitive_secret);
        assert!(!compressed);
        assert_eq!(out, repetitive_secret);

        // Non-auth frame with same content DOES compress
        let (out_non_auth, compressed_non_auth) = compress_frame_guarded(false, repetitive_secret);
        assert!(compressed_non_auth);
        assert!(out_non_auth.len() < repetitive_secret.len());
        assert_eq!(
            inflate_raw_bounded(&out_non_auth, 4096).unwrap(),
            repetitive_secret
        );

        // Strict try_compress_frame returns AuthCompressionForbidden
        assert_eq!(
            try_compress_frame(true, repetitive_secret),
            Err(CompressError::AuthCompressionForbidden)
        );
        assert!(try_compress_frame(false, repetitive_secret).unwrap().1);

        // Streaming encoder strict & guarded APIs
        let mut enc = DeflateStreamEncoder::new();
        assert_eq!(
            enc.try_compress_frame(true, repetitive_secret),
            Err(CompressError::AuthCompressionForbidden)
        );
        let (s_out, s_comp) = enc.compress_frame(true, repetitive_secret);
        assert!(!s_comp);
        assert_eq!(s_out, repetitive_secret);

        // Incompressible random payload never expands
        let mut rng = Rng::new(0xCAFE_BABE);
        let mut random_payload = vec![0u8; 2048];
        rng.fill_bytes(&mut random_payload);
        let (r_out, r_comp) = compress_frame_guarded(false, &random_payload);
        assert!(!r_comp);
        assert_eq!(r_out, random_payload);
    }

    #[test]
    fn test_all_error_variants_and_display() {
        // UnexpectedEof
        assert_eq!(inflate_raw_bounded(b"", 1024), Err(CompressError::UnexpectedEof));

        // CorruptStream (reserved BTYPE=11 -> 0b0000_0111 = 0x07)
        assert_eq!(
            inflate_raw_bounded(&[0x07], 1024),
            Err(CompressError::CorruptStream)
        );

        // InvalidStoredBlock
        assert_eq!(
            inflate_raw_bounded(&[0x01, 0x05, 0x00, 0x00, 0x00], 1024),
            Err(CompressError::InvalidStoredBlock)
        );

        // InvalidHuffmanTable (BTYPE=10 with hlit = 31 + 257 = 288 > 286)
        assert_eq!(
            inflate_raw_bounded(&[0xFD, 0xFF, 0xFF, 0xFF], 1024),
            Err(CompressError::InvalidHuffmanTable)
        );

        // DistanceOutOfBounds: Fixed Huffman block with literal 'A' then match (len=3, dist=2)
        // BFINAL=1 (1), BTYPE=01 (1,0), 'A'=65 -> 0x30+65 = 0x71 (8b MSB = 01110001 -> LSB 10001110),
        // sym 257 (len=3, 7b MSB = 0000001 -> LSB 1000000), dist code 1 (dist=2, 5b MSB = 00001 -> LSB 10000)
        let mut bw = crate::bitstream::BitWriter::with_capacity(8);
        bw.write_bits_lsb(1, 1); // BFINAL=1
        bw.write_bits_lsb(1, 2); // BTYPE=01
        let (a_code, a_bits) = crate::tables::FIXED_LIT_TABLE[b'A' as usize];
        bw.write_bits_lsb(a_code as u32, a_bits);
        let (l_code, l_bits) = crate::tables::FIXED_LIT_TABLE[257];
        bw.write_bits_lsb(l_code as u32, l_bits);
        bw.write_bits_lsb(crate::tables::FIXED_DIST_TABLE[1] as u32, 5); // dist = 2 > out.len() = 1!
        let (eob_code, eob_bits) = crate::tables::FIXED_LIT_TABLE[256];
        bw.write_bits_lsb(eob_code as u32, eob_bits);
        let bad_dist_stream = bw.finish_final();
        assert_eq!(
            inflate_raw_bounded(&bad_dist_stream, 1024),
            Err(CompressError::DistanceOutOfBounds)
        );

        // Ensure Display works on every variant in both std and no_std
        let all = [
            CompressError::DecompressionBomb,
            CompressError::CorruptStream,
            CompressError::InvalidHuffmanTable,
            CompressError::DistanceOutOfBounds,
            CompressError::UnexpectedEof,
            CompressError::InvalidStoredBlock,
            CompressError::AuthCompressionForbidden,
        ];
        for err in all {
            assert!(!format!("{err}").is_empty());
        }
    }

    #[test]
    fn test_large_multi_block_over_window_size() {
        // 160 KiB mixed payload: repetitive JSON + periodic binary + pseudo-random regions
        let mut data = Vec::with_capacity(160 * 1024);
        let mut rng = Rng::new(0x55AA_1122_3344_7788);

        for chunk in 0..80 {
            match chunk % 3 {
                0 => {
                    for i in 0..30 {
                        data.extend_from_slice(
                            format!("{{\"chunk\":{chunk},\"row\":{i},\"status\":\"ACTIVE\"}}\n")
                                .as_bytes(),
                        );
                    }
                }
                1 => {
                    let mut noise = [0u8; 1024];
                    rng.fill_bytes(&mut noise);
                    data.extend_from_slice(&noise);
                }
                _ => {
                    data.extend(core::iter::repeat_n((chunk as u8).wrapping_mul(13), 1500));
                }
            }
        }

        // Stateless multi-block roundtrip
        let comp = deflate_raw(&data);
        assert!(comp.len() < data.len());
        let dec = inflate_raw_bounded(&comp, data.len()).unwrap();
        assert_eq!(dec, data);

        // Streaming chunked roundtrip across multiple 32 KiB windows
        let mut enc = DeflateStreamEncoder::new();
        let mut sdec = DeflateStreamDecoder::new();
        for slice in data.chunks(4096) {
            let (wire, compressed) = enc.compress_frame(false, slice);
            let out = if compressed {
                sdec.decompress_frame(&wire, slice.len()).unwrap()
            } else {
                wire
            };
            assert_eq!(out, slice);
        }
    }

    #[test]
    fn test_50000_adversarial_corrupt_bitstreams_zero_panics() {
        let mut rng = Rng::new(0xBAD5_EED0_1337_C0DE);
        let cap = 4096usize;

        // Seed corpus of valid compressed frames (Fixed, Dynamic, Stored) to mutate
        let valid_fixed = deflate_raw(b"hello hello hello world world world!");
        let mut json_seed = Vec::new();
        for i in 0..40 {
            json_seed.extend_from_slice(
                format!("{{\"k\":\"v{i}\",\"arr\":[1,2,3,4,5,6,7,8]}}").as_bytes(),
            );
        }
        let valid_dynamic = deflate_raw(&json_seed);
        let mut valid_stored = vec![0x01, 0x05, 0x00, 0xFA, 0xFF];
        valid_stored.extend_from_slice(b"12345");
        let seeds = [&valid_fixed[..], &valid_dynamic[..], &valid_stored[..]];

        let mut stream_dec = DeflateStreamDecoder::new();
        let mut buf = Vec::with_capacity(256);

        for iter in 0..50_000usize {
            buf.clear();
            match iter % 4 {
                0 => {
                    // Pure random adversarial bitstream (0..=128 bytes)
                    let len = rng.next_usize(129);
                    buf.resize(len, 0);
                    rng.fill_bytes(&mut buf);
                }
                1 => {
                    // Mutated valid RFC 1951 frame (1..=4 random byte/bit corruptions)
                    let seed = seeds[iter % seeds.len()];
                    buf.extend_from_slice(seed);
                    let flips = 1 + rng.next_usize(4);
                    for _ in 0..flips {
                        if !buf.is_empty() {
                            let pos = rng.next_usize(buf.len());
                            buf[pos] ^= 1u8 << rng.next_usize(8);
                        }
                    }
                }
                2 => {
                    // Truncated valid frame at random cut point
                    let seed = seeds[iter % seeds.len()];
                    let cut = rng.next_usize(seed.len() + 1);
                    buf.extend_from_slice(&seed[..cut]);
                }
                _ => {
                    // Crafted header byte targeting BTYPE=00/01/10/11 + random payload
                    let len = 1 + rng.next_usize(96);
                    buf.resize(len, 0);
                    rng.fill_bytes(&mut buf);
                    let btype = (rng.next_usize(4) as u8) << 1;
                    let bfinal = rng.next_usize(2) as u8;
                    buf[0] = (buf[0] & 0xF8) | btype | bfinal;
                }
            }

            if let Ok(decoded) = inflate_raw_bounded(&buf, cap) {
                assert!(
                    decoded.len() <= cap,
                    "decoded output exceeded hard cap on iteration {iter}"
                );
            }

            // Periodically exercise stateful decoder on adversarial inputs too
            if iter % 5 == 0 {
                if let Ok(decoded) = stream_dec.decompress_frame(&buf, cap) {
                    assert!(decoded.len() <= cap);
                }
                if iter % 500 == 0 {
                    stream_dec.reset();
                }
            }
        }
    }
}
