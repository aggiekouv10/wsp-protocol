//! Compact 12-byte WSP-TP wire header, zero-nonce AEAD protection, 256-bit SACK,
//! multi-frame coalescing, and FEC payload framing.

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Fixed compact wire header length in bytes.
pub const HEADER_LEN: usize = 12;

/// AEAD authentication tag length in bytes (AES-256-GCM and ChaCha20-Poly1305).
pub const AEAD_TAG_LEN: usize = 16;

/// Total per-packet framing + AEAD tag overhead (12B header + 16B tag = 28B).
pub const PACKET_OVERHEAD_LEN: usize = HEADER_LEN + AEAD_TAG_LEN;

/// WSP-TP wire protocol version encoded in header flag bits `6..=7`.
pub const PROTOCOL_VERSION: u8 = 1;

/// Flag bit 3: payload carries coalesced `[u16 len][msg]` application frames.
pub const FLAG_COALESCED: u8 = 1 << 3;

/// Flag bit 4: payload is prefixed with a 40-byte [`SackFrame`].
pub const FLAG_PIGGYBACK_ACK: u8 = 1 << 4;

/// Flag bit 5: high-priority interactive/control datagram.
pub const FLAG_PRIORITY_HIGH: u8 = 1 << 5;

/// Fixed byte length of a 256-bit compact [`SackFrame`] (`4B largest_acked + 4B ack_delay_us + 32B bitmap`).
pub const SACK_FRAME_LEN: usize = 40;

/// Fixed byte length of a data packet's FEC tag (`block_id: u32, shard_idx: u8, block_k: u8`).
pub const FEC_DATA_TAG_LEN: usize = 6;

/// Fixed byte length of an FEC repair packet's compact header.
pub const FEC_REPAIR_HDR_LEN: usize = 8;

/// Default maximum UDP datagram payload size for coalesced batching (IPv6-safe MTU).
pub const MAX_COALESCED_DATAGRAM: usize = 1200;

/// Hard safety cap on the number of coalesced sub-frames unpacked from a single datagram
/// to prevent empty-frame packet amplification DoS.
const MAX_COALESCED_FRAMES: usize = 1024;

/// Maximum 6-bit stream ID (`0..=63`).
pub const MAX_STREAM_ID: u8 = 63;

/// Maximum 2-bit scheduling lane (`0..=3`).
pub const MAX_LANE: u8 = 3;

/// Wire and AEAD packet processing errors (all fail-closed).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PacketError {
    #[error("packet truncated: got {got} bytes, need at least {need}")]
    Truncated { got: usize, need: usize },

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown packet kind: {0}")]
    UnknownPacketKind(u8),

    #[error("payload length mismatch: header declares {declared}B, wire holds {actual}B")]
    LengthMismatch { declared: usize, actual: usize },

    #[error("payload too large for 16-bit wire length: {len}B (max {max}B)")]
    PayloadTooLarge { len: usize, max: usize },

    #[error("invalid AEAD key material")]
    InvalidKey,

    #[error("AEAD encryption failed")]
    SealFailed,

    #[error("AEAD authentication/decryption failed")]
    AuthFailed,

    #[error("malformed coalesced frame payload")]
    MalformedCoalescedFrame,

    #[error("message of {len}B exceeds max coalesced datagram payload of {max}B")]
    MessageTooLarge { len: usize, max: usize },

    #[error("invalid FEC metadata: {0}")]
    InvalidFecMetadata(&'static str),
}

/// 3-bit packet type encoded in header byte 0 bits `0..=2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PacketKind {
    Data = 0,
    Ack = 1,
    FecRepair = 2,
    Handshake = 3,
    Close = 4,
    EarlyData0Rtt = 5,
    DataFec = 6,
    KeyUpdate = 7,
}

impl TryFrom<u8> for PacketKind {
    type Error = PacketError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(PacketKind::Data),
            1 => Ok(PacketKind::Ack),
            2 => Ok(PacketKind::FecRepair),
            3 => Ok(PacketKind::Handshake),
            4 => Ok(PacketKind::Close),
            5 => Ok(PacketKind::EarlyData0Rtt),
            6 => Ok(PacketKind::DataFec),
            7 => Ok(PacketKind::KeyUpdate),
            other => Err(PacketError::UnknownPacketKind(other)),
        }
    }
}

/// Wire direction bit mixed into the deterministic 96-bit AEAD nonce so
/// client-to-server and server-to-client nonces can never collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Direction {
    ClientToServer = 0,
    ServerToClient = 1,
}

/// Supported AEAD cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherSuite {
    /// Hardware-accelerated AES-256-GCM (default).
    #[default]
    Aes256Gcm = 0,
    /// Constant-time software ChaCha20-Poly1305.
    ChaCha20Poly1305 = 1,
}

impl CipherSuite {
    /// Human-readable cipher suite identifier for diagnostics.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            CipherSuite::Aes256Gcm => "AES-256-GCM",
            CipherSuite::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }

    #[inline]
    pub(crate) fn ring_algorithm(self) -> &'static aead::Algorithm {
        match self {
            CipherSuite::Aes256Gcm => &aead::AES_256_GCM,
            CipherSuite::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

impl TryFrom<u8> for CipherSuite {
    type Error = PacketError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(CipherSuite::Aes256Gcm),
            1 => Ok(CipherSuite::ChaCha20Poly1305),
            _ => Err(PacketError::InvalidKey),
        }
    }
}

/// Prepared 256-bit AEAD key with redacted `Debug` output.
pub struct AeadKey {
    suite: CipherSuite,
    key: LessSafeKey,
}

impl AeadKey {
    /// Constructs an [`AeadKey`] from a 32-byte secret key and cipher suite.
    pub fn new(suite: CipherSuite, raw_key: &[u8; 32]) -> Result<Self, PacketError> {
        let unbound =
            UnboundKey::new(suite.ring_algorithm(), raw_key).map_err(|_| PacketError::InvalidKey)?;
        Ok(Self {
            suite,
            key: LessSafeKey::new(unbound),
        })
    }

    /// Returns the cipher suite bound to this key.
    #[inline]
    pub const fn suite(&self) -> CipherSuite {
        self.suite
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadKey")
            .field("suite", &self.suite)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Fixed 12-byte WSP-TP wire header.
///
/// Layout:
/// - Byte `0`: `flags` = `(version: 2 bits << 6) | (priority_high: 1 << 5) | (piggyback_ack: 1 << 4) | (coalesced: 1 << 3) | (kind: 3 bits)`
/// - Bytes `1..5`: `conn_id: u32` (big-endian fast-demux connection ID)
/// - Bytes `5..9`: `pkt_seq: u32` (big-endian monotonic sequence -> deterministic AEAD nonce)
/// - Bytes `9..12`: packed 24-bit `meta` = `(lane: 2 bits << 22) | (stream_id: 6 bits << 16) | (payload_len: 16 bits)`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u8,
    pub kind: PacketKind,
    pub flags: u8,
    pub conn_id: u32,
    pub pkt_seq: u32,
    pub lane: u8,
    pub stream_id: u8,
    pub payload_len: u16,
}

impl PacketHeader {
    /// Constructs a new v1 [`PacketHeader`] with masked 2-bit `lane` and 6-bit `stream_id`.
    #[inline]
    pub const fn new(
        kind: PacketKind,
        flags: u8,
        conn_id: u32,
        pkt_seq: u32,
        lane: u8,
        stream_id: u8,
        payload_len: u16,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            kind,
            flags: flags & (FLAG_COALESCED | FLAG_PIGGYBACK_ACK | FLAG_PRIORITY_HIGH),
            conn_id,
            pkt_seq,
            lane: lane & MAX_LANE,
            stream_id: stream_id & MAX_STREAM_ID,
            payload_len,
        }
    }

    /// Returns `true` if `FLAG_COALESCED` is set.
    #[inline]
    pub const fn is_coalesced(&self) -> bool {
        (self.flags & FLAG_COALESCED) != 0
    }

    /// Returns `true` if `FLAG_PIGGYBACK_ACK` is set.
    #[inline]
    pub const fn has_piggyback_ack(&self) -> bool {
        (self.flags & FLAG_PIGGYBACK_ACK) != 0
    }

    /// Returns `true` if `FLAG_PRIORITY_HIGH` is set.
    #[inline]
    pub const fn is_priority_high(&self) -> bool {
        (self.flags & FLAG_PRIORITY_HIGH) != 0
    }

    /// Encodes this header into a 12-byte wire array.
    #[inline]
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        self.encode_into(&mut out);
        out
    }

    /// Encodes this header in place into `out`.
    #[inline]
    pub fn encode_into(&self, out: &mut [u8; HEADER_LEN]) {
        let b0 = ((self.version & 0x03) << 6)
            | (self.flags & (FLAG_COALESCED | FLAG_PIGGYBACK_ACK | FLAG_PRIORITY_HIGH))
            | ((self.kind as u8) & 0x07);
        out[0] = b0;
        out[1..5].copy_from_slice(&self.conn_id.to_be_bytes());
        out[5..9].copy_from_slice(&self.pkt_seq.to_be_bytes());

        // Pack 24-bit meta: (lane: 2b << 22) | (stream_id: 6b << 16) | (payload_len: 16b)
        let meta: u32 = (((self.lane & MAX_LANE) as u32) << 22)
            | (((self.stream_id & MAX_STREAM_ID) as u32) << 16)
            | (self.payload_len as u32);
        let meta_be = meta.to_be_bytes();
        out[9] = meta_be[1];
        out[10] = meta_be[2];
        out[11] = meta_be[3];
    }

    /// Decodes and validates a 12-byte wire header (branchless 24-bit meta unpack).
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self, PacketError> {
        if buf.len() < HEADER_LEN {
            return Err(PacketError::Truncated {
                got: buf.len(),
                need: HEADER_LEN,
            });
        }
        let b0 = buf[0];
        let version = (b0 >> 6) & 0x03;
        if version != PROTOCOL_VERSION {
            return Err(PacketError::UnsupportedVersion(version));
        }
        let kind = PacketKind::try_from(b0 & 0x07)?;
        let flags = b0 & (FLAG_COALESCED | FLAG_PIGGYBACK_ACK | FLAG_PRIORITY_HIGH);
        let conn_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let pkt_seq = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);

        // Branchless 24-bit meta decode: (lane: 2b) | (stream_id: 6b) | (payload_len: 16b)
        let meta = u32::from_be_bytes([0, buf[9], buf[10], buf[11]]);
        let lane = (meta >> 22) as u8;
        let stream_id = ((meta >> 16) & 0x3F) as u8;
        let payload_len = (meta & 0xFFFF) as u16;

        Ok(Self {
            version,
            kind,
            flags,
            conn_id,
            pkt_seq,
            lane,
            stream_id,
            payload_len,
        })
    }
}

/// Derives the deterministic 96-bit AEAD nonce (`epoch(u32) || dir(u8) || pkt_seq(u32) || 0u24`).
/// Zero nonce bytes are transmitted on the wire.
#[inline]
pub fn derive_nonce(epoch: u32, dir: Direction, pkt_seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&epoch.to_be_bytes());
    nonce[4] = dir as u8;
    nonce[5..9].copy_from_slice(&pkt_seq.to_be_bytes());
    // bytes 9..12 remain 0u24
    nonce
}

/// Zero-allocation hot-path AEAD packet seal.
///
/// Clears `out_buf`, writes the 12-byte header (updating `payload_len` to
/// `plaintext.len()`), encrypts `plaintext` in place using the 12-byte header
/// as AAD and deterministic nonce `epoch || dir || pkt_seq || 0u24`, and appends
/// the 16-byte authentication tag. Returns total wire bytes written.
pub fn seal_into(
    key: &AeadKey,
    epoch: u32,
    dir: Direction,
    header: &PacketHeader,
    plaintext: &[u8],
    out_buf: &mut Vec<u8>,
) -> Result<usize, PacketError> {
    if plaintext.len() > u16::MAX as usize {
        return Err(PacketError::PayloadTooLarge {
            len: plaintext.len(),
            max: u16::MAX as usize,
        });
    }

    let mut hdr = *header;
    hdr.payload_len = plaintext.len() as u16;
    let hdr_bytes = hdr.to_bytes();

    let total_len = HEADER_LEN + plaintext.len() + AEAD_TAG_LEN;
    out_buf.clear();
    if out_buf.capacity() < total_len {
        out_buf.reserve(total_len - out_buf.len());
    }
    out_buf.extend_from_slice(&hdr_bytes);
    out_buf.extend_from_slice(plaintext);

    let nonce = Nonce::assume_unique_for_key(derive_nonce(epoch, dir, hdr.pkt_seq));
    let tag = key
        .key
        .seal_in_place_separate_tag(
            nonce,
            Aad::from(&hdr_bytes),
            &mut out_buf[HEADER_LEN..HEADER_LEN + plaintext.len()],
        )
        .map_err(|_| PacketError::SealFailed)?;
    out_buf.extend_from_slice(tag.as_ref());

    Ok(total_len)
}

/// Zero-allocation hot-path AEAD packet open in place.
///
/// Decodes and validates the 12-byte header, verifies exact wire length,
/// authenticates the 12-byte header as AAD, and decrypts the payload in place
/// into `datagram[HEADER_LEN .. HEADER_LEN + plaintext_len]`.
pub fn open_in_place(
    key: &AeadKey,
    epoch: u32,
    dir: Direction,
    datagram: &mut [u8],
) -> Result<(PacketHeader, usize), PacketError> {
    if datagram.len() < PACKET_OVERHEAD_LEN {
        return Err(PacketError::Truncated {
            got: datagram.len(),
            need: PACKET_OVERHEAD_LEN,
        });
    }

    let header = PacketHeader::decode(&datagram[..HEADER_LEN])?;
    let expected_len = HEADER_LEN + header.payload_len as usize + AEAD_TAG_LEN;
    if datagram.len() != expected_len {
        return Err(PacketError::LengthMismatch {
            declared: header.payload_len as usize,
            actual: datagram.len().saturating_sub(PACKET_OVERHEAD_LEN),
        });
    }

    let mut hdr_bytes = [0u8; HEADER_LEN];
    hdr_bytes.copy_from_slice(&datagram[..HEADER_LEN]);

    let nonce = Nonce::assume_unique_for_key(derive_nonce(epoch, dir, header.pkt_seq));
    let plaintext = key
        .key
        .open_in_place(nonce, Aad::from(&hdr_bytes), &mut datagram[HEADER_LEN..])
        .map_err(|_| PacketError::AuthFailed)?;

    let plaintext_len = plaintext.len();
    Ok((header, plaintext_len))
}

/// 40-byte compact 256-bit Selective Acknowledgment (SACK) frame.
///
/// Acknowledges `largest_acked` plus up to 256 preceding packets (257 consecutive
/// sequence numbers in O(1) bit operations): bit `i % 64` of `sack_bitmap[i / 64]`
/// (`0 <= i < 256`) indicates receipt of `largest_acked.wrapping_sub(1 + i)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SackFrame {
    pub largest_acked: u32,
    pub ack_delay_us: u32,
    pub sack_bitmap: [u64; 4],
}

impl SackFrame {
    /// Encodes the SACK frame into 40 big-endian bytes.
    #[inline]
    pub fn to_bytes(&self) -> [u8; SACK_FRAME_LEN] {
        let mut out = [0u8; SACK_FRAME_LEN];
        self.encode_into(&mut out);
        out
    }

    /// Encodes the SACK frame into `out`.
    #[inline]
    pub fn encode_into(&self, out: &mut [u8; SACK_FRAME_LEN]) {
        out[0..4].copy_from_slice(&self.largest_acked.to_be_bytes());
        out[4..8].copy_from_slice(&self.ack_delay_us.to_be_bytes());
        out[8..16].copy_from_slice(&self.sack_bitmap[0].to_be_bytes());
        out[16..24].copy_from_slice(&self.sack_bitmap[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.sack_bitmap[2].to_be_bytes());
        out[32..40].copy_from_slice(&self.sack_bitmap[3].to_be_bytes());
    }

    /// Decodes a 40-byte SACK frame from `buf`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self, PacketError> {
        if buf.len() < SACK_FRAME_LEN {
            return Err(PacketError::Truncated {
                got: buf.len(),
                need: SACK_FRAME_LEN,
            });
        }
        Ok(Self {
            largest_acked: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            ack_delay_us: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            sack_bitmap: [
                u64::from_be_bytes([
                    buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                ]),
                u64::from_be_bytes([
                    buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
                ]),
                u64::from_be_bytes([
                    buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
                ]),
                u64::from_be_bytes([
                    buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
                ]),
            ],
        })
    }

    /// Returns `true` if `seq` is explicitly acknowledged by this SACK frame.
    #[inline]
    pub fn is_acked(&self, seq: u32) -> bool {
        if seq == self.largest_acked {
            return true;
        }
        if seq > self.largest_acked {
            return false;
        }
        let delta = self.largest_acked - seq;
        if (1..=256).contains(&delta) {
            let idx = (delta - 1) as usize;
            ((self.sack_bitmap[idx / 64] >> (idx % 64)) & 1) != 0
        } else {
            false
        }
    }

    /// Collects all packet sequences acknowledged by this SACK frame in ascending order.
    pub fn acked_sequences(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(257);
        for idx in (0..256u32).rev() {
            let word = (idx / 64) as usize;
            let bit = idx % 64;
            if ((self.sack_bitmap[word] >> bit) & 1) != 0 {
                if let Some(seq) = self.largest_acked.checked_sub(idx + 1) {
                    out.push(seq);
                }
            }
        }
        out.push(self.largest_acked);
        out
    }
}

/// Shifts a 256-bit bitmap (`[u64; 4]`, little-endian word order) left by `shift` bits in O(1).
#[inline]
fn shift_left_256(words: &mut [u64; 4], shift: u32) {
    if shift == 0 {
        return;
    }
    if shift >= 256 {
        *words = [0u64; 4];
        return;
    }
    let word_shift = (shift / 64) as usize;
    let bit_shift = shift % 64;
    for i in (0..4).rev() {
        if i < word_shift {
            words[i] = 0;
        } else if bit_shift == 0 {
            words[i] = words[i - word_shift];
        } else {
            let hi = words[i - word_shift] << bit_shift;
            let lo = if i > word_shift {
                words[i - word_shift - 1] >> (64 - bit_shift)
            } else {
                0
            };
            words[i] = hi | lo;
        }
    }
}

/// O(1), zero-allocation sliding 256-bit SACK receive tracker.
#[derive(Debug, Clone, Default)]
pub struct SackTracker {
    largest_received: Option<u32>,
    bitmap: [u64; 4],
}

impl SackTracker {
    /// Creates an empty SACK tracker.
    #[inline]
    pub const fn new() -> Self {
        Self {
            largest_received: None,
            bitmap: [0u64; 4],
        }
    }

    /// Records receipt of `pkt_seq`. Returns `true` if this packet is newly
    /// seen, or `false` if it is a duplicate or falls behind the 256-packet window.
    #[inline]
    pub fn observe(&mut self, pkt_seq: u32) -> bool {
        match self.largest_received {
            None => {
                self.largest_received = Some(pkt_seq);
                self.bitmap = [0u64; 4];
                true
            }
            Some(largest) => {
                if pkt_seq > largest {
                    let diff = pkt_seq - largest;
                    shift_left_256(&mut self.bitmap, diff);
                    if diff <= 256 {
                        let idx = (diff - 1) as usize;
                        self.bitmap[idx / 64] |= 1u64 << (idx % 64);
                    }
                    self.largest_received = Some(pkt_seq);
                    true
                } else if pkt_seq == largest {
                    false
                } else {
                    let delta = largest - pkt_seq;
                    if delta <= 256 {
                        let idx = (delta - 1) as usize;
                        let mask = 1u64 << (idx % 64);
                        if (self.bitmap[idx / 64] & mask) != 0 {
                            false
                        } else {
                            self.bitmap[idx / 64] |= mask;
                            true
                        }
                    } else {
                        false
                    }
                }
            }
        }
    }

    /// Builds a compact 40-byte [`SackFrame`] snapshot if any packet has been received.
    #[inline]
    pub fn to_sack_frame(&self, ack_delay_us: u32) -> Option<SackFrame> {
        self.largest_received.map(|largest_acked| SackFrame {
            largest_acked,
            ack_delay_us,
            sack_bitmap: self.bitmap,
        })
    }

    /// Returns the largest packet sequence observed so far.
    #[inline]
    pub const fn largest_received(&self) -> Option<u32> {
        self.largest_received
    }
}

/// Packs multiple small application messages as `[u16 BE len][payload]` into
/// MTU-bounded coalesced datagram payloads (`<= max_payload_bytes`).
///
/// Messages are kept in exact order. Fails closed if any individual message
/// cannot fit (`2 + msg.len() > max_payload_bytes`).
pub fn pack_coalesced_messages<T: AsRef<[u8]>>(
    messages: &[T],
    max_payload_bytes: usize,
) -> Result<Vec<Vec<u8>>, PacketError> {
    let cap = max_payload_bytes.min(u16::MAX as usize);
    if cap < 2 {
        return Err(PacketError::MessageTooLarge { len: 0, max: cap });
    }

    let mut datagrams: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();

    for msg in messages {
        let bytes = msg.as_ref();
        let entry_len = 2usize.saturating_add(bytes.len());
        if entry_len > cap || bytes.len() > u16::MAX as usize {
            return Err(PacketError::MessageTooLarge {
                len: bytes.len(),
                max: cap.saturating_sub(2),
            });
        }
        if !current.is_empty() && current.len() + entry_len > cap {
            datagrams.push(std::mem::take(&mut current));
        }
        if current.is_empty() {
            current.reserve(cap.min(MAX_COALESCED_DATAGRAM));
        }
        current.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        current.extend_from_slice(bytes);
    }

    if !current.is_empty() {
        datagrams.push(current);
    }

    Ok(datagrams)
}

/// Unpacks a coalesced payload (`FLAG_COALESCED`) of `[u16 BE len][payload]`
/// frames into owned message buffers. Fails closed on truncation or empty input.
pub fn unpack_coalesced_messages(buf: &[u8]) -> Result<Vec<Vec<u8>>, PacketError> {
    let slices = unpack_coalesced_slices(buf)?;
    Ok(slices.into_iter().map(|s| s.to_vec()).collect())
}

/// Zero-copy unpack of a coalesced payload (`FLAG_COALESCED`) into borrowed slices.
pub fn unpack_coalesced_slices(buf: &[u8]) -> Result<Vec<&[u8]>, PacketError> {
    if buf.is_empty() {
        return Err(PacketError::MalformedCoalescedFrame);
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        if out.len() >= MAX_COALESCED_FRAMES {
            return Err(PacketError::MalformedCoalescedFrame);
        }
        if buf.len() - offset < 2 {
            return Err(PacketError::MalformedCoalescedFrame);
        }
        let len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
        if buf.len() - offset < len {
            return Err(PacketError::MalformedCoalescedFrame);
        }
        out.push(&buf[offset..offset + len]);
        offset += len;
    }
    Ok(out)
}

/// Compact 6-byte FEC tag prepended to `PacketKind::Data` payloads when FEC is enabled.
///
/// Layout: `block_id: u32 BE (4B) || shard_idx: u8 (1B) || block_k: u8 (1B)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecDataTag {
    pub block_id: u32,
    pub shard_idx: u8,
    pub block_k: u8,
}

impl FecDataTag {
    /// Encodes the 6-byte FEC data tag.
    #[inline]
    pub fn to_bytes(&self) -> [u8; FEC_DATA_TAG_LEN] {
        let mut out = [0u8; FEC_DATA_TAG_LEN];
        out[0..4].copy_from_slice(&self.block_id.to_be_bytes());
        out[4] = self.shard_idx;
        out[5] = self.block_k;
        out
    }

    /// Decodes and validates a 6-byte FEC data tag.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self, PacketError> {
        if buf.len() < FEC_DATA_TAG_LEN {
            return Err(PacketError::Truncated {
                got: buf.len(),
                need: FEC_DATA_TAG_LEN,
            });
        }
        let block_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let shard_idx = buf[4];
        let block_k = buf[5];
        if block_k == 0 || block_k > 64 || shard_idx >= block_k {
            return Err(PacketError::InvalidFecMetadata(
                "block_k must be in 1..=64 and shard_idx < block_k",
            ));
        }
        Ok(Self {
            block_id,
            shard_idx,
            block_k,
        })
    }
}

/// Compact 8-byte header prepended to `PacketKind::FecRepair` payloads.
///
/// Layout (8 bytes total):
/// - Bytes `0..4`: `block_id: u32` (big-endian)
/// - Bytes `4..6`: packed 16-bit `(k - 1: 6 bits << 10) | (r - 1: 5 bits << 5) | (repair_idx: 5 bits)`
///   supporting `k in 1..=64`, `r in 1..=32`, `repair_idx in 0..r`
/// - Bytes `6..8`: `max_shard_len: u16` (big-endian `max_len_hi`, `max_len_lo`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecRepairHeader {
    pub block_id: u32,
    pub k: u8,
    pub r: u8,
    pub repair_idx: u8,
    pub max_shard_len: u16,
}

impl FecRepairHeader {
    /// Encodes the 8-byte repair header after validating bounds.
    pub fn to_bytes(&self) -> Result<[u8; FEC_REPAIR_HDR_LEN], PacketError> {
        if self.k == 0 || self.k > 64 {
            return Err(PacketError::InvalidFecMetadata("k must be in 1..=64"));
        }
        if self.r == 0 || self.r > 32 {
            return Err(PacketError::InvalidFecMetadata("r must be in 1..=32"));
        }
        if self.repair_idx >= self.r {
            return Err(PacketError::InvalidFecMetadata("repair_idx must be < r"));
        }

        let mut out = [0u8; FEC_REPAIR_HDR_LEN];
        out[0..4].copy_from_slice(&self.block_id.to_be_bytes());
        let packed: u16 = ((((self.k - 1) as u16) & 0x3F) << 10)
            | ((((self.r - 1) as u16) & 0x1F) << 5)
            | ((self.repair_idx as u16) & 0x1F);
        out[4..6].copy_from_slice(&packed.to_be_bytes());
        out[6..8].copy_from_slice(&self.max_shard_len.to_be_bytes());
        Ok(out)
    }

    /// Decodes and validates an 8-byte repair header.
    pub fn decode(buf: &[u8]) -> Result<Self, PacketError> {
        if buf.len() < FEC_REPAIR_HDR_LEN {
            return Err(PacketError::Truncated {
                got: buf.len(),
                need: FEC_REPAIR_HDR_LEN,
            });
        }
        let block_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let packed = u16::from_be_bytes([buf[4], buf[5]]);
        let k = ((packed >> 10) & 0x3F) as u8 + 1;
        let r = ((packed >> 5) & 0x1F) as u8 + 1;
        let repair_idx = (packed & 0x1F) as u8;
        let max_shard_len = u16::from_be_bytes([buf[6], buf[7]]);
        if repair_idx >= r {
            return Err(PacketError::InvalidFecMetadata("repair_idx >= r"));
        }
        Ok(Self {
            block_id,
            k,
            r,
            repair_idx,
            max_shard_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_12_byte_roundtrip_and_fail_closed() {
        let hdr = PacketHeader::new(
            PacketKind::Data,
            FLAG_COALESCED | FLAG_PIGGYBACK_ACK | FLAG_PRIORITY_HIGH,
            0xDEAD_BEEF,
            0x0102_0304,
            2,
            45,
            1142,
        );
        let wire = hdr.to_bytes();
        assert_eq!(wire.len(), HEADER_LEN);

        let decoded = PacketHeader::decode(&wire).unwrap();
        assert_eq!(decoded, hdr);
        assert!(decoded.is_coalesced());
        assert!(decoded.has_piggyback_ack());
        assert!(decoded.is_priority_high());

        // Bad version fails closed
        let mut bad_ver = wire;
        bad_ver[0] = (bad_ver[0] & 0x3F) | (2 << 6);
        assert_eq!(
            PacketHeader::decode(&bad_ver),
            Err(PacketError::UnsupportedVersion(2))
        );

        // KeyUpdate (kind = 7) roundtrips cleanly in the 3-bit slot
        let mut ku_wire = wire;
        ku_wire[0] = (ku_wire[0] & !0x07) | (PacketKind::KeyUpdate as u8);
        let decoded_ku = PacketHeader::decode(&ku_wire).unwrap();
        assert_eq!(decoded_ku.kind, PacketKind::KeyUpdate);

        // Out-of-range kind fails closed
        assert_eq!(
            PacketKind::try_from(8),
            Err(PacketError::UnknownPacketKind(8))
        );
    }

    #[test]
    fn aead_seal_open_both_ciphers_and_aad_tamper_fails_closed() {
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let key = AeadKey::new(suite, &[0x5Au8; 32]).unwrap();
            let hdr = PacketHeader::new(PacketKind::Data, FLAG_PRIORITY_HIGH, 77, 1024, 1, 9, 0);
            let plaintext = b"hello wsp-tp zero-nonce aead!";
            let mut buf = Vec::new();
            let written = seal_into(&key, 3, Direction::ClientToServer, &hdr, plaintext, &mut buf)
                .unwrap();
            assert_eq!(written, HEADER_LEN + plaintext.len() + AEAD_TAG_LEN);
            assert_eq!(buf.len(), written);

            // Tampering header AAD must fail authentication
            let mut tampered_hdr = buf.clone();
            tampered_hdr[1] ^= 0x01;
            assert_eq!(
                open_in_place(&key, 3, Direction::ClientToServer, &mut tampered_hdr),
                Err(PacketError::AuthFailed)
            );

            // Wrong direction must fail authentication
            let mut wrong_dir = buf.clone();
            assert_eq!(
                open_in_place(&key, 3, Direction::ServerToClient, &mut wrong_dir),
                Err(PacketError::AuthFailed)
            );

            // Valid open succeeds in place
            let (dec_hdr, pt_len) =
                open_in_place(&key, 3, Direction::ClientToServer, &mut buf).unwrap();
            assert_eq!(dec_hdr.conn_id, 77);
            assert_eq!(dec_hdr.pkt_seq, 1024);
            assert_eq!(dec_hdr.stream_id, 9);
            assert_eq!(pt_len, plaintext.len());
            assert_eq!(&buf[HEADER_LEN..HEADER_LEN + pt_len], plaintext);
        }
    }

    #[test]
    fn sack_tracker_out_of_order_and_bitmap_roundtrip() {
        let mut tracker = SackTracker::new();
        assert!(tracker.observe(10));
        assert!(!tracker.observe(10)); // duplicate
        assert!(tracker.observe(12)); // gap at 11
        assert!(tracker.observe(15)); // gaps at 11, 13, 14
        assert!(tracker.observe(13)); // fills 13
        assert!(!tracker.observe(13)); // duplicate

        let frame = tracker.to_sack_frame(250).unwrap();
        let bytes = frame.to_bytes();
        assert_eq!(bytes.len(), SACK_FRAME_LEN);
        let decoded = SackFrame::decode(&bytes).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.largest_acked, 15);
        assert_eq!(decoded.ack_delay_us, 250);
        assert!(decoded.is_acked(15));
        assert!(!decoded.is_acked(14));
        assert!(decoded.is_acked(13));
        assert!(decoded.is_acked(12));
        assert!(!decoded.is_acked(11));
        assert!(decoded.is_acked(10));
        assert_eq!(decoded.acked_sequences(), vec![10, 12, 13, 15]);
    }

    #[test]
    fn sack_256_high_bdp_bitmap_roundtrip() {
        let mut tracker = SackTracker::new();
        let base = 1_000u32;

        // Observe 257 packets out-of-order (even first, then odd, skipping a few specific holes)
        let holes = [base + 1, base + 64, base + 129, base + 192, base + 255];
        for step in (0..=256u32).step_by(2) {
            let seq = base + step;
            if !holes.contains(&seq) {
                assert!(tracker.observe(seq), "first observe of {seq} must be new");
                assert!(!tracker.observe(seq), "duplicate observe of {seq} must be false");
            }
        }
        for step in (1..257u32).step_by(2).rev() {
            let seq = base + step;
            if !holes.contains(&seq) {
                assert!(tracker.observe(seq), "out-of-order fill of {seq} must be new");
                assert!(!tracker.observe(seq), "duplicate fill of {seq} must be false");
            }
        }

        let frame = tracker.to_sack_frame(420).unwrap();
        let bytes = frame.to_bytes();
        assert_eq!(bytes.len(), SACK_FRAME_LEN);
        assert_eq!(SACK_FRAME_LEN, 40);
        let decoded = SackFrame::decode(&bytes).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.largest_acked, base + 256);
        assert_eq!(decoded.ack_delay_us, 420);

        // Verify all 257 positions (largest_acked down to largest_acked - 256)
        for step in 0..=256u32 {
            let seq = base + step;
            let expected = !holes.contains(&seq);
            assert_eq!(
                decoded.is_acked(seq),
                expected,
                "mismatch at seq={seq} (delta={})",
                decoded.largest_acked - seq
            );
        }
        // Outside 256-bit window must not be acked
        assert!(!decoded.is_acked(base - 1));
        assert!(!decoded.is_acked(base + 257));
        assert_eq!(decoded.acked_sequences().len(), 257 - holes.len());

        // Advance by exact 256 boundary and verify previous largest sits at bit 255
        assert!(tracker.observe(base + 512));
        let f2 = tracker.to_sack_frame(0).unwrap();
        assert!(f2.is_acked(base + 512));
        assert!(f2.is_acked(base + 256));
        assert!(!f2.is_acked(base + 255));
    }

    #[test]
    fn coalesced_packing_and_fec_headers_roundtrip() {
        let msgs: Vec<Vec<u8>> = (0..25).map(|i| vec![i as u8; 40]).collect();
        let packed = pack_coalesced_messages(&msgs, 256).unwrap();
        assert!(packed.len() > 1);
        let mut unpacked = Vec::new();
        for pkt in &packed {
            assert!(pkt.len() <= 256);
            unpacked.extend(unpack_coalesced_messages(pkt).unwrap());
        }
        assert_eq!(unpacked, msgs);

        let tag = FecDataTag {
            block_id: 99,
            shard_idx: 3,
            block_k: 8,
        };
        assert_eq!(FecDataTag::decode(&tag.to_bytes()).unwrap(), tag);

        let rh = FecRepairHeader {
            block_id: 99,
            k: 16,
            r: 4,
            repair_idx: 2,
            max_shard_len: 1180,
        };
        let rbytes = rh.to_bytes().unwrap();
        assert_eq!(rbytes.len(), FEC_REPAIR_HDR_LEN);
        assert_eq!(FecRepairHeader::decode(&rbytes).unwrap(), rh);
    }
}
