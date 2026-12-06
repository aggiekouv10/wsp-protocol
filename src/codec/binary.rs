use crate::codec::varint::{decode_uleb128, encode_uleb128, zigzag_decode, zigzag_encode};
use crate::contract::{
    ActionFaultMode, ActionRecord, ActionStatus, ActionStatusQuery, AiCancelReq, AiContextOpReq,
    AiContextRevision, AiEvent, AiEventKind, AiInvokeReq, AuthOkRespV1, AuthReqV1, Capabilities,
    CompressionMode, CursorAckMsg, ErrorCode, ErrorMsg, FlowCreditMsg, HeartbeatMsg, InvokeReq,
    Limits, PatchMsg, PatchOp, PositionRecord, QuoteRecord, RecordValue, ResetMsg,
    ResourceCursor, ResourceKind, SessionResumeReq, SnapshotChunkMsg, SnapshotMsg, SubscribeReq,
    TlsDiagnostics, WspError,
};
use std::collections::HashMap;

const QUOTE_FIXED_NOTE: &str = "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001";

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, WspError> {
        if self.pos >= self.buf.len() {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "unexpected EOF in binary payload",
            ));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], WspError> {
        if n > self.remaining() {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "truncated bytes in binary payload",
            ));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_uleb(&mut self) -> Result<u64, WspError> {
        let (v, n) = decode_uleb128(&self.buf[self.pos..])?;
        self.pos += n;
        Ok(v)
    }

    fn read_usize(&mut self) -> Result<usize, WspError> {
        let v = self.read_uleb()?;
        usize::try_from(v)
            .map_err(|_| WspError::new(ErrorCode::PayloadTooLarge, "binary length overflow"))
    }

    fn read_zigzag(&mut self) -> Result<i64, WspError> {
        Ok(zigzag_decode(self.read_uleb()?))
    }

    fn read_bool(&mut self) -> Result<bool, WspError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("invalid binary bool 0x{other:02x}"),
            )),
        }
    }

    fn read_str(&mut self) -> Result<String, WspError> {
        let len = self.read_usize()?;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(|s| s.to_string())
            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("invalid utf-8: {e}")))
    }

    fn read_opt_str(&mut self) -> Result<Option<String>, WspError> {
        if self.read_bool()? {
            Ok(Some(self.read_str()?))
        } else {
            Ok(None)
        }
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>, WspError> {
        if self.read_bool()? {
            Ok(Some(self.read_uleb()?))
        } else {
            Ok(None)
        }
    }

    fn ensure_exhausted(&self) -> Result<(), WspError> {
        if self.pos != self.buf.len() {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "trailing bytes in binary payload",
            ));
        }
        Ok(())
    }
}

#[inline]
fn write_str(s: &str, out: &mut Vec<u8>) {
    encode_uleb128(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

#[inline]
fn write_opt_str(s: &Option<String>, out: &mut Vec<u8>) {
    match s {
        Some(v) => {
            out.push(1);
            write_str(v, out);
        }
        None => out.push(0),
    }
}

#[inline]
fn write_opt_u64(v: Option<u64>, out: &mut Vec<u8>) {
    match v {
        Some(n) => {
            out.push(1);
            encode_uleb128(n, out);
        }
        None => out.push(0),
    }
}

#[inline]
fn write_zigzag(n: i64, out: &mut Vec<u8>) {
    encode_uleb128(zigzag_encode(n), out);
}

// --- Fast-tag helpers for SYM000..SYM999, POS00..POS99, and fixed Quote pad note ---

fn parse_sym_fast(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() == 6 && &b[0..3] == b"SYM" && b[3..6].iter().all(|c| c.is_ascii_digit()) {
        let idx = ((b[3] - b'0') as u64) * 100
            + ((b[4] - b'0') as u64) * 10
            + ((b[5] - b'0') as u64);
        Some(idx)
    } else {
        None
    }
}

fn parse_pos_fast(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() == 5 && &b[0..3] == b"POS" && b[3..5].iter().all(|c| c.is_ascii_digit()) {
        let idx = ((b[3] - b'0') as u64) * 10 + ((b[4] - b'0') as u64);
        Some(idx)
    } else {
        None
    }
}

fn write_quote_symbol(sym: &str, out: &mut Vec<u8>) {
    if let Some(idx) = parse_sym_fast(sym) {
        out.push(0x01);
        encode_uleb128(idx, out);
    } else {
        out.push(0x00);
        write_str(sym, out);
    }
}

fn read_quote_symbol(cur: &mut Cursor) -> Result<String, WspError> {
    match cur.read_u8()? {
        0x01 => {
            let idx = cur.read_uleb()?;
            if idx > 999 {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "SYM fast tag index > 999",
                ));
            }
            Ok(format!("SYM{idx:03}"))
        }
        0x00 => cur.read_str(),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid quote symbol tag 0x{other:02x}"),
        )),
    }
}

fn write_pos_symbol(sym: &str, out: &mut Vec<u8>) {
    if let Some(idx) = parse_pos_fast(sym) {
        out.push(0x01);
        encode_uleb128(idx, out);
    } else {
        out.push(0x00);
        write_str(sym, out);
    }
}

fn read_pos_symbol(cur: &mut Cursor) -> Result<String, WspError> {
    match cur.read_u8()? {
        0x01 => {
            let idx = cur.read_uleb()?;
            if idx > 99 {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "POS fast tag index > 99",
                ));
            }
            Ok(format!("POS{idx:02}"))
        }
        0x00 => cur.read_str(),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid position symbol tag 0x{other:02x}"),
        )),
    }
}

fn write_quote_note(note: &str, out: &mut Vec<u8>) {
    if note == QUOTE_FIXED_NOTE {
        out.push(0x01);
    } else {
        out.push(0x00);
        write_str(note, out);
    }
}

fn read_quote_note(cur: &mut Cursor) -> Result<String, WspError> {
    match cur.read_u8()? {
        0x01 => Ok(QUOTE_FIXED_NOTE.to_string()),
        0x00 => cur.read_str(),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid quote note tag 0x{other:02x}"),
        )),
    }
}

// --- Compact Binary JSON Value (bounded by limits.max_json_depth) ---

pub fn encode_json_value(
    val: &serde_json::Value,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), WspError> {
    if depth > max_depth {
        return Err(WspError::new(
            ErrorCode::JsonDepthExceeded,
            format!("json depth exceeded limit {max_depth}"),
        ));
    }
    match val {
        serde_json::Value::Null => out.push(0),
        serde_json::Value::Bool(false) => out.push(1),
        serde_json::Value::Bool(true) => out.push(2),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push(4);
                encode_uleb128(u, out);
            } else if let Some(i) = n.as_i64() {
                out.push(3);
                write_zigzag(i, out);
            } else if let Some(f) = n.as_f64() {
                out.push(5);
                out.extend_from_slice(&f.to_be_bytes());
            } else {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "unsupported json number",
                ));
            }
        }
        serde_json::Value::String(s) => {
            out.push(6);
            write_str(s, out);
        }
        serde_json::Value::Array(arr) => {
            out.push(7);
            encode_uleb128(arr.len() as u64, out);
            for item in arr {
                encode_json_value(item, depth + 1, max_depth, out)?;
            }
        }
        serde_json::Value::Object(map) => {
            out.push(8);
            encode_uleb128(map.len() as u64, out);
            for (k, v) in map {
                write_str(k, out);
                encode_json_value(v, depth + 1, max_depth, out)?;
            }
        }
    }
    Ok(())
}

fn decode_json_value(
    cur: &mut Cursor,
    depth: usize,
    max_depth: usize,
) -> Result<serde_json::Value, WspError> {
    if depth > max_depth {
        return Err(WspError::new(
            ErrorCode::JsonDepthExceeded,
            format!("json depth exceeded limit {max_depth}"),
        ));
    }
    match cur.read_u8()? {
        0 => Ok(serde_json::Value::Null),
        1 => Ok(serde_json::Value::Bool(false)),
        2 => Ok(serde_json::Value::Bool(true)),
        3 => Ok(serde_json::Value::Number(cur.read_zigzag()?.into())),
        4 => Ok(serde_json::Value::Number(cur.read_uleb()?.into())),
        5 => {
            let bytes = cur.read_bytes(8)?;
            let f = f64::from_be_bytes(bytes.try_into().unwrap());
            let num = serde_json::Number::from_f64(f).ok_or_else(|| {
                WspError::new(ErrorCode::InvalidFrame, "non-finite f64 in binary json")
            })?;
            Ok(serde_json::Value::Number(num))
        }
        6 => Ok(serde_json::Value::String(cur.read_str()?)),
        7 => {
            let count = cur.read_usize()?;
            if count > cur.remaining() {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "binary json array count exceeds remaining bytes",
                ));
            }
            let mut arr = Vec::with_capacity(count);
            for _ in 0..count {
                arr.push(decode_json_value(cur, depth + 1, max_depth)?);
            }
            Ok(serde_json::Value::Array(arr))
        }
        8 => {
            let count = cur.read_usize()?;
            if count.saturating_mul(2) > cur.remaining() {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "binary json map count exceeds remaining bytes",
                ));
            }
            let mut map = serde_json::Map::with_capacity(count);
            for _ in 0..count {
                let k = cur.read_str()?;
                let v = decode_json_value(cur, depth + 1, max_depth)?;
                map.insert(k, v);
            }
            Ok(serde_json::Value::Object(map))
        }
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("unknown binary json tag 0x{other:02x}"),
        )),
    }
}

// --- Domain Record Full & Delta Encoders/Decoders ---

pub fn encode_quote_full(q: &QuoteRecord, out: &mut Vec<u8>) {
    write_quote_symbol(&q.symbol, out);
    write_zigzag(q.bid_cents, out);
    write_zigzag(q.ask_cents.wrapping_sub(q.bid_cents), out);
    write_zigzag(q.last_cents.wrapping_sub(q.bid_cents), out);
    encode_uleb128(q.volume, out);
    encode_uleb128(q.ts_ms, out);
    encode_uleb128(q.seq, out);
    write_quote_note(&q.note, out);
}

fn decode_quote_full(cur: &mut Cursor) -> Result<QuoteRecord, WspError> {
    let symbol = read_quote_symbol(cur)?;
    let bid_cents = cur.read_zigzag()?;
    let ask_cents = bid_cents.wrapping_add(cur.read_zigzag()?);
    let last_cents = bid_cents.wrapping_add(cur.read_zigzag()?);
    let volume = cur.read_uleb()?;
    let ts_ms = cur.read_uleb()?;
    let seq = cur.read_uleb()?;
    let note = read_quote_note(cur)?;
    Ok(QuoteRecord {
        symbol,
        bid_cents,
        ask_cents,
        last_cents,
        volume,
        ts_ms,
        seq,
        note,
    })
}

pub fn encode_quote_delta(q: &QuoteRecord, prev: &QuoteRecord, out: &mut Vec<u8>) {
    write_quote_symbol(&q.symbol, out);
    let mut mask = 0u8;
    if q.bid_cents != prev.bid_cents {
        mask |= 0x01;
    }
    if q.ask_cents != prev.ask_cents {
        mask |= 0x02;
    }
    if q.last_cents != prev.last_cents {
        mask |= 0x04;
    }
    if q.volume != prev.volume {
        mask |= 0x08;
    }
    if q.ts_ms != prev.ts_ms {
        mask |= 0x10;
    }
    if q.seq != prev.seq {
        mask |= 0x20;
    }
    if q.note != prev.note {
        mask |= 0x40;
    }
    out.push(mask);
    if (mask & 0x01) != 0 {
        write_zigzag(q.bid_cents.wrapping_sub(prev.bid_cents), out);
    }
    if (mask & 0x02) != 0 {
        write_zigzag(q.ask_cents.wrapping_sub(prev.ask_cents), out);
    }
    if (mask & 0x04) != 0 {
        write_zigzag(q.last_cents.wrapping_sub(prev.last_cents), out);
    }
    if (mask & 0x08) != 0 {
        write_zigzag(q.volume.wrapping_sub(prev.volume) as i64, out);
    }
    if (mask & 0x10) != 0 {
        write_zigzag(q.ts_ms.wrapping_sub(prev.ts_ms) as i64, out);
    }
    if (mask & 0x20) != 0 {
        write_zigzag(q.seq.wrapping_sub(prev.seq) as i64, out);
    }
    if (mask & 0x40) != 0 {
        write_quote_note(&q.note, out);
    }
}

fn decode_quote_delta(cur: &mut Cursor, prev: &QuoteRecord) -> Result<QuoteRecord, WspError> {
    let symbol = read_quote_symbol(cur)?;
    let mask = cur.read_u8()?;
    let bid_cents = if (mask & 0x01) != 0 {
        prev.bid_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.bid_cents
    };
    let ask_cents = if (mask & 0x02) != 0 {
        prev.ask_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.ask_cents
    };
    let last_cents = if (mask & 0x04) != 0 {
        prev.last_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.last_cents
    };
    let volume = if (mask & 0x08) != 0 {
        prev.volume.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.volume
    };
    let ts_ms = if (mask & 0x10) != 0 {
        prev.ts_ms.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.ts_ms
    };
    let seq = if (mask & 0x20) != 0 {
        prev.seq.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.seq
    };
    let note = if (mask & 0x40) != 0 {
        read_quote_note(cur)?
    } else {
        prev.note.clone()
    };
    Ok(QuoteRecord {
        symbol,
        bid_cents,
        ask_cents,
        last_cents,
        volume,
        ts_ms,
        seq,
        note,
    })
}

pub fn encode_position_full(p: &PositionRecord, out: &mut Vec<u8>) {
    write_pos_symbol(&p.symbol, out);
    write_str(&p.account_id, out);
    write_str(&p.tenant_id, out);
    write_zigzag(p.qty, out);
    write_zigzag(p.avg_price_cents, out);
    write_zigzag(p.unrealized_pnl_cents, out);
    write_zigzag(p.margin_used_cents, out);
    encode_uleb128(p.updated_rev, out);
}

fn decode_position_full(cur: &mut Cursor) -> Result<PositionRecord, WspError> {
    let symbol = read_pos_symbol(cur)?;
    let account_id = cur.read_str()?;
    let tenant_id = cur.read_str()?;
    let qty = cur.read_zigzag()?;
    let avg_price_cents = cur.read_zigzag()?;
    let unrealized_pnl_cents = cur.read_zigzag()?;
    let margin_used_cents = cur.read_zigzag()?;
    let updated_rev = cur.read_uleb()?;
    Ok(PositionRecord {
        account_id,
        tenant_id,
        symbol,
        qty,
        avg_price_cents,
        unrealized_pnl_cents,
        margin_used_cents,
        updated_rev,
    })
}

pub fn encode_position_delta(p: &PositionRecord, prev: &PositionRecord, out: &mut Vec<u8>) {
    write_pos_symbol(&p.symbol, out);
    let mut mask = 0u8;
    if p.qty != prev.qty {
        mask |= 0x01;
    }
    if p.avg_price_cents != prev.avg_price_cents {
        mask |= 0x02;
    }
    if p.unrealized_pnl_cents != prev.unrealized_pnl_cents {
        mask |= 0x04;
    }
    if p.margin_used_cents != prev.margin_used_cents {
        mask |= 0x08;
    }
    if p.updated_rev != prev.updated_rev {
        mask |= 0x10;
    }
    if p.account_id != prev.account_id || p.tenant_id != prev.tenant_id {
        mask |= 0x20;
    }
    out.push(mask);
    if (mask & 0x01) != 0 {
        write_zigzag(p.qty.wrapping_sub(prev.qty), out);
    }
    if (mask & 0x02) != 0 {
        write_zigzag(p.avg_price_cents.wrapping_sub(prev.avg_price_cents), out);
    }
    if (mask & 0x04) != 0 {
        write_zigzag(
            p.unrealized_pnl_cents
                .wrapping_sub(prev.unrealized_pnl_cents),
            out,
        );
    }
    if (mask & 0x08) != 0 {
        write_zigzag(p.margin_used_cents.wrapping_sub(prev.margin_used_cents), out);
    }
    if (mask & 0x10) != 0 {
        write_zigzag(p.updated_rev.wrapping_sub(prev.updated_rev) as i64, out);
    }
    if (mask & 0x20) != 0 {
        write_str(&p.account_id, out);
        write_str(&p.tenant_id, out);
    }
}

fn decode_position_delta(cur: &mut Cursor, prev: &PositionRecord) -> Result<PositionRecord, WspError> {
    let symbol = read_pos_symbol(cur)?;
    let mask = cur.read_u8()?;
    let qty = if (mask & 0x01) != 0 {
        prev.qty.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.qty
    };
    let avg_price_cents = if (mask & 0x02) != 0 {
        prev.avg_price_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.avg_price_cents
    };
    let unrealized_pnl_cents = if (mask & 0x04) != 0 {
        prev.unrealized_pnl_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.unrealized_pnl_cents
    };
    let margin_used_cents = if (mask & 0x08) != 0 {
        prev.margin_used_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.margin_used_cents
    };
    let updated_rev = if (mask & 0x10) != 0 {
        prev.updated_rev.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.updated_rev
    };
    let (account_id, tenant_id) = if (mask & 0x20) != 0 {
        (cur.read_str()?, cur.read_str()?)
    } else {
        (prev.account_id.clone(), prev.tenant_id.clone())
    };
    Ok(PositionRecord {
        account_id,
        tenant_id,
        symbol,
        qty,
        avg_price_cents,
        unrealized_pnl_cents,
        margin_used_cents,
        updated_rev,
    })
}

fn write_record_value(rec: &RecordValue, out: &mut Vec<u8>) {
    match rec {
        RecordValue::Quote(q) => {
            out.push(0x00);
            encode_quote_full(q, out);
        }
        RecordValue::Position(p) => {
            out.push(0x01);
            encode_position_full(p, out);
        }
    }
}

fn read_record_value(cur: &mut Cursor) -> Result<RecordValue, WspError> {
    match cur.read_u8()? {
        0x00 => Ok(RecordValue::Quote(decode_quote_full(cur)?)),
        0x01 => Ok(RecordValue::Position(decode_position_full(cur)?)),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid record kind 0x{other:02x}"),
        )),
    }
}

fn record_symbol(rec: &RecordValue) -> &str {
    match rec {
        RecordValue::Quote(q) => &q.symbol,
        RecordValue::Position(p) => &p.symbol,
    }
}

// --- Per-Session Delta Baseline Cache (with atomic snapshot seeding & full-record fallback) ---

#[derive(Debug, Default, Clone)]
pub struct DeltaBaselineCache {
    baselines: HashMap<(ResourceKind, String), RecordValue>,
    last_epoch: HashMap<ResourceKind, String>,
    last_rev: HashMap<ResourceKind, u64>,
}

impl DeltaBaselineCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.baselines.clear();
        self.last_epoch.clear();
        self.last_rev.clear();
    }

    pub fn seed_from_snapshot(&mut self, resource: &ResourceKind, records: &[RecordValue]) {
        for rec in records {
            self.baselines
                .insert((resource.clone(), record_symbol(rec).to_string()), rec.clone());
        }
    }

    pub fn get(&self, resource: &ResourceKind, key: &str) -> Option<&RecordValue> {
        self.baselines.get(&(resource.clone(), key.to_string()))
    }

    pub fn encode_patch(
        &mut self,
        patch: &PatchMsg,
        allow_delta: bool,
    ) -> Result<(Vec<u8>, bool), WspError> {
        let mut out = Vec::with_capacity(32 + patch.ops.len() * 16);
        let contiguous = patch.end_revision == patch.base_revision.saturating_add(patch.ops.len() as u64)
            && patch.ops.iter().enumerate().all(|(i, op)| {
                op.revision == patch.base_revision.saturating_add(i as u64 + 1)
                    && op.key == record_symbol(&op.value)
            });
        let can_compact = allow_delta
            && contiguous
            && self.last_epoch.get(&patch.resource).map(|s| s.as_str()) == Some(patch.epoch.as_str());

        let mut used_delta = false;
        if can_compact {
            // Compact contiguous patch header (high bit 0x80): elides repeated epoch, end_rev, op.rev & key_flag!
            out.push(encode_resource_kind(&patch.resource) | 0x80);
            let prev_rev = self.last_rev.get(&patch.resource).copied().unwrap_or(0);
            write_zigzag(patch.base_revision.wrapping_sub(prev_rev) as i64, &mut out);
            encode_uleb128(patch.ops.len() as u64, &mut out);
            for op in &patch.ops {
                let cache_key = (patch.resource.clone(), op.key.clone());
                match (self.baselines.get(&cache_key), &op.value) {
                    (Some(RecordValue::Quote(prev)), RecordValue::Quote(curr)) => {
                        out.push(0x01);
                        encode_quote_delta(curr, prev, &mut out);
                        used_delta = true;
                    }
                    (Some(RecordValue::Position(prev)), RecordValue::Position(curr)) => {
                        out.push(0x02);
                        encode_position_delta(curr, prev, &mut out);
                        used_delta = true;
                    }
                    _ => {
                        out.push(0x00);
                        write_record_value(&op.value, &mut out);
                    }
                }
                self.baselines.insert(cache_key, op.value.clone());
            }
        } else {
            out.push(encode_resource_kind(&patch.resource));
            write_str(&patch.epoch, &mut out);
            encode_uleb128(patch.base_revision, &mut out);
            encode_uleb128(patch.end_revision, &mut out);
            encode_uleb128(patch.ops.len() as u64, &mut out);

            for op in &patch.ops {
                encode_uleb128(op.revision, &mut out);
                let sym = record_symbol(&op.value);
                if op.key == sym {
                    out.push(0x01);
                } else {
                    out.push(0x00);
                    write_str(&op.key, &mut out);
                }

                let cache_key = (patch.resource.clone(), op.key.clone());
                match (allow_delta, self.baselines.get(&cache_key), &op.value) {
                    (true, Some(RecordValue::Quote(prev)), RecordValue::Quote(curr)) => {
                        out.push(0x01); // quote delta
                        encode_quote_delta(curr, prev, &mut out);
                        used_delta = true;
                    }
                    (true, Some(RecordValue::Position(prev)), RecordValue::Position(curr)) => {
                        out.push(0x02); // position delta
                        encode_position_delta(curr, prev, &mut out);
                        used_delta = true;
                    }
                    _ => {
                        // Full-record fallback when no baseline exists yet (e.g., reconnect/first patch)
                        out.push(0x00);
                        write_record_value(&op.value, &mut out);
                    }
                }
                self.baselines.insert(cache_key, op.value.clone());
            }
        }
        self.last_epoch.insert(patch.resource.clone(), patch.epoch.clone());
        self.last_rev.insert(patch.resource.clone(), patch.end_revision);
        Ok((out, used_delta))
    }

    pub fn decode_patch(&mut self, bytes: &[u8]) -> Result<PatchMsg, WspError> {
        let mut cur = Cursor::new(bytes);
        let raw_res = cur.read_u8()?;
        let is_compact = (raw_res & 0x80) != 0;
        let resource = decode_resource_kind(raw_res & 0x7F)?;

        let (epoch, base_revision, end_revision, count) = if is_compact {
            let ep = self.last_epoch.get(&resource).cloned().ok_or_else(|| {
                WspError::new(
                    ErrorCode::InvalidFrame,
                    "compact patch received before epoch baseline",
                )
            })?;
            let prev_rev = self.last_rev.get(&resource).copied().unwrap_or(0);
            let rev_delta = cur.read_zigzag()?;
            let base_rev = prev_rev.wrapping_add(rev_delta as u64);
            let cnt = cur.read_usize()?;
            (ep, base_rev, base_rev.saturating_add(cnt as u64), cnt)
        } else {
            let ep = cur.read_str()?;
            let base_rev = cur.read_uleb()?;
            let end_rev = cur.read_uleb()?;
            let cnt = cur.read_usize()?;
            (ep, base_rev, end_rev, cnt)
        };
        if count > cur.remaining() {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "patch op count exceeds remaining bytes",
            ));
        }

        let mut ops = Vec::with_capacity(count);
        for idx in 0..count {
            let (revision, key_override) = if is_compact {
                (base_revision.saturating_add(idx as u64 + 1), None)
            } else {
                let rev = cur.read_uleb()?;
                let ko = match cur.read_u8()? {
                    0x01 => None,
                    0x00 => Some(cur.read_str()?),
                    other => {
                        return Err(WspError::new(
                            ErrorCode::InvalidFrame,
                            format!("invalid key_flag 0x{other:02x}"),
                        ))
                    }
                };
                (rev, ko)
            };
            let mode = cur.read_u8()?;
            let value = match mode {
                0x00 => read_record_value(&mut cur)?,
                0x01 => {
                    let sym = read_quote_symbol(&mut cur)?;
                    let lookup_key = key_override.as_deref().unwrap_or(&sym);
                    let prev = match self.baselines.get(&(resource.clone(), lookup_key.to_string())) {
                        Some(RecordValue::Quote(q)) => q.clone(),
                        _ => {
                            return Err(WspError::new(
                                ErrorCode::InvalidFrame,
                                format!("missing quote delta baseline for {lookup_key}"),
                            ))
                        }
                    };
                    let q = decode_quote_delta_after_symbol(&mut cur, sym, &prev)?;
                    RecordValue::Quote(q)
                }
                0x02 => {
                    let sym = read_pos_symbol(&mut cur)?;
                    let lookup_key = key_override.as_deref().unwrap_or(&sym);
                    let prev = match self.baselines.get(&(resource.clone(), lookup_key.to_string())) {
                        Some(RecordValue::Position(p)) => p.clone(),
                        _ => {
                            return Err(WspError::new(
                                ErrorCode::InvalidFrame,
                                format!("missing position delta baseline for {lookup_key}"),
                            ))
                        }
                    };
                    let p = decode_position_delta_after_symbol(&mut cur, sym, &prev)?;
                    RecordValue::Position(p)
                }
                other => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("invalid patch op mode 0x{other:02x}"),
                    ))
                }
            };
            let key = key_override.unwrap_or_else(|| record_symbol(&value).to_string());
            self.baselines
                .insert((resource.clone(), key.clone()), value.clone());
            ops.push(PatchOp {
                revision,
                key,
                value,
            });
        }
        cur.ensure_exhausted()?;
        self.last_epoch.insert(resource.clone(), epoch.clone());
        self.last_rev.insert(resource.clone(), end_revision);
        Ok(PatchMsg {
            resource,
            epoch,
            base_revision,
            end_revision,
            ops,
        })
    }
}

fn decode_quote_delta_after_symbol(
    cur: &mut Cursor,
    symbol: String,
    prev: &QuoteRecord,
) -> Result<QuoteRecord, WspError> {
    let mask = cur.read_u8()?;
    let bid_cents = if (mask & 0x01) != 0 {
        prev.bid_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.bid_cents
    };
    let ask_cents = if (mask & 0x02) != 0 {
        prev.ask_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.ask_cents
    };
    let last_cents = if (mask & 0x04) != 0 {
        prev.last_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.last_cents
    };
    let volume = if (mask & 0x08) != 0 {
        prev.volume.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.volume
    };
    let ts_ms = if (mask & 0x10) != 0 {
        prev.ts_ms.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.ts_ms
    };
    let seq = if (mask & 0x20) != 0 {
        prev.seq.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.seq
    };
    let note = if (mask & 0x40) != 0 {
        read_quote_note(cur)?
    } else {
        prev.note.clone()
    };
    Ok(QuoteRecord {
        symbol,
        bid_cents,
        ask_cents,
        last_cents,
        volume,
        ts_ms,
        seq,
        note,
    })
}

fn decode_position_delta_after_symbol(
    cur: &mut Cursor,
    symbol: String,
    prev: &PositionRecord,
) -> Result<PositionRecord, WspError> {
    let mask = cur.read_u8()?;
    let qty = if (mask & 0x01) != 0 {
        prev.qty.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.qty
    };
    let avg_price_cents = if (mask & 0x02) != 0 {
        prev.avg_price_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.avg_price_cents
    };
    let unrealized_pnl_cents = if (mask & 0x04) != 0 {
        prev.unrealized_pnl_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.unrealized_pnl_cents
    };
    let margin_used_cents = if (mask & 0x08) != 0 {
        prev.margin_used_cents.wrapping_add(cur.read_zigzag()?)
    } else {
        prev.margin_used_cents
    };
    let updated_rev = if (mask & 0x10) != 0 {
        prev.updated_rev.wrapping_add(cur.read_zigzag()? as u64)
    } else {
        prev.updated_rev
    };
    let (account_id, tenant_id) = if (mask & 0x20) != 0 {
        (cur.read_str()?, cur.read_str()?)
    } else {
        (prev.account_id.clone(), prev.tenant_id.clone())
    };
    Ok(PositionRecord {
        account_id,
        tenant_id,
        symbol,
        qty,
        avg_price_cents,
        unrealized_pnl_cents,
        margin_used_cents,
        updated_rev,
    })
}

// Also allow standalone decode_quote_delta / decode_position_delta for unit testing
pub fn decode_quote_delta_standalone(bytes: &[u8], prev: &QuoteRecord) -> Result<QuoteRecord, WspError> {
    let mut cur = Cursor::new(bytes);
    let q = decode_quote_delta(&mut cur, prev)?;
    cur.ensure_exhausted()?;
    Ok(q)
}

pub fn decode_position_delta_standalone(
    bytes: &[u8],
    prev: &PositionRecord,
) -> Result<PositionRecord, WspError> {
    let mut cur = Cursor::new(bytes);
    let p = decode_position_delta(&mut cur, prev)?;
    cur.ensure_exhausted()?;
    Ok(p)
}

// --- Enum tag helpers ---

#[inline]
pub fn encode_resource_kind(r: &ResourceKind) -> u8 {
    match r {
        ResourceKind::Quotes => 0x00,
        ResourceKind::Positions => 0x01,
    }
}

pub fn decode_resource_kind(b: u8) -> Result<ResourceKind, WspError> {
    match b {
        0x00 => Ok(ResourceKind::Quotes),
        0x01 => Ok(ResourceKind::Positions),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid resource kind 0x{other:02x}"),
        )),
    }
}

fn encode_capabilities(c: &Capabilities, out: &mut Vec<u8>) {
    let mut bits = 0u8;
    if c.compact_binary_delta {
        bits |= 0x01;
    }
    if c.stream_isolation {
        bits |= 0x02;
    }
    if c.auth_mac {
        bits |= 0x04;
    }
    if c.fast_resume_pipelining {
        bits |= 0x08;
    }
    out.push(bits);
    out.push(match c.compression_mode {
        CompressionMode::None => 0x00,
        CompressionMode::DeflateStream => 0x01,
        CompressionMode::DeflateFrame => 0x02,
    });
}

fn decode_capabilities(cur: &mut Cursor) -> Result<Capabilities, WspError> {
    let bits = cur.read_u8()?;
    let comp = match cur.read_u8()? {
        0x00 => CompressionMode::None,
        0x01 => CompressionMode::DeflateStream,
        0x02 => CompressionMode::DeflateFrame,
        other => {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("invalid compression mode 0x{other:02x}"),
            ))
        }
    };
    Ok(Capabilities {
        compact_binary_delta: (bits & 0x01) != 0,
        compression_mode: comp,
        stream_isolation: (bits & 0x02) != 0,
        auth_mac: (bits & 0x04) != 0,
        fast_resume_pipelining: (bits & 0x08) != 0,
    })
}

fn encode_error_code(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::FrameTooLarge => 0,
        ErrorCode::PayloadTooLarge => 1,
        ErrorCode::JsonDepthExceeded => 2,
        ErrorCode::ExtensionLimitExceeded => 3,
        ErrorCode::UnsupportedRequiredFeature => 4,
        ErrorCode::StreamLimitExceeded => 5,
        ErrorCode::QueueOverflow => 6,
        ErrorCode::ReplayExpired => 7,
        ErrorCode::Unauthorized => 8,
        ErrorCode::Revoked => 9,
        ErrorCode::OperationConflict => 10,
        ErrorCode::LedgerFull => 11,
        ErrorCode::NotFound => 12,
        ErrorCode::ContextLimitExceeded => 13,
        ErrorCode::TokenizerMismatch => 14,
        ErrorCode::RetentionExpired => 15,
        ErrorCode::TransportUdpBlockedUnsupported => 16,
        ErrorCode::InvalidFrame => 17,
        ErrorCode::InternalError => 18,
    }
}

fn decode_error_code(b: u8) -> Result<ErrorCode, WspError> {
    match b {
        0 => Ok(ErrorCode::FrameTooLarge),
        1 => Ok(ErrorCode::PayloadTooLarge),
        2 => Ok(ErrorCode::JsonDepthExceeded),
        3 => Ok(ErrorCode::ExtensionLimitExceeded),
        4 => Ok(ErrorCode::UnsupportedRequiredFeature),
        5 => Ok(ErrorCode::StreamLimitExceeded),
        6 => Ok(ErrorCode::QueueOverflow),
        7 => Ok(ErrorCode::ReplayExpired),
        8 => Ok(ErrorCode::Unauthorized),
        9 => Ok(ErrorCode::Revoked),
        10 => Ok(ErrorCode::OperationConflict),
        11 => Ok(ErrorCode::LedgerFull),
        12 => Ok(ErrorCode::NotFound),
        13 => Ok(ErrorCode::ContextLimitExceeded),
        14 => Ok(ErrorCode::TokenizerMismatch),
        15 => Ok(ErrorCode::RetentionExpired),
        16 => Ok(ErrorCode::TransportUdpBlockedUnsupported),
        17 => Ok(ErrorCode::InvalidFrame),
        18 => Ok(ErrorCode::InternalError),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid error code 0x{other:02x}"),
        )),
    }
}

fn encode_action_status(s: ActionStatus) -> u8 {
    match s {
        ActionStatus::Pending => 0,
        ActionStatus::Executing => 1,
        ActionStatus::Committed => 2,
        ActionStatus::Failed => 3,
        ActionStatus::Cancelled => 4,
        ActionStatus::Unknown => 5,
        ActionStatus::Rejected => 6,
    }
}

fn decode_action_status_enum(b: u8) -> Result<ActionStatus, WspError> {
    match b {
        0 => Ok(ActionStatus::Pending),
        1 => Ok(ActionStatus::Executing),
        2 => Ok(ActionStatus::Committed),
        3 => Ok(ActionStatus::Failed),
        4 => Ok(ActionStatus::Cancelled),
        5 => Ok(ActionStatus::Unknown),
        6 => Ok(ActionStatus::Rejected),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid action status 0x{other:02x}"),
        )),
    }
}

fn encode_ai_event_kind(k: &AiEventKind) -> u8 {
    match k {
        AiEventKind::TextDelta => 0,
        AiEventKind::ToolCallPartial => 1,
        AiEventKind::ToolCallCommitted => 2,
        AiEventKind::CancelAccepted => 3,
        AiEventKind::Cancelled => 4,
        AiEventKind::Done => 5,
    }
}

fn decode_ai_event_kind(b: u8) -> Result<AiEventKind, WspError> {
    match b {
        0 => Ok(AiEventKind::TextDelta),
        1 => Ok(AiEventKind::ToolCallPartial),
        2 => Ok(AiEventKind::ToolCallCommitted),
        3 => Ok(AiEventKind::CancelAccepted),
        4 => Ok(AiEventKind::Cancelled),
        5 => Ok(AiEventKind::Done),
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid ai event kind 0x{other:02x}"),
        )),
    }
}

// --- All 19 MsgType Binary Payload Schemas ---

// 0x01 Auth
pub fn encode_auth_req(req: &AuthReqV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    write_str(&req.token, &mut out);
    match &req.capabilities {
        Some(c) => {
            out.push(1);
            encode_capabilities(c, &mut out);
        }
        None => out.push(0),
    }
    out
}

pub fn decode_auth_req(bytes: &[u8]) -> Result<AuthReqV1, WspError> {
    let mut cur = Cursor::new(bytes);
    let token = cur.read_str()?;
    let capabilities = if cur.read_bool()? {
        Some(decode_capabilities(&mut cur)?)
    } else {
        None
    };
    cur.ensure_exhausted()?;
    Ok(AuthReqV1 {
        token,
        capabilities,
    })
}

// 0x02 AuthOk
pub fn encode_auth_ok(resp: &AuthOkRespV1) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    write_str(&resp.principal_id, &mut out);
    write_str(&resp.tenant_id, &mut out);
    encode_uleb128(resp.auth_epoch, &mut out);
    write_str(&resp.tls.binding, &mut out);
    write_str(&resp.tls.alpn, &mut out);
    write_str(&resp.tls.tls_version, &mut out);
    write_str(&resp.tls.cipher_suite, &mut out);
    write_str(&resp.tls.key_exchange_group, &mut out);
    out.push(u8::from(resp.tls.early_data_enabled));
    out.push(u8::from(resp.tls.hybrid_pq_observed));
    write_str(&resp.tls.evidence_source, &mut out);
    write_str(&resp.session_id, &mut out);
    write_str(&resp.resume_token, &mut out);
    encode_capabilities(&resp.negotiated, &mut out);
    write_opt_str(&resp.frame_mac_key_b64, &mut out);
    out
}

pub fn decode_auth_ok(bytes: &[u8]) -> Result<AuthOkRespV1, WspError> {
    let mut cur = Cursor::new(bytes);
    let principal_id = cur.read_str()?;
    let tenant_id = cur.read_str()?;
    let auth_epoch = cur.read_uleb()?;
    let tls = TlsDiagnostics {
        binding: cur.read_str()?,
        alpn: cur.read_str()?,
        tls_version: cur.read_str()?,
        cipher_suite: cur.read_str()?,
        key_exchange_group: cur.read_str()?,
        early_data_enabled: cur.read_bool()?,
        hybrid_pq_observed: cur.read_bool()?,
        evidence_source: cur.read_str()?,
    };
    let session_id = cur.read_str()?;
    let resume_token = cur.read_str()?;
    let negotiated = decode_capabilities(&mut cur)?;
    let frame_mac_key_b64 = cur.read_opt_str()?;
    cur.ensure_exhausted()?;
    Ok(AuthOkRespV1 {
        principal_id,
        tenant_id,
        auth_epoch,
        tls,
        session_id,
        resume_token,
        negotiated,
        frame_mac_key_b64,
    })
}

// 0x03 Subscribe
pub fn encode_subscribe(req: &SubscribeReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.push(encode_resource_kind(&req.resource));
    write_opt_u64(req.since_revision, &mut out);
    write_opt_str(&req.epoch, &mut out);
    out
}

pub fn decode_subscribe(bytes: &[u8]) -> Result<SubscribeReq, WspError> {
    let mut cur = Cursor::new(bytes);
    let resource = decode_resource_kind(cur.read_u8()?)?;
    let since_revision = cur.read_opt_u64()?;
    let epoch = cur.read_opt_str()?;
    cur.ensure_exhausted()?;
    Ok(SubscribeReq {
        resource,
        since_revision,
        epoch,
    })
}

// 0x04 Snapshot
pub fn encode_snapshot(snap: &SnapshotMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + snap.records.len() * 32);
    out.push(encode_resource_kind(&snap.resource));
    write_str(&snap.epoch, &mut out);
    encode_uleb128(snap.revision, &mut out);
    encode_uleb128(snap.records.len() as u64, &mut out);
    for rec in &snap.records {
        write_record_value(rec, &mut out);
    }
    out
}

pub fn decode_snapshot(bytes: &[u8]) -> Result<SnapshotMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let resource = decode_resource_kind(cur.read_u8()?)?;
    let epoch = cur.read_str()?;
    let revision = cur.read_uleb()?;
    let count = cur.read_usize()?;
    if count > cur.remaining() {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "snapshot record count exceeds remaining bytes",
        ));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        records.push(read_record_value(&mut cur)?);
    }
    cur.ensure_exhausted()?;
    Ok(SnapshotMsg {
        resource,
        epoch,
        revision,
        records,
    })
}

// 0x05 Patch (stateless full-record convenience wrapper; stateful delta uses DeltaBaselineCache)
pub fn encode_patch_full(patch: &PatchMsg) -> Vec<u8> {
    let mut cache = DeltaBaselineCache::new();
    cache
        .encode_patch(patch, false)
        .expect("full patch encode")
        .0
}

pub fn decode_patch_stateless(bytes: &[u8]) -> Result<PatchMsg, WspError> {
    let mut cache = DeltaBaselineCache::new();
    cache.decode_patch(bytes)
}

// 0x06 Reset
pub fn encode_reset(r: &ResetMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.push(encode_resource_kind(&r.resource));
    write_str(&r.reason, &mut out);
    write_str(&r.current_epoch, &mut out);
    encode_uleb128(r.current_revision, &mut out);
    out
}

pub fn decode_reset(bytes: &[u8]) -> Result<ResetMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let resource = decode_resource_kind(cur.read_u8()?)?;
    let reason = cur.read_str()?;
    let current_epoch = cur.read_str()?;
    let current_revision = cur.read_uleb()?;
    cur.ensure_exhausted()?;
    Ok(ResetMsg {
        resource,
        reason,
        current_epoch,
        current_revision,
    })
}

// 0x07 Unsubscribe
pub fn encode_unsubscribe(resource: &ResourceKind) -> Vec<u8> {
    vec![encode_resource_kind(resource)]
}

pub fn decode_unsubscribe(bytes: &[u8]) -> Result<ResourceKind, WspError> {
    let mut cur = Cursor::new(bytes);
    let r = decode_resource_kind(cur.read_u8()?)?;
    cur.ensure_exhausted()?;
    Ok(r)
}

// 0x08 Invoke
pub fn encode_invoke(req: &InvokeReq, limits: &Limits) -> Result<Vec<u8>, WspError> {
    let mut out = Vec::with_capacity(96);
    write_str(&req.operation_id, &mut out);
    write_str(&req.action, &mut out);
    encode_json_value(&req.payload, 1, limits.max_json_depth, &mut out)?;
    let fault_byte = match req.inject_fault {
        None => 0,
        Some(ActionFaultMode::None) => 1,
        Some(ActionFaultMode::FailBeforePersist) => 2,
        Some(ActionFaultMode::DropReplyAfterCommit) => 3,
        Some(ActionFaultMode::AmbiguousUnknownOutcome) => 4,
    };
    out.push(fault_byte);
    Ok(out)
}

pub fn decode_invoke(bytes: &[u8], limits: &Limits) -> Result<InvokeReq, WspError> {
    let mut cur = Cursor::new(bytes);
    let operation_id = cur.read_str()?;
    let action = cur.read_str()?;
    let payload = decode_json_value(&mut cur, 1, limits.max_json_depth)?;
    let inject_fault = match cur.read_u8()? {
        0 => None,
        1 => Some(ActionFaultMode::None),
        2 => Some(ActionFaultMode::FailBeforePersist),
        3 => Some(ActionFaultMode::DropReplyAfterCommit),
        4 => Some(ActionFaultMode::AmbiguousUnknownOutcome),
        other => {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("invalid fault mode 0x{other:02x}"),
            ))
        }
    };
    cur.ensure_exhausted()?;
    Ok(InvokeReq {
        operation_id,
        action,
        payload,
        inject_fault,
    })
}

// 0x09 ActionStatus (subtype 0x00 = Query, 0x01 = Record)
#[derive(Debug, Clone)]
pub enum ActionStatusPayload {
    Query(ActionStatusQuery),
    Record(ActionRecord),
}

pub fn encode_action_status_query(q: &ActionStatusQuery) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.push(0x00);
    write_str(&q.operation_id, &mut out);
    out
}

pub fn encode_action_record(rec: &ActionRecord, limits: &Limits) -> Result<Vec<u8>, WspError> {
    let mut out = Vec::with_capacity(128);
    out.push(0x01);
    write_str(&rec.operation_id, &mut out);
    write_str(&rec.tenant_id, &mut out);
    write_str(&rec.principal_id, &mut out);
    write_str(&rec.action, &mut out);
    write_str(&rec.payload_fingerprint, &mut out);
    out.push(encode_action_status(rec.status));
    encode_uleb128(rec.effect_count, &mut out);
    match &rec.result {
        Some(v) => {
            out.push(1);
            encode_json_value(v, 1, limits.max_json_depth, &mut out)?;
        }
        None => out.push(0),
    }
    encode_uleb128(rec.updated_at_ms, &mut out);
    Ok(out)
}

pub fn decode_action_status(bytes: &[u8], limits: &Limits) -> Result<ActionStatusPayload, WspError> {
    let mut cur = Cursor::new(bytes);
    match cur.read_u8()? {
        0x00 => {
            let operation_id = cur.read_str()?;
            cur.ensure_exhausted()?;
            Ok(ActionStatusPayload::Query(ActionStatusQuery {
                operation_id,
            }))
        }
        0x01 => {
            let operation_id = cur.read_str()?;
            let tenant_id = cur.read_str()?;
            let principal_id = cur.read_str()?;
            let action = cur.read_str()?;
            let payload_fingerprint = cur.read_str()?;
            let status = decode_action_status_enum(cur.read_u8()?)?;
            let effect_count = cur.read_uleb()?;
            let result = if cur.read_bool()? {
                Some(decode_json_value(&mut cur, 1, limits.max_json_depth)?)
            } else {
                None
            };
            let updated_at_ms = cur.read_uleb()?;
            cur.ensure_exhausted()?;
            Ok(ActionStatusPayload::Record(ActionRecord {
                operation_id,
                tenant_id,
                principal_id,
                action,
                payload_fingerprint,
                status,
                effect_count,
                result,
                updated_at_ms,
            }))
        }
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid action status subtype 0x{other:02x}"),
        )),
    }
}

// 0x0A AiContextOp (subtype 0x00=Upload, 0x01=Append, 0x02=AiContextRevision)
#[derive(Debug, Clone)]
pub enum AiContextPayload {
    Req(AiContextOpReq),
    Rev(AiContextRevision),
}

pub fn encode_ai_context_req(req: &AiContextOpReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    match req {
        AiContextOpReq::Upload {
            context_id,
            content,
        } => {
            out.push(0x00);
            write_str(context_id, &mut out);
            write_str(content, &mut out);
        }
        AiContextOpReq::Append {
            context_id,
            parent_revision_id,
            delta,
        } => {
            out.push(0x01);
            write_str(context_id, &mut out);
            write_str(parent_revision_id, &mut out);
            write_str(delta, &mut out);
        }
    }
    out
}

pub fn encode_ai_context_rev(rev: &AiContextRevision) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.push(0x02);
    write_str(&rev.context_id, &mut out);
    write_str(&rev.revision_id, &mut out);
    write_opt_str(&rev.parent_revision_id, &mut out);
    write_str(&rev.tenant_id, &mut out);
    write_str(&rev.principal_id, &mut out);
    write_str(&rev.sha256_digest, &mut out);
    encode_uleb128(rev.bytes as u64, &mut out);
    out.push(u8::from(rev.simulated));
    out
}

pub fn decode_ai_context(bytes: &[u8]) -> Result<AiContextPayload, WspError> {
    let mut cur = Cursor::new(bytes);
    match cur.read_u8()? {
        0x00 => {
            let context_id = cur.read_str()?;
            let content = cur.read_str()?;
            cur.ensure_exhausted()?;
            Ok(AiContextPayload::Req(AiContextOpReq::Upload {
                context_id,
                content,
            }))
        }
        0x01 => {
            let context_id = cur.read_str()?;
            let parent_revision_id = cur.read_str()?;
            let delta = cur.read_str()?;
            cur.ensure_exhausted()?;
            Ok(AiContextPayload::Req(AiContextOpReq::Append {
                context_id,
                parent_revision_id,
                delta,
            }))
        }
        0x02 => {
            let context_id = cur.read_str()?;
            let revision_id = cur.read_str()?;
            let parent_revision_id = cur.read_opt_str()?;
            let tenant_id = cur.read_str()?;
            let principal_id = cur.read_str()?;
            let sha256_digest = cur.read_str()?;
            let bytes = cur.read_usize()?;
            let simulated = cur.read_bool()?;
            cur.ensure_exhausted()?;
            Ok(AiContextPayload::Rev(AiContextRevision {
                context_id,
                revision_id,
                parent_revision_id,
                tenant_id,
                principal_id,
                sha256_digest,
                bytes,
                simulated,
            }))
        }
        other => Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("invalid ai context subtype 0x{other:02x}"),
        )),
    }
}

// 0x0B AiInvoke
pub fn encode_ai_invoke(req: &AiInvokeReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    write_str(&req.invocation_id, &mut out);
    write_str(&req.context_id, &mut out);
    write_str(&req.revision_id, &mut out);
    write_str(&req.prompt, &mut out);
    write_str(&req.output_mode, &mut out);
    write_opt_str(&req.tokenizer_id, &mut out);
    write_opt_u64(req.since_seq, &mut out);
    out
}

pub fn decode_ai_invoke(bytes: &[u8]) -> Result<AiInvokeReq, WspError> {
    let mut cur = Cursor::new(bytes);
    let invocation_id = cur.read_str()?;
    let context_id = cur.read_str()?;
    let revision_id = cur.read_str()?;
    let prompt = cur.read_str()?;
    let output_mode = cur.read_str()?;
    let tokenizer_id = cur.read_opt_str()?;
    let since_seq = cur.read_opt_u64()?;
    cur.ensure_exhausted()?;
    Ok(AiInvokeReq {
        invocation_id,
        context_id,
        revision_id,
        prompt,
        output_mode,
        tokenizer_id,
        since_seq,
    })
}

// 0x0C AiEvent
pub fn encode_ai_event(ev: &AiEvent) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    write_str(&ev.invocation_id, &mut out);
    encode_uleb128(ev.seq, &mut out);
    out.push(encode_ai_event_kind(&ev.kind));
    write_str(&ev.text, &mut out);
    out.push(u8::from(ev.committed));
    out.push(u8::from(ev.simulated));
    write_str(&ev.provider, &mut out);
    out
}

pub fn decode_ai_event(bytes: &[u8]) -> Result<AiEvent, WspError> {
    let mut cur = Cursor::new(bytes);
    let invocation_id = cur.read_str()?;
    let seq = cur.read_uleb()?;
    let kind = decode_ai_event_kind(cur.read_u8()?)?;
    let text = cur.read_str()?;
    let committed = cur.read_bool()?;
    let simulated = cur.read_bool()?;
    let provider = cur.read_str()?;
    cur.ensure_exhausted()?;
    Ok(AiEvent {
        invocation_id,
        seq,
        kind,
        text,
        committed,
        simulated,
        provider,
    })
}

// 0x0D AiCancel
pub fn encode_ai_cancel(req: &AiCancelReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    write_str(&req.invocation_id, &mut out);
    out
}

pub fn decode_ai_cancel(bytes: &[u8]) -> Result<AiCancelReq, WspError> {
    let mut cur = Cursor::new(bytes);
    let invocation_id = cur.read_str()?;
    cur.ensure_exhausted()?;
    Ok(AiCancelReq { invocation_id })
}

// 0x0E CursorAck
pub fn encode_cursor_ack(ack: &CursorAckMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.push(encode_resource_kind(&ack.resource));
    write_str(&ack.epoch, &mut out);
    encode_uleb128(ack.revision, &mut out);
    out
}

pub fn decode_cursor_ack(bytes: &[u8]) -> Result<CursorAckMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let resource = decode_resource_kind(cur.read_u8()?)?;
    let epoch = cur.read_str()?;
    let revision = cur.read_uleb()?;
    cur.ensure_exhausted()?;
    Ok(CursorAckMsg {
        resource,
        epoch,
        revision,
    })
}

// 0x0F Error
pub fn encode_error(err: &ErrorMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.push(encode_error_code(err.code));
    write_str(&err.message, &mut out);
    out
}

pub fn decode_error(bytes: &[u8]) -> Result<ErrorMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let code = decode_error_code(cur.read_u8()?)?;
    let message = cur.read_str()?;
    cur.ensure_exhausted()?;
    Ok(ErrorMsg { code, message })
}

// 0x10 Heartbeat
pub fn encode_heartbeat(hb: &HeartbeatMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    encode_uleb128(hb.seq, &mut out);
    encode_uleb128(hb.sent_ms, &mut out);
    out.push(u8::from(hb.is_pong));
    write_opt_str(&hb.cursor_digest, &mut out);
    out
}

pub fn decode_heartbeat(bytes: &[u8]) -> Result<HeartbeatMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let seq = cur.read_uleb()?;
    let sent_ms = cur.read_uleb()?;
    let is_pong = cur.read_bool()?;
    let cursor_digest = cur.read_opt_str()?;
    cur.ensure_exhausted()?;
    Ok(HeartbeatMsg {
        seq,
        sent_ms,
        is_pong,
        cursor_digest,
    })
}

// 0x11 FlowCredit
pub fn encode_flow_credit(fc: &FlowCreditMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    encode_uleb128(fc.stream_op_id, &mut out);
    encode_uleb128(fc.credit_bytes, &mut out);
    write_zigzag(fc.priority as i64, &mut out);
    out
}

pub fn decode_flow_credit(bytes: &[u8]) -> Result<FlowCreditMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let stream_op_id = cur.read_uleb()?;
    let credit_bytes = cur.read_uleb()?;
    let priority_i64 = cur.read_zigzag()?;
    let priority = i32::try_from(priority_i64).map_err(|_| {
        WspError::new(ErrorCode::InvalidFrame, "flow credit priority out of i32")
    })?;
    cur.ensure_exhausted()?;
    Ok(FlowCreditMsg {
        stream_op_id,
        credit_bytes,
        priority,
    })
}

// 0x12 SessionResume
pub fn encode_session_resume(req: &SessionResumeReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    write_str(&req.session_id, &mut out);
    encode_uleb128(req.auth_epoch, &mut out);
    write_str(&req.resume_token, &mut out);
    write_opt_str(&req.token, &mut out);
    encode_uleb128(req.cursors.len() as u64, &mut out);
    for c in &req.cursors {
        out.push(encode_resource_kind(&c.resource));
        write_str(&c.epoch, &mut out);
        encode_uleb128(c.since_revision, &mut out);
    }
    out
}

pub fn decode_session_resume(bytes: &[u8]) -> Result<SessionResumeReq, WspError> {
    let mut cur = Cursor::new(bytes);
    let session_id = cur.read_str()?;
    let auth_epoch = cur.read_uleb()?;
    let resume_token = cur.read_str()?;
    let token = cur.read_opt_str()?;
    let count = cur.read_usize()?;
    if count > cur.remaining() {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "session resume cursor count exceeds remaining bytes",
        ));
    }
    let mut cursors = Vec::with_capacity(count);
    for _ in 0..count {
        let resource = decode_resource_kind(cur.read_u8()?)?;
        let epoch = cur.read_str()?;
        let since_revision = cur.read_uleb()?;
        cursors.push(ResourceCursor {
            resource,
            epoch,
            since_revision,
        });
    }
    cur.ensure_exhausted()?;
    Ok(SessionResumeReq {
        session_id,
        auth_epoch,
        resume_token,
        token,
        cursors,
    })
}

// 0x13 SnapshotChunk
pub fn encode_snapshot_chunk(chunk: &SnapshotChunkMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + chunk.records.len() * 32);
    out.push(encode_resource_kind(&chunk.resource));
    write_str(&chunk.epoch, &mut out);
    encode_uleb128(chunk.revision, &mut out);
    encode_uleb128(chunk.chunk_index as u64, &mut out);
    encode_uleb128(chunk.total_chunks as u64, &mut out);
    encode_uleb128(chunk.records.len() as u64, &mut out);
    for rec in &chunk.records {
        write_record_value(rec, &mut out);
    }
    out
}

pub fn decode_snapshot_chunk(bytes: &[u8]) -> Result<SnapshotChunkMsg, WspError> {
    let mut cur = Cursor::new(bytes);
    let resource = decode_resource_kind(cur.read_u8()?)?;
    let epoch = cur.read_str()?;
    let revision = cur.read_uleb()?;
    let chunk_index = u32::try_from(cur.read_uleb()?)
        .map_err(|_| WspError::new(ErrorCode::InvalidFrame, "chunk_index overflow"))?;
    let total_chunks = u32::try_from(cur.read_uleb()?)
        .map_err(|_| WspError::new(ErrorCode::InvalidFrame, "total_chunks overflow"))?;
    let count = cur.read_usize()?;
    if count > cur.remaining() {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "snapshot chunk record count exceeds remaining bytes",
        ));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        records.push(read_record_value(&mut cur)?);
    }
    cur.ensure_exhausted()?;
    Ok(SnapshotChunkMsg {
        resource,
        epoch,
        revision,
        chunk_index,
        total_chunks,
        records,
    })
}
