pub mod h3;
pub mod quic;
pub mod ws;

use crate::contract::{ErrorMsg, MsgType, PatchMsg, ResetMsg, SnapshotMsg};
use crate::engine::StreamEvent;

/// Convert a StreamEvent into its common (MsgType, JSON bytes) representation
/// so all three bindings serialize identical JSON payloads.
pub fn encode_stream_event(ev: &StreamEvent) -> (MsgType, &'static str, Vec<u8>) {
    match ev {
        StreamEvent::Snapshot(s) => (
            MsgType::Snapshot,
            "snapshot",
            serde_json::to_vec(s).expect("snapshot json"),
        ),
        StreamEvent::Patch(p) => (
            MsgType::Patch,
            "patch",
            serde_json::to_vec(p).expect("patch json"),
        ),
        StreamEvent::Reset(r) => (
            MsgType::Reset,
            "reset",
            serde_json::to_vec(r).expect("reset json"),
        ),
    }
}

/// Client-side received stream item (uniform across QUIC WSP, WSS, and HTTP/3+SSE).
#[derive(Debug, Clone)]
pub enum ClientStreamItem {
    Snapshot(SnapshotMsg),
    Patch(PatchMsg),
    Reset(ResetMsg),
    Error(ErrorMsg),
}
