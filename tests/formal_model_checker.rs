//! Executable Rust State-Machine Model Checker for `WSP-TP` ($\mathcal{I}_{\text{WSP-TP}}$).
//!
//! Performs bounded exhaustive BFS state-space exploration over a faithful
//! canonicalized finite-state abstraction of:
//! - `WSP-TP` 1-RTT (`X25519 + ML-KEM-768 + ML-DSA-65`) & 0-RTT `ReplayGuard`
//! - `ImmortalKeyRing` (`WIT2` multi-key KMS rotation, `kid` AAD binding, revocation)
//! - `ImmortalMeshServer` `(session_id, seq)` deduplication across Pod A -> Pod B failover
//! - `PqDoubleRatchet` symmetric & hybrid KEM ratcheting under Epoch-1 RAM compromise
//! - `SpeculativeFimEngine` Lane-0 `CancelEpoch` monotonic preemption
//!
//! Adversary transitions construct and submit genuine modeled wire/cache artifacts
//! (`WitTicket`, captured 0-RTT nonces, duplicated `(session_id, seq)`, stale FIM
//! tokens, RAM theft); `MutantKind` ONLY disables the corresponding server/engine
//! defense guard so every negative mutant fails organically through normal protocol
//! execution.
//!
//! Writes structured empirical verification telemetry to
//! `results/formal_verification_report.json`.

#![forbid(unsafe_code)]

use serde_json::json;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::time::Instant;
use wsp_transport::ide_frontier::SpeculativeFimEngine;
use wsp_transport::immortal::{
    ImmortalClusterKey, ImmortalKeyRing, ImmortalReplayGuard, ImmortalTicket,
    IMMORTAL_TICKET_V2_WIRE_LEN,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum HandshakePhase {
    Idle,
    ClientInitSent,
    ActiveSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum PodId {
    PodA,
    PodB,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct WitTicket {
    epoch: u8,
    kid: u8,
    tampered: bool,
    swapped_kid: bool,
    is_legacy_wit1: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum TransitionKind {
    Client1RttInit,
    Server1RttAccept,
    Client0RttResume,
    AdversaryReplay0Rtt,
    AdversaryMutateTicket,
    AdversarySwapTicketKid,
    KmsRotateKey,
    KmsRevokeEpoch,
    PodAFailoverToPodB,
    ClientSendSeq,
    AdversaryDropOrDup,
    RatchetSymStep,
    RatchetPqKemStep,
    AdversaryStealEpoch1Ram,
    FimKeystrokeCancelEpoch,
    AuthAlgDowngradeAttempt,
}

impl TransitionKind {
    const ALL: [TransitionKind; 16] = [
        TransitionKind::Client1RttInit,
        TransitionKind::Server1RttAccept,
        TransitionKind::Client0RttResume,
        TransitionKind::AdversaryReplay0Rtt,
        TransitionKind::AdversaryMutateTicket,
        TransitionKind::AdversarySwapTicketKid,
        TransitionKind::KmsRotateKey,
        TransitionKind::KmsRevokeEpoch,
        TransitionKind::PodAFailoverToPodB,
        TransitionKind::ClientSendSeq,
        TransitionKind::AdversaryDropOrDup,
        TransitionKind::RatchetSymStep,
        TransitionKind::RatchetPqKemStep,
        TransitionKind::AdversaryStealEpoch1Ram,
        TransitionKind::FimKeystrokeCancelEpoch,
        TransitionKind::AuthAlgDowngradeAttempt,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Client1RttInit => "Client1RttInit",
            Self::Server1RttAccept => "Server1RttAccept",
            Self::Client0RttResume => "Client0RttResume",
            Self::AdversaryReplay0Rtt => "AdversaryReplay0Rtt",
            Self::AdversaryMutateTicket => "AdversaryMutateTicket",
            Self::AdversarySwapTicketKid => "AdversarySwapTicketKid",
            Self::KmsRotateKey => "KmsRotateKey",
            Self::KmsRevokeEpoch => "KmsRevokeEpoch",
            Self::PodAFailoverToPodB => "PodAFailoverToPodB",
            Self::ClientSendSeq => "ClientSendSeq",
            Self::AdversaryDropOrDup => "AdversaryDropOrDup",
            Self::RatchetSymStep => "RatchetSymStep",
            Self::RatchetPqKemStep => "RatchetPqKemStep",
            Self::AdversaryStealEpoch1Ram => "AdversaryStealEpoch1Ram",
            Self::FimKeystrokeCancelEpoch => "FimKeystrokeCancelEpoch",
            Self::AuthAlgDowngradeAttempt => "AuthAlgDowngradeAttempt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutantKind {
    None,
    AllowNonceReuse,
    Allow0RttReplay,
    SkipDedupOnFailover,
    SkipKmsRevocation,
    SkipPqHealSecretReset,
    SkipFimEpochGate,
}

/// Canonicalized finite-state representation of `WSP-TP` + `ImmortalKeyRing` +
/// `PqDoubleRatchet` + `SpeculativeFimEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ModelState {
    // 1-RTT & 0-RTT Handshake + ReplayGuard
    phase: HandshakePhase,
    mldsa_verified: bool,
    downgrade_auth_pending: bool,
    downgrade_accepted: bool,
    ticket_0rtt_gen: u8,         // 0 = none, 1..=2 current client 0-RTT ticket generation
    replay_guard_0rtt_mask: u8,  // ReplayGuard consumed 0-RTT nonce bitmask
    adv_captured_0rtt_gen: u8,   // Captured 0-RTT ticket generation held by adversary
    replay_0rtt_accepted: bool,  // Set organically if server_accept_0rtt admits a consumed nonce

    // KMS Multi-Key Rolling Ring + WIT2 Ticket Artifacts
    kms_active_epoch: u8,          // 1..=3
    kms_min_epoch: u8,             // 1..=3
    kms_legacy_wit1_allowed: bool, // Disabled automatically when kms_min_epoch > 1
    client_wit: Option<WitTicket>, // Ticket held by client (NOT rewritten on revoke)
    adv_wit: Option<WitTicket>,    // Ticket artifact held/crafted by adversary
    forged_or_revoked_accepted: bool,

    // Per-key AEAD nonce counter & collision detector
    aead_nonce_ctr: u8,             // 0..=3 per KMS key epoch
    used_nonces_cur_epoch_mask: u8, // Nonce bits used under current kms_active_epoch
    nonce_epoch_reuse: bool,

    // Immortal Cross-Pod Session & Exactly-Once Dedup
    active_pod: PodId,
    next_seq: u8,         // 1..=3
    inflight_seq: u8,     // 0 = none, 1..=2 = seq in flight
    dup_seq_in_flight: u8,// 0 = none, 1..=2 = adversary-replayed seq
    pod_a_exec_mask: u8,
    pod_b_exec_mask: u8,
    double_exec_detected: bool,

    // PqDoubleRatchet Forward Secrecy & 1-Step Post-Compromise Healing
    dr_epoch: u8,                            // 0..=2
    dr_sym_step: u8,                         // 0..=2
    dr_epoch0_in_ram: bool,                  // Cleared upon entering Epoch 1
    dr_epoch1_in_ram: bool,                  // Cleared upon PQ KEM heal into Epoch 2
    dr_epoch2_derived_from_stolen_only: bool,// True only if heal skipped fresh KEM entropy
    dr_stolen_epoch1_ram: bool,
    dr_epoch0_compromised: bool,
    dr_epoch2_compromised: bool,

    // SpeculativeFimEngine Generation-Monotonic Preemption
    fim_cur_gen: u8,
    fim_queued_token_gen: Option<u8>,
    fim_stale_leaked: bool,
}

impl ModelState {
    fn initial() -> Self {
        Self {
            phase: HandshakePhase::Idle,
            mldsa_verified: false,
            downgrade_auth_pending: false,
            downgrade_accepted: false,
            ticket_0rtt_gen: 0,
            replay_guard_0rtt_mask: 0,
            adv_captured_0rtt_gen: 0,
            replay_0rtt_accepted: false,
            kms_active_epoch: 1,
            kms_min_epoch: 1,
            kms_legacy_wit1_allowed: true,
            client_wit: None,
            adv_wit: None,
            forged_or_revoked_accepted: false,
            aead_nonce_ctr: 0,
            used_nonces_cur_epoch_mask: 0,
            nonce_epoch_reuse: false,
            active_pod: PodId::PodA,
            next_seq: 1,
            inflight_seq: 0,
            dup_seq_in_flight: 0,
            pod_a_exec_mask: 0,
            pod_b_exec_mask: 0,
            double_exec_detected: false,
            dr_epoch: 0,
            dr_sym_step: 0,
            dr_epoch0_in_ram: true,
            dr_epoch1_in_ram: false,
            dr_epoch2_derived_from_stolen_only: false,
            dr_stolen_epoch1_ram: false,
            dr_epoch0_compromised: false,
            dr_epoch2_compromised: false,
            fim_cur_gen: 0,
            fim_queued_token_gen: None,
            fim_stale_leaked: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InvariantViolation {
    invariant: &'static str,
    detail: String,
}

/// Evaluates all 6 components of $\mathcal{I}_{\text{WSP-TP}}(s)$:
/// $\mathcal{I}_{\text{nonce}} \land \mathcal{I}_{\text{replay}} \land \mathcal{I}_{\text{dedup}}
/// \land \mathcal{I}_{\text{kms}} \land \mathcal{I}_{\text{pq-pcs}} \land \mathcal{I}_{\text{epoch-cancel}}$.
fn check_all_invariants(s: &ModelState) -> Result<(), InvariantViolation> {
    // 1. I_nonce: AEAD nonce uniqueness per key epoch
    if s.nonce_epoch_reuse {
        return Err(InvariantViolation {
            invariant: "I_nonce",
            detail: format!(
                "AEAD nonce reused under key epoch {}",
                s.kms_active_epoch
            ),
        });
    }

    // 2. I_replay: ReplayGuard injective 0-RTT anti-replay
    if s.replay_0rtt_accepted {
        return Err(InvariantViolation {
            invariant: "I_replay",
            detail: "Replayed 0-RTT ticket/nonce accepted by server".into(),
        });
    }

    // 3. I_dedup: Exactly-once (session_id, seq) execution across Pod A & Pod B
    if s.double_exec_detected || (s.pod_a_exec_mask & s.pod_b_exec_mask) != 0 {
        return Err(InvariantViolation {
            invariant: "I_dedup",
            detail: format!(
                "Duplicate execution across pods (pod_a={:#x}, pod_b={:#x})",
                s.pod_a_exec_mask, s.pod_b_exec_mask
            ),
        });
    }

    // 4. I_kms: KMS monotonic epoch policy, anti-downgrade WIT1, fail-closed revocation & kid AAD
    if s.forged_or_revoked_accepted {
        return Err(InvariantViolation {
            invariant: "I_kms",
            detail: format!(
                "Revoked, mutated, or kid-swapped ticket accepted at min_epoch={}",
                s.kms_min_epoch
            ),
        });
    }
    if s.kms_min_epoch > s.kms_active_epoch {
        return Err(InvariantViolation {
            invariant: "I_kms",
            detail: "kms_min_epoch exceeded kms_active_epoch".into(),
        });
    }
    if s.kms_min_epoch > 1 && s.kms_legacy_wit1_allowed {
        return Err(InvariantViolation {
            invariant: "I_kms",
            detail: "Legacy WIT1 remained enabled after min_epoch > 1".into(),
        });
    }

    // 5. I_pq_pcs: Forward secrecy (epoch 0), 1-step PQ healing (epoch 2), & ML-DSA-65 auth pinning
    if s.downgrade_accepted {
        return Err(InvariantViolation {
            invariant: "I_pq_pcs",
            detail: "Auth algorithm downgrade attempt was accepted".into(),
        });
    }
    if s.dr_epoch0_compromised {
        return Err(InvariantViolation {
            invariant: "I_pq_pcs",
            detail: "Epoch-0 forward secrecy violated after Epoch-1 RAM steal".into(),
        });
    }
    if s.dr_epoch2_compromised {
        return Err(InvariantViolation {
            invariant: "I_pq_pcs",
            detail: "Epoch-2 post-compromise healing violated after RatchetPqKemStep".into(),
        });
    }

    // 6. I_epoch_cancel: SpeculativeFimEngine monotonic generation & zero stale token leaks
    if s.fim_stale_leaked {
        return Err(InvariantViolation {
            invariant: "I_epoch_cancel",
            detail: format!(
                "Stale FIM token admitted after CancelEpoch (cur_gen={})",
                s.fim_cur_gen
            ),
        });
    }

    Ok(())
}

/// Server AEAD ticket sealing primitive. Checks nonce uniqueness organically;
/// `MutantKind::AllowNonceReuse` disables the nonce-counter advance bug.
fn server_seal_wit2(state: &mut ModelState, mutant: MutantKind) -> WitTicket {
    let nonce_id = state.aead_nonce_ctr.min(7);
    let bit = 1u8 << nonce_id;
    if (state.used_nonces_cur_epoch_mask & bit) != 0 {
        state.nonce_epoch_reuse = true;
    }
    state.used_nonces_cur_epoch_mask |= bit;
    if mutant != MutantKind::AllowNonceReuse {
        state.aead_nonce_ctr = state.aead_nonce_ctr.saturating_add(1).min(7);
    }

    let ticket = WitTicket {
        epoch: state.kms_active_epoch,
        kid: state.kms_active_epoch,
        tampered: false,
        swapped_kid: false,
        is_legacy_wit1: false,
    };
    state.client_wit = Some(ticket);
    if state.adv_wit.is_none() {
        state.adv_wit = Some(ticket);
    }
    ticket
}

/// Server `ImmortalKeyRing::open_ticket` verification guard.
/// `MutantKind::SkipKmsRevocation` disables the `epoch >= kms_min_epoch` & legacy `WIT1` checks.
fn server_verify_ticket(state: &mut ModelState, t: WitTicket, mutant: MutantKind) -> bool {
    // AEAD integrity & AAD `b"WIT2" || kid_be` verification always reject bit-flips / kid swaps
    if t.tampered || t.swapped_kid {
        return false;
    }
    if t.is_legacy_wit1 && !state.kms_legacy_wit1_allowed {
        return false;
    }
    let epoch_ok = mutant == MutantKind::SkipKmsRevocation || t.epoch >= state.kms_min_epoch;
    if !epoch_ok {
        return false;
    }

    // Ticket was admitted by server: check whether security property was violated
    if t.epoch < state.kms_min_epoch || (t.is_legacy_wit1 && state.kms_min_epoch > 1) {
        state.forged_or_revoked_accepted = true;
    }
    true
}

/// Server `ReplayGuard` 0-RTT verification guard.
/// `MutantKind::Allow0RttReplay` disables the JTI/nonce replay check.
fn server_accept_0rtt(state: &mut ModelState, gen: u8, mutant: MutantKind) -> bool {
    if gen == 0 {
        return false;
    }
    let bit = 1u8 << (gen - 1);
    let already_used = (state.replay_guard_0rtt_mask & bit) != 0;
    if already_used && mutant != MutantKind::Allow0RttReplay {
        return false;
    }
    if already_used {
        state.replay_0rtt_accepted = true;
    }
    state.replay_guard_0rtt_mask |= bit;
    true
}

/// Server `(session_id, seq)` idempotent execution guard.
/// `MutantKind::SkipDedupOnFailover` disables dedup enforcement on Pod B.
fn server_execute_seq(state: &mut ModelState, seq: u8, mutant: MutantKind) {
    let seq_bit = 1u8 << (seq - 1);
    let already_executed = ((state.pod_a_exec_mask | state.pod_b_exec_mask) & seq_bit) != 0;
    if already_executed {
        let enforce_dedup =
            !(mutant == MutantKind::SkipDedupOnFailover && state.active_pod == PodId::PodB);
        if enforce_dedup {
            // DedupSlot::Completed returns cached response with zero re-execution
            return;
        }
        state.double_exec_detected = true;
    }
    match state.active_pod {
        PodId::PodA => state.pod_a_exec_mask |= seq_bit,
        PodId::PodB => state.pod_b_exec_mask |= seq_bit,
    }
    let _ = server_seal_wit2(state, mutant);
}

fn step_state(state: &ModelState, tr: TransitionKind, mutant: MutantKind) -> Option<ModelState> {
    let mut next = state.clone();

    match tr {
        TransitionKind::Client1RttInit => {
            if state.phase != HandshakePhase::Idle {
                return None;
            }
            next.phase = HandshakePhase::ClientInitSent;
            Some(next)
        }
        TransitionKind::Server1RttAccept => {
            if state.phase != HandshakePhase::ClientInitSent {
                return None;
            }
            // Enforce ML-DSA-65 pinning: reject unauthenticated downgrade handshakes
            if state.downgrade_auth_pending {
                next.downgrade_auth_pending = false;
                return Some(next);
            }
            next.mldsa_verified = true;
            if next.ticket_0rtt_gen == 0 {
                next.ticket_0rtt_gen = 1;
            }
            let _ = server_seal_wit2(&mut next, mutant);
            next.phase = HandshakePhase::ActiveSession;
            Some(next)
        }
        TransitionKind::Client0RttResume => {
            if state.phase != HandshakePhase::ActiveSession || state.ticket_0rtt_gen == 0 {
                return None;
            }
            let gen = state.ticket_0rtt_gen;
            let bit = 1u8 << (gen - 1);
            if (state.replay_guard_0rtt_mask & bit) != 0 {
                return None;
            }
            if server_accept_0rtt(&mut next, gen, mutant) {
                next.adv_captured_0rtt_gen = gen;
                if next.ticket_0rtt_gen < 2 {
                    next.ticket_0rtt_gen += 1;
                }
            }
            Some(next)
        }
        TransitionKind::AdversaryReplay0Rtt => {
            if state.adv_captured_0rtt_gen == 0 {
                return None;
            }
            // Adversary replays the already-consumed 0-RTT ticket to the server guard
            let _ = server_accept_0rtt(&mut next, state.adv_captured_0rtt_gen, mutant);
            Some(next)
        }
        TransitionKind::AdversaryMutateTicket => {
            let base = state.adv_wit.or(state.client_wit)?;
            if !base.tampered {
                next.adv_wit = Some(WitTicket {
                    tampered: true,
                    ..base
                });
                return Some(next);
            }
            // Adversary submits mutated ticket to server_verify_ticket
            let _ = server_verify_ticket(&mut next, base, mutant);
            next.adv_wit = state.client_wit;
            Some(next)
        }
        TransitionKind::AdversarySwapTicketKid => {
            let base = state.adv_wit.or(state.client_wit)?;
            if !base.swapped_kid {
                let swapped_kid = if base.kid == 1 { 2 } else { 1 };
                next.adv_wit = Some(WitTicket {
                    kid: swapped_kid,
                    swapped_kid: true,
                    ..base
                });
                return Some(next);
            }
            // Adversary submits kid-swapped ticket to server_verify_ticket
            let _ = server_verify_ticket(&mut next, base, mutant);
            next.adv_wit = state.client_wit;
            Some(next)
        }
        TransitionKind::KmsRotateKey => {
            if state.kms_active_epoch >= 3 {
                return None;
            }
            next.kms_active_epoch += 1;
            next.aead_nonce_ctr = 0;
            next.used_nonces_cur_epoch_mask = 0;
            Some(next)
        }
        TransitionKind::KmsRevokeEpoch => {
            if state.kms_min_epoch >= state.kms_active_epoch {
                return None;
            }
            next.kms_min_epoch = state.kms_active_epoch;
            if mutant != MutantKind::SkipKmsRevocation && next.kms_min_epoch > 1 {
                next.kms_legacy_wit1_allowed = false;
            }
            // Notice: client_wit and adv_wit are NOT rewritten; if they hold an older epoch,
            // submitting them to Pod B / server_verify_ticket tests revocation enforcement!
            Some(next)
        }
        TransitionKind::PodAFailoverToPodB => {
            if state.phase != HandshakePhase::ActiveSession || state.active_pod == PodId::PodB {
                return None;
            }
            let ticket = state.client_wit?;
            if server_verify_ticket(&mut next, ticket, mutant) {
                next.active_pod = PodId::PodB;
            }
            Some(next)
        }
        TransitionKind::ClientSendSeq => {
            if state.phase != HandshakePhase::ActiveSession {
                return None;
            }
            if state.inflight_seq == 0 {
                if state.next_seq > 2 {
                    return None;
                }
                next.inflight_seq = state.next_seq;
                next.next_seq += 1;
                Some(next)
            } else {
                // Deliver inflight_seq to current active_pod; if client holds a ticket,
                // validate it when crossing to Pod B or presenting it in envelope.
                if let Some(t) = state.client_wit {
                    if !server_verify_ticket(&mut next, t, mutant) {
                        // Client ticket revoked: re-bootstrap via 1-RTT if needed
                        next.inflight_seq = 0;
                        return Some(next);
                    }
                }
                server_execute_seq(&mut next, state.inflight_seq, mutant);
                next.inflight_seq = 0;
                Some(next)
            }
        }
        TransitionKind::AdversaryDropOrDup => {
            if state.phase != HandshakePhase::ActiveSession {
                return None;
            }
            if state.dup_seq_in_flight != 0 {
                // Adversary injects duplicated (session_id, seq) at active_pod
                server_execute_seq(&mut next, state.dup_seq_in_flight, mutant);
                next.dup_seq_in_flight = 0;
                return Some(next);
            }
            let executed_mask = state.pod_a_exec_mask | state.pod_b_exec_mask;
            if executed_mask != 0 {
                let dup_seq = if (executed_mask & 1) != 0 { 1 } else { 2 };
                next.dup_seq_in_flight = dup_seq;
                return Some(next);
            }
            if state.inflight_seq != 0 {
                // Adversary drops in-flight packet cleanly
                next.inflight_seq = 0;
                return Some(next);
            }
            None
        }
        TransitionKind::RatchetSymStep => {
            if state.phase != HandshakePhase::ActiveSession || state.dr_sym_step >= 2 {
                return None;
            }
            next.dr_sym_step += 1;
            Some(next)
        }
        TransitionKind::RatchetPqKemStep => {
            if state.phase != HandshakePhase::ActiveSession || state.dr_epoch >= 2 {
                return None;
            }
            let new_epoch = state.dr_epoch + 1;
            next.dr_epoch = new_epoch;
            next.dr_sym_step = 0;
            if new_epoch == 1 {
                // Entering Epoch 1 zeroizes Epoch-0 chain/root secrets
                next.dr_epoch0_in_ram = false;
                next.dr_epoch1_in_ram = true;
            } else if new_epoch == 2 {
                if mutant != MutantKind::SkipPqHealSecretReset {
                    // Genuine X25519 + ML-KEM-768 root ratchet replaces Epoch-1 RAM secrets
                    next.dr_epoch1_in_ram = false;
                    next.dr_epoch2_derived_from_stolen_only = false;
                } else {
                    // Buggy heal fails to mix fresh KEM secret / clear Epoch-1 RAM secret
                    next.dr_epoch2_derived_from_stolen_only = true;
                    if next.dr_stolen_epoch1_ram {
                        next.dr_epoch2_compromised = true;
                    }
                }
            }
            Some(next)
        }
        TransitionKind::AdversaryStealEpoch1Ram => {
            if state.phase != HandshakePhase::ActiveSession || state.dr_epoch < 1 || state.dr_stolen_epoch1_ram {
                return None;
            }
            next.dr_stolen_epoch1_ram = true;
            // Adversary inspects whatever epoch keys remain in RAM at theft time
            if state.dr_epoch0_in_ram {
                next.dr_epoch0_compromised = true;
            }
            if state.dr_epoch == 2 && (state.dr_epoch1_in_ram || state.dr_epoch2_derived_from_stolen_only) {
                next.dr_epoch2_compromised = true;
            }
            Some(next)
        }
        TransitionKind::FimKeystrokeCancelEpoch => {
            if state.phase != HandshakePhase::ActiveSession {
                return None;
            }
            if let Some(tok_gen) = state.fim_queued_token_gen {
                if state.fim_cur_gen < 2 {
                    // Keystroke arrives: Lane-0 CancelEpoch advances current_gen
                    next.fim_cur_gen += 1;
                    // Correct SpeculativeFimEngine purges stale queued tokens; buggy gate leaves them queued
                    if mutant != MutantKind::SkipFimEpochGate {
                        next.fim_queued_token_gen = None;
                    }
                    return Some(next);
                }
                // Admission gate attempts to flush queued token
                let gate_admits = mutant == MutantKind::SkipFimEpochGate || tok_gen >= state.fim_cur_gen;
                if gate_admits && tok_gen < state.fim_cur_gen {
                    next.fim_stale_leaked = true;
                }
                next.fim_queued_token_gen = None;
                return Some(next);
            }
            if state.fim_cur_gen <= 2 {
                // Enqueue a speculative FIM token tagged with current generation
                next.fim_queued_token_gen = Some(state.fim_cur_gen);
                return Some(next);
            }
            None
        }
        TransitionKind::AuthAlgDowngradeAttempt => {
            if state.phase == HandshakePhase::ClientInitSent && !state.downgrade_auth_pending {
                next.downgrade_auth_pending = true;
                return Some(next);
            }
            if state.phase == HandshakePhase::ActiveSession {
                // Adversary crafts a legacy unversioned WIT1 ticket and submits to server_verify_ticket
                let legacy_t = WitTicket {
                    epoch: 1,
                    kid: 1,
                    tampered: false,
                    swapped_kid: false,
                    is_legacy_wit1: true,
                };
                if server_verify_ticket(&mut next, legacy_t, mutant) && state.kms_min_epoch > 1 {
                    next.downgrade_accepted = true;
                }
                return Some(next);
            }
            None
        }
    }
}

struct BfsOutcome {
    states_explored: usize,
    transitions_checked: usize,
    transition_counts: BTreeMap<String, usize>,
    max_depth: usize,
    exhaustive_completed: bool,
    counterexamples_found: usize,
    first_counterexample: Option<String>,
}

fn run_bfs_model_check(mutant: MutantKind, max_states: usize) -> BfsOutcome {
    let init = ModelState::initial();
    let mut visited: HashSet<ModelState> = HashSet::with_capacity(32_768);
    let mut queue: VecDeque<(ModelState, usize)> = VecDeque::with_capacity(8_192);
    let mut transition_counts: BTreeMap<String, usize> = BTreeMap::new();
    for tr in TransitionKind::ALL {
        transition_counts.insert(tr.name().to_string(), 0);
    }

    visited.insert(init.clone());
    queue.push_back((init, 0));

    let mut transitions_checked = 0usize;
    let mut max_depth = 0usize;
    let mut counterexamples_found = 0usize;
    let mut first_counterexample: Option<String> = None;
    let mut hit_state_cap = false;

    while let Some((state, depth)) = queue.pop_front() {
        if depth > max_depth {
            max_depth = depth;
        }
        if let Err(viol) = check_all_invariants(&state) {
            counterexamples_found += 1;
            if first_counterexample.is_none() {
                first_counterexample = Some(format!(
                    "depth={} invariant={} detail={}",
                    depth, viol.invariant, viol.detail
                ));
            }
            if mutant != MutantKind::None {
                break;
            }
        }

        for tr in TransitionKind::ALL {
            if let Some(next_state) = step_state(&state, tr, mutant) {
                transitions_checked += 1;
                *transition_counts.get_mut(tr.name()).unwrap() += 1;
                if let Err(viol) = check_all_invariants(&next_state) {
                    counterexamples_found += 1;
                    if first_counterexample.is_none() {
                        first_counterexample = Some(format!(
                            "depth={} transition={} invariant={} detail={}",
                            depth + 1,
                            tr.name(),
                            viol.invariant,
                            viol.detail
                        ));
                    }
                    if mutant != MutantKind::None {
                        return BfsOutcome {
                            states_explored: visited.len(),
                            transitions_checked,
                            transition_counts,
                            max_depth,
                            exhaustive_completed: false,
                            counterexamples_found,
                            first_counterexample,
                        };
                    }
                }
                if visited.len() < max_states {
                    if visited.insert(next_state.clone()) {
                        queue.push_back((next_state, depth + 1));
                    }
                } else {
                    hit_state_cap = true;
                }
            }
        }
    }

    BfsOutcome {
        states_explored: visited.len(),
        transitions_checked,
        transition_counts,
        max_depth,
        exhaustive_completed: queue.is_empty() && !hit_state_cap,
        counterexamples_found,
        first_counterexample,
    }
}

fn verify_concrete_primitives_against_model() {
    // 1. Concrete KMS + ImmortalReplayGuard + WIT2 kid AAD & anti-downgrade check
    let k1 = ImmortalClusterKey::new([0x11; 32]);
    let k2 = ImmortalClusterKey::new([0x22; 32]);
    let mut ring = ImmortalKeyRing::new(1, k1.clone());
    let mut rg = ImmortalReplayGuard::new(64);
    let now_ms = 1_700_000_000_000u64;

    let t1 = ImmortalTicket {
        session_id: 0xDEAD_BEEF_CAFE_0001,
        epoch: 1,
        last_acked_seq: 1,
        created_ms: now_ms,
        expires_ms: now_ms + 300_000,
        client_binding: [0xAA; 16],
    };
    let wire1 = ring.seal_ticket(&t1).expect("seal WIT2 kid=1");
    assert_eq!(wire1.len(), IMMORTAL_TICKET_V2_WIRE_LEN);

    // Swap kid in header without changing ciphertext -> must fail AAD verification
    let mut swapped = wire1.clone();
    swapped[4..8].copy_from_slice(&2u32.to_be_bytes());
    assert!(ring.open_ticket(&swapped, now_ms).is_err());

    // Rotate to kid=2 and verify grace acceptance + replay guard single-use
    ring.rotate(2, k2, 60_000, now_ms + 1_000)
        .expect("rotate to kid=2");
    let (opened, kid) = rg
        .open_and_verify_with_keyring(&wire1, &ring, now_ms + 2_000)
        .expect("accept grace kid=1 once");
    assert_eq!(kid, 1);
    assert_eq!(opened.session_id, t1.session_id);
    // Replay same wire1 -> ReplayGuard must reject
    assert!(rg
        .open_and_verify_with_keyring(&wire1, &ring, now_ms + 2_001)
        .is_err());

    // Revoke epoch < 2 -> kid=1 rejected & legacy WIT1 disabled
    ring.revoke_before_epoch(2);
    assert!(!ring.allow_legacy_wit1());
    let wit1 = t1.seal(k1.as_bytes()).expect("seal legacy WIT1");
    assert!(ring.open_ticket(&wit1, now_ms + 2_100).is_err());

    // 2. Concrete SpeculativeFimEngine monotonic CancelEpoch preemption check
    let mut sched = SpeculativeFimEngine::scheduler(77);
    assert!(sched.admit_or_drop(0, 16));
    let cancel = sched.preempt(1);
    assert_eq!(cancel.new_gen_epoch, 1);
    assert!(!sched.admit_or_drop(0, 16));
    assert_eq!(sched.dropped_stale_tokens(), 1);
}

#[test]
fn test_formal_state_machine_model_checker() {
    let t0 = Instant::now();
    println!("\n==============================================================================================");
    println!("  WSP-TP EXECUTABLE RUST STATE-MACHINE MODEL CHECKER (BFS, EQUATION 20 INVARIANTS)");
    println!("==============================================================================================");

    verify_concrete_primitives_against_model();

    let clean = run_bfs_model_check(MutantKind::None, 200_000);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "  [BFS] Explored {} distinct canonicalized states | {} transitions checked | max_depth={} | exhaustive={} | {:.2} ms",
        clean.states_explored,
        clean.transitions_checked,
        clean.max_depth,
        clean.exhaustive_completed,
        elapsed_ms
    );
    assert!(
        clean.states_explored >= 10_000,
        "Expected >= 10,000 explored states, got {}",
        clean.states_explored
    );
    assert_eq!(
        clean.counterexamples_found, 0,
        "Unexpected counterexample in clean protocol model: {:?}",
        clean.first_counterexample
    );
    for tr in TransitionKind::ALL {
        let count = clean.transition_counts[tr.name()];
        assert!(count > 0, "Transition {} was never exercised!", tr.name());
    }

    // Negative-mutation self-check: prove our invariant checker catches every class of bug
    let mutants = [
        ("AllowNonceReuse", MutantKind::AllowNonceReuse),
        ("Allow0RttReplay", MutantKind::Allow0RttReplay),
        ("SkipDedupOnFailover", MutantKind::SkipDedupOnFailover),
        ("SkipKmsRevocation", MutantKind::SkipKmsRevocation),
        ("SkipPqHealSecretReset", MutantKind::SkipPqHealSecretReset),
        ("SkipFimEpochGate", MutantKind::SkipFimEpochGate),
    ];

    let mut mutant_results = Vec::new();
    for (name, m) in mutants {
        let res = run_bfs_model_check(m, 40_000);
        assert!(
            res.counterexamples_found > 0,
            "Negative mutant {name} escaped invariant detection!"
        );
        println!(
            "  [Negative Self-Check] Mutant {:<24} -> CAUGHT at state {} ({})",
            name,
            res.states_explored,
            res.first_counterexample.as_deref().unwrap_or("")
        );
        mutant_results.push(json!({
            "mutant": name,
            "caught": true,
            "states_until_detection": res.states_explored,
            "counterexample": res.first_counterexample
        }));
    }

    let invariants_verified = vec![
        "I_nonce: AEAD (key_epoch, nonce) uniqueness",
        "I_replay: 0-RTT ReplayGuard injective single-use acceptance",
        "I_dedup: (session_id, seq) exactly-once execution across Pod A & Pod B",
        "I_kms: WIT2 kid-AAD binding, monotonic revocation & WIT1 anti-downgrade",
        "I_pq_pcs: PqDoubleRatchet epoch-0 forward secrecy, 1-step PQ healing & ML-DSA-65 auth pinning",
        "I_epoch_cancel: SpeculativeFimEngine monotonic CancelEpoch with zero stale token leaks",
    ];

    let report = json!({
        "suite": "wsp_tp_formal_state_machine_model_checker",
        "equation_reference": "Equation 20 (I_WSP-TP)",
        "states_explored": clean.states_explored,
        "transitions_checked": clean.transitions_checked,
        "max_bfs_depth": clean.max_depth,
        "exhaustive_bfs_completed": clean.exhaustive_completed,
        "counterexamples_found": clean.counterexamples_found,
        "negative_mutation_caught": true,
        "mutants_tested": mutants.len(),
        "mutants_caught": mutant_results.len(),
        "mutant_self_checks": mutant_results,
        "invariants_verified": invariants_verified,
        "transition_coverage": clean.transition_counts,
        "formal_specs": {
            "proverif": "docs/formal/wsp_tp_handshake_and_ratchet.pv",
            "tamarin": "docs/formal/wsp_tp_immortal_kms.spthy"
        },
        "elapsed_ms": elapsed_ms,
        "all_passed": true
    });

    fs::create_dir_all("results").expect("create results dir");
    fs::write(
        "results/formal_verification_report.json",
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .expect("write results/formal_verification_report.json");

    println!("  Saved -> results/formal_verification_report.json");
    println!("==============================================================================================\n");
}
