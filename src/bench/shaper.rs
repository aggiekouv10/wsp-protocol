use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

pub const PHASE_INIT: u8 = 0;
pub const PHASE_STEADY: u8 = 1;
pub const PHASE_RECOVERY: u8 = 2;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub id: &'static str,
    pub target_rtt_ms: u64,
    pub one_way_delay_ms: u64,
    pub loss_rate_per_dir: f64,
    pub bandwidth_bps_per_dir: u64,
}

pub const PROFILE_1: NetworkProfile = NetworkProfile {
    id: "p1_30ms_0pct",
    target_rtt_ms: 30,
    one_way_delay_ms: 15,
    loss_rate_per_dir: 0.0,
    bandwidth_bps_per_dir: 10_000_000,
};

pub const PROFILE_2: NetworkProfile = NetworkProfile {
    id: "p2_100ms_1pct",
    target_rtt_ms: 100,
    one_way_delay_ms: 50,
    loss_rate_per_dir: 0.01,
    bandwidth_bps_per_dir: 10_000_000,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireByteBreakdown {
    pub init_bytes: u64,
    pub steady_bytes: u64,
    pub recovery_bytes: u64,
    pub total_bytes: u64,
    pub raw_payload_bytes: u64,
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
    pub capture_boundary: String,
    pub impairment_verified: bool,
    pub impairment_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileVerification {
    pub profile_id: String,
    pub transport: String,
    pub target_rtt_ms: u64,
    pub observed_rtt_median_ms: f64,
    pub observed_rtt_mean_ms: f64,
    pub target_loss_per_dir: f64,
    pub observed_roundtrip_loss_rate: f64,
    pub bandwidth_cap_bps: u64,
    pub verified: bool,
    pub note: String,
}

pub struct PhaseCounters {
    phase: AtomicU8,
    init_bytes: AtomicU64,
    steady_bytes: AtomicU64,
    recovery_bytes: AtomicU64,
    raw_payload_bytes: AtomicU64,
    packets_forwarded: AtomicU64,
    packets_dropped: AtomicU64,
}

impl Default for PhaseCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl PhaseCounters {
    pub fn new() -> Self {
        Self {
            phase: AtomicU8::new(PHASE_INIT),
            init_bytes: AtomicU64::new(0),
            steady_bytes: AtomicU64::new(0),
            recovery_bytes: AtomicU64::new(0),
            raw_payload_bytes: AtomicU64::new(0),
            packets_forwarded: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
        }
    }

    pub fn set_phase(&self, phase: u8) {
        self.phase.store(phase, Ordering::SeqCst);
    }

    pub fn record_wire(&self, wire_bytes: u64, payload_bytes: u64) {
        self.raw_payload_bytes
            .fetch_add(payload_bytes, Ordering::Relaxed);
        self.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        match self.phase.load(Ordering::Relaxed) {
            PHASE_INIT => {
                self.init_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
            }
            PHASE_STEADY => {
                self.steady_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
            }
            _ => {
                self.recovery_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn record_drop(&self, wire_bytes: u64) {
        self.packets_dropped.fetch_add(1, Ordering::Relaxed);
        match self.phase.load(Ordering::Relaxed) {
            PHASE_INIT => {
                self.init_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
            }
            PHASE_STEADY => {
                self.steady_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
            }
            _ => {
                self.recovery_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn snapshot(&self, boundary: &str, verified: bool, note: &str) -> WireByteBreakdown {
        let init = self.init_bytes.load(Ordering::Relaxed);
        let steady = self.steady_bytes.load(Ordering::Relaxed);
        let rec = self.recovery_bytes.load(Ordering::Relaxed);
        WireByteBreakdown {
            init_bytes: init,
            steady_bytes: steady,
            recovery_bytes: rec,
            total_bytes: init + steady + rec,
            raw_payload_bytes: self.raw_payload_bytes.load(Ordering::Relaxed),
            packets_forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            capture_boundary: boundary.to_string(),
            impairment_verified: verified,
            impairment_note: note.to_string(),
        }
    }
}

/// Shared per-direction serialization scheduler enforcing a global bandwidth cap + one-way delay.
/// Delivery timestamps are strictly monotonic per direction so a single FIFO sender task
/// guarantees zero out-of-order datagram delivery while remaining fully pipelined.
struct DirectionPacer {
    next_free: Mutex<Instant>,
    bps: u64,
    one_way_delay: Duration,
    loss_rate: f64,
    rng: Mutex<ChaCha8Rng>,
}

impl DirectionPacer {
    fn new(bps: u64, one_way_delay_ms: u64, loss_rate: f64, seed: u64) -> Self {
        Self {
            next_free: Mutex::new(Instant::now()),
            bps,
            one_way_delay: Duration::from_millis(one_way_delay_ms),
            loss_rate,
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
        }
    }

    fn should_drop(&self) -> bool {
        if self.loss_rate <= 0.0 {
            return false;
        }
        let mut rng = self.rng.lock().expect("rng lock");
        rng.gen::<f64>() < self.loss_rate
    }

    fn schedule_delivery(&self, wire_bytes: u64) -> Instant {
        let tx_nanos = ((wire_bytes as u128) * 8 * 1_000_000_000) / (self.bps.max(1) as u128);
        let tx_dur = Duration::from_nanos(tx_nanos as u64);
        let now = Instant::now();
        let mut next = self.next_free.lock().expect("pacer lock");
        let start = if *next > now { *next } else { now };
        let finish = start + tx_dur;
        *next = finish;
        finish + self.one_way_delay
    }
}

// ============================================================================
// Transparent FIFO-Ordered UDP Bottleneck Shaper
// ============================================================================

pub struct UdpShaperHandle {
    pub listen_addr: SocketAddr,
    pub counters: Arc<PhaseCounters>,
    stop: Arc<AtomicBool>,
    profile: NetworkProfile,
}

impl UdpShaperHandle {
    pub fn set_phase(&self, phase: u8) {
        self.counters.set_phase(phase);
    }

    pub fn breakdown(&self) -> WireByteBreakdown {
        self.counters.snapshot(
            "userspace-udp-fifo-bottleneck (IPv4 20B + UDP 8B + raw QUIC datagrams, both dirs counted once)",
            true,
            &format!(
                "FIFO-ordered UDP datagram delay={}ms/dir, loss={:.2}%/dir, shared cap={} bps/dir",
                self.profile.one_way_delay_ms,
                self.profile.loss_rate_per_dir * 100.0,
                self.profile.bandwidth_bps_per_dir
            ),
        )
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for UdpShaperHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum UdpQueuedItem {
    ToServer {
        deliver_at: Instant,
        sock: Arc<UdpSocket>,
        pkt: Vec<u8>,
    },
    ToClient {
        deliver_at: Instant,
        client_addr: SocketAddr,
        pkt: Vec<u8>,
    },
}

pub async fn start_udp_shaper(
    upstream: SocketAddr,
    profile: NetworkProfile,
    seed: u64,
) -> std::io::Result<UdpShaperHandle> {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let listen_addr = front.local_addr()?;
    let counters = Arc::new(PhaseCounters::new());
    let stop = Arc::new(AtomicBool::new(false));

    let c2s = Arc::new(DirectionPacer::new(
        profile.bandwidth_bps_per_dir,
        profile.one_way_delay_ms,
        profile.loss_rate_per_dir,
        seed ^ 0xC250,
    ));
    let s2c = Arc::new(DirectionPacer::new(
        profile.bandwidth_bps_per_dir,
        profile.one_way_delay_ms,
        profile.loss_rate_per_dir,
        seed ^ 0x52C0,
    ));

    // Single FIFO ordered sender task per direction (prevents Windows timer batching from reordering QUIC bursts!)
    let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<UdpQueuedItem>();
    let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<UdpQueuedItem>();

    tokio::spawn(async move {
        while let Some(item) = c2s_rx.recv().await {
            if let UdpQueuedItem::ToServer {
                deliver_at,
                sock,
                pkt,
            } = item
            {
                let now = Instant::now();
                if deliver_at > now {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deliver_at)).await;
                }
                let _ = sock.send(&pkt).await;
            }
        }
    });

    let front_for_s2c = front.clone();
    tokio::spawn(async move {
        while let Some(item) = s2c_rx.recv().await {
            if let UdpQueuedItem::ToClient {
                deliver_at,
                client_addr,
                pkt,
            } = item
            {
                let now = Instant::now();
                if deliver_at > now {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deliver_at)).await;
                }
                let _ = front_for_s2c.send_to(&pkt, client_addr).await;
            }
        }
    });

    let front_clone = front.clone();
    let counters_clone = counters.clone();
    let stop_clone = stop.clone();

    tokio::spawn(async move {
        let mut sessions: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 65535];
        while !stop_clone.load(Ordering::Relaxed) {
            let recv_res = tokio::time::timeout(
                Duration::from_millis(100),
                front_clone.recv_from(&mut buf),
            )
            .await;
            let Ok(Ok((n, client_addr))) = recv_res else {
                continue;
            };
            let pkt = buf[..n].to_vec();
            let wire_bytes = (20 + 8 + n) as u64;

            let back_sock = if let Some(s) = sessions.get(&client_addr) {
                s.clone()
            } else {
                let Ok(s) = UdpSocket::bind("127.0.0.1:0").await else {
                    continue;
                };
                if s.connect(upstream).await.is_err() {
                    continue;
                }
                let s = Arc::new(s);
                sessions.insert(client_addr, s.clone());

                let back_rx = s.clone();
                let s2c_tx_c = s2c_tx.clone();
                let s2c_pacer = s2c.clone();
                let cnt = counters_clone.clone();
                let stp = stop_clone.clone();
                tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65535];
                    while !stp.load(Ordering::Relaxed) {
                        let rr = tokio::time::timeout(
                            Duration::from_millis(100),
                            back_rx.recv(&mut rbuf),
                        )
                        .await;
                        let Ok(Ok(rn)) = rr else {
                            continue;
                        };
                        let rpkt = rbuf[..rn].to_vec();
                        let rwire = (20 + 8 + rn) as u64;
                        if s2c_pacer.should_drop() {
                            cnt.record_drop(rwire);
                            continue;
                        }
                        let deliver_at = s2c_pacer.schedule_delivery(rwire);
                        cnt.record_wire(rwire, rn as u64);
                        let _ = s2c_tx_c.send(UdpQueuedItem::ToClient {
                            deliver_at,
                            client_addr,
                            pkt: rpkt,
                        });
                    }
                });
                s
            };

            if c2s.should_drop() {
                counters_clone.record_drop(wire_bytes);
                continue;
            }
            let deliver_at = c2s.schedule_delivery(wire_bytes);
            counters_clone.record_wire(wire_bytes, n as u64);
            let _ = c2s_tx.send(UdpQueuedItem::ToServer {
                deliver_at,
                sock: back_sock,
                pkt,
            });
        }
    });

    Ok(UdpShaperHandle {
        listen_addr,
        counters,
        stop,
        profile,
    })
}

pub async fn verify_udp_profile(profile: NetworkProfile, seed: u64) -> ProfileVerification {
    let echo_sock = UdpSocket::bind("127.0.0.1:0").await.expect("echo bind");
    let echo_addr = echo_sock.local_addr().unwrap();
    let stop_echo = Arc::new(AtomicBool::new(false));
    let stop_c = stop_echo.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok(Ok((n, peer))) =
                tokio::time::timeout(Duration::from_millis(50), echo_sock.recv_from(&mut buf)).await
            {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        }
    });

    let shaper = start_udp_shaper(echo_addr, profile, seed)
        .await
        .expect("start verify shaper");
    let probe = UdpSocket::bind("127.0.0.1:0").await.expect("probe bind");
    probe.connect(shaper.listen_addr).await.unwrap();

    let total_probes = 60usize;
    let mut rtts = Vec::new();
    let mut lost = 0usize;
    let mut rbuf = [0u8; 64];
    for i in 0..total_probes {
        let msg = (i as u64).to_be_bytes();
        let t0 = Instant::now();
        let _ = probe.send(&msg).await;
        match tokio::time::timeout(
            Duration::from_millis(profile.target_rtt_ms + 250),
            probe.recv(&mut rbuf),
        )
        .await
        {
            Ok(Ok(_)) => {
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            _ => {
                lost += 1;
            }
        }
    }

    stop_echo.store(true, Ordering::SeqCst);
    shaper.shutdown();

    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = if rtts.is_empty() {
        0.0
    } else {
        rtts[rtts.len() / 2]
    };
    let mean = if rtts.is_empty() {
        0.0
    } else {
        rtts.iter().sum::<f64>() / (rtts.len() as f64)
    };
    let loss_rate = (lost as f64) / (total_probes as f64);
    let rtt_ok = median >= (profile.target_rtt_ms as f64) * 0.85;

    ProfileVerification {
        profile_id: profile.id.to_string(),
        transport: "udp (quic-wsp & h3-sse)".to_string(),
        target_rtt_ms: profile.target_rtt_ms,
        observed_rtt_median_ms: median,
        observed_rtt_mean_ms: mean,
        target_loss_per_dir: profile.loss_rate_per_dir,
        observed_roundtrip_loss_rate: loss_rate,
        bandwidth_cap_bps: profile.bandwidth_bps_per_dir,
        verified: rtt_ok,
        note: format!(
            "UDP FIFO echo verification ({total_probes} probes): median RTT={median:.1}ms, roundtrip loss={:.2}% (expected ~{:.2}%)",
            loss_rate * 100.0,
            (1.0 - (1.0 - profile.loss_rate_per_dir).powi(2)) * 100.0
        ),
    }
}

// ============================================================================
// Pipelined FIFO TCP Bottleneck Shaper (Delay + 1-RTT Handshake + Shared 10 Mbit/s)
// Note: Userspace TCP proxies CANNOT inject kernel TCP packet drops or observe
// raw kernel TCP SYN/ACK/retransmission packets. Capture asymmetry and p2 loss
// limitations are reported transparently.
// ============================================================================

pub struct TcpShaperHandle {
    pub listen_addr: SocketAddr,
    pub counters: Arc<PhaseCounters>,
    stop: Arc<AtomicBool>,
    profile: NetworkProfile,
}

impl TcpShaperHandle {
    pub fn set_phase(&self, phase: u8) {
        self.counters.set_phase(phase);
    }

    pub fn breakdown(&self) -> WireByteBreakdown {
        let verified = self.profile.loss_rate_per_dir == 0.0;
        let note = if verified {
            format!(
                "Pipelined FIFO TCP delay={}ms/dir (+1-RTT SYN/SYN-ACK handshake delay), shared cap={} bps/dir, 0% loss; NOTE: byte total is exact observed TLS/TCP stream + estimated 40B IPv4/TCP hdr/1460B MSS + estimated 1 ACK/2 segs (userspace boundary, not raw NIC pcap)",
                self.profile.one_way_delay_ms, self.profile.bandwidth_bps_per_dir
            )
        } else {
            format!(
                "INCONCLUSIVE IMPAIRMENT FOR WSS: pipelined TCP shaper applied {}ms/dir delay and {} bps cap, but CANNOT inject real kernel TCP {:.1}% packet loss/retransmissions on Windows without kernel netem/WinDivert",
                self.profile.one_way_delay_ms,
                self.profile.bandwidth_bps_per_dir,
                self.profile.loss_rate_per_dir * 100.0
            )
        };
        self.counters.snapshot(
            "userspace-tcp-fifo-bottleneck (exact TLS stream + estimated IPv4/TCP 40B headers & ACKs)",
            verified,
            &note,
        )
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for TcpShaperHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn estimate_tcp_wire_bytes(payload_len: usize) -> u64 {
    let segs = payload_len.div_ceil(1460).max(1) as u64;
    let acks = segs.div_ceil(2).max(1);
    (payload_len as u64) + segs * 40 + acks * 40
}

pub async fn start_tcp_shaper(
    upstream: SocketAddr,
    profile: NetworkProfile,
    seed: u64,
) -> std::io::Result<TcpShaperHandle> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let listen_addr = listener.local_addr()?;
    let counters = Arc::new(PhaseCounters::new());
    let stop = Arc::new(AtomicBool::new(false));

    let c2s = Arc::new(DirectionPacer::new(
        profile.bandwidth_bps_per_dir,
        profile.one_way_delay_ms,
        0.0,
        seed ^ 0x7C25,
    ));
    let s2c = Arc::new(DirectionPacer::new(
        profile.bandwidth_bps_per_dir,
        profile.one_way_delay_ms,
        0.0,
        seed ^ 0x752C,
    ));

    let counters_c = counters.clone();
    let stop_c = stop.clone();
    let handshake_rtt = Duration::from_millis(profile.one_way_delay_ms * 2);

    tokio::spawn(async move {
        while !stop_c.load(Ordering::Relaxed) {
            let acc = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
            let Ok(Ok((client_sock, _))) = acc else {
                continue;
            };
            let _ = client_sock.set_nodelay(true);
            let cnt = counters_c.clone();
            let c2s_p = c2s.clone();
            let s2c_p = s2c.clone();
            tokio::spawn(async move {
                // Account for real 1-RTT TCP 3-way handshake delay (SYN + SYN-ACK) + 3*44B headers
                // so wss-json does not skip 1 RTT on connect/reconnect relative to QUIC!
                if handshake_rtt > Duration::ZERO {
                    tokio::time::sleep(handshake_rtt).await;
                }
                let Ok(server_sock) = TcpStream::connect(upstream).await else {
                    return;
                };
                let _ = server_sock.set_nodelay(true);
                cnt.record_wire(132, 0);

                let (mut cr, mut cw) = client_sock.into_split();
                let (mut sr, mut sw) = server_sock.into_split();

                // Pipelined FIFO delay channels per direction (reader never blocks on one-way delay!)
                let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();

                let w_s = tokio::spawn(async move {
                    while let Some((deliver_at, chunk)) = c2s_rx.recv().await {
                        let now = Instant::now();
                        if deliver_at > now {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deliver_at))
                                .await;
                        }
                        if sw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = sw.shutdown().await;
                });

                let w_c = tokio::spawn(async move {
                    while let Some((deliver_at, chunk)) = s2c_rx.recv().await {
                        let now = Instant::now();
                        if deliver_at > now {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deliver_at))
                                .await;
                        }
                        if cw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = cw.shutdown().await;
                });

                let cnt1 = cnt.clone();
                let r_c = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    loop {
                        match cr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let wire = estimate_tcp_wire_bytes(n);
                                let deliver_at = c2s_p.schedule_delivery(wire);
                                cnt1.record_wire(wire, n as u64);
                                if c2s_tx.send((deliver_at, buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                let cnt2 = cnt.clone();
                let r_s = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    loop {
                        match sr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let wire = estimate_tcp_wire_bytes(n);
                                let deliver_at = s2c_p.schedule_delivery(wire);
                                cnt2.record_wire(wire, n as u64);
                                if s2c_tx.send((deliver_at, buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                let _ = tokio::join!(r_c, r_s, w_s, w_c);
            });
        }
    });

    Ok(TcpShaperHandle {
        listen_addr,
        counters,
        stop,
        profile,
    })
}

pub async fn verify_tcp_profile(profile: NetworkProfile, seed: u64) -> ProfileVerification {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("tcp echo");
    let echo_addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    tokio::spawn(async move {
        if let Ok(Ok((mut s, _))) =
            tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
        {
            let _ = s.set_nodelay(true);
            let mut b = [0u8; 8];
            while !stop_c.load(Ordering::Relaxed) {
                match s.read_exact(&mut b).await {
                    Ok(_) => {
                        if s.write_all(&b).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });

    let shaper = start_tcp_shaper(echo_addr, profile, seed)
        .await
        .expect("start tcp shaper");
    let mut client = TcpStream::connect(shaper.listen_addr).await.unwrap();
    let _ = client.set_nodelay(true);
    // Warm up past simulated 1-RTT SYN/SYN-ACK handshake before measuring steady RTT probes
    let mut buf = [0u8; 8];
    let _ = client.write_all(&0u64.to_be_bytes()).await;
    let _ = client.read_exact(&mut buf).await;

    let mut rtts = Vec::new();
    for i in 1..=30u64 {
        let t0 = Instant::now();
        let _ = client.write_all(&i.to_be_bytes()).await;
        if client.read_exact(&mut buf).await.is_ok() {
            rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    stop.store(true, Ordering::SeqCst);
    shaper.shutdown();

    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = if rtts.is_empty() {
        0.0
    } else {
        rtts[rtts.len() / 2]
    };
    let mean = if rtts.is_empty() {
        0.0
    } else {
        rtts.iter().sum::<f64>() / (rtts.len() as f64)
    };
    let verified =
        profile.loss_rate_per_dir == 0.0 && median >= (profile.target_rtt_ms as f64) * 0.85;
    let note = if profile.loss_rate_per_dir > 0.0 {
        format!(
            "TCP FIFO echo median RTT={median:.1}ms, BUT kernel TCP 1% packet loss is NOT injectable in userspace on Windows (marked Inconclusive for WSS on p2)"
        )
    } else {
        format!("TCP FIFO echo verification (30 probes): median RTT={median:.1}ms, loss=0%")
    };

    ProfileVerification {
        profile_id: profile.id.to_string(),
        transport: "tcp (wss-json)".to_string(),
        target_rtt_ms: profile.target_rtt_ms,
        observed_rtt_median_ms: median,
        observed_rtt_mean_ms: mean,
        target_loss_per_dir: profile.loss_rate_per_dir,
        observed_roundtrip_loss_rate: 0.0,
        bandwidth_cap_bps: profile.bandwidth_bps_per_dir,
        verified,
        note,
    }
}
