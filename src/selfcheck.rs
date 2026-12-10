//! Periodic self-verification of mDNS multicast membership and announcements.

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};

use crate::legacy_unicast::{self, IfaceAddr4, MDNS_PORT, QTYPE_A, QTYPE_AAAA};
use crate::mdns::{AnnounceLog, MdnsPublisher};

/// IPv4 mDNS group 224.0.0.251, as it appears in `/proc/net/igmp` (LE hex).
pub const MDNS_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// Snapshot of the last self-check, shared with `microdns doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub ok: bool,
    pub igmp_ok: bool,
    pub daemon_alive: bool,
    pub announce_fresh: bool,
    /// The host's own `.local` name answered an end-to-end multicast query on
    /// every used NIC (what `nss mdns_minimal` / a browser does).
    #[serde(default = "default_true")]
    pub resolve_ok: bool,
    /// NICs on which the end-to-end own-host query got no answer.
    #[serde(default)]
    pub resolve_failed_ifaces: Vec<String>,
    pub missing_igmp_ifaces: Vec<String>,
    pub stale_services: Vec<String>,
    pub escalation: Escalation,
    pub message: String,
}

fn default_true() -> bool {
    true
}

impl Default for Report {
    fn default() -> Self {
        Self {
            ok: true,
            igmp_ok: true,
            daemon_alive: true,
            announce_fresh: true,
            resolve_ok: true,
            resolve_failed_ifaces: Vec::new(),
            missing_igmp_ifaces: Vec::new(),
            stale_services: Vec::new(),
            escalation: Escalation::None,
            message: "not checked yet".into(),
        }
    }
}

/// How far the main loop has gone to recover from a failed check.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Escalation {
    None,
    Reannounce,
    RecreateDaemon,
}

/// Parse `/proc/net/igmp` into iface → joined groups.
///
/// Group addresses are stored little-endian hex (e.g. `FB0000E0` = 224.0.0.251).
#[must_use]
pub fn parse_igmp(contents: &str) -> HashMap<String, Vec<Ipv4Addr>> {
    let mut out: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
    let mut current: Option<String> = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Idx") {
            continue;
        }
        if !line.starts_with(|c: char| c.is_whitespace()) {
            // `2       eth0      :     2      V3`
            let mut parts = trimmed.split_whitespace();
            let _idx = parts.next();
            if let Some(name) = parts.next() {
                let name = name.trim_end_matches(':').to_string();
                current = Some(name.clone());
                out.entry(name).or_default();
            }
            continue;
        }
        if let Some(name) = &current {
            if let Some(token) = trimmed.split_whitespace().next() {
                if let Some(ip) = parse_igmp_group(token) {
                    out.entry(name.clone()).or_default().push(ip);
                }
            }
        }
    }
    out
}

fn parse_igmp_group(token: &str) -> Option<Ipv4Addr> {
    let hex = token.trim();
    if hex.len() != 8 {
        return None;
    }
    let le = u32::from_str_radix(hex, 16).ok()?;
    // /proc/net/igmp prints the address in host nibble order on little-endian:
    // 224.0.0.251 (0xE00000FB) → FB0000E0.
    Some(Ipv4Addr::from(le.to_le_bytes()))
}

/// Ifaces from `want` that do not currently have 224.0.0.251 joined.
#[must_use]
pub fn missing_mdns_membership(
    igmp: &HashMap<String, Vec<Ipv4Addr>>,
    want: &[IfaceAddr4],
) -> Vec<String> {
    let mut missing = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for a in want {
        if !seen.insert(&a.iface) {
            continue;
        }
        let groups = igmp.get(&a.iface).map(Vec::as_slice).unwrap_or(&[]);
        if !groups.contains(&MDNS_GROUP_V4) {
            missing.push(a.iface.clone());
        }
    }
    missing.sort();
    missing
}

/// Services whose last `Announce` event is older than `fresh_for`.
#[must_use]
pub fn stale_announces(
    expected: &[String],
    log: &AnnounceLog,
    fresh_for: Duration,
    now: Instant,
) -> Vec<String> {
    let snap = log.snapshot();
    let mut stale = Vec::new();
    for name in expected {
        match snap.get(name) {
            Some(at) if now.saturating_duration_since(*at) <= fresh_for => {}
            _ => stale.push(name.clone()),
        }
    }
    stale.sort();
    stale
}

/// How long one end-to-end probe waits for an answer per NIC.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const PROBE_RESEND_AFTER: Duration = Duration::from_millis(600);
const PROBE_ID: u16 = 0x6d64; // "md"
const MDNS_GROUP_ADDR: Ipv4Addr = MDNS_GROUP_V4;

/// One-shot A query as a legacy resolver sends it: ephemeral source port, QU
/// bit clear, no authority section.
#[must_use]
pub fn build_probe_query(id: u16, host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // flags: standard query
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&[0; 6]); // an/ns/ar
    out.extend_from_slice(&legacy_unicast::encode_name(host));
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // class IN
    out
}

/// True when `packet` is a DNS response with an A/AAAA answer for `host`.
///
/// The transaction ID is ignored on purpose: `mdns-sd` 0.20.3 always answers
/// with ID 0 while our legacy responder (which ignores queries from our own
/// addresses) would echo it; either way, an answer proves that *something* on
/// this host received and answered the multicast query.
#[must_use]
pub fn is_probe_answer(packet: &[u8], host: &str) -> bool {
    if packet.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return false;
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    let an = u16::from_be_bytes([packet[6], packet[7]]);
    let want = [host.to_string()];
    let mut pos = 12usize;
    for _ in 0..qd {
        if legacy_unicast::read_name(packet, &mut pos).is_none() {
            return false;
        }
        pos += 4;
    }
    for _ in 0..an {
        let Some(name) = legacy_unicast::read_name(packet, &mut pos) else {
            return false;
        };
        if pos + 10 > packet.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        if (rtype == QTYPE_A || rtype == QTYPE_AAAA) && legacy_unicast::hosts_match(&want, &name) {
            return true;
        }
        pos += 10 + rdlen;
    }
    false
}

/// Ask `224.0.0.251:5353` for `host` out of `local` and wait for any answer.
fn probe_iface(host: &str, local: Ipv4Addr, timeout: Duration) -> bool {
    let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
        return false;
    };
    let bind: SocketAddr = (local, 0).into();
    if sock.bind(&bind.into()).is_err()
        || sock.set_multicast_if_v4(&local).is_err()
        || sock.set_multicast_loop_v4(true).is_err()
        || sock.set_multicast_ttl_v4(255).is_err()
    {
        return false;
    }
    let sock: UdpSocket = sock.into();
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let query = build_probe_query(PROBE_ID, host);
    let group: SocketAddr = (MDNS_GROUP_ADDR, MDNS_PORT).into();

    let start = Instant::now();
    let mut resent = false;
    if sock.send_to(&query, group).is_err() {
        return false;
    }
    let mut buf = [0u8; 2048];
    while start.elapsed() < timeout {
        if !resent && start.elapsed() >= PROBE_RESEND_AFTER {
            resent = true;
            let _ = sock.send_to(&query, group);
        }
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if is_probe_answer(&buf[..n], host) {
                return true;
            }
        }
    }
    false
}

/// NICs (by name) on which `host` does not resolve end to end, probed in
/// parallel. Empty when every NIC answered.
///
/// Unlike `/proc/net/igmp` (membership by *any* process) and mdns-sd's own
/// announce events (sent by local address), this exercises the receive path a
/// browser depends on: multicast query → this host → answer.
#[must_use]
pub fn probe_resolve(host: &str, want: &[IfaceAddr4], timeout: Duration) -> Vec<String> {
    let mut targets: Vec<(&str, Ipv4Addr)> = Vec::new();
    for a in want {
        if !targets.iter().any(|(name, _)| *name == a.iface) {
            targets.push((&a.iface, a.addr));
        }
    }
    let mut failed = Vec::new();
    thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .map(|(name, addr)| {
                let addr = *addr;
                (*name, scope.spawn(move || probe_iface(host, addr, timeout)))
            })
            .collect();
        for (name, handle) in handles {
            if !handle.join().unwrap_or(false) {
                failed.push(name.to_string());
            }
        }
    });
    failed.sort();
    failed
}

/// Run the end-to-end own-host probe and fold the result into `report`.
///
/// Kept separate from [`evaluate`] so the (up to [`PROBE_TIMEOUT`]) network
/// wait happens without holding the publisher lock. `host` must be a hostname
/// that mdns-sd actually serves (taken from a registered service), otherwise
/// nothing can answer and the probe would fail forever.
pub fn apply_probe(report: &mut Report, host: &str, want_v4: &[IfaceAddr4], timeout: Duration) {
    if want_v4.is_empty() {
        return;
    }
    let failed = probe_resolve(host, want_v4, timeout);
    if failed.is_empty() {
        return;
    }
    let part = format!(
        "own host {host} did not answer a multicast query on {}",
        failed.join(",")
    );
    report.message = if report.ok {
        part
    } else {
        format!("{}; {part}", report.message)
    };
    report.ok = false;
    report.resolve_ok = false;
    report.resolve_failed_ifaces = failed;
}

/// Run one check against live kernel + daemon state (no network probe; see
/// [`apply_probe`]).
#[must_use]
pub fn evaluate(
    publisher: &MdnsPublisher,
    want_v4: &[IfaceAddr4],
    expected_names: &[String],
    fresh_for: Duration,
    now: Instant,
) -> Report {
    let igmp_raw = fs::read_to_string("/proc/net/igmp").unwrap_or_default();
    let igmp = parse_igmp(&igmp_raw);
    let missing_igmp = if want_v4.is_empty() {
        Vec::new()
    } else {
        missing_mdns_membership(&igmp, want_v4)
    };
    let daemon_alive = publisher.daemon_alive();
    let log_empty = publisher.announce_log().snapshot().is_empty();
    let stale = if expected_names.is_empty() || log_empty {
        // Cold start / monitor not yet delivering Announce events.
        Vec::new()
    } else {
        stale_announces(expected_names, publisher.announce_log(), fresh_for, now)
    };
    let igmp_ok = missing_igmp.is_empty();
    let announce_fresh = stale.is_empty();
    let ok = igmp_ok && daemon_alive && announce_fresh;
    let message = if ok {
        "ok".into()
    } else {
        let mut parts = Vec::new();
        if !daemon_alive {
            parts.push("mdns-sd thread not running".to_string());
        }
        if !igmp_ok {
            parts.push(format!(
                "224.0.0.251 not joined on {}",
                missing_igmp.join(",")
            ));
        }
        if !announce_fresh {
            parts.push(format!("stale announces: {}", stale.join(",")));
        }
        parts.join("; ")
    };
    Report {
        ok,
        igmp_ok,
        daemon_alive,
        announce_fresh,
        resolve_ok: true,
        resolve_failed_ifaces: Vec::new(),
        missing_igmp_ifaces: missing_igmp,
        stale_services: stale,
        escalation: Escalation::None,
        message,
    }
}
