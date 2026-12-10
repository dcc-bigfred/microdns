use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use microdns::legacy_unicast::IfaceAddr4;
use microdns::legacy_unicast::{build_response, parse_query, AnswerSet};
use microdns::mdns::AnnounceLog;
use microdns::selfcheck::{
    build_probe_query, is_probe_answer, missing_mdns_membership, parse_igmp, probe_resolve,
    stale_announces, Report, MDNS_GROUP_V4,
};

const SAMPLE_IGMP: &str = "\
Idx\tDevice    : Count Querier\tGroup    Users Timer    Reporter
1\tlo        :     1      V3
\t\t\t\t010000E0     1 0:00000000\t0
2\teth0      :     2      V3
\t\t\t\tFB0000E0     1 0:00000000\t0
\t\t\t\t010000E0     1 0:00000000\t0
3\twlan0     :     1      V3
\t\t\t\t010000E0     1 0:00000000\t0
";

#[test]
fn parse_igmp_finds_mdns_group_on_eth0() {
    let groups = parse_igmp(SAMPLE_IGMP);
    assert!(groups["eth0"].contains(&MDNS_GROUP_V4));
    assert!(!groups["wlan0"].contains(&MDNS_GROUP_V4));
    assert!(!groups["lo"].contains(&MDNS_GROUP_V4));
}

#[test]
fn missing_membership_lists_ifaces_without_group() {
    let groups = parse_igmp(SAMPLE_IGMP);
    let want = vec![
        IfaceAddr4 {
            iface: "eth0".into(),
            addr: Ipv4Addr::new(192, 168, 0, 1),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            ifindex: 2,
        },
        IfaceAddr4 {
            iface: "wlan0".into(),
            addr: Ipv4Addr::new(192, 168, 1, 1),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            ifindex: 3,
        },
    ];
    assert_eq!(
        missing_mdns_membership(&groups, &want),
        vec!["wlan0".to_string()]
    );
}

#[test]
fn stale_announces_when_missing_or_old() {
    let log = AnnounceLog::new();
    log.record("fresh._http._tcp.local.");
    let now = Instant::now();
    let expected = vec![
        "fresh._http._tcp.local.".into(),
        "gone._http._tcp.local.".into(),
    ];
    let stale = stale_announces(&expected, &log, Duration::from_secs(60), now);
    assert_eq!(stale, vec!["gone._http._tcp.local.".to_string()]);
}

fn answer_set_for(host: &str, ip: Ipv4Addr) -> AnswerSet {
    AnswerSet {
        hosts: vec![host.to_string()],
        v4: vec![IfaceAddr4 {
            iface: "eth0".into(),
            addr: ip,
            mask: Ipv4Addr::new(255, 255, 255, 0),
            ifindex: 2,
        }],
        ..AnswerSet::default()
    }
}

#[test]
fn probe_query_is_a_legacy_a_query_our_responder_understands() {
    let packet = build_probe_query(0x1234, "bigfred.local.");
    let q = parse_query(&packet).expect("probe query must parse as an A query");
    assert_eq!(q.id, 0x1234);
    assert_eq!(q.qname, "bigfred.local.");
    assert_eq!(q.qtype, 1);
    // Not a response, no authority section (would be treated as a probe).
    assert_eq!(packet[2] & 0x80, 0);
}

#[test]
fn probe_accepts_our_own_legacy_response() {
    let answers = answer_set_for("bigfred.local.", Ipv4Addr::new(192, 168, 1, 10));
    let packet = build_probe_query(7, "bigfred.local.");
    let query = parse_query(&packet).unwrap();
    let resp = build_response(
        &query,
        &answers,
        Ipv4Addr::new(192, 168, 1, 10).into(),
        Some(2),
    )
    .expect("responder answers its own host");
    assert!(is_probe_answer(&resp, "bigfred.local."));
    assert!(is_probe_answer(&resp, "BigFred.local"));
}

#[test]
fn probe_ignores_id_mismatch_and_other_hosts_and_queries() {
    let answers = answer_set_for("bigfred.local.", Ipv4Addr::new(192, 168, 1, 10));
    let query = parse_query(&build_probe_query(7, "bigfred.local.")).unwrap();
    let mut resp = build_response(
        &query,
        &answers,
        Ipv4Addr::new(192, 168, 1, 99).into(),
        None,
    )
    .expect("response");
    // mdns-sd 0.20.3 always answers with transaction ID 0.
    resp[0] = 0;
    resp[1] = 0;
    assert!(is_probe_answer(&resp, "bigfred.local."));
    assert!(!is_probe_answer(&resp, "other.local."));
    // A query (QR bit clear) is never an answer.
    assert!(!is_probe_answer(
        &build_probe_query(1, "bigfred.local."),
        "bigfred.local."
    ));
    assert!(!is_probe_answer(&[], "bigfred.local."));
    assert!(!is_probe_answer(&resp[..20], "bigfred.local."));
}

#[test]
fn probe_resolve_with_no_nics_has_nothing_to_fail() {
    assert!(probe_resolve("bigfred.local.", &[], Duration::from_millis(50)).is_empty());
}

#[test]
fn probe_resolve_reports_nic_without_address() {
    // 192.0.2.0/24 (TEST-NET-1) is not configured here: bind fails -> failed.
    let want = vec![IfaceAddr4 {
        iface: "nonexistent0".into(),
        addr: Ipv4Addr::new(192, 0, 2, 77),
        mask: Ipv4Addr::new(255, 255, 255, 0),
        ifindex: 999,
    }];
    assert_eq!(
        probe_resolve("bigfred.local.", &want, Duration::from_millis(200)),
        vec!["nonexistent0".to_string()]
    );
}

#[test]
fn report_without_probe_fields_deserializes_as_ok() {
    // Older daemons / stored reports do not carry the probe fields.
    let json = r#"{"ok":true,"igmpOk":true,"daemonAlive":true,"announceFresh":true,
        "missingIgmpIfaces":[],"staleServices":[],"escalation":"none","message":"ok"}"#;
    let r: Report = serde_json::from_str(json).expect("parse");
    assert!(r.resolve_ok);
    assert!(r.resolve_failed_ifaces.is_empty());
}
