use super::*;
use crate::model::{Observation, ScanStatus, Service, Source};

struct Lab {
    scan: Scan,
    hosts: Vec<Host>,
}

impl Lab {
    fn new() -> Self {
        Self {
            scan: Scan::new(0, ScanStatus::Complete),
            hosts: Vec::new(),
        }
    }

    fn host(&mut self, class: HostClass) -> Uuid {
        let mut h = Host::new(Uuid::new_v4(), 0);
        h.class = class;
        let id = h.id;
        self.hosts.push(h);
        self.obs(id, ObservationKey::Ip, "192.0.2.10", Source::Arp);
        id
    }

    fn open(&mut self, host: Uuid, proto: &str, port: u16, banner: &str) {
        self.scan.services.push(Service {
            host_id: host,
            proto: proto.into(),
            port,
            state: PortState::Open,
            name: String::new(),
            banner: banner.into(),
            at: 0,
        });
    }

    fn obs(&mut self, host: Uuid, key: ObservationKey, value: &str, source: Source) {
        self.scan.observations.push(Observation {
            host_id: host,
            source,
            key,
            value: value.into(),
            at: 0,
        });
    }

    fn rules(&self, ctx: &Context<'_>) -> Vec<String> {
        evaluate(&self.scan, &self.hosts, ctx)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    fn rules_now(&self) -> Vec<String> {
        self.rules(&Context::default())
    }
}

fn has(found: &[String], rule: &str) -> bool {
    found.iter().any(|r| r == rule)
}

#[test]
fn every_rule_in_the_table_is_known_and_has_nis2_letters() {
    assert!(rules().len() >= 20);
    for r in rules().values() {
        assert!(
            !r.nis2.is_empty() && !r.title.is_empty() && !r.recommendation.is_empty(),
            "{}",
            r.id
        );
    }
    assert_eq!(Nis2::E.letter(), 'e');
    assert!(Nis2::H.label().contains("kryptografia"));
}

#[test]
fn plain_text_services_are_reported_and_clean_hosts_are_not() {
    let mut l = Lab::new();
    let clean = l.host(HostClass::It);
    l.open(clean, "tcp", 22, "SSH-2.0-OpenSSH_9.2");
    l.open(clean, "tcp", 443, "TLS 1.3");
    assert!(l.rules_now().is_empty());
    let h = l.host(HostClass::It);
    l.open(h, "tcp", 23, "Telnet");
    l.open(h, "tcp", 21, "220 FTP");
    l.open(h, "tcp", 80, "HTTP");
    let found = l.rules_now();
    for rule in ["telnet", "ftp", "http_no_https"] {
        assert!(has(&found, rule), "{rule}");
    }
}

#[test]
fn http_with_https_is_fine_and_network_devices_get_the_panel_rule() {
    let mut l = Lab::new();
    let h = l.host(HostClass::Network);
    l.open(h, "tcp", 80, "HTTP");
    assert!(has(&l.rules_now(), "mgmt_http"));
    l.open(h, "tcp", 443, "HTTPS");
    assert!(!has(&l.rules_now(), "mgmt_http"));
}

#[test]
fn tls_certificate_rules_use_the_review_date() {
    let day = 86_400_000;
    let now = 20_000 * day;
    let date = |offset: i64| {
        let (y, m, d) = civil(20_000 + offset);
        format!("{y:04}-{m:02}-{d:02}")
    };
    let mut l = Lab::new();
    let h = l.host(HostClass::It);
    l.open(
        h,
        "tcp",
        443,
        &format!(
            "TLS 1.2 · CN a, samopodpisany, ważny do {}, klucz RSA 1024",
            date(-3)
        ),
    );
    let ctx = Context {
        now,
        ..Default::default()
    };
    let found = l.rules(&ctx);
    for rule in ["cert_expired", "cert_selfsigned", "rsa_weak"] {
        assert!(has(&found, rule), "{rule}");
    }
    assert!(!has(&found, "cert_expiring"));
    let mut l = Lab::new();
    let h = l.host(HostClass::It);
    l.open(
        h,
        "tcp",
        443,
        &format!(
            "TLS 1.3 · CN a, wystawca CA, ważny do {}, klucz RSA 3072",
            date(10)
        ),
    );
    let found = l.rules(&ctx);
    assert_eq!(found, vec!["cert_expiring".to_owned()]);
    let mut l = Lab::new();
    let h = l.host(HostClass::It);
    l.open(
        h,
        "tcp",
        443,
        &format!(
            "TLS 1.3 · CN a, wystawca CA, ważny do {}, klucz EC 256",
            date(400)
        ),
    );
    assert!(l.rules(&ctx).is_empty());
}

fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[test]
fn legacy_tls_rdp_smb_mqtt_redis_are_detected_from_service_details() {
    let mut l = Lab::new();
    let h = l.host(HostClass::It);
    l.open(h, "tcp", 443, "TLS 1.2 · akceptuje TLS 1.0");
    l.open(h, "tcp", 3389, "RDP, standardowe szyfrowanie");
    l.open(h, "tcp", 445, "SMB1");
    l.open(h, "tcp", 1883, "MQTT, połączenie bez hasła przyjęte");
    l.open(h, "tcp", 6379, "Redis, bez hasła");
    let found = l.rules_now();
    for rule in [
        "tls_legacy",
        "rdp_no_nla",
        "smb_old",
        "mqtt_open",
        "redis_open",
    ] {
        assert!(has(&found, rule), "{rule}");
    }
    let mut ok = Lab::new();
    let h = ok.host(HostClass::It);
    ok.open(h, "tcp", 3389, "RDP, NLA (CredSSP)");
    ok.open(h, "tcp", 445, "SMB 3.1.1, podpisywanie wymagane");
    ok.open(h, "tcp", 1883, "MQTT, wymaga uwierzytelnienia");
    ok.open(h, "tcp", 6379, "Redis, wymaga hasła");
    assert!(ok.rules_now().is_empty());
}

#[test]
fn snmp_access_gives_community_and_missing_v3_findings() {
    let mut l = Lab::new();
    let h = l.host(HostClass::Network);
    l.obs(
        h,
        ObservationKey::SnmpAccess,
        "v2c · community #1",
        Source::Snmp,
    );
    let found = l.rules_now();
    assert!(has(&found, "snmp_community") && has(&found, "snmp_no_v3"));
    let mut v3 = Lab::new();
    let h = v3.host(HostClass::Network);
    v3.obs(h, ObservationKey::SnmpAccess, "v3 · authPriv", Source::Snmp);
    assert!(v3.rules_now().is_empty());
}

#[test]
fn management_remote_and_vendor_specific_ports() {
    let mut l = Lab::new();
    let h = l.host(HostClass::Network);
    l.open(h, "tcp", 4786, "");
    l.open(h, "tcp", 8291, "Winbox");
    l.open(h, "tcp", 7070, "AnyDesk");
    l.open(h, "tcp", 5900, "RFB 003.008");
    let found = l.rules_now();
    for rule in ["smart_install", "winbox", "remote_tool", "vnc_open"] {
        assert!(has(&found, rule), "{rule}");
    }
}

#[test]
fn ot_service_in_a_remote_segment_is_reported_but_not_in_the_local_one() {
    let vpn = Segment::new("VPN serwisowy", SegmentKind::Vpn);
    let lan = Segment::new("Hala", SegmentKind::Lan);
    let mut l = Lab::new();
    let h = l.host(HostClass::Ot);
    l.open(h, "tcp", 502, "Modbus/TCP");
    l.obs(
        h,
        ObservationKey::Segment,
        &vpn.id.to_string(),
        Source::Windows,
    );
    let segments = [vpn.clone(), lan.clone()];
    let ctx = Context {
        segments: &segments,
        ..Default::default()
    };
    assert!(has(&l.rules(&ctx), "ot_from_it"));
    l.scan
        .observations
        .retain(|o| o.key != ObservationKey::Segment);
    l.obs(
        h,
        ObservationKey::Segment,
        &lan.id.to_string(),
        Source::Windows,
    );
    assert!(!has(&l.rules(&ctx), "ot_from_it"));
}

#[test]
fn unexpected_dhcp_server_only_when_the_segment_expects_another() {
    let mut seg = Segment::new("Biuro", SegmentKind::Lan);
    let mut l = Lab::new();
    let h = l.host(HostClass::Network);
    l.obs(h, ObservationKey::Protocol, "DHCP serwer", Source::Dhcp);
    l.obs(
        h,
        ObservationKey::Segment,
        &seg.id.to_string(),
        Source::Windows,
    );
    seg.expected_dhcp = Some("192.0.2.1".into());
    let segments = [seg.clone()];
    let ctx = Context {
        segments: &segments,
        ..Default::default()
    };
    assert!(has(&l.rules(&ctx), "dhcp_unexpected"));
    seg.expected_dhcp = Some("192.0.2.10".into());
    let segments = [seg.clone()];
    let ctx = Context {
        segments: &segments,
        ..Default::default()
    };
    assert!(!has(&l.rules(&ctx), "dhcp_unexpected"));
    seg.expected_dhcp = None;
    let segments = [seg];
    let ctx = Context {
        segments: &segments,
        ..Default::default()
    };
    assert!(!has(&l.rules(&ctx), "dhcp_unexpected"));
}

#[test]
fn bridges_separation_egress_and_vulns_come_from_the_context() {
    let a = Segment::new("OT", SegmentKind::Lan);
    let b = Segment::new("IT", SegmentKind::Lan);
    let mut l = Lab::new();
    let plc = l.host(HostClass::Ot);
    let router = l.host(HostClass::Network);
    let station = l.host(HostClass::Unknown);
    l.obs(
        station,
        ObservationKey::Egress,
        "jest · DNS ok",
        Source::Tcp,
    );
    let segments = [a.clone(), b.clone()];
    let ctx = Context {
        segments: &segments,
        bridges: [(plc, vec![a.id, b.id]), (router, vec![a.id, b.id])].into(),
        reachable: vec![
            (a.id, b.id, vec!["192.0.2.10:502".into()]),
            (b.id, a.id, vec![]),
        ],
        vulns: vec![(plc, "CVE-2024-0001".into(), "Test".into(), Severity::High)],
        ..Default::default()
    };
    let found = evaluate(&l.scan, &l.hosts, &ctx);
    let of = |rule: &str| found.iter().filter(|f| f.rule == rule).collect::<Vec<_>>();
    assert_eq!(of("multi_segment").len(), 2);
    let sev = |host| {
        of("multi_segment")
            .into_iter()
            .find(|f| f.host == host)
            .unwrap()
            .severity
    };
    assert_eq!(sev(plc), Severity::High);
    assert_eq!(sev(router), Severity::Info);
    assert_eq!(of("no_separation").len(), 1);
    assert_eq!(of("egress_open").len(), 1);
    assert_eq!(of("vuln")[0].evidence, "CVE-2024-0001: Test");
    assert_eq!(raise_for_kev(Severity::High, true), Severity::Critical);
    assert_eq!(raise_for_kev(Severity::High, false), Severity::High);
}

#[test]
fn template_overrides_change_or_remove_findings() {
    let mut l = Lab::new();
    let h = l.host(HostClass::It);
    l.open(h, "tcp", 23, "Telnet");
    let mut ctx = Context::default();
    ctx.overrides.insert("telnet".into(), Some(Severity::Low));
    let f = evaluate(&l.scan, &l.hosts, &ctx);
    assert_eq!(f[0].severity, Severity::Low);
    ctx.overrides.insert("telnet".into(), None);
    assert!(evaluate(&l.scan, &l.hosts, &ctx).is_empty());
}

#[test]
fn decisions_round_trip_and_keys_are_stable() {
    let host = Uuid::nil();
    assert_eq!(key("telnet", host, Some(23)), format!("telnet.{host}.23"));
    assert_eq!(decision_meta_key("x"), "finding.x");
    let d = Decision::new(DecisionState::FalsePositive, " test ", "Jan", 5);
    let text = serde_json::to_string(&d).unwrap();
    assert_eq!(serde_json::from_str::<Decision>(&text).unwrap(), d);
    assert!(text.contains("false_positive") && text.contains("\"v\":1"));
}
