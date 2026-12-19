use super::*;
use crate::model::{ObservationKey, Scan};
use crate::scan::events::CheckResult;
use crate::scan::events::Recorder;
use crate::scan::fake::{FakeHost, FakeNet, Kind, Packet};
use crate::scan::plan::OtOptions;
use std::time::Instant;

fn card() -> Adapter {
    Adapter {
        guid: "LAB-GUID".into(),
        luid: 7,
        status: 1,
        addresses_ok: true,
        ips: vec!["192.0.2.9/24".into()],
        gateways: vec!["192.0.2.1".into()],
        ..Adapter::default()
    }
}

fn plan(profile: Profile, ranges: &[&str], ports: &[u16]) -> ScanPlan {
    ScanPlan {
        profile,
        ranges: ranges.iter().map(|r| r.to_string()).collect(),
        tcp_ports: ports.to_vec(),
        identify: false,
        ..ScanPlan::from_adapter(&card())
    }
}

struct Run {
    status: ScanStatus,
    events: Vec<ScanEvent>,
    net: Arc<FakeNet>,
}

fn run_with(net: FakeNet, plan: &ScanPlan, card: &Adapter, stop_after: Option<Duration>) -> Run {
    let net = Arc::new(net);
    let handle = start(net.clone(), plan, card, &Ipv6Evidence::default()).unwrap();
    let begun = Instant::now();
    let mut events = Vec::new();
    loop {
        if stop_after.is_some_and(|d| begun.elapsed() >= d) {
            handle.stop();
        }
        match handle.events.recv_timeout(Duration::from_millis(20)) {
            Ok(event) => {
                let last = matches!(event, ScanEvent::Finished { .. });
                events.push(event);
                if last {
                    break;
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
        assert!(begun.elapsed() < Duration::from_secs(60), "scan hangs");
    }
    Run {
        status: handle.join(),
        events,
        net,
    }
}

fn run(net: FakeNet, plan: &ScanPlan) -> Run {
    run_with(net, plan, &card(), None)
}

fn record(events: &[ScanEvent]) -> Scan {
    let mut recorder = Recorder::new(Scan::new(0, ScanStatus::Interrupted));
    events.iter().for_each(|e| recorder.push(e));
    recorder.finish().0
}

fn up(events: &[ScanEvent]) -> Vec<(IpAddr, Source)> {
    let mut out: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::HostUp { ip, via, .. } => Some((*ip, *via)),
            _ => None,
        })
        .collect();
    out.sort_by_key(|(ip, _)| *ip);
    out
}

fn open_ports(events: &[ScanEvent]) -> Vec<SocketAddr> {
    let mut out: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Port {
                target,
                state: PortState::Open,
                ..
            } => Some(*target),
            _ => None,
        })
        .collect();
    out.sort();
    out
}

fn warnings(events: &[ScanEvent]) -> Vec<Warning> {
    events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Warning { warning, .. } => Some(warning.clone()),
            _ => None,
        })
        .collect()
}

fn peak(packets: &[Packet]) -> usize {
    let times: Vec<Instant> = packets.iter().map(|p| p.at).collect();
    (0..times.len())
        .map(|i| {
            times[i..]
                .iter()
                .take_while(|t| t.duration_since(times[i]) < Duration::from_millis(995))
                .count()
        })
        .max()
        .unwrap_or(0)
}

fn ip(v: [u8; 4]) -> IpAddr {
    IpAddr::from(v)
}

#[test]
fn finds_lab_hosts_on_link_and_behind_the_gateway() {
    let p = plan(
        Profile::ItStandard,
        &["192.0.2.1-192.0.2.40", "198.51.100.20-198.51.100.21"],
        &[22, 80, 102, 502, 554],
    );
    let r = run(FakeNet::lab(), &p);
    assert_eq!(r.status, ScanStatus::Complete);
    assert_eq!(
        up(&r.events),
        [
            (ip([192, 0, 2, 1]), Source::Arp),
            (ip([192, 0, 2, 2]), Source::Arp),
            (ip([192, 0, 2, 10]), Source::Arp),
            (ip([192, 0, 2, 20]), Source::Arp),
            (ip([192, 0, 2, 30]), Source::Arp),
            (ip([198, 51, 100, 20]), Source::Icmp),
        ]
    );
    let open = open_ports(&r.events);
    for (host, port) in [
        ([192, 0, 2, 10], 502),
        ([192, 0, 2, 10], 102),
        ([198, 51, 100, 20], 502),
    ] {
        assert!(
            open.contains(&SocketAddr::new(ip(host), port)),
            "{host:?}:{port}"
        );
    }
    assert_eq!(open.len(), 9);
    let live: Vec<IpAddr> = up(&r.events).into_iter().map(|(a, _)| a).collect();
    assert!(
        r.net
            .packets()
            .iter()
            .filter(|p| p.kind == Kind::Syn)
            .all(|p| live.contains(&p.target))
    );
    let icmp: Vec<_> = r
        .net
        .packets()
        .into_iter()
        .filter(|p| p.kind == Kind::Icmp)
        .collect();
    assert!(
        icmp.iter()
            .all(|p| matches!(p.target, IpAddr::V4(v) if v.octets()[0] == 198))
    );
    // Host za bramą odpowiada na pierwszy ping, adres bez hosta dostaje 3 próby.
    assert_eq!(icmp.len(), 1 + icmp::ATTEMPTS as usize);

    let scan = record(&r.events);
    assert_eq!(scan.status, ScanStatus::Complete);
    assert!(
        scan.observations
            .iter()
            .any(|o| o.value == "00:1B:1B:00:00:0A")
    );
    assert_eq!(
        scan.services
            .iter()
            .filter(|s| s.state == PortState::Open)
            .count(),
        9
    );
    let summary = r.events.first().unwrap();
    assert!(matches!(summary, ScanEvent::Started { targets: 41, .. }));
}

#[test]
fn ot_safe_stays_within_20_packets_per_second_and_one_connection_per_host() {
    let p = plan(Profile::OtSafe, &["192.0.2.1-192.0.2.12"], &[80, 102, 502]);
    let r = run(FakeNet::lab(), &p);
    assert_eq!(r.status, ScanStatus::Complete);
    let packets = r.net.packets();
    assert!(packets.len() > 40, "{}", packets.len());
    assert!(peak(&packets) <= 20, "peak {}", peak(&packets));
    assert!(
        r.net.max_active().values().all(|n| *n <= 1),
        "{:?}",
        r.net.max_active()
    );
    assert!(packets.iter().all(|p| p.payload.is_empty()));
    assert!(
        packets
            .iter()
            .filter(|p| [102, 502].contains(&p.port))
            .all(|p| matches!(p.kind, Kind::Syn | Kind::Ack | Kind::Rst))
    );
}

#[test]
fn it_standard_stays_within_its_limits() {
    let mut net = FakeNet::lab();
    net.latency = Duration::from_millis(5);
    let ports: Vec<u16> = (1..=40).collect();
    let p = plan(Profile::ItStandard, &["192.0.2.1-192.0.2.40"], &ports);
    let r = run(net, &p);
    let packets = r.net.packets();
    assert!(peak(&packets) <= 200, "peak {}", peak(&packets));
    assert!(r.net.max_active().values().all(|n| *n <= 4));
    assert!(r.net.max_active().values().any(|n| *n > 1));
}

#[test]
fn stop_ends_sending_within_one_second_and_keeps_partial_results() {
    let p = plan(Profile::OtSafe, &["192.0.2.0/24"], &[80]);
    let stop = Duration::from_millis(400);
    let begun = Instant::now();
    let r = run_with(FakeNet::lab(), &p, &card(), Some(stop));
    assert_eq!(r.status, ScanStatus::Stopped);
    let last = r.net.packets().last().unwrap().at;
    assert!(last <= begun + stop + Duration::from_secs(1));
    assert!(matches!(
        r.events.last(),
        Some(ScanEvent::Finished {
            status: ScanStatus::Stopped,
            ..
        })
    ));
    assert!(!up(&r.events).is_empty());
    assert_eq!(record(&r.events).status, ScanStatus::Stopped);
}

#[test]
fn unplugged_cable_interrupts_without_switching_cards() {
    let mut net = FakeNet::lab();
    net.unplug_after = Some(3);
    let p = plan(Profile::ItStandard, &["192.0.2.1-192.0.2.200"], &[80]);
    let r = run(net, &p);
    assert_eq!(r.status, ScanStatus::Interrupted);
    assert!(r.net.packets().len() < 200 * 3);
}

#[test]
fn proxy_arp_is_flagged_and_hosts_are_not_merged() {
    let mut net = FakeNet::default();
    for last in 1..=7 {
        net = net.with(
            [192, 0, 2, last],
            FakeHost {
                mac: Some([0, 0x0C, 0x29, 0, 0, 1]),
                ..FakeHost::default()
            },
        );
    }
    let r = run(
        net,
        &plan(Profile::ItStandard, &["192.0.2.1-192.0.2.7"], &[80]),
    );
    assert_eq!(up(&r.events).len(), 7);
    assert!(warnings(&r.events).contains(&Warning::ProxyArp {
        mac: [0, 0x0C, 0x29, 0, 0, 1],
        addresses: 7
    }));
}

#[test]
fn silent_hosts_get_tcp_only_with_assume_up() {
    let silent = FakeHost {
        mac: None,
        ports: [(502, PortState::Open)].into(),
        ..FakeHost::default()
    };
    let target = SocketAddr::new(ip([192, 0, 2, 50]), 502);
    let mut p = plan(Profile::ItStandard, &["192.0.2.50-192.0.2.51"], &[502]);
    let r = run(FakeNet::default().with([192, 0, 2, 50], silent.clone()), &p);
    assert!(r.net.packets().iter().all(|p| p.kind == Kind::Arp));
    assert!(open_ports(&r.events).is_empty());
    p.assume_up = true;
    let r = run(FakeNet::default().with([192, 0, 2, 50], silent), &p);
    assert_eq!(open_ports(&r.events), [target]);
    let scan = record(&r.events);
    assert_eq!(
        scan.observations
            .iter()
            .map(|o| o.value.as_str())
            .collect::<Vec<_>>(),
        ["192.0.2.50"]
    );
}

#[test]
fn off_link_without_gateway_sends_nothing() {
    let mut isolated = card();
    isolated.gateways.clear();
    let p = ScanPlan {
        ranges: vec!["198.51.100.20-198.51.100.21".into()],
        profile: Profile::ItStandard,
        ..ScanPlan::from_adapter(&isolated)
    };
    let r = run_with(FakeNet::lab(), &p, &isolated, None);
    assert!(r.net.packets().is_empty());
    assert!(warnings(&r.events).contains(&Warning::NoRoute));
    assert_eq!(r.status, ScanStatus::Complete);
}

#[test]
fn tarpit_stops_after_200_open_ports() {
    let host = FakeHost {
        mac: Some([0, 1, 2, 3, 4, 5]),
        ports: (1..=230).map(|p| (p, PortState::Open)).collect(),
        ..FakeHost::default()
    };
    let ports: Vec<u16> = (1..=230).collect();
    let mut net = FakeNet::default().with([192, 0, 2, 77], host);
    net.latency = Duration::ZERO;
    let r = run(
        net,
        &plan(Profile::ItStandard, &["192.0.2.77-192.0.2.78"], &ports),
    );
    let open = open_ports(&r.events).len();
    assert!((200..204).contains(&open), "{open}");
    assert!(warnings(&r.events).contains(&Warning::Tarpit));
}

#[test]
fn passive_profile_sends_nothing() {
    let mut p = plan(Profile::PassiveOnly, &["192.0.2.0/24"], &[]);
    p.ranges.clear();
    let r = run(FakeNet::lab(), &p);
    assert_eq!(r.status, ScanStatus::Complete);
    assert!(r.net.packets().is_empty());
}

#[test]
fn invalid_plan_is_rejected_before_any_packet() {
    let net = Arc::new(FakeNet::lab());
    let p = plan(Profile::OtSafe, &["192.0.0.0/21"], &[80]);
    assert!(start(net.clone(), &p, &card(), &Ipv6Evidence::default()).is_err());
    assert!(net.packets().is_empty());
}

fn identifying(ot: OtOptions) -> ScanPlan {
    ScanPlan {
        identify: true,
        ot,
        ..plan(
            Profile::OtSafe,
            &["192.0.2.1-192.0.2.30"],
            &[22, 80, 102, 502, 554, 5000],
        )
    }
}

fn site() -> FakeNet {
    use crate::scan::fake::Responder;
    use crate::scan::probes::recorded::replies;
    let one = |name: &str| replies(name).remove(0);
    let mut net = FakeNet::lab();
    let gw = net.hosts.get_mut(&ip([192, 0, 2, 1])).unwrap();
    gw.ports.insert(22, PortState::Open);
    gw.banners.insert(22, one("banner-ssh"));
    gw.replies.insert(80, Responder::fixed(&one("http")));
    gw.udp.insert(161, Responder::fixed(&one("snmp")));
    let plc = net.hosts.get_mut(&ip([192, 0, 2, 10])).unwrap();
    let modbus = one("modbus");
    plc.replies.insert(
        502,
        Responder::new(move |req| (req.get(7) == Some(&0x2b)).then(|| modbus.clone())),
    );
    plc.ports.insert(5000, PortState::Open);
    plc.replies.insert(
        5000,
        Responder::new(|req| req.starts_with(b"HELF").then(|| replies("opcua").remove(0))),
    );
    let cam = net.hosts.get_mut(&ip([192, 0, 2, 20])).unwrap();
    cam.replies.insert(554, Responder::fixed(&one("rtsp")));
    net.discovery.insert(
        3702,
        vec![
            (SocketAddr::new(ip([192, 0, 2, 20]), 3702), one("onvif")),
            (SocketAddr::new(ip([203, 0, 113, 5]), 3702), one("onvif")),
        ],
    );
    net
}

fn service(scan: &Scan, addr: [u8; 4], proto: &str, port: u16) -> crate::model::Service {
    let host = scan
        .observations
        .iter()
        .find(|o| o.key == crate::model::ObservationKey::Ip && o.value == ip(addr).to_string())
        .unwrap()
        .host_id;
    scan.services
        .iter()
        .find(|s| s.host_id == host && s.proto == proto && s.port == port)
        .cloned()
        .unwrap_or_else(|| panic!("{addr:?} {proto}/{port}"))
}

#[test]
fn services_are_recognised_by_their_answers_within_the_limits() {
    let r = run(site(), &identifying(OtOptions::default()));
    assert_eq!(r.status, ScanStatus::Complete);
    let scan = record(&r.events);
    let ssh = service(&scan, [192, 0, 2, 1], "tcp", 22);
    assert_eq!(
        (ssh.name.as_str(), ssh.banner.as_str()),
        ("SSH", "SSH OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
    );
    let web = service(&scan, [192, 0, 2, 1], "tcp", 80);
    assert_eq!(web.name, "HTTP");
    assert!(scan.observations.iter().any(|o| o.value == "Hikvision"));
    assert_eq!(service(&scan, [192, 0, 2, 20], "tcp", 554).name, "RTSP");
    let snmp = service(&scan, [192, 0, 2, 1], "udp", 161);
    assert_eq!((snmp.name.as_str(), snmp.state), ("SNMP", PortState::Open));
    assert!(
        scan.observations
            .iter()
            .any(|o| o.value == "sw-hala-1" && o.source == Source::Snmp)
    );
    assert_eq!(
        service(&scan, [192, 0, 2, 2], "udp", 161).state,
        PortState::Closed
    );
    let onvif = service(&scan, [192, 0, 2, 20], "udp", 3702);
    assert_eq!(onvif.name, "ONVIF");
    assert!(
        !scan.observations.iter().any(|o| o.value == "203.0.113.5"),
        "outside the range"
    );
    let modbus = service(&scan, [192, 0, 2, 10], "tcp", 502);
    assert_eq!(modbus.name, "");
    assert!(
        modbus.banner.contains("zapytania OT wyłączone"),
        "{}",
        modbus.banner
    );
    let packets = r.net.packets();
    assert!(peak(&packets) <= 20, "peak {}", peak(&packets));
    assert!(r.net.max_active().values().all(|n| *n <= 1));
    for p in &packets {
        if [102, 502, 44818, 20000].contains(&p.port) {
            assert!(
                matches!(p.kind, Kind::Syn | Kind::Ack | Kind::Rst),
                "{:?} to {}",
                p.kind,
                p.port
            );
        }
    }
    let review = crate::classify::Review::new(scan, &[]);
    assert!(!review.hosts.is_empty());
    assert!(
        review
            .hosts
            .iter()
            .all(|h| h.class == crate::model::HostClass::Unknown)
    );
}

#[test]
fn controller_queries_stay_on_configured_ports() {
    check_controller_ports(false);
}

#[test]
fn controller_queries_find_service_on_listed_port() {
    check_controller_ports(true);
}

fn check_controller_ports(listed: bool) {
    let ot = OtOptions {
        modbus: true,
        opc_ua: true,
        ports: if listed {
            [("opc_ua", vec![4840, 5000])].into()
        } else {
            Default::default()
        },
        ..OtOptions::default()
    };
    let r = run(site(), &identifying(ot));
    let scan = record(&r.events);
    let modbus = service(&scan, [192, 0, 2, 10], "tcp", 502);
    assert_eq!(modbus.name, "Modbus TCP");
    assert!(scan.observations.iter().any(|o| o.value == "BMX P34 2020"));
    let moved = service(&scan, [192, 0, 2, 10], "tcp", 5000);
    let packets = r.net.packets();
    if listed {
        assert_eq!(moved.name, "OPC UA");
        assert!(
            moved.banner.ends_with("port niestandardowy"),
            "{}",
            moved.banner
        );
        assert!(
            packets
                .iter()
                .filter(|p| p.port == 5000 && p.kind == Kind::Data)
                .all(|p| p.payload.starts_with(b"HELF"))
        );
    } else {
        assert!(moved.name.is_empty());
        assert!(
            packets
                .iter()
                .all(|p| p.port != 5000 || !p.payload.starts_with(b"HEL"))
        );
    }
    assert!(r.net.max_active().values().all(|n| *n <= 1));
    let to_502: Vec<_> = r
        .net
        .packets()
        .into_iter()
        .filter(|p| p.port == 502 && p.kind == Kind::Data)
        .collect();
    assert!(!to_502.is_empty());
    for p in to_502 {
        assert_eq!(
            &p.payload[6..],
            &[0xff, 0x2b, 0x0e, 0x01, 0x00][..],
            "only 43/14"
        );
    }
    assert!(peak(&r.net.packets()) <= 20);
}

#[test]
fn closed_modbus_port_receives_no_application_data() {
    let mut net = site();
    let host = net.hosts.get_mut(&ip([192, 0, 2, 10])).unwrap();
    host.ports.insert(502, PortState::Closed);
    host.ports.insert(10502, PortState::Open);
    let response = host.replies.remove(&502).unwrap();
    host.replies.insert(10502, response);
    let mut p = identifying(OtOptions {
        modbus: true,
        ports: [("modbus", vec![502, 10502])].into(),
        ..Default::default()
    });
    p.ranges = vec!["192.0.2.10/32".into()];
    p.tcp_ports = vec![502, 10502];
    let r = run(net, &p);
    let scan = record(&r.events);
    assert_eq!(
        service(&scan, [192, 0, 2, 10], "tcp", 10502).name,
        "Modbus TCP"
    );
    let packets = r.net.packets();
    let data: Vec<_> = packets.iter().filter(|p| p.kind == Kind::Data).collect();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].port, 10502);
    assert_eq!(&data[0].payload[6..], &[0xff, 0x2b, 0x0e, 0x01, 0x00]);
    assert!(peak(&packets) <= 20);
    assert!(r.net.max_active().values().all(|n| *n <= 1));
}

fn started(events: &[ScanEvent]) -> (Vec<u16>, usize) {
    events
        .iter()
        .find_map(|e| match e {
            ScanEvent::Started {
                ports, ot_ports, ..
            } => Some((ports.clone(), *ot_ports)),
            _ => None,
        })
        .unwrap()
}

#[test]
fn listed_ot_ports_join_the_tcp_scan() {
    let mut net = site();
    let host = net.hosts.get_mut(&ip([192, 0, 2, 10])).unwrap();
    host.ports.insert(502, PortState::Closed);
    host.ports.insert(10502, PortState::Open);
    let response = host.replies.remove(&502).unwrap();
    host.replies.insert(10502, response);
    let mut p = identifying(OtOptions {
        modbus: true,
        ports: [("modbus", vec![502, 10502])].into(),
        ..Default::default()
    });
    p.ranges = vec!["192.0.2.10/32".into()];
    p.tcp_ports = vec![502];
    let r = run(net, &p);
    assert_eq!(started(&r.events), (vec![502, 10502], 1));
    let scan = record(&r.events);
    assert_eq!(
        service(&scan, [192, 0, 2, 10], "tcp", 10502).name,
        "Modbus TCP"
    );
    let packets = r.net.packets();
    let data: Vec<_> = packets.iter().filter(|p| p.kind == Kind::Data).collect();
    assert_eq!(data.len(), 1, "no banner, TLS or HTTP on a listed port");
    assert_eq!(data[0].port, 10502);
    assert_eq!(&data[0].payload[6..], &[0xff, 0x2b, 0x0e, 0x01, 0x00]);
    assert!(peak(&packets) <= 20);
    assert!(r.net.max_active().values().all(|n| *n <= 1));
}

#[test]
fn scan_reports_every_ot_query_even_without_answer() {
    let mut net = site();
    let host = net.hosts.get_mut(&ip([192, 0, 2, 10])).unwrap();
    host.ports.insert(10502, PortState::Open);
    let mut p = identifying(OtOptions {
        modbus: true,
        ports: [("modbus", vec![502, 10502])].into(),
        ..Default::default()
    });
    p.ranges = vec!["192.0.2.10/32".into()];
    p.tcp_ports = vec![502];
    let r = run(net, &p);
    let results = checked(&r.events);
    assert!(results.contains(&(502, "modbus", CheckResult::Found("Modbus TCP".into()))));
    assert!(
        results.contains(&(10502, "modbus", CheckResult::NoAnswer)),
        "silent port is reported, not dropped: {results:?}"
    );
    assert!(peak(&r.net.packets()) <= 20);
    assert!(r.net.max_active().values().all(|n| *n <= 1));
}

#[test]
fn listed_ports_of_disabled_queries_are_not_scanned() {
    let mut p = identifying(OtOptions {
        ports: [("modbus", vec![10502]), ("opc_ua", vec![5000, 4841])].into(),
        ..Default::default()
    });
    p.ranges = vec!["192.0.2.10/32".into()];
    p.tcp_ports = vec![502];
    let r = run(site(), &p);
    assert_eq!(started(&r.events), (vec![502], 0));
    assert!(
        r.net
            .packets()
            .iter()
            .all(|p| ![10502, 5000, 4841].contains(&p.port))
    );
}

#[test]
fn udp_controller_queries_go_only_to_listed_ports_of_live_hosts() {
    let mut p = identifying(OtOptions {
        bacnet: true,
        ports: [("bacnet", vec![47809, 47810]), ("knx", vec![3672])].into(),
        ..Default::default()
    });
    p.tcp_ports = vec![502];
    let r = run(site(), &p);
    let live: Vec<IpAddr> = up(&r.events).into_iter().map(|(ip, _)| ip).collect();
    let ot_udp: Vec<_> = r
        .net
        .packets()
        .into_iter()
        .filter(|p| p.kind == Kind::Udp && ![161, 137].contains(&p.port))
        .collect();
    assert!(!ot_udp.is_empty());
    for p in &ot_udp {
        assert!([47809, 47810].contains(&p.port), "port {}", p.port);
        assert!(live.contains(&p.target), "{} did not answer", p.target);
    }
    for port in [47809, 47810] {
        assert!(ot_udp.iter().any(|p| p.port == port));
    }
    assert!(peak(&r.net.packets()) <= 20);
}

#[test]
fn switches_answering_snmp_give_layer_two_links() {
    use crate::model::{Confidence, LinkKind};
    use crate::scan::fake::Responder;
    use crate::scan::snmp_walk::agent::{Port, answer, int_value, put, switch};
    let a_mac = [0x02, 0, 0, 0, 0, 0x0a];
    let b_mac = [0x02, 0, 0, 0, 0, 0x0b];
    let pc = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut a = switch(
        a_mac,
        &[
            Port {
                index: 1,
                name: "Gi1/0/1",
                peer: Some((b_mac, "port 24")),
            },
            Port {
                index: 2,
                name: "Gi1/0/2",
                peer: None,
            },
        ],
        &[(1, pc)],
    );
    let mut b = switch(
        b_mac,
        &[
            Port {
                index: 24,
                name: "port 24",
                peer: Some((a_mac, "Gi1/0/1")),
            },
            Port {
                index: 5,
                name: "port 5",
                peer: None,
            },
        ],
        &[(5, pc)],
    );
    for (mib, name) in [(&mut a, "sw-a"), (&mut b, "sw-b")] {
        put(mib, &[1, 3, 6, 1, 2, 1, 1, 1, 0], &[], 0x04, b"switch");
        put(
            mib,
            &[1, 3, 6, 1, 2, 1, 1, 5, 0],
            &[],
            0x04,
            name.as_bytes(),
        );
        put(mib, &[1, 3, 6, 1, 2, 1, 1, 7, 0], &[], 0x02, &int_value(6));
    }
    let mut net = FakeNet::lab();
    net.hosts
        .get_mut(&ip([192, 0, 2, 1]))
        .unwrap()
        .udp
        .insert(161, Responder::new(move |req| answer(&a, b"public", req)));
    net.hosts
        .get_mut(&ip([192, 0, 2, 10]))
        .unwrap()
        .udp
        .insert(161, Responder::new(move |req| answer(&b, b"public", req)));
    let r = run(net, &identifying(OtOptions::default()));
    assert_eq!(r.status, ScanStatus::Complete);
    assert_eq!(
        r.events
            .iter()
            .filter(|e| matches!(e, ScanEvent::Switch { .. }))
            .count(),
        2
    );
    let scan = record(&r.events);
    assert!(
        scan.links
            .iter()
            .any(|l| l.kind == LinkKind::Lldp && l.confidence == Confidence::Confirmed),
        "{:?}",
        scan.links
    );
    let packets = r.net.packets();
    assert!(peak(&packets) <= 20, "peak {}", peak(&packets));
}

#[test]
fn switch_tables_tie_macs_to_ip_hosts_behind_a_vpn() {
    use crate::scan::fake::Responder;
    use crate::scan::snmp_walk::agent::{Port, answer, arp, int_value, neighbor, put, switch};
    let sw_mac = [0x00, 0x90, 0xe8, 0x9d, 0x8b, 0x01];
    let gw_mac = [0xd0, 0xea, 0x11, 0x5e, 0xcf, 0x73];
    let pc_mac = [0x00, 0x03, 0x2d, 0x4c, 0x8f, 0xf3];
    let mut mib = switch(
        sw_mac,
        &[
            Port {
                index: 1,
                name: "port 1",
                peer: Some((gw_mac, "ether1")),
            },
            Port {
                index: 5,
                name: "port 5",
                peer: None,
            },
        ],
        &[(5, pc_mac), (1, gw_mac)],
    );
    neighbor(&mut mib, 1, [192, 0, 2, 1], "router");
    arp(&mut mib, [192, 0, 2, 20], pc_mac);
    put(&mut mib, &[1, 3, 6, 1, 2, 1, 1, 1, 0], &[], 0x04, b"switch");
    put(
        &mut mib,
        &[1, 3, 6, 1, 2, 1, 1, 5, 0],
        &[],
        0x04,
        b"BAR-ST1-SW1",
    );
    put(
        &mut mib,
        &[1, 3, 6, 1, 2, 1, 1, 7, 0],
        &[],
        0x02,
        &int_value(6),
    );
    let mut net = FakeNet::lab();
    for host in net.hosts.values_mut() {
        host.icmp_ttl = Some(64);
    }
    net.hosts
        .get_mut(&ip([192, 0, 2, 10]))
        .unwrap()
        .udp
        .insert(161, Responder::new(move |req| answer(&mib, b"public", req)));
    let vpn = Adapter {
        no_arp: true,
        gateways: Vec::new(),
        ..card()
    };
    let mut p = identifying(OtOptions::default());
    p.ranges = vec!["192.0.2.0/27".into()];
    let r = run_with(net, &p, &vpn, None);
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, ScanEvent::Switch { .. }))
    );
    let review = crate::correlate::correlate(record(&r.events), &[], &[]);
    let lookup = crate::classify::index(&review.scan);
    let with_mac = |mac: &str| {
        review
            .hosts
            .iter()
            .filter(|h| lookup[&h.id].values(ObservationKey::Mac).any(|m| m == mac))
            .map(|h| lookup[&h.id].values(ObservationKey::Ip).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        with_mac("00:90:E8:9D:8B:01"),
        vec![vec!["192.0.2.10"]],
        "switch itself"
    );
    assert_eq!(
        with_mac("D0:EA:11:5E:CF:73"),
        vec![vec!["192.0.2.1"]],
        "LLDP management address"
    );
    assert_eq!(
        with_mac("00:03:2D:4C:8F:F3"),
        vec![vec!["192.0.2.20"]],
        "switch ARP table"
    );
    assert!(peak(&r.net.packets()) <= 20);
}

#[test]
fn no_switch_walk_without_the_bridge_bit() {
    let r = run(site(), &identifying(OtOptions::default()));
    assert!(
        !r.events
            .iter()
            .any(|e| matches!(e, ScanEvent::Switch { .. }))
    );
}

#[test]
fn egress_test_runs_only_when_asked_and_is_kept_on_the_station() {
    let quiet = run(
        FakeNet::lab(),
        &plan(Profile::OtSafe, &["192.0.2.0/27"], &[80]),
    );
    assert!(
        !quiet
            .net
            .packets()
            .iter()
            .any(|p| p.target == ip([1, 1, 1, 1]) || p.target == ip([9, 9, 9, 9]))
    );
    let mut net = FakeNet::lab();
    let mut web = crate::scan::fake::FakeHost::default();
    web.ports.insert(443, PortState::Open);
    net.hosts.insert(ip([1, 1, 1, 1]), web);
    let p = ScanPlan {
        egress: true,
        ..plan(Profile::OtSafe, &["192.0.2.0/27"], &[80])
    };
    let r = run(net, &p);
    let report = r
        .events
        .iter()
        .find_map(|e| match e {
            ScanEvent::Egress { report, .. } => Some(report.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(report.line(), "Wyjście: jest");
    let scan = record(&r.events);
    assert!(
        scan.observations.iter().any(|o| {
            o.key == crate::model::ObservationKey::Egress && o.value.starts_with("jest")
        })
    );
    let packets = r.net.packets();
    assert!(peak(&packets) <= 20, "peak {}", peak(&packets));
}

#[test]
fn hosts_losing_the_first_pings_are_still_found_behind_a_vpn() {
    let tunnel = Adapter {
        if_type: 23,
        kind: "VPN".into(),
        ips: vec!["10.9.0.5/32".into()],
        gateways: Vec::new(),
        no_arp: true,
        routes: vec!["10.20.30.0/24".into()],
        ..card()
    };
    let p = ScanPlan {
        profile: Profile::OtSafe,
        ranges: vec!["10.20.30.1-10.20.30.4".into()],
        tcp_ports: vec![502],
        identify: false,
        ..ScanPlan::from_adapter(&tunnel)
    };
    let host = |drop| FakeHost {
        icmp_ttl: Some(64),
        icmp_drop: drop,
        ..FakeHost::default()
    };
    let net = FakeNet::default()
        .with([10, 20, 30, 1], host(0))
        .with([10, 20, 30, 2], host(1))
        .with([10, 20, 30, 3], host(2))
        .with([10, 20, 30, 4], host(3));
    let r = run_with(net, &p, &tunnel, None);
    assert_eq!(
        up(&r.events),
        [
            (ip([10, 20, 30, 1]), Source::Icmp),
            (ip([10, 20, 30, 2]), Source::Icmp),
            (ip([10, 20, 30, 3]), Source::Icmp),
        ],
        "a host that ignores three pings stays unseen"
    );
    let pings = |target| {
        r.net
            .packets()
            .iter()
            .filter(|p| p.kind == Kind::Icmp && p.target == ip(target))
            .count()
    };
    assert_eq!(pings([10, 20, 30, 1]), 1, "no retry after an answer");
    assert_eq!(pings([10, 20, 30, 4]), 3, "at most three pings");
    assert!(peak(&r.net.packets()) <= 20);
}

#[test]
fn vpn_tunnels_find_hosts_by_ping_without_arp_or_multicast() {
    let host = FakeHost {
        mac: Some([0, 0x1B, 0x1B, 0, 0, 0x20]),
        icmp_ttl: Some(126),
        ports: [(502, PortState::Open)].into(),
        ..FakeHost::default()
    };
    let shapes = [
        ("L2TP/PPTP/SSTP", 23, "VPN", "10.9.0.5/32", true),
        ("IKEv2", 131, "Tunel", "10.9.0.5/32", true),
        ("WireGuard", 53, "VPN", "10.20.30.200/24", true),
        ("OpenVPN DCO", 53, "VPN", "10.20.30.200/24", true),
        ("OpenVPN TAP", 6, "VPN", "10.20.30.200/24", false),
        ("GlobalProtect", 6, "VPN", "10.9.0.5/32", false),
    ];
    for (name, if_type, kind, address, no_arp) in shapes {
        let tunnel = Adapter {
            if_type,
            kind: kind.into(),
            ips: vec![address.into()],
            gateways: Vec::new(),
            no_arp,
            routes: vec!["10.20.30.0/24".into()],
            ..card()
        };
        let p = ScanPlan {
            profile: Profile::ItStandard,
            ranges: vec!["10.20.30.10-10.20.30.12".into()],
            tcp_ports: vec![502],
            identify: false,
            ..ScanPlan::from_adapter(&tunnel)
        };
        let net = FakeNet::default().with([10, 20, 30, 11], host.clone());
        let r = run_with(net, &p, &tunnel, None);
        assert_eq!(r.status, ScanStatus::Complete, "{name}");
        assert_eq!(
            up(&r.events),
            [(ip([10, 20, 30, 11]), Source::Icmp)],
            "{name}"
        );
        assert_eq!(
            open_ports(&r.events),
            [SocketAddr::new(ip([10, 20, 30, 11]), 502)],
            "{name}"
        );
        assert!(
            r.net
                .packets()
                .iter()
                .all(|p| !matches!(p.kind, Kind::Arp | Kind::Multicast)),
            "{name}"
        );
        assert!(
            warnings(&r.events)
                .iter()
                .all(|w| !matches!(w, Warning::NoRoute | Warning::GatewayUnreachable(_))),
            "{name}"
        );
    }
}

fn check(net: FakeNet, ports: &[u16], protocols: &[&'static str]) -> Run {
    let net = Arc::new(net);
    let plan = TargetedProbe {
        ip: ip([192, 0, 2, 10]),
        ports: ports.to_vec(),
        protocols: protocols.to_vec(),
    };
    let handle = probe_ports(net.clone(), plan, &card()).unwrap();
    let begun = Instant::now();
    let mut events = Vec::new();
    while let Ok(event) = handle.events.recv_timeout(Duration::from_secs(30)) {
        let last = matches!(event, ScanEvent::Finished { .. });
        events.push(event);
        if last {
            break;
        }
        assert!(begun.elapsed() < Duration::from_secs(60), "check hangs");
    }
    Run {
        status: handle.join(),
        events,
        net,
    }
}

fn checked(events: &[ScanEvent]) -> Vec<(u16, &'static str, CheckResult)> {
    events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::OtChecked {
                target,
                probe,
                result,
            } => Some((target.port(), *probe, result.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn manual_ot_check_queries_only_chosen_ports_and_protocols() {
    let r = check(site(), &[5000, 10502], &["opc_ua"]);
    assert_eq!(r.status, ScanStatus::Complete);
    assert_eq!(
        checked(&r.events),
        vec![
            (5000, "opcua", CheckResult::Found("OPC UA".into())),
            (10502, "opcua", CheckResult::PortClosed),
        ]
    );
    let service = r
        .events
        .iter()
        .find_map(|e| match e {
            ScanEvent::Service {
                target,
                name,
                source,
                ..
            } => Some((target.port(), name.clone(), *source)),
            _ => None,
        })
        .unwrap();
    assert_eq!(service, (5000, "OPC UA".into(), Source::OtCheck));
    let packets = r.net.packets();
    assert!(packets.iter().all(|p| [5000, 10502].contains(&p.port)));
    assert!(
        packets
            .iter()
            .filter(|p| p.port == 10502)
            .all(|p| matches!(p.kind, Kind::Syn | Kind::Rst | Kind::Ack)),
        "only a connection attempt on a closed port"
    );
    let data: Vec<_> = packets.iter().filter(|p| p.kind == Kind::Data).collect();
    assert!(!data.is_empty());
    assert!(
        data.iter()
            .all(|p| p.port == 5000 && p.payload.starts_with(b"HELF")),
        "no banner, TLS, HTTP or other protocol"
    );
    assert!(packets.iter().all(|p| p.kind != Kind::Udp));
    assert!(peak(&packets) <= 20);
    assert!(r.net.max_active().values().all(|n| *n <= 1));
}

#[test]
fn manual_ot_check_stops_at_the_first_recognised_protocol() {
    let mut net = site();
    let host = net.hosts.get_mut(&ip([192, 0, 2, 10])).unwrap();
    host.ports.insert(10502, PortState::Open);
    let r = check(net, &[502, 10502], &["modbus", "opc_ua"]);
    let results = checked(&r.events);
    // Kolejność zapytań jak w skanie: najpierw OPC UA, potem Modbus.
    assert_eq!(
        results,
        vec![
            (502, "opcua", CheckResult::NoAnswer),
            (502, "modbus", CheckResult::Found("Modbus TCP".into())),
            (10502, "opcua", CheckResult::NoAnswer),
            (10502, "modbus", CheckResult::NoAnswer),
        ]
    );
    for p in r.net.packets().iter().filter(|p| p.kind == Kind::Data) {
        assert!(
            p.payload.starts_with(b"HELF") || p.payload[6..] == [0xff, 0x2b, 0x0e, 0x01, 0x00],
            "only OPC UA HEL and Modbus 43/14"
        );
    }
    assert!(peak(&r.net.packets()) <= 20);
    assert!(r.net.max_active().values().all(|n| *n <= 1));
}

#[test]
fn manual_ot_check_rejects_empty_choice() {
    let net = Arc::new(site());
    for (ports, protocols) in [
        (vec![], vec!["modbus"]),
        (vec![502], vec![]),
        (vec![502], vec!["http"]),
    ] {
        let plan = TargetedProbe {
            ip: ip([192, 0, 2, 10]),
            ports,
            protocols,
        };
        assert!(probe_ports(net.clone(), plan, &card()).is_err());
    }
    assert!(net.packets().is_empty());
}

fn tunnel() -> Adapter {
    Adapter {
        if_type: 23,
        kind: "VPN".into(),
        ips: vec!["10.9.0.5/32".into()],
        gateways: Vec::new(),
        no_arp: true,
        routes: vec!["10.20.30.0/24".into()],
        ..card()
    }
}

#[test]
fn hosts_without_icmp_are_found_by_tcp_reset_and_late_pings() {
    let p = ScanPlan {
        profile: Profile::OtSafe,
        ranges: vec!["10.20.30.1-10.20.30.3".into()],
        tcp_ports: vec![80, 502],
        identify: false,
        tcp_ping: true,
        ..ScanPlan::from_adapter(&tunnel())
    };
    let net = FakeNet::default()
        // Brak ICMP, port 80 zamknięty (RST) → żywy host.
        .with(
            [10, 20, 30, 1],
            FakeHost {
                ports: [(80, PortState::Closed), (502, PortState::Open)].into(),
                ..FakeHost::default()
            },
        )
        // Gubi trzy pierwsze pingi: znaleziony w drugiej rundzie ICMP.
        .with(
            [10, 20, 30, 2],
            FakeHost {
                icmp_ttl: Some(64),
                icmp_drop: 3,
                ports: [(80, PortState::Filtered), (502, PortState::Filtered)].into(),
                ..FakeHost::default()
            },
        );
    let r = run_with(net, &p, &tunnel(), None);
    assert_eq!(r.status, ScanStatus::Complete);
    assert_eq!(
        up(&r.events),
        [
            (ip([10, 20, 30, 1]), Source::Tcp),
            (ip([10, 20, 30, 2]), Source::Icmp),
        ]
    );
    assert!(open_ports(&r.events).contains(&SocketAddr::new(ip([10, 20, 30, 1]), 502)));
    let late = r.events.iter().any(
        |e| matches!(e, ScanEvent::HostUp { ip: a, late: true, .. } if *a == ip([10, 20, 30, 2])),
    );
    assert!(late);
    let done = r
        .events
        .iter()
        .find_map(|e| match e {
            ScanEvent::DiscoveryDone { tcp, silent, .. } => Some((*tcp, *silent)),
            _ => None,
        })
        .unwrap();
    assert_eq!(done, (1, 2));
    // The late host gets its own short port phase.
    assert!(
        r.net
            .packets()
            .iter()
            .any(|p| p.kind == Kind::Syn && p.target == ip([10, 20, 30, 2]))
    );
    assert!(peak(&r.net.packets()) <= 20);
    let scan = record(&r.events);
    assert!(
        scan.observations
            .iter()
            .any(|o| o.key == ObservationKey::Rtt)
    );
}

#[test]
fn rtt_is_recorded_for_icmp_but_not_for_arp() {
    let mut p = plan(
        Profile::ItStandard,
        &["192.0.2.1-192.0.2.2", "198.51.100.20-198.51.100.21"],
        &[80],
    );
    p.tcp_ping = true;
    let r = run(FakeNet::lab(), &p);
    let scan = record(&r.events);
    let rtt: Vec<_> = scan
        .observations
        .iter()
        .filter(|o| o.key == ObservationKey::Rtt)
        .collect();
    assert_eq!(rtt.len(), 1);
    assert_eq!(rtt[0].value, "1");
    assert!(
        scan.observations
            .iter()
            .any(|o| o.key == ObservationKey::Attempts && o.value == "1")
    );
    // Bez tcp_ping zachowanie jak w 3.0: brak sond TCP dla milczących adresów.
    let mut q = plan(Profile::OtSafe, &["198.51.100.21-198.51.100.22"], &[80]);
    q.tcp_ping = false;
    let r = run(FakeNet::lab(), &q);
    assert!(!r.net.packets().iter().any(|p| p.kind == Kind::Syn));
}

#[test]
fn ptr_names_come_from_the_card_dns_and_nxdomain_is_ignored() {
    use crate::scan::fake::Responder;
    use crate::scan::probes::dns;
    let mut c = card();
    c.dns = vec!["192.0.2.53".into()];
    let answer = Responder::new(|q: &[u8]| {
        let id = u16::from_be_bytes([q[0], q[1]]);
        let name = dns::name(q, 12)?.0;
        let octets: Vec<u8> = name
            .split('.')
            .take(4)
            .filter_map(|p| p.parse().ok())
            .collect();
        let ip = std::net::Ipv4Addr::new(octets[3], octets[2], octets[1], octets[0]);
        Some(if octets[0] == 1 {
            dns::tests::ptr_reply(id, ip, "plc-01.zaklad.local", 0)
        } else {
            dns::tests::ptr_reply(id, ip, "", 3)
        })
    });
    let net = FakeNet::lab().with(
        [192, 0, 2, 53],
        FakeHost {
            mac: Some([0, 0x1b, 0x1b, 0, 0, 0x53]),
            udp: [(53, answer)].into(),
            ..FakeHost::default()
        },
    );
    let mut p = plan(Profile::OtSafe, &["192.0.2.1-192.0.2.2"], &[80]);
    p.dns_names = true;
    let r = run_with(net, &p, &c, None);
    let names: Vec<_> = r
        .events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Observed {
                ip, value, source, ..
            } if *source == Source::Dns => Some((*ip, value.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        names,
        [(ip([192, 0, 2, 1]), "plc-01.zaklad.local".to_owned())]
    );
    let queries = r
        .net
        .packets()
        .iter()
        .filter(|p| p.kind == Kind::Udp && p.port == 53)
        .count();
    assert_eq!(queries, 2, "one query per host, no retries");
    assert!(peak(&r.net.packets()) <= 20);
    let mut off = p.clone();
    off.dns_names = false;
    let r = run_with(FakeNet::lab(), &off, &c, None);
    assert!(!r.net.packets().iter().any(|p| p.port == 53));
}

#[test]
fn silent_range_behind_the_gateway_is_explained() {
    // 192.0.2.1 is the gateway in the lab; nothing answers in 203.0.113.0/29.
    let p = plan(Profile::OtSafe, &["203.0.113.1-203.0.113.6"], &[80]);
    let r = run(FakeNet::lab(), &p);
    assert!(warnings(&r.events).contains(&Warning::SilentBehindGateway {
        range: "203.0.113.1-203.0.113.6".into(),
        gateway: ip([192, 0, 2, 1]),
    }));
    // A range with an answer gives no such warning.
    let p = plan(Profile::OtSafe, &["198.51.100.20-198.51.100.21"], &[80]);
    let r = run(FakeNet::lab(), &p);
    assert!(
        !warnings(&r.events)
            .iter()
            .any(|w| matches!(w, Warning::SilentBehindGateway { .. }))
    );
}

#[test]
fn foreign_addresses_from_multicast_replies_are_listed() {
    let mut net = FakeNet::lab();
    net.discovery.insert(
        5353,
        vec![(SocketAddr::new(ip([192, 168, 1, 10]), 5353), b"x".to_vec())],
    );
    let mut p = plan(Profile::OtSafe, &["192.0.2.1-192.0.2.2"], &[80]);
    p.identify = true;
    let r = run(net, &p);
    let foreign: Vec<_> = r
        .events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Foreign { ip, via } => Some((*ip, *via)),
            _ => None,
        })
        .collect();
    assert_eq!(foreign, [(ip([192, 168, 1, 10]), "mDNS")]);
    let mut recorder = Recorder::new(Scan::new(0, ScanStatus::Interrupted));
    r.events.iter().for_each(|e| recorder.push(e));
    assert_eq!(recorder.foreign.len(), 1);
}

#[test]
fn operator_udp_ports_report_open_and_closed_but_skip_ot_without_query() {
    use crate::scan::fake::Responder;
    let mut net = site();
    let plc = net.hosts.get_mut(&ip([192, 0, 2, 10])).unwrap();
    plc.udp.insert(9999, Responder::fixed(b"hello"));
    plc.udp.insert(9997, Responder::new(|_| None));
    plc.udp.insert(47808, Responder::fixed(b"bacnet"));
    let mut p = identifying(OtOptions::default());
    p.udp_ports = vec![9999, 9998, 9997, 47808, 2222];
    let r = run(net, &p);
    let udp: Vec<(u16, PortState)> = r
        .events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Service {
                target,
                proto: "udp",
                state,
                ..
            } if target.ip() == ip([192, 0, 2, 10]) => Some((target.port(), *state)),
            _ => None,
        })
        .collect();
    assert!(udp.contains(&(9999, PortState::Open)), "{udp:?}");
    assert!(udp.contains(&(9998, PortState::Closed)), "{udp:?}");
    assert!(!udp.iter().any(|(port, _)| *port == 9997), "{udp:?}");
    let packets = r.net.packets();
    assert!(
        !packets
            .iter()
            .any(|p| p.kind == Kind::Udp && [47808, 2222].contains(&p.port)),
        "porty OT po UDP bez włączonego zapytania"
    );
    assert!(peak(&packets) <= 20);
}

fn snmp_site(community: &'static str) -> FakeNet {
    use crate::scan::fake::Responder;
    use crate::scan::snmp_walk::agent::{Mib, answer, put};
    let mut mib = Mib::new();
    put(
        &mut mib,
        &[1, 3, 6, 1, 2, 1, 1, 1, 0],
        &[],
        0x04,
        b"Router OS",
    );
    put(&mut mib, &[1, 3, 6, 1, 2, 1, 1, 5, 0], &[], 0x04, b"gw-1");
    let mut net = site();
    let gw = net.hosts.get_mut(&ip([192, 0, 2, 1])).unwrap();
    gw.udp.insert(
        161,
        Responder::new(move |req| answer(&mib, community.as_bytes(), req)),
    );
    net
}

fn snmp_access_of(scan: &Scan) -> Vec<String> {
    scan.observations
        .iter()
        .filter(|o| o.key == crate::model::ObservationKey::SnmpAccess)
        .map(|o| o.value.clone())
        .collect()
}

#[test]
fn snmp_tries_communities_in_order_and_records_only_the_position() {
    let mut p = identifying(OtOptions::default());
    p.snmp.communities = vec!["zla".into(), "tajna-nazwa".into(), "public".into()];
    let r = run(snmp_site("tajna-nazwa"), &p);
    let scan = record(&r.events);
    assert_eq!(snmp_access_of(&scan), vec!["v2c · community #2".to_owned()]);
    let all = format!("{:?}", scan.observations);
    assert!(!all.contains("tajna-nazwa"), "community w danych skanu");
    let packets = r.net.packets();
    assert!(peak(&packets) <= 20);
}

#[test]
fn snmp_v1_is_used_only_when_listed_and_labelled() {
    use crate::scan::plan::SnmpVersion;
    let mut p = identifying(OtOptions::default());
    p.snmp.versions = vec![SnmpVersion::V1];
    let r = run(snmp_site("public"), &p);
    assert_eq!(
        snmp_access_of(&record(&r.events)),
        vec!["v1 · community #1".to_owned()]
    );
}

#[test]
fn snmp_wrong_community_reports_nothing_and_does_not_break_the_scan() {
    let r = run(snmp_site("inna"), &identifying(OtOptions::default()));
    assert_eq!(r.status, ScanStatus::Complete);
    assert!(snmp_access_of(&record(&r.events)).is_empty());
}

#[test]
fn dhcp_server_of_the_card_is_recorded_without_any_dhcp_packet() {
    let mut c = card();
    c.dhcp = "192.0.2.1".into();
    let p = plan(Profile::OtSafe, &["192.0.2.1-192.0.2.2"], &[80]);
    let r = run_with(FakeNet::lab(), &p, &c, None);
    let scan = record(&r.events);
    assert!(
        scan.observations
            .iter()
            .any(|o| o.key == crate::model::ObservationKey::Protocol
                && o.value == "DHCP serwer"
                && o.source == Source::Dhcp)
    );
    assert!(
        r.net.packets().iter().all(|p| ![67, 68].contains(&p.port)),
        "program nie wysyła DHCP"
    );
}
