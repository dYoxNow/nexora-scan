use super::udp::{UNICAST, mdns_parse, snmp_response, snmp_system, ssdp_parse, wsd_parse};
use super::*;
use crate::model::ObservationKey::*;
use crate::scan::catalog::CATALOG;
use std::{collections::VecDeque, net::Ipv4Addr, path::PathBuf};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/probes")
}

pub fn replies(name: &str) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(dir().join(format!("{name}.bin"))).unwrap();
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let n = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        out.push(bytes[at + 4..at + 4 + n].to_vec());
        at += 4 + n;
    }
    out
}

pub struct Replay {
    answers: VecDeque<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
}

impl Replay {
    pub fn new(answers: Vec<Vec<u8>>) -> Self {
        Self {
            answers: answers.into(),
            sent: Vec::new(),
        }
    }
}

impl Exchange for Replay {
    fn ask(&mut self, request: &[u8], _wait: Duration, done: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
        self.sent.push(request.to_vec());
        let answer = self.answers.pop_front().unwrap_or_default();
        let _ = done(&answer);
        answer
    }
}

fn target(port: u16) -> Target {
    Target {
        ip: Ipv4Addr::new(192, 0, 2, 10).into(),
        port,
        source: Ipv4Addr::new(192, 0, 2, 9).into(),
    }
}

fn run(id: &str, file: &str, port: u16) -> Option<Found> {
    let mut x = Replay::new(replies(file));
    tcp(id).unwrap()(&mut x, &target(port))
}

fn has(found: &Found, key: crate::model::ObservationKey, value: &str) -> bool {
    found.fields.iter().any(|(k, v)| *k == key && v == value)
}

#[test]
fn tcp_probes_read_recorded_answers() {
    let cases: &[(&str, u16, &str)] = &[
        (
            "tls",
            443,
            "TLS 1.2 · ECDHE_RSA_AES_128_GCM_SHA256 · CN cam-01.local, samopodpisany, ważny do 2036-12-14, klucz RSA 1024",
        ),
        ("rtsp", 554, "RTSP 200 · Hipcam RealServer/V1.0"),
        ("sip", 5060, "SIP 200 · Asterisk PBX 18.10.0"),
        ("rdp", 3389, "RDP, NLA (CredSSP)"),
        ("smb", 445, "SMB 3.0.2, podpisywanie wymagane"),
        ("mssql", 1433, "MS SQL Server 15.0.4153"),
        ("postgres", 5432, "PostgreSQL, bez TLS"),
        ("redis", 6379, "Redis, wymaga hasła"),
        ("mqtt", 1883, "MQTT, wymaga uwierzytelnienia"),
        ("amqp", 5672, "AMQP 0-9-1"),
        ("rtmp", 1935, "RTMP"),
        (
            "ldap",
            389,
            "LDAP, odczyt RootDSE bez logowania · DC=zaklad,DC=local",
        ),
        (
            "modbus",
            502,
            "Modbus TCP · Schneider Electric · BMX P34 2020 · v3.10",
        ),
        ("sunspec", 502, "SunSpec (Modbus)"),
        (
            "s7",
            102,
            "S7comm · 6ES7 315-2EH14-0AB0 · V3.2.12 · CPU 315-2 PN/DP",
        ),
        ("mms", 102, "ISO-TSAP (możliwe IEC 61850 MMS)"),
        ("opcua", 4840, "OPC UA"),
        ("iec104", 2404, "IEC 60870-5-104"),
        ("dnp3", 20000, "DNP3, adres stacji 10"),
        (
            "enip",
            44818,
            "EtherNet/IP · 1756-L71/B LOGIX5571 · rev. 20.11",
        ),
        ("fox", 1911, "Niagara Fox · Station 4.10.1.36"),
    ];
    for (id, port, detail) in cases {
        let found = run(id, id, *port).unwrap_or_else(|| panic!("{id}"));
        assert_eq!(found.detail, *detail, "{id}");
        assert!(CATALOG.named(found.probe, *port).is_some(), "{id}");
    }
    let modbus = run("modbus", "modbus", 502).unwrap();
    assert!(has(&modbus, Vendor, "Schneider Electric") && has(&modbus, Firmware, "v3.10"));
    let s7 = run("s7", "s7", 102).unwrap();
    assert!(has(&s7, Name, "PLC_Linia1") && has(&s7, Serial, "S C-X4U421302009"));
    let enip = run("enip", "enip", 44818).unwrap();
    assert!(has(&enip, Vendor, "Rockwell Automation") && has(&enip, Serial, "00C0FFEE"));
    assert!(has(
        &run("ldap", "ldap", 389).unwrap(),
        Name,
        "dc01.zaklad.local"
    ));
    assert!(has(&run("fox", "fox", 1911).unwrap(), Name, "Kotlownia"));
    let exception = run("modbus", "modbus-exception", 502).unwrap();
    assert_eq!(exception.detail, "Modbus TCP bez identyfikacji (wyjątek)");
}

#[test]
fn modbus_gateway_and_any_iec104_frame_are_recognised() {
    let mbap = |pdu: &[u8]| {
        let mut r = vec![0x4e, 0x58, 0, 0];
        r.extend(((pdu.len() + 1) as u16).to_be_bytes());
        r.push(0xff);
        r.extend_from_slice(pdu);
        r
    };
    let ask = |answer: Vec<u8>| {
        let mut x = Replay::new(vec![answer]);
        let found = ot::modbus(&mut x, &target(502));
        assert_eq!(x.sent.len(), 1, "one read request");
        found.map(|f| f.detail)
    };
    assert_eq!(
        ask(mbap(&[0xab, 0x0b])).as_deref(),
        Some("Modbus TCP · brama, urządzenie za bramą nie odpowiada")
    );
    assert_eq!(
        ask(mbap(&[0x81, 0x01])).as_deref(),
        Some("Modbus TCP bez identyfikacji (wyjątek)")
    );
    assert_eq!(ask(Vec::new()), None);
    let iec = |answer: Vec<u8>| {
        let mut x = Replay::new(vec![answer]);
        ot::iec104(&mut x, &target(2404)).map(|f| f.detail)
    };
    assert_eq!(
        iec(vec![0x68, 0x04, 0x83, 0, 0, 0]).as_deref(),
        Some("IEC 60870-5-104")
    );
    assert_eq!(
        iec(vec![0x68, 0x04, 0x01, 0, 0, 0]).as_deref(),
        Some("IEC 60870-5-104 (odpowiedź APCI)")
    );
    assert_eq!(iec(b"HTTP/1.1".to_vec()), None);
}

#[test]
fn modbus_and_s7_send_only_read_requests() {
    let mut x = Replay::new(replies("modbus"));
    ot::modbus(&mut x, &target(502));
    assert_eq!(
        x.sent,
        vec![vec![0x4e, 0x58, 0, 0, 0, 5, 0xff, 0x2b, 0x0e, 0x01, 0x00]]
    );
    let mut x = Replay::new(replies("sunspec"));
    ot::sunspec(&mut x, &target(502));
    assert_eq!(x.sent[0][7..], [0x03, 0x9c, 0x40, 0x00, 0x02]);
    let mut x = Replay::new(replies("s7"));
    ot::s7(&mut x, &target(102));
    assert_eq!(x.sent.len(), 4);
    for request in &x.sent[2..] {
        assert_eq!(request[8], 0x07, "userdata only");
        assert_eq!(&request[22..24], &[0x44, 0x01], "read SZL");
    }
}

#[test]
fn udp_and_multicast_answers() {
    let udp = |id: &str| {
        let probe = UNICAST.iter().find(|p| p.id == id).unwrap();
        (probe.parse)(&replies(id)[0]).unwrap_or_else(|| panic!("{id}"))
    };
    assert_eq!(
        udp("snmp").detail,
        "SNMP v2c · MikroTik RouterOS CRS326-24G-2S+"
    );
    assert!(has(&udp("snmp"), Vendor, "MikroTik") && has(&udp("snmp"), Name, "sw-hala-1"));
    let binds = snmp_response(&replies("snmp")[0], 0x4e58).unwrap();
    assert!(
        snmp_system(&binds).unwrap().1,
        "sysServices 78 has the layer 2 bit"
    );
    assert_eq!(udp("dns").detail, "DNS, odpowiada na zapytania");
    assert_eq!(udp("ntp").detail, "NTP, stratum 1, źródło GPS");
    assert_eq!(udp("netbios").detail, "NetBIOS · STACJA-05 · grupa ZAKLAD");
    assert_eq!(
        udp("bacnet").detail,
        "BACnet/IP · urządzenie 1234 · producent ID 5"
    );
    assert_eq!(udp("fins").detail, "Omron FINS · CJ2M-CPU31 02.01");
    assert_eq!(
        udp("knx").detail,
        "KNXnet/IP · KNX IP Router 752 · adres 1.1.1"
    );
    assert!(
        udp("coap")
            .detail
            .starts_with("CoAP 2.05 · </sensors/temp>")
    );
    assert!(udp("dnp3").detail.contains("DNP3"));
    let onvif = wsd_parse(&replies("onvif")[0]).unwrap();
    assert_eq!(onvif.detail, "ONVIF · DS-2CD2143G2-I");
    assert!(has(&onvif, Name, "Kamera Brama"));
    assert_eq!(
        ssdp_parse(&replies("ssdp")[0]).unwrap().detail,
        "SSDP · Linux/4.9 UPnP/1.0 Synology/DSM"
    );
    let mdns = mdns_parse(&replies("mdns")[0]).unwrap();
    assert_eq!(mdns.detail, "mDNS · _ipp._tcp, _http._tcp");
    assert!(has(&mdns, Name, "drukarka-biuro"));
}

#[test]
fn banners_and_pages_follow_the_catalogue() {
    let banner = |file: &str, port: u16| {
        let r = &replies(file)[0];
        CATALOG
            .matching("banner", port, r)
            .map(|(e, v)| (e.service.clone(), v))
    };
    assert_eq!(
        banner("banner-ssh", 22).unwrap(),
        ("SSH".into(), "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6".into())
    );
    assert_eq!(banner("banner-ftp", 2121).unwrap().0, "FTP");
    assert_eq!(
        banner("banner-vnc", 5900).unwrap(),
        ("VNC".into(), "003.008".into())
    );
    assert_eq!(
        banner("banner-mysql", 3306).unwrap(),
        ("MySQL".into(), "8.0.36".into())
    );
    assert_eq!(banner("banner-telnet", 23).unwrap().0, "Telnet");
    let page = &replies("http")[0];
    let (entry, _) = CATALOG.matching("http", 80, page).unwrap();
    assert_eq!(entry.vendor.as_deref(), Some("Hikvision"));
    assert_eq!(
        web::summary(page).unwrap().0,
        "HTTP 200 · App-webs/ · \"Logowanie\""
    );
}

#[test]
fn every_probe_has_a_recording() {
    for e in &CATALOG.entries {
        if matches!(e.probe.as_str(), "port" | "capture" | "banner" | "http") {
            continue;
        }
        assert!(
            dir().join(format!("{}.bin", e.probe)).exists(),
            "{}",
            e.probe
        );
    }
}

#[test]
fn truncated_and_hostile_answers() {
    let mut files: Vec<String> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| {
            e.unwrap()
                .path()
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    let noise: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    for file in &files {
        let answers = replies(file);
        let id = file.split('-').next().unwrap();
        for answer in &answers {
            for cut in (0..answer.len()).step_by(answer.len() / 64 + 1) {
                let part = answer[..cut].to_vec();
                if let Some(f) = tcp(id) {
                    let mut x = Replay::new(vec![part.clone(); answers.len()]);
                    let _ = f(&mut x, &target(1));
                }
                for p in UNICAST {
                    let _ = (p.parse)(&part);
                }
                let _ = (wsd_parse(&part), ssdp_parse(&part), mdns_parse(&part));
                let _ = web::summary(&part);
            }
        }
    }
    for id in [
        "tls", "rdp", "smb", "mssql", "ldap", "modbus", "s7", "opcua", "enip", "dnp3", "fox",
    ] {
        let mut x = Replay::new(vec![noise.clone(); 4]);
        assert!(tcp(id).unwrap()(&mut x, &target(1)).is_none(), "{id}");
    }
    for p in UNICAST {
        assert!((p.parse)(&noise).is_none(), "{}", p.id);
    }
    assert_eq!(sample(b"\x00AB"), "00 41 42 | .AB");
}
