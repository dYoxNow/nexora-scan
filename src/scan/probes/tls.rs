use super::ber::{Reader, parse_oid};
use super::{ANSWER, Exchange, Found, Target, u16_be};
use crate::model::ObservationKey;

const SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc014, 0xc009, 0xc00a, 0x009c,
    0x009d, 0x002f, 0x0035, 0x000a,
];

const LEGACY_SUITES: &[u16] = &[0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035, 0x000a];

/// ClientHello z TLS 1.3 i 1.2 (rozszerzenie supported_versions, key_share x25519).
/// Serwer TLS 1.2 i starsze odpowiada jak dotąd, z certyfikatem w jawnej postaci.
/// Uzgodnienie nie jest kończone: program czyta tylko ServerHello i certyfikat.
pub fn hello() -> Vec<u8> {
    build(0x0303, SUITES, true)
}

/// ClientHello z najwyższą wersją TLS 1.0 (sprawdzenie starych wersji, B4).
pub fn hello_legacy() -> Vec<u8> {
    build(0x0301, LEGACY_SUITES, false)
}

fn build(version: u16, suites: &[u16], tls13: bool) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend((0u8..32).map(|i| i.wrapping_mul(37).wrapping_add(11)));
    if tls13 {
        // Identyfikator sesji (tryb zgodności TLS 1.3).
        body.push(32);
        body.extend((0u8..32).map(|i| i.wrapping_mul(29).wrapping_add(3)));
    } else {
        body.push(0);
    }
    body.extend(((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend(s.to_be_bytes());
    }
    body.extend([1, 0]);
    let mut ext = Vec::new();
    if tls13 {
        ext.extend([
            0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        ]);
    } else {
        ext.extend([0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18]);
    }
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    ext.extend([
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
    ]);
    ext.extend([0xff, 0x01, 0x00, 0x01, 0x00]);
    if tls13 {
        // supported_versions: TLS 1.3, 1.2
        ext.extend([0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        // psk_key_exchange_modes: psk_dhe_ke
        ext.extend([0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
        // key_share: x25519 z 32 bajtami klucza publicznego
        ext.extend([0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
        ext.extend((0u8..32).map(|i| i.wrapping_mul(53).wrapping_add(9)));
    }
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// Nazwa zestawu szyfrów IANA dla najczęstszych wartości.
pub fn suite_name(id: u16) -> String {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02f => "ECDHE_RSA_AES_128_GCM_SHA256".into(),
        0xc030 => "ECDHE_RSA_AES_256_GCM_SHA384".into(),
        0xc02b => "ECDHE_ECDSA_AES_128_GCM_SHA256".into(),
        0xc02c => "ECDHE_ECDSA_AES_256_GCM_SHA384".into(),
        0xc013 => "ECDHE_RSA_AES_128_CBC_SHA".into(),
        0xc014 => "ECDHE_RSA_AES_256_CBC_SHA".into(),
        0xc009 => "ECDHE_ECDSA_AES_128_CBC_SHA".into(),
        0xc00a => "ECDHE_ECDSA_AES_256_CBC_SHA".into(),
        0x009c => "RSA_AES_128_GCM_SHA256".into(),
        0x009d => "RSA_AES_256_GCM_SHA384".into(),
        0x002f => "RSA_AES_128_CBC_SHA".into(),
        0x0035 => "RSA_AES_256_CBC_SHA".into(),
        0x000a => "RSA_3DES_EDE_CBC_SHA".into(),
        other => format!("0x{other:04x}"),
    }
}

pub fn version_name(v: u16) -> &'static str {
    match v {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => "TLS",
    }
}

struct Parsed {
    version: Option<u16>,
    suite: Option<u16>,
    certificate: Option<Vec<u8>>,
    alert: bool,
    finished: bool,
}

fn parse(b: &[u8]) -> Option<Parsed> {
    let mut handshake = Vec::new();
    let mut alert = false;
    let mut at = 0;
    if b.len() < 3 || !matches!(b[0], 0x15 | 0x16) || b[1] != 3 {
        return None;
    }
    while at + 5 <= b.len() {
        let kind = b[at];
        let len = usize::from(u16_be(b, at + 3)?);
        if b[at + 1] != 3 || !matches!(kind, 0x14..=0x17) {
            return None;
        }
        let Some(body) = b.get(at + 5..at + 5 + len) else {
            break;
        };
        match kind {
            0x16 => handshake.extend_from_slice(body),
            0x15 => alert = true,
            _ => {}
        }
        at += 5 + len;
    }
    let mut out = Parsed {
        version: None,
        suite: None,
        certificate: None,
        alert,
        finished: alert,
    };
    let mut at = 0;
    while at + 4 <= handshake.len() {
        let kind = handshake[at];
        let len = usize::from(handshake[at + 1]) << 16 | usize::from(u16_be(&handshake, at + 2)?);
        let Some(body) = handshake.get(at + 4..at + 4 + len) else {
            break;
        };
        match kind {
            2 => {
                out.version = u16_be(body, 0);
                let sid = usize::from(*body.get(34)?);
                out.suite = u16_be(body, 35 + sid);
                // supported_versions w ServerHello wskazuje TLS 1.3.
                let mut at = 35 + sid + 3;
                if let Some(total) = u16_be(body, at) {
                    let end = (at + 2 + usize::from(total)).min(body.len());
                    at += 2;
                    while at + 4 <= end {
                        let kind = u16_be(body, at)?;
                        let len = usize::from(u16_be(body, at + 2)?);
                        if kind == 0x2b && len == 2 {
                            out.version = u16_be(body, at + 4);
                        }
                        at += 4 + len;
                    }
                }
                if out.version == Some(0x0304) {
                    // Reszta uzgodnienia TLS 1.3 jest szyfrowana.
                    out.finished = true;
                }
            }
            11 => {
                let first = usize::from(*body.get(3)?) << 16 | usize::from(u16_be(body, 4)?);
                out.certificate = body.get(6..6 + first).map(<[u8]>::to_vec);
            }
            14 => out.finished = true,
            _ => {}
        }
        at += 4 + len;
    }
    Some(out)
}

fn done(b: &[u8]) -> bool {
    parse(b).is_none_or(|p| p.finished)
}

pub fn probe(x: &mut dyn Exchange, _t: &Target) -> Option<Found> {
    let reply = x.ask(&hello(), ANSWER, &done);
    let p = parse(&reply)?;
    let version = match p.version {
        Some(v) => version_name(v),
        None if p.alert => {
            return Some(Found::new(
                "tls",
                "TLS, serwer odrzucił uzgodnienie TLS 1.2/1.3",
            ));
        }
        None => return None,
    };
    let suite = p.suite.map(suite_name);
    let mut found = Found::new("tls", version);
    let mut detail = version.to_string();
    if let Some(suite) = &suite {
        detail = format!("{detail} · {suite}");
    }
    found = found.with(
        ObservationKey::Tls,
        match &suite {
            Some(s) => format!("{version}; {s}"),
            None => version.to_string(),
        },
    );
    match p.certificate.as_deref().and_then(certificate) {
        Some(c) => detail = format!("{detail} · {c}"),
        None if p.version == Some(0x0304) => {
            detail = format!("{detail} · certyfikat zaszyfrowany (TLS 1.3)");
        }
        None => {}
    }
    found.detail = detail;
    Some(found)
}

/// Czy serwer przyjmuje uzgodnienie z najwyższą wersją TLS 1.0.
pub fn accepts_legacy(x: &mut dyn Exchange) -> Option<u16> {
    let reply = x.ask(&hello_legacy(), ANSWER, &done);
    let p = parse(&reply)?;
    p.version.filter(|v| *v <= 0x0302 && *v >= 0x0300)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub not_before: String,
    pub san: Vec<String>,
    /// Algorytm klucza: „RSA”, „EC” albo OID.
    pub key: String,
    /// Długość klucza w bitach (RSA: moduł, EC: rozmiar krzywej).
    pub key_bits: u32,
}

impl std::fmt::Display for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CN {}",
            if self.subject.is_empty() {
                "—"
            } else {
                &self.subject
            }
        )?;
        if self.issuer == self.subject {
            f.write_str(", samopodpisany")?;
        } else if !self.issuer.is_empty() {
            write!(f, ", wystawca {}", self.issuer)?;
        }
        if !self.not_after.is_empty() {
            write!(f, ", ważny do {}", self.not_after)?;
        }
        if !self.key.is_empty() {
            write!(f, ", klucz {} {}", self.key, self.key_bits)?;
        }
        Ok(())
    }
}

fn name(body: &[u8]) -> String {
    let mut cn = String::new();
    let mut org = String::new();
    let mut sets = Reader::new(body);
    while let Some((0x31, set)) = sets.read() {
        let mut attrs = Reader::new(set);
        while let Some(attr) = attrs.expect(0x30) {
            let mut r = Reader::new(attr);
            let (Some(oid), Some((_, value))) = (r.expect(0x06), r.read()) else {
                continue;
            };
            match parse_oid(oid).as_deref() {
                Some([2, 5, 4, 3]) => cn = super::text(value),
                Some([2, 5, 4, 10]) => org = super::text(value),
                _ => {}
            }
        }
    }
    if cn.is_empty() { org } else { cn }
}

fn time(tag: u8, body: &[u8]) -> String {
    let s = String::from_utf8_lossy(body);
    let (year, rest) = match tag {
        0x17 if s.len() >= 6 => {
            let yy: u32 = s[..2].parse().unwrap_or(0);
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        0x18 if s.len() >= 8 => (s[..4].parse().unwrap_or(0), &s[4..]),
        _ => return String::new(),
    };
    format!("{year:04}-{}-{}", &rest[..2], &rest[2..4])
}

pub fn certificate(der: &[u8]) -> Option<Certificate> {
    let cert = Reader::new(der).expect(0x30)?;
    let tbs = Reader::new(cert).expect(0x30)?;
    let mut r = Reader::new(tbs);
    let (mut tag, _) = r.read()?;
    if tag == 0xa0 {
        tag = r.read()?.0;
    }
    if tag != 0x02 {
        return None;
    }
    r.expect(0x30)?;
    let issuer = name(r.expect(0x30)?);
    let mut validity = Reader::new(r.expect(0x30)?);
    let (start_tag, start) = validity.read()?;
    let (end_tag, end) = validity.read()?;
    let subject = name(r.expect(0x30)?);
    let (key, key_bits) = r.expect(0x30).map(public_key).unwrap_or_default();
    let mut san = Vec::new();
    while let Some((tag, body)) = r.read() {
        if tag == 0xa3 {
            san = alt_names(body);
        }
    }
    Some(Certificate {
        subject,
        issuer,
        not_after: time(end_tag, end),
        not_before: time(start_tag, start),
        san,
        key,
        key_bits,
    })
}

fn public_key(spki: &[u8]) -> (String, u32) {
    let mut r = Reader::new(spki);
    let Some(alg) = r.expect(0x30) else {
        return Default::default();
    };
    let mut a = Reader::new(alg);
    let oid = a.expect(0x06).and_then(parse_oid).unwrap_or_default();
    let param = a.expect(0x06).and_then(parse_oid).unwrap_or_default();
    let Some(bits) = r.expect(0x03) else {
        return Default::default();
    };
    match oid.as_slice() {
        [1, 2, 840, 113549, 1, 1, 1] => {
            // BIT STRING: bajt nieużywanych bitów, potem SEQUENCE { modulus, exponent }.
            let modulus = bits
                .get(1..)
                .and_then(|b| Reader::new(b).expect(0x30))
                .and_then(|seq| Reader::new(seq).expect(0x02))
                .unwrap_or_default();
            let significant = modulus.iter().skip_while(|b| **b == 0).count();
            ("RSA".into(), (significant * 8) as u32)
        }
        [1, 2, 840, 10045, 2, 1] => {
            let size = match param.as_slice() {
                [1, 2, 840, 10045, 3, 1, 7] => 256,
                [1, 3, 132, 0, 34] => 384,
                [1, 3, 132, 0, 35] => 521,
                _ => 0,
            };
            ("EC".into(), size)
        }
        [1, 3, 101, 112] => ("Ed25519".into(), 256),
        other => (
            other
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join("."),
            0,
        ),
    }
}

fn alt_names(extensions: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(list) = Reader::new(extensions).expect(0x30) else {
        return out;
    };
    let mut exts = Reader::new(list);
    while let Some(ext) = exts.expect(0x30) {
        let mut e = Reader::new(ext);
        if e.expect(0x06).and_then(parse_oid).as_deref() != Some(&[2, 5, 29, 17]) {
            continue;
        }
        let mut value = e.read();
        if matches!(value, Some((0x01, _))) {
            value = e.read();
        }
        let Some((0x04, octets)) = value else {
            continue;
        };
        let Some(names) = Reader::new(octets).expect(0x30) else {
            continue;
        };
        let mut n = Reader::new(names);
        while let Some((tag, body)) = n.read() {
            match tag {
                0x82 => out.push(super::text(body)),
                0x87 if body.len() == 4 => out
                    .push(std::net::Ipv4Addr::new(body[0], body[1], body[2], body[3]).to_string()),
                _ => {}
            }
            if out.len() >= 32 {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ServerHello jak z serwera tylko TLS 1.3 (legacy_version 0x0303 + supported_versions).
    pub(crate) fn server_hello(version: u16, suite: u16) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut ext = Vec::new();
        if version == 0x0304 {
            ext.extend([0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            ext.extend([0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
            ext.extend([1u8; 32]);
        }
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        if version != 0x0304 {
            body[0..2].copy_from_slice(&version.to_be_bytes());
        }
        let mut hs = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    struct Fixed(Vec<Vec<u8>>, Vec<Vec<u8>>);
    impl Exchange for Fixed {
        fn ask(&mut self, r: &[u8], _: std::time::Duration, _: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
            self.1.push(r.to_vec());
            if self.0.is_empty() {
                Vec::new()
            } else {
                self.0.remove(0)
            }
        }
    }

    fn target() -> Target {
        Target {
            ip: std::net::Ipv4Addr::new(192, 0, 2, 1).into(),
            port: 443,
            source: std::net::Ipv4Addr::new(192, 0, 2, 9).into(),
        }
    }

    #[test]
    fn tls13_only_server_is_named_with_its_suite() {
        let mut x = Fixed(vec![server_hello(0x0304, 0x1302)], vec![]);
        let f = probe(&mut x, &target()).unwrap();
        assert_eq!(
            f.detail,
            "TLS 1.3 · TLS_AES_256_GCM_SHA384 · certyfikat zaszyfrowany (TLS 1.3)"
        );
        assert!(
            f.fields
                .iter()
                .any(|(k, v)| *k == ObservationKey::Tls && v == "TLS 1.3; TLS_AES_256_GCM_SHA384")
        );
        // Hello offers TLS 1.3 and still lists TLS 1.2 suites.
        let hello = &x.1[0];
        assert!(
            hello
                .windows(5)
                .any(|w| w == [0x00, 0x2b, 0x00, 0x05, 0x04])
        );
        assert!(hello.windows(2).any(|w| w == [0xc0, 0x2f]));
    }

    #[test]
    fn legacy_versions_are_detected_only_when_accepted() {
        let mut x = Fixed(vec![server_hello(0x0301, 0xc013)], vec![]);
        assert_eq!(accepts_legacy(&mut x), Some(0x0301));
        assert_eq!(&x.1[0][9..11], &[0x03, 0x01]);
        let alert = vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
        let mut x = Fixed(vec![alert], vec![]);
        assert_eq!(accepts_legacy(&mut x), None);
        let mut x = Fixed(vec![server_hello(0x0303, 0xc02f)], vec![]);
        assert_eq!(accepts_legacy(&mut x), None);
        assert_eq!(
            probe(
                &mut Fixed(vec![server_hello(0x0303, 0xc02f)], vec![]),
                &target()
            )
            .unwrap()
            .detail,
            "TLS 1.2 · ECDHE_RSA_AES_128_GCM_SHA256"
        );
    }
}
