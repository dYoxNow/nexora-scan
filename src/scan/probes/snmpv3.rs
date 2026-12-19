//! SNMPv3 z modelem bezpieczeństwa USM (RFC 3414): odkrycie engineID pustym
//! zapytaniem, klucze lokalizowane, HMAC-SHA-96 (RFC 3414), HMAC-SHA-256-192
//! (RFC 7860) i prywatność AES-128-CFB (RFC 3826). Tylko odczyt (GET/GETBULK).
//! Dane logowania są wyłącznie w pamięci: nie trafiają do projektu, profilu ani dziennika.
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use zeroize::Zeroizing;

use super::ber::{self, Reader};
use super::udp::{Bind, pdu_binds};
use crate::system::snmp_crypto::{Aes128, Hash, digest, hmac};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthProto {
    #[default]
    None,
    Sha1,
    Sha256,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivProto {
    #[default]
    None,
    Aes128,
}

impl AuthProto {
    fn hash(self) -> Option<Hash> {
        match self {
            AuthProto::None => None,
            AuthProto::Sha1 => Some(Hash::Sha1),
            AuthProto::Sha256 => Some(Hash::Sha256),
        }
    }
    /// Długość pola msgAuthenticationParameters.
    fn mac_len(self) -> usize {
        match self {
            AuthProto::None => 0,
            AuthProto::Sha1 => 12,
            AuthProto::Sha256 => 24,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AuthProto::None => "brak",
            AuthProto::Sha1 => "SHA-1",
            AuthProto::Sha256 => "SHA-256",
        }
    }
}

impl PrivProto {
    pub fn label(self) -> &'static str {
        match self {
            PrivProto::None => "brak",
            PrivProto::Aes128 => "AES-128",
        }
    }
}

/// Dane logowania SNMPv3. `Debug` nie pokazuje haseł.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub auth: AuthProto,
    pub auth_pass: Zeroizing<String>,
    pub privacy: PrivProto,
    pub priv_pass: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .field("auth", &self.auth)
            .field("privacy", &self.privacy)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    pub fn level(&self) -> &'static str {
        match (self.auth, self.privacy) {
            (AuthProto::None, _) => "noAuthNoPriv",
            (_, PrivProto::None) => "authNoPriv",
            _ => "authPriv",
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.user.trim().is_empty() {
            return Err("SNMPv3: podaj nazwę użytkownika.".into());
        }
        if self.auth != AuthProto::None && self.auth_pass.chars().count() < 8 {
            return Err("SNMPv3: hasło uwierzytelniania musi mieć co najmniej 8 znaków.".into());
        }
        if self.privacy != PrivProto::None {
            if self.auth == AuthProto::None {
                return Err("SNMPv3: prywatność wymaga uwierzytelniania.".into());
            }
            if self.priv_pass.chars().count() < 8 {
                return Err("SNMPv3: hasło prywatności musi mieć co najmniej 8 znaków.".into());
            }
        }
        Ok(())
    }
}

const MAX_SIZE: i64 = 65507;
const USM: i64 = 3;
const FLAG_AUTH: u8 = 1;
const FLAG_PRIV: u8 = 2;
const FLAG_REPORTABLE: u8 = 4;

/// RFC 3414 A.2: klucz z hasła (1 MB powtórzonego hasła).
pub fn password_key(hash: Hash, password: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if password.is_empty() {
        return None;
    }
    const MB: usize = 1 << 20;
    let mut buf = Zeroizing::new(Vec::with_capacity(MB));
    while buf.len() < MB {
        let take = password.len().min(MB - buf.len());
        buf.extend_from_slice(&password[..take]);
    }
    digest(hash, &[&buf]).map(Zeroizing::new)
}

/// RFC 3414 A.2: klucz lokalizowany dla engineID.
pub fn localize(hash: Hash, ku: &[u8], engine: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    digest(hash, &[ku, engine, ku]).map(Zeroizing::new)
}

fn header(id: i64, flags: u8) -> Vec<u8> {
    ber::seq(&[
        ber::int(id),
        ber::int(MAX_SIZE),
        ber::octets(&[flags]),
        ber::int(USM),
    ])
}

/// `None` oznacza puste pole (wiadomość odkrywająca bez uwierzytelniania i prywatności).
fn usm(
    engine: Option<&[u8]>,
    boots: u32,
    time: u32,
    user: Option<&[u8]>,
    auth: Option<&[u8]>,
    salt: Option<&[u8]>,
) -> Vec<u8> {
    let field = |v: Option<&[u8]>| ber::octets(v.unwrap_or_default());
    ber::seq(&[
        field(engine),
        ber::int(i64::from(boots)),
        ber::int(i64::from(time)),
        field(user),
        field(auth),
        field(salt),
    ])
}

fn pdu(tag: u8, id: i64, a: i64, b: i64, oids: &[&[u32]]) -> Vec<u8> {
    let binds: Vec<Vec<u8>> = oids
        .iter()
        .map(|o| ber::seq(&[ber::oid(o), ber::null()]))
        .collect();
    ber::tlv(
        tag,
        &[ber::int(id), ber::int(a), ber::int(b), ber::seq(&binds)].concat(),
    )
}

fn scoped(engine: &[u8], pdu: Vec<u8>) -> Vec<u8> {
    ber::seq(&[ber::octets(engine), ber::octets(b""), pdu])
}

fn message(id: i64, flags: u8, usm: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    ber::seq(&[ber::int(3), header(id, flags), ber::octets(&usm), data])
}

/// Puste zapytanie odkrywające engineID (noAuthNoPriv, raport oczekiwany).
pub fn discovery(id: i64) -> Vec<u8> {
    message(
        id,
        FLAG_REPORTABLE,
        usm(None, 0, 0, None, None, None),
        scoped(b"", pdu(0xa0, id, 0, 0, &[])),
    )
}

/// Rozłożona wiadomość v3 z położeniem pola uwierzytelnienia w buforze.
struct Parsed<'a> {
    flags: u8,
    engine: &'a [u8],
    boots: u32,
    time: u32,
    user: &'a [u8],
    auth: &'a [u8],
    auth_at: usize,
    salt: &'a [u8],
    data: (u8, &'a [u8]),
}

fn offset(outer: &[u8], inner: &[u8]) -> usize {
    inner.as_ptr() as usize - outer.as_ptr() as usize
}

fn parse(msg: &[u8]) -> Option<Parsed<'_>> {
    let mut m = Reader::new(Reader::new(msg).expect(0x30)?);
    if ber::uint(m.expect(0x02)?)? != 3 {
        return None;
    }
    let mut h = Reader::new(m.expect(0x30)?);
    h.expect(0x02)?;
    h.expect(0x02)?;
    let flags = *h.expect(0x04)?.first()?;
    if ber::uint(h.expect(0x02)?)? != USM as u64 {
        return None;
    }
    let mut u = Reader::new(Reader::new(m.expect(0x04)?).expect(0x30)?);
    let engine = u.expect(0x04)?;
    let boots = u32::try_from(ber::uint(u.expect(0x02)?)?).ok()?;
    let time = u32::try_from(ber::uint(u.expect(0x02)?)?).ok()?;
    let user = u.expect(0x04)?;
    let auth = u.expect(0x04)?;
    let salt = u.expect(0x04)?;
    let data = m.read()?;
    Some(Parsed {
        flags,
        engine,
        boots,
        time,
        user,
        auth,
        auth_at: offset(msg, auth),
        salt,
        data,
    })
}

/// Odczyt engineID, licznika uruchomień i czasu z raportu odkrywającego.
pub fn parse_discovery(reply: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let p = parse(reply)?;
    (!p.engine.is_empty()).then(|| (p.engine.to_vec(), p.boots, p.time))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    UnsupportedLevel,
    NotInTimeWindow,
    UnknownUser,
    UnknownEngine,
    WrongDigest,
    Decryption,
    Other,
}

impl Report {
    pub fn text(self) -> &'static str {
        match self {
            Report::UnsupportedLevel => "nieobsługiwany poziom bezpieczeństwa",
            Report::NotInTimeWindow => "czas poza oknem",
            Report::UnknownUser => "nieznany użytkownik",
            Report::UnknownEngine => "nieznany engineID",
            Report::WrongDigest => "błędne hasło uwierzytelniania",
            Report::Decryption => "błąd odszyfrowania (hasło prywatności)",
            Report::Other => "odmowa",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Binds(Vec<Bind>),
    Report {
        report: Report,
        boots: u32,
        time: u32,
    },
}

fn report_of(binds: &[Bind]) -> Report {
    const STATS: [u32; 9] = [1, 3, 6, 1, 6, 3, 15, 1, 1];
    match binds.first().map(|b| b.oid.as_slice()) {
        Some([head @ .., n, 0]) if head == STATS => match n {
            1 => Report::UnsupportedLevel,
            2 => Report::NotInTimeWindow,
            3 => Report::UnknownUser,
            4 => Report::UnknownEngine,
            5 => Report::WrongDigest,
            6 => Report::Decryption,
            _ => Report::Other,
        },
        _ => Report::Other,
    }
}

fn report_binds(pdu: &[u8]) -> Option<Vec<Bind>> {
    let mut p = Reader::new(pdu);
    p.expect(0x02)?;
    p.expect(0x02)?;
    p.expect(0x02)?;
    let mut list = Reader::new(p.expect(0x30)?);
    let mut out = Vec::new();
    while let Some(bind) = list.expect(0x30) {
        let mut b = Reader::new(bind);
        let oid = ber::parse_oid(b.expect(0x06)?)?;
        let (tag, value) = b.read()?;
        out.push(Bind {
            oid,
            tag,
            value: value.to_vec(),
        });
    }
    Some(out)
}

fn cfb(aes: &Aes128, iv: [u8; 16], data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv;
    for chunk in data.chunks(16) {
        let stream = aes.encrypt_block(&prev)?;
        let start = out.len();
        out.extend(chunk.iter().zip(stream).map(|(a, b)| a ^ b));
        let cipher = if encrypt { &out[start..] } else { chunk };
        prev[..cipher.len()].copy_from_slice(cipher);
    }
    Some(out)
}

fn iv(boots: u32, time: u32, salt: &[u8]) -> Option<[u8; 16]> {
    let salt: [u8; 8] = salt.try_into().ok()?;
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(&salt);
    Some(iv)
}

/// Sesja z jednym agentem po odkryciu engineID. Klucze tylko w pamięci.
pub struct Session {
    user: String,
    auth: AuthProto,
    privacy: PrivProto,
    level: &'static str,
    engine: Vec<u8>,
    boots: u32,
    time: u32,
    at: Instant,
    auth_key: Zeroizing<Vec<u8>>,
    priv_key: Zeroizing<Vec<u8>>,
    salt: AtomicU64,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("user", &self.user)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn new(c: &Credentials, engine: &[u8], boots: u32, time: u32) -> Option<Self> {
        c.validate().ok()?;
        let (auth_key, priv_key) = match c.auth.hash() {
            Some(h) => {
                let ku = password_key(h, c.auth_pass.as_bytes())?;
                let auth_key = localize(h, &ku, engine)?;
                let priv_key = if c.privacy == PrivProto::None {
                    Zeroizing::new(Vec::new())
                } else {
                    let ku = password_key(h, c.priv_pass.as_bytes())?;
                    localize(h, &ku, engine)?
                };
                (auth_key, priv_key)
            }
            None => (Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new())),
        };
        Some(Self {
            user: c.user.trim().to_owned(),
            auth: c.auth,
            privacy: if c.auth == AuthProto::None {
                PrivProto::None
            } else {
                c.privacy
            },
            level: c.level(),
            engine: engine.to_vec(),
            boots,
            time,
            at: Instant::now(),
            auth_key,
            priv_key,
            // Sól startowa zależna od chwili utworzenia; kolejne zapytania zwiększają ją o 1.
            salt: AtomicU64::new(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(1, |d| d.as_nanos() as u64),
            ),
        })
    }

    pub fn level(&self) -> &'static str {
        self.level
    }

    #[cfg(test)]
    fn with_salt(self, salt: u64) -> Self {
        self.salt.store(salt, Ordering::Relaxed);
        self
    }

    pub fn resync(&mut self, boots: u32, time: u32) {
        self.boots = boots;
        self.time = time;
        self.at = Instant::now();
    }

    fn now(&self) -> u32 {
        let elapsed = u32::try_from(self.at.elapsed().as_secs()).unwrap_or(u32::MAX);
        self.time.saturating_add(elapsed)
    }

    fn aes(&self) -> Option<Aes128> {
        let key: [u8; 16] = self.priv_key.get(..16)?.try_into().ok()?;
        Aes128::new(&key)
    }

    fn flags(&self) -> u8 {
        FLAG_REPORTABLE
            | if self.auth == AuthProto::None {
                0
            } else {
                FLAG_AUTH
            }
            | if self.privacy == PrivProto::None {
                0
            } else {
                FLAG_PRIV
            }
    }

    pub fn get(&self, id: i64, oids: &[&[u32]]) -> Option<Vec<u8>> {
        self.request(pdu(0xa0, id, 0, 0, oids), id)
    }

    pub fn bulk(&self, id: i64, oid: &[u32]) -> Option<Vec<u8>> {
        self.request(pdu(0xa5, id, 0, 10, &[oid]), id)
    }

    fn request(&self, pdu: Vec<u8>, id: i64) -> Option<Vec<u8>> {
        let boots = self.boots;
        let time = self.now();
        let plain = scoped(&self.engine, pdu);
        let (salt, data) = if self.privacy == PrivProto::Aes128 {
            let salt = self.salt.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            let cipher = cfb(&self.aes()?, iv(boots, time, &salt)?, &plain, true)?;
            (salt.to_vec(), ber::octets(&cipher))
        } else {
            (Vec::new(), plain)
        };
        let placeholder = vec![0u8; self.auth.mac_len()];
        let security = usm(
            Some(&self.engine),
            boots,
            time,
            Some(self.user.as_bytes()),
            Some(&placeholder),
            Some(&salt),
        );
        let mut msg = message(id, self.flags(), security, data);
        if let Some(h) = self.auth.hash() {
            let at = parse(&msg)?.auth_at;
            let mac = hmac(h, &self.auth_key, &msg)?;
            msg[at..at + placeholder.len()].copy_from_slice(&mac[..placeholder.len()]);
        }
        Some(msg)
    }

    /// Sprawdzenie podpisu, odszyfrowanie i odczyt odpowiedzi albo raportu.
    pub fn parse(&self, reply: &[u8], id: i64) -> Option<Reply> {
        let p = parse(reply)?;
        let authed = p.flags & FLAG_AUTH != 0;
        if authed {
            let h = self.auth.hash()?;
            let n = self.auth.mac_len();
            if p.auth.len() != n || p.user != self.user.as_bytes() || p.engine != self.engine {
                return None;
            }
            let mut zeroed = reply.to_vec();
            zeroed[p.auth_at..p.auth_at + n].fill(0);
            let mac = hmac(h, &self.auth_key, &zeroed)?;
            // Porównanie bez wczesnego wyjścia.
            if mac[..n]
                .iter()
                .zip(p.auth)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                != 0
            {
                return None;
            }
        }
        let plain;
        let scoped = match p.data {
            (0x30, body) => body,
            (0x04, cipher) if p.flags & FLAG_PRIV != 0 && authed => {
                plain = cfb(&self.aes()?, iv(p.boots, p.time, p.salt)?, cipher, false)?;
                Reader::new(&plain).expect(0x30)?
            }
            _ => return None,
        };
        let mut s = Reader::new(scoped);
        s.expect(0x04)?;
        s.expect(0x04)?;
        let (tag, body) = s.read()?;
        match tag {
            0xa2 if authed || self.auth == AuthProto::None => pdu_binds(body, id).map(Reply::Binds),
            0xa8 => Some(Reply::Report {
                report: report_of(&report_binds(body)?),
                boots: p.boots,
                time: p.time,
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc3414_key_localization_vectors() {
        let engine = hex("000000000000000000000002");
        let ku = password_key(Hash::Sha1, b"maplesyrup").unwrap();
        assert_eq!(*ku, hex("9fb5cc0381497b3793528939ff788d5d79145211"));
        let kul = localize(Hash::Sha1, &ku, &engine).unwrap();
        assert_eq!(*kul, hex("6695febc9288e36282235fc7151f128497b38f3f"));
        let ku = password_key(Hash::Sha256, b"maplesyrup").unwrap();
        let kul = localize(Hash::Sha256, &ku, &engine).unwrap();
        assert_eq!(
            *kul,
            hex("8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b")
        );
    }

    #[test]
    fn aes_block_matches_fips197() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        let out = Aes128::new(&key).unwrap().encrypt_block(&block).unwrap();
        assert_eq!(out.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn credentials_never_show_passwords_and_are_validated() {
        let c = Credentials {
            user: "audyt".into(),
            auth: AuthProto::Sha256,
            auth_pass: Zeroizing::new("tajne-haslo-1".into()),
            privacy: PrivProto::Aes128,
            priv_pass: Zeroizing::new("tajne-haslo-2".into()),
        };
        let shown = format!("{c:?}");
        assert!(!shown.contains("tajne"), "{shown}");
        assert_eq!(c.level(), "authPriv");
        assert!(c.validate().is_ok());
        let short = Credentials {
            auth_pass: Zeroizing::new("krotkie".into()),
            ..c.clone()
        };
        assert!(short.validate().is_err());
        let no_auth = Credentials {
            auth: AuthProto::None,
            ..c.clone()
        };
        assert!(no_auth.validate().is_err());
        let s = Session::new(&c, b"\x80\x00\x1f\x88\x80", 1, 1).unwrap();
        assert!(!format!("{s:?}").contains("tajne"));
    }

    #[test]
    fn sha1_auth_priv_matches_recorded_net_snmp_agent() {
        // Wymiana z agentem net-snmp 5.9: zapytanie sysName.0 i odpowiedź.
        let c = Credentials {
            user: "nexora".into(),
            auth: AuthProto::Sha1,
            auth_pass: Zeroizing::new("authpass123".into()),
            privacy: PrivProto::Aes128,
            priv_pass: Zeroizing::new("privpass123".into()),
        };
        let engine = hex("80001f88043078383030303166383838306161626263636464");
        let salt = u64::from_be_bytes(hex("0102030405060708").try_into().unwrap());
        let s = Session::new(&c, &engine, 1, 166).unwrap().with_salt(salt);
        let request = s.get(777, &[&[1, 3, 6, 1, 2, 1, 1, 5, 0]]).unwrap();
        assert_eq!(
            request,
            hex(
                "308197020103300f02020309020300ffe304010702010304443042041980001f88043078383030303166383838306161626263636464020101020200a604066e65786f7261040c3a6e5e2b36f0afacbaf3a1e204080102030405060708043b63f158c97931aed3bfe9dba831794e933211de6369137e5964bdf2e077285037873cdcb38f16986d3fb49961ddea2c352ccd4fbf6c23d9dbb99cd1"
            )
        );
        match s.parse(&hex("3081a0020103300f02020309020300ffe304010302010304443042041980001f88043078383030303166383838306161626263636464020101020200a604066e65786f7261040c9da2efe309888b30895641260408059faeff40890bb90444771921473c39b84c9073951ad4a682932c35a75405a4ec81df31d84fe765ab60b880b88f3d9e7911d299a4e88688701ff813a4955209753789444386a2e5c125b5aae360"), 777) {
            Some(Reply::Binds(b)) => {
                assert_eq!(b[0].oid, [1, 3, 6, 1, 2, 1, 1, 5, 0]);
                assert_eq!(b[0].value, b"switch-v3");
            }
            other => panic!("{other:?}"),
        }
        // Zmieniony bajt odpowiedzi psuje podpis.
        let mut bad = hex(
            "3081a0020103300f02020309020300ffe304010302010304443042041980001f88043078383030303166383838306161626263636464020101020200a604066e65786f7261040c9da2efe309888b30895641260408059faeff40890bb90444771921473c39b84c9073951ad4a682932c35a75405a4ec81df31d84fe765ab60b880b88f3d9e7911d299a4e88688701ff813a4955209753789444386a2e5c125b5aae360",
        );
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(s.parse(&bad, 777).is_none());
    }

    #[test]
    fn sha256_auth_priv_matches_recorded_net_snmp_agent() {
        // Wymiana z agentem net-snmp 5.9: zapytanie sysName.0 i odpowiedź.
        let c = Credentials {
            user: "nexora256".into(),
            auth: AuthProto::Sha256,
            auth_pass: Zeroizing::new("authpass256".into()),
            privacy: PrivProto::Aes128,
            priv_pass: Zeroizing::new("privpass256".into()),
        };
        let engine = hex("80001f88043078383030303166383838306161626263636464");
        let salt = u64::from_be_bytes(hex("a1a2a3a4a5a6a7a8").try_into().unwrap());
        let s = Session::new(&c, &engine, 1, 166).unwrap().with_salt(salt);
        let request = s.get(777, &[&[1, 3, 6, 1, 2, 1, 1, 5, 0]]).unwrap();
        assert_eq!(
            request,
            hex(
                "3081a6020103300f02020309020300ffe304010702010304533051041980001f88043078383030303166383838306161626263636464020101020200a604096e65786f726132353604189d993a9960e2a26306f5c6491dc84159ec1ef23b6a664c6a0408a1a2a3a4a5a6a7a8043b0c2b41452c4a22e2cd94701afdd9401b37a756bd24c27ab0358e2cb3836077df87372346c3ba2cedab27cc1bf87ea0f64000d238adc1fdc9a428a4"
            )
        );
        match s.parse(&hex("3081af020103300f02020309020300ffe304010302010304533051041980001f88043078383030303166383838306161626263636464020101020200a604096e65786f726132353604181fa561b28fd5b789b42ae38b356b6d301da582d3a13688f90408059faeff40890bba04447391ef841f713726ee998a18c18d9b8057677bfa2a7411328fe8a7b2653f0e1673b78a171636d989915168cc299797dcfc67a689d212eb885bce787a32c54b75d83906de"), 777) {
            Some(Reply::Binds(b)) => {
                assert_eq!(b[0].oid, [1, 3, 6, 1, 2, 1, 1, 5, 0]);
                assert_eq!(b[0].value, b"switch-v3");
            }
            other => panic!("{other:?}"),
        }
        // Zmieniony bajt odpowiedzi psuje podpis.
        let mut bad = hex(
            "3081af020103300f02020309020300ffe304010302010304533051041980001f88043078383030303166383838306161626263636464020101020200a604096e65786f726132353604181fa561b28fd5b789b42ae38b356b6d301da582d3a13688f90408059faeff40890bba04447391ef841f713726ee998a18c18d9b8057677bfa2a7411328fe8a7b2653f0e1673b78a171636d989915168cc299797dcfc67a689d212eb885bce787a32c54b75d83906de",
        );
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(s.parse(&bad, 777).is_none());
    }
}
