use super::api::{EchoReply, Hop, Mac, NetApi, TcpOutcome, TcpSession, UdpReply};
use super::{arp, tcp};
use crate::model::PortState;
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub type Answer = dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync;

#[derive(Clone)]
pub struct Responder(pub Arc<Answer>);

impl Responder {
    pub fn new(f: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub fn fixed(reply: &[u8]) -> Self {
        let reply = reply.to_vec();
        Self::new(move |_| Some(reply.clone()))
    }
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Responder")
    }
}

#[derive(Clone, Debug, Default)]
pub struct FakeHost {
    pub mac: Option<Mac>,
    pub icmp_ttl: Option<u8>,
    /// Tyle pierwszych pingów ginie (np. router po drugiej stronie VPN uczy się ARP).
    pub icmp_drop: u32,
    pub ports: BTreeMap<u16, PortState>,
    pub banners: BTreeMap<u16, Vec<u8>>,
    pub replies: BTreeMap<u16, Responder>,
    pub udp: BTreeMap<u16, Responder>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Arp,
    Icmp,
    Syn,
    Ack,
    Rst,
    Data,
    Udp,
    Multicast,
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub at: Instant,
    pub kind: Kind,
    pub target: IpAddr,
    pub port: u16,
    pub payload: Vec<u8>,
}

#[derive(Default)]
struct Log {
    packets: Vec<Packet>,
    active: BTreeMap<IpAddr, usize>,
    max_active: BTreeMap<IpAddr, usize>,
    calls: usize,
    echoes: BTreeMap<IpAddr, u32>,
}

pub struct FakeNet {
    pub hosts: BTreeMap<IpAddr, FakeHost>,
    pub retransmit: Duration,
    pub latency: Duration,
    pub link: AtomicBool,
    pub unplug_after: Option<usize>,
    pub discovery: BTreeMap<u16, Vec<(SocketAddr, Vec<u8>)>>,
    pub route: Vec<Ipv4Addr>,
    pub neighbors6: Vec<std::net::Ipv6Addr>,
    log: Arc<Mutex<Log>>,
}

impl Default for FakeNet {
    fn default() -> Self {
        Self {
            hosts: BTreeMap::new(),
            retransmit: Duration::from_millis(100),
            latency: Duration::from_millis(2),
            link: AtomicBool::new(true),
            unplug_after: None,
            discovery: BTreeMap::new(),
            route: Vec::new(),
            neighbors6: Vec::new(),
            log: Arc::default(),
        }
    }
}

impl FakeNet {
    pub fn with(mut self, ip: [u8; 4], host: FakeHost) -> Self {
        self.hosts.insert(IpAddr::from(ip), host);
        self
    }

    pub fn lab() -> Self {
        let host = |mac: u8, ports: &[u16]| FakeHost {
            mac: Some([0x00, 0x1B, 0x1B, 0, 0, mac]),
            icmp_ttl: None,
            ports: ports.iter().map(|p| (*p, PortState::Open)).collect(),
            ..FakeHost::default()
        };
        Self::default()
            .with([192, 0, 2, 1], host(1, &[22, 80, 443]))
            .with([192, 0, 2, 2], host(2, &[80]))
            .with([192, 0, 2, 10], host(10, &[102, 502, 80]))
            .with([192, 0, 2, 20], host(20, &[80, 554, 8000]))
            .with([192, 0, 2, 30], host(30, &[3389]))
            .with(
                [198, 51, 100, 20],
                FakeHost {
                    mac: None,
                    icmp_ttl: Some(63),
                    ports: [(502, PortState::Open)].into(),
                    ..FakeHost::default()
                },
            )
    }

    pub fn packets(&self) -> Vec<Packet> {
        let mut out = self.log.lock().unwrap().packets.clone();
        out.sort_by_key(|p| p.at);
        out
    }

    pub fn max_active(&self) -> BTreeMap<IpAddr, usize> {
        self.log.lock().unwrap().max_active.clone()
    }

    fn call(&self) {
        let mut log = self.log.lock().unwrap();
        log.calls += 1;
        if self.unplug_after.is_some_and(|n| log.calls >= n) {
            self.link.store(false, Ordering::Release);
        }
    }

    fn log_payload(&self, kind: Kind, target: SocketAddr, payload: &[u8]) {
        self.log.lock().unwrap().packets.push(Packet {
            at: Instant::now(),
            kind,
            target: target.ip(),
            port: target.port(),
            payload: payload.to_vec(),
        });
    }

    fn send(&self, offsets: &[Duration], kind: Kind, target: IpAddr, port: u16) {
        let now = Instant::now();
        let mut log = self.log.lock().unwrap();
        for offset in offsets {
            log.packets.push(Packet {
                at: now + *offset,
                kind,
                target,
                port,
                payload: Vec::new(),
            });
        }
    }
}

struct FakeSession {
    log: Arc<Mutex<Log>>,
    target: SocketAddr,
    pending: Vec<u8>,
    responder: Option<Responder>,
    latency: Duration,
}

impl TcpSession for FakeSession {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.log.lock().unwrap().packets.push(Packet {
            at: Instant::now(),
            kind: Kind::Data,
            target: self.target.ip(),
            port: self.target.port(),
            payload: data.to_vec(),
        });
        if let Some(reply) = self.responder.as_ref().and_then(|r| (r.0)(data)) {
            self.pending.extend(reply);
        }
        Ok(())
    }

    fn recv(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
        _cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Option<usize>> {
        if self.pending.is_empty() {
            thread::sleep(timeout.min(self.latency));
            return Ok(None);
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(Some(n))
    }

    fn close(self: Box<Self>) {
        let mut log = self.log.lock().unwrap();
        let now = Instant::now();
        log.packets.push(Packet {
            at: now,
            kind: Kind::Rst,
            target: self.target.ip(),
            port: self.target.port(),
            payload: Vec::new(),
        });
        if let Some(n) = log.active.get_mut(&self.target.ip()) {
            *n -= 1;
        }
    }
}

impl NetApi for FakeNet {
    fn arp_retransmit(&self, _luid: u64) -> Duration {
        self.retransmit
    }

    fn resolve_arp(&self, _luid: u64, _src: Ipv4Addr, target: Ipv4Addr) -> io::Result<Option<Mac>> {
        self.call();
        let ip = IpAddr::V4(target);
        let mac = self.hosts.get(&ip).and_then(|h| h.mac);
        let schedule = arp::schedule(self.retransmit);
        let sent = if mac.is_some() {
            &schedule[..1]
        } else {
            &schedule[..]
        };
        self.send(sent, Kind::Arp, ip, 0);
        thread::sleep(self.latency);
        Ok(mac)
    }

    fn icmp_echo(
        &self,
        _src: Ipv4Addr,
        target: Ipv4Addr,
        _t: Duration,
    ) -> io::Result<Option<EchoReply>> {
        self.call();
        let ip = IpAddr::V4(target);
        self.send(&[Duration::ZERO], Kind::Icmp, ip, 0);
        thread::sleep(self.latency);
        let seen = {
            let mut log = self.log.lock().unwrap();
            let n = log.echoes.entry(ip).or_default();
            *n += 1;
            *n
        };
        Ok(self
            .hosts
            .get(&ip)
            .filter(|h| seen > h.icmp_drop)
            .and_then(|h| h.icmp_ttl)
            .map(|ttl| EchoReply { ttl, rtt_ms: 1 }))
    }

    fn tcp_connect(
        &self,
        _src: IpAddr,
        target: SocketAddr,
        _timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<TcpOutcome> {
        self.call();
        let ip = target.ip();
        {
            let mut log = self.log.lock().unwrap();
            let n = log.active.entry(ip).or_default();
            *n += 1;
            let n = *n;
            let max = log.max_active.entry(ip).or_default();
            *max = (*max).max(n);
        }
        let state = self
            .hosts
            .get(&ip)
            .map(|h| {
                h.ports
                    .get(&target.port())
                    .copied()
                    .unwrap_or(PortState::Closed)
            })
            .unwrap_or(PortState::Filtered);
        let schedule = tcp::connect_schedule(Duration::ZERO);
        let syns: &[Duration] = match state {
            PortState::Open => &schedule[..1],
            _ => &[schedule[1], schedule[2], schedule[3]],
        };
        self.send(syns, Kind::Syn, ip, target.port());
        thread::sleep(self.latency);
        let release = || {
            if let Some(n) = self.log.lock().unwrap().active.get_mut(&ip) {
                *n -= 1;
            }
        };
        if cancelled() {
            release();
            return Ok(TcpOutcome::Filtered);
        }
        Ok(match state {
            PortState::Open => {
                self.send(&[Duration::ZERO], Kind::Ack, ip, target.port());
                let host = &self.hosts[&ip];
                TcpOutcome::Open(Box::new(FakeSession {
                    log: self.log.clone(),
                    target,
                    pending: host
                        .banners
                        .get(&target.port())
                        .cloned()
                        .unwrap_or_default(),
                    responder: host.replies.get(&target.port()).cloned(),
                    latency: self.latency,
                }))
            }
            PortState::Closed => {
                release();
                TcpOutcome::Closed
            }
            _ => {
                release();
                TcpOutcome::Filtered
            }
        })
    }

    fn udp_exchange(
        &self,
        _source: IpAddr,
        target: SocketAddr,
        payload: &[u8],
        _timeout: Duration,
        _cancelled: &dyn Fn() -> bool,
    ) -> io::Result<UdpReply> {
        self.call();
        self.log_payload(Kind::Udp, target, payload);
        thread::sleep(self.latency);
        let Some(host) = self.hosts.get(&target.ip()) else {
            return Ok(UdpReply::Silent);
        };
        Ok(match host.udp.get(&target.port()) {
            Some(r) => (r.0)(payload).map_or(UdpReply::Silent, UdpReply::Data),
            None => UdpReply::Unreachable,
        })
    }

    fn udp_discover(
        &self,
        _source: Ipv4Addr,
        group: SocketAddr,
        payload: &[u8],
        _window: Duration,
        _cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        self.call();
        self.log_payload(Kind::Multicast, group, payload);
        thread::sleep(self.latency);
        Ok(self
            .discovery
            .get(&group.port())
            .cloned()
            .unwrap_or_default())
    }

    fn udp_discover6(
        &self,
        _if_index: u32,
        group: SocketAddr,
        payload: &[u8],
        _window: Duration,
        _cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        self.call();
        self.log_payload(Kind::Multicast, group, payload);
        Ok(Vec::new())
    }

    fn ipv6_neighbors(&self, _luid: u64) -> Vec<std::net::Ipv6Addr> {
        self.neighbors6.clone()
    }

    fn icmp_hop(
        &self,
        _source: Ipv4Addr,
        target: Ipv4Addr,
        ttl: u8,
        _timeout: Duration,
    ) -> io::Result<Hop> {
        self.call();
        self.send(&[Duration::ZERO], Kind::Icmp, IpAddr::V4(target), 0);
        Ok(match self.route.get(usize::from(ttl).saturating_sub(1)) {
            Some(router) => Hop::Router(*router),
            None if self.hosts.contains_key(&IpAddr::V4(target)) => Hop::Reached,
            None => Hop::Silent,
        })
    }

    fn link_up(&self, _luid: u64) -> bool {
        self.link.load(Ordering::Acquire)
    }
}
