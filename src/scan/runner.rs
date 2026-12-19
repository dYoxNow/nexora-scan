use super::api::UdpReply;
use super::api::{Mac, NetApi};
use super::catalog::CATALOG;
use super::egress::{self, Station};
use super::events::{CHANNEL, CheckResult, Phase, ScanEvent, Stage, Warning};
use super::plan::{Ipv6Evidence, Profile, ScanPlan, card_prefixes, source_prefix};
use super::plan::{OtOptions, Snmp};
use super::probes::udp::{
    MDNS_GROUP, SSDP_GROUP, UNICAST, UdpProbe, WSD_GROUP, mdns_parse, mdns_query, ssdp_parse,
    ssdp_search, wsd_parse, wsd_probe,
};
use super::probes::{self, Found, Target};
use super::rate::{STEP, SafetyLimits};
use super::service::{self, Identified};
use super::snmp_access;
use super::snmp_walk::{Access, Tables, Walker};
use super::{arp, icmp, tcp};
use crate::domain::{Adapter, now};
use crate::model::{PortState, ScanStatus, Source};
use anyhow::{Context, Result};
use crossbeam_channel::{Receiver, SendTimeoutError, Sender, bounded};
use ipnet::Ipv4Net;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

pub const TARPIT: usize = 200;
/// Porty do wykrywania hostów przez TCP, gdy host nie odpowiada na ICMP. Używane tylko
/// te, które są na liście portów profilu.
pub const TCP_PING: [u16; 8] = [80, 443, 22, 502, 102, 44818, 3389, 445];
pub const PROXY_ARP: usize = 5;
const LINK_POLL: Duration = Duration::from_millis(200);

pub struct ScanHandle {
    pub events: Receiver<ScanEvent>,
    pub packets: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<ScanStatus>>,
}

impl ScanHandle {
    #[cfg(test)]
    pub(crate) fn recorded(events: Receiver<ScanEvent>) -> Self {
        Self {
            events,
            packets: Default::default(),
            cancel: Default::default(),
            thread: None,
        }
    }
    /// Nagrane zdarzenia z wątkiem, który trwa do `stop()`: skan wygląda na niezakończony.
    #[cfg(test)]
    pub(crate) fn recorded_running(events: Receiver<ScanEvent>) -> Self {
        let cancel: Arc<AtomicBool> = Default::default();
        let flag = Arc::clone(&cancel);
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            ScanStatus::Interrupted
        });
        Self {
            events,
            packets: Default::default(),
            cancel,
            thread: Some(thread),
        }
    }
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    pub fn join(mut self) -> ScanStatus {
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or(ScanStatus::Interrupted)
    }
}

impl Drop for ScanHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Ctx {
    api: Arc<dyn NetApi>,
    profile: Profile,
    luid: u64,
    v6_scope: u32,
    source4: Option<Ipv4Addr>,
    sources6: Vec<Ipv6Addr>,
    on_link: Vec<Ipv4Net>,
    gateway: Option<Ipv4Addr>,
    point_to_point: bool,
    ports: Vec<u16>,
    ot_ports: usize,
    full_tcp: Vec<IpAddr>,
    assume_up: bool,
    identify: bool,
    egress: bool,
    tcp_ping: bool,
    udp_ports: Vec<u16>,
    dns_names: bool,
    legacy_tls: bool,
    gateway_ok: AtomicBool,
    dns: Vec<IpAddr>,
    ot: OtOptions,
    snmp: Snmp,
    snmp_working: Mutex<BTreeMap<IpAddr, snmp_access::Working>>,
    dhcp: Option<IpAddr>,
    targets: BTreeSet<IpAddr>,
    ranges: Vec<String>,
    cancel: Arc<AtomicBool>,
    lost: AtomicBool,
    tx: Sender<ScanEvent>,
    packets: Arc<AtomicU64>,
}

pub fn start(
    api: Arc<dyn NetApi>,
    plan: &ScanPlan,
    card: &Adapter,
    evidence: &Ipv6Evidence,
) -> Result<ScanHandle> {
    let mut plan = plan.clone();
    let mut evidence = evidence.clone();
    if plan.ipv6_neighbors && plan.profile != Profile::PassiveOnly {
        let flag = Arc::new(AtomicBool::new(false));
        let limits = SafetyLimits::new(plan.profile, flag.clone());
        for v6 in super::ipv6::discover(&*api, &limits, card, &|| false) {
            evidence.neighbors.insert(v6);
            let text = v6.to_string();
            if !plan.ranges.contains(&text) {
                plan.ranges.push(text);
            }
        }
    }
    let plan = &plan;
    let evidence = &evidence;
    let summary = plan.validate(card, evidence)?;
    let targets = plan.targets(card, evidence)?;
    let mut ports = if plan.tcp_ports.is_empty() {
        tcp::default_ports(plan.profile)
    } else {
        let mut ports: Vec<u16> = plan.tcp_ports.iter().copied().filter(|p| *p != 0).collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    };
    let ot_ports = with_listed_ot_ports(&mut ports, plan);
    let on_link = card_prefixes(card);
    let (tx, events) = bounded(CHANNEL);
    let cancel = Arc::new(AtomicBool::new(false));
    let packets = Arc::new(AtomicU64::new(0));
    let ctx = Ctx {
        packets: packets.clone(),
        api,
        profile: plan.profile,
        luid: card.luid,
        v6_scope: card.v6_index,
        source4: source_prefix(card).map(|p| p.addr()),
        sources6: card_sources6(card),
        gateway: card
            .gateways
            .iter()
            .filter_map(|g| g.parse::<Ipv4Addr>().ok())
            .find(|g| on_link.iter().any(|n| n.contains(g))),
        on_link,
        point_to_point: card.point_to_point(),
        ports,
        ot_ports,
        full_tcp: plan.full_tcp.clone(),
        assume_up: plan.assume_up,
        identify: plan.identify,
        egress: plan.egress,
        tcp_ping: plan.tcp_ping,
        udp_ports: plan.udp_ports.clone(),
        dns_names: plan.dns_names,
        legacy_tls: plan.legacy_tls && plan.profile != Profile::OtSafe,
        gateway_ok: AtomicBool::new(false),
        dns: card
            .dns
            .iter()
            .filter_map(|d| d.parse::<IpAddr>().ok())
            .collect(),
        ot: plan.ot.clone(),
        snmp: plan.snmp.clone(),
        snmp_working: Mutex::new(BTreeMap::new()),
        dhcp: card.dhcp.parse().ok(),
        targets: targets.iter().copied().collect(),
        ranges: plan.ranges.clone(),
        cancel: cancel.clone(),
        lost: AtomicBool::new(false),
        tx,
    };
    let thread = thread::Builder::new()
        .name("nexora-scan".into())
        .spawn(move || ctx.run(targets, summary.skipped))
        .context("Nie można uruchomić wątku skanu.")?;
    Ok(ScanHandle {
        events,
        packets,
        cancel,
        thread: Some(thread),
    })
}

/// Dopisuje do listy portów TCP porty z pól włączonych zapytań OT, żeby faza
/// `tcp-connect` mogła stwierdzić, czy są otwarte. Zwraca liczbę dopisanych.
fn with_listed_ot_ports(ports: &mut Vec<u16>, plan: &ScanPlan) -> usize {
    if !plan.identify || plan.profile == Profile::PassiveOnly {
        return 0;
    }
    let before = ports.len();
    ports.extend(plan.ot.listed_tcp_ports());
    ports.sort_unstable();
    ports.dedup();
    ports.len() - before
}

fn endpoint(
    source4: Option<Ipv4Addr>,
    sources6: &[Ipv6Addr],
    v6_scope: u32,
    ip: IpAddr,
) -> Option<(IpAddr, SocketAddr)> {
    match ip {
        IpAddr::V4(_) => Some((IpAddr::V4(source4?), SocketAddr::new(ip, 0))),
        IpAddr::V6(v6) => {
            let link_local = v6.is_unicast_link_local();
            let src = *sources6
                .iter()
                .find(|s| s.is_unicast_link_local() == link_local)?;
            let scope = if link_local { v6_scope } else { 0 };
            Some((
                IpAddr::V6(src),
                SocketAddr::V6(SocketAddrV6::new(v6, 0, 0, scope)),
            ))
        }
    }
}

fn card_sources6(card: &Adapter) -> Vec<Ipv6Addr> {
    card.ips
        .iter()
        .filter_map(|s| s.split(['/', '%']).next()?.parse::<Ipv6Addr>().ok())
        .collect()
}

/// Ręczne sprawdzenie usług OT na wybranych portach jednego hosta.
/// Jeden pusty odstęp między seriami pojedynczych pakietów (ping, UDP) a
/// połączeniami TCP. ACK potwierdzenia połączenia wysyła system zaraz po SYN,
/// więc bez tej przerwy SYN i ACK mogłyby razem przekroczyć limit pakietów/s.
fn pause(limits: &SafetyLimits) {
    let per_second = limits.limits().per_second.max(1);
    thread::sleep(Duration::from_secs(1) / per_second);
}

#[derive(Clone, Debug)]
pub struct TargetedProbe {
    pub ip: IpAddr,
    pub ports: Vec<u16>,
    /// Klucze jak w `OtOptions` (np. `opc_ua`, `modbus`); tylko protokoły TCP.
    pub protocols: Vec<&'static str>,
}

/// Sprawdza wybrane porty jednego hosta wybranymi protokołami OT. Bez wykrywania hostów
/// i skanu portów: dla każdego portu najpierw jedna próba połączenia, potem po jednym
/// zapytaniu każdego protokołu, aż do pierwszego rozpoznania. Limity zawsze jak w profilu OT.
pub fn probe_ports(
    api: Arc<dyn NetApi>,
    plan: TargetedProbe,
    card: &Adapter,
) -> Result<ScanHandle> {
    anyhow::ensure!(
        !plan.ports.is_empty() && !plan.ports.contains(&0),
        "Wybierz co najmniej jeden port."
    );
    let mut protocols: Vec<&'static str> = service::OT_ORDER
        .iter()
        .copied()
        .filter(|p| {
            let key = if *p == "opcua" { "opc_ua" } else { p };
            plan.protocols.contains(&key) || plan.protocols.contains(p)
        })
        .collect();
    protocols.dedup();
    anyhow::ensure!(!protocols.is_empty(), "Wybierz co najmniej jeden protokół.");
    let (src, base) = endpoint(
        source_prefix(card).map(|p| p.addr()),
        &card_sources6(card),
        card.v6_index,
        plan.ip,
    )
    .context("Brak adresu źródłowego dla tego hosta na wybranej karcie.")?;
    let mut ports = plan.ports.clone();
    ports.sort_unstable();
    ports.dedup();
    let (tx, events) = bounded(CHANNEL);
    let cancel = Arc::new(AtomicBool::new(false));
    let packets = Arc::new(AtomicU64::new(0));
    let flag = cancel.clone();
    let counter = packets.clone();
    let thread = thread::Builder::new()
        .name("nexora-ot-check".into())
        .spawn(move || {
            let emit = |event: ScanEvent| {
                while let Err(SendTimeoutError::Timeout(_)) = tx.send_timeout(event.clone(), STEP) {
                    if flag.load(Ordering::Acquire) {
                        return;
                    }
                }
            };
            emit(ScanEvent::Started {
                targets: 1,
                skipped: 0,
                ports: ports.clone(),
                ot_ports: 0,
                at: now(),
            });
            let cancelled = || flag.load(Ordering::Acquire);
            let limits =
                SafetyLimits::new(Profile::OtSafe, flag.clone()).with_counter(counter.clone());
            if let Some(slot) = limits.try_acquire(host_key(plan.ip)) {
                for (done, &port) in ports.iter().enumerate() {
                    if cancelled() {
                        break;
                    }
                    let mut target = base;
                    target.set_port(port);
                    let state = match tcp::probe(&*api, &slot, src, target, &cancelled) {
                        Some(Ok(state)) => state,
                        Some(Err(_)) => PortState::Filtered,
                        None => break,
                    };
                    emit(ScanEvent::Port {
                        target,
                        state,
                        at: now(),
                    });
                    let mut found = false;
                    for &probe in &protocols {
                        if cancelled() {
                            break;
                        }
                        let result = if state != PortState::Open {
                            CheckResult::PortClosed
                        } else if found {
                            CheckResult::Skipped
                        } else {
                            let (hit, result) =
                                service::check(&*api, &slot, src, target, probe, &cancelled);
                            if let Some(id) = hit {
                                found = true;
                                emit(ScanEvent::Service {
                                    target,
                                    proto: "tcp",
                                    probe: id.probe,
                                    state: PortState::Open,
                                    source: Source::OtCheck,
                                    name: id.name,
                                    detail: id.detail,
                                    fields: id.fields,
                                    at: now(),
                                });
                            }
                            result
                        };
                        emit(ScanEvent::OtChecked {
                            target,
                            probe,
                            result,
                        });
                    }
                    emit(ScanEvent::Progress {
                        phase: Phase::Services,
                        done: done + 1,
                        total: ports.len(),
                    });
                }
            }
            let status = if cancelled() {
                ScanStatus::Stopped
            } else {
                ScanStatus::Complete
            };
            emit(ScanEvent::Finished { status, at: now() });
            status
        })
        .context("Nie można uruchomić sprawdzania usług OT.")?;
    Ok(ScanHandle {
        events,
        packets,
        cancel,
        thread: Some(thread),
    })
}

fn host_key(ip: IpAddr) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, ip.to_string().as_bytes())
}

impl Ctx {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn emit(&self, mut event: ScanEvent) {
        loop {
            match self.tx.send_timeout(event, STEP) {
                Ok(()) => return,
                Err(SendTimeoutError::Disconnected(_)) => {
                    self.cancel.store(true, Ordering::Release);
                    return;
                }
                Err(SendTimeoutError::Timeout(back)) => {
                    if self.cancelled() && !matches!(back, ScanEvent::Finished { .. }) {
                        return;
                    }
                    event = back;
                }
            }
        }
    }

    fn warn(&self, ip: Option<IpAddr>, warning: Warning) {
        self.emit(ScanEvent::Warning { ip, warning });
    }

    fn run(self, targets: Vec<IpAddr>, skipped: u64) -> ScanStatus {
        self.emit(ScanEvent::Started {
            targets: targets.len(),
            skipped,
            ports: self.ports.clone(),
            ot_ports: self.ot_ports,
            at: now(),
        });
        // Serwer DHCP z konfiguracji karty: tylko odczyt systemu, bez pakietów DHCP.
        if let Some(server) = self.dhcp {
            self.emit(ScanEvent::Observed {
                ip: server,
                key: crate::model::ObservationKey::Protocol,
                value: "DHCP serwer".into(),
                source: Source::Dhcp,
                at: now(),
            });
        }
        let limits =
            SafetyLimits::new(self.profile, self.cancel.clone()).with_counter(self.packets.clone());
        let done = AtomicBool::new(false);
        if self.profile != Profile::PassiveOnly && !targets.is_empty() {
            thread::scope(|scope| {
                scope.spawn(|| self.watch_link(&done));
                let mut live = self.discover(&limits, &targets);
                if self.identify && !self.cancelled() {
                    for ip in self.multicast(&limits) {
                        if !live.contains(&ip) {
                            live.push(ip);
                        }
                    }
                    live.sort_unstable();
                }
                if !self.cancelled() {
                    self.silent_ranges(&live);
                }
                if self.dns_names && !self.cancelled() {
                    self.ptr_names(&limits, &live);
                }
                let hosts = if self.assume_up {
                    targets.clone()
                } else {
                    live.clone()
                };
                if !self.cancelled() {
                    if !hosts.is_empty() && (!self.ports.is_empty() || !self.full_tcp.is_empty()) {
                        self.emit(ScanEvent::Stage(Stage::Tcp(hosts.len())));
                    }
                    pause(&limits);
                    self.ports(&limits, &hosts);
                }
                if self.tcp_ping && !self.assume_up && !self.cancelled() {
                    let late = self.late_icmp(&limits, &targets, &live);
                    if !late.is_empty() && !self.cancelled() {
                        self.emit(ScanEvent::Stage(Stage::Late(late.len())));
                        pause(&limits);
                        self.ports(&limits, &late);
                        live.extend(late);
                        live.sort_unstable();
                    }
                }
                if self.identify && !self.cancelled() {
                    let switches = self.udp(&limits, &live);
                    if !switches.is_empty() && !self.cancelled() {
                        self.emit(ScanEvent::Stage(Stage::Switches(switches.len())));
                    }
                    self.switches(&limits, &switches);
                }
                if self.egress && !self.cancelled() {
                    pause(&limits);
                    self.egress(&limits);
                }
                done.store(true, Ordering::Release);
            });
        }
        let status = if self.lost.load(Ordering::Acquire) {
            ScanStatus::Interrupted
        } else if self.cancelled() {
            ScanStatus::Stopped
        } else {
            ScanStatus::Complete
        };
        self.emit(ScanEvent::Finished { status, at: now() });
        status
    }

    fn watch_link(&self, done: &AtomicBool) {
        while !done.load(Ordering::Acquire) && !self.cancelled() {
            if !self.api.link_up(self.luid) {
                self.lost.store(true, Ordering::Release);
                self.cancel.store(true, Ordering::Release);
                return;
            }
            thread::sleep(LINK_POLL);
        }
    }

    fn pool<T: Sync>(
        &self,
        limits: &SafetyLimits,
        items: &[T],
        phase: Phase,
        work: impl Fn(&T) + Sync,
    ) {
        let next = AtomicUsize::new(0);
        let finished = AtomicUsize::new(0);
        let workers = limits.limits().hosts.min(items.len()).max(1);
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while !self.cancelled() {
                        let i = next.fetch_add(1, Ordering::AcqRel);
                        let Some(item) = items.get(i) else { return };
                        work(item);
                        let done = finished.fetch_add(1, Ordering::AcqRel) + 1;
                        self.emit(ScanEvent::Progress {
                            phase,
                            done,
                            total: items.len(),
                        });
                    }
                });
            }
        });
    }

    fn on_link(&self, ip: Ipv4Addr) -> bool {
        self.on_link.iter().any(|n| n.contains(&ip))
    }

    fn discover(&self, limits: &SafetyLimits, targets: &[IpAddr]) -> Vec<IpAddr> {
        let begun = std::time::Instant::now();
        let live = Mutex::new(Vec::new());
        let retried = AtomicUsize::new(0);
        let macs: Mutex<BTreeMap<Mac, Vec<IpAddr>>> = Mutex::default();
        let off_link = !self.point_to_point
            && targets
                .iter()
                .any(|ip| matches!(ip, IpAddr::V4(v4) if !self.on_link(*v4)));
        let gateway = match (off_link, self.gateway, self.source4) {
            (false, ..) => None,
            (true, None, _) | (true, _, None) => {
                self.warn(None, Warning::NoRoute);
                None
            }
            (true, Some(gw), Some(src)) => {
                let slot = limits.try_acquire(host_key(IpAddr::V4(gw)));
                match slot.and_then(|s| arp::probe(&*self.api, &s, self.luid, src, gw)) {
                    Some(Ok(Some(_))) => Some(gw),
                    Some(Err(e)) => {
                        self.warn(Some(gw.into()), Warning::Io(e.to_string()));
                        None
                    }
                    _ => {
                        if !self.cancelled() {
                            self.warn(None, Warning::GatewayUnreachable(gw.into()));
                        }
                        None
                    }
                }
            }
        };
        let up = |ip: IpAddr,
                  mac: Option<Mac>,
                  via,
                  ttl,
                  gw: Option<Ipv4Addr>,
                  rtt_ms: Option<u32>,
                  attempts: Option<u32>| {
            live.lock().unwrap().push(ip);
            if let Some(mac) = mac {
                macs.lock().unwrap().entry(mac).or_default().push(ip);
            }
            if attempts.is_some_and(|n| n > 1) {
                retried.fetch_add(1, Ordering::AcqRel);
            }
            self.emit(ScanEvent::HostUp {
                ip,
                mac,
                via,
                ttl,
                gateway: gw.map(IpAddr::V4),
                rtt_ms,
                attempts,
                late: false,
                at: now(),
            });
        };
        self.pool(limits, targets, Phase::Discovery, |&ip| {
            let v4 = match ip {
                IpAddr::V6(_) => return up(ip, None, Source::Windows, None, None, None, None),
                IpAddr::V4(v4) => v4,
            };
            let Some(src) = self.source4 else { return };
            let Some(slot) = limits.try_acquire(host_key(ip)) else {
                return;
            };
            let icmp = |gw| match icmp::probe_counted(&*self.api, &slot, src, v4, icmp::ATTEMPTS) {
                Some(Ok(Some((reply, n)))) => up(
                    ip,
                    None,
                    Source::Icmp,
                    Some(reply.ttl),
                    gw,
                    Some(reply.rtt_ms),
                    Some(n),
                ),
                Some(Err(e)) => self.warn(Some(ip), Warning::Io(e.to_string())),
                _ => {}
            };
            if self.point_to_point {
                icmp(None);
            } else if self.on_link(v4) {
                match arp::probe(&*self.api, &slot, self.luid, src, v4) {
                    Some(Ok(Some(mac))) => up(ip, Some(mac), Source::Arp, None, None, None, None),
                    Some(Err(e)) => self.warn(Some(ip), Warning::Io(e.to_string())),
                    _ => {}
                }
            } else if let Some(gw) = gateway {
                icmp(Some(gw));
            }
        });
        let found = live.lock().unwrap().len();
        // Wykrywanie przez TCP: adresy za bramą lub przez VPN, które nie odpowiedziały
        // na ICMP. SYN-ACK albo RST oznacza żywy host. W podsieci karty rozstrzyga ARP.
        let mut by_tcp = 0;
        if self.tcp_ping && !self.cancelled() {
            let ping_ports: Vec<u16> = TCP_PING
                .iter()
                .copied()
                .filter(|p| self.ports.contains(p))
                .collect();
            let answered: BTreeSet<IpAddr> = live.lock().unwrap().iter().copied().collect();
            let silent: Vec<IpAddr> = targets
                .iter()
                .copied()
                .filter(|ip| !answered.contains(ip))
                .filter(|ip| match ip {
                    IpAddr::V4(v4) => {
                        self.point_to_point || (!self.on_link(*v4) && gateway.is_some())
                    }
                    IpAddr::V6(_) => false,
                })
                .collect();
            if !ping_ports.is_empty() && !silent.is_empty() {
                self.emit(ScanEvent::Stage(Stage::TcpPing(silent.len())));
                let count = AtomicUsize::new(0);
                self.pool(limits, &silent, Phase::Discovery, |&ip| {
                    let Some((src, mut target)) = self.source_for(ip) else {
                        return;
                    };
                    let Some(slot) = limits.try_acquire(host_key(ip)) else {
                        return;
                    };
                    let cancelled = || self.cancelled();
                    for &port in &ping_ports {
                        target.set_port(port);
                        let sent = std::time::Instant::now();
                        match tcp::probe(&*self.api, &slot, src, target, &cancelled) {
                            None => return,
                            Some(Ok(PortState::Open | PortState::Closed)) => {
                                let rtt = sent.elapsed().as_millis().min(u128::from(u32::MAX));
                                count.fetch_add(1, Ordering::AcqRel);
                                up(ip, None, Source::Tcp, None, gateway, Some(rtt as u32), None);
                                return;
                            }
                            Some(Ok(_)) => {}
                            Some(Err(e)) => {
                                self.warn(Some(ip), Warning::Io(e.to_string()));
                                return;
                            }
                        }
                    }
                });
                by_tcp = count.into_inner();
            }
        }
        for (mac, addresses) in macs.into_inner().unwrap() {
            if addresses.len() > PROXY_ARP {
                self.warn(
                    None,
                    Warning::ProxyArp {
                        mac,
                        addresses: addresses.len(),
                    },
                );
            }
        }
        let mut live = live.into_inner().unwrap();
        live.sort_unstable();
        live.dedup();
        let retried = retried.into_inner();
        self.emit(ScanEvent::DiscoveryDone {
            hosts: live.len(),
            direct: found - retried.min(found),
            retried,
            tcp: by_tcp,
            silent: targets.len().saturating_sub(live.len()),
            seconds: begun.elapsed().as_secs(),
            at: now(),
        });
        self.gateway_ok.store(gateway.is_some(), Ordering::Release);
        live
    }

    /// Zakres za bramą karty bez żadnej odpowiedzi: ostrzeżenie zamiast pustego wyniku.
    fn silent_ranges(&self, live: &[IpAddr]) {
        if self.point_to_point || !self.gateway_ok.load(Ordering::Acquire) {
            return;
        }
        let Some(gateway) = self.gateway else { return };
        for range in &self.ranges {
            let Some((first, last)) = super::route::bounds(range) else {
                continue;
            };
            if self.on_link(first) && self.on_link(last) {
                continue;
            }
            let answered = live
                .iter()
                .any(|ip| matches!(ip, IpAddr::V4(v4) if (first..=last).contains(v4)));
            if !answered {
                self.warn(
                    None,
                    Warning::SilentBehindGateway {
                        range: range.trim().to_owned(),
                        gateway: IpAddr::V4(gateway),
                    },
                );
            }
        }
    }

    fn foreign(&self, ip: IpAddr, via: &'static str) {
        if let IpAddr::V4(v4) = ip
            && !self.on_link(v4)
            && !v4.is_loopback()
            && !v4.is_unspecified()
            && !v4.is_multicast()
            && !v4.is_link_local()
        {
            self.emit(ScanEvent::Foreign { ip, via });
        }
    }

    /// Nazwy hostów z DNS (PTR) przez pierwszy serwer DNS karty. Jedno zapytanie na host,
    /// bez ponowień, 1 s na odpowiedź. Po trzech kolejnych brakach odpowiedzi serwer
    /// uznaje się za niedostępny i reszta zapytań jest pomijana.
    fn ptr_names(&self, limits: &SafetyLimits, live: &[IpAddr]) {
        let Some(server) = self.dns.iter().find(|d| d.is_ipv4()).copied() else {
            return;
        };
        let Some((src, _)) = self.source_for(server) else {
            return;
        };
        let hosts: Vec<Ipv4Addr> = live
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) if IpAddr::V4(*v4) != server => Some(*v4),
                _ => None,
            })
            .collect();
        if hosts.is_empty() {
            return;
        }
        let Some(slot) = limits.try_acquire(host_key(server)) else {
            return;
        };
        self.emit(ScanEvent::Stage(Stage::Dns(hosts.len())));
        let target = SocketAddr::new(server, 53);
        let cancelled = || self.cancelled();
        let mut silent = 0;
        for (n, ip) in hosts.into_iter().enumerate() {
            if self.cancelled() || silent >= 3 || !slot.wait(&[Duration::ZERO]) {
                return;
            }
            let id = 0x4e00 | (n as u16 & 0xff);
            let query = probes::dns::ptr_query(id, ip);
            match self
                .api
                .udp_exchange(src, target, &query, DNS_WAIT, &cancelled)
            {
                Ok(UdpReply::Data(reply)) => {
                    silent = 0;
                    if let probes::dns::PtrAnswer::Name(name) =
                        probes::dns::ptr_answer(&reply, id, ip)
                    {
                        self.emit(ScanEvent::Observed {
                            ip: IpAddr::V4(ip),
                            key: crate::model::ObservationKey::Name,
                            value: name,
                            source: Source::Dns,
                            at: now(),
                        });
                    }
                }
                Ok(_) => silent += 1,
                Err(e) => {
                    self.warn(Some(server), Warning::Io(e.to_string()));
                    return;
                }
            }
        }
    }

    /// Druga runda ICMP po skanie portów dla adresów wciąż milczących za bramą lub
    /// przez VPN (pierwsze pingi często giną, gdy router dopiero uczy się ARP).
    fn late_icmp(&self, limits: &SafetyLimits, targets: &[IpAddr], live: &[IpAddr]) -> Vec<IpAddr> {
        let Some(src) = self.source4 else {
            return Vec::new();
        };
        let gateway_ok = self.gateway_ok.load(Ordering::Acquire);
        let known: BTreeSet<IpAddr> = live.iter().copied().collect();
        let silent: Vec<IpAddr> = targets
            .iter()
            .copied()
            .filter(|ip| !known.contains(ip))
            .filter(|ip| match ip {
                IpAddr::V4(v4) => self.point_to_point || (!self.on_link(*v4) && gateway_ok),
                IpAddr::V6(_) => false,
            })
            .collect();
        if silent.is_empty() || self.cancelled() {
            return Vec::new();
        }
        let late = Mutex::new(Vec::new());
        self.pool(limits, &silent, Phase::Discovery, |&ip| {
            let IpAddr::V4(v4) = ip else { return };
            let Some(slot) = limits.try_acquire(host_key(ip)) else {
                return;
            };
            if let Some(Ok(Some((reply, n)))) = icmp::probe_counted(&*self.api, &slot, src, v4, 1) {
                late.lock().unwrap().push(ip);
                self.emit(ScanEvent::HostUp {
                    ip,
                    mac: None,
                    via: Source::Icmp,
                    ttl: Some(reply.ttl),
                    gateway: if self.point_to_point {
                        None
                    } else {
                        self.gateway.map(IpAddr::V4)
                    },
                    rtt_ms: Some(reply.rtt_ms),
                    attempts: Some(icmp::ATTEMPTS + n),
                    late: true,
                    at: now(),
                });
            }
        });
        let mut late = late.into_inner().unwrap();
        late.sort_unstable();
        late
    }

    fn source_for(&self, ip: IpAddr) -> Option<(IpAddr, SocketAddr)> {
        endpoint(self.source4, &self.sources6, self.v6_scope, ip)
    }

    fn ports(&self, limits: &SafetyLimits, hosts: &[IpAddr]) {
        let per_host = limits.limits().per_host.max(1);
        self.pool(limits, hosts, Phase::Ports, |&ip| {
            let Some((src, target)) = self.source_for(ip) else {
                return;
            };
            let next = AtomicUsize::new(0);
            let open = AtomicUsize::new(0);
            let tarpit = AtomicBool::new(false);
            let key = host_key(ip);
            let full: Vec<u16>;
            let ports = if self.full_tcp.contains(&ip) {
                full = (1..=u16::MAX).collect();
                &full
            } else {
                &self.ports
            };
            let found = Mutex::new(Vec::new());
            thread::scope(|scope| {
                for _ in 0..per_host.min(ports.len()) {
                    scope.spawn(|| {
                        let Some(slot) = limits.try_acquire(key) else {
                            return;
                        };
                        let mut target = target;
                        while !self.cancelled() && !tarpit.load(Ordering::Acquire) {
                            let Some(&port) = ports.get(next.fetch_add(1, Ordering::AcqRel)) else {
                                return;
                            };
                            target.set_port(port);
                            let cancelled = || self.cancelled();
                            match tcp::probe(&*self.api, &slot, src, target, &cancelled) {
                                None => return,
                                Some(Err(e)) => self.warn(Some(ip), Warning::Io(e.to_string())),
                                Some(Ok(state)) => {
                                    if self.cancelled() && state == PortState::Filtered {
                                        return;
                                    }
                                    self.emit(ScanEvent::Port {
                                        target,
                                        state,
                                        at: now(),
                                    });
                                    if state == PortState::Open {
                                        found.lock().unwrap().push(target);
                                    }
                                    if state == PortState::Open
                                        && open.fetch_add(1, Ordering::AcqRel) + 1 >= TARPIT
                                        && !tarpit.swap(true, Ordering::AcqRel)
                                    {
                                        self.warn(Some(ip), Warning::Tarpit);
                                    }
                                }
                            }
                        }
                    });
                }
            });
            if self.identify && !tarpit.load(Ordering::Acquire) {
                let mut open = found.into_inner().unwrap();
                open.sort_unstable();
                self.services(limits, src, &open);
            }
        });
    }

    fn services(&self, limits: &SafetyLimits, src: IpAddr, open: &[SocketAddr]) {
        let Some(first) = open.first() else { return };
        let Some(slot) = limits.try_acquire(host_key(first.ip())) else {
            return;
        };
        let cancelled = || self.cancelled();
        for &target in open {
            if self.cancelled() {
                return;
            }
            let Some(id) = service::identify(
                &*self.api,
                &slot,
                src,
                target,
                &self.ot,
                self.legacy_tls,
                &cancelled,
            ) else {
                return;
            };
            self.emit(ScanEvent::Service {
                target,
                proto: "tcp",
                probe: id.probe,
                state: PortState::Open,
                source: source_of(id.probe),
                name: id.name,
                detail: id.detail,
                fields: id.fields,
                at: now(),
            });
            for (probe, result) in id.attempts {
                self.emit(ScanEvent::OtChecked {
                    target,
                    probe,
                    result,
                });
            }
        }
    }

    fn udp(&self, limits: &SafetyLimits, hosts: &[IpAddr]) -> Vec<(IpAddr, String)> {
        let mut probes: Vec<UdpProbe> = UNICAST
            .iter()
            .flat_map(|p| match p.id {
                "snmp" if self.snmp.enabled => vec![*p],
                "netbios" => vec![*p],
                "dns" | "ntp" if self.profile == Profile::ItStandard => vec![*p],
                "snmp" | "dns" | "ntp" => vec![],
                // Zapytanie OT po UDP idzie na każdy port z pola (albo domyślny).
                id if self.ot.enabled(id) => self
                    .ot
                    .ports_for(id)
                    .into_iter()
                    .map(|port| UdpProbe { port, ..*p })
                    .collect(),
                _ => vec![],
            })
            .collect();
        // Porty UDP z listy operatora: właściwa sonda z katalogu albo pusty datagram.
        // Porty OT po UDP tylko przy włączonym zapytaniu OT (jak dla TCP).
        for &port in &self.udp_ports {
            if probes.iter().any(|p| p.port == port) {
                continue;
            }
            if let Some(p) = UNICAST.iter().find(|p| p.port == port) {
                let ot = OtOptions::default_port(p.id).is_some();
                if (ot && !self.ot.enabled(p.id)) || (p.id == "snmp" && !self.snmp.enabled) {
                    continue;
                }
                probes.push(*p);
            } else if !service::ot_port(port) {
                probes.push(UdpProbe {
                    id: "udp",
                    port,
                    request: |_| Vec::new(),
                    parse: |_| None,
                });
            }
        }
        if probes.is_empty() {
            return Vec::new();
        }
        if !hosts.is_empty() {
            self.emit(ScanEvent::Stage(Stage::Udp {
                hosts: hosts.len(),
                probes: {
                    let mut ids: Vec<&'static str> = probes.iter().map(|p| p.id).collect();
                    ids.dedup();
                    ids
                },
            }));
        }
        let switches = Mutex::new(Vec::new());
        self.pool(limits, hosts, Phase::Services, |&ip| {
            let Some((src, _)) = self.source_for(ip) else {
                return;
            };
            let Some(slot) = limits.try_acquire(host_key(ip)) else {
                return;
            };
            let cancelled = || self.cancelled();
            for probe in &probes {
                let t = Target {
                    ip,
                    port: probe.port,
                    source: src,
                };
                if probe.id == "snmp" {
                    let Some(out) =
                        snmp_access::probe(&*self.api, &slot, src, ip, &self.snmp, &cancelled)
                    else {
                        return;
                    };
                    let target = SocketAddr::new(ip, probe.port);
                    let (state, name, detail, fields) = match (out.reply, out.found) {
                        (UdpReply::Unreachable, _) => {
                            (PortState::Closed, String::new(), String::new(), vec![])
                        }
                        (UdpReply::Silent, _) => continue,
                        (_, None) => (
                            PortState::Open,
                            String::new(),
                            "SNMP odpowiada, ale odrzuca podane dane dostępu".to_owned(),
                            vec![],
                        ),
                        (_, Some((found, bridge))) => {
                            if bridge {
                                let name = found
                                    .fields
                                    .iter()
                                    .find(|(k, _)| *k == crate::model::ObservationKey::Name)
                                    .map(|(_, v)| v.clone())
                                    .unwrap_or_default();
                                switches
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push((ip, name));
                            }
                            (
                                PortState::Open,
                                "SNMP".to_owned(),
                                found.detail,
                                found.fields,
                            )
                        }
                    };
                    if let Some(w) = out.working {
                        self.snmp_working
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(ip, w);
                    }
                    self.emit(ScanEvent::Service {
                        target,
                        proto: "udp",
                        probe: "snmp",
                        state,
                        source: Source::Snmp,
                        name,
                        detail,
                        fields,
                        at: now(),
                    });
                    continue;
                }
                let request = (probe.request)(&t);
                let Some((reply, id)) =
                    service::udp(&*self.api, &slot, src, ip, probe, &request, &cancelled)
                else {
                    return;
                };
                let target = SocketAddr::new(ip, probe.port);
                let (state, id) = match (reply, id) {
                    (_, Some(id)) => (PortState::Open, id),
                    (UdpReply::Unreachable, None) => (PortState::Closed, Identified::default()),
                    (UdpReply::Data(data), None) => (
                        PortState::Open,
                        Identified {
                            detail: format!("Odpowiedź nieczytelna · {}", probes::sample(&data)),
                            ..Identified::default()
                        },
                    ),
                    (UdpReply::Silent, None) => continue,
                };
                self.emit(ScanEvent::Service {
                    target,
                    proto: "udp",
                    probe: probe.id,
                    state,
                    source: source_of(id.probe),
                    name: id.name,
                    detail: id.detail,
                    fields: id.fields,
                    at: now(),
                });
            }
        });
        let mut found = switches.into_inner().unwrap_or_else(|e| e.into_inner());
        found.sort();
        found
    }

    fn switches(&self, limits: &SafetyLimits, switches: &[(IpAddr, String)]) {
        for (ip, name) in switches {
            if self.cancelled() {
                return;
            }
            let Some((src, _)) = self.source_for(*ip) else {
                continue;
            };
            let Some(slot) = limits.try_acquire(host_key(*ip)) else {
                continue;
            };
            let target = SocketAddr::new(*ip, 161);
            let mut ask = |request: &[u8]| -> Option<Vec<u8>> {
                if self.cancelled() || !slot.wait(&[Duration::ZERO]) {
                    return None;
                }
                let cancelled = || self.cancelled();
                match self
                    .api
                    .udp_exchange(src, target, request, service::UDP_WAIT, &cancelled)
                {
                    Ok(UdpReply::Data(d)) => Some(d),
                    _ => None,
                }
            };
            let working = self
                .snmp_working
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(ip)
                .cloned();
            let Some(working) = working else {
                continue;
            };
            let session = snmp_access::session(&self.snmp, &working);
            let access = match (&working, &session) {
                (snmp_access::Working::Community { version, index }, _) => {
                    let Some(c) = self.snmp.communities.get(*index) else {
                        continue;
                    };
                    Access::Community {
                        version: *version,
                        community: c.as_bytes(),
                    }
                }
                (_, Some(s)) => Access::V3(s),
                _ => continue,
            };
            let tables = Tables::read(&mut Walker::with(access, &mut ask));
            drop(slot);
            if tables.is_empty() {
                continue;
            }
            let at = now();
            let records = tables.records(&tables.device(name, *ip), at);
            for (host, vlan) in super::snmp_walk::host_vlans(&records) {
                self.emit(ScanEvent::Observed {
                    ip: host,
                    key: crate::model::ObservationKey::Vlan,
                    value: vlan,
                    source: Source::Snmp,
                    at,
                });
            }
            for r in records.iter().filter(|r| r.section == "arp") {
                if let Ok(addr) = r.get("ip").parse::<IpAddr>() {
                    self.foreign(addr, "ARP przełącznika");
                }
            }
            self.emit(ScanEvent::Switch {
                ip: *ip,
                records,
                at,
            });
        }
    }

    fn egress(&self, limits: &SafetyLimits) {
        let Some(source) = self.source4 else {
            return;
        };
        let Some(slot) = limits.try_acquire(Uuid::new_v5(&Uuid::NAMESPACE_OID, b"egress")) else {
            return;
        };
        self.emit(ScanEvent::Stage(Stage::Egress));
        let station = Station {
            source,
            gateway: self.gateway,
            dns: &self.dns,
        };
        let cancelled = || self.cancelled();
        let report = egress::test_with_progress(&*self.api, &slot, &station, &cancelled, |check| {
            self.emit(ScanEvent::EgressCheck(check.to_owned()));
        });
        drop(slot);
        self.emit(ScanEvent::Egress {
            station: IpAddr::V4(source),
            report,
            at: now(),
        });
    }

    fn multicast(&self, limits: &SafetyLimits) -> Vec<IpAddr> {
        let Some(src) = self.source4 else {
            return Vec::new();
        };
        let local = !self.point_to_point
            && self
                .targets
                .iter()
                .any(|ip| matches!(ip, IpAddr::V4(v4) if self.on_link(*v4)));
        if !local {
            return Vec::new();
        }
        let mut seen = BTreeSet::new();
        self.emit(ScanEvent::Stage(Stage::Multicast));
        let groups: [Discovery; 3] = [
            (WSD_GROUP, wsd_probe(), wsd_parse),
            (SSDP_GROUP, ssdp_search(), ssdp_parse),
            (MDNS_GROUP, mdns_query(), mdns_parse),
        ];
        let Some(slot) = limits.try_acquire(Uuid::new_v5(&Uuid::NAMESPACE_OID, b"multicast"))
        else {
            return Vec::new();
        };
        let cancelled = || self.cancelled();
        for ((group, port), payload, parse) in groups {
            if !slot.wait(&[Duration::ZERO]) {
                break;
            }
            let to = SocketAddr::new(IpAddr::from(group), port);
            let replies =
                match self
                    .api
                    .udp_discover(src, to, &payload, MULTICAST_WINDOW, &cancelled)
                {
                    Ok(r) => r,
                    Err(e) => {
                        self.warn(None, Warning::Io(e.to_string()));
                        continue;
                    }
                };
            let mut answered = BTreeSet::new();
            for (from, data) in replies {
                let ip = from.ip();
                if !self.targets.contains(&ip) {
                    self.foreign(
                        ip,
                        match port {
                            5353 => "mDNS",
                            1900 => "SSDP",
                            _ => "WS-Discovery",
                        },
                    );
                    continue;
                }
                if !answered.insert(ip) {
                    continue;
                }
                let Some(found) = parse(&data) else { continue };
                let entry = CATALOG.named(found.probe, port);
                let id = Identified {
                    name: entry.map(|e| e.service.clone()).unwrap_or_default(),
                    detail: found.detail,
                    fields: found.fields,
                    probe: found.probe,
                    attempts: Vec::new(),
                };
                seen.insert(ip);
                self.emit(ScanEvent::Service {
                    target: SocketAddr::new(ip, port),
                    probe: id.probe,
                    proto: "udp",
                    state: PortState::Open,
                    source: source_of(id.probe),
                    name: id.name,
                    detail: id.detail,
                    fields: id.fields,
                    at: now(),
                });
            }
        }
        seen.into_iter().collect()
    }
}

type Discovery = (([u8; 4], u16), Vec<u8>, fn(&[u8]) -> Option<Found>);

const MULTICAST_WINDOW: Duration = Duration::from_secs(2);
const DNS_WAIT: Duration = Duration::from_secs(1);

fn source_of(probe: &str) -> Source {
    match probe {
        "snmp" => Source::Snmp,
        "onvif" => Source::Onvif,
        "ssdp" => Source::Ssdp,
        "mdns" => Source::Mdns,
        "netbios" => Source::Netbios,
        "http" => Source::Http,
        _ => Source::Tcp,
    }
}
