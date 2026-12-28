use crate::{Dashboard, Kind, Target, menu, openvpn};
use gpui::Context;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    ffi::{CStr, CString, c_char, c_void},
    path::PathBuf,
    time::{Duration, Instant},
};

thread_local! {static FILES:RefCell<VecDeque<String>>=const{RefCell::new(VecDeque::new())};}
pub fn enqueue(urls: Vec<String>) {
    FILES.with_borrow_mut(|q| q.extend(urls));
}
fn file(url: &str) -> Result<PathBuf, String> {
    let url = url::Url::parse(url).map_err(|_| "Invalid file URL.")?;
    let path = url.to_file_path().map_err(|_| "Choose a local VPN file.")?;
    if !crate::transfer::matches(&path) {
        Kind::from_path(&path)?;
    }
    Ok(path)
}

#[derive(Clone, Debug, PartialEq)]
pub enum Sample {
    Device(String),
    Address(std::net::IpAddr),
    SecurityAssociation(Option<std::net::IpAddr>, u64, u64),
}
pub fn receive(
    stream: &mut std::os::unix::net::UnixStream,
    report: &std::sync::mpsc::Sender<Sample>,
) -> std::io::Result<()> {
    use std::io::{ErrorKind::InvalidData, Read};
    let mut size = [0];
    stream.read_exact(&mut size)?;
    let mut buffer = [0; 96];
    let bytes = buffer.get_mut(..size[0] as usize).ok_or(InvalidData)?;
    stream.read_exact(bytes)?;
    let value = std::str::from_utf8(bytes).map_err(|_| InvalidData)?;
    let sample = match value
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .as_slice()
    {
        [dev]
            if dev
                .strip_prefix("utun")
                .is_some_and(|s| s.parse::<u32>().is_ok()) =>
        {
            Sample::Device(dev.to_string())
        }
        [ip] => Sample::Address(ip.parse().map_err(|_| InvalidData)?),
        [ip, rx, tx] => Sample::SecurityAssociation(
            if *ip == "-" {
                None
            } else {
                Some(ip.parse().map_err(|_| InvalidData)?)
            },
            rx.parse().map_err(|_| InvalidData)?,
            tx.parse().map_err(|_| InvalidData)?,
        ),
        _ => return Err(InvalidData.into()),
    };
    let _ = report.send(sample);
    Ok(())
}

type Receive = extern "C" fn(*mut c_void, *const c_char, *const c_char, u32, u32);
unsafe extern "C" {
    fn quick_enable(on: i32) -> i32;
    fn physical_network() -> u64;
    fn desktop_install();
    fn desktop_power() -> u32;
    fn desktop_settings() -> u32;
    fn desktop_change(bit: u32, on: i32) -> i32;
    fn desktop_notice(event: i32);
    fn desktop_rank(key: *const c_char, update: i32) -> i32;
    fn tunnel_interfaces(ctx: *mut c_void, cb: Receive) -> i32;
}

impl Target {
    pub fn title(&self) -> String {
        match self {
            Self::OpenConnect(g) => format!("{} · {}", g.display_name(), g.label()),
            Self::Imported(k, n) => format!(
                "{n} · {}",
                match k {
                    Kind::Ipsec => "IPsec",
                    Kind::WireGuard => "WireGuard",
                    Kind::OpenVpn => "OpenVPN",
                }
            ),
        }
    }
    pub fn id(&self) -> String {
        match self {
            Self::Imported(k, n) => format!("{}:{n}", *k as i32),
            Self::OpenConnect(g) => g.login_id(),
        }
    }
}
#[derive(Default)]
pub struct Desktop {
    pub settings: u32,
    ranks: HashMap<String, i32>,
    stats: Option<Stats>,
    pub detail: Option<Detail>,
    traffic: VecDeque<u64>,
    last_bytes: Option<(u64, Instant)>,
    resume: Option<Target>,
    due: Option<Instant>,
    network: Option<u64>,
    network_pending: bool,
    startup: bool,
    last_retry: Option<Instant>,
    sleeping: bool,
    pub history: crate::activity::History,
}
impl Desktop {
    pub fn init(&mut self) {
        unsafe {
            desktop_install();
            if desktop_settings() & 64 != 0 && quick_enable(1) == 0 {
                desktop_change(64, 0);
            }
            self.settings = desktop_settings();
        }
    }
    pub fn rank(&self, target: &Target) -> i32 {
        self.ranks.get(&target.id()).copied().unwrap_or_default()
    }
    pub fn update(&mut self, target: &Target, action: i32) {
        if action == 4 {
            for value in self.ranks.values_mut() {
                *value &= !4;
            }
        }
        if action == 2 {
            for value in self.ranks.values_mut() {
                *value &= !1;
            }
        }
        let id = target.id();
        if let Ok(key) = CString::new(id.as_str()) {
            let rank = unsafe { desktop_rank(key.as_ptr(), action) };
            self.ranks.insert(id, rank);
        }
    }
    pub fn cancel(&mut self) {
        self.network_pending = false;
        self.startup = false;
        self.resume = None;
        self.due = None;
    }
    pub fn sample(&mut self, sample: Sample) {
        if let Some(stats) = self.stats.as_mut() {
            if stats.source.as_ref() != Some(&sample) {
                stats.link = None;
                stats.last = (0, 0);
            }
            stats.source = Some(sample);
        }
    }
    pub fn schedule_wifi(&mut self, t: Target, due: Instant) {
        if self.resume.is_none() || self.startup {
            self.resume = Some(t);
            self.startup = true;
            self.due = Some(due);
        }
    }
    pub fn launch(&mut self, targets: Vec<Target>) {
        if let Some(target) = targets.into_iter().find(|t| self.rank(t) & 4 != 0) {
            self.resume = Some(target);
            self.startup = true;
            self.due = Some(Instant::now() + Duration::from_secs(3));
        }
    }
    pub fn pending_label(&self) -> &'static str {
        if self.startup {
            "Connecting at launch…"
        } else if self.network_pending && self.network == Some(0) {
            "Waiting for network…"
        } else {
            "Reconnecting…"
        }
    }
    fn network_event(&mut self, signature: u64, active: Option<Target>, now: Instant) {
        if signature == u64::MAX {
            return;
        }
        let previous = self.network.replace(signature);
        if previous.is_none()
            || previous == Some(signature)
            || self.settings & 32 == 0
            || self.sleeping
            || self.startup
        {
            return;
        }
        if !self.network_pending
            && self.resume.is_none()
            && self.stats.as_ref().is_some_and(|s| s.confirmed)
            && active.is_some()
        {
            self.resume = active;
            self.network_pending = true;
        }
        if self.network_pending {
            self.due = (signature != 0).then_some(now + Duration::from_secs(3));
        }
    }
    pub fn starting(&mut self) {
        self.cancel();
        self.traffic.clear();
        self.last_bytes = None;
        self.stats = Some(Stats::new(snapshot()));
    }
    pub fn finished(&mut self, target: &Target, error: Option<&std::io::Error>, stopped: bool) {
        let failed = error.is_some();
        let lost = error.is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionAborted);
        let cause = crate::activity::diagnose(
            error.map(ToString::to_string).as_deref(),
            stopped,
            self.resume.is_some(),
        );
        if let Some(stats) = self.stats.as_ref() {
            let bytes = match &stats.source {
                Some(Sample::SecurityAssociation(_, rx, tx)) => Some((*rx, *tx)),
                _ => stats.link.as_ref().map(|_| stats.total),
            };
            self.history.record(
                target,
                cause,
                stats.started.map(|s| s.elapsed().as_secs()),
                bytes,
            );
        }
        // An engine may notice a lost connection before the next physical link sample.
        if failed
            && !stopped
            && self.settings & 32 != 0
            && lost
            && self.resume.is_none()
            && self.stats.as_ref().is_some_and(|s| s.confirmed)
            && self
                .last_retry
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        {
            self.network_pending = true;
            self.resume = Some(target.clone());
            self.due = (self.network != Some(0)).then(|| Instant::now() + Duration::from_secs(3));
        }
        if failed && (!lost || stopped) {
            self.cancel();
        }
        if self.stats.take().is_some_and(|s| s.confirmed) && self.resume.is_none() {
            unsafe { desktop_notice(if failed { 2 } else { 0 }) };
        }
        self.detail = None;
    }
    pub fn observed(&mut self, status: &str, target: Target) {
        if status == "Waiting for one-time code…" {
            self.cancel();
            unsafe { desktop_notice(3) };
        }
        let Some(stats) = self.stats.as_mut() else {
            return;
        };
        let connected = matches!(
            status,
            "Connected" | openvpn::CONNECTED_DNS | openvpn::SPLIT_DNS | "Recent handshake"
        );
        stats.visible = connected || status == "Interface up · no recent handshake";
        if stats.visible {
            stats.started.get_or_insert_with(Instant::now);
        } else {
            self.detail = None;
        }
        if connected && !stats.confirmed {
            stats.confirmed = true;
            self.update(&target, 2);
            unsafe { desktop_notice(1) }
        }
    }
    fn power_event(&mut self, flags: u32, active: Option<Target>, now: Instant) -> bool {
        if self.settings & 2 == 0 {
            return false;
        }
        if flags & 1 != 0
            && self
                .stats
                .as_ref()
                .is_some_and(|s| s.confirmed && s.visible)
        {
            self.resume = active;
            self.due = None;
        }
        // Keep the tunnel up until wake. A cancelled sleep must not disconnect it.
        if flags & 2 != 0 && self.resume.is_some() && self.due.is_none() {
            self.due = Some(now + Duration::from_secs(3));
            return true;
        }
        false
    }
    pub fn interface(&self) -> Option<String> {
        let stats = self.stats.as_ref().filter(|s| s.visible)?;
        Some(match &stats.source {
            Some(Sample::SecurityAssociation(..)) => "Policy-based IPsec".into(),
            _ => stats
                .link
                .clone()
                .unwrap_or_else(|| "Interface not identified".into()),
        })
    }
    pub fn offline(&self) -> bool {
        self.network == Some(0)
    }
    pub fn asleep(&self) -> bool {
        self.sleeping
    }
    pub fn confirmed(&self) -> bool {
        self.stats
            .as_ref()
            .is_some_and(|s| s.confirmed && s.visible)
    }
    fn ready(&self) -> bool {
        self.stats.as_ref().is_some_and(|s| s.visible)
    }
    pub fn refresh(&mut self) {
        self.settings = unsafe { desktop_settings() };
        if let Some(stats) = self.stats.as_mut()
            && stats.visible
            && let Some(start) = stats.started
        {
            let detail = stats.display(start.elapsed().as_secs(), snapshot);
            let available = detail.traffic.is_some();
            self.detail = Some(detail);
            if !available {
                self.traffic.clear();
                self.last_bytes = None;
                return;
            }
            let total = match stats.source {
                Some(Sample::SecurityAssociation(_, rx, tx)) => rx.saturating_add(tx),
                _ if stats.link.is_some() => stats.total.0.saturating_add(stats.total.1),
                _ => return,
            };
            self.record_traffic(total, Instant::now());
        }
    }
    fn record_traffic(&mut self, total: u64, now: Instant) {
        if let Some((previous, at)) = self.last_bytes.replace((total, now)) {
            let delta = now.duration_since(at).as_secs_f64();
            if delta > 5. || total < previous {
                self.traffic.clear();
                return;
            }
            if delta > 0. {
                self.traffic
                    .push_back(((total - previous) as f64 / delta) as u64);
                if self.traffic.len() > 32 {
                    self.traffic.pop_front();
                }
            }
        }
    }
    pub fn sampling_traffic(&self) -> bool {
        self.last_bytes.is_some()
    }
    pub fn chart(&self) -> Option<(String, Vec<u8>)> {
        let last = *self.traffic.back()?;
        let peak = self.traffic.iter().copied().max().unwrap_or(1).max(1);
        let bars = self
            .traffic
            .iter()
            .map(|n| (u128::from(*n) * 20).div_ceil(u128::from(peak)) as u8)
            .collect();
        Some((format!("{} / s", amount(last)), bars))
    }
    pub fn change(&mut self, bit: u32) -> bool {
        if bit == 64 && unsafe { quick_enable((self.settings & 64 == 0).into()) } == 0 {
            return false;
        }
        let ok = unsafe { desktop_change(bit, (self.settings & bit == 0).into()) != 0 };
        self.settings = unsafe { desktop_settings() };
        if (self.network_pending && self.settings & 32 == 0)
            || (!self.startup && !self.network_pending && self.settings & 2 == 0)
        {
            self.cancel();
        }
        ok
    }
}
impl Dashboard {
    pub fn targets(&self) -> Vec<Target> {
        let mut list = Vec::new();
        for (kind, names) in [
            (Kind::WireGuard, &self.wg),
            (Kind::OpenVpn, &self.ovpn),
            (Kind::Ipsec, &self.ipsec),
        ] {
            list.extend(names.iter().map(|n| Target::Imported(kind, n.clone())));
        }
        list.extend(self.gateways.iter().cloned().map(Target::OpenConnect));
        list.sort_by_key(|t| std::cmp::Reverse(self.desktop.rank(t) & 3));
        list
    }
    pub fn desktop_tick(&mut self, tick: u32, cx: &mut Context<Self>) {
        let power = unsafe { desktop_power() };
        if (tick % 4 == 1 || power & 2 != 0) && (!self.desktop.sleeping || power & 2 != 0) {
            self.wifi_tick(cx);
        }
        if power & 1 != 0 {
            self.desktop.sleeping = true;
        }
        if power & 2 != 0 {
            self.desktop.sleeping = false;
        }
        if power != 0 && !self.desktop.network_pending && !self.desktop.startup {
            let active = self
                .session
                .as_ref()
                .filter(|s| !matches!(s.status, "Stopping…" | "Waiting for one-time code…"))
                .map(|s| s.gateway.clone());
            if self.desktop.power_event(power, active, Instant::now())
                && let Some(session) = self.session.as_mut()
            {
                menu::cancel_prompt();
                if let Err(e) = session.stop() {
                    self.desktop.cancel();
                    self.error = Some(e.to_string());
                }
                cx.notify();
            }
        }
        if (self.desktop.settings & 32 != 0 || self.recovery.waiting())
            && !self.desktop.sleeping
            && (tick.is_multiple_of(4) || power != 0)
        {
            let active = self
                .session
                .as_ref()
                .filter(|s| !matches!(s.status, "Stopping…" | "Waiting for one-time code…"))
                .map(|s| s.gateway.clone());
            self.desktop
                .network_event(unsafe { physical_network() }, active, Instant::now());
        }
        if self.desktop.network_pending
            && !self.desktop.sleeping
            && self.desktop.due.is_some_and(|d| Instant::now() >= d)
            && let Some(s) = self.session.as_mut()
            && s.status != "Stopping…"
        {
            menu::cancel_prompt();
            if let Err(e) = s.stop() {
                self.desktop.cancel();
                self.error = Some(e.to_string());
            }
            cx.notify();
        }
        if tick.is_multiple_of(4) && (self.show_system || self.desktop.ready()) {
            self.desktop.refresh();
            cx.notify();
        }
        if !self.editing && self.session.is_none() {
            if self.desktop.startup && FILES.with_borrow(|q| !q.is_empty()) {
                self.desktop.cancel();
            }
            if !self.desktop.sleeping
                && self.desktop.due.is_some_and(|d| Instant::now() >= d)
                && !self
                    .desktop
                    .resume
                    .as_ref()
                    .is_some_and(|t| self.wifi.pending(t))
                && let Some(target) = self.desktop.resume.take()
            {
                if self.desktop.network_pending {
                    self.desktop.last_retry = Some(Instant::now());
                }
                self.desktop.history.event(if self.desktop.startup {
                    "Auto-connect at launch"
                } else {
                    "Reconnecting"
                });
                self.desktop.cancel();
                cx.notify();
                if self.targets().contains(&target)
                    && self.wifi.permits(&target)
                    && (!self.wifi.has(&target)
                        || self.wifi.choose(self.targets()).as_ref() == Some(&target))
                {
                    self.toggle(target, cx);
                }
            } else if let Some(url) = FILES.with_borrow_mut(|q| q.pop_front()) {
                menu::show();
                match file(&url) {
                    Ok(path) => self.import(Some(path), cx),
                    Err(e) => {
                        self.error = Some(e);
                        cx.notify();
                    }
                }
            }
        }
    }
    pub fn waiting(&self) -> bool {
        (self.recovery.waiting() || self.desktop.network_pending || self.desktop.due.is_some())
            && self.session.is_none()
    }
}

#[derive(Default, Clone)]
struct Network {
    ip: String,
    rx: u32,
    tx: u32,
}
type Interfaces = HashMap<String, Network>;
fn snapshot() -> Option<Interfaces> {
    extern "C" fn collect(
        ctx: *mut c_void,
        name: *const c_char,
        ip: *const c_char,
        rx: u32,
        tx: u32,
    ) {
        let (map, name, ip) = unsafe {
            (
                &mut *ctx.cast::<Interfaces>(),
                CStr::from_ptr(name).to_string_lossy(),
                CStr::from_ptr(ip).to_string_lossy(),
            )
        };
        let row = map.entry(name.into_owned()).or_default();
        if ip.is_empty() {
            row.rx = rx;
            row.tx = tx;
        } else if row.ip.is_empty() || ip.contains('.') {
            row.ip = ip.into_owned();
        }
    }
    let mut result = Interfaces::new();
    (unsafe { tunnel_interfaces(std::ptr::from_mut(&mut result).cast(), collect) } != 0)
        .then_some(result)
}
struct Stats {
    source: Option<Sample>,
    before: Option<Interfaces>,
    started: Option<Instant>,
    confirmed: bool,
    visible: bool,
    link: Option<String>,
    last: (u32, u32),
    total: (u64, u64),
}
pub fn amount(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if v < 1000. || unit == "GB" {
            return if unit == "B" {
                format!("{n} B")
            } else {
                format!("{v:.1} {unit}")
            };
        }
        v /= 1000.;
    }
    unreachable!()
}
impl Stats {
    fn new(before: Option<Interfaces>) -> Self {
        Self {
            before,
            source: None,
            started: None,
            confirmed: false,
            visible: false,
            link: None,
            last: (0, 0),
            total: (0, 0),
        }
    }
    fn display(&mut self, seconds: u64, current: impl FnOnce() -> Option<Interfaces>) -> Detail {
        let clock = format!(
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        );
        if let Some(Sample::SecurityAssociation(ip, rx, tx)) = &self.source {
            return summary(
                clock,
                ip.map_or_else(String::new, |v| v.to_string()),
                *rx,
                *tx,
            );
        }
        let (Some(before), Some(current)) = (&self.before, current()) else {
            return Detail {
                clock,
                ..Default::default()
            };
        };
        let mut candidates = current.iter().filter(|(name, row)| {
            if before.contains_key(*name) {
                return false;
            }
            match &self.source {
                Some(Sample::Device(device)) => device == *name,
                Some(Sample::Address(ip)) => row.ip == ip.to_string(),
                _ => false,
            }
        });
        let Some((name, row)) = candidates.next() else {
            return Detail {
                clock,
                ..Default::default()
            };
        };
        if candidates.next().is_some() {
            return Detail {
                clock,
                ..Default::default()
            };
        }
        if self.link.as_ref() != Some(name) {
            self.link = Some(name.clone());
            self.last = (0, 0);
        }
        self.total.0 += row.rx.wrapping_sub(self.last.0) as u64;
        self.total.1 += row.tx.wrapping_sub(self.last.1) as u64;
        self.last = (row.rx, row.tx);
        summary(clock, row.ip.clone(), self.total.0, self.total.1)
    }
}
#[derive(Default)]
pub struct Detail {
    pub clock: String,
    pub address: String,
    pub traffic: Option<(String, String)>,
}
impl std::fmt::Display for Detail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.clock)?;
        if !self.address.is_empty() {
            write!(f, " · {}", self.address)?;
        }
        if let Some((rx, tx)) = &self.traffic {
            write!(f, "   ↓ {rx}   ↑ {tx}")?;
        }
        Ok(())
    }
}
fn summary(clock: String, address: String, rx: u64, tx: u64) -> Detail {
    Detail {
        clock,
        address,
        traffic: Some((amount(rx), amount(tx))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_uses_elapsed_time_and_clears_after_sleep() {
        let mut d = Desktop::default();
        let now = Instant::now();
        d.record_traffic(100, now);
        d.record_traffic(300, now + Duration::from_secs(2));
        assert_eq!(d.chart(), Some(("100 B / s".into(), vec![20])));
        d.record_traffic(400, now + Duration::from_secs(30));
        assert!(d.chart().is_none());
    }
    #[test]
    fn traffic_distinguishes_idle_from_a_small_sample_and_resets() {
        let mut d = Desktop::default();
        let now = Instant::now();
        d.record_traffic(100, now);
        assert!(d.chart().is_none());
        for i in 1..=34 {
            d.record_traffic(100, now + Duration::from_secs(i));
        }
        assert_eq!(d.chart(), Some(("0 B / s".into(), vec![0; 32])));
        d.record_traffic(101, now + Duration::from_secs(35));
        d.record_traffic(1101, now + Duration::from_secs(36));
        assert_eq!(&d.chart().unwrap().1[30..], &[1, 20]);
        d.record_traffic(0, now + Duration::from_secs(37));
        assert!(d.chart().is_none());
    }
    #[test]
    fn wake_only_once_for_confirmed_session() {
        let mut d = Desktop::default();
        let now = Instant::now();
        let profile = Some(Target::Imported(Kind::WireGuard, "test".into()));
        let mut stats = Stats::new(None);
        stats.visible = true;
        d.stats = Some(stats);
        assert!(!d.power_event(3, profile.clone(), now));
        d.settings = 2;
        assert!(!d.power_event(3, profile.clone(), now));
        d.stats.as_mut().unwrap().confirmed = true;
        assert!(!d.power_event(1, profile.clone(), now));
        d.cancel();
        assert!(!d.power_event(2, profile.clone(), now));
        assert!(d.power_event(3, profile.clone(), now));
        assert!(d.resume == profile);
        assert_eq!(d.due, Some(now + Duration::from_secs(3)));
        assert!(!d.power_event(2, profile, now));
    }
    #[test]
    fn read_typed_samples_and_reject_invalid_frames() {
        use std::{io::Write, os::unix::net::UnixStream, sync::mpsc};
        let (mut client, mut helper) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel();
        helper
            .write_all(b"\x06utun42\x0810.1.2.3\x07- 11 22\xff")
            .unwrap();
        for _ in 0..3 {
            receive(&mut client, &tx).unwrap();
        }
        assert_eq!(rx.recv().unwrap(), Sample::Device("utun42".into()));
        assert_eq!(
            rx.recv().unwrap(),
            Sample::Address("10.1.2.3".parse().unwrap())
        );
        assert_eq!(
            rx.recv().unwrap(),
            Sample::SecurityAssociation(None, 11, 22)
        );
        assert!(receive(&mut client, &tx).is_err());
    }
    #[test]
    fn startup_only_for_selected_profile() {
        let mut d = Desktop::default();
        let target = Target::Imported(Kind::OpenVpn, "Office".into());
        d.launch(vec![target.clone()]);
        assert!(d.resume.is_none());
        d.ranks.insert(target.id(), 4);
        d.launch(vec![target.clone()]);
        assert!(d.startup && d.resume == Some(target));
        d.cancel();
        assert!(d.due.is_none() && d.resume.is_none());
    }
    #[test]
    fn mfa_interrupts_pending_network_restart() {
        let mut d = Desktop {
            network_pending: true,
            resume: Some(Target::Imported(Kind::OpenVpn, "test".into())),
            due: Some(Instant::now()),
            ..Default::default()
        };
        d.observed("Waiting for one-time code…", d.resume.clone().unwrap());
        assert!(!d.network_pending && d.resume.is_none() && d.due.is_none());
    }
    #[test]
    fn reconnect_waits_for_network_and_respects_stop() {
        let mut d = Desktop {
            settings: 32,
            ..Default::default()
        };
        let now = Instant::now();
        let target = Target::Imported(Kind::OpenVpn, "Office".into());
        let mut stats = Stats::new(None);
        stats.confirmed = true;
        d.stats = Some(stats);
        d.network_event(10, Some(target.clone()), now);
        assert!(d.resume.is_none());
        d.network_event(0, Some(target.clone()), now);
        assert!(d.network_pending && d.due.is_none());
        d.network_event(20, Some(target.clone()), now);
        assert_eq!(d.due, Some(now + Duration::from_secs(3)));
        d.cancel();
        d.network_event(20, None, now);
        assert!(d.resume.is_none());
        d.finished(
            &target,
            Some(&std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "The VPN tunnel ended.",
            )),
            false,
        );
        assert!(d.network_pending);
        d.cancel();
        d.finished(
            &target,
            Some(&std::io::Error::other("Authentication failed.")),
            false,
        );
        assert!(d.resume.is_none());
    }
    #[test]
    fn local_documents_only() {
        assert_eq!(
            file("file:///tmp/Office%20VPN.ovpn").unwrap(),
            PathBuf::from("/tmp/Office VPN.ovpn")
        );
        assert!(file("file:///tmp/test.conf").is_ok());
        assert!(file("https://example.org/a.conf").is_err());
        assert!(file("file:///tmp/test.txt").is_err());
    }
    #[test]
    fn policy_counters_do_not_scan_interfaces() {
        let mut stats = Stats::new(None);
        stats.source = Some(Sample::SecurityAssociation(None, 1200, 3400));
        let detail = stats.display(8, || panic!("unexpected interface scan"));
        assert_eq!(detail.traffic, Some(("1.2 KB".into(), "3.4 KB".into())));
    }
    #[test]
    fn count_only_a_unique_new_tunnel() {
        let mut map = Interfaces::from([("utun0".into(), Network::default())]);
        let mut stats = Stats::new(Some(map.clone()));
        let mut ambiguous = Stats::new(Some(map.clone()));
        stats.source = Some(Sample::Device("utun2".into()));
        ambiguous.source = Some(Sample::Address("10.1.1.3".parse().unwrap()));
        map.insert(
            "utun2".into(),
            Network {
                rx: u32::MAX,
                tx: 1200,
                ip: "10.1.1.3".into(),
            },
        );
        let detail = stats.display(3661, || Some(map.clone()));
        assert_eq!(detail.traffic.as_ref().unwrap().1, "1.2 KB");
        let line = detail.to_string();
        assert!(line.contains("01:01:01 · 10.1.1.3") && line.contains("1.2 KB"));
        map.get_mut("utun2").unwrap().rx = 4;
        map.insert(
            "utun3".into(),
            Network {
                ip: "10.1.1.3".into(),
                ..Default::default()
            },
        );
        stats.display(3662, || Some(map.clone()));
        assert_eq!(stats.total.0, u32::MAX as u64 + 5);
        assert_eq!(ambiguous.display(2, || Some(map)).to_string(), "00:00:02");
    }
}
