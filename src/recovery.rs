use crate::{Dashboard, Target, editor};
use gpui::Context;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char},
    time::{Duration, Instant, SystemTime},
};

unsafe extern "C" {
    fn desktop_notice(event: i32);
    fn recovery_key(id: *const c_char, buf: *mut c_char, len: usize);
    fn recovery_rule(id: *const c_char, write: *const c_char, buf: *mut c_char, len: usize) -> i32;
}
fn key(t: &Target) -> String {
    let id = CString::new(t.id()).unwrap_or_default();
    let mut buf = [0; 64];
    unsafe {
        recovery_key(id.as_ptr(), buf.as_mut_ptr(), buf.len());
        CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
    }
}
#[derive(Default, Clone, Serialize, Deserialize)]
struct Policy {
    retry: bool,
    service: Option<(String, u16)>,
    backup: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Reason {
    Pause,
    Reconnect,
    Retry,
    Backup,
}
struct Pending {
    target: Target,
    due: SystemTime,
    reason: Reason,
}
#[derive(Default)]
pub struct Recovery {
    rules: HashMap<String, Policy>,
    pending: Option<Pending>,
    attempt: usize,
    backup_used: bool,
    since: Option<Instant>,
    generation: u64,
    next: Option<Instant>,
    probing: bool,
    failures: u8,
    pub health: Option<&'static str>,
}
impl Recovery {
    pub fn load(&mut self, t: &Target) {
        let id = CString::new(t.id()).unwrap_or_default();
        let mut buf = [0; 4096];
        if unsafe { recovery_rule(id.as_ptr(), std::ptr::null(), buf.as_mut_ptr(), buf.len()) } != 0
            && let Ok(rule) =
                serde_json::from_slice(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes())
        {
            self.rules.insert(t.id(), rule);
        }
    }
    fn save(&mut self, id: String, p: Policy) {
        let Ok(raw) = CString::new(id.as_str()) else {
            return;
        };
        let data = if p.retry || p.service.is_some() || p.backup.is_some() {
            let json = serde_json::to_string(&p).unwrap();
            self.rules.insert(id, p);
            json
        } else {
            self.rules.remove(&id);
            String::new()
        };
        unsafe {
            recovery_rule(
                raw.as_ptr(),
                CString::new(data).unwrap().as_ptr(),
                std::ptr::null_mut(),
                0,
            );
        }
    }
    pub fn migrate(&mut self, old: &Target, new: Option<&Target>) {
        let old_key = key(old);
        if let Some(rule) = self.rules.get(&old.id()).cloned() {
            self.save(old.id(), Policy::default());
            if let Some(t) = new {
                self.save(t.id(), rule);
            }
        }
        for (id, mut p) in self.rules.clone() {
            if p.backup.as_ref() == Some(&old_key) {
                p.backup = new.map(key);
                self.save(id, p);
            }
        }
    }
    pub fn has(&self, t: &Target) -> bool {
        self.rules.contains_key(&t.id())
    }
    pub fn waiting(&self) -> bool {
        self.pending.is_some()
    }
    pub fn label(&self) -> Option<String> {
        let p = self.pending.as_ref()?;
        let left = p
            .due
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            .as_secs();
        let title = match p.reason {
            Reason::Pause => "Paused",
            Reason::Retry => "Retry",
            Reason::Backup => "Backup VPN",
            Reason::Reconnect => "Reconnecting",
        };
        Some(format!("{title} · {:02}:{:02}", left / 60, left % 60))
    }
    fn checked(&mut self, ok: bool) -> bool {
        self.next = Some(Instant::now() + Duration::from_secs(30));
        self.failures = if ok {
            0
        } else {
            self.failures.saturating_add(1)
        };
        self.health = Some(if ok {
            "Service reachable"
        } else {
            "Service unreachable"
        });
        self.failures == 3
    }
    fn end_probe(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.since = None;
        self.next = None;
        self.health = None;
        self.probing = false;
        self.failures = 0;
    }
    pub fn cancel(&mut self) {
        self.end_probe();
        self.pending = None;
        self.attempt = 0;
        self.backup_used = false;
    }
    fn queue(&mut self, t: Target, seconds: u64, reason: Reason) {
        self.pending = Some(Pending {
            target: t,
            due: SystemTime::now() + Duration::from_secs(seconds),
            reason,
        });
    }
    fn retry(&mut self, t: &Target) -> bool {
        if self
            .since
            .is_some_and(|s| s.elapsed() >= Duration::from_secs(120))
        {
            self.attempt = 0;
        }
        if self.since.is_none() && self.attempt == 0 {
            return false;
        }
        if let Some(&delay) = [3, 10, 30].get(self.attempt) {
            self.attempt += 1;
            self.queue(t.clone(), delay, Reason::Retry);
            return true;
        }
        false
    }
    fn backup(&self, t: &Target, targets: Vec<Target>) -> Option<Target> {
        if self.backup_used {
            return None;
        }
        let id = self.rules.get(&t.id())?.backup.as_ref()?;
        targets
            .into_iter()
            .find(|other| other != t && &key(other) == id)
    }
}
impl Dashboard {
    pub fn recovery_editor(&mut self, t: Target, cx: &mut Context<Self>) {
        let p = self
            .recovery
            .rules
            .get(&t.id())
            .cloned()
            .unwrap_or_default();
        let mut labels = vec!["None".to_string()];
        let mut ids = vec![None];
        for other in self.targets().into_iter().filter(|o| o != &t) {
            let label = match &other {
                Target::OpenConnect(g) if !g.name.is_empty() => {
                    format!("{} · {}", g.name, g.address)
                }
                _ => other.title(),
            };
            labels.push(format!("{}. {label}", labels.len()));
            ids.push(Some(key(&other)));
        }
        let index = ids.iter().position(|v| v == &p.backup).unwrap_or(0);
        let (host, port) = p.service.unwrap_or(("".into(), 443));
        let form = serde_json::json!({"title":"Connection recovery","action":"Save",
            "info":"Optional TCP check every 30s using system routes. A backup replaces the tunnel after 3 missed checks or exhausted retries. Leave host blank to skip checks.",
            "controls":[["choice","retry","Smart reconnect",["Off","Retry after 3, 10 and 30s"],usize::from(p.retry)],
            ["text","host","Service to check","intranet.example.com",host],["text","port","TCP port","443",port.to_string()],
            ["choice","backup","Backup VPN",labels,index]]});
        self.editing = true;
        cx.spawn(async move |this, cx| {
            let result = editor::panel(form, cx, move |f| {
                let host = f["host"].trim();
                let service = if host.is_empty() {
                    None
                } else {
                    Some(crate::inspect::endpoint(host, &f["port"])?)
                };
                let retry = f["retry"] == "1";
                let backup = ids
                    .get(f["backup"].parse::<usize>().unwrap_or(0))
                    .cloned()
                    .flatten();
                if backup.is_some() && !retry && service.is_none() {
                    return Err("Enable retries or enter a service to check.".into());
                }
                Ok(Policy {
                    service,
                    retry,
                    backup,
                })
            })
            .await;
            let _ = this.update(cx, |v, cx| {
                v.editing = false;
                if let Some(p) = result {
                    v.recovery.save(t.id(), p);
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub fn cancel_pending(&mut self) {
        if self.waiting() {
            self.desktop.history.event("Automatic connection cancelled");
        }
        self.desktop.cancel();
        self.recovery.cancel();
    }
    pub fn pause_for(&mut self, minutes: u64, cx: &mut Context<Self>) {
        if self.editing || !self.desktop.confirmed() {
            return;
        }
        let Some(s) = self.session.as_mut().filter(|s| s.status != "Stopping…") else {
            return;
        };
        self.recovery.cancel();
        self.desktop.cancel();
        if let Err(e) = s.stop() {
            self.error = Some(e.to_string());
        } else {
            self.recovery.queue(
                s.gateway.clone(),
                minutes * 60,
                if minutes == 0 {
                    Reason::Reconnect
                } else {
                    Reason::Pause
                },
            );
            self.desktop.history.event(match minutes {
                0 => "Reconnect requested",
                5 => "Paused for 5 minutes",
                15 => "Paused for 15 minutes",
                _ => "Paused for 60 minutes",
            });
        }
        cx.notify();
    }
    pub fn recovery_label(&self) -> Option<String> {
        if self.desktop.offline()
            && self
                .recovery
                .pending
                .as_ref()
                .is_some_and(|p| p.reason != Reason::Reconnect && SystemTime::now() >= p.due)
        {
            return Some("Waiting for network…".to_string());
        }
        self.recovery.label()
    }
    pub fn resume_now(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = self.recovery.pending.as_mut() {
            p.due = SystemTime::now();
            cx.notify();
        }
    }
    pub fn recovery_finished(&mut self, t: &Target, error: Option<&std::io::Error>, stopped: bool) {
        if stopped && error.is_none() {
            self.recovery.end_probe();
            return;
        }
        let lost = error.is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionAborted);
        if !stopped
            && lost
            && self.recovery.rules.get(&t.id()).is_some_and(|p| p.retry)
            && (self.recovery.since.is_some() || self.recovery.attempt > 0)
        {
            self.desktop.cancel();
            if self.recovery.retry(t) {
                self.desktop.history.event(match self.recovery.attempt {
                    1 => "Retry in 3 seconds",
                    2 => "Retry in 10 seconds",
                    _ => "Retry in 30 seconds",
                });
                unsafe { desktop_notice(4) };
            } else if let Some(backup) = self.recovery.backup(t, self.targets()) {
                self.recovery.queue(backup, 3, Reason::Backup);
                self.desktop.history.event("Backup VPN scheduled");
            } else {
                self.recovery.cancel();
                self.desktop.history.event("Retry limit reached");
            }
        } else {
            self.recovery.cancel();
        }
        self.recovery.end_probe();
    }
    pub fn recovery_tick(&mut self, cx: &mut Context<Self>) {
        if self.editing || self.desktop.asleep() {
            return;
        }
        if let Some(p) = &self.recovery.pending {
            if self.session.is_none()
                && SystemTime::now() >= p.due
                && !self.wifi.pending(&p.target)
                && (!self.desktop.offline() || p.reason == Reason::Reconnect)
            {
                let p = self.recovery.pending.take().unwrap();
                if !self.targets().contains(&p.target)
                    || !self.wifi.permits(&p.target)
                    || (self.wifi.has(&p.target)
                        && self.wifi.choose(self.targets()).as_ref() != Some(&p.target))
                {
                    self.desktop
                        .history
                        .event("Resume skipped by network or profile policy");
                    self.recovery.cancel();
                    cx.notify();
                    return;
                }
                if p.reason == Reason::Backup {
                    self.recovery.backup_used = true;
                    self.recovery.attempt = 0;
                    self.desktop.history.event("Switching to backup VPN");
                    unsafe { desktop_notice(6) };
                }
                self.start_tunnel(p.target, cx);
            }
            return;
        }
        let Some(t) = self
            .session
            .as_ref()
            .filter(|s| s.status != "Stopping…" && self.desktop.confirmed())
            .map(|s| s.gateway.clone())
        else {
            return;
        };
        self.recovery.since.get_or_insert_with(Instant::now);
        let Some((host, port)) = self
            .recovery
            .rules
            .get(&t.id())
            .and_then(|p| p.service.clone())
        else {
            return;
        };
        if self.recovery.probing || self.recovery.next.is_some_and(|at| at > Instant::now()) {
            return;
        }
        let generation = self.recovery.generation;
        self.recovery.probing = true;
        self.recovery.health.get_or_insert("Checking service…");
        cx.spawn(async move |this, cx| {
            let ok = cx
                .background_executor()
                .spawn(async move { crate::inspect::reachable(&host, port) == Some(true) })
                .await;
            let _ = this.update(cx, |v, cx| {
                if v.recovery.generation != generation {
                    return;
                }
                v.recovery.probing = false;
                if v.desktop.asleep()
                    || !v.desktop.confirmed()
                    || !v
                        .session
                        .as_ref()
                        .is_some_and(|s| s.gateway == t && s.status != "Stopping…")
                {
                    return;
                }
                let prev = v.recovery.failures;
                let down = v.recovery.checked(ok);
                if ok && prev != 0 {
                    v.desktop.history.event("Service reachable again");
                }
                if !ok && prev == 0 {
                    v.desktop.history.event("Service check failed");
                }
                if down {
                    v.desktop
                        .history
                        .event("Service unreachable after three checks");
                    unsafe { desktop_notice(5) };
                    if let Some(backup) = v.recovery.backup(&t, v.targets())
                        && v.wifi.permits(&backup)
                        && (!v.wifi.has(&backup)
                            || v.wifi.choose(v.targets()).as_ref() == Some(&backup))
                        && let Some(s) = v.session.as_mut()
                        && s.stop().is_ok()
                    {
                        v.desktop.cancel();
                        v.recovery.queue(backup, 3, Reason::Backup);
                        v.desktop.history.event("Backup VPN scheduled");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    fn target() -> Target {
        Target::Imported(Kind::OpenVpn, "Example".into())
    }
    fn view() -> Dashboard {
        let mut v = Dashboard::default();
        v.recovery.rules.insert(
            target().id(),
            Policy {
                retry: true,
                ..Default::default()
            },
        );
        v
    }
    #[test]
    fn bounded_retries_only_after_a_confirmed_connection() {
        let mut v = view();
        let loss = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        v.recovery_finished(&target(), Some(&loss), false);
        assert!(!v.waiting());
        v.recovery.since = Some(Instant::now());
        for delay in [3, 10, 30] {
            let now = SystemTime::now();
            v.recovery_finished(&target(), Some(&loss), false);
            let plan = v.recovery.pending.take().unwrap();
            assert_eq!(plan.reason, Reason::Retry);
            assert_eq!(plan.due.duration_since(now).unwrap().as_secs(), delay);
        }
        v.recovery_finished(&target(), Some(&loss), false);
        assert!(!v.waiting());
    }
    #[test]
    fn no_retries_after_authentication_failure_stop_or_cancellation() {
        for err in [
            Some(std::io::Error::other("Login rejected")),
            Some(std::io::Error::other("DNS error")),
            None,
        ] {
            let mut v = view();
            v.recovery.since = Some(Instant::now());
            v.recovery_finished(&target(), err.as_ref(), false);
            assert!(!v.waiting());
        }
        let mut v = view();
        v.recovery.queue(target(), 300, Reason::Pause);
        v.recovery_finished(&target(), None, true);
        assert!(v.waiting());
        v.cancel_pending();
        assert!(!v.waiting());
        v.recovery_finished(
            &target(),
            Some(&std::io::ErrorKind::ConnectionAborted.into()),
            true,
        );
        assert!(!v.waiting());
    }
    #[test]
    fn only_three_consecutive_failures_trigger_a_switch() {
        let mut r = Recovery::default();
        let levels = [false, false, true, false, false, false, false].map(|ok| r.checked(ok));
        assert_eq!(levels, [false, false, false, false, false, true, false]);
        let generation = r.generation;
        r.cancel();
        assert_ne!(r.generation, generation);
        assert!(r.health.is_none() && !r.probing);
    }
    #[test]
    fn fallback_is_explicit_and_never_chains() {
        let mut v = view();
        let other = Target::Imported(Kind::WireGuard, "Example".into());
        v.wg.push("Example".into());
        v.recovery.rules.get_mut(&target().id()).unwrap().backup = Some(key(&other));
        v.recovery.attempt = 3;
        v.recovery_finished(
            &target(),
            Some(&std::io::ErrorKind::ConnectionAborted.into()),
            false,
        );
        let plan = v.recovery.pending.take().unwrap();
        assert!(plan.target == other && plan.reason == Reason::Backup);
        v.recovery.backup_used = true;
        assert!(v.recovery.backup(&target(), v.targets()).is_none());
    }
    #[test]
    fn stable_session_resets_attempt_budget() {
        let mut v = view();
        v.recovery.attempt = 3;
        v.recovery.since = Some(Instant::now() - Duration::from_secs(121));
        assert!(v.recovery.retry(&target()));
        assert_eq!(v.recovery.attempt, 1);
    }
}
