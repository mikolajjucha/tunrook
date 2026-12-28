use crate::{Dashboard, Target, editor};
use gpui::Context;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ffi::{CStr, CString, c_char},
    time::{Duration, Instant},
};
unsafe extern "C" {
    fn wifi_access();
    fn wifi_current(buf: *mut c_char, len: usize) -> i32;
    fn wifi_rule(id: *const c_char, write: *const c_char, buf: *mut c_char, len: usize) -> i32;
}
#[derive(Clone, Serialize, Deserialize)]
struct Rule {
    outside: bool,
    names: Vec<String>,
}
impl Rule {
    fn matches(&self, name: Option<&str>) -> bool {
        name.is_some_and(|s| self.names.iter().any(|v| v == s) != self.outside)
    }
}
#[derive(Default)]
pub struct Wifi {
    rules: HashMap<String, Rule>,
    current: Option<String>,
    polling: bool,
    skip_initial: bool,
    pub unavailable: bool,
}
fn current() -> Option<String> {
    let mut buf = [0; 128];
    unsafe {
        (wifi_current(buf.as_mut_ptr(), buf.len()) != 0)
            .then(|| CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned())
    }
}
impl Wifi {
    pub fn importing(&mut self) {
        // Opening a file should not trigger a connection on the first SSID read.
        self.skip_initial = self.current.is_none();
    }
    fn observe(&mut self, ssid: Option<String>) -> bool {
        let changed = self.current != ssid;
        self.unavailable = ssid.is_none();
        self.current = ssid;
        changed && !std::mem::take(&mut self.skip_initial)
    }

    pub fn load(&mut self, t: &Target) {
        let Ok(id) = CString::new(t.id()) else { return };
        let mut buf = [0; 4096];
        if unsafe { wifi_rule(id.as_ptr(), std::ptr::null(), buf.as_mut_ptr(), buf.len()) } != 0
            && let Ok(rule) =
                serde_json::from_slice(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes())
        {
            self.rules.insert(t.id(), rule);
        }
    }
    fn save(&mut self, t: &Target, r: Option<Rule>) {
        let Ok(id) = CString::new(t.id()) else { return };
        let json = r
            .as_ref()
            .map(|r| serde_json::to_string(r).unwrap())
            .unwrap_or_default();
        let data = CString::new(json).unwrap();
        unsafe {
            wifi_rule(id.as_ptr(), data.as_ptr(), std::ptr::null_mut(), 0);
        }
        if let Some(rule) = r {
            self.rules.insert(t.id(), rule);
        } else {
            self.rules.remove(&t.id());
        }
        if self.rules.is_empty() {
            self.unavailable = false;
            self.current = None;
        }
    }
    pub fn migrate(&mut self, old: &Target, new: Option<&Target>) {
        if let Some(rule) = self.rules.get(&old.id()).cloned() {
            self.save(old, None);
            if let Some(t) = new {
                self.save(t, Some(rule));
            }
        }
    }
    pub fn pending(&self, t: &Target) -> bool {
        self.has(t) && self.polling
    }
    pub fn has(&self, t: &Target) -> bool {
        self.rules.contains_key(&t.id())
    }
    pub fn permits(&self, t: &Target) -> bool {
        self.rules
            .get(&t.id())
            .is_none_or(|r| r.matches(self.current.as_deref()))
    }
    pub fn choose(&self, targets: Vec<Target>) -> Option<Target> {
        let mut candidates = targets
            .into_iter()
            .filter_map(|t| {
                let r = self.rules.get(&t.id())?;
                r.matches(self.current.as_deref()).then_some((r.outside, t))
            })
            .collect::<Vec<_>>();
        candidates.sort_by_key(|v| v.0);
        if candidates.len() > 1 && candidates[0].0 == candidates[1].0 {
            return None;
        }
        candidates.into_iter().next().map(|(_, t)| t)
    }
}
impl Dashboard {
    pub fn wifi_editor(&mut self, t: Target, cx: &mut Context<Self>) {
        let rule = self.wifi.rules.get(&t.id());
        let index = rule.map_or(0, |r| if r.outside { 2 } else { 1 });
        let names = rule.map(|r| r.names.join(", ")).unwrap_or_default();
        self.editing = true;
        let data = serde_json::json!({
            "title":"Wi-Fi automation","action":"Save rule",
            "info":"Starts a disconnected VPN only. Outside trusted Wi-Fi skips listed names. Location access lets macOS share Wi-Fi names with Tunrook. Names stay on this Mac.",
            "controls":[
                ["choice","when","Connect",["Off","On listed Wi-Fi","Outside trusted Wi-Fi"],index],
                ["text","names","Wi-Fi names · comma-separated","Home, Office",names]
            ]
        });
        cx.spawn(async move |this, cx| {
            let result = editor::panel(data, cx, |fields| {
                let mode = fields.get("when").map(String::as_str).unwrap_or("0");
                if mode == "0" {
                    return Ok(None);
                }
                let names: Vec<_> = fields
                    .get("names")
                    .ok_or("Enter a Wi-Fi name.")?
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .collect();
                if names.len() > 12 || names.iter().any(|s| s.is_empty() || s.len() > 32) {
                    return Err("Use up to 12 Wi-Fi names of 1–32 bytes each.".into());
                }
                Ok(Some(Rule {
                    outside: mode == "2",
                    names,
                }))
            })
            .await;
            let _ = this.update(cx, |v, cx| {
                v.editing = false;
                if let Some(rule) = result {
                    if rule.is_some() {
                        unsafe { wifi_access() };
                    }
                    v.wifi.save(&t, rule);
                    v.wifi.current = None;
                    v.wifi.skip_initial = false;
                    v.error = None;
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub fn wifi_tick(&mut self, cx: &mut Context<Self>) {
        if self.wifi.rules.is_empty() || self.wifi.polling || self.editing {
            return;
        }
        self.wifi.polling = true;
        cx.spawn(async move |this, cx| {
            let ssid = cx.background_executor().spawn(async { current() }).await;
            let _ = this.update(cx, |v, cx| {
                v.wifi.polling = false;
                if v.editing || v.wifi.rules.is_empty() {
                    return;
                }
                let changed = v.wifi.current != ssid || v.wifi.unavailable != ssid.is_none();
                if v.wifi.observe(ssid)
                    && !v.recovery.waiting()
                    && v.session.is_none()
                    && v.setup == crate::Setup::Connections
                    && let Some(target) = v.wifi.choose(v.targets())
                {
                    v.desktop
                        .schedule_wifi(target, Instant::now() + Duration::from_secs(3));
                }
                if changed {
                    cx.notify();
                }
            });
        })
        .detach();
    }
}
#[cfg(test)]
mod tests {
    use super::{Rule, Target, Wifi};
    use crate::Kind;
    #[test]
    fn file_launch_skips_initial_network() {
        let mut w = Wifi::default();
        w.importing();
        assert!(!w.observe(None));
        assert!(!w.observe(Some("Home".into())));
        assert!(!w.observe(Some("Home".into())));
        assert!(w.observe(Some("Office".into())));
    }
    #[test]
    fn unknown_and_ambiguous_networks_never_start() {
        let mut w = Wifi::default();
        let a = Target::Imported(Kind::WireGuard, "a".into());
        let b = Target::Imported(Kind::OpenVpn, "b".into());
        let profiles = vec![a.clone(), b.clone()];
        w.rules.insert(
            a.id(),
            Rule {
                outside: true,
                names: vec!["Home".into()],
            },
        );
        assert!(w.choose(profiles.clone()).is_none());
        w.current = Some("Home".into());
        assert!(!w.permits(&a));
        w.current = Some("Office".into());
        assert!(w.choose(profiles.clone()) == Some(a.clone()));
        w.rules.insert(
            b.id(),
            Rule {
                outside: false,
                names: vec!["Office".into()],
            },
        );
        assert!(w.choose(profiles.clone()) == Some(b));
        w.rules.get_mut(&a.id()).unwrap().outside = false;
        w.rules.get_mut(&a.id()).unwrap().names = vec!["Office".into()];
        assert!(w.choose(profiles).is_none());
    }
}
