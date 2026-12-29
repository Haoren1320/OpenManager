//! Who may use the network: the JSON of the app, checked and put in order.
//!
//! What must never be cut (root, OpenManager itself, the system's DNS and addresses) is taken out
//! here, before any rule exists.

use crate::json::Value;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The apps start here (AID_APP_START). Below are the parts of the system.
pub const FIRST_APP: u32 = 10000;
/// u32::MAX means "no user" to the kernel.
pub const LAST_UID: u32 = u32::MAX - 1;
/// Without them nobody has a network: dhcp, clat (IPv4 over IPv6-only networks), dns, dns_tether
/// and network_stack.
const ESSENTIAL: [u32; 5] = [1014, 1029, 1051, 1052, 1073];
/// IFNAMSIZ without its final zero.
const MAX_IFACE: usize = 15;
/// On networks with only IPv6, apps reach IPv4 through an interface with this before the name of
/// the real one: v4-rmnet_data0.
const CLAT: &str = "v4-";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Denylist,
    Allowlist,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Denylist => "denylist",
            Mode::Allowlist => "allowlist",
        }
    }
}

/// UIDs in order and without repeating. A BTreeSet of them was 24 KB of code.
pub type Uids = Vec<u32>;

pub fn has(uids: &Uids, id: u32) -> bool {
    uids.binary_search(&id).is_ok()
}

fn insert(uids: &mut Uids, id: u32) {
    if let Err(at) = uids.binary_search(&id) {
        uids.insert(at, id);
    }
}

fn remove(uids: &mut Uids, id: u32) -> bool {
    uids.binary_search(&id).map(|at| uids.remove(at)).is_ok()
}

/// The UIDs that the rules name: the blocked ones in a denylist, the allowed ones in an allowlist.
#[derive(Debug)]
pub struct Policy {
    pub mode: Mode,
    pub allow_essential: bool,
    pub everywhere: Uids,
    pub only_wifi: Uids,
    pub only_mobile: Uids,
    pub wifi_ifaces: Vec<String>,
    pub mobile_ifaces: Vec<String>,
    pub warnings: Vec<String>,
}

impl Policy {
    pub fn from_json(json: &Value) -> Result<Policy, String> {
        if !matches!(json, Value::Map(_)) {
            return Err("the policy is not an object".to_string());
        }
        let mode = match json.get("mode") {
            Some(Value::Text(t)) if t == "denylist" => Mode::Denylist,
            Some(Value::Text(t)) if t == "allowlist" => Mode::Allowlist,
            _ => return Err("mode must be \"denylist\" or \"allowlist\"".to_string()),
        };
        let allow_essential = match json.get("allow_essential") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("allow_essential is not true or false".to_string()),
        };
        let self_uid = match json.get("self_uid") {
            None | Some(Value::Null) => None,
            Some(v) => Some(uid(v).ok_or("self_uid is not a UID")?),
        };
        let (wifi, mobile) = match mode {
            Mode::Denylist => ("wifi_blocked", "mobile_blocked"),
            Mode::Allowlist => ("wifi_allowed", "mobile_allowed"),
        };
        let mut wifi = uids(json, wifi)?;
        let mut mobile = uids(json, mobile)?;
        let mut warnings = Vec::new();
        match mode {
            Mode::Denylist => {
                let mut protect = |id: u32, why: &str| {
                    if remove(&mut wifi, id) | remove(&mut mobile, id) {
                        warnings.push(format!("UID {id} was not blocked: {why}"));
                    }
                };
                protect(0, "it is root");
                if let Some(id) = self_uid {
                    protect(id, "it is this app");
                }
                if allow_essential {
                    ESSENTIAL.iter().for_each(|id| protect(*id, "without it there is no network"));
                }
            }
            Mode::Allowlist => {
                if wifi.is_empty() && mobile.is_empty() {
                    warnings.push("no app is allowed: all of them are blocked".to_string());
                }
                if let Some(id) = self_uid {
                    insert(&mut wifi, id);
                    insert(&mut mobile, id);
                }
                // The system is never blocked in this mode, so it needs no rule.
                wifi.retain(|id| *id >= FIRST_APP);
                mobile.retain(|id| *id >= FIRST_APP);
            }
        }
        let (everywhere, only_wifi) = wifi.iter().partition(|id| has(&mobile, **id));
        mobile.retain(|id| !has(&wifi, *id));
        Ok(Policy {
            mode,
            allow_essential,
            everywhere,
            only_wifi,
            only_mobile: mobile,
            wifi_ifaces: ifaces(json, "wifi_ifaces", &["wlan+"])?,
            mobile_ifaces: ifaces(json, "mobile_ifaces", &["rmnet+", "ccmni+", "wwan+", "pdp+"])?,
            warnings,
        })
    }

    /// Whether this policy cuts the traffic of a UID that leaves through that interface. `None` is
    /// an interface nobody knows: then only what is cut on all of them. Loopback is always free.
    pub fn blocks(&self, uid: u32, iface: Option<&str>) -> bool {
        if iface == Some("lo") {
            return false;
        }
        let on = |uids: &Uids, ifaces: &[String]| {
            has(uids, uid) && iface.is_some_and(|name| ifaces.iter().any(|p| covers(p, name)))
        };
        let named = has(&self.everywhere, uid)
            || on(&self.only_wifi, &self.wifi_ifaces)
            || on(&self.only_mobile, &self.mobile_ifaces);
        match self.mode {
            Mode::Denylist => named,
            Mode::Allowlist => {
                let unsure = iface.is_none() && (has(&self.only_wifi, uid) || has(&self.only_mobile, uid));
                uid >= FIRST_APP && !named && !unsure
            }
        }
    }
}

/// The names of the interfaces for IPv4, with those of networks that only have IPv6.
pub fn with_clat(ifaces: &[String]) -> Vec<String> {
    let mut all = ifaces.to_vec();
    for name in ifaces {
        let clat = format!("{CLAT}{name}");
        if !name.starts_with(CLAT) && clat.trim_end_matches('+').len() <= MAX_IFACE && !all.contains(&clat) {
            all.push(clat);
        }
    }
    all
}

/// "wlan+" covers wlan0 (and v4-wlan0), as in iptables.
fn covers(pattern: &str, name: &str) -> bool {
    let matches = |name: &str| match pattern.strip_suffix('+') {
        Some(start) => name.starts_with(start),
        None => name == pattern,
    };
    matches(name) || name.strip_prefix(CLAT).is_some_and(matches)
}

pub fn uid(v: &Value) -> Option<u32> {
    match v {
        Value::Int(n) => u32::try_from(*n).ok().filter(|n| *n <= LAST_UID),
        _ => None,
    }
}

/// One that is not a UID spoils the whole list.
pub fn uid_list(v: &Value) -> Result<Uids, String> {
    let Value::List(items) = v else {
        return Err("not a list of UIDs".to_string());
    };
    let mut uids = Uids::new();
    for item in items {
        insert(&mut uids, uid(item).ok_or_else(|| format!("{} is not a UID", item.to_json()))?);
    }
    Ok(uids)
}

fn uids(json: &Value, key: &str) -> Result<Uids, String> {
    match json.get(key) {
        None | Some(Value::Null) => Ok(Uids::new()),
        Some(v) => uid_list(v).map_err(|e| format!("{key}: {e}")),
    }
}

fn ifaces(json: &Value, key: &str, default: &[&str]) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    match json.get(key) {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            for item in items {
                match item {
                    Value::Text(name) if is_iface(name) => {
                        if !names.contains(name) {
                            names.push(name.clone());
                        }
                    }
                    _ => return Err(format!("{key}: {} is not an interface", item.to_json())),
                }
            }
        }
        Some(_) => return Err(format!("{key} is not a list")),
    }
    // Without a name the UIDs of that network would have no rule, and nobody would notice.
    if names.is_empty() {
        names = default.iter().map(|n| n.to_string()).collect();
    }
    Ok(names)
}

/// These names are written into the rules, so nothing else than a name gets there.
fn is_iface(name: &str) -> bool {
    let stem = name.strip_suffix('+').unwrap_or(name);
    !stem.is_empty()
        && stem.len() <= MAX_IFACE
        && stem.starts_with(|c: char| c.is_ascii_alphanumeric())
        && stem.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn policy(text: &str) -> Result<Policy, String> {
        Policy::from_json(&parse(text).unwrap())
    }

    #[test]
    fn splits_and_dedupes() {
        let p = policy(r#"{"mode":"denylist","wifi_blocked":[10150,10147,10147],"mobile_blocked":[10147,10160,10160]}"#)
            .unwrap();
        assert_eq!(p.everywhere, [10147]);
        assert_eq!(p.only_wifi, [10150]);
        assert_eq!(p.only_mobile, [10160]);
        assert_eq!(p.wifi_ifaces, ["wlan+"]);
        assert_eq!(p.mobile_ifaces, ["rmnet+", "ccmni+", "wwan+", "pdp+"]);
        assert!(p.allow_essential && p.warnings.is_empty());
    }

    #[test]
    fn root_self_and_essential_are_never_blocked() {
        let p = policy(
            r#"{"mode":"denylist","self_uid":10123,"wifi_blocked":[0,10123,1051,10147],"mobile_blocked":[0,1029,1052]}"#,
        )
        .unwrap();
        assert_eq!(p.only_wifi, [10147]);
        assert!(p.everywhere.is_empty() && p.only_mobile.is_empty());
        assert_eq!(p.warnings.len(), 5);
        for id in [0, 10123, 1051, 1029, 1052] {
            assert!(!p.blocks(id, Some("wlan0")) && !p.blocks(id, Some("rmnet0")) && !p.blocks(id, None));
        }
    }

    #[test]
    fn essential_is_optional_but_root_is_not() {
        let p = policy(r#"{"mode":"denylist","allow_essential":false,"wifi_blocked":[0,1051],"mobile_blocked":[0,1051]}"#)
            .unwrap();
        assert_eq!(p.everywhere, [1051]);
    }

    #[test]
    fn the_lists_of_the_other_mode_do_not_count() {
        let p = policy(r#"{"mode":"allowlist","wifi_blocked":[10147],"wifi_allowed":[10180],"mobile_allowed":[10180]}"#)
            .unwrap();
        assert_eq!(p.everywhere, [10180]);
        assert!(!p.blocks(10180, Some("wlan0")) && p.blocks(10147, Some("wlan0")) && p.blocks(10147, None));
        assert!(!p.blocks(1000, Some("wlan0")) && !p.blocks(0, Some("wlan0")) && !p.blocks(10147, Some("lo")));
    }

    #[test]
    fn an_allowlist_keeps_this_app() {
        let p = policy(r#"{"mode":"allowlist","self_uid":10123}"#).unwrap();
        assert_eq!(p.everywhere, [10123]);
        assert_eq!(p.warnings.len(), 1);
    }

    #[test]
    fn an_unknown_interface_only_counts_for_what_is_cut_everywhere() {
        let p = policy(r#"{"mode":"denylist","wifi_blocked":[10147,10150],"mobile_blocked":[10147]}"#).unwrap();
        assert!(p.blocks(10147, None) && !p.blocks(10150, None));
        let p = policy(r#"{"mode":"allowlist","wifi_allowed":[10150]}"#).unwrap();
        assert!(!p.blocks(10150, None) && p.blocks(10150, Some("rmnet_data0")) && !p.blocks(10150, Some("wlan1")));
    }

    #[test]
    fn clat_belongs_to_the_network_under_it() {
        let p = policy(r#"{"mode":"denylist","mobile_blocked":[10147]}"#).unwrap();
        assert!(p.blocks(10147, Some("v4-rmnet_data0")) && !p.blocks(10147, Some("v4-wlan0")));
        let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(with_clat(&names(&["wlan+"])), ["wlan+", "v4-wlan+"]);
        assert_eq!(with_clat(&names(&["wlan+", "v4-wlan+"])), ["wlan+", "v4-wlan+"]);
        assert_eq!(with_clat(&names(&["abcdefghijklmno"])), ["abcdefghijklmno"]);
    }

    #[test]
    fn empty_interfaces_are_the_usual_ones() {
        let p = policy(r#"{"mode":"denylist","wifi_ifaces":[],"mobile_ifaces":["rmnet+","rmnet+"]}"#).unwrap();
        assert_eq!(p.wifi_ifaces, ["wlan+"]);
        assert_eq!(p.mobile_ifaces, ["rmnet+"]);
    }

    #[test]
    fn injection_and_nonsense_are_refused() {
        for bad in [
            r#"[]"#,
            r#"{}"#,
            r#"{"mode":"DENYLIST"}"#,
            r#"{"mode":1}"#,
            r#"{"mode":"denylist","allow_essential":"yes"}"#,
            r#"{"mode":"denylist","self_uid":-1}"#,
            r#"{"mode":"denylist","wifi_blocked":10147}"#,
            r#"{"mode":"denylist","wifi_blocked":["10147"]}"#,
            r#"{"mode":"denylist","wifi_blocked":["10147 -j ACCEPT\n-F"]}"#,
            r#"{"mode":"denylist","wifi_blocked":[-1]}"#,
            r#"{"mode":"denylist","wifi_blocked":[10147.5]}"#,
            r#"{"mode":"denylist","wifi_blocked":[4294967295]}"#,
            r#"{"mode":"denylist","wifi_blocked":[4294977443]}"#,
            r#"{"mode":"denylist","mobile_blocked":[null]}"#,
            r#"{"mode":"denylist","wifi_ifaces":"wlan+"}"#,
            r#"{"mode":"denylist","wifi_ifaces":["wlan+\n-F OUTPUT"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["wlan0 -j ACCEPT"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["!wlan0"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["-j"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["\"} flush ruleset"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["+"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":[""]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["wl+an"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["abcdefghijklmnop"]}"#,
            r#"{"mode":"denylist","wifi_ifaces":["wlañ"]}"#,
        ] {
            assert!(policy(bad).is_err(), "{bad} was taken");
        }
    }
}
