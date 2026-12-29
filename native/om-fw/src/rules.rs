//! The rules as text: what iptables-restore, ip6tables-restore and nft read, and what
//! iptables-save tells. Nothing here runs anything.
//!
//! Everything lives in one chain per family that is only ours. "Allowed" is RETURN and not ACCEPT:
//! the packet goes on to the rules of Android (data saver, battery saver), which still count.

use crate::policy::{with_clat, Mode, Policy, Uids, FIRST_APP, LAST_UID};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

pub const NFT_TABLE: &str = "om_fw";

/// How the lines of what is blocked start in the log of the kernel.
pub const LOG_PREFIX: &str = "OMFW_BLK ";
/// An app that insists must not fill the log of the kernel.
const LOG_LIMIT: &str = "-m limit --limit 15/sec --limit-burst 30";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn chain(self) -> &'static str {
        match self {
            Family::V4 => "OM_FW_OUT",
            Family::V6 => "OM_FW_V6_OUT",
        }
    }

    pub fn restore(self) -> &'static str {
        match self {
            Family::V4 => "iptables-restore",
            Family::V6 => "ip6tables-restore",
        }
    }

    pub fn save(self) -> &'static str {
        match self {
            Family::V4 => "iptables-save",
            Family::V6 => "ip6tables-save",
        }
    }

    /// The app gets "connection refused" at once, instead of waiting for nothing.
    fn reject(self) -> &'static str {
        match self {
            Family::V4 => "REJECT --reject-with icmp-port-unreachable",
            Family::V6 => "REJECT --reject-with icmp6-port-unreachable",
        }
    }

    fn jump(self) -> String {
        format!("-A OUTPUT -j {}", self.chain())
    }

    fn ifaces(self, names: &[String]) -> Vec<String> {
        match self {
            Family::V4 => with_clat(names),
            Family::V6 => names.to_vec(),
        }
    }
}

/// The rules of the chain, in order. Loopback goes first, before any UID is looked at.
fn verdict_rules(policy: &Policy, family: Family) -> Vec<String> {
    let mut rules = vec!["-o lo -j RETURN".to_string()];
    let verdict = match policy.mode {
        Mode::Denylist => family.reject(),
        Mode::Allowlist => {
            // Root, and with it in the same rule the whole system: DNS, DHCP, clat, netd.
            let system = if policy.allow_essential { format!("0-{}", FIRST_APP - 1) } else { "0".to_string() };
            rules.push(format!("-m owner --uid-owner {system} -j RETURN"));
            "RETURN"
        }
    };
    for uid in &policy.everywhere {
        rules.push(format!("-m owner --uid-owner {uid} -j {verdict}"));
    }
    for (uids, names) in [(&policy.only_wifi, &policy.wifi_ifaces), (&policy.only_mobile, &policy.mobile_ifaces)] {
        let names = family.ifaces(names);
        for uid in uids {
            for name in &names {
                rules.push(format!("-o {name} -m owner --uid-owner {uid} -j {verdict}"));
            }
        }
    }
    if policy.mode == Mode::Allowlist {
        rules.push(format!("-m owner --uid-owner {FIRST_APP}-{LAST_UID} -j {}", family.reject()));
    }
    rules
}

/// The same rules, and with `logs` one more before each refusal that writes it down. That one only
/// tells: what is blocked is the same with and without it.
fn chain_rules(policy: &Policy, family: Family, logs: bool) -> Vec<String> {
    let mut rules = Vec::new();
    for rule in verdict_rules(policy, family) {
        if let (true, Some((matches, _))) = (logs, rule.split_once(" -j REJECT")) {
            rules.push(format!("{matches} {LOG_LIMIT} -j LOG --log-prefix \"{LOG_PREFIX}\" --log-uid"));
        }
        rules.push(rule);
    }
    rules
}

fn is_log(rule: &str) -> bool {
    rule.contains(" -j LOG ")
}

/// What the kernel has now of ours, from iptables-save.
#[derive(Debug, Default, PartialEq)]
pub struct Current {
    pub exists: bool,
    /// Without the ones that only write down.
    pub rules: usize,
    pub allowlist: bool,
    /// What is blocked is written in the log of the kernel.
    pub logs: bool,
    /// The rules of other chains that jump to ours, as iptables-save writes them.
    jumps: Vec<String>,
    /// Ours is the first thing in OUTPUT.
    first: bool,
}

impl Current {
    pub fn read(save: &str, family: Family) -> Current {
        let mut now = Current::default();
        let chain = family.chain();
        let mut output_seen = false;
        for line in save.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix(':') {
                now.exists |= rest.split(' ').next() == Some(chain);
                continue;
            }
            let Some(rest) = line.strip_prefix("-A ") else {
                continue;
            };
            let words: Vec<&str> = rest.split(' ').collect();
            if words[0] == chain && is_log(line) {
                now.logs = true;
            } else if words[0] == chain {
                now.rules += 1;
                now.allowlist |= is_allowlist_end(&words);
            } else if words.windows(2).any(|w| matches!(w[0], "-j" | "-g") && w[1] == chain) {
                now.jumps.push(line.to_string());
                now.first |= !output_seen && line == family.jump();
            }
            output_seen |= words[0] == "OUTPUT";
        }
        now
    }

    pub fn active(&self) -> bool {
        self.jumps.iter().any(|j| j.starts_with("-A OUTPUT "))
    }

    /// The same as if somebody had only ever run us once.
    pub fn hooked_once(family: Family) -> Current {
        Current { exists: true, jumps: vec![family.jump()], first: true, ..Current::default() }
    }

    fn unhook(&self, script: &mut String) {
        for jump in &self.jumps {
            // "-A CHAIN ..." is taken out with "-D CHAIN ...".
            let _ = writeln!(script, "-D {}", jump.trim_start_matches("-A "));
        }
    }
}

/// The last rule of an allowlist: every app that was not named before.
fn is_allowlist_end(words: &[&str]) -> bool {
    let from = format!("{FIRST_APP}-");
    words.windows(2).any(|w| w[0] == "--uid-owner" && w[1].starts_with(&from)) && words.contains(&"REJECT")
}

/// For iptables-restore --noflush. The kernel changes the whole table at the COMMIT or not at all,
/// so there is no moment without rules or with half of them. Returns the script and its rules,
/// without counting the ones that `logs` adds.
pub fn apply_script(policy: &Policy, family: Family, now: &Current, logs: bool) -> (String, usize) {
    let chain = family.chain();
    let rules = chain_rules(policy, family, logs);
    // ":CHAIN" creates it, or empties it if it exists.
    let mut script = format!("*filter\n:{chain} - [0:0]\n");
    for rule in &rules {
        let _ = writeln!(script, "-A {chain} {rule}");
    }
    if !(now.first && now.jumps.len() == 1) {
        now.unhook(&mut script);
        let _ = writeln!(script, "-I OUTPUT 1 -j {chain}");
    }
    script.push_str("COMMIT\n");
    (script, rules.iter().filter(|rule| !is_log(rule)).count())
}

/// Takes out the jumps, empties the chain and deletes it, all at once.
pub fn clear_script(family: Family, now: &Current) -> String {
    let chain = family.chain();
    let mut script = format!("*filter\n:{chain} - [0:0]\n");
    now.unhook(&mut script);
    let _ = write!(script, "-X {chain}\nCOMMIT\n");
    script
}

/// Works whether the table exists or not.
pub fn nft_clear_script() -> String {
    format!("add table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n")
}

/// The same policy for nft -f: one table for IPv4 and IPv6, and the UIDs in sets, which the kernel
/// looks up at once however many there are. Returns the script and its rules.
pub fn nft_script(policy: &Policy) -> (String, usize) {
    const REJECT: &str = "reject with icmpx type port-unreachable";
    let verdict = if policy.mode == Mode::Denylist { REJECT } else { "return" };
    let mut rules = vec!["oifname \"lo\" return".to_string()];
    if policy.mode == Mode::Allowlist {
        let system = if policy.allow_essential { format!("0-{}", FIRST_APP - 1) } else { "0".to_string() };
        rules.push(format!("meta skuid {system} return"));
    }
    let set = |uids: &Uids| {
        let list: Vec<String> = uids.iter().map(u32::to_string).collect();
        format!("meta skuid {{ {} }}", list.join(", "))
    };
    if !policy.everywhere.is_empty() {
        rules.push(format!("{} {verdict}", set(&policy.everywhere)));
    }
    for (uids, names) in [(&policy.only_wifi, &policy.wifi_ifaces), (&policy.only_mobile, &policy.mobile_ifaces)] {
        if uids.is_empty() {
            continue;
        }
        for name in with_clat(names) {
            rules.push(format!("oifname \"{}\" {} {verdict}", name.replace('+', "*"), set(uids)));
        }
    }
    if policy.mode == Mode::Allowlist {
        rules.push(format!("meta skuid {FIRST_APP}-{LAST_UID} {REJECT}"));
    }
    let mut script = nft_clear_script();
    let _ = write!(
        script,
        "table inet {NFT_TABLE} {{\n\tchain {} {{\n\t\ttype filter hook output priority 0; policy accept;\n",
        Family::V4.chain()
    );
    for rule in &rules {
        let _ = writeln!(script, "\t\t{rule}");
    }
    script.push_str("\t}\n}\n");
    (script, rules.len())
}

/// How many rules `nft list table` shows, and whether they are an allowlist.
pub fn read_nft(list: &str) -> (usize, bool) {
    let from = format!("skuid {FIRST_APP}-");
    let mut rules = 0;
    let mut allowlist = false;
    for line in list.lines().map(str::trim) {
        if line.ends_with("return") || line.contains(" reject") {
            rules += 1;
        }
        allowlist |= line.contains(&from) && line.contains(" reject");
    }
    (rules, allowlist)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn policy(text: &str) -> Policy {
        Policy::from_json(&parse(text).unwrap()).unwrap()
    }

    fn script(text: &str, family: Family) -> String {
        apply_script(&policy(text), family, &Current::default(), false).0
    }

    #[test]
    fn what_is_refused_is_written_down_just_before() {
        let text = r#"{"mode":"denylist","wifi_blocked":[10147,10150],"mobile_blocked":[10147]}"#;
        let (script, rules) = apply_script(&policy(text), Family::V6, &Current::default(), true);
        let log = "-m limit --limit 15/sec --limit-burst 30 -j LOG --log-prefix \"OMFW_BLK \" --log-uid";
        assert_eq!(
            script,
            format!(
                "*filter\n\
                 :OM_FW_V6_OUT - [0:0]\n\
                 -A OM_FW_V6_OUT -o lo -j RETURN\n\
                 -A OM_FW_V6_OUT -m owner --uid-owner 10147 {log}\n\
                 -A OM_FW_V6_OUT -m owner --uid-owner 10147 -j REJECT --reject-with icmp6-port-unreachable\n\
                 -A OM_FW_V6_OUT -o wlan+ -m owner --uid-owner 10150 {log}\n\
                 -A OM_FW_V6_OUT -o wlan+ -m owner --uid-owner 10150 -j REJECT --reject-with icmp6-port-unreachable\n\
                 -I OUTPUT 1 -j OM_FW_V6_OUT\n\
                 COMMIT\n"
            )
        );
        // The count is of what blocks or allows: the same as without the log.
        assert_eq!(rules, 3);
        let now = Current::read(&script.replace("-I OUTPUT 1", "-A OUTPUT"), Family::V6);
        assert!(now.logs && now.active() && !now.allowlist);
        assert_eq!(now.rules, 3);
    }

    #[test]
    fn without_the_log_only_the_log_is_missing() {
        for text in [
            r#"{"mode":"denylist","wifi_blocked":[10147,10150],"mobile_blocked":[10147]}"#,
            r#"{"mode":"allowlist","wifi_allowed":[10180],"mobile_allowed":[10180]}"#,
        ] {
            for family in [Family::V4, Family::V6] {
                let (with, count) = apply_script(&policy(text), family, &Current::default(), true);
                let (without, same) = apply_script(&policy(text), family, &Current::default(), false);
                assert_eq!(count, same);
                assert!(!without.contains("LOG") && !without.contains("limit"));
                assert_eq!(with.matches("-j LOG").count(), without.matches("-j REJECT").count());
                let rest: String = with.lines().filter(|l| !is_log(l)).map(|l| format!("{l}\n")).collect();
                assert_eq!(rest, without);
            }
        }
    }

    #[test]
    fn denylist_everywhere_is_one_rule_per_uid() {
        let text = r#"{"mode":"denylist","wifi_blocked":[10150,10147,10147],"mobile_blocked":[10147,10150]}"#;
        assert_eq!(
            script(text, Family::V4),
            "*filter\n\
             :OM_FW_OUT - [0:0]\n\
             -A OM_FW_OUT -o lo -j RETURN\n\
             -A OM_FW_OUT -m owner --uid-owner 10147 -j REJECT --reject-with icmp-port-unreachable\n\
             -A OM_FW_OUT -m owner --uid-owner 10150 -j REJECT --reject-with icmp-port-unreachable\n\
             -I OUTPUT 1 -j OM_FW_OUT\n\
             COMMIT\n"
        );
        assert_eq!(
            script(text, Family::V6),
            "*filter\n\
             :OM_FW_V6_OUT - [0:0]\n\
             -A OM_FW_V6_OUT -o lo -j RETURN\n\
             -A OM_FW_V6_OUT -m owner --uid-owner 10147 -j REJECT --reject-with icmp6-port-unreachable\n\
             -A OM_FW_V6_OUT -m owner --uid-owner 10150 -j REJECT --reject-with icmp6-port-unreachable\n\
             -I OUTPUT 1 -j OM_FW_V6_OUT\n\
             COMMIT\n"
        );
    }

    #[test]
    fn denylist_of_one_network_names_its_interfaces() {
        let wifi = r#"{"mode":"denylist","wifi_blocked":[10147]}"#;
        assert_eq!(
            script(wifi, Family::V6),
            "*filter\n\
             :OM_FW_V6_OUT - [0:0]\n\
             -A OM_FW_V6_OUT -o lo -j RETURN\n\
             -A OM_FW_V6_OUT -o wlan+ -m owner --uid-owner 10147 -j REJECT --reject-with icmp6-port-unreachable\n\
             -I OUTPUT 1 -j OM_FW_V6_OUT\n\
             COMMIT\n"
        );
        // IPv4 also leaves through the clat interface of a network that only has IPv6.
        assert!(script(wifi, Family::V4).contains("-o v4-wlan+ -m owner --uid-owner 10147 -j REJECT"));
        assert!(!script(wifi, Family::V4).contains("rmnet"));

        let mobile = script(r#"{"mode":"denylist","mobile_blocked":[10147]}"#, Family::V6);
        for name in ["rmnet+", "ccmni+", "wwan+", "pdp+"] {
            assert!(mobile.contains(&format!("-o {name} -m owner --uid-owner 10147 -j REJECT")), "{name}");
        }
        assert!(!mobile.contains("wlan"));
    }

    #[test]
    fn only_the_browser_is_four_rules() {
        let text = r#"{"mode":"allowlist","allow_essential":true,"wifi_allowed":[10180],"mobile_allowed":[10180]}"#;
        let (script, rules) = apply_script(&policy(text), Family::V4, &Current::default(), false);
        assert_eq!(rules, 4);
        assert_eq!(
            script,
            "*filter\n\
             :OM_FW_OUT - [0:0]\n\
             -A OM_FW_OUT -o lo -j RETURN\n\
             -A OM_FW_OUT -m owner --uid-owner 0-9999 -j RETURN\n\
             -A OM_FW_OUT -m owner --uid-owner 10180 -j RETURN\n\
             -A OM_FW_OUT -m owner --uid-owner 10000-4294967294 -j REJECT --reject-with icmp-port-unreachable\n\
             -I OUTPUT 1 -j OM_FW_OUT\n\
             COMMIT\n"
        );
    }

    #[test]
    fn root_is_allowed_even_without_the_essential() {
        let text = r#"{"mode":"allowlist","allow_essential":false}"#;
        for family in [Family::V4, Family::V6] {
            assert!(script(text, family).contains("-m owner --uid-owner 0 -j RETURN\n"));
        }
    }

    /// What the kernel would do with a packet, following the rules one by one.
    fn passes(rules: &[String], iface: &str, uid: u32) -> bool {
        // One that writes down is not a verdict: the packet goes on.
        for rule in rules.iter().filter(|rule| !is_log(rule)) {
            let words: Vec<&str> = rule.split(' ').collect();
            let after = |flag: &str| words.iter().position(|w| *w == flag).map(|i| words[i + 1]);
            let iface_ok = after("-o").is_none_or(|p| match p.strip_suffix('+') {
                Some(start) => iface.starts_with(start),
                None => iface == p,
            });
            let uid_ok = after("--uid-owner").is_none_or(|range| {
                let (from, to) = range.split_once('-').unwrap_or((range, range));
                (from.parse().unwrap()..=to.parse().unwrap()).contains(&uid)
            });
            if iface_ok && uid_ok {
                return after("-j") == Some("RETURN");
            }
        }
        true
    }

    #[test]
    fn the_rules_do_what_the_policy_says() {
        let lists = r#""wifi_blocked":[10147,10150,0,1051],"mobile_blocked":[10147,10160],
            "wifi_allowed":[10147,10150],"mobile_allowed":[10147,10160],"self_uid":10123"#;
        for mode in ["denylist", "allowlist"] {
            for essential in [true, false] {
                let p = policy(&format!("{{\"mode\":\"{mode}\",\"allow_essential\":{essential},{lists}}}"));
                for (family, logs) in [(Family::V4, false), (Family::V6, false), (Family::V4, true), (Family::V6, true)] {
                    let rules = chain_rules(&p, family, logs);
                    for uid in [0, 1000, 1029, 1051, 1052, 9999, 10000, 10123, 10147, 10150, 10160, 99999, 1010147, LAST_UID] {
                        for iface in ["lo", "wlan0", "wlan1", "rmnet_data0", "ccmni0", "wwan0", "pdp0", "tun0", "eth0"] {
                            let passes = passes(&rules, iface, uid);
                            assert_eq!(passes, !p.blocks(uid, Some(iface)), "{mode} {family:?} {uid} {iface}");
                            if uid == 0 || uid == 10123 || iface == "lo" || (essential && uid == 1051) {
                                assert!(passes, "{mode} {family:?} {uid} {iface}");
                            }
                        }
                    }
                }
                let rules = chain_rules(&p, Family::V4, true);
                for uid in [0, 10147, 10150, 10160, 10170] {
                    for iface in ["v4-wlan0", "v4-rmnet_data0"] {
                        assert_eq!(passes(&rules, iface, uid), !p.blocks(uid, Some(iface)), "{mode} {uid} {iface}");
                    }
                }
            }
        }
    }

    #[test]
    fn every_line_of_a_script_is_ours() {
        let p = policy(r#"{"mode":"denylist","wifi_blocked":[10147],"mobile_blocked":[10148]}"#);
        for family in [Family::V4, Family::V6] {
            let chain = family.chain();
            for line in apply_script(&p, family, &Current::default(), true).0.lines() {
                assert!(
                    line == "*filter"
                        || line == "COMMIT"
                        || line == format!(":{chain} - [0:0]")
                        || line == format!("-I OUTPUT 1 -j {chain}")
                        || line.starts_with(&format!("-A {chain} ")),
                    "{line}"
                );
            }
        }
    }

    const SAVED: &str = "# Generated by iptables-save v1.8.10\n\
        *filter\n\
        :INPUT ACCEPT [0:0]\n\
        :OUTPUT ACCEPT [12:3400]\n\
        :OM_FW_OUT - [0:0]\n\
        :oem_out - [0:0]\n\
        -A OUTPUT -j OM_FW_OUT\n\
        -A OUTPUT -j oem_out\n\
        -A OM_FW_OUT -o lo -j RETURN\n\
        -A OM_FW_OUT -m owner --uid-owner 10000-4294967294 -j REJECT --reject-with icmp-port-unreachable\n\
        COMMIT\n";

    #[test]
    fn reads_what_the_kernel_has() {
        let now = Current::read(SAVED, Family::V4);
        assert!(now.exists && now.active() && now.first && now.allowlist);
        assert_eq!(now.rules, 2);
        // The chain of the other family is another one, and a longer name is not ours.
        assert_eq!(Current::read(SAVED, Family::V6), Current::default());
        assert!(!Current::read(":OM_FW_OUT2 - [0:0]\n-A OUTPUT -j OM_FW_OUT2\n", Family::V4).exists);
        let loose = Current::read(":OM_FW_OUT - [0:0]\n-A OM_FW_OUT -o lo -j RETURN\n", Family::V4);
        assert!(loose.exists && !loose.active() && !loose.allowlist);
    }

    #[test]
    fn a_jump_in_its_place_is_not_touched() {
        let p = policy(r#"{"mode":"denylist"}"#);
        let (script, _) = apply_script(&p, Family::V4, &Current::read(SAVED, Family::V4), true);
        assert!(!script.contains("OUTPUT"), "{script}");
    }

    #[test]
    fn a_jump_out_of_place_or_repeated_ends_up_once_and_first() {
        let p = policy(r#"{"mode":"denylist"}"#);
        let save = ":OM_FW_OUT - [0:0]\n-A OUTPUT -j oem_out\n-A OUTPUT -j OM_FW_OUT\n-A OUTPUT -j OM_FW_OUT\n";
        let (script, _) = apply_script(&p, Family::V4, &Current::read(save, Family::V4), true);
        assert!(script.ends_with("-D OUTPUT -j OM_FW_OUT\n-D OUTPUT -j OM_FW_OUT\n-I OUTPUT 1 -j OM_FW_OUT\nCOMMIT\n"));
        let twice = ":OM_FW_OUT - [0:0]\n-A OUTPUT -j OM_FW_OUT\n-A OUTPUT -j OM_FW_OUT\n";
        let (script, _) = apply_script(&p, Family::V4, &Current::read(twice, Family::V4), true);
        assert_eq!(script.matches("-D OUTPUT").count(), 2);
    }

    #[test]
    fn clearing_unhooks_before_deleting() {
        assert_eq!(
            clear_script(Family::V6, &Current::hooked_once(Family::V6)),
            "*filter\n:OM_FW_V6_OUT - [0:0]\n-D OUTPUT -j OM_FW_V6_OUT\n-X OM_FW_V6_OUT\nCOMMIT\n"
        );
        let save = ":OM_FW_OUT - [0:0]\n-A oem_out -o wlan0 -j OM_FW_OUT\n";
        assert!(clear_script(Family::V4, &Current::read(save, Family::V4))
            .contains("-D oem_out -o wlan0 -j OM_FW_OUT\n-X OM_FW_OUT\n"));
    }

    #[test]
    fn nft_keeps_the_uids_in_sets() {
        let (script, rules) =
            nft_script(&policy(r#"{"mode":"denylist","wifi_blocked":[10147,10150,10151],"mobile_blocked":[10147]}"#));
        assert_eq!(rules, 4);
        assert_eq!(
            script,
            "add table inet om_fw\n\
             delete table inet om_fw\n\
             table inet om_fw {\n\
             \tchain OM_FW_OUT {\n\
             \t\ttype filter hook output priority 0; policy accept;\n\
             \t\toifname \"lo\" return\n\
             \t\tmeta skuid { 10147 } reject with icmpx type port-unreachable\n\
             \t\toifname \"wlan*\" meta skuid { 10150, 10151 } reject with icmpx type port-unreachable\n\
             \t\toifname \"v4-wlan*\" meta skuid { 10150, 10151 } reject with icmpx type port-unreachable\n\
             \t}\n}\n"
        );
        assert_eq!(read_nft(&script), (4, false));
        let (script, rules) = nft_script(&policy(r#"{"mode":"allowlist","wifi_allowed":[10180],"mobile_allowed":[10180]}"#));
        assert_eq!(rules, 4);
        assert!(script.contains("meta skuid 0-9999 return\n"));
        assert_eq!(read_nft(&script), (4, true));
    }
}
