//! Putting the rules in the kernel and taking them out, with the tools of the system.
//!
//! If anything fails the kernel keeps what it had, and what it had never blocks loopback or root.

use crate::exec;
use crate::policy::{Mode, Policy};
use crate::rules::{self, Current, Family};
use crate::sockets::{self, Addresses};
use crate::sys;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const FAMILIES: [Family; 2] = [Family::V4, Family::V6];
/// Somebody else (netd) may change the table between reading it and writing it: then the write
/// fails whole, and it is read again.
const ATTEMPTS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Backend {
    Iptables,
    Nft,
}

impl Backend {
    pub fn name(self) -> &'static str {
        match self {
            Backend::Iptables => "iptables",
            Backend::Nft => "nft",
        }
    }
}

pub struct Status {
    pub active: bool,
    pub backend: Option<Backend>,
    pub mode: Mode,
    pub rules: usize,
}

pub struct Applied {
    pub backend: Backend,
    pub rules: usize,
    pub ipv6: bool,
    pub warnings: Vec<String>,
}

fn has_ipv6() -> bool {
    sys::exists("/proc/net/if_inet6")
}

fn read(family: Family) -> Result<Current, String> {
    let program = exec::find(family.save()).ok_or_else(|| format!("there is no {}", family.save()))?;
    Ok(Current::read(&exec::run(&program, &["-t", "filter"], "")?, family))
}

/// Gives a script to iptables-restore, waiting if another program is using the tables.
fn restore(family: Family, script: &str) -> Result<(), String> {
    let program = exec::find(family.restore()).ok_or_else(|| format!("there is no {}", family.restore()))?;
    let waiting = exec::run(&program, &["--noflush", "--wait=5"], script);
    let result = match waiting {
        // The oldest ones cannot wait.
        Err(e) if e.contains("option") => exec::run(&program, &["--noflush"], script),
        other => other,
    };
    result.map(|_| ())
}

fn install(policy: &Policy, family: Family) -> Result<usize, String> {
    let mut failure = String::new();
    for _ in 0..ATTEMPTS {
        let (script, rules) = rules::apply_script(policy, family, &read(family)?);
        match restore(family, &script) {
            Ok(()) => return Ok(rules),
            Err(e) => failure = e,
        }
    }
    Err(failure)
}

fn remove(family: Family) -> Result<(), String> {
    if exec::find(family.restore()).is_none() {
        return Ok(());
    }
    // Almost always it is as we left it, and one step is enough.
    if restore(family, &rules::clear_script(family, &Current::hooked_once(family))).is_ok() {
        return Ok(());
    }
    let mut failure = String::new();
    for _ in 0..ATTEMPTS {
        let now = match read(family) {
            Ok(now) => now,
            Err(_) if family == Family::V6 && !has_ipv6() => return Ok(()),
            Err(e) => return Err(e),
        };
        if !now.exists {
            return Ok(());
        }
        match restore(family, &rules::clear_script(family, &now)) {
            Ok(()) => return Ok(()),
            Err(e) => failure = e,
        }
    }
    Err(failure)
}

fn nft() -> Option<String> {
    exec::find("nft")
}

fn nft_run(script: &str) -> Result<(), String> {
    let program = nft().ok_or("there is no nft")?;
    exec::run(&program, &["-f", "-"], script).map(|_| ())
}

fn nft_list() -> Option<String> {
    exec::run(&nft()?, &["list", "table", "inet", rules::NFT_TABLE], "").ok()
}

fn nft_remove() -> Result<(), String> {
    match nft_list() {
        Some(_) => nft_run(&rules::nft_clear_script()),
        None => Ok(()),
    }
}

fn apply_nft(policy: &Policy) -> Result<Applied, String> {
    let (script, rules) = rules::nft_script(policy);
    nft_run(&script)?;
    // The new rules are already there, so there was no gap.
    let warnings = FAMILIES.iter().filter_map(|f| remove(*f).err()).collect();
    Ok(Applied { backend: Backend::Nft, rules, ipv6: has_ipv6(), warnings })
}

fn apply_iptables(policy: &Policy) -> Result<Applied, String> {
    let mut rules = install(policy, Family::V4)?;
    let mut warnings = Vec::new();
    let ipv6 = match install(policy, Family::V6) {
        Ok(n) => {
            rules += n;
            true
        }
        Err(_) if !has_ipv6() => false,
        Err(e) => {
            warnings.push(format!("IPv6 is not filtered by these rules: {e}"));
            false
        }
    };
    warnings.extend(nft_remove().err());
    Ok(Applied { backend: Backend::Iptables, rules, ipv6, warnings })
}

/// iptables goes first unless nft was asked for; whichever fails, the other one is tried.
pub fn apply(policy: &Policy, preferred: Backend) -> Result<Applied, String> {
    let engine = |backend| match backend {
        Backend::Iptables => apply_iptables(policy),
        Backend::Nft => apply_nft(policy),
    };
    let other = if preferred == Backend::Nft { Backend::Iptables } else { Backend::Nft };
    let mut applied = match engine(preferred) {
        Ok(applied) => applied,
        Err(first) => match engine(other) {
            Ok(mut applied) => {
                applied.warnings.insert(0, format!("{} was not used: {first}", preferred.name()));
                applied
            }
            Err(second) => return Err(format!("{first}; {second}")),
        },
    };
    applied.warnings.splice(0..0, policy.warnings.iter().cloned());
    // A connection that was already open would only stall: closed, the app knows at once.
    applied.warnings.extend(cut(policy).err());
    Ok(applied)
}

/// Closes the connections that the policy does not let live.
fn cut(policy: &Policy) -> Result<(), String> {
    let mut list = sockets::connections()?;
    let addresses = Addresses::read().ok();
    list.retain(|s| policy.blocks(s.uid, addresses.as_ref().and_then(|a| a.iface(s.local.ip()))));
    if list.is_empty() {
        return Ok(());
    }
    sockets::kill(&list).map(|_| ())
}

pub fn clear() -> Result<(), String> {
    let results = [remove(Family::V4), remove(Family::V6), nft_remove()];
    let failures: Vec<String> = results.into_iter().filter_map(Result::err).collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

pub fn status() -> Result<Status, String> {
    let mode = |allowlist| if allowlist { Mode::Allowlist } else { Mode::Denylist };
    if let Some(list) = nft_list() {
        let (rules, allowlist) = rules::read_nft(&list);
        return Ok(Status { active: true, backend: Some(Backend::Nft), mode: mode(allowlist), rules });
    }
    if exec::find(Family::V4.save()).is_none() {
        let backend = nft().map(|_| Backend::Nft);
        return Ok(Status { active: false, backend, mode: Mode::Denylist, rules: 0 });
    }
    let v4 = read(Family::V4)?;
    let mut rules = v4.rules;
    if let Ok(v6) = read(Family::V6) {
        rules += v6.rules;
    }
    Ok(Status { active: v4.active(), backend: Some(Backend::Iptables), mode: mode(v4.allowlist), rules })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn policy(text: &str) -> Policy {
        Policy::from_json(&parse(text).unwrap()).unwrap()
    }

    /// The whole cycle with the real kernel. It needs root and iptables, and it runs in a network
    /// of its own that disappears with the test, so the one of the machine is never touched:
    /// sudo -E cargo test --locked -- --ignored
    #[test]
    #[ignore = "needs root"]
    #[allow(unsafe_code)]
    fn the_kernel_takes_the_rules_and_gives_them_back() {
        // SAFETY: it only moves this thread, and what it starts, to an empty network.
        let alone = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(alone, 0, "without a network of its own it does not go on");

        clear().unwrap();
        assert!(!status().unwrap().active);
        for backend in [Backend::Iptables, Backend::Nft, Backend::Iptables] {
            for (text, mode) in [
                (r#"{"mode":"denylist","wifi_blocked":[10147,10150],"mobile_blocked":[10147]}"#, Mode::Denylist),
                (r#"{"mode":"allowlist","wifi_allowed":[10180],"mobile_allowed":[10180,10181]}"#, Mode::Allowlist),
                (r#"{"mode":"denylist"}"#, Mode::Denylist),
            ] {
                // Twice: over nothing, or over the other engine, and over itself.
                for _ in 0..2 {
                    let applied = apply(&policy(text), backend).unwrap();
                    assert!(applied.warnings.is_empty(), "{:?}", applied.warnings);
                    assert_eq!(applied.backend, backend);
                    let now = status().unwrap();
                    assert!(now.active);
                    assert_eq!((now.backend, now.mode, now.rules), (Some(backend), mode, applied.rules));
                }
            }
        }
        // Somebody repeats our jump and puts a rule of theirs before it.
        restore(Family::V4, "*filter\n-A OUTPUT -j OM_FW_OUT\n-I OUTPUT 1 -p icmp -j ACCEPT\nCOMMIT\n").unwrap();
        apply(&policy(r#"{"mode":"denylist"}"#), Backend::Iptables).unwrap();
        let (script, _) = rules::apply_script(&policy(r#"{"mode":"denylist"}"#), Family::V4, &read(Family::V4).unwrap());
        assert!(!script.contains("OUTPUT"), "the jump is once and first: {script}");
        restore(Family::V4, "*filter\n-A OUTPUT -j OM_FW_OUT\nCOMMIT\n").unwrap();

        clear().unwrap();
        for family in FAMILIES {
            assert!(!read(family).unwrap().exists);
        }
        assert!(nft_list().is_none());
        clear().unwrap();
    }
}
