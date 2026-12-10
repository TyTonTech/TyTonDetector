//! Runs every check and builds the report. Windows only.

mod devices;
mod drivers;
mod events;
mod hardware;
mod overlay;
mod sig;
mod spoofer;

use crate::ids::IdDb;
use crate::trust::SignedIdIndex;
use crate::model::*;
use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::sync::Arc;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Runs a console tool without flashing a window; returns stdout.
pub(crate) fn run_hidden(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).creation_flags(CREATE_NO_WINDOW).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Heuristic for generated names like "xkqzvtbw" or "a8f3k2l9". Only used
/// on drivers without a trusted signature, since many real Windows drivers
/// have short, vowel-poor names (partmgr, dxgkrnl, mrxsmb20...).
pub(crate) fn looks_random(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.len() < 8 || n.len() > 32 || !n.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let letters: Vec<char> = n.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    let digits = n.len() - letters.len();
    let vowels = letters.iter().filter(|c| "aeiou".contains(**c)).count();
    // Count switches between letters and digits: "a8f3k2l9" switches a lot.
    let switches = n.as_bytes().windows(2).filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit()).count();
    (letters.len() >= 8 && vowels == 0) || (digits >= 3 && switches >= 5)
}

fn is_admin() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

fn os_install_date() -> Option<chrono::DateTime<chrono::Local>> {
    use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
    let secs: u32 = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .and_then(|k| k.get_value("InstallDate"))
        .ok()?;
    use chrono::TimeZone;
    chrono::Local.timestamp_opt(secs as i64, 0).single()
}

pub fn run_scan(db: Arc<IdDb>, signed: Arc<SignedIdIndex>, user: &crate::trust::UserTrust, progress: impl Fn(&str, f32)) -> Report {
    let mut report = Report {
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        computer: std::env::var("COMPUTERNAME").unwrap_or_default(),
        is_admin: is_admin(),
        ..Default::default()
    };
    if !report.is_admin {
        report.notes.push("Not running as administrator: driver, event log and prefetch checks are limited.".into());
    }

    report.notes.push(format!("Signed driver ID index: {} hardware IDs from {} driver packages.", signed.ids.len(), signed.packages));
    progress("Enumerating devices…", 0.10);
    let devs = devices::enumerate_all();
    let ctx = hardware::Ctx { db: &db, signed: &signed, user, now: chrono::Local::now(), os_install: os_install_date() };
    if let Some(t) = ctx.os_install {
        report.identifiers.push(("Windows installed".into(), t.format("%Y-%m-%d").to_string()));
    }

    progress("Checking PCIe and USB devices…", 0.20);
    hardware::check_devices(&devs, &ctx, &mut report);

    progress("Reading device event history…", 0.35);
    let known: HashSet<String> = devs.iter().map(|d| d.instance_id.to_ascii_uppercase()).collect();
    match events::read_pnp_events(30) {
        Ok(evs) => {
            report.notes.push(format!("Read {} Kernel-PnP events from the last 30 days.", evs.len()));
            events::check(&evs, &known, &signed, &mut report);
        }
        Err(e) => report.notes.push(format!("Kernel-PnP event log unreadable: {e}")),
    }

    progress("Checking loaded kernel drivers and signatures…", 0.50);
    drivers::check_loaded(&mut report, user);
    progress("Checking driver services and boot settings…", 0.75);
    drivers::check_services(&mut report, user);
    drivers::check_boot_config(&mut report);

    progress("Looking for cheat overlays…", 0.80);
    overlay::check_windows(&mut report, user);
    overlay::check_monitors(&devs, &mut report);

    progress("Looking for HWID spoofer traces…", 0.87);
    spoofer::check(&mut report);

    progress("Scoring…", 0.97);
    report.history.sort_by(|a, b| b.when.cmp(&a.when));
    report.history.dedup_by(|a, b| a.when == b.when && a.instance_id == b.instance_id);
    report.findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    report.likelihood = likelihood(&report.findings);
    report.pci.sort_by(|a, b| b.flagged.cmp(&a.flagged).then(b.present.cmp(&a.present)).then(a.name.cmp(&b.name)));
    report.drivers.sort_by(|a, b| b.flagged.cmp(&a.flagged).then(a.name.cmp(&b.name)));
    progress("Done", 1.0);
    report
}
