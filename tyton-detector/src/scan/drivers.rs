//! Kernel driver checks: loaded drivers, their signatures, known abused
//! drivers, leftover driver services and the boot configuration.

use super::looks_random;
use super::sig::SigStatus;
use crate::trust::{self, UserTrust};
use crate::model::*;
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
use winreg::RegKey;
use winreg::enums::*;

/// Drivers with known abuse in cheats (mapping unsigned cheat drivers or
/// reading memory). Several also ship with legit tools, hence the mixed severity.
const KNOWN_DRIVERS: &[(&str, Severity, &str)] = &[
    ("iqvw64e.sys", Severity::High, "Intel network diagnostic driver abused by kdmapper to load unsigned cheat drivers"),
    ("dbk64.sys", Severity::High, "Cheat Engine kernel driver"),
    ("dbk32.sys", Severity::High, "Cheat Engine kernel driver"),
    ("capcom.sys", Severity::High, "Capcom driver abused to run kernel code"),
    ("kprocesshacker.sys", Severity::Medium, "Process Hacker kernel driver (reads other processes' memory)"),
    ("gdrv.sys", Severity::Medium, "Gigabyte driver abused by driver mappers (also used by Gigabyte tools)"),
    ("mhyprot2.sys", Severity::Medium, "Genshin anti-cheat driver abused to kill/read processes (legit if Genshin is installed)"),
    ("mhyprot3.sys", Severity::Medium, "Genshin anti-cheat driver abused to kill/read processes (legit if Genshin is installed)"),
    ("physmem.sys", Severity::Medium, "Raw physical memory access driver"),
    ("winio64.sys", Severity::Low, "Raw port/memory access driver (used by some hardware tools)"),
    ("inpoutx64.sys", Severity::Low, "Raw port/memory access driver (used by some hardware tools)"),
    ("rtcore64.sys", Severity::Low, "MSI Afterburner driver, known vulnerable and abused by mappers"),
    ("asrdrv106.sys", Severity::Low, "ASRock driver, known vulnerable"),
    ("eneio64.sys", Severity::Low, "RGB controller driver, known vulnerable"),
    ("winring0x64.sys", Severity::Low, "WinRing0, known vulnerable (used by many fan/RGB tools)"),
    ("atillk64.sys", Severity::Low, "ATI diagnostic driver, known vulnerable"),
];

const CHEAT_KEYWORDS: &[&str] = &["spoof", "hwid", "kdmapper", "drvmap", "mapper", "cheatengine", "leech", "memprocfs", "bypass", "unban"];

fn normalize_path(p: &str) -> String {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let lower = p.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\systemroot\\") {
        format!("{sysroot}\\{}", &p[p.len() - rest.len()..])
    } else if let Some(rest) = p.strip_prefix("\\??\\") {
        rest.to_string()
    } else if lower.starts_with("system32\\") {
        format!("{sysroot}\\{p}")
    } else if lower.starts_with("\\windows\\") {
        format!("C:{p}")
    } else {
        p.to_string()
    }
}

fn loaded_drivers() -> Vec<String> {
    let mut bases = vec![std::ptr::null_mut(); 2048];
    let mut needed = 0u32;
    unsafe {
        if EnumDeviceDrivers(bases.as_mut_ptr(), (bases.len() * std::mem::size_of::<usize>()) as u32, &mut needed).is_err() {
            return Vec::new();
        }
    }
    let n = (needed as usize / std::mem::size_of::<usize>()).min(bases.len());
    let mut out = Vec::new();
    for b in &bases[..n] {
        let mut buf = [0u16; 1024];
        let len = unsafe { GetDeviceDriverFileNameW(*b, &mut buf) } as usize;
        if len > 0 {
            out.push(normalize_path(&String::from_utf16_lossy(&buf[..len])));
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn check_loaded(report: &mut Report, user: &UserTrust) {
    let paths = loaded_drivers();
    if paths.is_empty() {
        report.notes.push("Could not list loaded kernel drivers (run as administrator).".into());
        return;
    }
    let mut unchecked = 0;
    for path in &paths {
        let file = path.rsplit('\\').next().unwrap_or(path).to_string();
        let lfile = file.to_ascii_lowercase();
        let lpath = path.to_ascii_lowercase();
        let sig = super::sig::verify_file(path);
        let signer = sig.signer.clone();
        let valid = sig.status == SigStatus::Valid;
        let trusted_sig = valid && trust::trusted_signer(&signer);
        let good_tool = trust::known_good_driver(&lfile);
        if sig.status == SigStatus::Unreadable {
            unchecked += 1;
        }
        let mut f = Finding::new(Severity::Info, Category::Driver, file.clone())
            .ev("Path", path.clone())
            .ev("Signature", format!("{}{}", sig.status.label(), if sig.via_catalog { " (catalog)" } else { "" }))
            .ev("Signer", signer.clone())
            .ev("Known as", good_tool.unwrap_or_default().to_string());
        let mut sev = Severity::Info;
        let mut bump = |s: Severity| {
            if s > sev {
                sev = s
            }
        };

        match &sig.status {
            SigStatus::Valid => {}
            SigStatus::NotSigned => {
                f = f.reason("Loaded kernel driver is NOT signed. Windows normally refuses these; it was likely loaded by a driver mapper or with test signing.");
                bump(Severity::High);
            }
            SigStatus::HashMismatch => {
                f = f.reason("Driver file was modified after it was signed.");
                bump(Severity::High);
            }
            SigStatus::Untrusted(_) => {
                f = f.reason("Driver's signature does not chain to a trusted root (self-signed, test or revoked certificate).");
                bump(Severity::High);
            }
            SigStatus::Unreadable => {
                f = f.reason("Driver is loaded but its file no longer exists or cannot be opened (deleted after loading).");
                bump(Severity::Medium);
            }
        }
        if ["\\users\\", "\\temp\\", "\\appdata\\", "\\downloads\\", "\\desktop\\"].iter().any(|d| lpath.contains(d)) {
            if valid && good_tool.is_some() {
                // e.g. HWiNFO / CPU-Z unpack their signed driver to %TEMP%.
            } else if valid {
                f = f.reason("Signed driver loaded from a user or temp folder. Some monitoring tools do this; cheat loaders do too.");
                bump(Severity::Low);
            } else {
                f = f.reason("Unsigned driver loaded from a user or temp folder.");
                bump(Severity::High);
            }
        }
        if let Some((_, s, why)) = KNOWN_DRIVERS.iter().find(|(n, _, _)| *n == lfile) {
            f = f.reason(format!("Known abused driver: {why}."));
            bump(*s);
        }
        if good_tool.is_none() && CHEAT_KEYWORDS.iter().any(|k| lfile.contains(k)) {
            f = f.reason("Driver name matches a cheat/spoofer keyword.");
            bump(Severity::High);
        }
        let stem = lfile.trim_end_matches(".sys");
        if !trusted_sig && looks_random(stem) {
            f = f.reason("Driver without a trusted signature has a random-looking name, a common trick to avoid name blacklists.");
            bump(Severity::Medium);
        }
        if user.has_driver(&lfile) && sev > Severity::Info {
            sev = Severity::Info;
        }
        report.drivers.push(DriverRow {
            name: file.clone(),
            path: path.clone(),
            signer: signer.clone(),
            status: sig.status.label(),
            flagged: sev > Severity::Info,
        });
        if sev > Severity::Info {
            f.severity = sev;
            report.findings.push(f);
        }
    }
    if unchecked > 0 {
        report.notes.push(format!("{unchecked} loaded drivers could not be opened for a signature check."));
    }
}

/// Driver services in the registry whose file is gone, or with suspicious names.
pub fn check_services(report: &mut Report, user: &UserTrust) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(services) = hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services") else {
        return;
    };
    for name in services.enum_keys().flatten() {
        let Ok(k) = services.open_subkey(&name) else { continue };
        let ty: u32 = k.get_value("Type").unwrap_or(0);
        if ty != 1 && ty != 2 {
            continue; // only kernel / file system drivers
        }
        let image: String = k.get_value("ImagePath").unwrap_or_default();
        let lname = name.to_ascii_lowercase();
        let mut reasons = Vec::new();
        let mut sev = Severity::Info;
        if trust::known_good_driver(&lname).is_some() || user.has_driver(&lname) {
            continue;
        }
        if CHEAT_KEYWORDS.iter().any(|kw| lname.contains(kw)) {
            reasons.push("Driver service name matches a cheat/spoofer keyword.".to_string());
            sev = Severity::High;
        }
        if lname == "ftdibus3" || lname == "ftd3xx" {
            reasons.push("FTDI FT60x (D3XX) driver installed. That is the USB3 chip DMA cards use. (Guess: on a gaming PC this is unusual.)".to_string());
            sev = sev.max(Severity::Medium);
        }
        if !image.is_empty() {
            let p = normalize_path(&image);
            if !std::path::Path::new(&p).exists() && looks_random(&lname) {
                reasons.push(format!("Random-named driver service points to a missing file ({p}). Typical leftover of a one-time driver loader."));
                sev = sev.max(Severity::Medium);
            }
        }
        if sev > Severity::Info {
            let mut f = Finding::new(sev, Category::Driver, format!("Service: {name}")).ev("ImagePath", image).ev("Type", ty.to_string());
            f.reasons = reasons;
            report.findings.push(f);
        }
    }
}

pub fn check_boot_config(report: &mut Report) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let opts: String = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Control")
        .and_then(|k| k.get_value("SystemStartOptions"))
        .unwrap_or_default();
    let up = opts.to_ascii_uppercase();
    report.identifiers.push(("Boot options".into(), opts.trim().to_string()));
    if up.contains("TESTSIGNING") {
        report.findings.push(
            Finding::new(Severity::High, Category::SystemConfig, "Test signing mode is ON")
                .reason("Windows will load unsigned drivers. Rarely needed outside driver development; cheats use it to load their drivers.")
                .ev("SystemStartOptions", opts.clone()),
        );
    }
    if up.contains("NOINTEGRITYCHECKS") || up.contains("DISABLE_INTEGRITY_CHECKS") {
        report.findings.push(
            Finding::new(Severity::High, Category::SystemConfig, "Driver integrity checks disabled")
                .reason("Driver signature enforcement is turned off at boot.")
                .ev("SystemStartOptions", opts.clone()),
        );
    }
    if up.contains("DEBUG") && !up.contains("NODEBUG") {
        report.findings.push(
            Finding::new(Severity::Medium, Category::SystemConfig, "Kernel debugging is enabled")
                .reason("A kernel debugger can read and patch any memory.")
                .ev("SystemStartOptions", opts.clone()),
        );
    }
    let hvci: u32 = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity")
        .and_then(|k| k.get_value("Enabled"))
        .unwrap_or(0);
    report.identifiers.push(("Memory integrity (HVCI)".into(), if hvci == 1 { "On" } else { "Off" }.into()));
    let blocklist: Option<u32> = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Control\\CI\\Config")
        .and_then(|k| k.get_value("VulnerableDriverBlocklistEnable"))
        .ok();
    if blocklist == Some(0) {
        report.findings.push(
            Finding::new(Severity::Low, Category::SystemConfig, "Vulnerable driver blocklist turned off")
                .reason("Microsoft's blocklist of abusable drivers was disabled by hand. Cheat loaders often require this."),
        );
    }
}
