//! HWID spoofer traces: identifiers that disagree between Windows APIs,
//! placeholder or overridden IDs, and leftovers of spoofer / cheat tools.

use super::run_hidden;
use crate::model::*;
use serde::Deserialize;
use std::collections::HashMap;
use winreg::RegKey;
use winreg::enums::*;
use wmi::WMIConnection;

#[derive(Deserialize, Debug, Default)]
#[serde(rename_all = "PascalCase")]
struct Bios {
    serial_number: Option<String>,
    manufacturer: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(rename_all = "PascalCase")]
struct Board {
    serial_number: Option<String>,
    product: Option<String>,
    manufacturer: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(rename_all = "PascalCase")]
struct CsProduct {
    #[serde(rename = "UUID")]
    uuid: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
#[serde(rename_all = "PascalCase")]
struct Disk {
    model: Option<String>,
    serial_number: Option<String>,
}

fn q<T: for<'de> Deserialize<'de>>(con: &WMIConnection, sql: &str) -> Vec<T> {
    con.raw_query::<T>(sql).unwrap_or_default()
}

fn clean(s: &Option<String>) -> String {
    s.as_deref().unwrap_or("").trim().to_string()
}

fn norm_serial(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase()
}

const PLACEHOLDERS: &[&str] = &["", "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "SYSTEM SERIAL NUMBER", "NONE", "0", "N/A", "NOT APPLICABLE", "123456789"];

pub fn check(report: &mut Report) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    // --- SMBIOS identifiers via WMI ----------------------------------------
    match WMIConnection::new() {
        Ok(con) => {
            let bios: Bios = q::<Bios>(&con, "SELECT SerialNumber, Manufacturer FROM Win32_BIOS").into_iter().next().unwrap_or_default();
            let board: Board = q::<Board>(&con, "SELECT SerialNumber, Product, Manufacturer FROM Win32_BaseBoard").into_iter().next().unwrap_or_default();
            let csp: CsProduct = q::<CsProduct>(&con, "SELECT UUID, Name FROM Win32_ComputerSystemProduct").into_iter().next().unwrap_or_default();
            let disks: Vec<Disk> = q(&con, "SELECT Model, SerialNumber FROM Win32_DiskDrive");

            report.identifiers.push(("BIOS serial".into(), clean(&bios.serial_number)));
            report.identifiers.push(("BIOS vendor".into(), clean(&bios.manufacturer)));
            report.identifiers.push(("Motherboard".into(), format!("{} {}", clean(&board.manufacturer), clean(&board.product))));
            report.identifiers.push(("Motherboard serial".into(), clean(&board.serial_number)));
            report.identifiers.push(("System UUID".into(), clean(&csp.uuid)));
            report.identifiers.push(("System model".into(), clean(&csp.name)));
            for d in &disks {
                report.identifiers.push((format!("Disk serial ({})", clean(&d.model)), clean(&d.serial_number)));
            }

            let uuid = clean(&csp.uuid).to_ascii_uppercase();
            if uuid.is_empty() || uuid.chars().all(|c| c == '0' || c == '-') || uuid.chars().all(|c| c == 'F' || c == '-') {
                report.findings.push(
                    Finding::new(Severity::Medium, Category::Spoofer, "System UUID is blank or all zeros/Fs")
                        .reason("Spoofers often wipe the SMBIOS UUID. Some cheap boards also ship this way.")
                        .ev("UUID", uuid.clone()),
                );
            }
            for (label, val) in [("BIOS serial", clean(&bios.serial_number)), ("Motherboard serial", clean(&board.serial_number))] {
                if PLACEHOLDERS.contains(&val.to_ascii_uppercase().as_str()) {
                    report.notes.push(format!("{label} is a placeholder ('{val}'). Common on DIY motherboards; not counted."));
                }
            }

            // Disk serial from two different Windows storage APIs. A spoofer
            // that hooks one path often leaves the other untouched.
            let storage = WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Storage")
                .ok()
                .map(|c| q::<HashMap<String, wmi::Variant>>(&c, "SELECT SerialNumber, FriendlyName FROM MSFT_PhysicalDisk"))
                .unwrap_or_default();
            let storage_serials: Vec<String> = storage
                .iter()
                .filter_map(|m| match m.get("SerialNumber") {
                    Some(wmi::Variant::String(s)) => Some(norm_serial(s)),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect();
            if !storage_serials.is_empty() {
                for d in &disks {
                    let s = norm_serial(&clean(&d.serial_number));
                    if s.len() < 4 {
                        continue;
                    }
                    let matched = storage_serials.iter().any(|o| o.contains(&s) || s.contains(o.as_str()));
                    if !matched {
                        report.findings.push(
                            Finding::new(Severity::Medium, Category::Spoofer, format!("Disk serial mismatch: {}", clean(&d.model)))
                                .reason("The disk serial reported by Win32_DiskDrive does not match the Storage API. Disk serial spoofers hook one of these.")
                                .reason("(Guess) Some RAID / USB enclosures also report different serials.")
                                .ev("Win32_DiskDrive", clean(&d.serial_number))
                                .ev("MSFT_PhysicalDisk", storage_serials.join(", ")),
                        );
                    }
                }
            }

            // Registry copy of SMBIOS strings vs WMI.
            if let Ok(k) = hklm.open_subkey("HARDWARE\\DESCRIPTION\\System\\BIOS") {
                let reg_product: String = k.get_value("BaseBoardProduct").unwrap_or_default();
                let reg_maker: String = k.get_value("BaseBoardManufacturer").unwrap_or_default();
                let wmi_product = clean(&board.product);
                let wmi_maker = clean(&board.manufacturer);
                if !reg_product.is_empty() && !wmi_product.is_empty() && reg_product.trim() != wmi_product {
                    report.findings.push(
                        Finding::new(Severity::Medium, Category::Spoofer, "Motherboard model differs between registry and WMI")
                            .reason("Both come from the same SMBIOS table at boot. A difference means one was altered.")
                            .ev("Registry", reg_product.clone())
                            .ev("WMI", wmi_product.clone()),
                    );
                }
                if !reg_maker.is_empty() && !wmi_maker.is_empty() && reg_maker.trim() != wmi_maker {
                    report.findings.push(
                        Finding::new(Severity::Medium, Category::Spoofer, "Motherboard maker differs between registry and WMI")
                            .reason("Both come from the same SMBIOS table at boot. A difference means one was altered.")
                            .ev("Registry", reg_maker)
                            .ev("WMI", wmi_maker),
                    );
                }
            }
        }
        Err(e) => report.notes.push(format!("WMI unavailable: {e:?}. Hardware identifier checks skipped.")),
    }

    // --- Registry identifiers ----------------------------------------------
    let machine_guid: String = hklm
        .open_subkey("SOFTWARE\\Microsoft\\Cryptography")
        .and_then(|k| k.get_value("MachineGuid"))
        .unwrap_or_default();
    report.identifiers.push(("MachineGuid".into(), machine_guid.clone()));
    let valid_guid = machine_guid.len() == 36
        && machine_guid.chars().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
    if !valid_guid {
        report.findings.push(
            Finding::new(Severity::Medium, Category::Spoofer, "MachineGuid is missing or malformed")
                .reason("Windows always writes a well-formed GUID here. A broken value points to a sloppy spoofer.")
                .ev("MachineGuid", machine_guid),
        );
    }
    let hw_profile: String = hklm
        .open_subkey("SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001")
        .and_then(|k| k.get_value("HwProfileGuid"))
        .unwrap_or_default();
    report.identifiers.push(("HwProfileGuid".into(), hw_profile));

    // --- MAC address overrides ---------------------------------------------
    if let Ok(net) = hklm.open_subkey("SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}") {
        for sub in net.enum_keys().flatten() {
            let Ok(k) = net.open_subkey(&sub) else { continue };
            let addr: String = k.get_value("NetworkAddress").unwrap_or_default();
            if !addr.trim().is_empty() {
                let desc: String = k.get_value("DriverDesc").unwrap_or_default();
                report.findings.push(
                    Finding::new(Severity::Medium, Category::Spoofer, format!("MAC address overridden: {desc}"))
                        .reason("The adapter's MAC address was replaced by hand (NetworkAddress). HWID spoofers do this; a few users do it for networking reasons.")
                        .ev("NetworkAddress", addr),
                );
            }
        }
    }

    check_tool_traces(report);
}

const TOOL_KEYWORDS: &[(&str, Severity)] = &[
    ("PCILEECH", Severity::High),
    ("MEMPROCFS", Severity::High),
    ("LEECHCORE", Severity::High),
    ("FTD3XX", Severity::Medium),
    ("KDMAPPER", Severity::High),
    ("KDU.EXE", Severity::Medium),
    ("DRVMAP", Severity::High),
    ("SPOOF", Severity::High),
    ("HWID", Severity::Medium),
    ("CHEATENGINE", Severity::Medium),
    ("KMBOX", Severity::Medium),
    ("PHANTOMOVERLAY", Severity::High),
    ("FUSER", Severity::Medium),
];

fn keyword_hit(name: &str) -> Option<(&'static str, Severity)> {
    let up = name.to_ascii_uppercase().replace([' ', '-', '_'], "");
    TOOL_KEYWORDS.iter().find(|(k, _)| up.contains(k)).map(|(k, s)| (*k, *s))
}

/// Prefetch (programs run recently), running processes, and tool files in
/// common user folders.
fn check_tool_traces(report: &mut Report) {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    if let Ok(rd) = std::fs::read_dir(format!("{windir}\\Prefetch")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some((k, s)) = keyword_hit(&name) {
                let when = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .map(|t| chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                report.findings.push(
                    Finding::new(s, Category::Software, format!("Program was run: {}", name.split('-').next().unwrap_or(&name)))
                        .reason(format!("Windows Prefetch shows this program ran on this PC (matches '{k}')."))
                        .ev("Prefetch file", name.clone())
                        .ev("Last run (approx.)", when),
                );
            }
        }
    } else {
        report.notes.push("Prefetch folder not readable (run as administrator).".into());
    }

    if let Some(out) = run_hidden("tasklist", &["/fo", "csv", "/nh"]) {
        for line in out.lines() {
            let exe = line.split("\",\"").next().unwrap_or("").trim_matches('"');
            if let Some((k, s)) = keyword_hit(exe) {
                report.findings.push(
                    Finding::new(s, Category::Software, format!("Running process: {exe}"))
                        .reason(format!("Process name matches '{k}'.")),
                );
            }
        }
    }

    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let mut stack: Vec<(std::path::PathBuf, u32)> = ["Desktop", "Downloads", "Documents", "AppData\\Local\\Temp"]
        .iter()
        .map(|d| (std::path::Path::new(&home).join(d), 0))
        .collect();
    let mut seen = 0;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > 20_000 {
                return;
            }
            let path = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                if depth < 2 {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if !(lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".sys") || lower.ends_with(".zip") || lower.ends_with(".rar") || lower.ends_with(".bit") || lower.ends_with(".bin")) {
                continue;
            }
            if let Some((k, s)) = keyword_hit(&name) {
                report.findings.push(
                    Finding::new(s, Category::Software, format!("Tool file found: {name}"))
                        .reason(format!("File name matches '{k}' (DMA software, driver mapper or spoofer)."))
                        .ev("Path", path.display().to_string()),
                );
            }
        }
    }
}
