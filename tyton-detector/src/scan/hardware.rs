//! Device checks: fake / FPGA PCIe devices, DMA data-link USB chips,
//! input-spoofing boards and recently unplugged hardware.

use super::devices::DeviceInfo;
use crate::ids::{Bus, IdDb};
use crate::model::*;
use chrono::{DateTime, Duration, Local};

/// USB bridge chips used by DMA cards to send captured memory to a second PC.
const DMA_LINK_USB: &[(u16, u16, &str, Severity)] = &[
    (0x0403, 0x601F, "FTDI FT601 USB3 FIFO bridge (used by Screamer / Captain / most DMA cards)", Severity::Critical),
    (0x0403, 0x601E, "FTDI FT600 USB3 FIFO bridge (used by DMA cards)", Severity::Critical),
];

/// Microcontroller boards commonly used as mouse/keyboard input spoofers
/// (KMBox-style, Arduino "aim" boards). Legit hobby use is common, so low weight.
const INPUT_SPOOF_USB: &[(u16, Option<u16>, &str)] = &[
    (0x2341, Some(0x8036), "Arduino Leonardo (USB HID capable)"),
    (0x2341, Some(0x8037), "Arduino Micro (USB HID capable)"),
    (0x2341, Some(0x8032), "Arduino Due (USB HID capable)"),
    (0x2A03, Some(0x8036), "Arduino Leonardo clone"),
    (0x1B4F, None, "SparkFun Pro Micro (USB HID capable)"),
    (0x16C0, Some(0x0486), "Teensy (raw HID)"),
    (0x16C0, Some(0x0487), "Teensy (serial + HID)"),
    (0x1A86, Some(0xE129), "WCH CH9329 serial-to-HID chip (used by KMBox-style devices)"),
    (0x1A86, Some(0xE6E1), "WCH CH9350 HID chip (used by KMBox-style devices)"),
];

pub struct Ctx<'a> {
    pub db: &'a IdDb,
    pub signed: &'a crate::trust::SignedIdIndex,
    pub user: &'a crate::trust::UserTrust,
    pub now: DateTime<Local>,
    pub os_install: Option<DateTime<Local>>,
}

impl Ctx<'_> {
    fn within(&self, t: Option<DateTime<Local>>, days: i64) -> bool {
        t.map(|t| self.now - t < Duration::days(days)).unwrap_or(false)
    }
    /// True when a device was set up together with Windows itself
    /// (everything looks "new" right after a fresh install).
    fn installed_with_os(&self, t: Option<DateTime<Local>>) -> bool {
        match (t, self.os_install) {
            (Some(t), Some(os)) => (t - os).num_hours().abs() < 36,
            _ => false,
        }
    }
}

fn fmt(t: Option<DateTime<Local>>) -> String {
    t.map(|t| t.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
}

fn hex_after(s: &str, key: &str, len: usize) -> Option<String> {
    let up = s.to_ascii_uppercase();
    let i = up.find(key)? + key.len();
    let h: String = up[i..].chars().take_while(|c| c.is_ascii_hexdigit()).take(len).collect();
    (h.len() == len).then_some(h)
}

fn map_sev(s: tyton_hwid::Severity) -> Severity {
    match s {
        tyton_hwid::Severity::Info => Severity::Info,
        tyton_hwid::Severity::Low => Severity::Low,
        tyton_hwid::Severity::Medium => Severity::Medium,
        tyton_hwid::Severity::High => Severity::High,
        tyton_hwid::Severity::Critical => Severity::Critical,
    }
}

fn lower(s: Severity) -> Severity {
    match s {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        _ => Severity::Info,
    }
}

/// True when the device's history row is just a child of a real device
/// (HID collections, USB interfaces) and would only add noise.
fn is_child_entry(d: &DeviceInfo) -> bool {
    let up = d.instance_id.to_ascii_uppercase();
    up.starts_with("HID\\") || up.contains("&MI_") || up.contains("&COL") || up.contains("&IG_") || up.starts_with("USB\\ROOT_HUB")
}

pub fn check_devices(devs: &[DeviceInfo], ctx: &Ctx, report: &mut Report) {
    for d in devs {
        match d.enumerator().as_str() {
            "PCI" => check_pci(d, ctx, report),
            "USB" | "FTDIBUS" => check_usb(d, ctx, report),
            _ => {}
        }
        let bus = d.enumerator();
        if matches!(bus.as_str(), "PCI" | "USB" | "FTDIBUS" | "THUNDERBOLT" | "USB4") && !is_child_entry(d) {
            if ctx.within(d.last_removal, 30) {
                report.history.push(HistoryRow {
                    when: fmt(d.last_removal),
                    event: "Unplugged / removed".into(),
                    name: d.name.clone(),
                    instance_id: d.instance_id.clone(),
                    source: "Device properties".into(),
                });
            }
            if ctx.within(d.first_install, 30) && !ctx.installed_with_os(d.first_install) {
                report.history.push(HistoryRow {
                    when: fmt(d.first_install),
                    event: "First connected".into(),
                    name: d.name.clone(),
                    instance_id: d.instance_id.clone(),
                    source: "Device properties".into(),
                });
            }
        }
    }
}

/// Generic Windows services that say nothing about a vendor driver.
const GENERIC_SERVICES: &[&str] = &["", "pci", "msisadrv", "acpi", "pcip"];

/// How a PCI device's identity was confirmed by signed drivers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Trust {
    None,
    /// Its VEN/DEV pair is named in a signed Windows driver package.
    SignedId,
    /// A signed vendor driver matched this exact VEN/DEV and is running fine.
    DriverRunning,
    /// The user marked it trusted.
    User,
}

fn check_pci(d: &DeviceInfo, ctx: &Ctx, report: &mut Report) {
    let hw = d.primary_hwid();
    let ven = hex_after(hw, "VEN_", 4).unwrap_or_default();
    let dev = hex_after(hw, "DEV_", 4).unwrap_or_default();
    let subsys = hex_after(hw, "SUBSYS_", 8).unwrap_or_default();
    let v = u16::from_str_radix(&ven, 16).ok();
    let dv = u16::from_str_radix(&dev, 16).ok();
    let look = v.map(|v| ctx.db.lookup(Bus::Pci, v, dv));
    let short_id = format!("PCI\\VEN_{ven}&DEV_{dev}");

    // --- How much do signed drivers vouch for this ID? -------------------
    let signed_inf = match (v, dv) {
        (Some(v), Some(dv)) => ctx.signed.lookup("PCI", v, dv).map(str::to_string),
        _ => None,
    };
    let svc = d.service.to_ascii_lowercase();
    let vendor_driver = !GENERIC_SERVICES.contains(&svc.as_str());
    let exact_match = d.matching_id.to_ascii_uppercase().contains("&DEV_");
    let mut trust = Trust::None;
    if signed_inf.is_some() {
        trust = Trust::SignedId;
    }
    if d.present && d.problem_code == 0 && vendor_driver && exact_match {
        trust = Trust::DriverRunning;
    }
    if ctx.user.has_hwid(hw) || ctx.user.has_hwid(&short_id) {
        trust = Trust::User;
    }

    let mut sev = Severity::Info;
    let mut f = Finding::new(Severity::Info, Category::PcieDevice, if d.name.is_empty() { hw.to_string() } else { d.name.clone() })
        .ev("Instance ID", d.instance_id.clone())
        .ev("Hardware ID", hw.to_string())
        .ev("Location", d.location.clone())
        .ev("Driver", format!("{} {}", d.service, d.driver_version).trim().to_string())
        .ev("Driver provider", d.driver_provider.clone())
        .ev("Driver matched on", d.matching_id.clone())
        .ev("Signed driver package naming this ID", signed_inf.clone().unwrap_or_default())
        .ev("First installed", fmt(d.first_install))
        .ev("Last arrival", fmt(d.last_arrival))
        .ev("Last removal", fmt(d.last_removal))
        .hwid(short_id.clone());
    let bump = |s: Severity, sev: &mut Severity| {
        if s > *sev {
            *sev = s
        }
    };

    let ids: Vec<&str> = d.hardware_ids.iter().chain(d.compatible_ids.iter()).map(String::as_str).collect();
    if let Some(id) = tyton_hwid::HardwareId::from_id_list(ids) {
        let base_class = id.base_class();
        let mut obs = tyton_hwid::ObservedDevice::new(id);
        obs.os_name = (!d.name.is_empty()).then(|| d.name.clone());
        if d.present {
            obs.driver = if d.service.is_empty() {
                tyton_hwid::DriverInfo::NoDriver
            } else {
                tyton_hwid::DriverInfo::Service(d.service.clone())
            };
            obs.problem_code = Some(d.problem_code);
        }
        // Bridges, system peripherals, RAM controllers and signal processors
        // run on Windows' generic drivers and have vague names. Name/driver
        // heuristics don't apply to them.
        let infrastructure = matches!(base_class, Some(0x06 | 0x08 | 0x11 | 0x13));
        // Memory controllers (05) keep the name/driver rules except ClassMismatch
        // checks, which matter: DMA firmware often reports class 05.
        let memory_ctrl = base_class == Some(0x05);
        obs.signed_vendor_driver = Some(trust >= Trust::SignedId);
        let verdict = tyton_hwid::verify(&ctx.db.dbs, &obs);
        use tyton_hwid::FindingCode as C;
        for vf in &verdict.findings {
            let mut s = map_sev(vf.severity);
            match vf.code {
                // Never softened: these are the DMA signatures themselves.
                C::DmaSignature | C::InvalidVendorId => {}
                C::DriverProblem if d.problem_code == 22 => {
                    report.notes.push(format!("{} is disabled in Device Manager (code 22). Not counted.", d.name));
                    continue;
                }
                C::ClassMismatch | C::OsNameMismatch | C::NoDriverForKnownDevice if infrastructure => continue,
                C::OsNameMismatch | C::NoDriverForKnownDevice if memory_ctrl => continue,
                C::UnknownDevice | C::UnknownSubsystemVendor | C::ZeroSubsystem | C::SubsystemNotListed | C::EmulationTarget
                    if trust >= Trust::SignedId =>
                {
                    continue;
                }
                C::ClassMismatch | C::OsNameMismatch | C::NoDriverForKnownDevice | C::DriverProblem if trust >= Trust::DriverRunning => continue,
                _ => {}
            }
            if trust == Trust::User && !matches!(vf.code, C::DmaSignature | C::InvalidVendorId) {
                continue;
            }
            if vf.confidence == tyton_hwid::Confidence::Guess {
                s = lower(s);
            }
            if !d.present && s > Severity::Info {
                s = lower(s);
            }
            if s > Severity::Info {
                f = f.reason(format!("{}: {} ({:?})", vf.title, vf.detail, vf.confidence));
                bump(s, &mut sev);
            }
        }
    }

    // Recency only matters for devices nothing vouches for.
    if trust < Trust::DriverRunning {
        if d.present {
            if ctx.within(d.first_install, 14) && !ctx.installed_with_os(d.first_install) {
                f = f.reason("PCIe device first appeared in the last 14 days and no signed vendor driver is running it.");
                bump(Severity::Low, &mut sev);
            }
        } else if ctx.within(d.last_removal, 14) && trust < Trust::SignedId {
            f = f.reason("Unrecognised PCIe device was removed in the last 14 days. DMA cards are often pulled before checks.");
            bump(Severity::Medium, &mut sev);
        }
    }

    let trust_label = match trust {
        Trust::None => "",
        Trust::SignedId => "ID in signed driver package",
        Trust::DriverRunning => "Signed vendor driver running",
        Trust::User => "Trusted by you",
    };
    report.pci.push(PciRow {
        name: d.name.clone(),
        instance_id: d.instance_id.clone(),
        vendor_id: ven.clone(),
        device_id: dev.clone(),
        subsys,
        db_vendor: look.as_ref().and_then(|l| l.vendor_name.clone()),
        db_device: look.as_ref().and_then(|l| l.device_name.clone()),
        present: d.present,
        class: d.class.clone(),
        driver: d.service.clone(),
        problem_code: d.problem_code,
        flagged: sev > Severity::Info,
        trust: trust_label.to_string(),
    });

    if sev > Severity::Info {
        f.severity = sev;
        if !d.present {
            f.category = Category::UnpluggedDevice;
        }
        report.findings.push(f);
    }
}

fn check_usb(d: &DeviceInfo, ctx: &Ctx, report: &mut Report) {
    let hw = d.primary_hwid();
    let (Some(vid), Some(pid)) = (hex_after(hw, "VID_", 4), hex_after(hw, "PID_", 4)) else {
        return;
    };
    let v = u16::from_str_radix(&vid, 16).unwrap_or(0);
    let p = u16::from_str_radix(&pid, 16).unwrap_or(0);
    // Only judge the parent USB device, not each interface (MI_xx) twice.
    if hw.to_ascii_uppercase().contains("&MI_") {
        return;
    }
    let base = |sev: Severity, what: &str| {
        let present_txt = if d.present { "Connected now" } else { "Not connected now (seen before)" };
        Finding::new(sev, if d.present { Category::UsbDevice } else { Category::UnpluggedDevice }, if d.name.is_empty() { what.to_string() } else { d.name.clone() })
            .ev("Instance ID", d.instance_id.clone())
            .ev("Hardware ID", hw.to_string())
            .ev("Status", present_txt.to_string())
            .ev("First connected", fmt(d.first_install))
            .ev("Last arrival", fmt(d.last_arrival))
            .ev("Last removal", fmt(d.last_removal))
            .hwid(format!("USB\\VID_{vid}&PID_{pid}"))
    };

    if let Some((_, _, what, sev)) = DMA_LINK_USB.iter().find(|(a, b, _, _)| *a == v && *b == p) {
        // Present = card attached now. Seen in the last 30 days still matters a lot.
        let s = if d.present {
            *sev
        } else if ctx.within(d.last_removal.or(d.last_arrival), 30) {
            Severity::High
        } else {
            Severity::Medium
        };
        report.findings.push(base(s, what).reason(format!("{what}.")).reason(
            "This chip is how a DMA card streams memory to a second computer. It has very few other uses on a gaming PC.",
        ));
        return;
    }

    if ctx.user.has_hwid(hw) {
        return;
    }
    if let Some((_, _, what)) = INPUT_SPOOF_USB.iter().find(|(a, b, _)| *a == v && b.map_or(true, |b| b == p)) {
        let s = if d.present || ctx.within(d.last_removal.or(d.last_arrival), 30) { Severity::Low } else { Severity::Info };
        if s > Severity::Info {
            report.findings.push(
                base(s, what)
                    .reason(format!("{what}."))
                    .reason("Boards like this can act as a hardware mouse/keyboard (used by KMBox-style aim tools, often paired with DMA). Also common for legit hobby projects."),
            );
        }
    }
}
