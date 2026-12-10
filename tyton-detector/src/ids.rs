//! Hardware ID database: the public pci.ids and usb.ids lists.
//!
//! The lists are downloaded once and cached in %LOCALAPPDATA%\TyTonDetector.
//! A lookup tells whether a vendor/device ID pair is a real, registered
//! product. DMA cards either use unregistered IDs or copy a real device's IDs,
//! so "unknown" is a strong signal while "known" is not proof of innocence.

use std::path::PathBuf;
use std::time::Duration;
use tyton_hwid::{fetch, fetch::LoadOutcome, Databases, DbKind, Lookup};

pub fn kind(bus: Bus) -> DbKind {
    match bus {
        Bus::Pci => DbKind::Pci,
        Bus::Usb => DbKind::Usb,
    }
}

/// Loaded ID databases (pci.ids / usb.ids) from the tyton_hwid crate.
#[derive(Default)]
pub struct IdDb {
    pub dbs: Databases,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    Pci,
    Usb,
}

#[derive(Debug, Clone)]
pub struct LookupResult {
    pub bus: Bus,
    pub vendor_id: u16,
    pub device_id: Option<u16>,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    pub db_loaded: bool,
}

impl LookupResult {
    pub fn online_url(&self) -> String {
        let bus = if self.bus == Bus::Pci { "pci" } else { "usb" };
        match self.device_id {
            Some(d) => format!(
                "https://devicehunt.com/view/type/{bus}/vendor/{:04X}/device/{:04X}",
                self.vendor_id, d
            ),
            None => format!("https://devicehunt.com/view/type/{bus}/vendor/{:04X}", self.vendor_id),
        }
    }

    pub fn summary(&self) -> String {
        if !self.db_loaded {
            return "ID database not loaded (offline?). Use the online link to check.".into();
        }
        match (&self.vendor_name, self.device_id, &self.device_name) {
            (None, _, _) => "Vendor ID is NOT registered. Real hardware almost always uses a registered vendor.".into(),
            (Some(v), None, _) => format!("Vendor: {v}"),
            (Some(v), Some(_), None) => format!(
                "Vendor: {v}. Device ID is NOT listed for this vendor (could be new hardware, or a faked ID)."
            ),
            (Some(v), Some(_), Some(d)) => format!("Registered: {v} / {d}"),
        }
    }
}

pub fn cache_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("TyTonDetector").join("ids")
}

fn describe(name: &str, o: &LoadOutcome) -> String {
    match o {
        LoadOutcome::Downloaded => format!("{name}: downloaded fresh copy"),
        LoadOutcome::FromCache { .. } => format!("{name}: using cached copy"),
        LoadOutcome::StaleCache { error, .. } => format!("{name}: update failed ({error:?}), using older cached copy"),
        LoadOutcome::Unavailable(e) => format!("{name}: not available ({e:?}); hardware ID lookups are limited"),
    }
}

impl IdDb {
    /// Loads from cache (refreshed weekly); `force_update` re-downloads now.
    pub fn load(force_update: bool, log: &mut Vec<String>) -> IdDb {
        let max_age = if force_update { Duration::ZERO } else { Duration::from_secs(7 * 86400) };
        let (dbs, outcomes) = fetch::load_or_update(&cache_dir(), max_age);
        log.push(describe("pci.ids", &outcomes[0]));
        log.push(describe("usb.ids", &outcomes[1]));
        IdDb { dbs }
    }

    pub fn loaded(&self, bus: Bus) -> bool {
        self.dbs.get(kind(bus)).is_some()
    }

    pub fn lookup(&self, bus: Bus, vendor: u16, device: Option<u16>) -> LookupResult {
        let mut r = LookupResult {
            bus,
            vendor_id: vendor,
            device_id: device,
            vendor_name: None,
            device_name: None,
            db_loaded: false,
        };
        if let Some(db) = self.dbs.get(kind(bus)) {
            r.db_loaded = true;
            r.vendor_name = db.vendor(vendor).map(|v| v.name.clone());
            if let Some(d) = device {
                if let Lookup::Known { device, .. } = db.lookup(vendor, d, None) {
                    r.device_name = Some(device.to_string());
                }
            }
        }
        r
    }

    /// Accepts most ways people write an ID:
    /// "PCI\VEN_8086&DEV_15B8&SUBSYS...", "VEN_8086&DEV_15B8", "USB\VID_0403&PID_601F",
    /// "8086:15b8", "pci 8086 15b8", "usb 0403:601f".
    pub fn lookup_str(&self, input: &str) -> Option<LookupResult> {
        let (bus, v, d) = parse_hwid(input)?;
        Some(self.lookup(bus, v, d))
    }
}

pub fn parse_hwid(input: &str) -> Option<(Bus, u16, Option<u16>)> {
    let up = input.trim().to_ascii_uppercase();
    let hex4 = |s: &str| -> Option<u16> {
        let h: String = s.chars().take_while(|c| c.is_ascii_hexdigit()).take(4).collect();
        if h.len() == 4 { u16::from_str_radix(&h, 16).ok() } else { None }
    };
    let after = |key: &str| up.find(key).and_then(|i| hex4(&up[i + key.len()..]));
    if let Some(v) = after("VEN_") {
        return Some((Bus::Pci, v, after("DEV_")));
    }
    if let Some(v) = after("VID_") {
        return Some((Bus::Usb, v, after("PID_")));
    }
    if let Some(v) = after("VID&") {
        // Bluetooth/HID style "VID&0002045E_PID&..." – take the last 4 digits.
        let i = up.find("VID&")? + 4;
        let s: String = up[i..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        let v2 = if s.len() >= 4 { u16::from_str_radix(&s[s.len() - 4..], 16).ok() } else { Some(v) };
        return Some((Bus::Usb, v2?, after("PID&")));
    }
    let bus = if up.starts_with("USB") { Bus::Usb } else { Bus::Pci };
    let parts: Vec<&str> = up
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter(|p| p.len() == 4)
        .collect();
    match parts.as_slice() {
        [v] => Some((bus, u16::from_str_radix(v, 16).ok()?, None)),
        [v, d, ..] => Some((bus, u16::from_str_radix(v, 16).ok()?, u16::from_str_radix(d, 16).ok())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ids() {
        assert_eq!(parse_hwid("PCI\\VEN_10EE&DEV_0666&SUBSYS_000710EE"), Some((Bus::Pci, 0x10EE, Some(0x0666))));
        assert_eq!(parse_hwid("usb\\vid_0403&pid_601f"), Some((Bus::Usb, 0x0403, Some(0x601F))));
        assert_eq!(parse_hwid("8086:15b8"), Some((Bus::Pci, 0x8086, Some(0x15B8))));
        assert_eq!(parse_hwid("usb 0403 601f"), Some((Bus::Usb, 0x0403, Some(0x601F))));
    }

}
