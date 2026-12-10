//! Trusted lists: what the scanner treats as known-good.
//!
//! Three layers:
//! 1. Built-in lists in this file (trusted driver signers, anti-cheat and
//!    hardware-tool drivers).
//! 2. The signed hardware ID index: every PCI/USB hardware ID named by a
//!    driver package in the Windows Driver Store. Windows only stages signed
//!    packages, so this is a large local list (usually tens of thousands of
//!    IDs) of hardware that some vendor shipped a signed driver for.
//! 3. The user's own list (trusted.json), filled with the "Trust" button.
//!
//! Trust lowers ID-based and "recently added" findings. It never hides
//! FPGA/DMA watchlist hits: DMA firmware can copy a trusted card's IDs.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("TyTonDetector")
}

/// Signers whose valid signatures we treat as trusted (matched as substrings
/// of the certificate's display name).
pub const TRUSTED_SIGNERS: &[&str] = &[
    "Microsoft Windows",
    "Microsoft Corporation",
    "Microsoft Windows Hardware Compatibility Publisher",
    "Microsoft Windows Early Launch Anti-malware Publisher",
    "Microsoft Windows Third Party Component",
    "Intel",
    "Advanced Micro Devices",
    "AMD",
    "NVIDIA",
    "Realtek",
    "Qualcomm",
    "MediaTek",
    "Broadcom",
    "Marvell",
    "Samsung",
    "Western Digital",
    "Logitech",
    "Razer",
    "Corsair",
    "SteelSeries",
    "ASUSTeK",
    "Gigabyte",
    "GIGA-BYTE",
    "Micro-Star",
    "ASRock",
    "Epic Games",
    "Riot Games",
    "BattlEye",
    "Valve",
];

/// Kernel drivers of anti-cheats and common hardware tools. Valid signature
/// still required; these only stop "loaded from temp" / name heuristics.
pub const KNOWN_GOOD_DRIVERS: &[(&str, &str)] = &[
    ("easyanticheat", "Easy Anti-Cheat"),
    ("bedaisy", "BattlEye"),
    ("vgk", "Riot Vanguard"),
    ("faceit", "FACEIT anti-cheat"),
    ("eseadriver", "ESEA anti-cheat"),
    ("atvi-randgrid", "Ricochet (Call of Duty) anti-cheat"),
    ("randgrid", "Ricochet (Call of Duty) anti-cheat"),
    ("ace-base", "ACE anti-cheat"),
    ("ace-game", "ACE anti-cheat"),
    ("nprotect", "nProtect GameGuard"),
    ("xhunter", "XIGNCODE3"),
    ("hwinfo", "HWiNFO hardware monitor"),
    ("cpuz", "CPU-Z"),
    ("gpu-z", "GPU-Z"),
    ("gpuz", "GPU-Z"),
    ("aida64", "AIDA64"),
    ("libreHardwareMonitor", "LibreHardwareMonitor"),
    ("aquacomputer", "Aquasuite"),
    ("ryzenmaster", "AMD Ryzen Master"),
    ("amdryzenmaster", "AMD Ryzen Master"),
    ("iqvw64e_xtu", "Intel XTU"),
    ("xtucli", "Intel XTU"),
    ("vboxdrv", "VirtualBox"),
    ("vmci", "VMware"),
    ("npcap", "Npcap"),
];

/// Driver service names that belong to anti-cheats (never treated as cheats
/// even though they contain words like "cheat").
pub const ANTICHEAT_SERVICES: &[&str] = &[
    "easyanticheat",
    "easyanticheat_eos",
    "easyanticheat_eossys",
    "easyanticheatsys",
    "beservice",
    "bedaisy",
    "vgc",
    "vgk",
    "faceit",
    "faceitservice",
    "esea",
    "pnkbstra",
    "pnkbstrb",
    "atvi-randgrid_sr",
    "randgrid",
];

pub fn known_good_driver(file_or_service: &str) -> Option<&'static str> {
    let l = file_or_service.to_ascii_lowercase();
    KNOWN_GOOD_DRIVERS
        .iter()
        .find(|(k, _)| l.contains(&k.to_ascii_lowercase()))
        .map(|(_, v)| *v)
        .or_else(|| ANTICHEAT_SERVICES.iter().any(|a| l.starts_with(a)).then_some("Anti-cheat"))
}

pub fn trusted_signer(signer: &str) -> bool {
    !signer.is_empty() && TRUSTED_SIGNERS.iter().any(|s| signer.contains(s))
}

// ---------------------------------------------------------------------------
// User trust list
// ---------------------------------------------------------------------------

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct UserTrust {
    /// Hardware IDs (upper case, as shown in findings).
    pub hwids: Vec<String>,
    /// Driver file names or service names (lower case).
    pub drivers: Vec<String>,
}

impl UserTrust {
    fn path() -> PathBuf {
        data_dir().join("trusted.json")
    }
    pub fn load() -> UserTrust {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
    pub fn save(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir())?;
        std::fs::write(Self::path(), serde_json::to_string_pretty(self).unwrap_or_default())
    }
    pub fn has_hwid(&self, id: &str) -> bool {
        let up = id.to_ascii_uppercase();
        self.hwids.iter().any(|h| up.starts_with(h.as_str()))
    }
    pub fn has_driver(&self, name: &str) -> bool {
        let l = name.to_ascii_lowercase();
        self.drivers.iter().any(|d| *d == l)
    }
}

// ---------------------------------------------------------------------------
// Signed hardware ID index from the Windows Driver Store
// ---------------------------------------------------------------------------

/// Keys look like "PCI:8086:15B8" or "USB:0403:6001"; value = an INF naming it.
#[derive(Default)]
pub struct SignedIdIndex {
    pub ids: HashMap<String, String>,
    pub packages: usize,
}

pub fn key(bus: &str, v: u16, d: u16) -> String {
    format!("{bus}:{v:04X}:{d:04X}")
}

fn decode(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let w: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&w)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn hex4(s: &[u8]) -> Option<u16> {
    let t = std::str::from_utf8(s.get(..4)?).ok()?;
    if t.chars().all(|c| c.is_ascii_hexdigit()) { u16::from_str_radix(t, 16).ok() } else { None }
}

/// Extracts every VEN_xxxx&DEV_xxxx and VID_xxxx&PID_xxxx pair from INF text.
pub fn extract_ids(text: &str, out: &mut HashSet<String>) {
    let up = text.to_ascii_uppercase();
    let b = up.as_bytes();
    let mut i = 0;
    while i + 17 <= b.len() {
        if &b[i..i + 4] == b"VEN_" && &b[i + 8..i + 13] == b"&DEV_" {
            if let (Some(v), Some(d)) = (hex4(&b[i + 4..]), hex4(&b[i + 13..])) {
                out.insert(key("PCI", v, d));
            }
            i += 17;
            continue;
        }
        if &b[i..i + 4] == b"VID_" && &b[i + 8..i + 13] == b"&PID_" {
            if let (Some(v), Some(d)) = (hex4(&b[i + 4..]), hex4(&b[i + 13..])) {
                out.insert(key("USB", v, d));
            }
            i += 17;
            continue;
        }
        i += 1;
    }
}

impl SignedIdIndex {
    fn cache_path() -> PathBuf {
        data_dir().join("signed_ids.tsv")
    }

    /// Builds (or loads from cache) the index of hardware IDs named in the
    /// Driver Store and the inbox INF folder.
    pub fn load_or_build(log: &mut Vec<String>) -> SignedIdIndex {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let repo = PathBuf::from(&windir).join("System32\\DriverStore\\FileRepository");
        let inbox = PathBuf::from(&windir).join("INF");
        let dirs: Vec<PathBuf> = std::fs::read_dir(&repo).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        let fingerprint = format!(
            "{}:{}",
            dirs.len(),
            dirs.iter()
                .filter_map(|d| std::fs::metadata(d).and_then(|m| m.modified()).ok())
                .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .max()
                .unwrap_or(0)
        );

        if let Ok(cached) = std::fs::read_to_string(Self::cache_path()) {
            let mut lines = cached.lines();
            if lines.next() == Some(fingerprint.as_str()) {
                let mut idx = SignedIdIndex { packages: dirs.len(), ..Default::default() };
                for l in lines {
                    if let Some((k, v)) = l.split_once('\t') {
                        idx.ids.insert(k.to_string(), v.to_string());
                    }
                }
                log.push(format!("Signed driver ID index: {} IDs from {} packages (cached)", idx.ids.len(), idx.packages));
                return idx;
            }
        }

        let mut idx = SignedIdIndex { packages: dirs.len(), ..Default::default() };
        let mut infs: Vec<PathBuf> = Vec::new();
        for d in &dirs {
            if let Ok(rd) = std::fs::read_dir(d) {
                infs.extend(rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("inf"))));
            }
        }
        if let Ok(rd) = std::fs::read_dir(&inbox) {
            infs.extend(rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("inf"))));
        }
        for inf in &infs {
            let Ok(bytes) = std::fs::read(inf) else { continue };
            let mut found = HashSet::new();
            extract_ids(&decode(&bytes), &mut found);
            let name = inf.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            for k in found {
                idx.ids.entry(k).or_insert_with(|| name.clone());
            }
        }
        let mut out = String::with_capacity(idx.ids.len() * 32);
        out.push_str(&fingerprint);
        out.push('\n');
        for (k, v) in &idx.ids {
            out.push_str(k);
            out.push('\t');
            out.push_str(v);
            out.push('\n');
        }
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(Self::cache_path(), out);
        log.push(format!("Signed driver ID index: {} IDs from {} INF files (built)", idx.ids.len(), infs.len()));
        idx
    }

    pub fn lookup(&self, bus: &str, v: u16, d: u16) -> Option<&str> {
        self.ids.get(&key(bus, v, d)).map(|s| s.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_inf_ids() {
        let mut s = HashSet::new();
        extract_ids("%dev% = inst, PCI\\VEN_8086&DEV_15b8&SUBSYS_1\n x = USB\\VID_046D&PID_C52B&MI_00", &mut s);
        assert!(s.contains("PCI:8086:15B8"));
        assert!(s.contains("USB:046D:C52B"));
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn anticheat_is_good() {
        assert!(known_good_driver("EasyAntiCheat_EOSSys").is_some());
        assert!(known_good_driver("HWiNFO_x64_204.sys").is_some());
        assert!(known_good_driver("kdmapper.sys").is_none());
    }
}
