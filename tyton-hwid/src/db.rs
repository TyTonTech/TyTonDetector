//! Parser and in-memory index for the public `pci.ids` and `usb.ids` databases.
//!
//! Both files share one layout:
//!
//! ```text
//! # comment
//! vvvv  Vendor name
//! <TAB>dddd  Device name
//! <TAB><TAB>ssvv ssdd  Subsystem name      (pci.ids only)
//! C cc  Class name                         (class section, after vendors)
//! ```
//!
//! Anything after the vendor list (class tables, HID usages, languages, ...)
//! is skipped, except the PCI class table which is kept for display.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// Which database a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DbKind {
    Pci,
    Usb,
}

impl fmt::Display for DbKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DbKind::Pci => "pci.ids",
            DbKind::Usb => "usb.ids",
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Vendor {
    pub name: String,
    pub devices: HashMap<u16, Device>,
}

#[derive(Debug, Clone, Default)]
pub struct Device {
    pub name: String,
    /// Keyed by (subsystem vendor, subsystem device). Empty for USB.
    pub subsystems: HashMap<(u16, u16), String>,
}

/// Result of looking up one ID in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<'a> {
    /// The vendor ID is not registered at all.
    UnknownVendor,
    /// Vendor is known but this device ID is not listed under it.
    UnknownDevice { vendor: &'a str },
    /// Vendor and device are known.
    Known {
        vendor: &'a str,
        device: &'a str,
        /// `Some` if a subsystem was asked for and is listed.
        subsystem: Option<&'a str>,
    },
}

#[derive(Debug)]
pub enum DbError {
    Io(std::io::Error),
    /// The file parsed but held no vendors: probably not an ids file
    /// (an HTML error page from a captive portal, a truncated download...).
    Empty,
    #[cfg(feature = "fetch")]
    Http(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Io(e) => write!(f, "I/O error: {e}"),
            DbError::Empty => f.write_str("file contains no vendor entries"),
            #[cfg(feature = "fetch")]
            DbError::Http(e) => write!(f, "download failed: {e}"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<std::io::Error> for DbError {
    fn from(e: std::io::Error) -> Self {
        DbError::Io(e)
    }
}

/// One parsed `pci.ids` or `usb.ids` file.
#[derive(Debug, Clone)]
pub struct IdDatabase {
    pub kind: DbKind,
    /// From the `# Version:` header line, if present.
    pub version: Option<String>,
    vendors: HashMap<u16, Vendor>,
    /// PCI only: base class -> (name, subclass -> name).
    classes: HashMap<u8, (String, HashMap<u8, String>)>,
}

fn parse_hex16(s: &str) -> Option<u16> {
    if s.len() == 4 {
        u16::from_str_radix(s, 16).ok()
    } else {
        None
    }
}

fn parse_hex8(s: &str) -> Option<u8> {
    if s.len() == 2 {
        u8::from_str_radix(s, 16).ok()
    } else {
        None
    }
}

/// Split `"1234  Some name"` into ("1234", "Some name").
fn split_id(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_end();
    let (id, rest) = line.split_once(char::is_whitespace)?;
    Some((id, rest.trim_start()))
}

#[derive(PartialEq)]
enum Section {
    Vendors,
    PciClasses,
    Other,
}

impl IdDatabase {
    /// Parse the text of a `pci.ids` or `usb.ids` file. Malformed lines are skipped.
    pub fn parse(kind: DbKind, text: &str) -> Result<Self, DbError> {
        let mut db = IdDatabase {
            kind,
            version: None,
            vendors: HashMap::new(),
            classes: HashMap::new(),
        };
        let mut section = Section::Vendors;
        let mut cur_vendor: Option<u16> = None;
        let mut cur_device: Option<u16> = None;
        let mut cur_class: Option<u8> = None;

        for raw in text.lines() {
            if raw.is_empty() {
                continue;
            }
            if let Some(c) = raw.strip_prefix('#') {
                if db.version.is_none() {
                    if let Some(v) = c.trim().strip_prefix("Version:") {
                        db.version = Some(v.trim().to_string());
                    }
                }
                continue;
            }

            let depth = raw.bytes().take_while(|&b| b == b'\t').count();
            let body = &raw[depth..];

            if depth == 0 {
                cur_device = None;
                // A 4-hex-digit vendor line keeps us in (or returns us to) the vendor list.
                if let Some((id, name)) = split_id(body) {
                    if let Some(vid) = parse_hex16(id) {
                        section = Section::Vendors;
                        cur_vendor = Some(vid);
                        db.vendors.entry(vid).or_default().name = name.to_string();
                        continue;
                    }
                }
                cur_vendor = None;
                // "C 02  Network controller" starts/continues the class table.
                if kind == DbKind::Pci {
                    if let Some(rest) = body.strip_prefix("C ") {
                        section = Section::PciClasses;
                        cur_class = split_id(rest).and_then(|(id, name)| {
                            let c = parse_hex8(id)?;
                            db.classes.insert(c, (name.to_string(), HashMap::new()));
                            Some(c)
                        });
                        continue;
                    }
                }
                section = Section::Other;
                continue;
            }

            match section {
                Section::Vendors => {
                    let Some(vid) = cur_vendor else { continue };
                    if depth == 1 {
                        cur_device = split_id(body).and_then(|(id, name)| {
                            let did = parse_hex16(id)?;
                            let v = db.vendors.get_mut(&vid)?;
                            v.devices.entry(did).or_default().name = name.to_string();
                            Some(did)
                        });
                    } else if depth == 2 && kind == DbKind::Pci {
                        let Some(did) = cur_device else { continue };
                        // "ssvv ssdd  Name"
                        let mut it = body.splitn(3, char::is_whitespace);
                        let (Some(sv), Some(sd), Some(name)) = (it.next(), it.next(), it.next())
                        else {
                            continue;
                        };
                        if let (Some(sv), Some(sd)) = (parse_hex16(sv), parse_hex16(sd)) {
                            if let Some(d) = db
                                .vendors
                                .get_mut(&vid)
                                .and_then(|v| v.devices.get_mut(&did))
                            {
                                d.subsystems.insert((sv, sd), name.trim().to_string());
                            }
                        }
                    }
                }
                Section::PciClasses => {
                    if depth == 1 {
                        if let (Some(c), Some((id, name))) = (cur_class, split_id(body)) {
                            if let (Some(sc), Some(entry)) = (parse_hex8(id), db.classes.get_mut(&c)) {
                                entry.1.insert(sc, name.to_string());
                            }
                        }
                    }
                }
                Section::Other => {}
            }
        }

        if db.vendors.is_empty() {
            return Err(DbError::Empty);
        }
        Ok(db)
    }

    pub fn from_path(kind: DbKind, path: impl AsRef<Path>) -> Result<Self, DbError> {
        // pci.ids is mostly UTF-8 but has had stray Latin-1 bytes before; be lenient.
        let bytes = std::fs::read(path)?;
        Self::parse(kind, &String::from_utf8_lossy(&bytes))
    }

    pub fn vendor_count(&self) -> usize {
        self.vendors.len()
    }

    pub fn vendor(&self, vid: u16) -> Option<&Vendor> {
        self.vendors.get(&vid)
    }

    /// Look up a vendor/device, and optionally a PCI subsystem (vendor, device).
    pub fn lookup(&self, vid: u16, did: u16, subsys: Option<(u16, u16)>) -> Lookup<'_> {
        let Some(v) = self.vendors.get(&vid) else {
            return Lookup::UnknownVendor;
        };
        let Some(d) = v.devices.get(&did) else {
            return Lookup::UnknownDevice { vendor: &v.name };
        };
        Lookup::Known {
            vendor: &v.name,
            device: &d.name,
            subsystem: subsys.and_then(|s| d.subsystems.get(&s)).map(String::as_str),
        }
    }

    /// Name of a PCI base class / subclass, e.g. (0x02, 0x00) -> "Network controller / Ethernet controller".
    pub fn class_name(&self, base: u8, sub: u8) -> Option<String> {
        let (name, subs) = self.classes.get(&base)?;
        Some(match subs.get(&sub) {
            Some(s) => format!("{name} / {s}"),
            None => name.clone(),
        })
    }
}

/// The two databases together. Either may be missing (offline, not yet downloaded).
#[derive(Debug, Clone, Default)]
pub struct Databases {
    pub pci: Option<IdDatabase>,
    pub usb: Option<IdDatabase>,
}

impl Databases {
    pub fn get(&self, kind: DbKind) -> Option<&IdDatabase> {
        match kind {
            DbKind::Pci => self.pci.as_ref(),
            DbKind::Usb => self.usb.as_ref(),
        }
    }
}
