//! Parsing of Windows hardware / instance ID strings such as
//! `PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15\4&2a3b...` or
//! `USB\VID_046D&PID_C52B&REV_1201&MI_00`.

use std::fmt;
use std::str::FromStr;

use crate::db::DbKind;

/// A parsed PCI or USB identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HardwareId {
    pub bus: DbKind,
    pub vendor: u16,
    pub device: u16,
    /// PCI only: subsystem vendor ID.
    pub subsys_vendor: Option<u16>,
    /// PCI only: subsystem (device) ID.
    pub subsys_device: Option<u16>,
    /// PCI revision byte, or USB bcdDevice.
    pub revision: Option<u16>,
    /// PCI class code as 0xBBSSPP (base, sub, prog-if), from `CC_` if present.
    pub class_code: Option<u32>,
    /// USB interface number from `MI_`.
    pub interface: Option<u8>,
}

impl HardwareId {
    pub fn pci(vendor: u16, device: u16) -> Self {
        HardwareId {
            bus: DbKind::Pci,
            vendor,
            device,
            subsys_vendor: None,
            subsys_device: None,
            revision: None,
            class_code: None,
            interface: None,
        }
    }

    pub fn usb(vendor: u16, device: u16) -> Self {
        HardwareId { bus: DbKind::Usb, ..Self::pci(vendor, device) }
    }

    pub fn with_subsys(mut self, subsys_vendor: u16, subsys_device: u16) -> Self {
        self.subsys_vendor = Some(subsys_vendor);
        self.subsys_device = Some(subsys_device);
        self
    }

    pub fn with_class(mut self, class_code: u32) -> Self {
        self.class_code = Some(class_code);
        self
    }

    pub fn subsys(&self) -> Option<(u16, u16)> {
        Some((self.subsys_vendor?, self.subsys_device?))
    }

    /// Base class byte (e.g. 0x02 = network), if the class code is known.
    pub fn base_class(&self) -> Option<u8> {
        self.class_code.map(|c| (c >> 16) as u8)
    }

    pub fn sub_class(&self) -> Option<u8> {
        self.class_code.map(|c| (c >> 8) as u8)
    }

    /// Fill in fields this ID lacks from another ID of the same device
    /// (Windows splits SUBSYS and CC_ across the HardwareIds / CompatibleIds lists).
    pub fn merge(&mut self, other: &HardwareId) {
        if self.bus != other.bus || self.vendor != other.vendor || self.device != other.device {
            return;
        }
        self.subsys_vendor = self.subsys_vendor.or(other.subsys_vendor);
        self.subsys_device = self.subsys_device.or(other.subsys_device);
        self.revision = self.revision.or(other.revision);
        self.class_code = self.class_code.or(other.class_code);
        self.interface = self.interface.or(other.interface);
    }

    /// Parse every string in a HardwareIds + CompatibleIds list and merge them
    /// into one identity. Returns `None` if none of them is a PCI/USB ID.
    pub fn from_id_list<'a>(ids: impl IntoIterator<Item = &'a str>) -> Option<HardwareId> {
        let mut out: Option<HardwareId> = None;
        for s in ids {
            if let Ok(id) = s.parse::<HardwareId>() {
                match &mut out {
                    None => out = Some(id),
                    Some(o) => o.merge(&id),
                }
            }
        }
        out
    }
}

impl fmt::Display for HardwareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.bus {
            DbKind::Pci => {
                write!(f, "PCI\\VEN_{:04X}&DEV_{:04X}", self.vendor, self.device)?;
                if let Some((sv, sd)) = self.subsys() {
                    write!(f, "&SUBSYS_{sd:04X}{sv:04X}")?;
                }
                if let Some(r) = self.revision {
                    write!(f, "&REV_{r:02X}")?;
                }
                if let Some(c) = self.class_code {
                    write!(f, "&CC_{c:06X}")?;
                }
            }
            DbKind::Usb => {
                write!(f, "USB\\VID_{:04X}&PID_{:04X}", self.vendor, self.device)?;
                if let Some(r) = self.revision {
                    write!(f, "&REV_{r:04X}")?;
                }
                if let Some(i) = self.interface {
                    write!(f, "&MI_{i:02X}")?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseIdError(pub String);

impl fmt::Display for ParseIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a PCI/USB hardware ID: {}", self.0)
    }
}

impl std::error::Error for ParseIdError {}

fn hex<T: TryFrom<u32>>(s: &str, digits: usize) -> Option<T> {
    if s.len() != digits {
        return None;
    }
    u32::from_str_radix(s, 16).ok().and_then(|v| T::try_from(v).ok())
}

impl FromStr for HardwareId {
    type Err = ParseIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ParseIdError(s.to_string());
        let mut parts = s.split('\\');
        let enumerator = parts.next().ok_or_else(err)?.to_ascii_uppercase();
        let body = parts.next().ok_or_else(err)?.to_ascii_uppercase();
        let bus = match enumerator.as_str() {
            "PCI" => DbKind::Pci,
            "USB" => DbKind::Usb,
            _ => return Err(err()),
        };

        let (mut vendor, mut device) = (None, None);
        let mut id = HardwareId::pci(0, 0);
        id.bus = bus;
        for tok in body.split('&') {
            let Some((key, val)) = tok.split_once('_') else { continue };
            match (bus, key) {
                (DbKind::Pci, "VEN") | (DbKind::Usb, "VID") => vendor = hex::<u16>(val, 4),
                (DbKind::Pci, "DEV") | (DbKind::Usb, "PID") => device = hex::<u16>(val, 4),
                (DbKind::Pci, "SUBSYS") => {
                    // SUBSYS_ssssvvvv: subsystem device ID first, then subsystem vendor ID.
                    if val.len() == 8 {
                        id.subsys_device = hex(&val[..4], 4);
                        id.subsys_vendor = hex(&val[4..], 4);
                    }
                }
                (DbKind::Pci, "REV") => id.revision = hex(val, 2),
                (DbKind::Usb, "REV") => id.revision = hex(val, 4),
                (DbKind::Pci, "CC") => {
                    // CC_BBSS or CC_BBSSPP
                    id.class_code = match val.len() {
                        4 => hex::<u32>(val, 4).map(|v| v << 8),
                        6 => hex(val, 6),
                        _ => None,
                    }
                }
                (DbKind::Usb, "MI") => id.interface = hex(val, 2),
                _ => {}
            }
        }
        id.vendor = vendor.ok_or_else(err)?;
        id.device = device.ok_or_else(err)?;
        Ok(id)
    }
}
