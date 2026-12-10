//! # tyton_hwid
//!
//! Hardware ID lookup and verification for TyTon Detector.
//!
//! * [`db`] parses the public `pci.ids` / `usb.ids` databases.
//! * [`hwid`] parses Windows IDs like `PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15`.
//! * [`known`] holds built-in watchlists of DMA/FPGA IDs (entries are tagged with confidence).
//! * [`verify`] turns one observed device into a [`Verdict`] with itemized [`Finding`]s.
//! * `fetch` (feature `fetch`, on by default) downloads and caches the databases.
//!
//! The crate has no GUI or Windows API code, so the GUI app can call it from any thread.
//!
//! ```no_run
//! use tyton_hwid::{Databases, DbKind, IdDatabase, HardwareId, ObservedDevice, DriverInfo, verify};
//!
//! let dbs = Databases {
//!     pci: IdDatabase::from_path(DbKind::Pci, "pci.ids").ok(),
//!     usb: IdDatabase::from_path(DbKind::Usb, "usb.ids").ok(),
//! };
//! let id = HardwareId::from_id_list([
//!     r"PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15",
//!     r"PCI\VEN_10EC&DEV_8168&CC_020000",
//! ]).unwrap();
//! let mut dev = ObservedDevice::new(id);
//! dev.os_name = Some("Realtek PCIe GbE Family Controller".into());
//! dev.driver = DriverInfo::Service("rt640x64".into());
//! let v = verify(&dbs, &dev);
//! println!("{} -> {:?} ({:.0}%)", v.display_name(), v.status, v.suspicion() * 100.0);
//! for f in &v.findings { println!("  [{}] {}: {}", f.severity, f.title, f.detail); }
//! ```

pub mod db;
#[cfg(feature = "fetch")]
pub mod fetch;
pub mod hwid;
pub mod known;
pub mod verify;

pub use db::{Databases, DbError, DbKind, IdDatabase, Lookup};
pub use hwid::{HardwareId, ParseIdError};
pub use verify::{verify, Confidence, DriverInfo, Finding, FindingCode, ObservedDevice, Severity, Status, Verdict};

/// Verify many devices at once.
pub fn verify_all<'a>(dbs: &Databases, devices: impl IntoIterator<Item = &'a ObservedDevice>) -> Vec<Verdict> {
    devices.into_iter().map(|d| verify(dbs, d)).collect()
}
