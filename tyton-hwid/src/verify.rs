//! Device verification: compare what a device claims to be with the public ID
//! databases and the built-in DMA watchlists, and produce itemized findings.

use std::fmt;

use crate::db::{Databases, DbKind, Lookup};
use crate::hwid::HardwareId;
use crate::known::{self, Category};

/// How bad a finding is if true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Base probability-style weight used by [`Verdict::suspicion`].
    pub fn weight(self) -> f64 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 0.05,
            Severity::Medium => 0.20,
            Severity::High => 0.45,
            Severity::Critical => 0.80,
        }
    }

    fn bump(self) -> Severity {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            Severity::High | Severity::Critical => Severity::Critical,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// How sure we are that the rule behind a finding is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Confidence {
    /// Fact from the ID database or the OS (e.g. "vendor ID is not registered").
    Verified,
    /// Well-known pattern, believed correct.
    Likely,
    /// Heuristic inference (keyword matching, typical behaviour).
    Heuristic,
    /// Unverified rule from general knowledge; needs review.
    Guess,
}

impl Confidence {
    pub fn factor(self) -> f64 {
        match self {
            Confidence::Verified => 1.0,
            Confidence::Likely => 0.9,
            Confidence::Heuristic => 0.7,
            Confidence::Guess => 0.5,
        }
    }
}

/// Stable machine-readable finding codes, for the GUI and the scoring engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FindingCode {
    InvalidVendorId,
    UnknownVendor,
    UnknownDevice,
    UnknownSubsystemVendor,
    ZeroSubsystem,
    SubsystemNotListed,
    DmaSignature,
    EmulationTarget,
    ClassMismatch,
    OsNameMismatch,
    NoDriverForKnownDevice,
    DriverProblem,
    DatabaseMissing,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Finding {
    pub code: FindingCode,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub detail: String,
}

/// Overall verdict on whether the ID is genuine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Status {
    /// Listed in the database, no anomalies.
    Verified,
    /// Listed, but some low/medium anomalies.
    Questionable,
    /// Not listed, or high-severity anomalies.
    Suspicious,
    /// Matches a DMA hardware signature.
    DmaSignature,
    /// Database not loaded, so nothing could be checked.
    Unchecked,
}

/// What the scanner observed about one device. Only `id` is required.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ObservedDevice {
    pub id: HardwareId,
    /// Friendly name Windows shows (SPDRP_FRIENDLYNAME or DEVICEDESC).
    pub os_name: Option<String>,
    /// Bound driver service (SPDRP_SERVICE).
    pub driver: DriverInfo,
    /// Device Manager problem code (CM_Get_DevNode_Status), 0 or None = OK.
    pub problem_code: Option<u32>,
    /// `Some(true)` if a vendor driver signed by Microsoft/WHQL is bound or an INF in the
    /// Driver Store lists this ID. Used to forgive IDs that pci.ids has not caught up with yet.
    pub signed_vendor_driver: Option<bool>,
}

impl ObservedDevice {
    pub fn new(id: HardwareId) -> Self {
        ObservedDevice { id, os_name: None, driver: DriverInfo::NotCollected, problem_code: None, signed_vendor_driver: None }
    }
}

/// Driver binding as the scanner saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DriverInfo {
    /// The scanner did not look; driver rules are skipped.
    NotCollected,
    /// No driver is bound.
    NoDriver,
    /// Service name, e.g. "rt640x64".
    Service(String),
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Verdict {
    pub id: HardwareId,
    pub status: Status,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    pub subsystem_name: Option<String>,
    pub class_name: Option<String>,
    pub findings: Vec<Finding>,
}

impl Verdict {
    /// Per-device suspicion in [0.01, 0.99]: 1 - Π(1 - weight × confidence).
    /// Meant as one input to the overall cheat-likelihood score, not the score itself.
    pub fn suspicion(&self) -> f64 {
        let clean: f64 = self
            .findings
            .iter()
            .map(|f| 1.0 - f.severity.weight() * f.confidence.factor())
            .product();
        (1.0 - clean).clamp(0.01, 0.99)
    }

    pub fn worst_severity(&self) -> Severity {
        self.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info)
    }

    /// "Vendor Device" for display, falling back to the raw ID.
    pub fn display_name(&self) -> String {
        match (&self.vendor_name, &self.device_name) {
            (Some(v), Some(d)) => format!("{v} {d}"),
            (Some(v), None) => format!("{v} (unknown device {:04X})", self.id.device),
            _ => self.id.to_string(),
        }
    }
}

/// Generic Windows driver services that do not indicate a real vendor driver.
const GENERIC_SERVICES: &[&str] = &["pci", "msisadrv", "acpi"];

fn push(
    findings: &mut Vec<Finding>,
    code: FindingCode,
    severity: Severity,
    confidence: Confidence,
    title: &str,
    detail: String,
) {
    findings.push(Finding { code, severity, confidence, title: title.to_string(), detail });
}

/// Verify one device against the databases and the built-in watchlists.
pub fn verify(dbs: &Databases, dev: &ObservedDevice) -> Verdict {
    let id = dev.id;
    let mut findings = Vec::new();

    let mut verdict = Verdict {
        id,
        status: Status::Verified,
        vendor_name: None,
        device_name: None,
        subsystem_name: None,
        class_name: None,
        findings: Vec::new(),
    };

    // 1. Invalid IDs. 0xFFFF is "no device"; 0x0000 is never assigned.
    if id.vendor == 0xFFFF || id.vendor == 0x0000 {
        push(&mut findings, 
            FindingCode::InvalidVendorId,
            Severity::Critical,
            Confidence::Verified,
            "Invalid vendor ID",
            format!("Vendor ID {:04X} is reserved and never used by real hardware.", id.vendor),
        );
    }

    // 2. Built-in DMA signatures.
    let dma_hit = known::dma_signature(id.bus, id.vendor, id.device);
    if let Some(s) = dma_hit {
        push(&mut findings, FindingCode::DmaSignature, s.severity, s.confidence, "Matches DMA hardware signature", s.reason.to_string());
    }

    // 3. Database lookup.
    let db = dbs.get(id.bus);
    let mut db_category = None;
    let mut db_known_device = false;
    match db {
        None => push(&mut findings, 
            FindingCode::DatabaseMissing,
            Severity::Info,
            Confidence::Verified,
            "ID database not loaded",
            format!("{} is not available, so this ID could not be looked up.", id.bus),
        ),
        Some(db) => {
            match db.lookup(id.vendor, id.device, id.subsys()) {
                Lookup::UnknownVendor => {
                    if id.vendor != 0xFFFF && id.vendor != 0 {
                        push(&mut findings, 
                            FindingCode::UnknownVendor,
                            Severity::High,
                            Confidence::Verified,
                            "Unregistered vendor ID",
                            format!(
                                "Vendor {:04X} is not in {} ({}). Real retail hardware almost always is.",
                                id.vendor,
                                db.kind,
                                db.version.as_deref().unwrap_or("unknown version")
                            ),
                        );
                    }
                }
                Lookup::UnknownDevice { vendor } => {
                    verdict.vendor_name = Some(vendor.to_string());
                    push(&mut findings, 
                        FindingCode::UnknownDevice,
                        Severity::Medium,
                        Confidence::Verified,
                        "Unlisted device ID",
                        format!(
                            "{vendor} is a real vendor, but device {:04X} is not listed under it. \
                             Very new hardware can be missing; spoofed firmware with a made-up ID also looks like this.",
                            id.device
                        ),
                    );
                }
                Lookup::Known { vendor, device, subsystem } => {
                    db_known_device = true;
                    verdict.vendor_name = Some(vendor.to_string());
                    verdict.device_name = Some(device.to_string());
                    verdict.subsystem_name = subsystem.map(str::to_string);
                    db_category = known::category_from_name(device);
                }
            }

            // Subsystem checks (PCI only).
            if let Some((sv, sd)) = id.subsys() {
                if sv == 0 && sd == 0 {
                    push(&mut findings, 
                        FindingCode::ZeroSubsystem,
                        Severity::Low,
                        Confidence::Heuristic,
                        "Empty subsystem ID",
                        "Subsystem is 0000:0000. Retail cards and onboard chips normally carry the board maker's subsystem ID; \
                         hand-made firmware often leaves it blank."
                            .to_string(),
                    );
                } else if db.vendor(sv).is_none() && sv != 0xFFFF {
                    push(&mut findings, 
                        FindingCode::UnknownSubsystemVendor,
                        Severity::Medium,
                        Confidence::Verified,
                        "Unregistered subsystem vendor",
                        format!("Subsystem vendor {sv:04X} is not a registered vendor."),
                    );
                } else if db_known_device && verdict.subsystem_name.is_none() {
                    push(&mut findings, 
                        FindingCode::SubsystemNotListed,
                        Severity::Info,
                        Confidence::Verified,
                        "Subsystem not in database",
                        format!(
                            "Subsystem {sv:04X}:{sd:04X} is not listed for this device. This is common and not suspicious alone."
                        ),
                    );
                }
            }

            if id.bus == DbKind::Pci {
                if let (Some(b), Some(s)) = (id.base_class(), id.sub_class()) {
                    verdict.class_name = db.class_name(b, s);
                }
            }
        }
    }

    // pci.ids lags new chipsets by months. A signed vendor driver vouching for the ID
    // turns "not in the database" into information only.
    if dev.signed_vendor_driver == Some(true) {
        for f in findings.iter_mut().filter(|f| {
            matches!(f.code, FindingCode::UnknownDevice | FindingCode::UnknownVendor | FindingCode::UnknownSubsystemVendor)
        }) {
            f.severity = Severity::Info;
            f.detail.push_str(" A signed vendor driver lists this ID, so it is most likely just newer than the database.");
        }
    }

    // 4. Class code vs what the ID claims to be.
    if id.bus == DbKind::Pci {
        if let (Some(cat), Some(base)) = (db_category, id.base_class()) {
            if !cat.pci_base_classes().contains(&base) {
                push(&mut findings, 
                    FindingCode::ClassMismatch,
                    Severity::High,
                    Confidence::Heuristic,
                    "Class code does not match device",
                    format!(
                        "The ID says {:?} but the hardware reports class {:02X} ({}). \
                         DMA firmware often copies a real device's IDs without its class code.",
                        cat,
                        base,
                        verdict.class_name.as_deref().unwrap_or("unknown class")
                    ),
                );
            }
        }
    }

    // 5. What Windows calls it vs what the ID says.
    if let Some(os_name) = dev.os_name.as_deref() {
        if known::is_generic_windows_name(os_name) && db_known_device && db_category.is_some() {
            push(&mut findings, 
                FindingCode::NoDriverForKnownDevice,
                Severity::Medium,
                Confidence::Heuristic,
                "Known device but Windows has no driver",
                format!(
                    "The ID belongs to \"{}\" but Windows shows \"{os_name}\". Real hardware with a listed ID \
                     normally gets a driver; an emulated device often does not.",
                    verdict.display_name()
                ),
            );
        } else if let (Some(a), Some(b)) = (db_category, known::category_from_name(os_name)) {
            let compatible = a == b
                || matches!((a, b), (Category::Network, Category::Wireless) | (Category::Wireless, Category::Network));
            if !compatible {
                push(&mut findings, 
                    FindingCode::OsNameMismatch,
                    Severity::Medium,
                    Confidence::Heuristic,
                    "Windows name does not match the ID",
                    format!("The ID says {a:?} but Windows calls it \"{os_name}\" ({b:?})."),
                );
            }
        }
    }

    // 6. Driver state.
    // Only for device types DMA cards imitate (NIC, Wi-Fi, audio, USB, storage), so that
    // driverless chipset parts like an Intel MEI without its driver do not fire.
    let imitated_kind = matches!(db_category, Some(c) if c != Category::Bridge && c != Category::Display);
    let no_vendor_driver = match &dev.driver {
        DriverInfo::NotCollected => false,
        DriverInfo::NoDriver => true,
        DriverInfo::Service(s) => GENERIC_SERVICES.contains(&s.to_ascii_lowercase().as_str()),
    };
    if db_known_device && imitated_kind && id.bus == DbKind::Pci && no_vendor_driver
        && !findings.iter().any(|f| f.code == FindingCode::NoDriverForKnownDevice)
    {
        push(&mut findings, 
            FindingCode::NoDriverForKnownDevice,
            Severity::Medium,
            Confidence::Heuristic,
            "Known device has no vendor driver",
            format!(
                "\"{}\" is a known part but no vendor driver is bound ({}).",
                verdict.display_name(),
                match &dev.driver {
                    DriverInfo::Service(s) => format!("service: {s}"),
                    _ => "no driver".to_string(),
                }
            ),
        );
    }
    if let Some(code) = dev.problem_code.filter(|&c| c != 0) {
        let (sev, what) = match code {
            22 => (Severity::Info, "device disabled by the user"),
            10 => (Severity::Medium, "device cannot start"),
            28 => (Severity::Medium, "no driver installed"),
            31 => (Severity::Medium, "device not working properly"),
            43 => (Severity::Medium, "device reported a failure"),
            45 => (Severity::Info, "device not connected (was present before)"),
            _ => (Severity::Low, "device has a problem"),
        };
        push(&mut findings, 
            FindingCode::DriverProblem,
            sev,
            Confidence::Heuristic,
            "Device Manager problem",
            format!("Problem code {code}: {what}. Emulated devices often fail to start with the real vendor driver."),
        );
    }

    // 7. Commonly-imitated device + any real anomaly = escalate.
    if dma_hit.is_none() {
        if let Some(t) = known::emulation_target(id.bus, id.vendor, id.device) {
            let anomalous = findings.iter().any(|f| f.severity >= Severity::Low);
            if anomalous {
                for f in findings.iter_mut().filter(|f| f.severity >= Severity::Low) {
                    f.severity = f.severity.bump();
                }
                push(&mut findings, 
                    FindingCode::EmulationTarget,
                    Severity::Low,
                    Confidence::Guess,
                    "Commonly imitated by DMA firmware",
                    format!(
                        "{} is a popular disguise for DMA cards, and this one shows anomalies, so they were raised one level.",
                        t.reason
                    ),
                );
            }
        }
    }

    verdict.status = if dma_hit.is_some_and(|s| s.severity >= Severity::High) {
        Status::DmaSignature
    } else if db.is_none() && findings.iter().all(|f| f.severity == Severity::Info) {
        Status::Unchecked
    } else {
        match findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info) {
            Severity::Info => Status::Verified,
            Severity::Low | Severity::Medium => Status::Questionable,
            Severity::High | Severity::Critical => Status::Suspicious,
        }
    };
    verdict.findings = findings;
    verdict
}
