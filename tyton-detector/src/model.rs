//! Shared data types: findings, severities, the full report and the score.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// How much a single finding of this severity contributes to the
    /// cheat likelihood (combined as independent probabilities).
    pub fn weight(self) -> f64 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 0.04,
            Severity::Medium => 0.12,
            Severity::High => 0.30,
            Severity::Critical => 0.55,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Category {
    PcieDevice,
    UsbDevice,
    UnpluggedDevice,
    Driver,
    SystemConfig,
    Spoofer,
    Software,
    Overlay,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::PcieDevice => "PCIe device",
            Category::UsbDevice => "USB device",
            Category::UnpluggedDevice => "Unplugged device",
            Category::Driver => "Driver",
            Category::SystemConfig => "System config",
            Category::Spoofer => "HWID spoofer",
            Category::Software => "Software",
            Category::Overlay => "Overlay",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: Category,
    /// Short name of the item (device name, driver file, setting).
    pub item: String,
    /// Why it was flagged.
    pub reasons: Vec<String>,
    /// Raw evidence: IDs, paths, dates.
    pub evidence: Vec<(String, String)>,
    /// A hardware ID (e.g. "PCI\\VEN_10EE&DEV_0666") that can be looked up.
    pub hw_id: Option<String>,
}

impl Finding {
    pub fn new(severity: Severity, category: Category, item: impl Into<String>) -> Self {
        Self {
            severity,
            category,
            item: item.into(),
            reasons: Vec::new(),
            evidence: Vec::new(),
            hw_id: None,
        }
    }
    pub fn reason(mut self, r: impl Into<String>) -> Self {
        self.reasons.push(r.into());
        self
    }
    pub fn ev(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        let v = v.into();
        if !v.is_empty() {
            self.evidence.push((k.into(), v));
        }
        self
    }
    pub fn hwid(mut self, id: impl Into<String>) -> Self {
        self.hw_id = Some(id.into());
        self
    }
}

/// One row of the PCI device table shown in the GUI.
#[derive(Debug, Clone, Serialize)]
pub struct PciRow {
    pub name: String,
    pub instance_id: String,
    pub vendor_id: String,
    pub device_id: String,
    pub subsys: String,
    pub db_vendor: Option<String>,
    pub db_device: Option<String>,
    pub present: bool,
    pub class: String,
    pub driver: String,
    pub problem_code: u32,
    pub flagged: bool,
    /// Why the ID is trusted (signed driver etc.), empty if not.
    pub trust: String,
}

/// One row of the "recently unplugged / seen" history table.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryRow {
    pub when: String,
    pub event: String,
    pub name: String,
    pub instance_id: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverRow {
    pub name: String,
    pub path: String,
    pub signer: String,
    pub status: String,
    pub flagged: bool,
}

/// A window that looks like (or is) an overlay.
#[derive(Debug, Clone, Serialize)]
pub struct OverlayRow {
    pub process: String,
    pub path: String,
    pub title: String,
    pub class: String,
    pub flags: String,
    pub signer: String,
    pub known: bool,
    pub flagged: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub generated_at: String,
    pub computer: String,
    pub is_admin: bool,
    pub findings: Vec<Finding>,
    pub pci: Vec<PciRow>,
    pub history: Vec<HistoryRow>,
    pub drivers: Vec<DriverRow>,
    pub overlays: Vec<OverlayRow>,
    pub identifiers: Vec<(String, String)>,
    pub notes: Vec<String>,
    pub likelihood: f64,
}

/// How much the k-th finding (0-based, strongest first) in one category
/// still counts. Many weak hits of the same kind are usually one cause
/// (e.g. a new motherboard), so they add less and less.
const SAME_CATEGORY_DECAY: f64 = 0.6;

/// Combine finding weights as independent probabilities (with diminishing
/// returns inside a category), then map into 1..99 so the result can never
/// read 0% or 100%.
pub fn likelihood(findings: &[Finding]) -> f64 {
    use std::collections::HashMap;
    let mut by_cat: HashMap<String, Vec<f64>> = HashMap::new();
    for f in findings {
        by_cat.entry(format!("{:?}", f.category)).or_default().push(f.severity.weight());
    }
    let mut clean = 1.0f64;
    for ws in by_cat.values_mut() {
        ws.sort_by(|a, b| b.partial_cmp(a).unwrap());
        for (k, w) in ws.iter().enumerate() {
            clean *= 1.0 - w * SAME_CATEGORY_DECAY.powi(k as i32);
        }
    }
    let raw = 1.0 - clean; // 0.0 ..< 1.0
    let pct = 1.0 + raw * 98.0;
    ((pct * 10.0).round() / 10.0).clamp(1.0, 99.0)
}

pub fn verdict(pct: f64) -> &'static str {
    match pct {
        p if p < 10.0 => "Very unlikely",
        p if p < 25.0 => "Unlikely",
        p if p < 45.0 => "Possible",
        p if p < 70.0 => "Likely",
        _ => "Very likely",
    }
}

impl Report {
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str("TyTon Detector report\n=====================\n");
        s.push_str(&format!("Generated: {}\nComputer:  {}\nAdmin:     {}\n\n", self.generated_at, self.computer, self.is_admin));
        s.push_str(&format!(
            "Cheat likelihood: {:.1}% ({})\n\n",
            self.likelihood,
            verdict(self.likelihood)
        ));
        s.push_str(&format!("Findings ({}):\n", self.findings.len()));
        for (i, f) in self.findings.iter().enumerate() {
            s.push_str(&format!("\n{}. [{}] {} | {}\n", i + 1, f.severity.label(), f.category.label(), f.item));
            for r in &f.reasons {
                s.push_str(&format!("   - {r}\n"));
            }
            for (k, v) in &f.evidence {
                s.push_str(&format!("     {k}: {v}\n"));
            }
        }
        s.push_str("\nRecent device history:\n");
        for h in &self.history {
            s.push_str(&format!("  {} | {} | {} | {} ({})\n", h.when, h.event, h.name, h.instance_id, h.source));
        }
        s.push_str("\nOverlay-like windows:\n");
        for o in &self.overlays {
            s.push_str(&format!(
                "  {}{} \"{}\" [{}] {} | {}\n",
                if o.flagged { "!! " } else if o.known { "ok " } else { "   " },
                o.process,
                o.title,
                o.class,
                o.flags,
                o.signer
            ));
        }
        s.push_str("\nPCI devices:\n");
        for p in &self.pci {
            s.push_str(&format!(
                "  {}{} VEN_{} DEV_{} SUBSYS_{} | db: {} / {} | {}\n",
                if p.flagged { "!! " } else { "   " },
                p.name,
                p.vendor_id,
                p.device_id,
                p.subsys,
                p.db_vendor.as_deref().unwrap_or("unknown vendor"),
                p.db_device.as_deref().unwrap_or("unknown device"),
                if p.present { "present" } else { "not present" }
            ));
        }
        s.push_str("\nHardware identifiers:\n");
        for (k, v) in &self.identifiers {
            s.push_str(&format!("  {k}: {v}\n"));
        }
        if !self.notes.is_empty() {
            s.push_str("\nNotes:\n");
            for n in &self.notes {
                s.push_str(&format!("  - {n}\n"));
            }
        }
        s.push_str("\nThis is a heuristic scan. A high score is a reason to look closer, not proof of cheating.\n");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_zero_or_hundred() {
        assert_eq!(likelihood(&[]), 1.0);
        let cats = [Category::Overlay, Category::PcieDevice, Category::UsbDevice, Category::UnpluggedDevice, Category::Driver, Category::SystemConfig, Category::Spoofer, Category::Software];
        let many: Vec<Finding> = (0..200)
            .map(|i| Finding::new(Severity::Critical, cats[i % cats.len()], "x"))
            .collect();
        assert_eq!(likelihood(&many), 99.0);
        let one = vec![Finding::new(Severity::High, Category::Driver, "x")];
        let p = likelihood(&one);
        assert!(p > 1.0 && p < 99.0);
        // 15 low findings in one category stay modest.
        let lows: Vec<Finding> = (0..15).map(|_| Finding::new(Severity::Low, Category::PcieDevice, "x")).collect();
        assert!(likelihood(&lows) < 15.0);
    }
}
