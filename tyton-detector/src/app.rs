//! The window: scan button, likelihood gauge, and tabs for the itemized
//! findings, PCI devices, unplug history, drivers, identifiers and ID lookup.

use crate::ids::{IdDb, LookupResult};
use crate::trust::{SignedIdIndex, UserTrust};
use crate::model::*;
use eframe::egui::{self, Color32, RichText, Stroke, Vec2};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

enum Msg {
    Db(Arc<IdDb>, Vec<String>),
    Signed(Arc<SignedIdIndex>, Vec<String>),
    Progress(String, f32),
    Done(Report),
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Findings,
    Pci,
    History,
    Drivers,
    Identifiers,
    Overlays,
    Lookup,
    TrustLists,
}

pub struct App {
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    db: Option<Arc<IdDb>>,
    db_log: Vec<String>,
    db_loading: bool,
    signed: Option<Arc<SignedIdIndex>>,
    signed_log: Vec<String>,
    user_trust: UserTrust,
    scanning: bool,
    progress: (String, f32),
    report: Option<Report>,
    tab: Tab,
    lookup_input: String,
    lookup_result: Option<Result<LookupResult, String>>,
    min_severity: Severity,
    pci_only_flagged: bool,
    drivers_only_flagged: bool,
    status: String,
}

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Info => Color32::from_rgb(120, 130, 145),
        Severity::Low => Color32::from_rgb(90, 160, 220),
        Severity::Medium => Color32::from_rgb(230, 180, 60),
        Severity::High => Color32::from_rgb(240, 120, 50),
        Severity::Critical => Color32::from_rgb(230, 60, 60),
    }
}

fn pct_color(p: f64) -> Color32 {
    match p {
        p if p < 25.0 => Color32::from_rgb(70, 190, 110),
        p if p < 45.0 => Color32::from_rgb(230, 190, 60),
        p if p < 70.0 => Color32::from_rgb(240, 130, 50),
        _ => Color32::from_rgb(230, 60, 60),
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        let (tx, rx) = channel();
        let mut app = App {
            tx,
            rx,
            db: None,
            db_log: Vec::new(),
            db_loading: false,
            signed: None,
            signed_log: Vec::new(),
            user_trust: UserTrust::load(),
            scanning: false,
            progress: (String::new(), 0.0),
            report: None,
            tab: Tab::Findings,
            lookup_input: String::new(),
            lookup_result: None,
            min_severity: Severity::Low,
            pci_only_flagged: false,
            drivers_only_flagged: true,
            status: "Ready. Press Run scan.".into(),
        };
        app.load_db(&cc.egui_ctx, false);
        {
            let tx = app.tx.clone();
            let ctx = cc.egui_ctx.clone();
            std::thread::spawn(move || {
                let mut log = Vec::new();
                let idx = load_signed(&mut log);
                let _ = tx.send(Msg::Signed(Arc::new(idx), log));
                ctx.request_repaint();
            });
        }
        app
    }

    fn load_db(&mut self, ctx: &egui::Context, force: bool) {
        if self.db_loading {
            return;
        }
        self.db_loading = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut log = Vec::new();
            let db = IdDb::load(force, &mut log);
            let _ = tx.send(Msg::Db(Arc::new(db), log));
            ctx.request_repaint();
        });
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let db = self.db.clone();
        let signed = self.signed.clone();
        let user = self.user_trust.clone();
        std::thread::spawn(move || {
            let signed = signed.unwrap_or_else(|| {
                let _ = tx.send(Msg::Progress("Indexing signed driver packages (first run takes a while)…".into(), 0.02));
                let mut log = Vec::new();
                let s = Arc::new(load_signed(&mut log));
                let _ = tx.send(Msg::Signed(s.clone(), log));
                s
            });
            let db = db.unwrap_or_else(|| {
                let _ = tx.send(Msg::Progress("Loading hardware ID database…".into(), 0.01));
                let mut log = Vec::new();
                let d = Arc::new(IdDb::load(false, &mut log));
                let _ = tx.send(Msg::Db(d.clone(), log));
                d
            });
            let ptx = tx.clone();
            let pctx = ctx.clone();
            let report = run(db, signed, &user, move |m, f| {
                let _ = ptx.send(Msg::Progress(m.to_string(), f));
                pctx.request_repaint();
            });
            let _ = tx.send(Msg::Done(report));
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Db(db, log) => {
                    self.db = Some(db);
                    self.db_log = log;
                    self.db_loading = false;
                }
                Msg::Signed(idx, log) => {
                    self.signed = Some(idx);
                    self.signed_log = log;
                }
                Msg::Progress(s, f) => self.progress = (s, f),
                Msg::Done(r) => {
                    self.status = format!("Scan finished: {} findings.", r.findings.len());
                    self.report = Some(r);
                    self.scanning = false;
                    self.tab = Tab::Findings;
                }
            }
        }
    }

    fn save_report(&mut self) {
        let Some(r) = &self.report else { return };
        #[cfg(windows)]
        {
            let Some(path) = rfd::FileDialog::new()
                .set_file_name("tyton-report.txt")
                .add_filter("Text report", &["txt"])
                .add_filter("JSON", &["json"])
                .save_file()
            else {
                return;
            };
            let is_json = path.extension().map(|e| e.eq_ignore_ascii_case("json")).unwrap_or(false);
            let data = if is_json { serde_json::to_string_pretty(r).unwrap_or_default() } else { r.to_text() };
            self.status = match std::fs::write(&path, data) {
                Ok(_) => format!("Saved report to {}", path.display()),
                Err(e) => format!("Could not save: {e}"),
            };
        }
        #[cfg(not(windows))]
        {
            let _ = r;
        }
    }
}

#[cfg(windows)]
pub fn run(db: Arc<IdDb>, signed: Arc<SignedIdIndex>, user: &UserTrust, progress: impl Fn(&str, f32)) -> Report {
    crate::scan::run_scan(db, signed, user, progress)
}

#[cfg(not(windows))]
pub fn run(_db: Arc<IdDb>, _signed: Arc<SignedIdIndex>, _user: &UserTrust, _progress: impl Fn(&str, f32)) -> Report {
    Report::default()
}

#[cfg(windows)]
pub fn load_signed(log: &mut Vec<String>) -> SignedIdIndex {
    SignedIdIndex::load_or_build(log)
}

#[cfg(not(windows))]
pub fn load_signed(_log: &mut Vec<String>) -> SignedIdIndex {
    SignedIdIndex::default()
}

/// What "Trust" stores for a finding: its hardware ID, or the driver/service name.
fn trust_key(f: &Finding) -> Option<(bool, String)> {
    match f.category {
        Category::Driver => {
            let name = f.item.strip_prefix("Service: ").unwrap_or(&f.item);
            Some((false, name.to_ascii_lowercase()))
        }
        Category::Overlay if !f.item.starts_with("Display: ") => {
            let exe = f.item.split(": \"").next().unwrap_or(&f.item);
            let exe = exe.split(" (window class").next().unwrap_or(exe);
            Some((false, exe.to_ascii_lowercase()))
        }
        _ => f.hw_id.as_ref().map(|h| (true, h.to_ascii_uppercase())),
    }
}

fn gauge(ui: &mut egui::Ui, pct: Option<f64>) {
    let size = Vec2::new(190.0, 150.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = ui.painter_at(rect);
    let center = egui::pos2(rect.center().x, rect.top() + 100.0);
    let r = 78.0;
    let arc = |from: f32, to: f32| -> Vec<egui::Pos2> {
        let n = 64;
        (0..=n)
            .map(|i| {
                let t = from + (to - from) * i as f32 / n as f32;
                let a = std::f32::consts::PI * (1.0 + t); // left (PI) to right (2PI)
                egui::pos2(center.x + r * a.cos(), center.y + r * a.sin())
            })
            .collect()
    };
    p.add(egui::Shape::line(arc(0.0, 1.0), Stroke::new(14.0, Color32::from_gray(55))));
    match pct {
        Some(v) => {
            let c = pct_color(v);
            p.add(egui::Shape::line(arc(0.0, (v / 100.0) as f32), Stroke::new(14.0, c)));
            p.text(center + Vec2::new(0.0, -18.0), egui::Align2::CENTER_CENTER, format!("{v:.1}%"), egui::FontId::proportional(30.0), c);
            p.text(center + Vec2::new(0.0, 22.0), egui::Align2::CENTER_CENTER, verdict(v), egui::FontId::proportional(16.0), c);
        }
        None => {
            p.text(center + Vec2::new(0.0, -18.0), egui::Align2::CENTER_CENTER, "--%", egui::FontId::proportional(30.0), Color32::GRAY);
            p.text(center + Vec2::new(0.0, 22.0), egui::Align2::CENTER_CENTER, "Not scanned", egui::FontId::proportional(16.0), Color32::GRAY);
        }
    }
}

fn severity_badge(ui: &mut egui::Ui, s: Severity) {
    let c = sev_color(s);
    egui::Frame::new()
        .fill(c.gamma_multiply(0.25))
        .stroke(Stroke::new(1.0, c))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(s.label()).color(c).strong().size(11.0));
        });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        let ctx = ui.ctx().clone();

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("TyTon Detector").strong());
                ui.label(RichText::new("DMA cheat & spoofer scanner").weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let save = ui.add_enabled(self.report.is_some() && !self.scanning, egui::Button::new("Save report…"));
                    if save.clicked() {
                        self.save_report();
                    }
                    let scan = ui.add_enabled(
                        !self.scanning,
                        egui::Button::new(RichText::new(if self.scanning { "Scanning…" } else { "Run scan" }).strong().size(16.0))
                            .min_size(Vec2::new(120.0, 30.0)),
                    );
                    if scan.clicked() {
                        self.start_scan(&ctx);
                    }
                });
            });
            ui.add_space(6.0);
        });

        egui::Panel::bottom("bottom").show(ui, |ui| {
            ui.horizontal(|ui| {
                if self.scanning {
                    ui.add(egui::ProgressBar::new(self.progress.1).desired_width(260.0).text(self.progress.0.clone()));
                } else {
                    ui.label(&self.status);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let db_txt = match &self.db {
                        Some(db) => format!(
                            "ID database: PCI {} · USB {}",
                            if db.loaded(crate::ids::Bus::Pci) { "loaded" } else { "missing" },
                            if db.loaded(crate::ids::Bus::Usb) { "loaded" } else { "missing" }
                        ),
                        None => "ID database: loading…".into(),
                    };
                    let sig_txt = match &self.signed {
                        Some(s) => format!("Signed driver IDs: {}", s.ids.len()),
                        None => "Signed driver IDs: indexing…".into(),
                    };
                    ui.label(RichText::new(sig_txt).weak()).on_hover_text(self.signed_log.join("\n"));
                    ui.label(RichText::new(db_txt).weak()).on_hover_text(self.db_log.join("\n"));
                });
            });
        });

        egui::Panel::left("summary").exact_size(230.0).resizable(false).show(ui, |ui| {
            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Cheat likelihood").size(15.0));
                gauge(ui, self.report.as_ref().map(|r| r.likelihood));
            });
            if let Some(r) = &self.report {
                ui.separator();
                for s in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
                    let n = r.findings.iter().filter(|f| f.severity == s).count();
                    ui.horizontal(|ui| {
                        severity_badge(ui, s);
                        ui.label(format!("{n}"));
                    });
                }
                ui.separator();
                ui.label(format!("Scanned: {}", r.generated_at));
                ui.label(format!("PCI devices: {}", r.pci.len()));
                ui.label(format!("Kernel drivers: {}", r.drivers.len()));
                if !r.is_admin {
                    ui.colored_label(sev_color(Severity::High), "Not running as administrator; results are partial.");
                }
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new("Heuristic scan. The score is never 0% or 100%: a clean result is not a guarantee, and a high score is a reason to look closer, not proof.")
                    .weak()
                    .size(11.0),
            );
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                for (t, name) in [
                    (Tab::Findings, "Findings"),
                    (Tab::Pci, "PCIe devices"),
                    (Tab::History, "Unplug history"),
                    (Tab::Drivers, "Drivers"),
                    (Tab::Overlays, "Overlays"),
                    (Tab::Identifiers, "Identifiers"),
                    (Tab::Lookup, "HW ID lookup"),
                    (Tab::TrustLists, "Trusted lists"),
                ] {
                    ui.selectable_value(&mut self.tab, t, RichText::new(name).size(15.0));
                }
            });
            ui.separator();
            match self.tab {
                Tab::Lookup => self.lookup_tab(ui),
                Tab::TrustLists => self.trust_tab(ui),
                _ if self.report.is_none() => {
                    ui.add_space(40.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("No scan yet").size(20.0));
                        ui.label("Press Run scan. It takes about 10 to 40 seconds.");
                    });
                }
                Tab::Findings => self.findings_tab(ui),
                Tab::Pci => self.pci_tab(ui),
                Tab::History => self.history_tab(ui),
                Tab::Drivers => self.drivers_tab(ui),
                Tab::Overlays => self.overlays_tab(ui),
                Tab::Identifiers => self.identifiers_tab(ui),
            }
        });
    }
}

impl App {
    fn findings_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Show:");
            ui.selectable_value(&mut self.min_severity, Severity::Low, "All");
            ui.selectable_value(&mut self.min_severity, Severity::Medium, "Medium and up");
            ui.selectable_value(&mut self.min_severity, Severity::High, "High and up");
        });
        let r = self.report.as_ref().unwrap();
        let mut lookup: Option<String> = None;
        let mut trust_idx: Option<usize> = None;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let list: Vec<(usize, &Finding)> = r.findings.iter().enumerate().filter(|(_, f)| f.severity >= self.min_severity).collect();
            if list.is_empty() {
                ui.label("Nothing suspicious at this level.");
            }
            for (i, (orig, f)) in list.iter().enumerate() {
                egui::Frame::group(ui.style()).stroke(Stroke::new(1.0, sev_color(f.severity).gamma_multiply(0.6))).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{}.", i + 1)).weak());
                        severity_badge(ui, f.severity);
                        ui.label(RichText::new(f.category.label()).weak());
                        ui.label(RichText::new(&f.item).strong());
                        if let Some((is_hw, key)) = trust_key(f) {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let what = if is_hw { "this hardware ID" } else { "this driver" };
                                if ui.small_button("Trust").on_hover_text(format!("Add {what} ({key}) to your trusted list. DMA/FPGA signatures are still reported.")).clicked() {
                                    trust_idx = Some(*orig);
                                }
                            });
                        }
                    });
                    for reason in &f.reasons {
                        ui.label(format!("• {reason}"));
                    }
                    if !f.evidence.is_empty() || f.hw_id.is_some() {
                        egui::CollapsingHeader::new("Details").id_salt(("ev", i)).show(ui, |ui| {
                            egui::Grid::new(("evg", i)).num_columns(2).striped(true).show(ui, |ui| {
                                for (k, v) in &f.evidence {
                                    ui.label(RichText::new(k).weak());
                                    ui.label(RichText::new(v).monospace());
                                    ui.end_row();
                                }
                            });
                            if let Some(id) = &f.hw_id {
                                if ui.button(format!("Look up {id}")).clicked() {
                                    lookup = Some(id.clone());
                                }
                            }
                        });
                    }
                });
                ui.add_space(4.0);
            }
            if !r.notes.is_empty() {
                ui.separator();
                ui.label(RichText::new("Notes").strong());
                for n in &r.notes {
                    ui.label(RichText::new(format!("• {n}")).weak());
                }
            }
        });
        if let Some(idx) = trust_idx {
            self.trust_finding(idx);
        }
        if let Some(id) = lookup {
            self.lookup_input = id;
            self.do_lookup();
            self.tab = Tab::Lookup;
        }
    }

    fn pci_tab(&mut self, ui: &mut egui::Ui) {
        ui.checkbox(&mut self.pci_only_flagged, "Only flagged devices");
        let r = self.report.as_ref().unwrap();
        egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("pci").striped(true).num_columns(8).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["", "Windows name", "VEN:DEV", "Subsystem", "ID database says", "Signed-driver check", "State", "Driver"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for p in r.pci.iter().filter(|p| !self.pci_only_flagged || p.flagged) {
                    ui.label(if p.flagged { RichText::new("⚠").color(sev_color(Severity::High)) } else { RichText::new("✔").color(Color32::from_rgb(70, 190, 110)) });
                    ui.label(&p.name).on_hover_text(&p.instance_id);
                    ui.label(RichText::new(format!("{}:{}", p.vendor_id, p.device_id)).monospace());
                    ui.label(RichText::new(&p.subsys).monospace());
                    let db = match (&p.db_vendor, &p.db_device) {
                        (Some(v), Some(d)) => format!("{v} / {d}"),
                        (Some(v), None) => format!("{v} / unknown device"),
                        _ => "UNKNOWN VENDOR".into(),
                    };
                    ui.label(db);
                    ui.label(if p.trust.is_empty() { RichText::new("not confirmed").weak() } else { RichText::new(&p.trust).color(Color32::from_rgb(70, 190, 110)) });
                    ui.label(if p.present { "Present".to_string() } else { "Not present".to_string() });
                    ui.label(if p.problem_code != 0 { format!("{} (problem {})", p.driver, p.problem_code) } else { p.driver.clone() });
                    ui.end_row();
                }
            });
        });
    }

    fn history_tab(&mut self, ui: &mut egui::Ui) {
        let r = self.report.as_ref().unwrap();
        ui.label(RichText::new("Devices connected, removed or reconfigured in the last 30 days (device properties + Kernel-PnP event log).").weak());
        egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            if r.history.is_empty() {
                ui.label("No device changes recorded in the last 30 days.");
            }
            egui::Grid::new("hist").striped(true).num_columns(5).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["When", "Event", "Device", "Instance ID", "Source"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for h in &r.history {
                    ui.label(RichText::new(&h.when).monospace());
                    ui.label(&h.event);
                    ui.label(&h.name);
                    ui.label(RichText::new(&h.instance_id).monospace().size(11.0));
                    ui.label(RichText::new(&h.source).weak());
                    ui.end_row();
                }
            });
        });
    }

    fn drivers_tab(&mut self, ui: &mut egui::Ui) {
        ui.checkbox(&mut self.drivers_only_flagged, "Only flagged drivers");
        let r = self.report.as_ref().unwrap();
        egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("drv").striped(true).num_columns(5).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["", "Driver", "Signature", "Signer", "Path"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for d in r.drivers.iter().filter(|d| !self.drivers_only_flagged || d.flagged) {
                    ui.label(if d.flagged { RichText::new("⚠").color(sev_color(Severity::High)) } else { RichText::new("✔").color(Color32::from_rgb(70, 190, 110)) });
                    ui.label(&d.name);
                    ui.label(&d.status);
                    ui.label(&d.signer);
                    ui.label(RichText::new(&d.path).monospace().size(11.0));
                    ui.end_row();
                }
            });
            if self.drivers_only_flagged && !r.drivers.iter().any(|d| d.flagged) {
                ui.label("No loaded driver was flagged.");
            }
        });
    }

    fn identifiers_tab(&mut self, ui: &mut egui::Ui) {
        let r = self.report.as_ref().unwrap();
        ui.label(RichText::new("Hardware identifiers anti-cheats use for bans. Spoofers change these; mismatches between sources are flagged in Findings.").weak());
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("ids").striped(true).num_columns(2).spacing([20.0, 4.0]).show(ui, |ui| {
                for (k, v) in &r.identifiers {
                    ui.label(RichText::new(k).strong());
                    ui.label(RichText::new(if v.is_empty() { "(empty)" } else { v }).monospace());
                    ui.end_row();
                }
            });
        });
    }

    fn do_lookup(&mut self) {
        let Some(db) = &self.db else {
            self.lookup_result = Some(Err("ID database is still loading. Try again in a moment.".into()));
            return;
        };
        self.lookup_result = Some(db.lookup_str(&self.lookup_input).ok_or_else(|| {
            "Could not read an ID. Examples: PCI\\VEN_8086&DEV_15B8, USB\\VID_0403&PID_601F, 10ee:0666".to_string()
        }));
    }

    fn lookup_tab(&mut self, ui: &mut egui::Ui) {
        ui.label("Paste a hardware ID from Device Manager (Details → Hardware Ids) to check that it belongs to a real, registered product.");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let edit = ui.add(egui::TextEdit::singleline(&mut self.lookup_input).desired_width(420.0).hint_text("PCI\\VEN_10EC&DEV_8168  or  USB\\VID_0403&PID_601F"));
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("Look up").clicked() || enter {
                self.do_lookup();
            }
            if ui.add_enabled(!self.db_loading, egui::Button::new("Update database")).on_hover_text("Download the latest pci.ids and usb.ids").clicked() {
                let ctx = ui.ctx().clone();
                self.load_db(&ctx, true);
            }
        });
        ui.add_space(10.0);
        match &self.lookup_result {
            Some(Ok(l)) => {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let bus = if l.bus == crate::ids::Bus::Pci { "PCI" } else { "USB" };
                    ui.label(RichText::new(format!(
                        "{bus}  vendor {:04X}{}",
                        l.vendor_id,
                        l.device_id.map(|d| format!("  device {d:04X}")).unwrap_or_default()
                    ))
                    .monospace()
                    .size(15.0));
                    let ok = l.vendor_name.is_some() && (l.device_id.is_none() || l.device_name.is_some());
                    let c = if !l.db_loaded { Color32::GRAY } else if ok { Color32::from_rgb(70, 190, 110) } else { sev_color(Severity::High) };
                    ui.label(RichText::new(l.summary()).color(c).size(15.0));
                    let note = match (l.bus, l.vendor_id, l.device_id) {
                        (crate::ids::Bus::Pci, 0x10EE, _) | (crate::ids::Bus::Pci, 0x1172, _) | (crate::ids::Bus::Pci, 0x1204, _) => {
                            Some("This is an FPGA vendor. Real gaming PCs rarely contain one; DMA cheat cards use these IDs by default.")
                        }
                        (crate::ids::Bus::Usb, 0x0403, Some(0x601F)) | (crate::ids::Bus::Usb, 0x0403, Some(0x601E)) => {
                            Some("FTDI FT60x USB3 bridge: the chip most DMA cards use to talk to the second PC.")
                        }
                        _ => None,
                    };
                    if let (Some(idx), Some(d)) = (&self.signed, l.device_id) {
                        let bus = if l.bus == crate::ids::Bus::Pci { "PCI" } else { "USB" };
                        match idx.lookup(bus, l.vendor_id, d) {
                            Some(inf) => ui.colored_label(Color32::from_rgb(70, 190, 110), format!("Named in a signed Windows driver package on this PC: {inf}")),
                            None => ui.label(RichText::new("Not named in any signed driver package installed on this PC.").weak()),
                        };
                    }
                    if self.user_trust.has_hwid(&format!("{}\\VEN_{:04X}&DEV_{:04X}", "PCI", l.vendor_id, l.device_id.unwrap_or(0))) {
                        ui.colored_label(Color32::from_rgb(70, 190, 110), "On your trusted list.");
                    }
                    if let Some(n) = note {
                        ui.colored_label(sev_color(Severity::Critical), n);
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new("A registered ID is not proof a device is genuine: DMA firmware can copy a real card's IDs. Check that the name matches the card physically installed.").weak().size(11.0));
                    ui.hyperlink_to("Check online (devicehunt.com)", l.online_url());
                });
            }
            Some(Err(e)) => {
                ui.colored_label(sev_color(Severity::Medium), e);
            }
            None => {}
        }
    }
}

impl App {
    /// Adds a finding's hardware ID or driver to the user trust list, drops
    /// it from the current report and re-scores.
    fn trust_finding(&mut self, idx: usize) {
        let Some(r) = self.report.as_mut() else { return };
        let Some(f) = r.findings.get(idx) else { return };
        let Some((is_hw, key)) = trust_key(f) else { return };
        let dma = f.reasons.iter().any(|x| x.contains("DMA watchlist") || x.contains("FT60") || x.contains("FPGA"));
        if is_hw {
            if !self.user_trust.hwids.contains(&key) {
                self.user_trust.hwids.push(key.clone());
            }
        } else if !self.user_trust.drivers.contains(&key) {
            self.user_trust.drivers.push(key.clone());
        }
        self.status = match self.user_trust.save() {
            Ok(_) => format!("Trusted {key}. It is ignored from the next scan on{}.", if dma { " (its DMA signature is still reported)" } else { "" }),
            Err(e) => format!("Could not save trusted list: {e}"),
        };
        if !dma {
            r.findings.remove(idx);
            r.likelihood = likelihood(&r.findings);
        }
    }

    fn trust_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.label(RichText::new("What the scanner treats as known-good").strong().size(16.0));
            ui.label("Trust lowers ID-based and \"recently added\" findings. It never hides FPGA / DMA watchlist hits, because DMA firmware can copy a real card's IDs.");
            ui.add_space(8.0);
            egui::Grid::new("trust_sum").num_columns(2).spacing([20.0, 4.0]).striped(true).show(ui, |ui| {
                let n_sig = self.signed.as_ref().map(|s| s.ids.len()).unwrap_or(0);
                let n_pkg = self.signed.as_ref().map(|s| s.packages).unwrap_or(0);
                ui.label(RichText::new("Signed driver hardware IDs").strong());
                ui.label(format!("{n_sig} IDs from {n_pkg} driver packages in this PC's Windows Driver Store"));
                ui.end_row();
                let (pci, usb) = self.db.as_ref().map(|d| (d.dbs.pci.as_ref().map(|x| x.vendor_count()).unwrap_or(0), d.dbs.usb.as_ref().map(|x| x.vendor_count()).unwrap_or(0))).unwrap_or((0, 0));
                ui.label(RichText::new("Registered vendors (pci.ids / usb.ids)").strong());
                ui.label(format!("{pci} PCI vendors, {usb} USB vendors"));
                ui.end_row();
                ui.label(RichText::new("Trusted driver signers").strong());
                ui.label(format!("{}", crate::trust::TRUSTED_SIGNERS.len()));
                ui.end_row();
                ui.label(RichText::new("Known anti-cheat / hardware tool drivers").strong());
                ui.label(format!("{}", crate::trust::KNOWN_GOOD_DRIVERS.len() + crate::trust::ANTICHEAT_SERVICES.len()));
                ui.end_row();
            });
            ui.add_space(12.0);
            ui.label(RichText::new("Your trusted list").strong().size(16.0));
            ui.label(RichText::new(format!("Saved in {}", crate::trust::data_dir().join("trusted.json").display())).weak().size(11.0));
            let mut remove_hw = None;
            let mut remove_drv = None;
            if self.user_trust.hwids.is_empty() && self.user_trust.drivers.is_empty() {
                ui.label("Empty. Use the Trust button on a finding to add one.");
            }
            for (i, h) in self.user_trust.hwids.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("Remove").clicked() {
                        remove_hw = Some(i);
                    }
                    ui.label(RichText::new(h).monospace());
                });
            }
            for (i, d) in self.user_trust.drivers.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("Remove").clicked() {
                        remove_drv = Some(i);
                    }
                    ui.label(RichText::new(format!("driver: {d}")).monospace());
                });
            }
            if let Some(i) = remove_hw {
                self.user_trust.hwids.remove(i);
                let _ = self.user_trust.save();
            }
            if let Some(i) = remove_drv {
                self.user_trust.drivers.remove(i);
                let _ = self.user_trust.save();
            }
        });
    }
}

impl App {
    fn overlays_tab(&mut self, ui: &mut egui::Ui) {
        let r = self.report.as_ref().unwrap();
        ui.label(RichText::new("Windows that draw over other programs (always on top, transparent, click-through or hidden from capture). Cheat overlays usually only exist while the game runs, so scan in-game.").weak());
        egui::ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            if r.overlays.is_empty() {
                ui.label("No overlay-like windows were open during the scan.");
            }
            egui::Grid::new("ovl").striped(true).num_columns(6).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["", "Program", "Window title", "Class", "Flags", "Signed by"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for o in &r.overlays {
                    let icon = if o.flagged {
                        RichText::new("⚠").color(sev_color(Severity::High))
                    } else if o.known {
                        RichText::new("✔").color(Color32::from_rgb(70, 190, 110))
                    } else {
                        RichText::new("•").weak()
                    };
                    ui.label(icon);
                    ui.label(&o.process).on_hover_text(&o.path);
                    ui.label(&o.title);
                    ui.label(RichText::new(&o.class).monospace().size(11.0));
                    ui.label(&o.flags);
                    ui.label(&o.signer);
                    ui.end_row();
                }
            });
        });
    }
}
