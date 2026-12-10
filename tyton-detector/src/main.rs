#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod ids;
mod model;
mod trust;
#[cfg(windows)]
mod scan;

#[cfg(all(not(windows), not(test)))]
compile_error!("TyTon Detector only runs on Windows. Build with --target x86_64-pc-windows-msvc or -gnu.");

/// `TyTonDetector.exe --scan <file.txt|file.json>` runs one scan without the
/// window and writes the report (used for testing and automation).
fn headless(out: &str) {
    let mut log = Vec::new();
    let db = std::sync::Arc::new(ids::IdDb::load(false, &mut log));
    let signed = std::sync::Arc::new(app::load_signed(&mut log));
    let user = trust::UserTrust::load();
    let mut report = app::run(db, signed, &user, |_, _| {});
    report.notes.extend(log);
    let data = if out.to_ascii_lowercase().ends_with(".json") {
        serde_json::to_string_pretty(&report).unwrap_or_default()
    } else {
        report.to_text()
    };
    let _ = std::fs::write(out, data);
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--scan") {
        headless(args.get(i + 1).map(String::as_str).unwrap_or("tyton-report.txt"));
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("TyTon Detector")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native("TyTon Detector", options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))))
}
