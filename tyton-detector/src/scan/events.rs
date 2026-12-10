//! Device history from the Kernel-PnP event log. This keeps records even
//! after someone uninstalls a device to hide it from Device Manager.

use windows::Win32::System::EventLog::*;
use windows::core::HSTRING;
use crate::model::*;
use std::collections::HashSet;

pub struct PnpEvent {
    pub when: String,
    pub id: u32,
    pub instance_id: String,
}

const PREFIXES: &[&str] = &["PCI\\", "USB\\", "FTDIBUS\\", "THUNDERBOLT\\", "USB4\\", "HID\\"];

/// Pulls the first device instance ID out of rendered event XML.
fn extract_instance(xml: &str) -> Option<String> {
    // Preferred: <Data Name='DeviceInstanceId'>PCI\...</Data>
    if let Some(i) = xml.find("DeviceInstanceId") {
        let rest = &xml[i..];
        if let Some(gt) = rest.find('>') {
            let val: String = rest[gt + 1..].chars().take_while(|&c| c != '<').collect();
            if !val.trim().is_empty() {
                return Some(val.trim().to_string());
            }
        }
    }
    let up = xml.to_ascii_uppercase();
    for p in PREFIXES {
        if let Some(i) = up.find(p) {
            let val: String = xml[i..].chars().take_while(|&c| !matches!(c, '<' | '"' | '\'' | ' ')).collect();
            return Some(val);
        }
    }
    None
}

fn between<'a>(s: &'a str, start: &str, end: char) -> Option<&'a str> {
    let i = s.find(start)? + start.len();
    let rest = &s[i..];
    Some(&rest[..rest.find(end)?])
}

fn render_xml(ev: EVT_HANDLE) -> Option<String> {
    unsafe {
        let mut used = 0u32;
        let mut count = 0u32;
        let _ = EvtRender(None, ev, EvtRenderEventXml.0, 0, None, &mut used, &mut count);
        if used == 0 {
            return None;
        }
        let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
        EvtRender(None, ev, EvtRenderEventXml.0, (buf.len() * 2) as u32, Some(buf.as_mut_ptr() as *mut _), &mut used, &mut count).ok()?;
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
}

/// Reads Kernel-PnP/Configuration events from the last `days` days with the
/// native Event Log API (newest first).
pub fn read_pnp_events(days: u32) -> Result<Vec<PnpEvent>, String> {
    let ms = days as u64 * 24 * 3600 * 1000;
    let query = HSTRING::from(format!("*[System[TimeCreated[timediff(@SystemTime) <= {ms}]]]"));
    let path = HSTRING::from("Microsoft-Windows-Kernel-PnP/Configuration");
    let mut events = Vec::new();
    unsafe {
        let q = EvtQuery(None, &path, &query, EvtQueryChannelPath.0 | EvtQueryReverseDirection.0).map_err(|e| e.message())?;
        let mut handles = [0isize; 64];
        'outer: loop {
            let mut got = 0u32;
            if EvtNext(q, &mut handles, 1000, 0, &mut got).is_err() || got == 0 {
                break;
            }
            for &h in &handles[..got as usize] {
                let ev = EVT_HANDLE(h);
                if let Some(xml) = render_xml(ev) {
                    let id = between(&xml, "<EventID", '<')
                        .and_then(|s| s.rsplit('>').next())
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                    let when = between(&xml, "SystemTime='", '\'')
                        .or_else(|| between(&xml, "SystemTime=\"", '"'))
                        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_default();
                    if let Some(instance_id) = extract_instance(&xml) {
                        events.push(PnpEvent { when, id, instance_id });
                    }
                }
                let _ = EvtClose(ev);
                if events.len() > 20_000 {
                    break 'outer;
                }
            }
        }
        let _ = EvtClose(q);
    }
    Ok(events)
}

pub fn event_name(id: u32) -> &'static str {
    // Kernel-PnP/Configuration event IDs (best knowledge; Windows does not document all of them).
    match id {
        400 => "Configured",
        401 => "Configuration failed",
        410 => "Started",
        411 => "Failed to start",
        420 => "Deleted",
        430 => "Needs further install",
        440 | 441 | 442 => "Removal / veto",
        _ => "PnP event",
    }
}

/// Adds event-log history rows and flags hardware whose device record is
/// gone but whose events remain (typical after a manual cleanup).
pub fn check(events: &[PnpEvent], known_ids: &HashSet<String>, signed: &crate::trust::SignedIdIndex, report: &mut Report) {
    let mut flagged = HashSet::new();
    for e in events {
        let up = e.instance_id.to_ascii_uppercase();
        let record_gone = !known_ids.contains(&up);
        let dma_link = up.contains("VID_0403&PID_601F") || up.contains("VID_0403&PID_601E") || up.contains("VID_0403+PID_601F");
        let fpga = ["VEN_10EE", "VEN_1172", "VEN_1204", "VEN_11AA"].iter().any(|v| up.contains(v));
        let hw_bus = up.starts_with("PCI\\") || up.starts_with("USB\\") || up.starts_with("FTDIBUS\\") || up.starts_with("THUNDERBOLT\\");
        // Only keep rows that say something: deletions/removals, and anything
        // about devices whose record is gone or that match DMA hardware.
        let interesting = hw_bus && ((420..=442).contains(&e.id) || (record_gone && up.starts_with("PCI\\")) || dma_link || fpga);
        if interesting {
            report.history.push(HistoryRow {
                when: e.when.clone(),
                event: format!("{} ({})", event_name(e.id), e.id),
                name: String::new(),
                instance_id: e.instance_id.clone(),
                source: "Kernel-PnP event log".into(),
            });
        }
        if (dma_link || fpga || (record_gone && up.starts_with("PCI\\"))) && flagged.insert(up.clone()) {
            // A deleted record of a real, signed-driver device is usually a
            // driver cleaner (e.g. DDU when swapping GPUs), so it counts less.
            let known_real = crate::ids::parse_hwid(&up)
                .and_then(|(_, v, d)| d.map(|d| (v, d)))
                .and_then(|(v, d)| signed.lookup("PCI", v, d))
                .is_some();
            let mut f = Finding::new(
                if dma_link || fpga {
                    Severity::High
                } else if known_real {
                    Severity::Low
                } else {
                    Severity::Medium
                },
                Category::UnpluggedDevice,
                e.instance_id.clone(),
            )
            .ev("Event", format!("{} ({})", event_name(e.id), e.id))
            .ev("When", e.when.clone())
            .hwid(e.instance_id.clone());
            if dma_link {
                f = f.reason("Event log shows an FTDI FT60x USB3 bridge, the chip DMA cards use to send memory to a second PC.");
            }
            if fpga {
                f = f.reason("Event log shows an FPGA-vendor PCIe device (default DMA cheat firmware ID).");
            }
            if record_gone {
                f = f.reason(if known_real {
                    "The device record was removed from Windows, but its ID belongs to real hardware with a signed driver. Driver cleaners such as DDU do this too."
                } else {
                    "The device appears in the event log but its device record has been removed from Windows. That usually means someone uninstalled it to hide it."
                });
            }
            report.findings.push(f);
        }
    }
}
