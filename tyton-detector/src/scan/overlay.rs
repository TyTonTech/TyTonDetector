//! Cheat overlay detection (ESP / radar overlays such as Phantom Overlay).
//!
//! Software overlays draw on a window that is always on top, transparent to
//! clicks, covers the game's monitor and is often hidden from screen capture
//! so it never shows up in recordings or anti-cheat screenshots. Some hijack
//! a legit overlay (NVIDIA, Discord, Steam) by drawing in its window.
//! Hardware "fusers" mix a second PC's overlay into the HDMI signal; the only
//! trace on this PC is the monitor's identity (EDID).
//!
//! Overlays usually only exist while the game is running, so scan in-game.

use super::devices::DeviceInfo;
use super::sig::{SigStatus, verify_file};
use crate::model::*;
use crate::trust;
use std::collections::HashMap;
use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, PWSTR};

const WDA_MONITOR: u32 = 0x1;
const WDA_EXCLUDEFROMCAPTURE: u32 = 0x11;

/// Programs that legitimately draw overlays, with the signer we expect.
/// A window of these classes/exes signed by someone else is a hijack sign.
const KNOWN_OVERLAYS: &[(&str, &str)] = &[
    ("discord.exe", "Discord"),
    ("steam.exe", "Valve"),
    ("steamwebhelper.exe", "Valve"),
    ("gameoverlayui.exe", "Valve"),
    ("gameoverlayui64.exe", "Valve"),
    ("nvidia overlay.exe", "NVIDIA"),
    ("nvidia share.exe", "NVIDIA"),
    ("nvidia app.exe", "NVIDIA"),
    ("nvcontainer.exe", "NVIDIA"),
    ("gamebar.exe", "Microsoft"),
    ("gamebarftserver.exe", "Microsoft"),
    ("xboxgamebarwidgets.exe", "Microsoft"),
    ("obs64.exe", "OBS"),
    ("rtss.exe", ""),
    ("msiafterburner.exe", "Micro-Star"),
    ("radeonsoftware.exe", "Advanced Micro Devices"),
    ("amdrsserv.exe", "Advanced Micro Devices"),
    ("amdrssrcext.exe", "Advanced Micro Devices"),
    ("medal.exe", "Medal"),
    ("overwolf.exe", "Overwolf"),
    ("eosoverlayrenderer-win64-shipping.exe", "Epic Games"),
    ("easyanticheat.exe", "Epic Games"),
    ("eadesktop.exe", "Electronic Arts"),
    ("igo64.exe", "Electronic Arts"),
    ("battle.net.exe", "Blizzard"),
    ("powertoys.exe", "Microsoft"),
    ("explorer.exe", "Microsoft"),
    ("textinputhost.exe", "Microsoft"),
    ("shellexperiencehost.exe", "Microsoft"),
    ("startmenuexperiencehost.exe", "Microsoft"),
    ("searchhost.exe", "Microsoft"),
    ("applicationframehost.exe", "Microsoft"),
    ("lockapp.exe", "Microsoft"),
    ("dwm.exe", "Microsoft"),
    ("ctfmon.exe", "Microsoft"),
    ("widgets.exe", "Microsoft"),
    ("msedgewebview2.exe", "Microsoft"),
];

/// Window classes that belong to legit overlays. Cheats draw into these
/// (overlay hijacking), so the owning process must be the real product.
const OVERLAY_CLASSES: &[(&str, &str)] = &[
    ("CEF-OSC-WIDGET", "NVIDIA"),            // NVIDIA GeForce/App overlay
    ("Chrome_WidgetWin_1", ""),                // Discord/Steam/Electron (too common; only used for title match)
    ("GameOverlayUI", "Valve"),
    ("MedalOverlayClass", "Medal"),
];

const OVERLAY_KEYWORDS: &[&str] = &["phantom", "esp", "radar", "aimbot", "wallhack", "cheat", "overlay hack", "dma"];

fn raise(sev: &mut Severity, s: Severity) {
    if s > *sev {
        *sev = s;
    }
}

struct Win {
    hwnd: HWND,
    pid: u32,
    class: String,
    title: String,
    ex: u32,
    rect: RECT,
    affinity: u32,
}

unsafe extern "system" fn collect(hwnd: HWND, lp: LPARAM) -> BOOL {
    unsafe {
        let list = &mut *(lp.0 as *mut Vec<Win>);
        if !IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
            return BOOL(1);
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        let mut cbuf = [0u16; 256];
        let cn = GetClassNameW(hwnd, &mut cbuf).max(0) as usize;
        let mut tbuf = [0u16; 512];
        let tn = GetWindowTextW(hwnd, &mut tbuf).max(0) as usize;
        let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
        let mut rect = RECT::default();
        let _ = GetWindowRect(hwnd, &mut rect);
        let mut affinity = 0u32;
        let _ = GetWindowDisplayAffinity(hwnd, &mut affinity);
        list.push(Win {
            hwnd,
            pid,
            class: String::from_utf16_lossy(&cbuf[..cn]),
            title: String::from_utf16_lossy(&tbuf[..tn]),
            ex,
            rect,
            affinity,
        });
        BOOL(1)
    }
}

fn process_path(pid: u32) -> String {
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        if ok { String::from_utf16_lossy(&buf[..len as usize]) } else { String::new() }
    }
}

/// Share of the window's monitor that the window covers (0..1).
fn monitor_coverage(w: &Win) -> f64 {
    unsafe {
        let mon = MonitorFromWindow(w.hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
        if !GetMonitorInfoW(mon, &mut mi).as_bool() {
            return 0.0;
        }
        let m = mi.rcMonitor;
        let ix = (w.rect.right.min(m.right) - w.rect.left.max(m.left)).max(0) as f64;
        let iy = (w.rect.bottom.min(m.bottom) - w.rect.top.max(m.top)).max(0) as f64;
        let area = ((m.right - m.left) as f64 * (m.bottom - m.top) as f64).max(1.0);
        ix * iy / area
    }
}

pub fn check_windows(report: &mut Report, user: &trust::UserTrust) {
    let mut wins: Vec<Win> = Vec::new();
    unsafe {
        let _ = EnumWindows(Some(collect), LPARAM(&mut wins as *mut _ as isize));
    }
    let mut sig_cache: HashMap<String, (SigStatus, String)> = HashMap::new();
    let mut paths: HashMap<u32, String> = HashMap::new();
    let mut topmost_count = 0;

    for w in &wins {
        let topmost = w.ex & WS_EX_TOPMOST.0 != 0;
        let layered = w.ex & WS_EX_LAYERED.0 != 0;
        let clickthrough = w.ex & WS_EX_TRANSPARENT.0 != 0;
        let noactivate = w.ex & WS_EX_NOACTIVATE.0 != 0;
        let toolwindow = w.ex & WS_EX_TOOLWINDOW.0 != 0;
        let hidden_from_capture = w.affinity == WDA_EXCLUDEFROMCAPTURE || w.affinity == WDA_MONITOR;
        let coverage = monitor_coverage(w);
        let title_hit = OVERLAY_KEYWORDS.iter().find(|k| {
            let t = w.title.to_ascii_lowercase();
            // whole-word-ish match to avoid "responsive" -> "esp"
            t.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == **k) || (k.contains(' ') && t.contains(**k))
        });
        let overlay_like = topmost && (layered || clickthrough) && coverage > 0.5;
        let class_hit = OVERLAY_CLASSES.iter().find(|(c, signer)| !signer.is_empty() && w.class == *c);
        if !(overlay_like || hidden_from_capture || title_hit.is_some() || class_hit.is_some()) {
            continue;
        }
        if topmost {
            topmost_count += 1;
        }

        let path = paths.entry(w.pid).or_insert_with(|| process_path(w.pid)).clone();
        let exe = path.rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
        let (status, signer) = if path.is_empty() {
            (SigStatus::Unreadable, String::new())
        } else {
            sig_cache
                .entry(path.clone())
                .or_insert_with(|| {
                    let s = verify_file(&path);
                    (s.status, s.signer)
                })
                .clone()
        };
        let valid = status == SigStatus::Valid;
        let known = KNOWN_OVERLAYS.iter().find(|(e, _)| *e == exe);
        let known_ok = match known {
            Some((_, want)) => valid && (want.is_empty() || signer.contains(want) || trust::trusted_signer(&signer)),
            None => false,
        };

        let flags = [
            (topmost, "always on top"),
            (layered, "transparent"),
            (clickthrough, "click-through"),
            (noactivate, "no-activate"),
            (toolwindow, "hidden from taskbar"),
            (hidden_from_capture, "HIDDEN FROM SCREEN CAPTURE"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ");

        let mut sev = Severity::Info;
        let mut f = Finding::new(Severity::Info, Category::Overlay, if w.title.is_empty() { format!("{exe} (window class {})", w.class) } else { format!("{exe}: \"{}\"", w.title) })
            .ev("Process", if path.is_empty() { format!("PID {} (access denied)", w.pid) } else { path.clone() })
            .ev("Signature", status.label())
            .ev("Signer", signer.clone())
            .ev("Window class", w.class.clone())
            .ev("Window flags", flags.clone())
            .ev("Covers monitor", format!("{:.0}%", coverage * 100.0));

        if let Some((c, want)) = class_hit {
            if !(valid && signer.contains(want)) {
                f = f.reason(format!(
                    "Window uses the {c} overlay class of {want}, but the program that owns it is not signed by {want}. This is how overlay-hijacking cheats hide their ESP."
                ));
                raise(&mut sev, Severity::High);
            }
        }
        if !known_ok {
            if overlay_like {
                f = f.reason("Full-screen, always-on-top, transparent window from a program that is not a known overlay. This is how ESP/radar overlays draw over the game.");
                raise(&mut sev, if clickthrough { Severity::High } else { Severity::Medium });
            }
            if hidden_from_capture {
                f = f.reason("Window hides itself from screenshots and recordings (display affinity). Cheat overlays do this so anti-cheat screenshots and clips stay clean.");
                raise(&mut sev, if overlay_like { Severity::Critical } else { Severity::Medium });
            }
            if !valid && sev >= Severity::Medium {
                f = f.reason("The program drawing it is not validly signed.");
                let next = if sev >= Severity::High { Severity::Critical } else { Severity::High };
                raise(&mut sev, next);
            }
        }
        if let Some(k) = title_hit {
            f = f.reason(format!("Window title contains \"{k}\"."));
            raise(&mut sev, if *k == "phantom" || *k == "aimbot" || *k == "wallhack" || *k == "esp" { Severity::High } else { Severity::Medium });
        }
        if user.has_driver(&exe) {
            sev = Severity::Info;
        }

        report.overlays.push(OverlayRow {
            process: exe.clone(),
            path: path.clone(),
            title: w.title.clone(),
            class: w.class.clone(),
            flags,
            signer: if valid { signer.clone() } else { status.label() },
            known: known_ok,
            flagged: sev > Severity::Info,
        });
        if sev > Severity::Info {
            f.severity = sev;
            report.findings.push(f);
        }
    }
    report.notes.push(format!(
        "Checked {} visible windows for overlays ({} overlay-like). Overlays usually only exist while the game is running: scan in-game for best results.",
        wins.len(),
        topmost_count
    ));
}

// ---------------------------------------------------------------------------
// Monitor EDID check for HDMI "fusers"
// ---------------------------------------------------------------------------

struct Edid {
    pnp: String,
    product: u16,
    name: String,
    serial: String,
}

fn parse_edid(b: &[u8]) -> Option<Edid> {
    if b.len() < 128 || b[..8] != [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0] {
        return None;
    }
    let m = u16::from_be_bytes([b[8], b[9]]);
    let ch = |v: u16| (((v & 0x1F) as u8) + b'A' - 1) as char;
    let pnp: String = [ch(m >> 10), ch(m >> 5), ch(m)].iter().collect();
    let product = u16::from_le_bytes([b[10], b[11]]);
    let mut name = String::new();
    let mut serial = String::new();
    for off in [54usize, 72, 90, 108] {
        let d = &b[off..off + 18];
        if d[0] == 0 && d[1] == 0 {
            let text: String = d[5..18].iter().take_while(|&&c| c != 0x0A).map(|&c| c as char).collect::<String>().trim().to_string();
            match d[3] {
                0xFC => name = text,
                0xFF => serial = text,
                _ => {}
            }
        }
    }
    Some(Edid { pnp, product, name, serial })
}

/// Name/maker patterns of HDMI mixers, capture chips and splitters that
/// fusers are built from. (Guess list: good fusers clone the real monitor's
/// EDID, so a clean result here proves little.)
const FUSER_NAME_HINTS: &[&str] = &["FUSER", "MERGE", "MIXER", "CAPTURE", "SPLITTER", "KVM", "HDMI", "1080P", "4K60", "EZCAP", "MS2130", "LT6911"];
const FUSER_PNP_HINTS: &[(&str, &str)] = &[
    ("MST", "MacroSilicon (HDMI capture/mixer chips)"),
    ("ITE", "ITE Tech (HDMI bridge chips)"),
    ("LTS", "Lontium (HDMI bridge chips)"),
    ("TSB", "Toshiba HDMI bridge (used in capture boxes)"),
    ("AVT", "AVerMedia (capture devices)"),
    ("ELG", "Elgato (capture devices)"),
];

pub fn check_monitors(devs: &[DeviceInfo], report: &mut Report) {
    use winreg::{RegKey, enums::HKEY_LOCAL_MACHINE};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for d in devs.iter().filter(|d| d.present && d.instance_id.to_ascii_uppercase().starts_with("DISPLAY\\")) {
        let key = format!("SYSTEM\\CurrentControlSet\\Enum\\{}\\Device Parameters", d.instance_id);
        let Ok(k) = hklm.open_subkey(&key) else { continue };
        let Ok(raw) = k.get_raw_value("EDID") else { continue };
        let Some(e) = parse_edid(&raw.bytes) else { continue };
        let label = format!("{} ({}{:04X})", if e.name.is_empty() { "unnamed monitor" } else { &e.name }, e.pnp, e.product);
        report.identifiers.push((format!("Monitor: {label}"), if e.serial.is_empty() { "(no serial in EDID)".into() } else { e.serial.clone() }));

        let up = e.name.to_ascii_uppercase();
        let mut f = Finding::new(Severity::Info, Category::Overlay, format!("Display: {label}"))
            .ev("Instance ID", d.instance_id.clone())
            .ev("EDID maker", e.pnp.clone())
            .ev("EDID name", e.name.clone());
        let mut sev = Severity::Info;
        if let Some(h) = FUSER_NAME_HINTS.iter().find(|h| up.contains(**h)) {
            f = f.reason(format!("Monitor identifies itself as \"{}\" (contains {h}). A real monitor reports its model; HDMI mixers/fusers and capture boxes report names like this. (Guess list)", e.name));
            sev = Severity::Medium;
        }
        if let Some((_, what)) = FUSER_PNP_HINTS.iter().find(|(p, _)| *p == e.pnp) {
            f = f.reason(format!("EDID maker code {} = {what}. The game PC's screen is going through a capture/bridge chip, which is how a fuser merges a DMA overlay into the picture. (Guess list)", e.pnp));
            sev = Severity::Medium;
        }
        if e.name.is_empty() && e.serial.is_empty() {
            f = f.reason("Monitor reports no model name and no serial in its EDID. Real monitors almost always do.");
            sev = sev.max(Severity::Low);
        }
        if sev > Severity::Info {
            f.severity = sev;
            report.findings.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edid_parse() {
        let mut b = vec![0u8; 128];
        b[..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
        // "DEL" = 0x10AC
        b[8] = 0x10;
        b[9] = 0xAC;
        b[54 + 3] = 0xFC;
        b[54 + 5..54 + 5 + 7].copy_from_slice(b"AW2725D");
        b[54 + 12] = 0x0A;
        let e = parse_edid(&b).unwrap();
        assert_eq!(e.pnp, "DEL");
        assert_eq!(e.name, "AW2725D");
    }
}
