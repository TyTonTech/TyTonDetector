//! Look up IDs from the command line:
//!   cargo run --example lookup -- "PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&CC_020000" "USB\VID_0403&PID_601F"
//! Downloads pci.ids / usb.ids into ./ids-cache on first run.

use std::time::Duration;
use tyton_hwid::{fetch, verify, HardwareId, ObservedDevice};

fn main() {
    let (dbs, outcomes) = fetch::load_or_update("ids-cache".as_ref(), Duration::from_secs(7 * 86400));
    for o in &outcomes {
        eprintln!("database: {o:?}");
    }
    for arg in std::env::args().skip(1) {
        match arg.parse::<HardwareId>() {
            Err(e) => println!("{e}"),
            Ok(id) => {
                let v = verify(&dbs, &ObservedDevice::new(id));
                println!("{id}\n  {} -> {:?}, suspicion {:.0}%", v.display_name(), v.status, v.suspicion() * 100.0);
                for f in &v.findings {
                    println!("  [{} / {:?}] {}: {}", f.severity, f.confidence, f.title, f.detail);
                }
            }
        }
    }
}
