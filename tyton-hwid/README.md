# tyton_hwid

Hardware ID lookup and verification for TyTon Detector. A plain Rust library with
no GUI or Windows API code, so the windowed app can call it from a worker thread.

## What it does

1. **Parses `pci.ids` and `usb.ids`** (the public vendor/device/subsystem databases) and looks up any ID.
2. **Parses Windows IDs** such as `PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15` and `USB\VID_0403&PID_601F`,
   and merges a device's HardwareIds + CompatibleIds lists so the class code (`CC_`) is picked up.
3. **Verifies each device** and returns a `Verdict` with a status, the database names, itemized findings
   (severity + confidence + plain-English detail), and a per-device suspicion value between 0.01 and 0.99.
4. **Downloads and caches the databases** (feature `fetch`, on by default): uses the cache if it is under
   `max_age`, otherwise downloads, and falls back to an old cache if offline.

## Checks

| Code | Severity | Confidence | Fires when |
|---|---|---|---|
| `DmaSignature` | Critical/High | Likely/Guess | ID is on the DMA/FPGA watchlist (`src/known.rs`) |
| `InvalidVendorId` | Critical | Verified | Vendor is 0000 or FFFF |
| `UnknownVendor` | High | Verified | Vendor not in the database |
| `ClassMismatch` | High | Heuristic | Device name says NIC/audio/USB/etc. but the PCI class code says something else |
| `UnknownDevice` | Medium | Verified | Real vendor, unlisted device ID (Info when `signed_vendor_driver` is true) |
| `UnknownSubsystemVendor` | Medium | Verified | Subsystem vendor not registered |
| `NoDriverForKnownDevice` | Medium | Heuristic | Known NIC/Wi-Fi/audio/USB/storage part, but Windows shows a generic name or no vendor driver |
| `OsNameMismatch` | Medium | Heuristic | Windows name category differs from the ID's category |
| `DriverProblem` | Medium/Low/Info | Heuristic | Device Manager problem code (10, 28, 31, 43...; 22 "disabled" and 45 "not connected" are Info) |
| `ZeroSubsystem` | Low | Heuristic | Subsystem is 0000:0000 |
| `EmulationTarget` | Low | Guess | Device is a common DMA disguise (Realtek 8168, Intel I210/I225...) AND has other anomalies; those anomalies are raised one level |
| `SubsystemNotListed`, `DatabaseMissing` | Info | Verified | Informational only |

Per-device suspicion = `1 - Π(1 - severity_weight × confidence_factor)`, clamped to 0.01..0.99.
This is one input for the overall cheat-likelihood score, not the score itself.

## Things marked as guesses (please review)

- `10EE:0666` as the pcileech-fpga default ID: **Likely**, from memory, not checked against the repo today.
- Xilinx core defaults `10EE:7011/7021/7024`, Lattice `1204`, Microsemi `11AA`, FTDI `6010/6014` programmers: **Guess**.
- The whole `EMULATION_TARGETS` list (which real devices DMA firmware likes to copy): **Guess**.
- Keyword rules that map a device name to a category: **Heuristic**. Expect some false matches on odd names.
- Severity weights in `Severity::weight` are a starting point to tune with real scans.

## Use from the app

```rust
use std::time::Duration;
use tyton_hwid::{fetch, verify_all, DriverInfo, HardwareId, ObservedDevice};

// once, on a background thread
let (dbs, _outcomes) = fetch::load_or_update(&app_data_dir.join("ids"), Duration::from_secs(7 * 86400));

// per device from SetupAPI: HardwareIds + CompatibleIds, friendly name, service, problem code
let id = HardwareId::from_id_list(hw_ids.iter().chain(compat_ids.iter()).map(String::as_str)).unwrap();
let mut dev = ObservedDevice::new(id);
dev.os_name = Some(friendly_name);
dev.driver = match service { Some(s) => DriverInfo::Service(s), None => DriverInfo::NoDriver };
dev.problem_code = Some(problem);
dev.signed_vendor_driver = Some(id_in_signed_driver_store_inf); // forgives IDs newer than pci.ids
let verdicts = verify_all(&dbs, [&dev]);
```

Try it: `cargo run --example lookup -- "PCI\VEN_10EE&DEV_0666" "USB\VID_0403&PID_601F"`

Tests: `cargo test --all-features` (14 integration tests + doc test, all passing).

## Data licensing

`pci.ids` and `usb.ids` are dual-licensed GPL-2.0-or-later / BSD-3-Clause. The crate downloads them at
run time and does not bundle them.
