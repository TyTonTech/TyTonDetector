# TyTon Detector

Windows desktop app (Rust + egui) that looks for signs of DMA cheat hardware,
cheat drivers and HWID spoofers, and gives an itemized report with a cheat
likelihood between 1% and 99% (never 0 or 100).

## Build

Needs the sibling crate `../tyton-hwid` (hardware ID lookup and verification).

```
# on Windows
cargo build --release
# cross-compile from Linux
rustup target add x86_64-pc-windows-gnu   # plus the mingw-w64 gcc package
cargo build --release --target x86_64-pc-windows-gnu
```

The exe asks for administrator rights (needed for event logs, prefetch, driver info).

## What it checks

| Area | Checks |
|---|---|
| PCIe devices | Every PCI device Windows has seen, present or not, run through `tyton_hwid::verify`: FPGA / DMA watchlist IDs (e.g. Xilinx 10EE:0666), unregistered vendor/device IDs, blank subsystem, class code vs Windows class mismatch, driver problem codes, no driver. Plus: card first seen in last 14 days, card removed in last 14 days. |
| USB | FTDI FT601/FT600 USB3 bridge (the DMA card data link), present or seen in last 30 days. Arduino/Teensy/CH9329-style boards used as KMBox-like input spoofers (low weight). |
| Unplug history | SetupAPI LastRemovalDate / FirstInstallDate (last 30 days) and the Kernel-PnP/Configuration event log. Devices found in the log whose device record has been deleted are flagged. |
| Drivers | Loaded kernel drivers with Authenticode/catalog signature (PowerShell Get-AuthenticodeSignature), loaded-but-deleted files, drivers from user/temp folders, known abused drivers (iqvw64e, dbk64, capcom...), random names, leftover random-named services, FTDI D3XX driver. |
| System config | Test signing, integrity checks off, kernel debug, vulnerable driver blocklist off, HVCI state. |
| Overlays | Visible windows that are always-on-top + transparent/click-through over most of a monitor, or hidden from screen capture (display affinity), from programs that are not known, correctly signed overlays (Discord, Steam, NVIDIA, Game Bar, OBS...). Legit overlay window classes (e.g. NVIDIA `CEF-OSC-WIDGET`) owned by the wrong program = overlay hijack. Titles with phantom/esp/radar/aimbot. Monitor EDIDs that look like HDMI mixers/capture chips (DMA fusers). Scan while the game is running. |
| Spoofers | SMBIOS UUID blank/zero, disk serial mismatch between Win32_DiskDrive and MSFT_PhysicalDisk, motherboard strings registry vs WMI, malformed MachineGuid, MAC overrides, Prefetch / running process / file traces of pcileech, MemProcFS, kdmapper, spoofers, KMBox. |

## Score

Each finding has a weight (Low 4%, Medium 12%, High 30%, Critical 55%). They combine as
independent probabilities, `1 - Π(1 - w)`, mapped to 1..99%.

## Limits

- PCI config space cannot be read from user mode without a kernel driver, so checks rely on
  what Windows reports. A well-made DMA firmware that copies a real card fully can pass.
- A DMA card in a second PC is invisible; only the game PC side is scanned.
- Keyword lists, the KMBox USB IDs and some event IDs are best-knowledge guesses to tune.
