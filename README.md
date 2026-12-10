# TyTon Detector

Windows desktop app (Rust + egui) that looks for signs of DMA cheat hardware,
cheat drivers and HWID spoofers, and gives an itemized report with a cheat
likelihood score.

| Folder | What it is |
|---|---|
| [`tyton-detector`](tyton-detector) | The desktop app. See its README for what it checks and how scoring works. |
| [`tyton-hwid`](tyton-hwid) | Library for PCI/USB hardware ID lookup and DMA-spoof verification, used by the app. |

## Build

```
cd tyton-detector
cargo build --release
```

The exe ends up in `tyton-detector/target/release/`. Prebuilt exes are on the
Releases page.
