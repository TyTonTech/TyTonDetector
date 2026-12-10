//! Built-in watchlists of IDs linked to DMA hardware.
//!
//! Every entry carries a [`Confidence`]. Entries marked `Guess` come from general
//! knowledge of the DMA scene and have NOT been checked against a primary source;
//! review them before trusting them in production.

use crate::db::DbKind;
use crate::verify::{Confidence, Severity};

/// Matches a vendor, and optionally a device ID.
#[derive(Debug, Clone, Copy)]
pub struct Signature {
    pub bus: DbKind,
    pub vendor: u16,
    /// `None` = any device from this vendor.
    pub device: Option<u16>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub reason: &'static str,
}

impl Signature {
    pub fn matches(&self, bus: DbKind, vendor: u16, device: u16) -> bool {
        self.bus == bus && self.vendor == vendor && self.device.is_none_or(|d| d == device)
    }
}

const fn sig(
    bus: DbKind,
    vendor: u16,
    device: Option<u16>,
    severity: Severity,
    confidence: Confidence,
    reason: &'static str,
) -> Signature {
    Signature { bus, vendor, device, severity, confidence, reason }
}

use Confidence::*;
use DbKind::*;
use Severity::*;

/// IDs that by themselves point at DMA / FPGA hardware. Most specific entries first.
pub static DMA_SIGNATURES: &[Signature] = &[
    // --- Stock FPGA firmware -------------------------------------------------
    sig(Pci, 0x10EE, Some(0x0666), Critical, Likely,
        "Default ID of the open-source pcileech-fpga DMA firmware (Xilinx 10EE:0666)"),
    sig(Pci, 0x10EE, Some(0x7011), High, Guess,
        "Xilinx 7-series PCIe IP core default ID, used by unmodified FPGA DMA boards"),
    sig(Pci, 0x10EE, Some(0x7021), High, Guess,
        "Xilinx 7-series PCIe IP core default ID, used by unmodified FPGA DMA boards"),
    sig(Pci, 0x10EE, Some(0x7024), High, Guess,
        "Xilinx 7-series PCIe IP core default ID, used by unmodified FPGA DMA boards"),
    // --- FPGA vendors: rare in a gaming PC, common in DMA cards -------------
    sig(Pci, 0x10EE, None, High, Likely,
        "Xilinx/AMD FPGA. DMA cards (Screamer, Squirrel, Captain, 75T/35T boards) are Xilinx Artix-7 based"),
    sig(Pci, 0x1172, None, High, Likely,
        "Altera/Intel FPGA. Rare in consumer PCs; possible custom DMA hardware"),
    sig(Pci, 0x1204, None, High, Guess,
        "Lattice Semiconductor FPGA. Rare in consumer PCs; possible custom DMA hardware"),
    sig(Pci, 0x11AA, None, Medium, Guess,
        "Actel/Microsemi FPGA. Rare in consumer PCs"),
    // --- USB side of DMA kits -----------------------------------------------
    sig(Usb, 0x0403, Some(0x601F), High, Likely,
        "FTDI FT601 USB 3.0 FIFO bridge: the data link on Screamer/Squirrel-style DMA cards. \
         Normally plugged into the second PC, so seeing it on the game PC is notable"),
    sig(Usb, 0x0403, Some(0x6010), Low, Guess,
        "FTDI FT2232: common JTAG programmer chip, used to flash DMA firmware (also many legit dev boards)"),
    sig(Usb, 0x0403, Some(0x6014), Low, Guess,
        "FTDI FT232H: common JTAG/SPI programmer chip, used to flash DMA firmware (also many legit uses)"),
];

/// Real devices that custom DMA firmware is often built to imitate. A match alone
/// is NOT suspicious (millions of PCs have these); it only raises the weight of
/// any other anomaly found on the same device.
pub static EMULATION_TARGETS: &[Signature] = &[
    sig(Pci, 0x10EC, Some(0x8168), Low, Guess, "Realtek RTL8111/8168 Gigabit Ethernet"),
    sig(Pci, 0x10EC, Some(0x8125), Low, Guess, "Realtek RTL8125 2.5GbE"),
    sig(Pci, 0x10EC, Some(0x8161), Low, Guess, "Realtek RTL8111 Gigabit Ethernet"),
    sig(Pci, 0x10EC, Some(0xC821), Low, Guess, "Realtek RTL8821CE Wi-Fi"),
    sig(Pci, 0x10EC, Some(0xB822), Low, Guess, "Realtek RTL8822BE Wi-Fi"),
    sig(Pci, 0x8086, Some(0x1533), Low, Guess, "Intel I210 Gigabit Ethernet"),
    sig(Pci, 0x8086, Some(0x15F3), Low, Guess, "Intel I225-V 2.5GbE"),
    sig(Pci, 0x8086, Some(0x125C), Low, Guess, "Intel I226-V 2.5GbE"),
    sig(Pci, 0x168C, Some(0x002E), Low, Guess, "Qualcomm Atheros AR9287 Wi-Fi"),
    sig(Pci, 0x168C, Some(0x0032), Low, Guess, "Qualcomm Atheros AR9485 Wi-Fi"),
    sig(Pci, 0x14E4, Some(0x43A0), Low, Guess, "Broadcom BCM4360 Wi-Fi"),
    sig(Pci, 0x1102, Some(0x0012), Low, Guess, "Creative Sound Blaster (CA0132)"),
    sig(Pci, 0x1912, Some(0x0014), Low, Guess, "Renesas uPD720201 USB 3.0 host controller"),
    sig(Pci, 0x1912, Some(0x0015), Low, Guess, "Renesas uPD720202 USB 3.0 host controller"),
    sig(Pci, 0x1B21, Some(0x1142), Low, Guess, "ASMedia ASM1042 USB 3.0 host controller"),
    sig(Pci, 0x1B21, Some(0x1242), Low, Guess, "ASMedia ASM1142 USB 3.1 host controller"),
];

pub fn dma_signature(bus: DbKind, vendor: u16, device: u16) -> Option<&'static Signature> {
    DMA_SIGNATURES.iter().find(|s| s.matches(bus, vendor, device))
}

pub fn emulation_target(bus: DbKind, vendor: u16, device: u16) -> Option<&'static Signature> {
    EMULATION_TARGETS.iter().find(|s| s.matches(bus, vendor, device))
}

/// Coarse device category, used to compare what an ID claims to be with the
/// class code the hardware actually reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Category {
    Storage,
    Network,
    Display,
    Multimedia,
    Bridge,
    SerialBus,
    Wireless,
}

impl Category {
    /// PCI base class codes that are consistent with this category.
    pub fn pci_base_classes(self) -> &'static [u8] {
        match self {
            Category::Storage => &[0x01],
            // Wi-Fi cards report 0x02 (network) or 0x0D (wireless).
            Category::Network | Category::Wireless => &[0x02, 0x0D],
            Category::Display => &[0x03],
            Category::Multimedia => &[0x04],
            Category::Bridge => &[0x06],
            Category::SerialBus => &[0x0C],
        }
    }

    pub fn from_pci_base_class(base: u8) -> Option<Category> {
        Some(match base {
            0x01 => Category::Storage,
            0x02 => Category::Network,
            0x03 => Category::Display,
            0x04 => Category::Multimedia,
            0x06 => Category::Bridge,
            0x0C => Category::SerialBus,
            0x0D => Category::Wireless,
            _ => return None,
        })
    }
}

/// Guess a category from a device name (from pci.ids or from Windows).
/// Heuristic: returns `None` when the name is ambiguous.
pub fn category_from_name(name: &str) -> Option<Category> {
    let n = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| n.contains(w));
    // Order matters: "USB 3.0 eXtensible Host Controller" must not hit "controller" rules elsewhere.
    // Bridges first: "USB Type-C Subsystem PCIe Root Port" is a bridge, not a USB controller.
    if has(&["pci bridge", "pcie root port", "root port", "upstream port", "downstream port", "host bridge", "pci express switch"]) {
        Some(Category::Bridge)
    } else if has(&["wi-fi", "wifi", "wireless", "802.11", "wlan"]) {
        Some(Category::Wireless)
    } else if has(&["ethernet", "gigabit", "gbe", "network connection", "network adapter", "lan controller"]) {
        Some(Category::Network)
    } else if has(&["usb", "xhci", "ehci", "host controller", "thunderbolt", "smbus"]) {
        Some(Category::SerialBus)
    } else if has(&["audio", "sound", "hd audio", "high definition audio"]) {
        Some(Category::Multimedia)
    } else if has(&["nvme", "sata", "ahci", "raid", "ssd", "storage", "non-volatile memory"]) {
        Some(Category::Storage)
    } else if has(&["vga", "graphics", "geforce", "radeon", "display"]) {
        Some(Category::Display)
    } else {
        None
    }
}

/// Names Windows shows when no real driver matched the device.
pub fn is_generic_windows_name(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    matches!(
        n.as_str(),
        "pci device"
            | "unknown device"
            | "base system device"
            | "pci memory controller"
            | "pci simple communications controller"
            | "pci data acquisition and signal processing controller"
            | "pci serial port"
            | "pci encryption/decryption controller"
            | "multimedia controller"
            | "network controller"
            | "ethernet controller"
            | "video controller"
            | "other devices"
    )
}
