use tyton_hwid::*;

fn dbs() -> Databases {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    Databases {
        pci: Some(IdDatabase::from_path(DbKind::Pci, format!("{dir}pci.ids")).unwrap()),
        usb: Some(IdDatabase::from_path(DbKind::Usb, format!("{dir}usb.ids")).unwrap()),
    }
}

fn has(v: &Verdict, code: FindingCode) -> bool {
    v.findings.iter().any(|f| f.code == code)
}

#[test]
fn parses_pci_ids() {
    let d = dbs();
    let pci = d.pci.as_ref().unwrap();
    assert_eq!(pci.version.as_deref(), Some("2026.11.01"));
    assert_eq!(pci.vendor_count(), 4);
    assert_eq!(
        pci.lookup(0x10EC, 0x8168, Some((0x1043, 0x8677))),
        Lookup::Known {
            vendor: "Realtek Semiconductor Co., Ltd.",
            device: "RTL8111/8168/8211/8411 PCI Express Gigabit Ethernet Controller",
            subsystem: Some("PRIME B450M-A Motherboard"),
        }
    );
    assert_eq!(pci.lookup(0xDEAD, 0x0001, None), Lookup::UnknownVendor);
    assert!(matches!(pci.lookup(0x10EC, 0x1234, None), Lookup::UnknownDevice { .. }));
    assert_eq!(pci.class_name(0x02, 0x00).as_deref(), Some("Network controller / Ethernet controller"));
    // Class section lines must not leak into vendors.
    assert!(pci.vendor(0x0000).is_none());
}

#[test]
fn parses_usb_ids_and_skips_trailing_sections() {
    let d = dbs();
    let usb = d.usb.as_ref().unwrap();
    assert_eq!(usb.vendor_count(), 2);
    assert!(matches!(usb.lookup(0x046D, 0xC52B, None), Lookup::Known { device: "Unifying Receiver", .. }));
}

#[test]
fn rejects_non_ids_text() {
    assert!(matches!(IdDatabase::parse(DbKind::Pci, "<html>blocked</html>"), Err(DbError::Empty)));
}

#[test]
fn parses_windows_ids() {
    let id: HardwareId = r"PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15\4&2a3b&0&00E4".parse().unwrap();
    assert_eq!((id.vendor, id.device), (0x10EC, 0x8168));
    assert_eq!(id.subsys(), Some((0x1043, 0x8677)));
    assert_eq!(id.revision, Some(0x15));

    let merged = HardwareId::from_id_list([
        r"PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15",
        r"PCI\VEN_10EC&DEV_8168&REV_15",
        r"PCI\VEN_10EC&DEV_8168&CC_020000",
        r"PCI\CC_0200",
    ])
    .unwrap();
    assert_eq!(merged.class_code, Some(0x020000));
    assert_eq!(merged.subsys(), Some((0x1043, 0x8677)));
    assert_eq!(merged.to_string(), r"PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15&CC_020000");

    let usb: HardwareId = r"usb\vid_046d&pid_c52b&rev_1201&mi_00".parse().unwrap();
    assert_eq!((usb.bus, usb.vendor, usb.device, usb.interface), (DbKind::Usb, 0x046D, 0xC52B, Some(0)));
    assert!(r"ACPI\PNP0A08".parse::<HardwareId>().is_err());
    assert!(r"PCI\VEN_10EC".parse::<HardwareId>().is_err());
}

#[test]
fn genuine_nic_is_verified() {
    let id = HardwareId::pci(0x10EC, 0x8168).with_subsys(0x1043, 0x8677).with_class(0x020000);
    let mut dev = ObservedDevice::new(id);
    dev.os_name = Some("Realtek PCIe GbE Family Controller".into());
    dev.driver = DriverInfo::Service("rt640x64".into());
    let v = verify(&dbs(), &dev);
    assert_eq!(v.status, Status::Verified, "{:#?}", v.findings);
    assert!(v.suspicion() <= 0.01 + 1e-9);
    assert_eq!(v.subsystem_name.as_deref(), Some("PRIME B450M-A Motherboard"));
}

#[test]
fn pcileech_default_is_flagged() {
    let v = verify(&dbs(), &ObservedDevice::new(HardwareId::pci(0x10EE, 0x0666)));
    assert_eq!(v.status, Status::DmaSignature);
    assert!(has(&v, FindingCode::DmaSignature));
    assert!(v.suspicion() > 0.5);
    assert!(v.suspicion() < 1.0);
}

#[test]
fn spoofed_realtek_with_wrong_class_is_suspicious() {
    // Realtek NIC IDs copied onto firmware that still reports a generic class
    // and has no subsystem, and no driver loads.
    let id = HardwareId::pci(0x10EC, 0x8168).with_subsys(0, 0).with_class(0x050000);
    let mut dev = ObservedDevice::new(id);
    dev.os_name = Some("PCI Memory Controller".into());
    dev.driver = DriverInfo::NoDriver;
    dev.problem_code = Some(28);
    let v = verify(&dbs(), &dev);
    assert_eq!(v.status, Status::Suspicious, "{:#?}", v.findings);
    assert!(has(&v, FindingCode::ClassMismatch));
    assert!(has(&v, FindingCode::ZeroSubsystem));
    assert!(has(&v, FindingCode::NoDriverForKnownDevice));
    assert!(has(&v, FindingCode::EmulationTarget));
    assert!(v.suspicion() > 0.7, "{}", v.suspicion());
}

#[test]
fn unknown_vendor_is_suspicious() {
    let v = verify(&dbs(), &ObservedDevice::new(HardwareId::pci(0xBEEF, 0x0001)));
    assert_eq!(v.status, Status::Suspicious);
    assert!(has(&v, FindingCode::UnknownVendor));
}

#[test]
fn intel_mei_without_driver_is_not_flagged() {
    let mut dev = ObservedDevice::new(HardwareId::pci(0x8086, 0xA370).with_class(0x078000));
    dev.os_name = Some("PCI Simple Communications Controller".into());
    dev.driver = DriverInfo::NoDriver;
    let v = verify(&dbs(), &dev);
    assert!(!has(&v, FindingCode::NoDriverForKnownDevice), "{:#?}", v.findings);
}

#[test]
fn ft601_on_usb_is_flagged() {
    let v = verify(&dbs(), &ObservedDevice::new(HardwareId::usb(0x0403, 0x601F)));
    assert_eq!(v.status, Status::DmaSignature);
}

#[test]
fn missing_database_is_unchecked() {
    let v = verify(&Databases::default(), &ObservedDevice::new(HardwareId::pci(0x10EC, 0x8168)));
    assert_eq!(v.status, Status::Unchecked);
    assert!(v.suspicion() >= 0.01);
}

#[test]
fn usb_c_root_port_is_not_a_class_mismatch() {
    let mut dev = ObservedDevice::new(HardwareId::pci(0x8086, 0x7EC4).with_class(0x060400));
    dev.os_name = Some("PCI Express Root Port".into());
    dev.driver = DriverInfo::Service("pci".into());
    let v = verify(&dbs(), &dev);
    assert_eq!(v.status, Status::Verified, "{:#?}", v.findings);
}

#[test]
fn disabled_device_is_info_only() {
    let mut dev = ObservedDevice::new(HardwareId::pci(0x10EC, 0x8125).with_class(0x020000));
    dev.problem_code = Some(22);
    let v = verify(&dbs(), &dev);
    assert_eq!(v.status, Status::Verified, "{:#?}", v.findings);
}

#[test]
fn signed_driver_forgives_new_ids() {
    let mut dev = ObservedDevice::new(HardwareId::pci(0x8086, 0xAE0D));
    dev.signed_vendor_driver = Some(true);
    let v = verify(&dbs(), &dev);
    assert!(has(&v, FindingCode::UnknownDevice));
    assert_eq!(v.status, Status::Verified, "{:#?}", v.findings);
    dev.signed_vendor_driver = None;
    assert_eq!(verify(&dbs(), &dev).status, Status::Questionable);
}
