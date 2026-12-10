//! Native Authenticode check for driver files: embedded signatures first,
//! then the Windows catalog database (how most inbox/WHQL drivers are signed).
//! Replaces the PowerShell check, which failed on some systems.

use std::os::windows::io::AsRawHandle;
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::*;
use windows::core::{GUID, HSTRING, PCWSTR};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigStatus {
    /// Signature verified to a trusted root.
    Valid,
    /// No embedded signature and not in any catalog.
    NotSigned,
    /// File changed after it was signed.
    HashMismatch,
    /// Signed, but the chain is not trusted (self-signed, test cert, revoked...).
    Untrusted(u32),
    /// File could not be opened.
    Unreadable,
}

impl SigStatus {
    pub fn label(&self) -> String {
        match self {
            SigStatus::Valid => "Valid".into(),
            SigStatus::NotSigned => "NotSigned".into(),
            SigStatus::HashMismatch => "HashMismatch".into(),
            SigStatus::Untrusted(c) => format!("Untrusted (0x{c:08X})"),
            SigStatus::Unreadable => "Unreadable".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SigInfo {
    pub status: SigStatus,
    pub signer: String,
    pub via_catalog: bool,
}

const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;

unsafe fn signer_name(state: HANDLE) -> String {
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return String::new();
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return String::new();
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 256];
        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf)) as usize;
        String::from_utf16_lossy(&buf[..n.saturating_sub(1)])
    }
}

/// Runs WinVerifyTrust and returns (result code, signer).
unsafe fn run_trust(data: &mut WINTRUST_DATA) -> (u32, String) {
    unsafe {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
        let rc = WinVerifyTrust(HWND::default(), &mut action, data as *mut _ as *mut _) as u32;
        let signer = if rc == 0 { signer_name(data.hWVTStateData) } else { String::new() };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, data as *mut _ as *mut _);
        (rc, signer)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn verify_embedded_with_signer(path: &str) -> (u32, String) {
    let wpath = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wpath.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_FILE, ..Default::default() };
    data.Anonymous.pFile = &mut file;
    unsafe { run_trust(&mut data) }
}

/// Looks the file's hash up in the system catalogs and verifies the catalog.
fn verify_catalog(path: &str) -> Option<(u32, String)> {
    let f = std::fs::File::open(path).ok()?;
    let h = HANDLE(f.as_raw_handle());
    for alg in ["SHA256", "SHA1"] {
        unsafe {
            let mut admin: isize = 0;
            let halg = HSTRING::from(alg);
            if CryptCATAdminAcquireContext2(&mut admin, None, &halg, None, None).is_err() {
                continue;
            }
            let mut size = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut size, None, None);
            let mut hash = vec![0u8; size.max(1) as usize];
            if size == 0 || CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut size, Some(hash.as_mut_ptr()), None).is_err() {
                let _ = CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            hash.truncate(size as usize);
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
            if cat == 0 {
                let _ = CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            let mut info = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
            let mut result = None;
            if CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok() {
                let tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
                let wtag = wide(&tag);
                let wpath = wide(path);
                let mut ci = WINTRUST_CATALOG_INFO {
                    cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                    pcwszMemberTag: PCWSTR(wtag.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                    hMemberFile: h,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: hash.len() as u32,
                    hCatAdmin: admin,
                    ..Default::default()
                };
                let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_CATALOG, ..Default::default() };
                data.Anonymous.pCatalog = &mut ci;
                result = Some(run_trust(&mut data));
            }
            let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if result.is_some() {
                return result;
            }
        }
    }
    None
}

pub fn verify_file(path: &str) -> SigInfo {
    if std::fs::metadata(path).is_err() {
        return SigInfo { status: SigStatus::Unreadable, signer: String::new(), via_catalog: false };
    }
    let (rc, signer) = verify_embedded_with_signer(path);
    if rc == 0 {
        return SigInfo { status: SigStatus::Valid, signer, via_catalog: false };
    }
    if rc == TRUST_E_BAD_DIGEST {
        return SigInfo { status: SigStatus::HashMismatch, signer: String::new(), via_catalog: false };
    }
    // No (usable) embedded signature: try the catalog database.
    if let Some((crc, signer)) = verify_catalog(path) {
        let status = if crc == 0 { SigStatus::Valid } else { SigStatus::Untrusted(crc) };
        return SigInfo { status, signer, via_catalog: true };
    }
    let status = if rc == TRUST_E_NOSIGNATURE || rc == TRUST_E_SUBJECT_FORM_UNKNOWN || rc == TRUST_E_PROVIDER_UNKNOWN {
        SigStatus::NotSigned
    } else {
        SigStatus::Untrusted(rc)
    };
    SigInfo { status, signer: String::new(), via_catalog: false }
}
