//! Enumerates every device Windows has ever configured (present or not)
//! through SetupAPI, with the properties the checks need.

use chrono::{DateTime, Local, TimeZone, Utc};
use windows::Win32::Devices::DeviceAndDriverInstallation::*;
use windows::Win32::Devices::Properties::*;
use windows::Win32::Foundation::DEVPROPKEY;

#[allow(dead_code)] // kept for the report / future checks
#[derive(Debug, Clone, Default)]
pub struct DeviceInfo {
    pub instance_id: String,
    pub hardware_ids: Vec<String>,
    pub compatible_ids: Vec<String>,
    pub name: String,
    pub class: String,
    pub manufacturer: String,
    pub service: String,
    pub driver_provider: String,
    pub driver_version: String,
    pub driver_date: Option<DateTime<Local>>,
    pub location: String,
    pub matching_id: String,
    pub inf_path: String,
    pub parent: String,
    pub present: bool,
    pub problem_code: u32,
    pub first_install: Option<DateTime<Local>>,
    pub last_arrival: Option<DateTime<Local>>,
    pub last_removal: Option<DateTime<Local>>,
}

impl DeviceInfo {
    pub fn enumerator(&self) -> String {
        self.instance_id.split('\\').next().unwrap_or("").to_ascii_uppercase()
    }
    pub fn primary_hwid(&self) -> &str {
        self.hardware_ids.first().map(|s| s.as_str()).unwrap_or(&self.instance_id)
    }
}

fn get_raw(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    unsafe {
        let mut ty = DEVPROPTYPE(0);
        let mut needed = 0u32;
        let _ = SetupDiGetDevicePropertyW(set, data, key, &mut ty, None, Some(&mut needed), 0);
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        SetupDiGetDevicePropertyW(set, data, key, &mut ty, Some(&mut buf), Some(&mut needed), 0).ok()?;
        Some((ty.0, buf))
    }
}

fn utf16(buf: &[u8]) -> Vec<u16> {
    buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

fn get_string(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> String {
    get_raw(set, data, key)
        .map(|(_, b)| {
            let w = utf16(&b);
            let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
            String::from_utf16_lossy(&w[..end])
        })
        .unwrap_or_default()
}

fn get_list(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Vec<String> {
    get_raw(set, data, key)
        .map(|(_, b)| {
            utf16(&b)
                .split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(String::from_utf16_lossy)
                .collect()
        })
        .unwrap_or_default()
}

fn get_u32(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<u32> {
    get_raw(set, data, key).and_then(|(_, b)| b.get(..4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
}

fn get_bool(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<bool> {
    get_raw(set, data, key).and_then(|(_, b)| b.first().map(|&v| v != 0))
}

pub fn filetime_to_local(ft: u64) -> Option<DateTime<Local>> {
    if ft == 0 {
        return None;
    }
    // FILETIME: 100ns ticks since 1601-01-01.
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    let nanos = ((ft % 10_000_000) * 100) as u32;
    Utc.timestamp_opt(secs, nanos).single().map(|t| t.with_timezone(&Local))
}

fn get_time(set: HDEVINFO, data: &SP_DEVINFO_DATA, key: &DEVPROPKEY) -> Option<DateTime<Local>> {
    get_raw(set, data, key).and_then(|(_, b)| {
        let a: [u8; 8] = b.get(..8)?.try_into().ok()?;
        filetime_to_local(u64::from_le_bytes(a))
    })
}

/// All devices known to the PnP manager, including ones not plugged in now.
pub fn enumerate_all() -> Vec<DeviceInfo> {
    let mut out = Vec::new();
    unsafe {
        let Ok(set) = SetupDiGetClassDevsW(None, None, None, DIGCF_ALLCLASSES) else {
            return out;
        };
        let mut i = 0u32;
        loop {
            let mut data = SP_DEVINFO_DATA { cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
            if SetupDiEnumDeviceInfo(set, i, &mut data).is_err() {
                break;
            }
            i += 1;
            let instance_id = get_string(set, &data, &DEVPKEY_Device_InstanceId);
            let mut name = get_string(set, &data, &DEVPKEY_Device_FriendlyName);
            if name.is_empty() {
                name = get_string(set, &data, &DEVPKEY_Device_DeviceDesc);
            }
            out.push(DeviceInfo {
                hardware_ids: get_list(set, &data, &DEVPKEY_Device_HardwareIds),
                compatible_ids: get_list(set, &data, &DEVPKEY_Device_CompatibleIds),
                name,
                class: get_string(set, &data, &DEVPKEY_Device_Class),
                manufacturer: get_string(set, &data, &DEVPKEY_Device_Manufacturer),
                service: get_string(set, &data, &DEVPKEY_Device_Service),
                driver_provider: get_string(set, &data, &DEVPKEY_Device_DriverProvider),
                driver_version: get_string(set, &data, &DEVPKEY_Device_DriverVersion),
                driver_date: get_time(set, &data, &DEVPKEY_Device_DriverDate),
                location: get_string(set, &data, &DEVPKEY_Device_LocationInfo),
                matching_id: get_string(set, &data, &DEVPKEY_Device_MatchingDeviceId),
                inf_path: get_string(set, &data, &DEVPKEY_Device_DriverInfPath),
                parent: get_string(set, &data, &DEVPKEY_Device_Parent),
                present: get_bool(set, &data, &DEVPKEY_Device_IsPresent).unwrap_or(true),
                problem_code: get_u32(set, &data, &DEVPKEY_Device_ProblemCode).unwrap_or(0),
                first_install: get_time(set, &data, &DEVPKEY_Device_FirstInstallDate),
                last_arrival: get_time(set, &data, &DEVPKEY_Device_LastArrivalDate),
                last_removal: get_time(set, &data, &DEVPKEY_Device_LastRemovalDate),
                instance_id,
            });
        }
        let _ = SetupDiDestroyDeviceInfoList(set);
    }
    out
}
