//! The two settings Windows has no command for.

use crate::Outcome;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WiFi::*;
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};

/// Turns the proxy on or off, and tells running programs to notice.
pub fn set_proxy(on: bool, server: Option<&str>) -> Outcome {
    let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let write = || -> std::io::Result<()> {
        let key = winreg::RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_SET_VALUE)?;
        key.set_value("ProxyEnable", &u32::from(on))?;
        match server {
            Some(server) => key.set_value("ProxyServer", &server),
            None => match key.delete_value("ProxyServer") {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    };
    write().map_err(|e| format!("could not write the proxy settings: {e}"))?;
    for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        // SAFETY: these two options take no handle and no data.
        unsafe { InternetSetOptionW(null(), option, null(), 0) };
    }
    Ok(format!("Set the Windows proxy to {} (server: {})", if on { "on" } else { "off" }, server.unwrap_or("none")))
}

/// Turns the Wi-Fi radio's software switch on or off, as the Windows network
/// menu does, on every Wi-Fi adapter.
pub fn set_wifi_radio(on: bool) -> Outcome {
    let check = |call: &str, code: u32| match code {
        0 => Ok(()),
        5 => Err(format!("{call} was refused -- this needs an elevated (Administrator) Command Prompt")),
        code => Err(format!("{call} failed with Windows error code {code}")),
    };
    // SAFETY: every pointer passed in is to a live local, or was returned by
    // the previous successful call and is freed exactly once, after its last
    // use. Array lengths come from the API's own counts, capped to the array.
    unsafe {
        let mut handle: HANDLE = null_mut();
        let mut version = 0;
        check("WlanOpenHandle", WlanOpenHandle(2, null(), &mut version, &mut handle))?;
        let result = (|| {
            let mut adapters: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
            check("WlanEnumInterfaces", WlanEnumInterfaces(handle, null(), &mut adapters))?;
            let count = (*adapters).dwNumberOfItems as usize;
            let first = (&raw const (*adapters).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>();
            let guids: Vec<_> = (0..count).map(|i| (*first.add(i)).InterfaceGuid).collect();
            WlanFreeMemory(adapters.cast());
            if guids.is_empty() {
                return Err("this computer has no Wi-Fi adapter Windows can control".to_string());
            }
            for guid in &guids {
                let mut size = 0;
                let mut data = null_mut();
                let opcode = wlan_intf_opcode_radio_state;
                let query = WlanQueryInterface(handle, guid, opcode, null(), &mut size, &mut data, null_mut());
                check("WlanQueryInterface", query)?;
                let state = *data.cast::<WLAN_RADIO_STATE>();
                WlanFreeMemory(data);
                // An adapter can have several radios (one per band).
                for radio in state.PhyRadioState.iter().take(state.dwNumberOfPhys as usize) {
                    let wanted = WLAN_PHY_RADIO_STATE {
                        dwPhyIndex: radio.dwPhyIndex,
                        dot11SoftwareRadioState: if on { dot11_radio_state_on } else { dot11_radio_state_off },
                        dot11HardwareRadioState: radio.dot11HardwareRadioState,
                    };
                    let size = size_of::<WLAN_PHY_RADIO_STATE>() as u32;
                    let set = WlanSetInterface(handle, guid, opcode, size, (&raw const wanted).cast(), null());
                    check("WlanSetInterface", set)?;
                }
            }
            Ok(format!("Turned the Wi-Fi radio {}", if on { "on" } else { "off" }))
        })();
        WlanCloseHandle(handle, null());
        result
    }
}
