//! Changes this machine's real time zone and region for a moment, then restores
//! them. Needs no administrator rights on a default Windows installation:
//!
//!     cargo test --test windows_environment -- --ignored
#![cfg(windows)]

use argus::backend::SecurityBackend;
use argus::geo_sync::ExitLocation;
use argus::windows_backend::WindowsBackend;
use windows_sys::Win32::Globalization::{GEOCLASS_NATION, GetUserGeoID};
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation,
};

fn current() -> (String, u8, i32) {
    let mut info = DYNAMIC_TIME_ZONE_INFORMATION::default();
    let region = unsafe {
        GetDynamicTimeZoneInformation(&raw mut info);
        GetUserGeoID(GEOCLASS_NATION)
    };
    let key = String::from_utf16_lossy(&info.TimeZoneKeyName);
    let key = key.split('\0').next().unwrap().to_owned();
    (key, info.DynamicDaylightTimeDisabled, region)
}

#[test]
#[ignore = "briefly changes the system time zone and region"]
fn real_settings_are_changed_and_restored() {
    let directory = tempfile::tempdir().unwrap();
    let before = current();
    // Two zones that differ, so that at least one is a real change.
    for (country, timezone, key, region) in [
        ("JP", "Asia/Tokyo", "Tokyo Standard Time", 122),
        ("NL", "Europe/Amsterdam", "W. Europe Standard Time", 176),
    ] {
        let exit = ExitLocation {
            ip: "1.1.1.1".parse().unwrap(),
            country: country.into(),
            timezone: Some(timezone.into()),
        };
        // Dropping the backend restores, also if an assertion fails.
        let backend = WindowsBackend::new(directory.path());
        backend.sync_environment(&exit).unwrap();
        let synced = current();
        assert_eq!((synced.0.as_str(), synced.2), (key, region));
        drop(backend);
        assert_eq!(current(), before);
    }
}
