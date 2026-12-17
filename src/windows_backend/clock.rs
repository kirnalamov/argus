//! What a clock shows in any time zone, whatever the system's own is set to.

use std::collections::HashMap;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx,
};

use super::environment::find_zone;
use super::lock;
use crate::backend::LocalTime;

/// The time in a Windows time zone, `unix` seconds after 1970. `None` if this version
/// of Windows does not know the zone.
pub fn clock_in(zone: &str, unix: u64) -> Option<LocalTime> {
    // Looking a zone up walks through the whole list of the system.
    static ZONES: Mutex<Option<HashMap<String, DYNAMIC_TIME_ZONE_INFORMATION>>> = Mutex::new(None);
    const UNIX_EPOCH: u64 = 11_644_473_600;

    let mut zones = lock(&ZONES);
    let zones = zones.get_or_insert_default();
    if !zones.contains_key(zone) {
        zones.insert(zone.to_owned(), find_zone(zone).ok()?);
    }
    let ticks = unix.checked_add(UNIX_EPOCH)?.checked_mul(10_000_000)?;
    let time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: valid in and out pointers, and a complete zone from the system's list.
    let converted = unsafe {
        FileTimeToSystemTime(&raw const time, &raw mut utc) != 0
            && SystemTimeToTzSpecificLocalTimeEx(
                &raw const zones[zone],
                &raw const utc,
                &raw mut local,
            ) != 0
    };
    converted.then_some(LocalTime {
        year: local.wYear,
        month: local.wMonth,
        day: local.wDay,
        weekday: local.wDayOfWeek,
        hour: local.wHour,
        minute: local.wMinute,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_time_elsewhere() {
        // 2026-12-16 22:30 UTC.
        let unix = 1_797_460_200;
        let moscow = clock_in("Russian Standard Time", unix).unwrap();
        assert_eq!((moscow.day, moscow.hour, moscow.minute), (17, 1, 30));
        assert_eq!((moscow.year, moscow.month, moscow.weekday), (2026, 12, 4));
        // Half a year later, with daylight saving time.
        let summer = clock_in("W. Europe Standard Time", unix - 180 * 86_400).unwrap();
        assert_eq!(summer.hour, 0);
        assert_eq!(clock_in("Nowhere Standard Time", unix), None);
    }
}
