//! Times and dates of the user and of the exit, in words.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::backend::{LocalTime, SecurityBackend};
use crate::config::HomeRegion;
use crate::geo_sync::{self, ExitLocation};

/// Somewhere with a clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The Windows time zone name.
    pub zone: String,
    pub city: String,
    pub country: Option<String>,
}

impl Place {
    /// Where the user lives: what they chose, or what Windows was set to.
    pub fn own(home: Option<&HomeRegion>, backend: &dyn SecurityBackend) -> Option<Self> {
        if let Some(home) = home {
            return Some(Self {
                zone: geo_sync::windows_zone(&home.timezone)?.to_owned(),
                city: city(&home.timezone),
                country: Some(home.country.clone()),
            });
        }
        let own = backend.own_environment()?;
        let country = own.region.and_then(geo_sync::country_of_geo_id);
        let zone = geo_sync::zone_named(&own.zone, country);
        Some(Self {
            city: zone.map(city).unwrap_or_default(),
            zone: own.zone,
            country: country.map(str::to_owned),
        })
    }

    /// `None` if the time zone of the exit is unknown.
    pub fn at_exit(exit: &ExitLocation) -> Option<Self> {
        Some(Self {
            zone: exit.windows_zone()?.to_owned(),
            city: city(exit.timezone.as_deref()?),
            country: Some(exit.country.clone()),
        })
    }

    pub fn now(&self) -> Option<LocalTime> {
        at(&self.zone, unix())
    }
}

fn city(timezone: &str) -> String {
    geo_sync::city_name(timezone).map_or_else(
        || {
            let last = timezone.rsplit('/').next();
            last.unwrap_or(timezone).replace('_', " ")
        },
        str::to_owned,
    )
}

/// The name of a time zone with its distance from UTC: "Moscow, UTC+3".
pub fn describe_zone(timezone: &str) -> String {
    let minutes = offset(timezone);
    let sign = if minutes < 0 { '−' } else { '+' };
    let (hours, rest) = (minutes.abs() / 60, minutes.abs() % 60);
    let city = city(timezone);
    match rest {
        0 => format!("{city}, UTC{sign}{hours}"),
        _ => format!("{city}, UTC{sign}{hours}:{rest:02}"),
    }
}

/// Minutes east of UTC, today.
pub fn offset(timezone: &str) -> i64 {
    // A whole minute, so that nothing is lost on the way.
    let now = unix() / 60 * 60;
    geo_sync::windows_zone(timezone)
        .and_then(|zone| at(zone, now))
        .map_or(0, |local| (seconds(&local) - now as i64) / 60)
}

pub fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |passed| passed.as_secs())
}

#[cfg(windows)]
pub fn at(zone: &str, unix: u64) -> Option<LocalTime> {
    crate::windows_backend::clock_in(zone, unix)
}

#[cfg(not(windows))]
pub fn at(_: &str, _: u64) -> Option<LocalTime> {
    None
}

/// What the clock of Windows shows now.
#[cfg(windows)]
pub fn system() -> LocalTime {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    let mut now = SYSTEMTIME::default();
    // SAFETY: valid out pointer.
    unsafe { GetLocalTime(&raw mut now) };
    LocalTime {
        year: now.wYear,
        month: now.wMonth,
        day: now.wDay,
        weekday: now.wDayOfWeek,
        hour: now.wHour,
        minute: now.wMinute,
    }
}

#[cfg(not(windows))]
pub fn system() -> LocalTime {
    from_seconds(unix() as i64)
}

/// The time as if it were UTC, for calculating with it.
pub fn seconds(time: &LocalTime) -> i64 {
    // Days since 1970, after Howard Hinnant's `days_from_civil`.
    let (month, day) = (i64::from(time.month), i64::from(time.day));
    let year = i64::from(time.year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400 + i64::from(time.hour) * 3600 + i64::from(time.minute) * 60
}

pub fn from_seconds(seconds: i64) -> LocalTime {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    LocalTime {
        year: (year_of_era + era * 400 + i64::from(month <= 2)) as u16,
        month: month as u16,
        day: (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u16,
        weekday: (days + 4).rem_euclid(7) as u16,
        hour: (rest / 3600) as u16,
        minute: (rest / 60 % 60) as u16,
    }
}

/// "19:54"
pub fn time(time: &LocalTime) -> String {
    format!("{:02}:{:02}", time.hour, time.minute)
}

/// "Wednesday, 16 December"
pub fn date(time: &LocalTime) -> String {
    let days = t!("Sunday Monday Tuesday Wednesday Thursday Friday Saturday");
    let months =
        t!("January February March April May June July August September October November December");
    let word = |words: &'static str, number: u16| words.split(' ').nth(number.into());
    let weekday = word(days, time.weekday).unwrap_or_default();
    let month = word(months, time.month.saturating_sub(1)).unwrap_or_default();
    format!("{weekday}, {} {month}", time.day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_survive_the_calculation() {
        let evening = from_seconds(1_797_450_840);
        assert_eq!(date(&evening), "Wednesday, 16 December");
        assert_eq!(time(&evening), "19:54");
        for seconds in [0, 951_782_400, 1_709_164_800, 1_797_450_840, 4_102_444_740] {
            assert_eq!(super::seconds(&from_seconds(seconds)), seconds);
        }
    }

    #[cfg(windows)]
    #[test]
    fn zones_are_told_with_their_distance() {
        assert_eq!(describe_zone("Europe/Moscow"), "Moscow, UTC+3");
        assert!(describe_zone("Asia/Kolkata").ends_with("UTC+5:30"));
        assert_eq!(describe_zone("America/Phoenix"), "Phoenix, UTC−7");
    }
}
