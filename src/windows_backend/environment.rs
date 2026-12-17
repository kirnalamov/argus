//! Tier 4: the system time zone and region, with rollback.
//!
//! Both settings are persistent, so a crash or power cut would leave them changed.
//! The original values are therefore written to disk before the first change, and
//! the next run can restore them.

use std::fs;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError};
use windows_sys::Win32::Globalization::{GEOCLASS_NATION, GetUserGeoID, SetUserGeoID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    SE_TIME_ZONE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, EnumDynamicTimeZoneInformation, GetDynamicTimeZoneInformation,
    SetDynamicTimeZoneInformation, TIME_ZONE_ID_INVALID,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows_sys::core::w;

use super::process::open_token;
use super::{from_wide, last_error, lock};
use crate::backend::{BackendError, OwnEnvironment, Result};
use crate::config::HomeRegion;
use crate::geo_sync::{ExitLocation, geo_id, windows_zone};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    /// The Windows time zone name, e.g. `W. Europe Standard Time`.
    key: String,
    /// The user switched off automatic daylight saving time.
    fixed: bool,
}

/// The settings themselves, separated from the rollback logic so that tests can
/// run it without touching the real system.
pub trait Settings {
    fn zone(&self) -> Result<Zone>;
    fn set_zone(&self, zone: &Zone) -> Result<()>;
    /// `None` if the user has no region set.
    fn region(&self) -> Result<Option<i32>>;
    fn set_region(&self, region: i32) -> Result<()>;
    /// Tells running programs to reread the settings.
    fn announce(&self, when: Announce);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Announce {
    /// Returns at once. Protected apps are frozen during a sync and can only
    /// answer after it.
    InBackground,
    /// For the cleanup on exit, which a background thread would not survive.
    Now,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Snapshot {
    /// Absent if the user has no region, which cannot be put back once replaced.
    region: Option<i32>,
    /// Every value this agent may have set. Anything else found later was chosen
    /// by the user, and is kept.
    applied_regions: Vec<i32>,
    applied_zones: Vec<String>,
    zone: Zone,
}

pub struct EnvironmentSync<S> {
    settings: S,
    file: PathBuf,
    snapshot: Mutex<Option<Snapshot>>,
    /// Put back instead of the snapshot, if the user has chosen it.
    home: Mutex<Option<HomeRegion>>,
}

impl<S: Settings> EnvironmentSync<S> {
    pub fn new(settings: S, file: PathBuf) -> Self {
        Self {
            settings,
            file,
            snapshot: Mutex::new(None),
            home: Mutex::new(None),
        }
    }

    pub fn set_home(&self, home: Option<&HomeRegion>) {
        *lock(&self.home) = home.cloned();
    }

    /// The settings from before the first change.
    pub fn own(&self) -> Result<OwnEnvironment> {
        let slot = lock(&self.snapshot);
        let snapshot = match &*slot {
            Some(snapshot) => Some(snapshot.clone()),
            None => load(&self.file)?,
        };
        Ok(match snapshot {
            Some(snapshot) => OwnEnvironment {
                zone: snapshot.zone.key,
                region: snapshot.region,
            },
            None => OwnEnvironment {
                zone: self.settings.zone()?.key,
                region: self.settings.region()?,
            },
        })
    }

    pub fn snapshot(&self) -> Result<()> {
        self.ensure_snapshot(&mut lock(&self.snapshot)).map(|_| ())
    }

    fn ensure_snapshot<'a>(&self, slot: &'a mut Option<Snapshot>) -> Result<&'a mut Snapshot> {
        if slot.is_none() {
            // A leftover file holds the real originals; the current values may be
            // what a crashed run had set.
            *slot = Some(match load(&self.file)? {
                Some(snapshot) => snapshot,
                None => Snapshot {
                    region: self.settings.region()?,
                    applied_regions: Vec::new(),
                    applied_zones: Vec::new(),
                    zone: self.settings.zone()?,
                },
            });
        }
        Ok(slot.as_mut().expect("filled above"))
    }

    pub fn sync(&self, exit: &ExitLocation) -> Result<()> {
        let mut slot = lock(&self.snapshot);
        let snapshot = self.ensure_snapshot(&mut slot)?;

        let zone = exit.windows_zone();
        if zone.is_none() {
            log::warn!(
                "{}",
                tf!(
                    "the time zone of the exit {exit} is unknown, keeping the former one",
                    exit
                )
            );
        }
        let region = exit.geo_id().filter(|_| snapshot.region.is_some());

        // Recorded before the change: a crash in between must not lose track of it.
        remember(&mut snapshot.applied_zones, zone.map(str::to_owned));
        remember(&mut snapshot.applied_regions, region);
        save(&self.file, snapshot)?;

        let zone_set = zone.map_or(Ok(()), |key| {
            if self.settings.zone()?.key == key {
                return Ok(());
            }
            self.settings.set_zone(&Zone {
                key: key.to_owned(),
                fixed: false,
            })
        });
        let region_set = region.map_or(Ok(()), |region| {
            if self.settings.region()? == Some(region) {
                return Ok(());
            }
            self.settings.set_region(region)
        });
        self.settings.announce(Announce::InBackground);
        zone_set.and(region_set)
    }

    /// Undoes only what this object changed, and leaves a rollback file that belongs
    /// to another running agent alone.
    pub fn restore_own(&self) -> Result<()> {
        if lock(&self.snapshot).is_some() {
            self.restore()
        } else {
            Ok(())
        }
    }

    pub fn restore(&self) -> Result<()> {
        let mut slot = lock(&self.snapshot);
        let snapshot = match slot.take() {
            Some(snapshot) => snapshot,
            None => match load(&self.file)? {
                Some(snapshot) => snapshot,
                None => return Ok(()),
            },
        };
        // Both run before either result is looked at.
        let zone = self.restore_zone(&snapshot);
        let region = self.restore_region(&snapshot);
        self.settings.announce(Announce::Now);
        match zone.and(region) {
            Ok(()) => delete(&self.file),
            // Kept, so that the next attempt or the next run can finish the job.
            Err(error) => {
                *slot = Some(snapshot);
                Err(error)
            }
        }
    }

    fn restore_zone(&self, snapshot: &Snapshot) -> Result<()> {
        let current = self.settings.zone()?;
        if !snapshot.applied_zones.contains(&current.key) {
            return Ok(());
        }
        let home = lock(&self.home)
            .as_ref()
            .and_then(|home| windows_zone(&home.timezone))
            // The same zone, but with the user's daylight saving preference.
            .filter(|key| *key != snapshot.zone.key)
            .map(|key| Zone {
                key: key.to_owned(),
                fixed: false,
            });
        if let Some(home) = home {
            if current == home {
                return Ok(());
            }
            match self.settings.set_zone(&home) {
                Ok(()) => return Ok(()),
                Err(error) => log::warn!(
                    "{}",
                    tf!("could not set the usual time zone: {error}", error)
                ),
            }
        }
        if current != snapshot.zone {
            self.settings.set_zone(&snapshot.zone)?;
        }
        Ok(())
    }

    fn restore_region(&self, snapshot: &Snapshot) -> Result<()> {
        let current = self.settings.region()?;
        let home = lock(&self.home)
            .as_ref()
            .and_then(|home| geo_id(&home.country));
        if let Some(original) = snapshot.region.map(|region| home.unwrap_or(region))
            && current != Some(original)
            && current.is_some_and(|region| snapshot.applied_regions.contains(&region))
        {
            self.settings.set_region(original)?;
        }
        Ok(())
    }
}

fn remember<T: PartialEq>(list: &mut Vec<T>, value: Option<T>) {
    if let Some(value) = value
        && !list.contains(&value)
    {
        list.push(value);
    }
}

fn load(file: &Path) -> Result<Option<Snapshot>> {
    let text = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(file_error(t!("reading"), file, e)),
    };
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| file_error(t!("reading"), file, io::Error::other(e)))
}

/// Replaces the file in one step, so that it is never half written.
fn save(file: &Path, snapshot: &Snapshot) -> Result<()> {
    let text = toml::to_string(snapshot).expect("plain data always serializes");
    let temporary = file.with_extension("tmp");
    let write = || {
        if let Some(directory) = file.parent() {
            fs::create_dir_all(directory)?;
        }
        let mut output = fs::File::create(&temporary)?;
        io::Write::write_all(&mut output, text.as_bytes())?;
        output.sync_all()?;
        drop(output);
        fs::rename(&temporary, file)
    };
    write().map_err(|e| file_error(t!("writing"), file, e))
}

fn delete(file: &Path) -> Result<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(file_error(t!("deleting"), file, e)),
        _ => Ok(()),
    }
}

fn file_error(action: &str, file: &Path, source: io::Error) -> BackendError {
    BackendError::Os {
        context: format!("{action} {}", file.display()),
        source,
    }
}

pub struct WindowsSettings;

impl Settings for WindowsSettings {
    fn zone(&self) -> Result<Zone> {
        let mut info = DYNAMIC_TIME_ZONE_INFORMATION::default();
        // SAFETY: valid out pointer.
        if unsafe { GetDynamicTimeZoneInformation(&raw mut info) } == TIME_ZONE_ID_INVALID {
            return Err(last_error(t!("reading the time zone")));
        }
        let key = from_wide(&info.TimeZoneKeyName);
        // Fails for a custom zone, which could not be put back later.
        find_zone(&key)?;
        Ok(Zone {
            key,
            fixed: info.DynamicDaylightTimeDisabled != 0,
        })
    }

    fn set_zone(&self, zone: &Zone) -> Result<()> {
        let mut info = find_zone(&zone.key)?;
        info.DynamicDaylightTimeDisabled = zone.fixed.into();
        with_time_zone_privilege(|| {
            // SAFETY: `info` is a complete entry from the system's own list.
            if unsafe { SetDynamicTimeZoneInformation(&raw const info) } == 0 {
                return Err(last_error(t!("changing the time zone")));
            }
            Ok(())
        })
    }

    fn region(&self) -> Result<Option<i32>> {
        const GEOID_NOT_AVAILABLE: i32 = -1;
        // SAFETY: no pointer arguments.
        let region = unsafe { GetUserGeoID(GEOCLASS_NATION) };
        Ok((region != GEOID_NOT_AVAILABLE).then_some(region))
    }

    fn set_region(&self, region: i32) -> Result<()> {
        // SAFETY: no pointer arguments.
        if unsafe { SetUserGeoID(region) } == 0 {
            return Err(last_error(t!("changing the region")));
        }
        Ok(())
    }

    fn announce(&self, when: Announce) {
        match when {
            Announce::Now => broadcast_change(100),
            Announce::InBackground => {
                std::thread::spawn(|| broadcast_change(3000));
            }
        }
    }
}

/// Looks a zone up in the system's list, which also has its offsets and rules.
pub(super) fn find_zone(key: &str) -> Result<DYNAMIC_TIME_ZONE_INFORMATION> {
    let mut info = DYNAMIC_TIME_ZONE_INFORMATION::default();
    for index in 0.. {
        // SAFETY: valid out pointer.
        if unsafe { EnumDynamicTimeZoneInformation(index, &raw mut info) } != ERROR_SUCCESS {
            break;
        }
        if from_wide(&info.TimeZoneKeyName) == key {
            return Ok(info);
        }
    }
    Err(BackendError::InvalidArgument(tf!(
        "this version of Windows has no time zone “{key}”",
        key
    )))
}

/// Accounts hold the privilege disabled, so it is switched on for just one call.
fn with_time_zone_privilege(action: impl FnOnce() -> Result<()>) -> Result<()> {
    // SAFETY: GetCurrentProcess returns a pseudo handle that is always valid.
    let token = open_token(
        unsafe { GetCurrentProcess() },
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
    )?;
    let mut entry = LUID_AND_ATTRIBUTES::default();
    // SAFETY: constant name and valid out pointer.
    if unsafe { LookupPrivilegeValueW(null(), SE_TIME_ZONE_NAME, &raw mut entry.Luid) } == 0 {
        return Err(last_error(t!("getting the right to change the time zone")));
    }
    let adjust = |attributes| {
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Attributes: attributes,
                ..entry
            }],
        };
        // The call also "succeeds" when the account lacks the privilege; only the
        // last error tells.
        // SAFETY: valid token and a complete structure.
        unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &raw const privileges,
                0,
                null_mut(),
                null_mut(),
            ) != 0
                && GetLastError() == ERROR_SUCCESS
        }
    };
    if !adjust(SE_PRIVILEGE_ENABLED) {
        return Err(BackendError::InsufficientPrivileges(t!(
            "changing the time zone"
        )));
    }
    let result = action();
    adjust(0);
    result
}

/// Reaches the taskbar clock, for example.
fn broadcast_change(timeout_per_window_ms: u32) {
    // SAFETY: the string is a static constant.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            w!("intl") as isize,
            SMTO_ABORTIFHUNG,
            timeout_per_window_ms,
            null_mut(),
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    const HOME: &str = "FLE Standard Time";
    const HOME_REGION: i32 = 241;

    /// Shared, so that it outlives the sync object like the real system would.
    #[derive(Clone)]
    struct Fake(Rc<FakeState>);

    struct FakeState {
        zone: RefCell<Zone>,
        region: Cell<Option<i32>>,
        broken: Cell<bool>,
    }

    impl Fake {
        fn new() -> Self {
            Self(Rc::new(FakeState {
                zone: RefCell::new(home()),
                region: Cell::new(Some(HOME_REGION)),
                broken: Cell::new(false),
            }))
        }

        fn state(&self) -> (String, Option<i32>) {
            (self.0.zone.borrow().key.clone(), self.0.region.get())
        }
    }

    impl Settings for Fake {
        fn zone(&self) -> Result<Zone> {
            Ok(self.0.zone.borrow().clone())
        }
        fn set_zone(&self, zone: &Zone) -> Result<()> {
            if self.0.broken.get() {
                return Err(BackendError::InsufficientPrivileges("test"));
            }
            *self.0.zone.borrow_mut() = zone.clone();
            Ok(())
        }
        fn region(&self) -> Result<Option<i32>> {
            Ok(self.0.region.get())
        }
        fn announce(&self, _: Announce) {}
        fn set_region(&self, region: i32) -> Result<()> {
            self.0.region.set(Some(region));
            Ok(())
        }
    }

    fn home() -> Zone {
        Zone {
            key: HOME.into(),
            fixed: true,
        }
    }

    fn exit(country: &str, timezone: Option<&str>) -> ExitLocation {
        ExitLocation {
            ip: "1.1.1.1".parse().unwrap(),
            country: country.into(),
            timezone: timezone.map(str::to_owned),
        }
    }

    fn berlin() -> ExitLocation {
        exit("DE", Some("Europe/Berlin"))
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        file: PathBuf,
        system: Fake,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                file: dir.path().join("state").join("environment.toml"),
                _dir: dir,
                system: Fake::new(),
            }
        }

        /// A new agent process on the same machine.
        fn start(&self) -> EnvironmentSync<Fake> {
            EnvironmentSync::new(self.system.clone(), self.file.clone())
        }
    }

    #[test]
    fn syncs_then_restores_after_several_switches() {
        let fixture = Fixture::new();
        let sync = fixture.start();
        sync.snapshot().unwrap();
        sync.sync(&berlin()).unwrap();
        let german = ("W. Europe Standard Time".into(), Some(94));
        assert_eq!(fixture.system.state(), german);
        sync.sync(&exit("JP", Some("Asia/Tokyo"))).unwrap();
        assert_eq!(fixture.system.state().0, "Tokyo Standard Time");

        sync.restore().unwrap();
        // Including the user's daylight saving preference.
        assert_eq!(*fixture.system.0.zone.borrow(), home());
        assert_eq!(fixture.system.state().1, Some(HOME_REGION));
        assert!(!fixture.file.exists());
        sync.restore().unwrap();
    }

    #[test]
    fn the_chosen_region_comes_back_instead_of_the_old_one() {
        let moscow = HomeRegion {
            country: "RU".into(),
            timezone: "Europe/Moscow".into(),
        };
        let moved = ("Russian Standard Time".to_owned(), Some(203));
        let fixture = Fixture::new();
        let sync = fixture.start();
        sync.set_home(Some(&moscow));
        sync.sync(&berlin()).unwrap();
        // What the clock shows until then is the user's old zone.
        assert_eq!(sync.own().unwrap().zone, HOME);
        sync.restore().unwrap();
        assert_eq!(fixture.system.state(), moved);

        // Also after a crash, and if the exit happens to be at home.
        let fixture = Fixture::new();
        fixture.start().sync(&berlin()).unwrap();
        let next = fixture.start();
        next.set_home(Some(&moscow));
        next.restore().unwrap();
        assert_eq!(fixture.system.state(), moved);
        next.sync(&exit("RU", Some("Europe/Moscow"))).unwrap();
        next.restore().unwrap();
        assert_eq!(fixture.system.state(), moved);
    }

    #[test]
    fn next_run_restores_after_a_crash() {
        let fixture = Fixture::new();
        fixture.start().sync(&berlin()).unwrap();
        assert_ne!(fixture.system.state().0, HOME);
        fixture.start().restore().unwrap();
        assert_eq!(fixture.system.state(), (HOME.into(), Some(HOME_REGION)));
    }

    #[test]
    fn snapshot_after_a_crash_keeps_the_real_originals() {
        let fixture = Fixture::new();
        fixture.start().sync(&berlin()).unwrap();
        let second = fixture.start();
        second.snapshot().unwrap();
        second.sync(&exit("JP", Some("Asia/Tokyo"))).unwrap();
        second.restore().unwrap();
        assert_eq!(fixture.system.state(), (HOME.into(), Some(HOME_REGION)));
    }

    #[test]
    fn another_process_exiting_does_not_undo_the_sync() {
        let fixture = Fixture::new();
        let agent = fixture.start();
        agent.sync(&berlin()).unwrap();
        fixture.start().restore_own().unwrap();
        assert_ne!(fixture.system.state().0, HOME);
        agent.restore_own().unwrap();
        assert_eq!(fixture.system.state().0, HOME);
    }

    #[test]
    fn changes_made_by_the_user_are_kept() {
        let fixture = Fixture::new();
        let sync = fixture.start();
        sync.sync(&berlin()).unwrap();
        fixture.system.0.zone.borrow_mut().key = "India Standard Time".into();
        sync.restore().unwrap();
        let expected = ("India Standard Time".into(), Some(HOME_REGION));
        assert_eq!(fixture.system.state(), expected);
    }

    #[test]
    fn one_failure_does_not_stop_the_other_and_can_be_retried() {
        let fixture = Fixture::new();
        let sync = fixture.start();
        sync.sync(&berlin()).unwrap();
        fixture.system.0.broken.set(true);
        assert!(sync.restore().is_err());
        assert_eq!(fixture.system.state().1, Some(HOME_REGION));
        assert!(fixture.file.exists());

        fixture.system.0.broken.set(false);
        sync.restore().unwrap();
        assert_eq!(fixture.system.state().0, HOME);
    }

    #[test]
    fn unknown_parts_are_left_alone() {
        let fixture = Fixture::new();
        let sync = fixture.start();
        sync.sync(&exit("US", None)).unwrap();
        assert_eq!(fixture.system.state(), (HOME.into(), Some(244)));
        sync.restore().unwrap();

        fixture.system.0.region.set(None);
        sync.sync(&berlin()).unwrap();
        assert_eq!(fixture.system.state().1, None);
    }

    #[test]
    fn nothing_changes_if_the_snapshot_cannot_be_saved() {
        let fixture = Fixture::new();
        // A file where the directory should be.
        fs::write(fixture.file.parent().unwrap(), "").unwrap();
        assert!(fixture.start().sync(&berlin()).is_err());
        assert_eq!(fixture.system.state(), (HOME.into(), Some(HOME_REGION)));
    }

    #[test]
    fn reads_the_real_settings() {
        let zone = WindowsSettings.zone().unwrap();
        assert!(find_zone(&zone.key).is_ok());
        assert!(find_zone("Nowhere Standard Time").is_err());
        WindowsSettings.region().unwrap();
    }
}
