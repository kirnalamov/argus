//! Writes a changed configuration back, keeping the user's comments and layout.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value};

use super::{
    Config, ConfigError, ConsoleApp, DesktopConfig, ExitRule, GeoSyncConfig, Home, OnAgentExit,
    OnWrongExit, ProtectedApp, RawPolicy, SavedIp, SecureRoute, SiteRule, TunnelSelector,
    default_interval,
};

impl Config {
    /// Updates `path`, or creates it. Nothing is written unless the result reads back
    /// as exactly this configuration.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let write_error = |source| ConfigError::Write {
            path: path.to_owned(),
            source,
        };
        let old = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(write_error(e)),
        };
        let new = self.merge_into(&old)?;

        // Replaced in one step, so that the file is never half written.
        let temporary = path.with_extension("toml.tmp");
        let write = || {
            if let Some(directory) = path.parent() {
                fs::create_dir_all(directory)?;
            }
            let mut file = fs::File::create(&temporary)?;
            file.write_all(new.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, path)
        };
        write().map_err(write_error)
    }

    fn merge_into(&self, old: &str) -> Result<String, ConfigError> {
        let mut document: DocumentMut = old
            .parse()
            .map_err(|e: toml_edit::TomlError| ConfigError::Invalid(e.to_string()))?;
        self.write_route(&mut document);
        self.write_policy(&mut document);
        self.write_geo_sync(&mut document);
        self.write_verification(&mut document);
        self.write_home(&mut document);
        self.write_desktop(&mut document);
        self.write_apps(&mut document);
        self.write_firewall(&mut document);
        self.write_sites(&mut document);

        let text = document.to_string();
        if Self::parse(&text)? != *self {
            return Err(ConfigError::Invalid(
                "the settings cannot be represented in the file".into(),
            ));
        }
        Ok(text)
    }

    fn write_route(&self, document: &mut DocumentMut) {
        let (name, other) = match self.route {
            SecureRoute::Tunnel(_) => ("tunnel", "proxy"),
            SecureRoute::Proxy(_) => ("proxy", "tunnel"),
        };
        // The comment above the old section may well be the file's introduction.
        if let Some(Item::Table(old)) = document.remove(other)
            && !document.contains_key(name)
        {
            let mut table = Table::new();
            *table.decor_mut() = old.decor().clone();
            table.set_position(old.position());
            document.insert(name, Item::Table(table));
        }
        let table = section(document, name);
        match &self.route {
            SecureRoute::Tunnel(selector) => {
                let (key, value) = match selector {
                    TunnelSelector::Auto => ("auto", true.into()),
                    TunnelSelector::Name(text) => ("interface", text.as_str().into()),
                    TunnelSelector::Prefix(text) => ("interface_prefix", text.as_str().into()),
                };
                for other in ["auto", "interface", "interface_prefix"] {
                    if other != key {
                        table.remove(other);
                    }
                }
                set(table, key, Some(value));
            }
            SecureRoute::Proxy(proxy) => {
                set(table, "url", proxy.url.map(|url| url.to_string().into()));
                set(table, "process", Some(path_value(&proxy.process)));
            }
        }
    }

    fn write_policy(&self, document: &mut DocumentMut) {
        let default = RawPolicy::default().resolve(&self.route);
        let policy = &self.policy;
        if *policy == default && !document.contains_key("policy") {
            return;
        }
        let table = section(document, "policy");
        for (key, value, default) in [
            ("lock_mode", policy.lock_mode, default.lock_mode),
            (
                "allow_loopback",
                policy.allow_loopback,
                default.allow_loopback,
            ),
            ("guard_dns", policy.guard_dns, default.guard_dns),
        ] {
            set_unless_default(table, key, value.into(), value == default);
        }
        let is_default = policy.on_agent_exit == default.on_agent_exit;
        let on_agent_exit = on_agent_exit(policy.on_agent_exit);
        set_unless_default(table, "on_agent_exit", on_agent_exit, is_default);
    }

    fn write_geo_sync(&self, document: &mut DocumentMut) {
        let Some(geo_sync) = &self.geo_sync else {
            document.remove("geo_sync");
            return;
        };
        let table = section(document, "geo_sync");
        set(
            table,
            "database",
            geo_sync.database.as_deref().map(path_value),
        );
        let is_default = geo_sync.ip_echo == GeoSyncConfig::default().ip_echo;
        let urls: Array = geo_sync.ip_echo.iter().collect();
        set_unless_default(table, "ip_echo", urls.into(), is_default);
    }

    fn write_verification(&self, document: &mut DocumentMut) {
        let Some(rules) = &self.verification else {
            document.remove("verification");
            return;
        };
        let table = section(document, "verification");
        set(table, "url", Some(rules.url.as_str().into()));
        let country = rules.expected_country.as_deref();
        set(table, "expected_country", country.map(Into::into));
        let asn = rules.expected_asn.map(i64::from);
        set(table, "expected_asn", asn.map(Into::into));
        let interval = i64::try_from(rules.interval_secs).unwrap_or(i64::MAX);
        let is_default = rules.interval_secs == default_interval();
        set_unless_default(table, "interval_secs", interval.into(), is_default);
    }

    fn write_home(&self, document: &mut DocumentMut) {
        let Some(home) = &self.home else {
            document.remove("home");
            return;
        };
        let table = section(document, "home");
        set(table, "country", Some(home.country.as_str().into()));
        set(table, "timezone", Some(home.timezone.as_str().into()));
    }

    fn write_desktop(&self, document: &mut DocumentMut) {
        let default = DesktopConfig::default();
        let desktop = &self.desktop;
        if *desktop == default && !document.contains_key("desktop") {
            return;
        }
        let table = section(document, "desktop");
        let language = desktop.language.map(|language| language.code().into());
        set(table, "language", language);
        for (key, value, default) in [
            ("clock", desktop.clock, default.clock),
            ("clock_on_top", desktop.clock_on_top, default.clock_on_top),
            ("notify", desktop.notify, default.notify),
            (
                "check_updates",
                desktop.check_updates,
                default.check_updates,
            ),
        ] {
            set_unless_default(table, key, value.into(), value == default);
        }
        for (key, value, default) in [
            ("clock_size", desktop.clock_size, default.clock_size),
            ("notify_size", desktop.notify_size, default.notify_size),
        ] {
            set_unless_default(table, key, i64::from(value).into(), value == default);
        }
        let place = desktop.clock_place.map(|place| {
            let parts: Array = place.into_iter().map(i64::from).collect();
            parts.into()
        });
        set(table, "clock_place", place);
        let screen = desktop.clock_screen.as_deref();
        set(table, "clock_screen", screen.map(Into::into));
    }

    fn write_apps(&self, document: &mut DocumentMut) {
        let mut old: Vec<Table> = match document.remove("app") {
            Some(Item::ArrayOfTables(tables)) => tables.into_iter().collect(),
            _ => Vec::new(),
        };
        let mut tables = ArrayOfTables::new();
        for app in &self.apps {
            let is_this = |table: &Table| {
                let text = |key| table.get(key).and_then(Item::as_str);
                text("name") == Some(&app.name) || text("path") == app.path.to_str()
            };
            let index = old.iter().position(is_this);
            let mut table = index.map_or_else(Table::new, |index| old.remove(index));
            write_app(app, &mut table);
            tables.push(table);
        }
        if !tables.is_empty() {
            document.insert("app", Item::ArrayOfTables(tables));
        }
    }

    fn write_firewall(&self, document: &mut DocumentMut) {
        let mut old: Vec<Table> = match document.remove("firewall") {
            Some(Item::ArrayOfTables(tables)) => tables.into_iter().collect(),
            _ => Vec::new(),
        };
        let mut tables = ArrayOfTables::new();
        for app in &self.firewall {
            let (key, other, home) = match &app.home {
                Home::Package(family) => ("package", "folder", family.as_str().into()),
                Home::Folder(folder) => ("folder", "package", path_value(folder)),
            };
            let is_this = |table: &Table| {
                let old = table.get(key).and_then(Item::as_value);
                old.is_some_and(|old| same_value(old, &home))
            };
            let index = old.iter().position(is_this);
            let mut table = index.map_or_else(Table::new, |index| old.remove(index));
            set(&mut table, "name", Some(app.name.as_str().into()));
            table.remove(other);
            set(&mut table, key, Some(home));
            let programs: Array = app.programs.iter().map(|p| path_value(p)).collect();
            set(&mut table, "programs", Some(programs.into()));
            tables.push(table);
        }
        if !tables.is_empty() {
            document.insert("firewall", Item::ArrayOfTables(tables));
        }
    }

    fn write_sites(&self, document: &mut DocumentMut) {
        let mut old: Vec<Table> = match document.remove("site") {
            Some(Item::ArrayOfTables(tables)) => tables.into_iter().collect(),
            _ => Vec::new(),
        };
        let mut tables = ArrayOfTables::new();
        for site in &self.sites {
            let is_this =
                |table: &Table| table.get("domain").and_then(Item::as_str) == Some(&site.domain);
            let index = old.iter().position(is_this);
            let mut table = index.map_or_else(Table::new, |index| old.remove(index));
            write_site(site, &mut table);
            tables.push(table);
        }
        if !tables.is_empty() {
            document.insert("site", Item::ArrayOfTables(tables));
        }
    }
}

fn write_site(site: &SiteRule, table: &mut Table) {
    set(table, "domain", Some(site.domain.as_str().into()));
    set_unless_default(table, "subdomains", site.subdomains.into(), site.subdomains);
    let ips: Array = site.allowed_ips.iter().map(saved_ip).collect();
    set(table, "allowed_ips", Some(ips.into()));
    let countries: Array = site.allowed_countries.iter().collect();
    let none = countries.is_empty();
    set_unless_default(table, "allowed_countries", countries.into(), none);
}

fn write_app(app: &ProtectedApp, table: &mut Table) {
    set(table, "name", Some(app.name.as_str().into()));
    set(table, "path", Some(path_value(&app.path)));
    let args: Array = app.args.iter().collect();
    set_unless_default(table, "args", args.into(), app.args.is_empty());
    let working_dir = app.working_dir.as_deref();
    set(table, "working_dir", working_dir.map(path_value));
    let mut helpers: Array = app.helpers.iter().map(|p| path_value(p)).collect();
    if helpers.len() > 1 {
        for helper in helpers.iter_mut() {
            helper.decor_mut().set_prefix("\n    ");
        }
        helpers.set_trailing("\n");
        helpers.set_trailing_comma(true);
    }
    set_unless_default(table, "helpers", helpers.into(), app.helpers.is_empty());
    set(table, "package", app.package.as_deref().map(Into::into));

    let (rule, is_default) = match app.exit_rule {
        ExitRule::Any => ("any", true),
        ExitRule::Ips => ("ips", false),
        ExitRule::Country => ("country", false),
    };
    set_unless_default(table, "exit_rule", rule.into(), is_default);
    let mut ips: Array = app.allowed_ips.iter().map(saved_ip).collect();
    for ip in ips.iter_mut() {
        ip.decor_mut().set_prefix("\n    ");
    }
    ips.set_trailing("\n");
    ips.set_trailing_comma(true);
    let ips = (!app.allowed_ips.is_empty()).then(|| ips.into());
    set(table, "allowed_ips", ips);
    let country = app.allowed_country.as_deref();
    set(table, "allowed_country", country.map(Into::into));
    let (on_wrong_exit, is_default) = match app.on_wrong_exit {
        OnWrongExit::Freeze => ("freeze", true),
        OnWrongExit::Offline => ("offline", false),
    };
    set_unless_default(table, "on_wrong_exit", on_wrong_exit.into(), is_default);
    set_unless_default(table, "lock_mode", app.lock_mode.into(), !app.lock_mode);
    set(table, "allow_loopback", app.allow_loopback.map(Into::into));
    set(table, "on_agent_exit", app.on_agent_exit.map(on_agent_exit));
    write_console(app.console.as_ref(), table);
}

fn write_console(console: Option<&ConsoleApp>, table: &mut Table) {
    let Some(console) = console else {
        table.remove("console");
        return;
    };
    let mut inner = match table.remove("console") {
        Some(Item::Table(inner)) => inner,
        _ => Table::new(),
    };
    set(&mut inner, "command", Some(console.command.as_str().into()));
    set(
        &mut inner,
        "runtime",
        console.runtime.as_deref().map(path_value),
    );
    set(&mut inner, "venv", console.venv.as_deref().map(path_value));
    set_unless_default(
        &mut inner,
        "in_terminal",
        console.in_terminal.into(),
        console.in_terminal,
    );
    table.insert("console", Item::Table(inner));
}

fn on_agent_exit(value: OnAgentExit) -> Value {
    match value {
        OnAgentExit::Release => "release",
        OnAgentExit::Terminate => "terminate",
    }
    .into()
}

fn saved_ip(saved: &SavedIp) -> Value {
    let mut table = InlineTable::new();
    table.insert("ip", saved.ip.to_string().into());
    if !saved.name.is_empty() {
        table.insert("name", saved.name.as_str().into());
    }
    if let Some(country) = &saved.country {
        table.insert("country", country.as_str().into());
    }
    table.into()
}

fn path_value(path: &Path) -> Value {
    path.to_string_lossy().as_ref().into()
}

fn section<'a>(document: &'a mut DocumentMut, name: &str) -> &'a mut Table {
    if !document.get(name).is_some_and(Item::is_table) {
        // Also turns `policy = { ... }` into a regular section.
        let table = document
            .remove(name)
            .and_then(|item| item.into_table().ok())
            .unwrap_or_default();
        document.insert(name, Item::Table(table));
    }
    document[name].as_table_mut().expect("made sure above")
}

/// `None` removes the key. A value that is already right keeps its formatting.
fn set(table: &mut Table, key: &str, value: Option<Value>) {
    let Some(mut value) = value else {
        table.remove(key);
        return;
    };
    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(old) if same_value(old, &value) => {}
        Some(old) => {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        }
        None => {
            table.insert(key, Item::Value(value));
        }
    }
}

/// Leaves a setting out of the file as long as nobody has ever changed it.
fn set_unless_default(table: &mut Table, key: &str, value: Value, is_default: bool) {
    if !is_default || table.contains_key(key) {
        set(table, key, Some(value));
    }
}

fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(a), Value::String(b)) => a.value() == b.value(),
        (Value::Integer(a), Value::Integer(b)) => a.value() == b.value(),
        (Value::Boolean(a), Value::Boolean(b)) => a.value() == b.value(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_value(a, b))
        }
        (Value::InlineTable(a), Value::InlineTable(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| same_value(a, b)))
        }
        _ => false,
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::config::{FirewallApp, HomeRegion, ProxyConfig, VerificationConfig};

    const EXAMPLE: &str = include_str!("../../config.example.toml");

    #[test]
    fn an_unchanged_configuration_leaves_the_file_alone() {
        let example = EXAMPLE.replace("\r\n", "\n");
        let config = Config::parse(&example).unwrap();
        assert_eq!(config.merge_into(&example).unwrap(), example);
    }

    #[test]
    fn one_change_touches_one_line() {
        let example = EXAMPLE.replace("\r\n", "\n");
        let mut config = Config::parse(&example).unwrap();
        config.policy.lock_mode = true;
        let expected = example.replace("lock_mode = false", "lock_mode = true");
        assert_ne!(expected, example);
        assert_eq!(config.merge_into(&example).unwrap(), expected);
    }

    #[test]
    fn everything_can_be_changed_and_changed_back() {
        let example = EXAMPLE.replace("\r\n", "\n");
        let original = Config::parse(&example).unwrap();
        let mut config = original.clone();
        config.route = SecureRoute::Proxy(ProxyConfig {
            url: Some("socks5://127.0.0.1:10808".parse().unwrap()),
            process: r"C:\Tools\it's\xray.exe".into(),
        });
        config.policy.on_agent_exit = OnAgentExit::Terminate;
        config.policy.guard_dns = false;
        config.policy.allow_loopback = true;
        config.geo_sync = None;
        config.verification = Some(VerificationConfig {
            url: "https://example.com".into(),
            expected_country: Some("NL".into()),
            expected_asn: Some(u32::MAX),
            interval_secs: 45,
        });
        config.home = Some(HomeRegion {
            country: "RU".into(),
            timezone: "Europe/Moscow".into(),
        });
        config.desktop = DesktopConfig {
            language: Some(crate::lang::Language::Russian),
            clock: false,
            clock_on_top: false,
            clock_size: 140,
            clock_place: Some([20, 975]),
            clock_screen: Some(r"\\.\DISPLAY2".into()),
            notify: true,
            notify_size: 80,
            check_updates: false,
        };
        config.firewall = vec![
            FirewallApp {
                name: "App".into(),
                home: Home::Package("Vendor.App_8wekyb3d8bbwe".into()),
                programs: vec![r"app\main.exe".into(), r"app\resources\svc.exe".into()],
            },
            FirewallApp {
                name: "Other".into(),
                home: Home::Folder(r"C:\Programs\Other".into()),
                programs: vec!["other.exe".into()],
            },
        ];
        config.apps[0].helpers.clear();
        config.apps.insert(
            0,
            ProtectedApp {
                name: "Other \"app\"".into(),
                path: r"D:\Übung\app.exe".into(),
                args: vec!["--flag".into(), "a b".into()],
                working_dir: Some(r"D:\".into()),
                helpers: vec![r"D:\one.exe".into(), r"D:\two.exe".into()],
                package: Some("Vendor.App_8wekyb3d8bbwe!App".into()),
                followed: Default::default(),
                exit_rule: ExitRule::Ips,
                allowed_ips: vec![
                    SavedIp {
                        ip: "203.0.113.7".parse().unwrap(),
                        name: "Main \"server\"".into(),
                        country: Some("NL".into()),
                    },
                    SavedIp {
                        ip: "2001:db8::1".parse().unwrap(),
                        name: String::new(),
                        country: None,
                    },
                ],
                allowed_country: Some("DE".into()),
                on_wrong_exit: OnWrongExit::Offline,
                lock_mode: true,
                allow_loopback: Some(false),
                on_agent_exit: Some(OnAgentExit::Release),
                console: None,
            },
        );
        let mut console = ProtectedApp::new(
            "Gemini".into(),
            r"C:\ProgramData\argus\console\gemini\node.exe".into(),
        );
        console.args = vec![r"C:\npm\gemini.js".into()];
        console.console = Some(ConsoleApp {
            command: "gemini".into(),
            runtime: Some(r"C:\Program Files\nodejs\node.exe".into()),
            venv: None,
            in_terminal: false,
        });
        config.apps.insert(1, console);
        config.sites = vec![
            SiteRule::new(
                "github.com".into(),
                true,
                vec![SavedIp {
                    ip: "203.0.113.7".parse().unwrap(),
                    name: String::new(),
                    country: Some("NL".into()),
                }],
            ),
            SiteRule {
                allowed_countries: vec!["DE".into()],
                ..SiteRule::new("app.slack.com".into(), false, Vec::new())
            },
        ];
        // `merge_into` itself verifies that the result reads back unchanged.
        let changed = config.merge_into(&example).unwrap();
        assert!(changed.starts_with("# Everything is local"), "{changed}");
        assert!(changed.contains("package = \"Vendor.App_8wekyb3d8bbwe!App\""));
        assert!(
            changed.contains("[app.console]\ncommand = \"gemini\""),
            "{changed}"
        );
        assert!(
            changed.contains("[[site]]\ndomain = \"app.slack.com\"\nsubdomains = false"),
            "{changed}"
        );
        // Only where there is one, so that older settings stay as they were.
        assert_eq!(changed.matches("\nallowed_countries").count(), 1);
        let restored = original.merge_into(&changed).unwrap();
        assert_eq!(Config::parse(&restored).unwrap(), original);
        assert!(!restored.lines().any(|line| line.starts_with("package")));
        assert!(
            !restored
                .lines()
                .any(|line| line.starts_with("[app.console]"))
        );
        assert!(!restored.lines().any(|line| line.starts_with("[[site]]")));
    }

    #[test]
    fn files_are_created_and_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("new").join("config.toml");
        let mut config = Config::parse("[tunnel]\ninterface='wg0'").unwrap();
        config.save(&file).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!(text, "[tunnel]\ninterface = \"wg0\"\n");
        config.route = SecureRoute::Tunnel(TunnelSelector::Auto);
        config.save(&file).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!(text, "[tunnel]\nauto = true\n");
        config.policy.lock_mode = true;
        config.save(&file).unwrap();
        assert_eq!(Config::load(&file).unwrap(), config);
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn an_invalid_configuration_is_never_written() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("config.toml");
        let mut config = Config::parse("[tunnel]\ninterface='wg0'").unwrap();
        config.save(&file).unwrap();
        let before = fs::read_to_string(&file).unwrap();
        config.route = SecureRoute::Tunnel(TunnelSelector::Name(" ".into()));
        assert!(config.save(&file).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
    }
}
