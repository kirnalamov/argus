//! Windows Defender Firewall through `INetFwPolicy2`. Needs a thread on which COM is
//! initialized.

use std::collections::HashSet;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::rc::Rc;

use windows::Win32::Foundation::{E_ACCESSDENIED, VARIANT_BOOL};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateGuid, CoCreateInstance, IDispatch,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface};

use super::{
    Direction, Firewall, Live, Op, Profile, Prop, Rule, Rules, Scope, Store, denied, perform,
};

fn string(text: &BSTR) -> String {
    String::from_utf16_lossy(text)
}

fn any(text: windows::core::Result<BSTR>) -> String {
    let text = string(&text.unwrap_or_default());
    if text.is_empty() { "*".into() } else { text }
}

fn fail(error: windows::core::Error) -> String {
    if error.code() == E_ACCESSDENIED {
        denied().into()
    } else {
        error.message()
    }
}

/// The rules that group policy or device management delivers, by their stored names.
/// Windows refuses to change them, and does not say so beforehand.
fn policy_names() -> HashSet<String> {
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegEnumValueW, RegOpenKeyExW,
    };

    let keys = [
        r"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules",
    ];
    let mut names = HashSet::new();
    for key in keys {
        let path: Vec<u16> = key.encode_utf16().chain([0]).collect();
        let mut handle = null_mut();
        // SAFETY: a NUL-terminated path, and a handle that is closed below.
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                KEY_READ,
                &raw mut handle,
            )
        };
        if opened != 0 {
            continue;
        }
        for index in 0.. {
            let mut name = [0_u16; 256];
            let mut name_length = name.len() as u32;
            let mut data = vec![0_u8; 32 * 1024];
            let mut data_length = data.len() as u32;
            let mut kind = 0;
            // SAFETY: every length is the size of its buffer, in elements or bytes as
            // the function wants.
            let status = unsafe {
                RegEnumValueW(
                    handle,
                    index,
                    name.as_mut_ptr(),
                    &raw mut name_length,
                    null_mut(),
                    &raw mut kind,
                    data.as_mut_ptr(),
                    &raw mut data_length,
                )
            };
            if status == ERROR_MORE_DATA {
                continue;
            }
            if status != 0 {
                break;
            }
            if kind == REG_SZ {
                let units = data[..data_length as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair))
                    .take_while(|unit| *unit != 0);
                let text = String::from_utf16_lossy(&units.collect::<Vec<_>>());
                names.extend(policy_name(&text).map(str::to_owned));
            }
        }
        // SAFETY: the handle was opened above and is not used again.
        unsafe { RegCloseKey(handle) };
    }
    names
}

/// The name inside a stored rule such as `v2.31|Action=Allow|Name=Example|Desc=|`.
fn policy_name(value: &str) -> Option<&str> {
    value.split('|').find_map(|part| part.strip_prefix("Name="))
}

fn convert(rule: &INetFwRule, policies: &HashSet<String>) -> windows::core::Result<Rule> {
    // SAFETY: plain COM calls on an interface that stays alive for the whole function.
    unsafe {
        let outbound = rule.Direction()? == NET_FW_RULE_DIR_OUT;
        let program = string(&rule.ApplicationName()?);
        let program = Some(expand(&program)).filter(|p| !p.is_empty());
        let program = program.map(PathBuf::from);
        let (package, users) = rule.cast::<INetFwRule3>().map_or_else(
            |_| (String::new(), false),
            |rule| {
                let text = |text: windows::core::Result<BSTR>| string(&text.unwrap_or_default());
                let users = [rule.LocalUserOwner(), rule.LocalUserAuthorizedList()];
                (
                    text(rule.LocalAppPackageId()),
                    users.into_iter().any(|user| !text(user).is_empty()),
                )
            },
        );
        let service = string(&rule.ServiceName().unwrap_or_default());
        let scope = match () {
            () if !package.is_empty() => Scope::Store(package),
            () if !service.is_empty() => Scope::Service(service),
            () if users => Scope::Users,
            () => Scope::Normal,
        };
        let missing = |p: &PathBuf| p.is_absolute() && matches!(p.try_exists(), Ok(false));
        let raw_name = string(&rule.Name()?);
        windows::core::Result::Ok(Rule {
            name: resolve(&raw_name),
            policy: policies.contains(&raw_name),
            raw_name,
            description: string(&rule.Description().unwrap_or_default()),
            grouping: string(&rule.Grouping().unwrap_or_default()),
            missing: program.as_ref().is_some_and(missing),
            program,
            scope,
            direction: if outbound {
                Direction::Outbound
            } else {
                Direction::Inbound
            },
            allow: rule.Action()? == NET_FW_ACTION_ALLOW,
            enabled: rule.Enabled()?.as_bool(),
            // 256 stands for any protocol.
            protocol: rule.Protocol()?.try_into().ok(),
            local_ports: any(rule.LocalPorts()),
            remote_ports: any(rule.RemotePorts()),
            local_addresses: any(rule.LocalAddresses()),
            remote_addresses: any(rule.RemoteAddresses()),
            interface_types: any(rule.InterfaceTypes()),
            icmp: string(&rule.IcmpTypesAndCodes().unwrap_or_default()),
            edge_traversal: rule.EdgeTraversal().is_ok_and(|on| on.as_bool()),
            profiles: rule.Profiles()?,
        })
    }
}

/// Takes about 100 ms.
pub fn read() -> Result<Firewall, String> {
    let policies = policy_names();
    let result = open().and_then(|(policy, rules)| {
        // SAFETY: plain COM calls on interfaces that stay alive for the whole
        // function. `Next` fills one element at most.
        unsafe {
            let active = policy.CurrentProfileTypes()?;
            let profiles = [1, 2, 4].map(|bit| {
                let kind = NET_FW_PROFILE_TYPE2(bit);
                windows::core::Result::Ok(Profile {
                    bit,
                    active: active & bit != 0,
                    enabled: policy.get_FirewallEnabled(kind)?.as_bool(),
                    inbound_allowed: policy.get_DefaultInboundAction(kind)? == NET_FW_ACTION_ALLOW,
                    outbound_allowed: policy.get_DefaultOutboundAction(kind)?
                        == NET_FW_ACTION_ALLOW,
                })
            });
            let items = enumerate(&rules)?;
            // A damaged rule must not hide all the others.
            let rules = items
                .iter()
                .filter_map(|rule| convert(rule, &policies).ok())
                .collect();
            windows::core::Result::Ok(Firewall {
                profiles: profiles.into_iter().collect::<Result<_, _>>()?,
                rules,
            })
        }
    });
    let mut firewall = result.map_err(fail)?;
    firewall
        .rules
        .sort_by_cached_key(|rule| rule.name.to_lowercase());
    Ok(firewall)
}

fn open() -> windows::core::Result<(INetFwPolicy2, INetFwRules)> {
    // SAFETY: plain COM calls.
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let rules = policy.Rules()?;
        Ok((policy, rules))
    }
}

fn enumerate(rules: &INetFwRules) -> windows::core::Result<Vec<INetFwRule>> {
    // SAFETY: plain COM calls. `Next` fills one element at most.
    unsafe {
        let items: IEnumVARIANT = rules._NewEnum()?.cast()?;
        let mut found = Vec::new();
        loop {
            let mut item = [VARIANT::default()];
            let mut count = 0;
            items.Next(&mut item, &raw mut count).ok()?;
            if count == 0 {
                return Ok(found);
            }
            found.push(IDispatch::try_from(&item[0])?.cast()?);
        }
    }
}

/// The rules for writing. Every call looks at the rules as they are right now.
pub struct ComRules {
    rules: INetFwRules,
    policies: Rc<HashSet<String>>,
}

impl ComRules {
    pub fn open() -> Result<Self, String> {
        let (_, rules) = open().map_err(fail)?;
        Ok(Self {
            rules,
            policies: Rc::new(policy_names()),
        })
    }
}

pub struct ComRule {
    rule: INetFwRule,
    policies: Rc<HashSet<String>>,
}

impl Rules for ComRules {
    type Item = ComRule;

    fn items(&mut self) -> Result<Vec<ComRule>, String> {
        let items = enumerate(&self.rules).map_err(fail)?;
        let policies = &self.policies;
        let wrap = |rule| ComRule {
            rule,
            policies: policies.clone(),
        };
        Ok(items.into_iter().map(wrap).collect())
    }

    fn add(&mut self, rule: &Rule) -> Result<(), String> {
        // SAFETY: plain COM calls.
        let new: INetFwRule =
            unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }.map_err(fail)?;
        let mut live = ComRule {
            rule: new,
            policies: self.policies.clone(),
        };
        for prop in super::creation(rule) {
            live.set(&prop)?;
        }
        // SAFETY: plain COM call.
        unsafe { self.rules.Add(&live.rule) }.map_err(fail)
    }

    fn remove_named(&mut self, name: &str) -> Result<(), String> {
        // SAFETY: plain COM call.
        unsafe { self.rules.Remove(&BSTR::from(name)) }.map_err(fail)
    }

    fn unique_name(&mut self) -> String {
        // SAFETY: plain call without arguments.
        let guid = unsafe { CoCreateGuid() }.unwrap_or_default();
        format!("Argus-{guid:?}")
    }
}

/// The real firewall.
pub struct ComStore;

impl Store for ComStore {
    fn read(&mut self) -> Result<Firewall, String> {
        read()
    }

    fn write(&mut self, ops: &[Op]) -> Result<(), String> {
        let mut rules = ComRules::open()?;
        perform(&mut rules, ops).map_err(|error| error.to_string())
    }
}

impl Live for ComRule {
    fn rule(&self) -> Option<Rule> {
        convert(&self.rule, &self.policies).ok()
    }

    fn set(&mut self, prop: &Prop) -> Result<(), String> {
        let text = |text: &str| BSTR::from(text);
        let rule = &self.rule;
        // SAFETY: plain COM calls on an interface that stays alive.
        let result = unsafe {
            match prop {
                Prop::Name(name) => rule.SetName(&text(name)),
                Prop::Description(description) => rule.SetDescription(&text(description)),
                Prop::Grouping(grouping) => rule.SetGrouping(&text(grouping)),
                Prop::Program(path) => rule.SetApplicationName(&text(path)),
                Prop::EdgeTraversal(on) => rule.SetEdgeTraversal(VARIANT_BOOL::from(*on)),
                Prop::Protocol(protocol) => rule.SetProtocol(protocol.map_or(256, i32::from)),
                Prop::LocalPorts(ports) => rule.SetLocalPorts(&text(ports)),
                Prop::RemotePorts(ports) => rule.SetRemotePorts(&text(ports)),
                Prop::LocalAddresses(list) => rule.SetLocalAddresses(&text(list)),
                Prop::RemoteAddresses(list) => rule.SetRemoteAddresses(&text(list)),
                Prop::InterfaceTypes(kinds) => rule.SetInterfaceTypes(&text(kinds)),
                Prop::Profiles(bits) => rule.SetProfiles(*bits),
                Prop::Direction(Direction::Inbound) => rule.SetDirection(NET_FW_RULE_DIR_IN),
                Prop::Direction(Direction::Outbound) => rule.SetDirection(NET_FW_RULE_DIR_OUT),
                Prop::Allow(true) => rule.SetAction(NET_FW_ACTION_ALLOW),
                Prop::Allow(false) => rule.SetAction(NET_FW_ACTION_BLOCK),
                Prop::Enabled(on) => rule.SetEnabled(VARIANT_BOOL::from(*on)),
            }
        };
        result.map_err(fail)
    }
}

/// Replaces `%NAME%`. Unknown names stay as they are.
#[cfg(windows)]
fn expand(text: &str) -> String {
    let mut parts = text.split('%');
    let mut result = parts.next().unwrap_or_default().to_owned();
    while let Some(name) = parts.next() {
        match (std::env::var(name), parts.next()) {
            (Ok(value), Some(rest)) => {
                result.push_str(&value);
                result.push_str(rest);
            }
            (_, rest) => {
                result.push('%');
                result.push_str(name);
                if let Some(rest) = rest {
                    result.push('%');
                    result.push_str(rest);
                }
            }
        }
    }
    result
}

/// Looks up names like `@{package?ms-resource://...}`.
#[cfg(windows)]
fn resolve(name: &str) -> String {
    use windows::Win32::UI::Shell::SHLoadIndirectString;
    use windows::core::HSTRING;

    if !name.starts_with('@') {
        return name.to_owned();
    }
    let mut buffer = [0; 512];
    // SAFETY: the function writes a terminated string into `buffer`.
    let found = unsafe { SHLoadIndirectString(&HSTRING::from(name), &mut buffer, None) };
    let end = buffer.iter().position(|&unit| unit == 0).unwrap_or(0);
    match found {
        Ok(()) if end > 0 => String::from_utf16_lossy(&buffer[..end]),
        // The package was removed. Its name is still better than nothing.
        _ => {
            let name = name.trim_start_matches(['@', '{']);
            name.split(['_', '?']).next().unwrap_or(name).to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_in_paths_are_replaced() {
        let root = std::env::var("SystemRoot").unwrap();
        assert_eq!(expand(r"%SystemRoot%\a.exe"), format!(r"{root}\a.exe"));
        for text in ["System", "", r"C:\100%\a.exe", r"%no such name%\a.exe"] {
            assert_eq!(expand(text), text);
        }
    }

    #[test]
    fn stored_policy_rules_give_their_names() {
        let value = "v2.31|Action=Allow|Active=TRUE|Dir=In|Name=Example rule|Desc=x|";
        assert_eq!(policy_name(value), Some("Example rule"));
        assert_eq!(policy_name("v2.31|Action=Allow|"), None);
    }

    /// Makes, changes, switches and removes one real rule, for a program that does not
    /// exist, and checks that every other rule is left alone. Run it elevated:
    /// `cargo test --features gui --lib a_real_rule -- --ignored`.
    #[test]
    #[ignore = "changes the real firewall and needs administrator rights"]
    fn a_real_rule_is_made_changed_and_removed() {
        use super::super::{ARGUS_GROUP, PRIVATE};

        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(mut rules) = ComRules::open() {
                    let _ = rules.remove_named(&self.0);
                }
            }
        }

        crate::gui::loader::on_com_thread(|| {
            let mut store = ComStore;
            let before = store.read().unwrap().rules;
            let name = ComRules::open().unwrap().unique_name();
            let _cleanup = Cleanup(name.clone());
            let made = Rule {
                name: name.clone(),
                raw_name: name.clone(),
                description: "Argus test".into(),
                grouping: ARGUS_GROUP.into(),
                program: Some(r"C:\argus-no-such-folder\test.exe".into()),
                missing: true,
                allow: false,
                ..Rule::default()
            };
            let check = |store: &mut ComStore, expected: &Rule| {
                let rules = store.read().unwrap().rules;
                let found: Vec<_> = rules.iter().filter(|r| r.raw_name == name).collect();
                assert_eq!(found, [expected]);
            };
            store.write(&[Op::Create(made.clone())]).unwrap();
            check(&mut store, &made);

            let steps: [fn(&mut Rule); 6] = [
                |r| {
                    r.protocol = Some(6);
                    r.remote_ports = "80,443".into();
                },
                |r| {
                    r.protocol = Some(17);
                    r.remote_ports = "5000-5010".into();
                    r.profiles = PRIVATE;
                },
                |r| {
                    r.direction = Direction::Inbound;
                    r.local_ports = "53".into();
                    r.remote_ports = "*".into();
                },
                |r| r.remote_addresses = "LocalSubnet".into(),
                |r| {
                    r.protocol = None;
                    r.local_ports = "*".into();
                    r.allow = true;
                },
                |r| r.enabled = false,
            ];
            let mut now = made;
            for step in steps {
                let mut new = now.clone();
                step(&mut new);
                let old = std::mem::replace(&mut now, new.clone());
                store.write(&[Op::Update { old, new }]).unwrap();
                check(&mut store, &now);
            }
            let rule = now.clone();
            store.write(&[Op::Enable { rule, on: true }]).unwrap();
            now.enabled = true;
            check(&mut store, &now);
            store.write(&[Op::Delete(now)]).unwrap();

            let key = |rules: Vec<Rule>| {
                let mut all: Vec<_> = rules.iter().map(|rule| format!("{rule:?}")).collect();
                all.sort();
                all
            };
            assert!(key(store.read().unwrap().rules) == key(before));
        });
    }

    #[test]
    fn policy_rules_can_be_looked_up() {
        // Only that it works, whether or not the machine has any.
        let _ = policy_names();
    }
}
