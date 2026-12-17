//! Addresses and routes, which reveal that a VPN client may have switched servers
//! while keeping its adapter.

use std::collections::{BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetUnicastIpAddressTable, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

use super::os_error;
use crate::backend::Result;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Route {
    luid: u64,
    destination: IpAddr,
    prefix: u8,
    next_hop: IpAddr,
}

/// Changes when the tunnel gets other addresses or routes, or when a VPN client
/// installs a route to another server.
pub fn tunnel_revision(tunnel: u64) -> Result<u64> {
    Ok(revision(tunnel, addresses()?, routes()?))
}

fn revision(tunnel: u64, addresses: Vec<(u64, IpAddr)>, routes: Vec<Route>) -> u64 {
    let addresses: BTreeSet<_> = addresses
        .into_iter()
        // Windows replaces temporary and link-local IPv6 addresses on its own.
        .filter(|(luid, ip)| *luid == tunnel && ip.is_ipv4())
        .collect();
    let routes: BTreeSet<_> = routes
        .into_iter()
        .filter(|route| route.luid == tunnel && route.destination.is_ipv4() || route.is_bypass())
        .collect();
    let mut hasher = DefaultHasher::new();
    (addresses, routes).hash(&mut hasher);
    hasher.finish()
}

impl Route {
    /// A route to one single public host through a gateway. VPN clients add these
    /// to reach their server outside the tunnel.
    fn is_bypass(&self) -> bool {
        let IpAddr::V4(host) = self.destination else {
            return false;
        };
        self.prefix == 32
            && !self.next_hop.is_unspecified()
            && !(host.is_private()
                || host.is_loopback()
                || host.is_link_local()
                || host.is_multicast()
                || host.is_broadcast())
    }
}

/// Adapters that have an address, which unused virtual adapters do not.
pub fn addressed_interfaces() -> Result<HashSet<u64>> {
    Ok(addresses()?.into_iter().map(|(luid, _)| luid).collect())
}

/// The IPv4 address that traffic through an adapter comes from.
pub fn address_of(interface: u64) -> Option<IpAddr> {
    let mut addresses = addresses().ok()?.into_iter();
    addresses
        .find(|(luid, ip)| *luid == interface && ip.is_ipv4())
        .map(|(_, ip)| ip)
}

/// All addresses of an adapter.
pub fn addresses_of(interface: u64) -> Vec<IpAddr> {
    let addresses = addresses().unwrap_or_default().into_iter();
    let own = addresses.filter(|(luid, _)| *luid == interface);
    own.map(|(_, ip)| ip).collect()
}

/// Whether an adapter is Ethernet or Wi-Fi, as far as Windows knows.
pub fn is_physical(interface: u64) -> bool {
    const ETHERNET: u32 = 6;
    const WIFI: u32 = 71;
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid.Value = interface;
    // SAFETY: the row names its adapter, and the call fills in the rest.
    let status = unsafe { GetIfEntry2(&raw mut row) };
    status == ERROR_SUCCESS && matches!(row.Type, ETHERNET | WIFI)
}

/// The bytes an adapter has received and sent since it was created.
pub fn traffic_of(interface: u64) -> Option<(u64, u64)> {
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid.Value = interface;
    // SAFETY: the row names its adapter, and the call fills in the rest.
    let status = unsafe { GetIfEntry2(&raw mut row) };
    (status == ERROR_SUCCESS).then_some((row.InOctets, row.OutOctets))
}

fn addresses() -> Result<Vec<(u64, IpAddr)>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    // SAFETY: valid out pointer.
    let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &raw mut table) };
    if status != ERROR_SUCCESS {
        return Err(os_error(t!("reading the list of addresses"), status));
    }
    // SAFETY: on success the table holds `NumEntries` rows. The row pointer is
    // derived from the whole allocation, not from the one-element array field.
    let addresses = unsafe {
        let rows = (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
        std::slice::from_raw_parts(rows, (*table).NumEntries as usize)
            .iter()
            .filter_map(|row| Some((row.InterfaceLuid.Value, ip(&row.Address)?)))
            .collect()
    };
    // SAFETY: allocated by the call above, and no longer referenced.
    unsafe { FreeMibTable(table.cast()) };
    Ok(addresses)
}

fn routes() -> Result<Vec<Route>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    // SAFETY: valid out pointer.
    let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &raw mut table) };
    if status != ERROR_SUCCESS {
        return Err(os_error(t!("reading the list of routes"), status));
    }
    // SAFETY: as in `addresses`.
    let routes = unsafe {
        let rows = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        std::slice::from_raw_parts(rows, (*table).NumEntries as usize)
            .iter()
            .filter_map(|row| {
                Some(Route {
                    luid: row.InterfaceLuid.Value,
                    destination: ip(&row.DestinationPrefix.Prefix)?,
                    prefix: row.DestinationPrefix.PrefixLength,
                    next_hop: ip(&row.NextHop)?,
                })
            })
            .collect()
    };
    // SAFETY: allocated by the call above, and no longer referenced.
    unsafe { FreeMibTable(table.cast()) };
    Ok(routes)
}

fn ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member of the union is valid, and every bit
    // pattern is a valid address.
    unsafe {
        match address.si_family {
            AF_INET => {
                let bytes = address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(Ipv4Addr::from(bytes).into())
            }
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUNNEL: u64 = 7;
    const WIFI: u64 = 1;

    fn route(luid: u64, destination: &str, prefix: u8, next_hop: &str) -> Route {
        Route {
            luid,
            destination: destination.parse().unwrap(),
            prefix,
            next_hop: next_hop.parse().unwrap(),
        }
    }

    #[test]
    fn only_changes_that_matter_count() {
        let address = |luid, ip: &str| (luid, ip.parse().unwrap());
        let addresses = vec![address(TUNNEL, "10.8.0.2"), address(WIFI, "192.168.1.5")];
        let routes = vec![
            route(TUNNEL, "0.0.0.0", 0, "0.0.0.0"),
            route(WIFI, "203.0.113.7", 32, "192.168.1.1"),
            route(WIFI, "192.168.1.5", 32, "0.0.0.0"),
        ];
        let base = revision(TUNNEL, addresses.clone(), routes.clone());

        let with = |extra: Route| {
            let mut routes = routes.clone();
            routes.insert(0, extra);
            revision(TUNNEL, addresses.clone(), routes)
        };
        // Wi-Fi details, duplicates and the order are irrelevant.
        assert_eq!(base, with(route(WIFI, "192.168.1.255", 32, "0.0.0.0")));
        assert_eq!(base, with(route(WIFI, "10.0.0.0", 8, "192.168.1.1")));
        assert_eq!(base, with(route(TUNNEL, "0.0.0.0", 0, "0.0.0.0")));
        // Another server, or another route in the tunnel, is not.
        assert_ne!(base, with(route(WIFI, "198.51.100.9", 32, "192.168.1.1")));
        assert_ne!(base, with(route(TUNNEL, "10.9.0.0", 16, "0.0.0.0")));
        let moved = vec![address(TUNNEL, "10.8.0.3")];
        assert_ne!(base, revision(TUNNEL, moved, routes));
    }

    #[test]
    fn reads_the_real_tables() {
        let addresses = addresses().unwrap();
        assert!(addresses.iter().any(|(_, ip)| ip.is_loopback()));
        let loopback = Ipv4Addr::LOCALHOST;
        assert!(routes().unwrap().iter().any(|r| r.destination == loopback));
    }
}
