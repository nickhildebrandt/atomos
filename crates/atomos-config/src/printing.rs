// SPDX-License-Identifier: Apache-2.0

//! Where a machine prints (roadmap M12.72, M12.103;
//! [decision 0249](../../../docs/decisions/0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)):
//! decided here, for the module that lays the print service and the claims
//! that hold the running machine to it, and nowhere else.
//!
//! A machine runs atomos's print service where a person's programs print
//! -- a desktop session, which is atomos's standard, never written but to
//! depart from it (decision 0282 section 1) -- and where it provides the
//! print service its site prints through: its `hardcopy_devices`, the
//! printers, scanners and multifunction devices the configuration names,
//! each where it is and by its key (the owner, D-20261224-1340-2: "The
//! configuration says where each is"; D-20261224-1431). Those devices, and
//! the reach derived for each (`crate::schema::hardcopy::Placed`), are what
//! the service is handed and held to.

use std::net::Ipv4Addr;

use crate::error::Location;
use crate::schema::dns::Resolution;
use crate::schema::{Config, at};
use crate::warnings::{self, Warning};

/// The print service's unit, which its socket starts.
pub const PRINTD_UNIT: &str = "atomos-printd.service";

/// The print service's account, which owns its state directory: its
/// spool, and the directory root hands it.
pub const PRINTD_ACCOUNT: &str = "atomos-printd";

/// Where the print service's socket listens, the one place a program of the
/// machine prints through: the program's `serving::SOCKET` is this.
pub const PRINTD_SOCKET: &str = "/run/atomos-printd/ipp";

/// The directory the print service's devices and rights are handed to it
/// in: root's, read-only to the service's unit (its
/// `ConfigurationDirectory=`), never the service's own.
pub const PRINTD_DIRECTORY: &str = "/etc/atomos-printd";

/// The file the build renders the devices into ([`written`]), and the
/// print service reads (`atomos_printd::directory::Printers::read`).
pub const PRINTERS: &str = "/etc/atomos-printd/printers";

/// Where a device's IPP is, on its host: IPP Everywhere's place (PWG
/// 5100.14 section 4.2.1), at IPP's port, 631, which an `ipps` URI that
/// names no port means (RFC 7472).
pub const IPP_PATH: &str = "/ipp/print";

/// The most connections the print service answers at once: two accounts'
/// worth (the program's `CONNECTIONS_A_USER`, 8), so that its threads fit
/// the workload's bound of tasks beside a desktop's other services at a
/// desktop image's least memory (decision 0152 §4; [`threads`]).
pub const PRINTD_CONNECTIONS: usize = 16;

/// How many threads the print service runs at most, whatever its
/// directory holds: [`threads`] of the most devices a machine names
/// ([`crate::schema::hardcopy::MOST`]). The program's
/// `serving::MOST_THREADS` is it.
pub const PRINTD_THREADS: usize = threads(crate::schema::hardcopy::MOST);

/// How many threads the print service of a machine that names `devices`
/// devices runs at most: its own, which accepts; one for each connection
/// it answers at once ([`PRINTD_CONNECTIONS`]); and one worker for each
/// device with a job, of the `devices` its directory holds. The printing
/// module sets the unit's `TasksMax=` from it, so that the workload's units
/// declare the tasks this machine's service can take and no more (decision
/// 0152 §4): a desktop's, which names none, 17.
#[must_use]
pub const fn threads(devices: usize) -> usize {
    1 + PRINTD_CONNECTIONS + devices
}

/// The file [`PRINTERS`] of `devices` -- each its name, its host -- an
/// IPv4 address or a name -- and the fingerprint of its key where one is
/// confirmed -- in their order, each reached at IPP Everywhere's place on
/// its host: one line a device, `office ipps://10.231.0.20/ipp/print
/// SHA256:...`. What the build renders of the configuration's devices, and
/// nothing else writes; the print service's one reader reads it.
///
/// ```
/// let file = atomos_config::printing::written([
///     ("office", "10.231.0.20", None),
///     ("lab", "lab.printers.example.org", Some("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")),
/// ]);
/// assert_eq!(
///     file,
///     "office ipps://10.231.0.20/ipp/print\n\
///      lab ipps://lab.printers.example.org/ipp/print SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n"
/// );
/// ```
#[must_use]
pub fn written<'a>(
    devices: impl IntoIterator<Item = (&'a str, &'a str, Option<&'a str>)>,
) -> String {
    devices
        .into_iter()
        .map(|(name, host, key)| match key {
            Some(key) => format!("{name} ipps://{host}{IPP_PATH} {key}\n"),
            None => format!("{name} ipps://{host}{IPP_PATH}\n"),
        })
        .collect()
}

/// The file [`PRINTERS`] of `config`'s devices: [`written`] of each, as
/// its entry writes it. Empty where it provides no print service.
#[must_use]
pub fn rendered(config: &Config) -> String {
    written(config.hardcopy_devices.iter().map(|device| {
        (
            device.name.value.as_str(),
            device.host(),
            device
                .fingerprint
                .as_ref()
                .map(|fingerprint| fingerprint.value.as_str()),
        )
    }))
}

/// What brings the print service to the machine, if anything does: the
/// field that brings it and its place in the file -- its devices, the
/// print service it provides, before its desktop session, where its
/// people print.
#[must_use]
pub fn prints(config: &Config) -> Option<(&'static str, Location)> {
    config
        .hardcopy_devices
        .first()
        .map(|device| (crate::schema::hardcopy::FIELD, at(&device.name)))
        .or_else(|| {
            config
                .desktop
                .as_ref()
                .map(|desktop| ("desktop", at(desktop)))
        })
}

/// The machine's own resolver, on the loopback, as the print service's
/// reach names it: where a device is written by its name and the machine
/// runs a resolver of its own, which the service asks as it reaches the
/// device.
pub const RESOLVER: (Ipv4Addr, u8) = (Ipv4Addr::LOCALHOST, 32);

/// What the print service reaches over IP, and nothing else: the one
/// derivation its unit's `IPAddressAllow=` and the firewall's output rules
/// are both written from (D-20261224-1340-2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reach {
    /// Each device's prefix -- its address, or a name's network's range --
    /// once, in the order the devices are written: reached on IPP's port
    /// alone.
    pub devices: Vec<(Ipv4Addr, u8)>,
    /// The resolver it asks a name of: where a device is written by one,
    /// the machine's own on the loopback ([`RESOLVER`], which
    /// [`resolves_locally`] says it runs); none elsewhere.
    pub resolvers: Vec<(Ipv4Addr, u8)>,
}

/// Whether `config`'s machine runs a resolver of its own, which it asks on
/// the loopback ([`RESOLVER`]): the one resolver the print service may ask
/// a device's name of. Where it asks another -- a provider's, a DHCP
/// server's, a session's -- the service would reach port 53 on another
/// machine, beyond the devices the configuration names, and a device by
/// its name is refused at its line (decision 0249).
#[must_use]
pub fn resolves_locally(config: &Config) -> bool {
    matches!(config.resolution(), Resolution::Local(_))
}

/// What the print service of `config` reaches: nothing where it provides
/// no print service, or its devices are not placed yet. Each prefix once,
/// in the order the devices are written, and none another of them holds.
#[must_use]
pub fn reach(config: &Config) -> Reach {
    let placed: Vec<(Ipv4Addr, u8)> = config
        .hardcopy_devices
        .iter()
        .filter_map(|device| device.placed.as_ref().map(|placed| placed.reach))
        .collect();
    // Each prefix once, and none another holds: a device's address inside
    // the range a name of its network opened is reached already, and an
    // interval set of nftables refuses two that overlap.
    let mut devices: Vec<(Ipv4Addr, u8)> = Vec::new();
    for reach in &placed {
        let held = placed
            .iter()
            .any(|other| other.1 < reach.1 && inside(reach.0, *other));
        if !held && !devices.contains(reach) {
            devices.push(*reach);
        }
    }
    Reach {
        devices,
        resolvers: if resolves_locally(config)
            && config
                .hardcopy_devices
                .iter()
                .any(|device| device.hostname.is_some())
        {
            vec![RESOLVER]
        } else {
            Vec::new()
        },
    }
}

/// Whether `address` is inside the network `(network, length)`, the
/// network's own host bits, where it has any, masked as the address's: the
/// one judgement of a device's place, for its reach and for its refusal at
/// its line alike (`project::hardcopy`).
pub(crate) fn inside(address: Ipv4Addr, (network, length): (Ipv4Addr, u8)) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
    u32::from(address) & mask == u32::from(network) & mask
}

/// What `config`'s machine prints through that is not built yet, said at
/// every build: where it provides the print service, that the router lets
/// nothing through to its devices yet, the forward rule from the service's
/// machine to them, on IPP's port alone, still roadmap M12.103's; where it
/// runs a desktop session and provides no print service, that its
/// programs print to no printer, as nothing binds its print service to its
/// site's until roadmap M12.72 (the coordinator's ruling of 2026-12-31:
/// "not silently").
#[must_use]
pub fn unreached(config: &Config) -> Vec<Warning> {
    let mut out = Vec::new();
    if !config.hardcopy_devices.is_empty() {
        let mut networks: Vec<&str> = Vec::new();
        for device in &config.hardcopy_devices {
            if let Some(placed) = &device.placed
                && !networks.contains(&placed.network.as_str())
            {
                networks.push(placed.network.as_str());
            }
        }
        let behind = if networks.is_empty() {
            String::new()
        } else {
            let networks: Vec<String> = networks
                .iter()
                .map(|network| format!("{network:?}"))
                .collect();
            format!(" on {}", networks.join(", "))
        };
        out.push(Warning::new(
            &warnings::PRINTERS_NOT_ROUTED,
            format!(
                "the print service reaches its devices {}{behind} through the router, which \
                 lets nothing of it through to them yet: the router's rule that lets this \
                 machine's print service through to its devices, on tcp/631 alone, is not \
                 built (roadmap M12.103), and until it is no job reaches them",
                named(config)
            ),
        ));
    }
    if config.desktop.is_some() && config.hardcopy_devices.is_empty() {
        out.push(Warning::new(
            &warnings::DESKTOP_PRINTS_NOWHERE,
            "the programs of the desktop session print to no printer yet: its print service \
             names none, and nothing binds it to the print service of its site, which \
             reaches the site's devices, until roadmap M12.72 is built"
                .to_owned(),
        ));
    }
    out
}

/// The devices `config` names, each quoted, in the order written.
fn named(config: &Config) -> String {
    config
        .hardcopy_devices
        .iter()
        .map(|device| format!("{:?}", device.name.value))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::inside;

    /// Verifies: REQ-PRINT-137 and REQ-PRINT-142 (a device's place judged once, for its
    /// reach and for its refusal at its line). Technique: equivalence
    /// partitioning -- a range written by its first address, one written
    /// with host bits, an address outside either. Oracle: the mask of the
    /// prefix's length applied to both sides.
    #[test]
    fn an_address_is_inside_a_range_written_with_host_bits_as_inside_its_first_address() {
        let device = Ipv4Addr::new(10, 231, 0, 20);
        assert!(inside(device, (Ipv4Addr::new(10, 231, 0, 0), 24)));
        assert!(inside(device, (Ipv4Addr::new(10, 231, 0, 5), 24)));
        assert!(!inside(device, (Ipv4Addr::new(10, 231, 1, 5), 24)));
        assert!(inside(device, (Ipv4Addr::new(10, 0, 0, 0), 8)));
        assert!(inside(device, (Ipv4Addr::UNSPECIFIED, 0)));
        assert!(!inside(device, (Ipv4Addr::new(10, 231, 0, 21), 32)));
    }
}
