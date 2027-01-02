// SPDX-License-Identifier: Apache-2.0

//! The interface of the packet filter's owner, `atomos-firewall` (roadmap
//! M21.19, the owner's A-9 of 2026-12-18): what the owner and every
//! program that asks it for a set's elements speak, held once, so that the
//! owner's reader and each caller's writer are one definition and no
//! caller links the owner's program (CONTRIBUTING §5d rule 4).
//!
//! The protocol is Varlink (decision 0136), interface
//! `de.ts13.atomos.Firewall` (`data/de.ts13.atomos.Firewall.varlink`):
//! one call, `Change` -- elements added to a set the build declared and
//! elements taken from it ([`call`]) --, answered once the kernel holds the
//! change or with one of three refusals ([`reply`]). Whether the caller
//! may change the set, and whether each text is a value of the set's key,
//! is the owner's to judge: the call is read here as the interface types
//! it, and bounded. And the build's declaration the owner loads, the
//! ruleset whole and who may write which set ([`file`](mod@file)): one
//! form, one reader, for the owner and for whoever explains what it loaded.
//!
//! ```
//! use atomos_firewall_interface::call::{self, Change, Element};
//!
//! let change = Change {
//!     set: "attested".to_owned(),
//!     add: vec![Element {
//!         values: vec!["192.0.2.7".to_owned(), "51820".to_owned()],
//!         timeout: Some(120),
//!     }],
//!     remove: Vec::new(),
//! };
//! // A caller writes the call; the owner reads it back.
//! assert_eq!(call::read(&call::call(&change)), Ok(change));
//! ```

#![forbid(unsafe_code)]

use atomos_varlink::service::Interface;

pub mod call;
pub mod file;
pub mod reply;

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Firewall"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Firewall"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// Where the owner listens: its runtime directory's socket.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-firewall", "Firewall");

/// The name systemd hands the owner its listening socket by
/// (`FileDescriptorName=` of its socket unit, `LISTEN_FDNAMES`): one name
/// for the unit the build writes and the program that takes it.
pub const LISTENING: &str = "varlink";

/// The credential the owner's unit hands it the connection table's size
/// in (`LoadCredential=`, systemd.exec(5)): read as the owner starts, from
/// [`TABLE_SIZE_SOURCE`], once the image's settings and the sizing unit's
/// are applied -- what the SYN proxy's thresholds are sized by
/// (`atomos_ruleset::rules::threshold`). Empty where the kernel says none.
pub const TABLE_SIZE: &str = "connection-table-size";

/// Where the kernel says the connection table's size, which `ProcSubset=pid`
/// hides from the owner's processes: its unit reads it for it
/// ([`TABLE_SIZE`]).
pub const TABLE_SIZE_SOURCE: &str = "/proc/sys/net/netfilter/nf_conntrack_max";

/// The error a call for a set the build did not declare is answered with.
pub const NO_SUCH_SET: &str = atomos_namespace::reverse_domain!("Firewall", "NoSuchSet");

/// The error a call whose element says no value of the set's key is
/// answered with.
pub const VALUE_REFUSED: &str = atomos_namespace::reverse_domain!("Firewall", "ValueRefused");

/// The error a call the kernel did not take, or did not hold when read
/// back, is answered with.
pub const NOT_APPLIED: &str = atomos_namespace::reverse_domain!("Firewall", "NotApplied");

#[cfg(test)]
mod tests {
    use super::{
        DEFINITION, DESCRIPTION, INTERFACE, NO_SUCH_SET, NOT_APPLIED, SOCKET, VALUE_REFUSED,
    };

    /// Verifies: REQ-FIREWALL-228. Technique: partition, every member the
    /// description declares. Oracle: specification, the interface's
    /// description.
    #[test]
    fn the_description_is_the_interface_s() {
        assert!(DESCRIPTION.contains(&format!("interface {INTERFACE}\n")));
        for member in [
            "type Element (\n  values: []string,\n  timeout: ?int\n)",
            "method Change(set: string, add: []Element, remove: []Element) -> ()",
            "error NoSuchSet (set: string)",
            "error ValueRefused (element: int, value: ?int)",
            "error NotApplied (errno: ?int)",
        ] {
            assert!(DESCRIPTION.contains(member), "{member}");
        }
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name, its errors and its socket. Oracle: specification, decision
    /// 0319's names.
    #[test]
    fn the_owner_s_interface_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(DEFINITION.name(), "de.ts13.atomos.Firewall");
        assert_eq!(SOCKET, "/run/atomos-firewall/de.ts13.atomos.Firewall");
        assert_eq!(NO_SUCH_SET, "de.ts13.atomos.Firewall.NoSuchSet");
        assert_eq!(VALUE_REFUSED, "de.ts13.atomos.Firewall.ValueRefused");
        assert_eq!(NOT_APPLIED, "de.ts13.atomos.Firewall.NotApplied");
    }
}
