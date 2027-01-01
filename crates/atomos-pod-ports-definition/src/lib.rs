// SPDX-License-Identifier: Apache-2.0

//! The pods' bridge's binding, defined once (roadmap M5.157): what the
//! firewall module that declares the table and its set, the k3s module that
//! chains the plugin into k3s's CNI configuration, and the plugin itself,
//! `atomos-pod-ports`, share of it -- the table and the set each port is
//! held to its pod in, the directory of the files that put each element
//! back at every load of the ruleset -- the lock the plugin and the
//! ruleset's load both hold -- and their suffix, the plugin's name and
//! where it lies, and the one line of nft that adds an element. Data and
//! one pure function, so that the build links none of the plugin.
//!
//! An element as its file says it, for nft to add at every load of the
//! ruleset:
//!
//! ```
//! use std::net::Ipv4Addr;
//!
//! let line = atomos_pod_ports_definition::line(
//!     "veth59fa7aa1",
//!     [0xc2, 0x0b, 0x28, 0x57, 0x6a, 0x8f],
//!     Ipv4Addr::new(10, 42, 0, 2),
//! );
//! assert_eq!(
//!     line,
//!     r#"add element bridge atomos pod_ports { "veth59fa7aa1" . c2:0b:28:57:6a:8f . 10.42.0.2 }"#
//! );
//! ```

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;

/// The family of the table: the bridge's (`NFPROTO_BRIDGE`), whose hooks
/// see each frame on the port it came in by, ARP's and every other
/// ethertype among them.
pub const FAMILY: &str = "bridge";

/// The table of the bridge's family the set is in.
pub const TABLE: &str = "atomos";

/// The set of every pod's port, keyed by the port's name, the pod's
/// hardware address and its IPv4 address (`ifname . ether_addr .
/// ipv4_addr`), with no flags.
pub const SET: &str = "pod_ports";

/// The directory of the files of the set's elements, every file of which
/// the ruleset includes at its every load, after it declares the table and
/// the set -- and the lock the plugin and every load of the ruleset share
/// (`flock(2)` on the directory itself): `nft -f` reads the files the
/// ruleset includes before it commits the ruleset whole, so a plugin's
/// change between the two would be in the kernel's old table and in no
/// file the new one was loaded from. Held by `nftables.service`'s start and
/// reload for the whole of `nft -f`, and by each of the plugin's commands
/// for the whole of its change, neither happens within the other. It is
/// `nftables.service`'s runtime directory ([`RUNTIME`]): systemd makes it
/// before the first load, root's alone (0700), and keeps it across the
/// unit's stop, so that no other user can open it, let alone hold it, and
/// the plugin makes none.
pub const DIRECTORY: &str = "/run/atomos-k3s-pods";

/// [`DIRECTORY`] as `RuntimeDirectory=` names it, below `/run`.
pub const RUNTIME: &str = "atomos-k3s-pods";

/// The suffix of every file the ruleset includes of [`DIRECTORY`].
pub const SUFFIX: &str = ".nft";

/// The plugin's name: its CNI `type` in k3s's chain and its program's.
pub const PLUGIN: &str = "atomos-pod-ports";

/// Where the plugin lies on a machine, from atomos's one table of
/// programs: the directory the k3s module tells k3s's CNI to find it in.
pub const PROGRAM: &str = atomos_programs::POD_PORTS.path;

/// The line of nft that adds the element of `port` -- the host's end of a
/// pod's wire, a name the caller checked -- bound to the pod's `hardware`
/// and IPv4 `address` to the set: the port quoted, the hardware address as
/// six pairs of lower-case hexadecimal digits joined by colons, the address
/// dotted.
#[must_use]
pub fn line(port: &str, hardware: [u8; 6], address: Ipv4Addr) -> String {
    let hardware = hardware
        .iter()
        .map(|byte| atomos_hexadecimal::encode([*byte]))
        .collect::<Vec<_>>()
        .join(":");
    format!("add element {FAMILY} {TABLE} {SET} {{ \"{port}\" . {hardware} . {address} }}")
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::prelude::{any, proptest};

    use super::{DIRECTORY, PLUGIN, PROGRAM, RUNTIME, SUFFIX, line};

    /// Verifies: REQ-FIREWALL-233. Technique: partition. Oracle: specification.
    /// Decided by: nft's syntax of an element of a concatenation. A port's line
    /// names the table of the bridge's family and its set, the port quoted,
    /// each byte of the hardware address two lower-case digits -- a nought kept
    /// -- and the address dotted; the plugin lies where its role puts it, and
    /// the files it writes are those the ruleset includes.
    #[test]
    fn a_port_s_line_adds_its_element_in_nft_s_words() {
        assert_eq!(
            line(
                "veth0",
                [0x02, 0, 0, 0xab, 0x0c, 0xff],
                Ipv4Addr::new(10, 42, 7, 1)
            ),
            r#"add element bridge atomos pod_ports { "veth0" . 02:00:00:ab:0c:ff . 10.42.7.1 }"#
        );
        assert_eq!(PROGRAM, "/usr/lib/atomos/atomos-pod-ports");
        assert!(PROGRAM.ends_with(PLUGIN));
        assert_eq!((DIRECTORY, SUFFIX), ("/run/atomos-k3s-pods", ".nft"));
        assert_eq!(DIRECTORY, format!("/run/{RUNTIME}"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-233. Technique: property. Oracle: invariant.
        /// Property: any hardware address and IPv4 address are written as the
        /// texts that read back as them.
        #[test]
        fn any_addresses_are_written_as_texts_that_read_back(
            hardware in any::<[u8; 6]>(),
            address in any::<u32>(),
        ) {
            let address = Ipv4Addr::from(address);
            let written = line("eth0", hardware, address);
            let values = written
                .strip_prefix(r#"add element bridge atomos pod_ports { "eth0" . "#)
                .and_then(|rest| rest.strip_suffix(" }"))
                .expect("the line's frame");
            let (said_hardware, said_address) = values.split_once(" . ").expect("two values");
            let read = said_hardware
                .split(':')
                .map(|pair| u8::from_str_radix(pair, 16).expect("a byte"))
                .collect::<Vec<_>>();
            assert_eq!(read, hardware);
            assert!(said_hardware.bytes().all(|byte| !byte.is_ascii_uppercase()));
            assert_eq!(said_address.parse::<Ipv4Addr>().expect("an address"), address);
        }
    }
}
