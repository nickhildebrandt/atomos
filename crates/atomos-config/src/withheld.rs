// SPDX-License-Identifier: Apache-2.0

//! What of a machine's journal stays on it wherever it is shipped: the
//! lines of the programs that manage its networks in another's words, on a
//! machine that learns its networks (REQ-OBSERVE-394, decision 0122 as
//! amended 2027-01-01, decision 0160). A program's text there says the name
//! of a joined WLAN, its access point's address, a lease's address, its
//! router and its name servers -- where the machine, and the person with
//! it, was. The one list of those programs is here, whichever subsystem
//! manages the machine's links; the build names their units and names in
//! the shipper's settings, and `atomos_node::selection` keeps their lines.

use crate::schema::Config;

/// A program that manages a machine's networks, by its unit: an entry of
/// [`NETWORK_PROGRAMS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkProgram {
    /// The unit it runs as, and every process it starts with it -- pppd
    /// under NetworkManager among them: what journald names an entry of it
    /// by (`_SYSTEMD_UNIT`).
    pub unit: &'static str,
    /// The name it says its lines under (`SYSLOG_IDENTIFIER`): what names a
    /// line it says as it ends, which arrives after its process is gone and
    /// so with no unit.
    pub identifier: &'static str,
    /// Who wrote the text of its lines.
    pub author: Author,
}

/// Who wrote the text of a program's journal lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    /// atomos, whose texts are its source's: a network's name, an address
    /// or a router is said in a field of its own, classed as a person's,
    /// never in the sentence (D-20261231-0708) -- the atomos Network
    /// Manager's, its texts mended so by foldtrainb4p3 (cut 8).
    Atomos,
    /// Another project, whose text says what it learnt where it likes: the
    /// name of a joined WLAN, its access point's address, a lease's
    /// address, its router and its name servers.
    Another,
}

/// The programs that manage a machine's networks, whichever subsystem owns
/// its links ([`Subsystem`](crate::machine::Subsystem)): the one list of
/// them, which the shipper's selection is told from ([`of`]).
/// NetworkManager until the switch (roadmap M21.27), the atomos Network
/// Manager after it, and `wpa_supplicant` under either, where the machine
/// has a radio.
pub const NETWORK_PROGRAMS: [NetworkProgram; 3] = [
    NetworkProgram {
        unit: crate::schema::networks::BACKEND_UNIT,
        identifier: "NetworkManager",
        author: Author::Another,
    },
    NetworkProgram {
        unit: crate::machine::NETWORK_MANAGER_UNIT,
        identifier: "atomos-network-manager",
        author: Author::Atomos,
    },
    NetworkProgram {
        unit: crate::schema::hardware::SUPPLICANT_UNIT,
        identifier: "wpa_supplicant",
        author: Author::Another,
    },
];

/// The programs whose every line stays on `config`'s machine, at every
/// level: on a machine that learns networks ([`Config::learns_networks`]),
/// those of [`NETWORK_PROGRAMS`] whose text atomos did not write, in the
/// list's order -- whichever of them the image carries, as a program the
/// image lacks writes nothing. None elsewhere: a machine whose networks the
/// project wrote or runs learns nothing a person's place could be read
/// from, and its programs' lines leave it as every system's do (decision
/// 0122). atomos's own lines go the way of every entry of atomos's, whose
/// person's fields are the selection's to keep.
#[must_use]
pub fn of(config: &Config) -> Vec<NetworkProgram> {
    if !config.learns_networks() {
        return Vec::new();
    }
    NETWORK_PROGRAMS
        .into_iter()
        .filter(|program| program.author == Author::Another)
        .collect()
}

/// Whether the kernel's lines below a warning, its martian lines and its
/// crash records (systemd-pstore's) stay on `config`'s machine: where it
/// learns networks ([`Config::learns_networks`]). The kernel's
/// wireless stack says the address of each access point it authenticates
/// with, associates with and leaves at `info`, in its own text, with no
/// field that tells such a line apart, and a driver may say one in words of
/// its own: by priority, not by the text, the coordinator ruled
/// (2027-01-01, on leasequiet's measurement). A warning or worse -- a
/// crash, a failing disk -- still leaves; but not a martian line, which
/// names a visited network's addresses, nor a crash record, which holds
/// the crashed boot's kernel log at every level: the shipper says that one
/// lies there.
#[must_use]
pub fn kernel(config: &Config) -> bool {
    config.learns_networks()
}

/// The words beginning each line of the firewall's in the kernel's log
/// that stays on `config`'s machine: every one
/// ([`crate::filtering::FIREWALL_SAID`]) where it learns networks
/// ([`Config::learns_networks`]), none elsewhere. Each such line says a
/// packet's addresses and the link-layer header of its frame, which on a
/// network the machine learnt are that network's -- as a martian line's
/// are -- at a warning, which the kernel's rule lets leave ([`kernel`]);
/// how many there were is counted all the same, in the firewall's named
/// counters (`forged.*`, `dropped.*`, `clear.*`; the coordinator's ruling
/// of 2027-01-01 on leasequiet's review, decision 4).
#[must_use]
pub fn firewall(config: &Config) -> Vec<&'static str> {
    if config.learns_networks() {
        crate::filtering::FIREWALL_SAID.to_vec()
    } else {
        Vec::new()
    }
}
