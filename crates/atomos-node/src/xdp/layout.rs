// SPDX-License-Identifier: Apache-2.0

//! Every name and number the ingress program and its loader share: the
//! program's sources, which the build compiles in its facility (decision
//! 0086), where the object lies in the image, the program's name, and its
//! maps. `tests/object.rs` holds them to the object the compiler makes of
//! the sources.

use super::budgets::BUDGETS;

/// The program's sources, by the names the compiler is given them under:
/// what the build compiles, as they are in this crate's `data/xdp`.
pub const SOURCES: &[(&str, &[u8])] = &[
    ("atomos.h", include_bytes!("../../data/xdp/atomos.h")),
    ("ingress.c", include_bytes!("../../data/xdp/ingress.c")),
];

/// The source the object is compiled from.
pub const SOURCE: &str = "ingress.c";

/// Where the object lies on the machine: in the verified system, where
/// dm-verity holds every byte of it to the signed image (decision 0061).
pub const OBJECT: &str = "/usr/lib/atomos/xdp/ingress.o";

/// The object's SHA-256, in hexadecimal: what Debian's clang-19 makes of
/// [`SOURCES`] with [`COMPILER_ARGUMENTS`], pinned, so that the object an
/// image ships is the one its sources were reviewed as. The build refuses
/// an object of any other (atomos-modules' `ingress`), the claim
/// `ingress:attached` holds the image's to it, and `tests/object.rs` holds
/// a compile of the sources to it; a change to the sources or to the
/// compiler is a change to this, made by hand.
pub const OBJECT_SHA256: &str = "8873681560078e6abd1f6ce37ee6c74ec6290b5e7eeae27d60f4dde19c346728";

/// The program, by the name of its function: the name the kernel shows it
/// by, within the 15 bytes the kernel keeps of one.
pub const PROGRAM: &str = "atomos_ingress";

/// The compiler's arguments, beside the source and the object: BPF's
/// target, its third instruction set -- compare-and-swap, which the budgets
/// are kept by, is in it, and Linux 6.12 runs it -- optimised, with no
/// header of the machine that compiles it and every warning an error.
pub const COMPILER_ARGUMENTS: &[&str] = &[
    "-target",
    "bpf",
    "-mcpu=v3",
    "-O2",
    "-nostdinc",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-c",
];

/// A map of the program, as the kernel is asked to make it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map {
    /// Its name in the object.
    pub name: &'static str,
    /// Its kind, as `enum bpf_map_type` numbers it.
    pub kind: u32,
    /// The bytes of a key.
    pub key: u32,
    /// The bytes of a value.
    pub value: u32,
    /// How many entries it holds at most.
    pub entries: u32,
}

/// `BPF_MAP_TYPE_HASH`.
const HASH: u32 = 1;
/// `BPF_MAP_TYPE_ARRAY`.
const ARRAY: u32 = 2;
/// `BPF_MAP_TYPE_PERCPU_ARRAY`.
const PERCPU_ARRAY: u32 = 6;
/// `BPF_MAP_TYPE_LRU_HASH`: least recently used first out.
const LRU_HASH: u32 = 9;

/// What the loader sets each interface to: its index, and the bits of its
/// protections.
pub const INTERFACES: Map = Map {
    name: "interfaces",
    kind: HASH,
    key: 4,
    value: 4,
    entries: 256,
};

/// The machine's VLANs on a port the program is attached to, by the port's
/// index and the VLAN's number, each to its interface's index: whose
/// frames the program judges on the port, as that VLAN's.
pub const VLANS: Map = Map {
    name: "vlans",
    kind: HASH,
    key: 8,
    value: 4,
    entries: 256,
};

/// Each budget's emission interval and burst tolerance, in nanoseconds.
pub const LIMITS: Map = Map {
    name: "limits",
    kind: ARRAY,
    key: 4,
    value: 16,
    entries: BUDGETS,
};

/// The clients that hold a lease, by the port and the hardware address,
/// and the arrival time of each one's own budget: written by the loader
/// from Kea's lease file and never by the program, so that nothing a flood
/// sends makes or evicts one. As many as a /16 has addresses.
pub const CLIENTS: Map = Map {
    name: "clients",
    kind: HASH,
    key: 12,
    value: 8,
    entries: 65_536,
};

/// Each newcomer's arrival time, by the port and the hardware address: made
/// only for a message let through, so at most as fast as the newcomers'
/// budgets let them in, and least recently used first out.
pub const NEWCOMERS: Map = Map {
    name: "newcomers",
    kind: LRU_HASH,
    key: 12,
    value: 8,
    entries: 16_384,
};

/// Each broadcaster's arrival time, by the port and the hardware address:
/// made only for a frame let through, and within the budget of new records
/// per port.
pub const BROADCASTERS: Map = Map {
    name: "broadcasters",
    kind: LRU_HASH,
    key: 12,
    value: 8,
    entries: 65_536,
};

/// Each multicaster's, as [`BROADCASTERS`].
pub const MULTICASTERS: Map = Map {
    name: "multicasters",
    kind: LRU_HASH,
    key: 12,
    value: 8,
    entries: 65_536,
};

/// Each port's arrival time of each budget: a record of every budget for
/// each of at most 256 ports, which the loader takes away with the port --
/// never one evicted, which would reset its budget.
pub const PORTS: Map = Map {
    name: "ports",
    kind: HASH,
    key: 8,
    value: 8,
    entries: 256 * BUDGETS,
};

/// The machine's arrival time of each budget.
pub const TOTALS: Map = Map {
    name: "totals",
    kind: ARRAY,
    key: 4,
    value: 8,
    entries: BUDGETS,
};

/// The frames dropped, for each reason the program counts, on each
/// processor.
pub const DROPPED: Map = Map {
    name: "dropped",
    kind: PERCPU_ARRAY,
    key: 4,
    value: 8,
    entries: REASONS,
};

/// Every map of the program.
pub const MAPS: [Map; 10] = [
    INTERFACES,
    VLANS,
    LIMITS,
    CLIENTS,
    NEWCOMERS,
    BROADCASTERS,
    MULTICASTERS,
    PORTS,
    TOTALS,
    DROPPED,
];

/// The reasons the program counts a drop by: the three early ones, a
/// budget whose exchange was lost to other processors four times, a frame
/// of more VLAN tags than the program reads behind, an IPv4 header the
/// stack refuses, then one for each budget, at the budget's index after
/// them (`DROPPED_*` in `ingress.c`). Only their number is the loader's:
/// it sizes [`DROPPED`], which `tests/object.rs` holds to the object.
pub const REASONS: u32 = 6 + BUDGETS;

#[cfg(test)]
mod tests {
    use super::{DROPPED, MAPS, PROGRAM, REASONS, SOURCE, SOURCES};

    #[test]
    fn the_sources_are_the_program_and_its_header() {
        let names: Vec<&str> = SOURCES.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["atomos.h", "ingress.c"]);
        let (_, source) = SOURCES[1];
        let text = String::from_utf8_lossy(source);
        assert!(
            text.contains(&format!("int {PROGRAM}(")),
            "the program's function"
        );
        assert_eq!(SOURCE, names[1]);
    }

    #[test]
    fn the_program_name_fits_what_the_kernel_keeps_of_one() {
        assert!(PROGRAM.len() <= 15);
        assert_eq!(REASONS, 22);
        assert_eq!(DROPPED.entries, REASONS);
        let names: Vec<&str> = MAPS.iter().map(|map| map.name).collect();
        assert_eq!(
            names,
            [
                "interfaces",
                "vlans",
                "limits",
                "clients",
                "newcomers",
                "broadcasters",
                "multicasters",
                "ports",
                "totals",
                "dropped"
            ]
        );
    }
}
