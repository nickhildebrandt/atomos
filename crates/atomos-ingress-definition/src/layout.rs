// SPDX-License-Identifier: Apache-2.0

//! Every name and number the ingress program and its loader share: the
//! program's sources, which the build compiles in its facility (decision
//! 0086), where the object lies in the image, the program's name, and its
//! maps -- and where the program, its maps and its links are pinned, which
//! the units that load and attach it and the service that writes its
//! clients share; and the compiler that makes the object, with the digest
//! of the object it makes ([`COMPILER`]). atomos-ingress's
//! `tests/object.rs` holds them to the object the compiler makes of the
//! sources.

use crate::budgets::BUDGETS;

/// The program's sources, by the names the compiler is given them under:
/// what the build compiles, as they are in this crate's `data/xdp`.
pub const SOURCES: &[(&str, &[u8])] = &[
    ("atomos.h", include_bytes!("../data/xdp/atomos.h")),
    ("ingress.c", include_bytes!("../data/xdp/ingress.c")),
];

/// The source the object is compiled from.
pub const SOURCE: &str = "ingress.c";

/// Where the object lies on the machine: in the verified system, where
/// dm-verity holds every byte of it to the signed image (decision 0061).
pub const OBJECT: &str = "/usr/lib/atomos/xdp/ingress.o";

/// The compiler the object is made by, and the object it makes of [`SOURCES`]
/// with [`COMPILER_ARGUMENTS`]: one record, read by the build's step, which
/// compiles with it (atomos-modules' `ingress`), by the oracle, which compiles
/// with it on the machine that runs the tests (atomos-ingress's
/// `tests/object.rs`), and by the claim `ingress:attached`, which holds the
/// image's object to its digest. A change of the compiler is a change of this
/// record -- its package, path and release, and the digest of the object the
/// new release makes, reviewed against the sources as the one before it was
/// (decision 0086) -- and of the two cells of `ci/oracles.tsv` that name the
/// program the oracle groups need, which the mechanism stage's shell runner
/// reads and atomos-ingress's `tests/object.rs` holds to [`Compiler::path`], in
/// the same commit. The host's package of the compiler is `ci/tools.tsv`'s,
/// which 04-basesdk replaces with the LLVM the build environment fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compiler<'a> {
    /// The package that gives the build's environment the compiler, and
    /// the name the build's recipe runs it by (atomos-modulekit's
    /// `XdpIngress`).
    pub package: &'a str,
    /// The compiler, by where the package lays it: on the recipe's path in
    /// the build's environment, and on a machine that runs the oracle.
    pub path: &'a str,
    /// Its release: the upstream version of its package's, and what its
    /// `--version` says after `clang version`.
    pub release: &'a str,
    /// The SHA-256 of the object it makes, in hexadecimal: what the
    /// sources were reviewed as. The build lays an object of no other.
    pub object_sha256: &'a str,
}

/// The compiler of the object: Debian's clang-19, which has BPF's target
/// built in, and the object it makes.
pub const COMPILER: Compiler<'static> = Compiler {
    package: "clang-19",
    path: "/usr/bin/clang-19",
    release: "19.1.7",
    object_sha256: "47a1deb394523a74ee260e994fc6fae6ed6220bb0cbe723cb34b0696d09ba225",
};

/// The program, by the name of its function: the name the kernel shows it
/// by, within the 15 bytes the kernel keeps of one.
pub const PROGRAM: &str = "atomos_ingress";

/// Where the program, its maps and its links are pinned: a BPF filesystem
/// of the ingress program's own, mounted for it alone -- its owner's, and
/// readable by its group, which the service that writes the clients is in
/// (`atomos-ingress clients`) -- and empty at every boot. What is pinned
/// outlives the process that pinned it, and nothing else does: a link
/// pinned here runs the program on its port until its pin is taken away.
pub const PINS: &str = "/run/atomos-ingress/bpf";

/// The mount unit systemd has for [`PINS`], the path escaped as systemd
/// escapes one: each `/` between its names a `-`, and a `-` within a name
/// `\x2d`. Its stop unmounts the file system, and every pin with it: the
/// program off every port.
pub const PINS_MOUNT: &str = "run-atomos\\x2dingress-bpf.mount";

/// The program's pin, under [`PINS`]. Each map is pinned beside it under
/// its name ([`MAPS`]).
pub const PINNED: &str = "program";

/// The directory under [`PINS`] each link is pinned in, by the index of
/// the port it runs on.
pub const LINKS: &str = "links";

/// The compiler's arguments, beside the source and the object: BPF's
/// target, its third instruction set -- compare-and-swap, which the budgets
/// are kept by, is in it, and Linux 6.12 runs it -- optimised, with no
/// header of the machine that compiles it and every warning an error; and
/// no stack slot of a spilled register shared with another's. The kernel's
/// verifier refuses a program that writes part of a slot holding a spilled
/// pointer unless its loader holds `CAP_PERFMON`, which would also lift the
/// verifier's mitigations of speculative execution for the program; LLVM
/// gives a slot freed by a pointer to a narrower value once the pointer is
/// no longer needed on that path -- the first boot of the split loader
/// refused the program so ("attempt to corrupt spilled pointer on stack").
/// A slot of its own each costs the program stack (232 bytes of 512).
pub const COMPILER_ARGUMENTS: &[&str] = &[
    "-target",
    "bpf",
    "-mcpu=v3",
    "-O2",
    "-nostdinc",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-mllvm",
    "-no-stack-slot-sharing",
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

/// The most networks the program protects on one machine: each has an
/// entry in [`INTERFACES`] and a record of every budget in [`PORTS`], which
/// are sized for this many -- tables a flood can neither grow nor evict
/// from. A machine whose networks would take more places in them -- a
/// port, or each card of a bond, with its VLAN -- is refused by `atomos
/// validate`, and by the build once a settings file's bonds are bound
/// (`atomos_config::ingress::room`, naming the places and this limit),
/// never left to the kernel's refusal of the entry past it at boot.
pub const NETWORKS: u32 = 256;

/// Each network the program protects, by where its frames arrive -- the
/// port's index and the VLAN's number, nought for a network that arrives
/// untagged -- to the bits of its protections and its number: written by
/// `atomos-ingress attach`, and by nothing else.
pub const INTERFACES: Map = Map {
    name: "interfaces",
    kind: HASH,
    key: 8,
    value: 8,
    entries: NETWORKS,
};

/// Each budget's emission interval and burst tolerance, in nanoseconds.
pub const LIMITS: Map = Map {
    name: "limits",
    kind: ARRAY,
    key: 4,
    value: 16,
    entries: BUDGETS,
};

/// The clients that hold a lease, by the network's number and the hardware
/// address, and the arrival time of each one's own budget: written by
/// `atomos-ingress clients` from Kea's lease file and never by the
/// program, so that nothing a flood sends makes or evicts one. As many as a
/// /16 has addresses.
pub const CLIENTS: Map = Map {
    name: "clients",
    kind: HASH,
    key: 12,
    value: 8,
    entries: 65_536,
};

/// Each newcomer's arrival time, by the network and the hardware address: made
/// only for a message let through, so at most as fast as the newcomers'
/// budgets let them in, and least recently used first out.
pub const NEWCOMERS: Map = Map {
    name: "newcomers",
    kind: LRU_HASH,
    key: 12,
    value: 8,
    entries: 16_384,
};

/// Each broadcaster's arrival time, by the network and the hardware
/// address: made only for a frame let through, and within the budget of new
/// records per network.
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

/// Each network's arrival time of each budget, by the network's number and
/// the budget's: a record of every budget for each of at most [`NETWORKS`]
/// networks, kept for as long as the program is loaded -- never one
/// evicted, which would reset its budget.
pub const PORTS: Map = Map {
    name: "ports",
    kind: HASH,
    key: 8,
    value: 8,
    entries: NETWORKS * BUDGETS,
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
pub const MAPS: [Map; 9] = [
    INTERFACES,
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
/// it sizes [`DROPPED`], which atomos-ingress's `tests/object.rs` holds to the object.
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
