// SPDX-License-Identifier: Apache-2.0

//! What each sanitizer's job runs: the crates whose tests, and whether the
//! fuzz targets, a decision table over three conditions of a crate
//! (decision 0259 §10, roadmap M0.135):
//!
//! | Rule | `unsafe` | a foreign library | a fuzz target | AddressSanitizer | ThreadSanitizer |
//! | --- | --- | --- | --- | --- | --- |
//! | 1 | yes | either | either | its tests | its tests |
//! | 2 | no | yes | either | its tests | -- |
//! | 3 | no | no | yes | its fuzz targets, over their corpora | -- |
//! | 4 | no | no | no | -- | -- |
//!
//! *`unsafe`*: the crate is a binding crate of CONTRIBUTING §3's table,
//! read from the one list that grants them and that the `unsafe` stage
//! reads too ([`atomos_conformance::exception_crates`], over
//! `atomos_conformance::bindings`, decision 0422); every other crate forbids
//! `unsafe` by construction. So every binding crate's test run is one of the
//! places this stage covers (decision 0422 §7.6): its Rust side
//! instrumented, its C side as its row of the table says. *A foreign
//! library*: among the crate's own dependencies -- normal or development
//! ones, which its tests link -- one that links a C library, or reaches
//! one through normal dependencies outside the workspace, at any depth
//! (`gtk4` over `gtk4-sys`, `zstd` over `zstd-safe` over `zstd-sys`). A
//! package links a C library where it is named `*-sys`, Cargo's convention
//! for a package that links a native library ("The `links` Manifest Key",
//! the Cargo Book), and has a build script, which is what links it:
//! `linux-raw-sys`, the system calls' numbers in Rust with no build
//! script, links nothing. The name and the
//! build script, not the `links` key, decide: of the graph on 2026-12-25
//! the key marks `prettyplease`, which links nothing, and misses the GTK
//! `-sys` packages, which link by pkg-config alone (measurement 0390). The
//! graph is the one that builds for the host's triple, as both targets do
//! ([`super::HOST`], `cargo metadata --filter-platform`): a dependency
//! another platform alone declares -- `tempfile`'s on `windows-sys` -- is
//! not in it. The fuzz targets are the fuzz workspace's, every one of them,
//! whatever crate they read (rule 3 is the third column's, and holds for
//! any crate): AddressSanitizer runs each over its corpus.
//!
//! ThreadSanitizer runs rule 1, and the tests of the crates that start
//! threads of their own, each named with its reason ([`CONCURRENT`]). Safe
//! Rust has no data race to find -- its types exclude one -- so that what it
//! can find is in `unsafe` code: atomos's, which only the exceptions hold,
//! and the adopted crates' and the standard library's that those threads
//! drive -- their channels, locks and atomics. Inside a foreign library it
//! sees no synchronisation of the library's own, which is compiled without
//! it: a race it reports there may be none, its blind spot, and the races
//! of the C libraries are Debian's to find. The fuzz targets run one
//! thread.

use std::collections::BTreeSet;

use crate::deps::metadata::{Edge, Metadata, Package};

/// The crates that start threads of their own, as their job, each with the
/// reason: ThreadSanitizer runs their tests beside the exceptions'
/// (decision 0259 §10's "concurrent modules"; the coordinator's ruling of
/// 2026-12-25). A crate whose threads its tests alone start is not one.
pub const CONCURRENT: [(&str, &str); 12] = [
    (
        "atomos-engine",
        "hashes the store, reads indexes and asks upstreams on scoped worker threads, and \
         watches a build's sandbox from a watchdog thread",
    ),
    (
        "atomos-https",
        "drains or resets each link of its pool on a scoped thread of its own as the pool ends",
    ),
    (
        "atomos-image",
        "compresses a SquashFS image's blocks and computes dm-verity's hash tree and parity on \
         a thread a core",
    ),
    (
        "atomos-keyring",
        "gives, keeps and watches keys on three threads that share its vault",
    ),
    (
        "atomos-oci",
        "its fetcher runs a worker thread a registry host, the hosts' lanes shared under a lock",
    ),
    (
        "atomos-picture-loader",
        "reads a picture's metadata beside decoding it, and resizes it in bands on scoped \
         threads",
    ),
    (
        "atomos-printd",
        "serves each connection on a thread of its own, and sends each printer's jobs from a \
         worker thread",
    ),
    (
        "atomos-realtime",
        "serves its grants on scoped threads that share its guard under a lock",
    ),
    (
        "atomos-scan",
        "fetches its five feeds at once on scoped threads",
    ),
    (
        "atomos-scand",
        "serves each connection and stops each scan job on a thread of its own",
    ),
    (
        "atomos-search",
        "walks the home directory and matches names on scoped threads",
    ),
    (
        "atomos-time",
        "answers NTP and agrees NTS keys on threads of their own, a key exchange a thread",
    ),
];

/// A sanitizer a job runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sanitizer {
    /// AddressSanitizer, through the toolchain's
    /// `x86_64-unknown-linux-gnuasan` target.
    Address,
    /// ThreadSanitizer, through `x86_64-unknown-linux-gnutsan`.
    Thread,
}

impl Sanitizer {
    /// Both, in the order their jobs are planned.
    pub const ALL: [Self; 2] = [Self::Address, Self::Thread];

    /// The job's name in the `sanitizers` stage, and the word the
    /// sanitizer is written with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Thread => "thread",
        }
    }

    /// The toolchain's target that builds with it: a standard library
    /// built with the sanitizer, distributed by rustup with the stable
    /// release, which needs no unstable flag (measurement 0182; Q-642) --
    /// one of those Cargo's configuration gives the target's settings, as
    /// its one reader names them.
    #[must_use]
    pub fn target(self) -> &'static str {
        match self {
            Self::Address => atomos_cargo::configuration::ADDRESS_SANITIZER,
            Self::Thread => atomos_cargo::configuration::THREAD_SANITIZER,
        }
    }

    /// The sanitizer's runtime's options' variable.
    #[must_use]
    pub fn options(self) -> &'static str {
        match self {
            Self::Address => "ASAN_OPTIONS",
            Self::Thread => "TSAN_OPTIONS",
        }
    }

    /// Whether `crate_` is in its job by the table's rules, and under
    /// ThreadSanitizer by [`CONCURRENT`].
    #[must_use]
    pub fn tests(self, crate_: &Crate) -> bool {
        match self {
            Self::Address => crate_.unsafe_code || !crate_.bindings.is_empty(),
            Self::Thread => {
                crate_.unsafe_code || CONCURRENT.iter().any(|(name, _)| *name == crate_.name)
            }
        }
    }

    /// Whether its job runs the fuzz targets over their corpora.
    #[must_use]
    pub fn fuzzes(self) -> bool {
        self == Self::Address
    }
}

/// A crate of the workspace, as the table reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crate {
    /// Its name.
    pub name: String,
    /// Whether it holds a granted exception of §3.
    pub unsafe_code: bool,
    /// Its own dependencies that link a C library or reach one, by their
    /// names, in order.
    pub bindings: Vec<String>,
}

/// Whether the package named `name` is a binding of a C library by its
/// name: Cargo's `*-sys` convention.
#[must_use]
pub fn is_system_binding(name: &str) -> bool {
    name.strip_suffix("-sys")
        .is_some_and(|stem| !stem.is_empty())
}

/// Whether `package` links a C library: named `*-sys`, with a build
/// script, which is what links it.
fn links_a_c_library(package: &Package) -> bool {
    is_system_binding(&package.name)
        && package
            .targets
            .iter()
            .any(|target| target.kind.iter().any(|kind| kind == "custom-build"))
}

/// Whether `edge` is a normal dependency, linked into what depends: not a
/// development or a build script's one alone -- and, where Cargo said no
/// section, as though it were.
fn is_normal(edge: &Edge) -> bool {
    edge.dep_kinds.is_empty()
        || edge
            .dep_kinds
            .iter()
            .any(|declared| declared.kind.is_none())
}

/// Whether a member's tests link what `edge` joins it to: a normal or a
/// development dependency, not a build script's alone.
fn is_tested_with(edge: &Edge) -> bool {
    is_normal(edge)
        || edge
            .dep_kinds
            .iter()
            .any(|declared| declared.kind.as_deref() == Some("dev"))
}

/// Every member of `metadata`'s workspace, as the table reads it, in the
/// order of their names: `exceptions` the crates that hold a granted
/// exception.
#[must_use]
pub fn crates(metadata: &Metadata, exceptions: &[&str]) -> Vec<Crate> {
    let node = |id: &str| metadata.resolve.nodes.iter().find(|node| node.id == id);
    let name_of = |id: &str| metadata.package(id).map(|package| package.name.as_str());
    // The bindings: every package outside the workspace that links a C
    // library, and every one outside it that reaches one by normal edges,
    // added a step at a time until a step adds none.
    let mut bindings: BTreeSet<&str> = metadata
        .packages
        .iter()
        .filter(|package| !metadata.is_member(&package.id) && links_a_c_library(package))
        .map(|package| package.id.as_str())
        .collect();
    loop {
        let reaching: Vec<&str> = metadata
            .resolve
            .nodes
            .iter()
            .filter(|node| !bindings.contains(node.id.as_str()) && !metadata.is_member(&node.id))
            .filter(|node| {
                node.deps
                    .iter()
                    .any(|edge| is_normal(edge) && bindings.contains(edge.pkg.as_str()))
            })
            .map(|node| node.id.as_str())
            .collect();
        if reaching.is_empty() {
            break;
        }
        bindings.extend(reaching);
    }
    let mut crates: Vec<Crate> = metadata
        .workspace_members
        .iter()
        .filter_map(|member| {
            let name = name_of(member)?;
            let mut own: Vec<String> = node(member).map_or_else(Vec::new, |node| {
                node.deps
                    .iter()
                    .filter(|edge| is_tested_with(edge) && bindings.contains(edge.pkg.as_str()))
                    .filter_map(|edge| name_of(&edge.pkg).map(str::to_owned))
                    .collect()
            });
            own.sort();
            own.dedup();
            Some(Crate {
                name: name.to_owned(),
                unsafe_code: exceptions.contains(&name),
                bindings: own,
            })
        })
        .collect();
    crates.sort_by(|one, other| one.name.cmp(&other.name));
    crates
}

/// The crates whose tests `sanitizer`'s job runs, by their names, in
/// order.
#[must_use]
pub fn tested(sanitizer: Sanitizer, crates: &[Crate]) -> Vec<String> {
    crates
        .iter()
        .filter(|crate_| sanitizer.tests(crate_))
        .map(|crate_| crate_.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{CONCURRENT, Crate, Sanitizer, crates, is_system_binding, tested};
    use crate::deps::metadata::read;

    /// A crate of the table: `unsafe` or not, with the bindings named.
    fn crate_(unsafe_code: bool, bindings: &[&str]) -> Crate {
        Crate {
            name: "atomos-a".to_owned(),
            unsafe_code,
            bindings: bindings.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-CI-436. Technique: decision table, every rule of it --
    /// each combination of `unsafe`, a foreign library and a fuzz target.
    /// Oracle: decision 0259 §10's scope, as the module's table states it:
    /// AddressSanitizer over every crate with `unsafe` or a foreign
    /// library, ThreadSanitizer over `unsafe` alone for a crate the list of
    /// threads does not name, the fuzz targets under AddressSanitizer
    /// alone; each sanitizer's target and options' variable as the
    /// toolchain and the runtime name them.
    #[test]
    fn each_rule_of_the_table_selects_as_decision_0259_scopes_it() {
        // (unsafe, foreign, fuzz) -> AddressSanitizer's (tests, fuzz
        // target), ThreadSanitizer's (tests, fuzz target)
        let table = [
            ((true, true, true), ((true, true), (true, false))),
            ((true, true, false), ((true, false), (true, false))),
            ((true, false, true), ((true, true), (true, false))),
            ((true, false, false), ((true, false), (true, false))),
            ((false, true, true), ((true, true), (false, false))),
            ((false, true, false), ((true, false), (false, false))),
            ((false, false, true), ((false, true), (false, false))),
            ((false, false, false), ((false, false), (false, false))),
        ];
        for ((unsafe_code, foreign, fuzz), (address, thread)) in table {
            let bindings: &[&str] = if foreign { &["gtk4"] } else { &[] };
            let crate_ = crate_(unsafe_code, bindings);
            let runs =
                |sanitizer: Sanitizer| (sanitizer.tests(&crate_), fuzz && sanitizer.fuzzes());
            assert_eq!(
                (runs(Sanitizer::Address), runs(Sanitizer::Thread)),
                (address, thread),
                "{unsafe_code} {foreign} {fuzz}"
            );
        }
        assert_eq!(Sanitizer::Address.target(), "x86_64-unknown-linux-gnuasan");
        assert_eq!(Sanitizer::Thread.target(), "x86_64-unknown-linux-gnutsan");
        assert_eq!(
            Sanitizer::ALL.map(|sanitizer| (sanitizer.word(), sanitizer.options())),
            [("address", "ASAN_OPTIONS"), ("thread", "TSAN_OPTIONS")]
        );
    }

    /// The fuzz workspace's build script names AddressSanitizer's target as
    /// this job builds for it: by that name alone the harness knows the build
    /// whose frames need its larger stack (`atomos_fuzz::STACK_BYTES`), and a
    /// name that drifted from the job's would put every input of that build
    /// back on 512 KiB, where the template engine's inputs at its bounds
    /// overflow (measurement 0546).
    ///
    /// Verifies: REQ-CI-609. Technique: partition. Oracle: specification. Escape: ESC-19.
    #[test]
    fn the_fuzz_build_script_names_address_sanitizer_s_target_as_the_job_builds_it() {
        let script = include_str!("../../../../fuzz/build.rs");
        let named = format!(
            "const ADDRESS_SANITIZER: &str = \"{}\";",
            Sanitizer::Address.target()
        );
        assert_eq!(
            script.lines().filter(|line| *line == named).count(),
            1,
            "fuzz/build.rs names no {named}"
        );
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of the
    /// crates under ThreadSanitizer -- one the named list holds, of no
    /// exception and no binding, and one it does not -- and inspection of
    /// the list against the workspace's crates. Oracle: the coordinator's
    /// ruling of 2026-12-25: the crates that start threads, each named with
    /// its reason, run under ThreadSanitizer too; each is a member of the
    /// workspace, named once, in order.
    #[test]
    fn thread_s_job_runs_the_named_crates_that_start_threads() {
        let listed = Crate {
            name: "atomos-time".to_owned(),
            ..crate_(false, &[])
        };
        let unlisted = crate_(false, &[]);
        assert_eq!(
            tested(Sanitizer::Thread, &[listed.clone(), unlisted.clone()]),
            ["atomos-time"]
        );
        assert_eq!(
            tested(Sanitizer::Address, &[listed, unlisted]),
            Vec::<String>::new()
        );
        let crates = atomos_testkit::workspace::crate_directories(std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates"
        )))
        .expect("the crates listed");
        for (name, reason) in CONCURRENT {
            assert!(
                crates.iter().any(|directory| directory.ends_with(name)),
                "{name} is no member of the workspace"
            );
            assert!(!reason.is_empty(), "{name} has no reason");
        }
        assert!(
            CONCURRENT.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "the list is in order, each crate once"
        );
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of the
    /// packages' names. Oracle: Cargo's `-sys` convention.
    #[test]
    fn a_system_binding_is_a_package_named_sys() {
        assert!(is_system_binding("gtk4-sys"));
        assert!(is_system_binding("libz-sys"));
        assert!(!is_system_binding("-sys"));
        assert!(!is_system_binding("gtk4"));
        assert!(!is_system_binding("sysinfo"));
    }

    /// Verifies: REQ-CI-791. Technique: a review of the table of binding
    /// crates, row by row, on a graph that holds each crate and one more.
    /// Oracle: decision 0422 §7.6 and the brief's addendum of 2026-12-28
    /// (qualityconcept §11.2) -- a binding crate's test run is one of the
    /// places the stage covers: every crate of the table, read through the
    /// one list (`atomos_conformance::exception_crates`), is in both jobs,
    /// whatever it depends on, and a crate outside it is not.
    #[test]
    fn every_binding_crate_s_tests_run_under_both_sanitizers() {
        let rows = atomos_conformance::bindings::CRATES;
        let names: Vec<&str> = rows
            .iter()
            .map(atomos_conformance::bindings::BindingCrate::name)
            .collect();
        let package = |name: &str| {
            format!(
                r#"{{"id": "{name} 0.1.0", "name": "{name}", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/{name}/Cargo.toml"}}"#
            )
        };
        let node = |name: &str| format!(r#"{{"id": "{name} 0.1.0", "deps": []}}"#);
        let every: Vec<&str> = names.iter().copied().chain(["atomos-plain"]).collect();
        let graph = format!(
            r#"{{"packages": [{}], "workspace_members": [{}], "resolve": {{"nodes": [{}]}}}}"#,
            every
                .iter()
                .map(|name| package(name))
                .collect::<Vec<_>>()
                .join(", "),
            every
                .iter()
                .map(|name| format!(r#""{name} 0.1.0""#))
                .collect::<Vec<_>>()
                .join(", "),
            every
                .iter()
                .map(|name| node(name))
                .collect::<Vec<_>>()
                .join(", "),
        );
        let metadata = read(graph.as_bytes()).expect("Cargo's form");
        let crates = crates(&metadata, &atomos_conformance::exception_crates());
        let mut expected: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        expected.sort();
        assert_eq!(tested(Sanitizer::Address, &crates), expected);
        assert_eq!(tested(Sanitizer::Thread, &crates), expected);
        assert!(!tested(Sanitizer::Address, &crates).contains(&"atomos-plain".to_owned()));
    }

    /// Verifies: REQ-CI-436. Technique: equivalence partitioning of a
    /// member's edges -- to a `*-sys` package with a build script, to its
    /// wrapper, to a wrapper of a wrapper of one (two hops), to a wrapper
    /// of a `-sys` package with no build script, to one whose `-sys`
    /// package is absent from the platform's graph, to one whose build
    /// script alone reaches one, to a pure Rust package, to a wrapper by a
    /// development edge of its own, to a wrapper by a build edge of the
    /// member's, to a member that is named `-sys` -- and of the members --
    /// an exception's, one with a binding, one with none, one the named
    /// list of threads holds. Oracle: the module's definition of a foreign
    /// library, on a graph of Cargo's own form.
    #[test]
    fn the_members_are_read_from_cargo_s_graph() {
        let graph = r#"{
          "packages": [
            {"id": "a 0.1.0", "name": "atomos-a", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/atomos-a/Cargo.toml"},
            {"id": "b 0.1.0", "name": "atomos-b", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/atomos-b/Cargo.toml"},
            {"id": "c 0.1.0", "name": "atomos-syscall", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/atomos-syscall/Cargo.toml"},
            {"id": "d 0.1.0", "name": "atomos-d", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/atomos-d/Cargo.toml"},
            {"id": "e 0.1.0", "name": "atomos-e", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/atomos-e/Cargo.toml"},
            {"id": "t 0.1.0", "name": "atomos-time", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/atomos-time/Cargo.toml"},
            {"id": "s 0.1.0", "name": "own-sys", "version": "0.1.0", "source": null, "manifest_path": "/r/crates/own-sys/Cargo.toml",
             "targets": [{"name": "build-script-build", "kind": ["custom-build"], "src_path": "/r/crates/own-sys/build.rs"}]},
            {"id": "gtk4 1", "name": "gtk4", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "gtk4-sys 1", "name": "gtk4-sys", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml",
             "targets": [{"name": "gtk4_sys", "kind": ["lib"], "src_path": "/x/src/lib.rs"},
                         {"name": "build-script-build", "kind": ["custom-build"], "src_path": "/x/build.rs"}]},
            {"id": "zstd 1", "name": "zstd", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "zstd-safe 1", "name": "zstd-safe", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "zstd-sys 1", "name": "zstd-sys", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml",
             "targets": [{"name": "build-script-build", "kind": ["custom-build"], "src_path": "/x/build.rs"}]},
            {"id": "rustix 1", "name": "rustix", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "linux-raw-sys 1", "name": "linux-raw-sys", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml",
             "targets": [{"name": "linux_raw_sys", "kind": ["lib"], "src_path": "/x/src/lib.rs"}]},
            {"id": "tempfile 3", "name": "tempfile", "version": "3", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "bindgen 1", "name": "bindgen", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "clang-sys 1", "name": "clang-sys", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml",
             "targets": [{"name": "build-script-build", "kind": ["custom-build"], "src_path": "/x/build.rs"}]},
            {"id": "generated 1", "name": "generated", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "serde 1", "name": "serde", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"},
            {"id": "tool 1", "name": "tool", "version": "1", "source": "registry", "manifest_path": "/x/Cargo.toml"}
          ],
          "workspace_members": ["a 0.1.0", "b 0.1.0", "c 0.1.0", "d 0.1.0", "e 0.1.0", "t 0.1.0", "s 0.1.0"],
          "resolve": {"nodes": [
            {"id": "a 0.1.0", "deps": [
              {"pkg": "gtk4 1", "name": "gtk4", "dep_kinds": [{"kind": null}]},
              {"pkg": "zstd-sys 1", "name": "zstd_sys", "dep_kinds": [{"kind": "dev"}]},
              {"pkg": "serde 1", "name": "serde", "dep_kinds": [{"kind": null}]}
            ]},
            {"id": "b 0.1.0", "deps": [
              {"pkg": "serde 1", "name": "serde", "dep_kinds": [{"kind": null}]},
              {"pkg": "tool 1", "name": "tool", "dep_kinds": [{"kind": null}]},
              {"pkg": "s 0.1.0", "name": "own_sys", "dep_kinds": [{"kind": null}]},
              {"pkg": "rustix 1", "name": "rustix", "dep_kinds": [{"kind": null}]},
              {"pkg": "tempfile 3", "name": "tempfile", "dep_kinds": [{"kind": "dev"}]},
              {"pkg": "generated 1", "name": "generated", "dep_kinds": [{"kind": null}]}
            ]},
            {"id": "c 0.1.0", "deps": []},
            {"id": "d 0.1.0", "deps": [
              {"pkg": "a 0.1.0", "name": "atomos_a", "dep_kinds": [{"kind": null}]},
              {"pkg": "gtk4 1", "name": "gtk4", "dep_kinds": [{"kind": "build"}]}
            ]},
            {"id": "e 0.1.0", "deps": [{"pkg": "zstd 1", "name": "zstd", "dep_kinds": [{"kind": null}]}]},
            {"id": "t 0.1.0", "deps": []},
            {"id": "s 0.1.0", "deps": []},
            {"id": "gtk4 1", "deps": [{"pkg": "gtk4-sys 1", "name": "gtk4_sys", "dep_kinds": [{"kind": null}]}]},
            {"id": "gtk4-sys 1", "deps": []},
            {"id": "zstd 1", "deps": [{"pkg": "zstd-safe 1", "name": "zstd_safe", "dep_kinds": [{"kind": null}]}]},
            {"id": "zstd-safe 1", "deps": [{"pkg": "zstd-sys 1", "name": "zstd_sys", "dep_kinds": []}]},
            {"id": "zstd-sys 1", "deps": []},
            {"id": "rustix 1", "deps": [{"pkg": "linux-raw-sys 1", "name": "linux_raw_sys", "dep_kinds": [{"kind": null}]}]},
            {"id": "linux-raw-sys 1", "deps": []},
            {"id": "tempfile 3", "deps": [{"pkg": "windows-sys 1", "name": "windows_sys", "dep_kinds": [{"kind": null}]}]},
            {"id": "bindgen 1", "deps": [{"pkg": "clang-sys 1", "name": "clang_sys", "dep_kinds": [{"kind": null}]}]},
            {"id": "clang-sys 1", "deps": []},
            {"id": "generated 1", "deps": [{"pkg": "bindgen 1", "name": "bindgen", "dep_kinds": [{"kind": "build"}]}]},
            {"id": "serde 1", "deps": []},
            {"id": "tool 1", "deps": [{"pkg": "zstd-sys 1", "name": "zstd_sys", "dep_kinds": [{"kind": "dev"}]}]}
          ]}
        }"#;
        let metadata = read(graph.as_bytes()).expect("Cargo's form");
        let crates = crates(&metadata, &["atomos-syscall"]);
        let names: Vec<(&str, bool, Vec<&str>)> = crates
            .iter()
            .map(|crate_| {
                (
                    crate_.name.as_str(),
                    crate_.unsafe_code,
                    crate_.bindings.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("atomos-a", false, vec!["gtk4", "zstd-sys"]),
                ("atomos-b", false, vec![]),
                ("atomos-d", false, vec![]),
                ("atomos-e", false, vec!["zstd"]),
                ("atomos-syscall", true, vec![]),
                ("atomos-time", false, vec![]),
                ("own-sys", false, vec![]),
            ]
        );
        assert_eq!(
            tested(Sanitizer::Address, &crates),
            ["atomos-a", "atomos-e", "atomos-syscall"]
        );
        assert_eq!(
            tested(Sanitizer::Thread, &crates),
            ["atomos-syscall", "atomos-time"]
        );
    }

    /// Verifies: REQ-CI-6198. Technique: inspection of the
    /// workspace's own Cargo configuration against every sanitizer a job
    /// runs. Oracle: CONTRIBUTING §2 -- each sanitizer's target is given
    /// the target's own settings, the very same, by the one reader of the
    /// file (a target the jobs build for that the file gives nothing would
    /// build for the oldest x86-64, which `atomos-hardware` refuses), and
    /// the TPM's libraries in place of the build script that cannot build
    /// for it.
    #[test]
    fn the_workspace_gives_each_sanitizer_s_target_the_target_s_settings() {
        use atomos_cargo::configuration::{ADDRESS_SANITIZER, Processor, THREAD_SANITIZER, read};
        let settings = read(
            include_str!("../../../../.cargo/config.toml"),
            Processor::Any,
        )
        .expect("the workspace's configuration reads");
        let targets = [ADDRESS_SANITIZER, THREAD_SANITIZER];
        assert_eq!(Sanitizer::ALL.map(Sanitizer::target), targets);
        assert_eq!(settings.sanitizers, targets);
        let overridden: Vec<&str> = settings.tss2.iter().map(|(target, _)| *target).collect();
        assert_eq!(overridden, targets);
    }
}
