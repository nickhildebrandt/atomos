// SPDX-License-Identifier: Apache-2.0

//! Whether C is compiled into a program, derived from what cargo resolves
//! (`cargo metadata`, the driver's one reading of it,
//! [`crate::deps::metadata`]): the stack protector is asked of a program
//! into which C is compiled (the brief's "where C is linked"; the
//! coordinator's ruling of 2026-12-27, option (d) of the review), since
//! the C compiler -- Debian's GCC, which turns `-fstack-protector-strong`
//! on by default -- emits it where Rust's stable compiler cannot.
//!
//! A crate compiles C through its build script, with the `cc` crate or
//! with `CMake` (`cmake`): a crate the program is built from (its normal
//! dependencies, closed over) with either as a build dependency cargo
//! resolved can compile C. Whether it does is its build script's choice,
//! made by the features cargo turned on: a `-sys` crate links the system's
//! library, which Debian's package builds with the protector, unless a
//! feature asks it to compile the library it bundles. [`KNOWN`] says, for
//! each such crate a shipped program is built from, the features under
//! which its build script compiles C, read from that script; a crate that
//! can compile C and is not known is taken to compile it -- so that C
//! arriving is a requirement asked, never one passed over -- and is named,
//! to be learnt. What no metadata says is left out, and said here: a build
//! script asked by an environment variable (`LIBZ_SYS_STATIC`,
//! `LZMA_API_STATIC`, `ZSTD_SYS_USE_PKG_CONFIG`) or falling back to its
//! bundled source where `pkg-config` finds no system library -- the build
//! machines carry each library's development package (`ci/tools.tsv`).

use std::collections::BTreeSet;

use crate::deps::metadata::{Edge, Metadata};

/// The build dependencies through which a build script compiles C.
pub const COMPILERS: &[&str] = &["cc", "cmake"];

/// A crate that can compile C, and when its build script does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Build {
    /// The crate.
    pub package: &'static str,
    /// Whether it compiles C where no feature says otherwise.
    pub by_default: bool,
    /// The features with any of which it compiles C.
    pub compiling: &'static [&'static str],
    /// The features with any of which it links the system's library
    /// instead, where it compiles C by default.
    pub linking: &'static [&'static str],
}

impl Build {
    /// Whether its build script compiles C with `features` on.
    #[must_use]
    pub fn compiles(&self, features: &[String]) -> bool {
        let on = |named: &[&str]| {
            features
                .iter()
                .any(|feature| named.contains(&feature.as_str()))
        };
        on(self.compiling) || (self.by_default && !on(self.linking))
    }
}

/// The crates that can compile C that a shipped program is built from,
/// each as its build script says (read from the versions the lock holds).
pub const KNOWN: &[Build] = &[
    // build.rs: pkg-config's `bzip2` unless `static`, which builds the
    // bundled source.
    Build {
        package: "bzip2-sys",
        by_default: false,
        compiling: &["static"],
        linking: &[],
    },
    // build.rs: pkg-config's `liblzma` unless `static` (or
    // LZMA_API_STATIC), which builds the bundled source.
    Build {
        package: "liblzma-sys",
        by_default: false,
        compiling: &["static"],
        linking: &[],
    },
    // build.rs: zlib-ng where either zlib-ng feature is on; the bundled
    // zlib where `static` is (or LIBZ_SYS_STATIC); pkg-config's `zlib`
    // otherwise.
    Build {
        package: "libz-sys",
        by_default: false,
        compiling: &[
            "static",
            "zlib-ng",
            "zlib-ng-no-cmake-experimental-community-maintained",
        ],
        linking: &[],
    },
    // build.rs: the logging shims, client and server, where `log` is on;
    // nothing otherwise.
    Build {
        package: "wayland-backend",
        by_default: false,
        compiling: &["log"],
        linking: &[],
    },
    // build.rs: the bundled zstd, unless `pkg-config` (and not
    // `vendored`) links the system's, or `rust-backend` replaces it.
    Build {
        package: "zstd-sys",
        by_default: true,
        compiling: &["vendored"],
        linking: &["pkg-config", "rust-backend"],
    },
];

/// A crate C is compiled from into a program, and why that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    /// The crate.
    pub package: String,
    /// Why it compiles C.
    pub why: String,
}

/// Whether `edge` is one the package's own code is built with: a normal
/// dependency, of any target.
fn normal(edge: &Edge) -> bool {
    edge.dep_kinds.is_empty()
        || edge
            .dep_kinds
            .iter()
            .any(|declared| declared.kind.is_none())
}

/// Each crate `metadata` resolves into the program of the workspace's
/// package named `program` -- that package and its normal dependencies,
/// closed over -- that compiles C, in the graph's order; none for a
/// package the graph does not hold as a member.
#[must_use]
pub fn compiled(metadata: &Metadata, program: &str) -> Vec<Compiled> {
    let Some(start) = metadata.workspace_members.iter().find(|id| {
        metadata
            .package(id)
            .is_some_and(|package| package.name == program)
    }) else {
        return Vec::new();
    };
    let node = |id: &str| metadata.resolve.nodes.iter().find(|node| node.id == id);
    let mut reached = BTreeSet::from([start.as_str()]);
    let mut open = vec![start.as_str()];
    while let Some(id) = open.pop() {
        for edge in node(id).iter().flat_map(|node| &node.deps) {
            if normal(edge) && reached.insert(edge.pkg.as_str()) {
                open.push(edge.pkg.as_str());
            }
        }
    }
    let mut out = Vec::new();
    for found in &metadata.resolve.nodes {
        if !reached.contains(found.id.as_str()) {
            continue;
        }
        let Some(package) = metadata.package(&found.id) else {
            continue;
        };
        let compiler = found.deps.iter().find_map(|edge| {
            let built = edge
                .dep_kinds
                .iter()
                .any(|declared| declared.kind.as_deref() == Some("build"));
            metadata
                .package(&edge.pkg)
                .map(|depended| depended.name.as_str())
                .filter(|name| built && COMPILERS.contains(name))
        });
        let Some(compiler) = compiler else {
            continue;
        };
        let why = match KNOWN.iter().find(|known| known.package == package.name) {
            Some(known) if known.compiles(&found.features) => format!(
                "its build script compiles C with the features cargo resolved ({})",
                if found.features.is_empty() {
                    "none".to_owned()
                } else {
                    found.features.join(", ")
                }
            ),
            Some(_) => continue,
            None => format!(
                "a build dependency on `{compiler}`, and no row of \
                 atomos_ci::hardening::native::KNOWN says when its build script compiles C"
            ),
        };
        out.push(Compiled {
            package: package.name.clone(),
            why,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Build, KNOWN, compiled};
    use crate::deps::metadata::read;

    /// A graph of the workspace's program `app` as cargo says it: `app`
    /// builds on `lib` and on each of `sys` (normal dependencies), tests
    /// with `dev` (a development one), and is built by `script` (a build
    /// one); each of `sys` and `script` builds with `cc`. `features` are
    /// what cargo turned on in each of `sys`.
    fn graph(sys: &[(&str, &[&str])]) -> crate::deps::metadata::Metadata {
        let package = |name: &str| {
            format!(
                r#"{{"id":"{name}","name":"{name}","version":"1","source":null,"manifest_path":"/{name}/Cargo.toml","dependencies":[],"targets":[],"features":{{}}}}"#
            )
        };
        let edge = |to: &str, kind: &str| {
            format!(r#"{{"pkg":"{to}","name":"{to}","dep_kinds":[{{"kind":{kind}}}]}}"#)
        };
        let mut packages = vec![
            package("app"),
            package("lib"),
            package("dev"),
            package("script"),
            package("cc"),
        ];
        let mut app = vec![
            edge("lib", "null"),
            edge("dev", "\"dev\""),
            edge("script", "\"build\""),
        ];
        let mut nodes = vec![
            r#"{"id":"lib","deps":[],"features":[]}"#.to_owned(),
            r#"{"id":"cc","deps":[],"features":[]}"#.to_owned(),
            format!(
                r#"{{"id":"dev","deps":[{}],"features":[]}}"#,
                edge("cc", "\"build\"")
            ),
            format!(
                r#"{{"id":"script","deps":[{}],"features":[]}}"#,
                edge("cc", "\"build\"")
            ),
        ];
        for (name, features) in sys {
            packages.push(package(name));
            app.push(edge(name, "null"));
            let features: Vec<String> = features
                .iter()
                .map(|feature| format!("\"{feature}\""))
                .collect();
            nodes.push(format!(
                r#"{{"id":"{name}","deps":[{}],"features":[{}]}}"#,
                edge("cc", "\"build\""),
                features.join(",")
            ));
        }
        nodes.push(format!(
            r#"{{"id":"app","deps":[{}],"features":[]}}"#,
            app.join(",")
        ));
        let document = format!(
            r#"{{"packages":[{}],"workspace_members":["app"],"resolve":{{"nodes":[{}]}}}}"#,
            packages.join(","),
            nodes.join(",")
        );
        read(document.as_bytes()).expect("cargo's form")
    }

    /// The crates `compiled` names of `app` in `graph`.
    fn named(graph: &crate::deps::metadata::Metadata) -> Vec<String> {
        compiled(graph, "app")
            .into_iter()
            .map(|compiled| compiled.package)
            .collect()
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning over a
    /// crate's place in the graph -- built in, built into the build script
    /// alone, a development dependency alone, the program not a member.
    /// Oracle: cargo's dependency kinds -- only a normal dependency's code
    /// is linked into the program.
    #[test]
    fn only_what_the_program_is_built_from_compiles_c_into_it() {
        // A development dependency and a build script that build with cc
        // compile nothing into the program; nor does a crate that does not.
        assert_eq!(named(&graph(&[])), [] as [&str; 0]);
        let unknown = graph(&[("native-sys", &[])]);
        let found = compiled(&unknown, "app");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].package, "native-sys");
        assert!(found[0].why.contains("no row of"), "{}", found[0].why);
        assert_eq!(compiled(&unknown, "elsewhere"), []);
        // A node of the resolution that names no package cargo listed is
        // no crate to judge (cargo lists every node's package).
        let mut unlisted = unknown;
        unlisted
            .packages
            .retain(|package| package.name != "native-sys");
        assert_eq!(compiled(&unlisted, "app"), []);
    }

    /// Verifies: REQ-CI-6094. Technique: decision table over each known
    /// crate and its features -- none, one that compiles, one that links
    /// the system's library, both. Oracle: each crate's build script, as
    /// [`KNOWN`] reads it (zstd-sys compiles its bundled source unless
    /// `pkg-config` without `vendored`; the others only when asked).
    #[test]
    fn a_known_crate_compiles_c_with_the_features_its_build_script_names() {
        let cases: &[(&str, &[&str], bool)] = &[
            ("wayland-backend", &[], false),
            ("wayland-backend", &["log"], true),
            ("libz-sys", &[], false),
            ("libz-sys", &["static"], true),
            ("libz-sys", &["zlib-ng"], true),
            ("bzip2-sys", &[], false),
            ("bzip2-sys", &["static"], true),
            ("liblzma-sys", &["bindgen"], false),
            ("liblzma-sys", &["static"], true),
            ("zstd-sys", &[], true),
            ("zstd-sys", &["pkg-config", "std"], false),
            ("zstd-sys", &["pkg-config", "vendored"], true),
            ("zstd-sys", &["rust-backend"], false),
        ];
        for (package, features, compiles) in cases {
            let found = named(&graph(&[(package, features)]));
            assert_eq!(
                found == [*package],
                *compiles,
                "{package} with {features:?}: {found:?}"
            );
        }
        // Each known crate is known once.
        let mut names: Vec<&str> = KNOWN.iter().map(|known| known.package).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), KNOWN.len());
        let always = Build {
            package: "always",
            by_default: true,
            compiling: &[],
            linking: &[],
        };
        assert!(always.compiles(&[]));
    }
}
