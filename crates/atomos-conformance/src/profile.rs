// SPDX-License-Identifier: Apache-2.0

//! §2, the test programs' debug information: every test program keeps the
//! line tables of every crate it links -- the workspace's manifest and the
//! fuzz targets' build with `[profile.dev] debug = "line-tables-only"`,
//! said there once -- and the linker compresses its debug sections with
//! zlib -- `.cargo/config.toml` gives rustc
//! `-C link-arg=-Wl,--compress-debug-sections=zlib` -- so that a backtrace
//! names the file and line of every frame, a dependency's included, and
//! the copies of those tables in each of the test programs take a quarter
//! of the room (measurements 0035 and 0495).
//!
//! The debug information is said in one place and held in one other: no
//! other table of the profiles a test program is built by --
//! `[profile.test]`, a package's table under either, `[profile.dev]`
//! itself beside its `debug` -- says `debug`, `strip` or
//! `split-debuginfo`, each of which would take a crate's lines out of a
//! backtrace or the program's sections out of the compression, unseen by
//! the one setting; and what runs while the workspace is built -- the build
//! scripts, the procedural macros and what they link,
//! `[profile.dev.build-override]` -- says the debug profile's `debug`
//! again, and nothing else of it, so that a crate a test program links and
//! a procedural macro links too is built once, not once with its lines and
//! once without (measurement 0598). Each file read by its one reader: a
//! manifest as TOML, Cargo's configuration by `atomos-cargo`'s
//! `configuration`, which holds it to the keys the repository uses. The
//! release profiles are not this rule's: a shipped program carries no
//! debug sections at all.

use atomos_cargo::configuration::{COMPRESSED_DEBUG_SECTIONS, Processor, read};

use crate::manifests::{ROOT, finding, headers, toml_of};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-PROFILE-1";

/// Cargo's configuration.
const CONFIGURATION: &str = ".cargo/config.toml";

/// The fuzz targets' manifest: a workspace of its own, whose `replay`
/// build is a test program like the workspace's.
const FUZZ: &str = "fuzz/Cargo.toml";

/// The debug profile's table, as its header is written.
const DEV: &str = "profile.dev";

/// The table of what runs while the workspace is built, under the debug
/// profile, as its header is written.
const BUILD_OVERRIDE: &str = "profile.dev.build-override";

/// The level of debug information every crate is built with.
const LINES: &str = "line-tables-only";

/// The profiles a test program is built by: `cargo test` takes `test`,
/// which inherits `dev`.
const PROFILES: [&str; 2] = ["dev", "test"];

/// The keys that say what of the debug information a program keeps, and
/// where.
const DEBUG_KEYS: [&str; 3] = ["debug", "strip", "split-debuginfo"];

/// The table of the target's settings in Cargo's configuration, as its
/// header is written.
const TARGET: &str = "target.x86_64-unknown-linux-gnu";

/// A workspace's manifest as the repository's cases give it, where the case
/// is about another table: the debug profile's lines, held by what runs
/// while it is built.
const HELD: &str = "[profile.dev]\ndebug = \"line-tables-only\"\n\n[profile.dev.build-override]\ndebug = \"line-tables-only\"\n";

/// Cargo's configuration as the repository's cases give it: the processor,
/// and the debug sections compressed.
const COMPRESSED: &str = "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
                          \"target-cpu=x86-64-v3\", \"-C\", \
                          \"link-arg=-Wl,--compress-debug-sections=zlib\"]\n";

/// The line of `header` in `text`, or 0 where it has none.
fn line_of(text: &str, header: &str) -> usize {
    headers(text)
        .into_iter()
        .find(|(written, _)| written == header)
        .map_or(0, |(_, line)| line)
}

/// A package's table's header under `profile`, its name quoted where it is
/// no bare key of TOML's.
fn package_header(profile: &str, name: &str) -> String {
    let bare = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if bare {
        format!("profile.{profile}.package.{name}")
    } else {
        format!("profile.{profile}.package.\"{name}\"")
    }
}

/// The profiles of the manifest at `path`, held to the one setting, into
/// `found`.
fn manifest(tree: &Tree, path: &str, found: &mut Vec<Finding>) {
    let profiles = match toml_of(tree, path, ID) {
        Ok(manifest) => manifest.get("profile").cloned(),
        Err(unread) => {
            found.push(unread);
            return;
        }
    };
    let text = String::from_utf8_lossy(tree.file(path).unwrap_or_default());
    let table = |profile: &str| profiles.as_ref().and_then(|profiles| profiles.get(profile));
    let own = table("dev").and_then(|dev| dev.get("debug"));
    if own.and_then(toml::Value::as_str) != Some(LINES) {
        let said = own.map_or_else(|| "no debug".to_owned(), |own| format!("debug = {own}"));
        found.push(finding(
            path,
            line_of(&text, DEV),
            ID,
            format!(
                "[{DEV}] says {said}, where every test program keeps the line tables of every \
                 crate it links, so that a backtrace names the file and line of each frame, and \
                 no more: debug = \"{LINES}\" (measurement 0035)"
            ),
        ));
    }
    let building = table("dev").and_then(|dev| dev.get("build-override"));
    let held = building.and_then(|table| table.get("debug"));
    if held.and_then(toml::Value::as_str) != Some(LINES) {
        let said = held.map_or_else(|| "no debug".to_owned(), |held| format!("debug = {held}"));
        let line = match line_of(&text, BUILD_OVERRIDE) {
            0 => line_of(&text, DEV),
            line => line,
        };
        found.push(finding(
            path,
            line,
            ID,
            format!(
                "[{BUILD_OVERRIDE}] says {said}, where what runs while the workspace is built \
                 keeps the lines [{DEV}] keeps, debug = \"{LINES}\", so that a crate a test \
                 program and a procedural macro both link is built once (measurement 0598)"
            ),
        ));
    }
    let mut elsewhere: Vec<(String, &str, &toml::Value)> = Vec::new();
    for profile in PROFILES {
        let Some(settings) = table(profile) else {
            continue;
        };
        for key in DEBUG_KEYS {
            if let Some(value) = settings.get(key)
                && !(profile == "dev" && key == "debug")
            {
                elsewhere.push((format!("profile.{profile}"), key, value));
            }
            if let Some(value) = settings
                .get("build-override")
                .and_then(|building| building.get(key))
                && !(profile == "dev" && key == "debug")
            {
                elsewhere.push((format!("profile.{profile}.build-override"), key, value));
            }
        }
        let packages = settings.get("package").and_then(toml::Value::as_table);
        for (name, package) in packages.into_iter().flatten() {
            for key in DEBUG_KEYS {
                if let Some(value) = package.get(key) {
                    elsewhere.push((package_header(profile, name), key, value));
                }
            }
        }
    }
    for (header, key, value) in elsewhere {
        found.push(finding(
            path,
            line_of(&text, &header),
            ID,
            format!(
                "[{header}] says {key} = {value}, where what of the debug information every test \
                 program keeps is said once, by [{DEV}]'s debug, so that every crate it links \
                 keeps its line tables, compressed (measurement 0495)"
            ),
        ));
    }
}

/// The debug profile of both manifests -- the fuzz targets' where the tree
/// holds them -- and the compression of Cargo's configuration, each held to
/// its one setting.
fn profile(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    manifest(tree, ROOT, &mut found);
    if tree.file(FUZZ).is_some() {
        manifest(tree, FUZZ, &mut found);
    }
    let compressed = tree
        .file(CONFIGURATION)
        .ok_or_else(|| format!("{CONFIGURATION} is not there"))
        .and_then(|bytes| {
            std::str::from_utf8(bytes).map_err(|_| format!("{CONFIGURATION} is no UTF-8"))
        })
        .and_then(|text| {
            read(text, Processor::Any)
                .map(|settings| (text, settings))
                .map_err(|refused| atomos_error::said(&refused))
        });
    match compressed {
        Ok((_, settings))
            if settings
                .rustflags
                .windows(2)
                .any(|pair| pair[0] == "-C" && pair[1] == COMPRESSED_DEBUG_SECTIONS) => {}
        Ok((text, _)) => found.push(finding(
            CONFIGURATION,
            line_of(text, TARGET),
            ID,
            format!(
                "[{TARGET}] rustflags give the linker no -C {COMPRESSED_DEBUG_SECTIONS}, so every \
                 test program carries its line tables uncompressed, four times their room, and \
                 the test build twice its disk (measurement 0495)"
            ),
        )),
        Err(why) => found.push(finding(
            CONFIGURATION,
            0,
            ID,
            format!("whether the linker compresses the debug sections is not read: {why}"),
        )),
    }
    found
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}2",
    holds: "every test program, the fuzz targets' among them, keeps the line tables of every \
            crate it links, said once in the debug profile and held once by what runs while it is \
            built, its debug sections compressed with zlib by the linker",
    // Positive (decision 0279): the two settings hold their two values,
    // each read by its one reader, and are the one place the debug
    // information is said.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, FUZZ, CONFIGURATION],
    reads: Reads::Text,
    check: profile,
    breakers: &[
        Case {
            name: "no debug profile, and no compression",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n"),
                (
                    CONFIGURATION,
                    "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "full debug information for every crate",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[profile.dev]\ndebug = true\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "a manifest that is no TOML, and no configuration",
            files: &[(ROOT, "[profile.dev\ndebug = \"line-tables-only\"\n")],
            links: &[],
        },
        Case {
            name: "a configuration its reader refuses",
            files: &[
                (ROOT, HELD),
                (
                    CONFIGURATION,
                    "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
                     \"link-arg=-Wl,--compress-debug-sections=zstd\"]\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the test profile's own debug information",
            files: &[
                (
                    ROOT,
                    "[profile.dev]\ndebug = \"line-tables-only\"\n\n[profile.test]\ndebug = false\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "the dependencies' debug information off",
            files: &[
                (
                    ROOT,
                    "[profile.dev]\ndebug = \"line-tables-only\"\n\n\
                     [profile.dev.package.\"*\"]\ndebug = false\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "the debug information stripped",
            files: &[
                (
                    ROOT,
                    "[profile.dev]\ndebug = \"line-tables-only\"\nstrip = \"debuginfo\"\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "the debug information split off",
            files: &[
                (
                    ROOT,
                    "[profile.dev]\ndebug = \"line-tables-only\"\nsplit-debuginfo = \"unpacked\"\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "a package of the test profile stripped",
            files: &[
                (
                    ROOT,
                    "[profile.dev]\ndebug = \"line-tables-only\"\n\n\
                     [profile.test.package.atomos-a]\nstrip = true\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "the fuzz targets at full debug information",
            files: &[
                (ROOT, HELD),
                (
                    FUZZ,
                    "[workspace]\n\n[profile.dev]\nopt-level = 1\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "what runs while the workspace is built without its lines",
            files: &[
                (ROOT, "[profile.dev]\ndebug = \"line-tables-only\"\n"),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "what runs while the fuzz targets are built at full debug information",
            files: &[
                (ROOT, HELD),
                (
                    FUZZ,
                    "[workspace]\n\n[profile.dev]\ndebug = \"line-tables-only\"\n\n\
                     [profile.dev.build-override]\ndebug = true\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
        Case {
            name: "what runs while the workspace is built stripped, and its own level for the tests",
            files: &[
                (
                    ROOT,
                    "[profile.dev]\ndebug = \"line-tables-only\"\n\n\
                     [profile.dev.build-override]\ndebug = \"line-tables-only\"\nstrip = true\n\n\
                     [profile.test.build-override]\ndebug = false\n",
                ),
                (CONFIGURATION, COMPRESSED),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the line tables of every crate in both workspaces, compressed, and packages \
               optimised",
        files: &[
            (
                ROOT,
                "[workspace]\nmembers = [\"crates/*\"]\n\n# The lines.\n[profile.dev]\n\
                 debug = \"line-tables-only\"\n\n# Held.\n[profile.dev.build-override]\n\
                 debug = \"line-tables-only\"\n\n[profile.dev.package.brotli]\nopt-level = 3\n\n\
                 [profile.release]\nstrip = \"symbols\"\n",
            ),
            (
                FUZZ,
                "[workspace]\n\n[profile.dev]\nopt-level = 1\ndebug = \"line-tables-only\"\n\n\
                 [profile.dev.build-override]\ndebug = \"line-tables-only\"\n\n\
                 [profile.dev.package.atomos-jinja]\nopt-level = 3\n",
            ),
            (
                CONFIGURATION,
                "# The processor, and the debug sections compressed.\n\
                 [target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\", \
                 \"-C\", \"link-arg=-Wl,--compress-debug-sections=zlib\"]\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::RULE;

    /// What tells this test binary, started again by the test below, that
    /// it is the child that panics.
    const PANICKING: &str = "ATOMOS_CONFORMANCE_PROFILE_PANICKING";

    /// The test the child is started for.
    const ASKED: &str =
        "profile::tests::a_panic_in_a_test_of_the_workspace_names_its_file_and_line";

    /// What the rule says of its breaker `case`, a line each.
    fn said(case: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-6136. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §2; measurements 0035 and 0495). No debug profile and
    /// no compression, full debug information, a manifest that is no TOML
    /// beside no configuration, a configuration its reader refuses and one
    /// that is no UTF-8, each said at the table it concerns.
    #[test]
    fn each_debug_profile_but_the_one_is_said_at_its_table() {
        let lines = "where every test program keeps the line tables of every crate it links, so \
                     that a backtrace names the file and line of each frame, and no more: debug = \
                     \"line-tables-only\" (measurement 0035) (C-PROFILE-1, §2)";
        assert_eq!(
            said(0),
            [
                format!("Cargo.toml:0:0: [profile.dev] says no debug, {lines}"),
                format!("Cargo.toml:0:0: [profile.dev.build-override] says no debug, {BUILDING}"),
                ".cargo/config.toml:1:0: [target.x86_64-unknown-linux-gnu] rustflags give the \
                 linker no -C link-arg=-Wl,--compress-debug-sections=zlib, so every test program \
                 carries its line tables uncompressed, four times their room, and the test build \
                 twice its disk (measurement 0495) (C-PROFILE-1, §2)"
                    .to_owned(),
            ]
        );
        assert_eq!(
            said(1),
            [format!(
                "Cargo.toml:4:0: [profile.dev] says debug = true, {lines}"
            )]
        );
        let unread = said(2);
        assert_eq!(unread.len(), 2, "{unread:?}");
        assert!(
            unread[0].starts_with("Cargo.toml:1:0: Cargo.toml is no TOML"),
            "{unread:?}"
        );
        assert_eq!(
            unread[1],
            ".cargo/config.toml:0:0: whether the linker compresses the debug sections is not \
             read: .cargo/config.toml is not there (C-PROFILE-1, §2)"
        );
        let refused = said(3);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with(
                ".cargo/config.toml:0:0: whether the linker compresses the debug sections is not \
                 read: line 2: \"link-arg=-Wl,--compress-debug-sections=zstd\" is no flag"
            ),
            "{refused:?}"
        );
        let mut tree = RULE.passers[0].tree();
        tree.insert(".cargo/config.toml", b"# \xff\n");
        assert_eq!(
            (RULE.check)(&tree)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                ".cargo/config.toml:0:0: whether the linker compresses the debug sections is not \
                 read: .cargo/config.toml is no UTF-8 (C-PROFILE-1, §2)"
            ]
        );
    }

    /// What the rule says after the table of what runs while the workspace
    /// is built and the level it says.
    const BUILDING: &str = "where what runs while the workspace is built keeps the lines \
                            [profile.dev] keeps, debug = \"line-tables-only\", so that a crate a \
                            test program and a procedural macro both link is built once \
                            (measurement 0598) (C-PROFILE-1, §2)";

    /// Verifies: REQ-CI-6136. Technique: partition over the table of what
    /// runs while a workspace is built -- not there beside the debug
    /// profile, at another level in the fuzz targets' manifest, stripped,
    /// and the test profile's own. Oracle: specification (CONTRIBUTING §2;
    /// measurement 0598) -- the table says the debug profile's level, and
    /// nothing else of the debug information: each said at its table, one
    /// not there at the debug profile's.
    #[test]
    fn what_runs_while_a_workspace_is_built_keeps_the_debug_profile_s_lines() {
        let once = "where what of the debug information every test program keeps is said once, \
                    by [profile.dev]'s debug, so that every crate it links keeps its line tables, \
                    compressed (measurement 0495) (C-PROFILE-1, §2)";
        assert_eq!(
            said(10),
            [format!(
                "Cargo.toml:1:0: [profile.dev.build-override] says no debug, {BUILDING}"
            )]
        );
        assert_eq!(
            said(11),
            [format!(
                "fuzz/Cargo.toml:6:0: [profile.dev.build-override] says debug = true, {BUILDING}"
            )]
        );
        assert_eq!(
            said(12),
            [
                format!("Cargo.toml:4:0: [profile.dev.build-override] says strip = true, {once}"),
                format!("Cargo.toml:8:0: [profile.test.build-override] says debug = false, {once}"),
            ]
        );
    }

    /// Verifies: REQ-CI-6136. Technique: partition over the tables of the
    /// profiles a test program is built by -- the test profile's own, a
    /// package's under the debug profile (the dependencies' wildcard,
    /// quoted) and under the test profile (a bare name), the debug profile
    /// beside its `debug` -- and over the keys `debug`, `strip` and
    /// `split-debuginfo`; and the fuzz targets' manifest, held as the
    /// workspace's. Oracle: specification (CONTRIBUTING §2) -- each said
    /// at its table's line, naming the key and its value.
    #[test]
    fn the_debug_information_said_anywhere_else_is_said_at_its_table() {
        let once = "where what of the debug information every test program keeps is said once, \
                    by [profile.dev]'s debug, so that every crate it links keeps its line tables, \
                    compressed (measurement 0495) (C-PROFILE-1, §2)";
        for (case, expected) in [
            (
                4,
                format!("Cargo.toml:4:0: [profile.test] says debug = false, {once}"),
            ),
            (
                5,
                format!("Cargo.toml:4:0: [profile.dev.package.\"*\"] says debug = false, {once}"),
            ),
            (
                6,
                format!("Cargo.toml:1:0: [profile.dev] says strip = \"debuginfo\", {once}"),
            ),
            (
                7,
                format!(
                    "Cargo.toml:1:0: [profile.dev] says split-debuginfo = \"unpacked\", {once}"
                ),
            ),
            (
                8,
                format!(
                    "Cargo.toml:4:0: [profile.test.package.atomos-a] says strip = true, {once}"
                ),
            ),
            (
                9,
                "fuzz/Cargo.toml:3:0: [profile.dev] says no debug, where every test program keeps \
                 the line tables of every crate it links, so that a backtrace names the file and \
                 line of each frame, and no more: debug = \"line-tables-only\" (measurement 0035) \
                 (C-PROFILE-1, §2)"
                    .to_owned(),
            ),
        ] {
            assert_eq!(said(case), [expected], "{}", RULE.breakers[case].name);
        }
    }

    /// The panic whose backtrace the test below reads, in a function of its
    /// own so that the backtrace has a frame of it; its message names the
    /// line it is on.
    #[inline(never)]
    fn panics() -> ! {
        panic!("the panic on line {}", line!())
    }

    /// Verifies: REQ-CI-6137. Technique: scenario: this test binary, built
    /// in the debug profile as every test program is, started again to
    /// panic with `RUST_BACKTRACE=1`. Oracle: specification (CONTRIBUTING
    /// §2): the backtrace's frame of the function that panicked names this
    /// file and the line the panic is on, which only the program's line
    /// tables say -- the panic's own message names its place without them.
    #[test]
    fn a_panic_in_a_test_of_the_workspace_names_its_file_and_line() {
        if std::env::var_os(PANICKING).is_some() {
            panics();
        }
        let output =
            atomos_testkit::run::command(std::env::current_exe().expect("this test binary"))
                .args(["--exact", ASKED, "--test-threads=1", "--nocapture"])
                .env(PANICKING, "1")
                .env("RUST_BACKTRACE", "1")
                .output()
                .expect("the child ran");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{said}");
        let line = said
            .lines()
            .find_map(|told| told.strip_prefix("the panic on line "))
            .expect("the panic's message");
        let file = Path::new(file!())
            .file_name()
            .and_then(|name| name.to_str())
            .expect("this file's name");
        let place = format!("/{file}:{line}:");
        let lines: Vec<&str> = said.lines().collect();
        assert!(
            lines.windows(2).any(|frame| {
                frame[0].ends_with("::profile::tests::panics")
                    && frame[1].trim_start().starts_with("at ")
                    && frame[1].contains(&place)
            }),
            "{said}"
        );
    }
}
