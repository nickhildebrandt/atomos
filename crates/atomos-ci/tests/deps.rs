// SPDX-License-Identifier: Apache-2.0

//! The `deps` stage's jobs of the driver (decision 0200, roadmap M0.83),
//! each run over a repository of the test's own -- two members, the fuzz
//! targets' package, both locks, every file the stage's rules read -- whose
//! graph the real `cargo metadata` says, while cargo-deny, cargo-audit and
//! cargo-machete are a cargo of the test's, answering as the test wrote it
//! and noting how it was asked. Technique: scenario tests over the
//! requirements of CONTRIBUTING §4, §5d rule 47 and §11, decision 0156 and
//! Q-625's snapshot, one cause each; the oracle is each job's outcome and
//! log, the arguments the tools were started with, and the locks' bytes,
//! which no job may change.

#[path = "deps/graphs.rs"]
mod graphs;

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use atomos_ci::deps;
use atomos_ci::process::Program;
use atomos_ci::run::Outcome;
use atomos_ci::snapshot::{Current, Kind, NotCurrent};
use atomos_ci::touched::Given;
use atomos_syscall_process::supervision::Stop;

use graphs::{
    CARGO, CLAP, LIBRARY, PIN, Repository, STAND_INS, TOOLS, cli, member, root, toolchain_cargo,
};

/// Verifies: REQ-DEP-4. Technique: equivalence partitioning over how a
/// shipped program comes by clap's colour -- by default, renamed, through
/// a member it links -- against the ways it does not: a member it does not
/// link, its tests; and a workspace never locked. Oracle: specification,
/// judged by the pinned cargo-deny itself over the repository's own
/// ci/deny-shipped.toml.
#[test]
fn the_real_cargo_deny_refuses_clap_s_colour_in_what_ships_and_nothing_else() {
    let cargo = Program::cargo_at(toolchain_cargo());
    let refused = "atomos-cli, a program a release ships, turns on a feature ci/deny-shipped.toml refuses (decision 0156)";
    let without = format!("{CLAP} }}");
    let defaults = format!("{CLAP}, features = [\"default\"] }}");
    for (case, program, library) in [
        ("clap as it comes", defaults.clone(), String::new()),
        (
            "the colour asked under another name",
            "arguments = { workspace = true, features = [\"color\"] }".to_owned(),
            String::new(),
        ),
        (
            "the colour asked by a library it links",
            format!("{without}\natomos-alpha = {{ workspace = true }}"),
            format!("{CLAP}, features = [\"color\"] }}"),
        ),
    ] {
        let repository = Repository::standing_in(&program, "", &library, "", true);
        let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
        assert!(
            shipped.failed.len() == 1 && shipped.failed[0].starts_with(refused),
            "{case}: {}",
            shipped.log
        );
        assert!(
            shipped
                .log
                .contains("error[feature-banned]: feature 'color' for crate 'clap_builder = 4.6.7' is explicitly denied"),
            "{case}: {}",
            shipped.log
        );
    }
    // The colour where a release does not build it: asked by a member the
    // program does not link, and by the program's tests -- as a test's own
    // dependency may ask for clap's defaults.
    let repository = Repository::standing_in(&without, &defaults, "", &defaults, true);
    let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
    assert_eq!(shipped.outcome, Outcome::Passed, "{}", shipped.log);
    // No lock: cargo-deny cannot say, and nothing said is no pass.
    let repository = Repository::standing_in(&without, "", "", "", false);
    let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
    assert!(
        shipped.failed.len() == 1
            && shipped.failed[0].starts_with("cargo deny could not judge atomos-cli's graph: ")
            && shipped.failed[0].contains("cannot create the lock file")
            && shipped.failed[0].contains("--frozen"),
        "{}",
        shipped.log
    );
}

/// Verifies: REQ-DEP-278. Technique: equivalence partitioning over how a
/// shipped program comes by regex -- itself, through a member it links or
/// that member's build script, through a foreign crate it links -- against
/// the ways it may: in its tests and in a member it does not link. Oracle: specification (decision 0437 point 3: its one wrapper,
/// tss-esapi, gone with M3.309, so no crate lets regex in), judged by the
/// pinned cargo-deny itself over the repository's own
/// ci/deny-shipped.toml; the finding names regex and the `cargo tree` that
/// shows a build script's edge too.
#[test]
fn the_real_cargo_deny_refuses_regex_in_every_shipped_program() {
    let cargo = Program::new(toolchain_cargo());
    let refused = "atomos-cli, a program a release ships, has regex in its graph as a release builds it, build scripts' dependencies too, and ci/deny-shipped.toml refuses it there (its entry says why): cargo tree -e no-dev -i regex -p atomos-cli names what brings it in";
    let regex = "regex = { workspace = true }";
    let alpha = "atomos-alpha = { workspace = true }";
    for (case, program, library) in [
        (
            "regex linked by the program",
            regex.to_owned(),
            String::new(),
        ),
        (
            "regex linked by a library the program links",
            alpha.to_owned(),
            regex.to_owned(),
        ),
        (
            "regex beneath a foreign crate the program links",
            "searcher = { workspace = true }".to_owned(),
            String::new(),
        ),
        (
            "regex in the build script of a library the program links",
            alpha.to_owned(),
            format!("\n[build-dependencies]\n{regex}"),
        ),
    ] {
        let repository = Repository::standing_in(&program, "", &library, "", true);
        repository.write("crates/atomos-alpha/build.rs", "fn main() {}\n");
        repository.git(&["add", "-A"]);
        let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
        assert_eq!(shipped.failed, [refused], "{case}: {}", shipped.log);
        assert!(
            shipped
                .log
                .contains("error[banned]: crate 'regex = 1.13.2' is explicitly banned"),
            "{case}: {}",
            shipped.log
        );
    }
    // regex where it may stand: in the program's tests and in a member the
    // program does not link, beside a library the program links.
    let repository = Repository::standing_in(alpha, regex, "", regex, true);
    let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
    assert_eq!(shipped.outcome, Outcome::Passed, "{}", shipped.log);
    assert!(
        shipped
            .log
            .contains("none with a feature or a crate ci/deny-shipped.toml refuses"),
        "{}",
        shipped.log
    );
}

/// Verifies: REQ-DEP-277. Technique: equivalence partitioning over how a
/// crate takes loom -- plainly, by a library a shipped program links --
/// against the one way it may: a development dependency under
/// `cfg(loom)`, as the loom models take it. Oracle: specification
/// (decision 0435), judged by the pinned cargo-deny itself over the
/// repository's own ci/deny-shipped.toml; cargo-deny builds the graph
/// without `cfg(loom)`, so only a plain dependency is in it to refuse.
#[test]
fn the_real_cargo_deny_refuses_loom_taken_plainly_by_what_ships() {
    let cargo = Program::new(toolchain_cargo());
    let alpha = "atomos-alpha = { workspace = true }";
    let loom = "loom = { workspace = true }";
    let repository = Repository::standing_in(alpha, "", loom, "", true);
    let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
    assert_eq!(
        shipped.failed,
        [
            "atomos-cli, a program a release ships, has loom in its graph as a release builds it, \
          build scripts' dependencies too, and ci/deny-shipped.toml refuses it there (its entry \
          says why): cargo tree -e no-dev -i loom -p atomos-cli names what brings it in"
        ],
        "{}",
        shipped.log
    );
    assert!(
        shipped
            .log
            .contains("error[banned]: crate 'loom = 0.7.3' is explicitly banned"),
        "{}",
        shipped.log
    );
    // loom as the models take it: under `cfg(loom)`, for the tests alone.
    let repository = Repository::standing_in(
        alpha,
        "",
        &format!("\n[target.'cfg(loom)'.dev-dependencies]\n{loom}"),
        "",
        true,
    );
    let shipped = judged(&repository, |root, log| deps::shipped(root, &cargo, log));
    assert_eq!(shipped.outcome, Outcome::Passed, "{}", shipped.log);
}

/// Git's libraries standing in, each a crate of the name a registry gives
/// it: gitoxide's umbrella, its object id, and a crate of its that reads a
/// repository by that id, and the umbrella under the name gitoxide had
/// before; libgit2's binding, the C library's crate, and another binding
/// of it -- and a crate of no Git library's name.
const GIT_STAND_INS: [(&str, &str); 8] = [
    ("gix", ""),
    ("git-repository", ""),
    ("gix-hash", ""),
    ("gix-odb", "gix-hash = { path = \"../gix-hash\" }\n"),
    ("git2", ""),
    ("libgit2-sys", ""),
    (
        "other-binding",
        "libgit2-sys = { path = \"../libgit2-sys\" }\n",
    ),
    ("history", ""),
];

/// Verifies: REQ-DEP-22. Technique: equivalence partitioning over how a
/// Git library comes into the graph -- gitoxide and libgit2, each by its
/// banned crate itself and through a crate of its family the bans do not
/// name, and gitoxide by its former name -- from a member no program
/// links, so that no build of atomos's own takes one; and the graph
/// without any, which passes. Oracle: specification (Q-491: no Git library
/// in atomos's own code), judged by the pinned cargo-deny over the
/// repository's own deny.toml.
#[test]
fn the_real_cargo_deny_refuses_every_git_library_however_it_comes() {
    let cargo = Program::cargo_at(toolchain_cargo());
    for (dependency, banned) in [
        ("gix", Some("gix")),
        ("gix-odb", Some("gix-hash")),
        ("git-repository", Some("git-repository")),
        ("git2", Some("git2")),
        ("other-binding", Some("libgit2-sys")),
        ("history", None),
    ] {
        let repository = Repository::standing_in(
            "",
            "",
            "",
            &format!("{dependency} = {{ path = \"../../stand-ins/{dependency}\" }}"),
            false,
        );
        for (name, dependencies) in GIT_STAND_INS {
            repository.write(
                &format!("stand-ins/{name}/Cargo.toml"),
                &format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                     license = \"Apache-2.0\"\npublish = false\n\n[dependencies]\n{dependencies}"
                ),
            );
            repository.write(&format!("stand-ins/{name}/src/lib.rs"), "");
        }
        repository.lock(".");
        repository.git(&["add", "-A"]);
        let deny = judged(&repository, |root, log| {
            deps::deny(root, &cargo, log, false, false)
        });
        let refused: Vec<String> = banned
            .into_iter()
            .map(|banned| {
                format!("cargo deny: error[banned]: crate '{banned} = 0.1.0' is explicitly banned")
            })
            .collect();
        assert_eq!(deny.failed, refused, "{dependency}: {}", deny.log);
        if banned.is_none() {
            assert_eq!(deny.outcome, Outcome::Passed, "{dependency}: {}", deny.log);
        }
    }
}

/// tracing and its family standing in, each a crate of the name and the
/// version the registry gives it -- tracing on its core and its macros --,
/// and the manual's toolchain, which brings tracing (`mdbook-core`).
const TRACING_STAND_INS: [(&str, &str, &str); 5] = [
    (
        "tracing",
        "0.1.44",
        "tracing-core = { path = \"../tracing-core\" }\n\
         tracing-attributes = { path = \"../tracing-attributes\" }\n",
    ),
    ("tracing-core", "0.1.36", ""),
    ("tracing-attributes", "0.1.31", ""),
    ("tracing-subscriber", "0.3.23", ""),
    (
        "mdbook-core",
        "0.5.4",
        "tracing = { path = \"../tracing\" }\n",
    ),
];

/// Verifies: REQ-DEP-290. Technique: equivalence partitioning over how
/// tracing's family comes into the graph -- tracing, its core, its macros
/// and its subscriber, each named by a member, against tracing beneath the
/// manual's toolchain, which passes with its core and its macros beneath
/// it -- and a workspace never locked, which cargo-deny cannot judge and
/// which is no pass. Oracle: specification (D-20261227-1953-2, decision
/// 0023 as amended 2026-12-28: the build side says its lines through
/// atomos-journal's events), judged by the pinned cargo-deny over the
/// repository's own deny.toml.
#[test]
fn the_real_cargo_deny_refuses_tracing_but_beneath_the_manual_s_toolchain() {
    let cargo = Program::cargo_at(toolchain_cargo());
    for (dependency, banned) in [
        ("tracing", Some("tracing = 0.1.44")),
        ("tracing-core", Some("tracing-core = 0.1.36")),
        ("tracing-attributes", Some("tracing-attributes = 0.1.31")),
        ("tracing-subscriber", Some("tracing-subscriber = 0.3.23")),
        ("mdbook-core", None),
    ] {
        let repository = Repository::standing_in(
            "",
            "",
            "",
            &format!("{dependency} = {{ path = \"../../stand-ins/{dependency}\" }}"),
            false,
        );
        for (name, version, dependencies) in TRACING_STAND_INS {
            repository.write(
                &format!("stand-ins/{name}/Cargo.toml"),
                &format!(
                    "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\n\
                     license = \"Apache-2.0\"\npublish = false\n\n[dependencies]\n{dependencies}"
                ),
            );
            repository.write(&format!("stand-ins/{name}/src/lib.rs"), "");
        }
        repository.lock(".");
        repository.git(&["add", "-A"]);
        let deny = judged(&repository, |root, log| {
            deps::deny(root, &cargo, log, false, false)
        });
        let refused: Vec<String> = banned
            .into_iter()
            .map(|banned| {
                format!("cargo deny: error[banned]: crate '{banned}' is explicitly banned")
            })
            .collect();
        assert_eq!(deny.failed, refused, "{dependency}: {}", deny.log);
        if banned.is_none() {
            assert_eq!(deny.outcome, Outcome::Passed, "{dependency}: {}", deny.log);
        }
    }
    // No lock: cargo-deny cannot say, and nothing said is no pass.
    let repository = Repository::standing_in("", "", "", "", false);
    let deny = judged(&repository, |root, log| {
        deps::deny(root, &cargo, log, false, false)
    });
    assert!(
        deny.failed.len() == 1
            && deny.failed[0].starts_with("cargo deny failed: ")
            && deny.failed[0].contains("cannot create the lock file")
            && deny.failed[0].contains("--frozen"),
        "{}",
        deny.log
    );
}

/// Verifies: REQ-DEP-296. Technique: equivalence partitioning over who
/// depends on a fenced double -- hex, fenced to mdBook's renderer since
/// atomos-hexadecimal took its other dependents (decision 0053): a member
/// outside the fence, and a crate of the fence inside it -- and over a
/// double that left: ciborium, refused in every graph since owntestparts
/// (M0.554) took it out of atomos-cbor, its one user at 791a8dd49cb.
/// Oracle: specification (the coordinator's rulings of 2026-12-30 on
/// coretech-r72, L72-1 part 2, and of 2026-12-31 on coretech-r108), judged
/// by the pinned cargo-deny over the repository's own deny.toml, whose
/// refusal says the owner table's row of the fence.
#[test]
fn the_real_cargo_deny_fences_a_double_to_the_crates_it_stood_with() {
    let cargo = Program::new(toolchain_cargo());
    let (table, unread) = atomos_conformance::owners::read(include_str!("../../../ci/owners.tsv"));
    assert_eq!(unread, []);
    let row = |double: &str| {
        table
            .rows
            .iter()
            .find(|row| row.kind == atomos_conformance::owners::Kind::Crate && row.item == double)
            .expect("the owner table holds the double's row")
    };
    let hex = row("hex");
    assert_eq!(hex.owners, ["mdbook-html"]);
    // ciborium is refused once, by the technology table's CBOR row, which
    // deny.toml says with its reason; the owner table holds no row of it.
    assert!(
        !table.rows.iter().any(|row| row.item == "ciborium"),
        "the owner table holds a row of ciborium beside the technology table's"
    );
    let ciborium = include_str!("../../../deny.toml")
        .lines()
        .find(|line| line.contains("crate = \"ciborium\""))
        .and_then(|line| line.split("reason = \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .expect("deny.toml refuses ciborium with its reason");
    for (case, (double, version), inside, outside, refusal) in [
        (
            "a member outside the fence",
            ("hex", "0.4.3"),
            "mdbook-html",
            true,
            Some(hex.reason.as_str()),
        ),
        (
            "a crate inside it",
            ("hex", "0.4.3"),
            "mdbook-html",
            false,
            None,
        ),
        (
            "the one user it left",
            ("ciborium", "0.2.2"),
            "atomos-cbor",
            false,
            Some(ciborium),
        ),
    ] {
        let dependency = format!("{double} = {{ path = \"../../stand-ins/{double}\" }}");
        let (helper, fenced) = if outside {
            (dependency.as_str(), "")
        } else {
            ("", dependency.as_str())
        };
        let repository = Repository::standing_in("", "", "", helper, false);
        repository.write(
            &format!("stand-ins/{double}/Cargo.toml"),
            &format!(
                "[package]\nname = \"{double}\"\nversion = \"{version}\"\nedition = \"2024\"\n\
                 license = \"Apache-2.0\"\npublish = false\n"
            ),
        );
        repository.write(&format!("stand-ins/{double}/src/lib.rs"), "");
        repository.write(
            &format!("crates/{inside}/Cargo.toml"),
            &member(
                inside,
                "foundation",
                "The fence's crate.",
                &format!("\n[dev-dependencies]\n{fenced}\n"),
            ),
        );
        repository.write(&format!("crates/{inside}/src/lib.rs"), "");
        repository.enrol(&format!("crates/{inside}"));
        repository.lock(".");
        repository.git(&["add", "-A"]);
        let deny = judged(&repository, |root, log| {
            deps::deny(root, &cargo, log, false, false)
        });
        if let Some(refusal) = refusal {
            assert_eq!(
                deny.failed,
                [format!(
                    "cargo deny: error[banned]: crate '{double} = {version}' is explicitly banned"
                )],
                "{double}, {case}: {}",
                deny.log
            );
            assert!(deny.log.contains(refusal), "{double}, {case}: {}", deny.log);
        } else {
            assert_eq!(
                deny.outcome,
                Outcome::Passed,
                "{double}, {case}: {}",
                deny.log
            );
        }
    }
}

/// Verifies: REQ-DEP-296. Technique: equivalence partitioning
/// over the statistics a member takes in -- a foreign crate of statistics,
/// refused in every graph, against atomos-statistics' own estimators, which
/// need no crate. Oracle: specification (decision 0343: one crate holds
/// every estimator a measurement is judged by; the coordinator's ruling of
/// 2026-12-30 on coretech-r91 S-1, a second statistics is a double no grant
/// admits), judged by the pinned cargo-deny over the repository's own
/// deny.toml, whose refusal says the owner table's row.
#[test]
fn the_real_cargo_deny_refuses_a_second_statistics() {
    let cargo = Program::new(toolchain_cargo());
    let (table, unread) = atomos_conformance::owners::read(include_str!("../../../ci/owners.tsv"));
    assert_eq!(unread, []);
    let refusal = table
        .rows
        .iter()
        .find(|row| row.kind == atomos_conformance::owners::Kind::Crate && row.item == "statrs")
        .expect("the owner table refuses statrs");
    assert_eq!(refusal.owners, Vec::<String>::new());
    for (case, helper) in [
        (
            "a member that takes statrs in",
            "statrs = { path = \"../../stand-ins/statrs\" }",
        ),
        ("a member without it", ""),
    ] {
        let repository = Repository::standing_in("", "", "", helper, false);
        repository.write(
            "stand-ins/statrs/Cargo.toml",
            "[package]\nname = \"statrs\"\nversion = \"0.18.0\"\nedition = \"2024\"\n\
             license = \"MIT\"\npublish = false\n",
        );
        repository.write("stand-ins/statrs/src/lib.rs", "");
        repository.lock(".");
        repository.git(&["add", "-A"]);
        let deny = judged(&repository, |root, log| {
            deps::deny(root, &cargo, log, false, false)
        });
        if helper.is_empty() {
            assert_eq!(deny.outcome, Outcome::Passed, "{case}: {}", deny.log);
        } else {
            assert_eq!(
                deny.failed,
                ["cargo deny: error[banned]: crate 'statrs = 0.18.0' is explicitly banned"],
                "{case}: {}",
                deny.log
            );
            assert!(deny.log.contains(&refusal.reason), "{case}: {}", deny.log);
        }
    }
}

/// The manifest of the program a release ships.
const PROGRAM: &str = "crates/atomos-cli/Cargo.toml";

/// The shipped programs' narrow job over [`Repository::standing_in`], its
/// program linking clap without its defaults and the library, committed on
/// `develop`, with `fault` planted and staged over it.
fn narrow_over_a_planted_fault(fault: &dyn Fn(&Repository)) -> Judged {
    let cargo = Program::new(toolchain_cargo());
    let program = format!("{CLAP} }}\natomos-alpha = {{ workspace = true }}");
    let repository = Repository::standing_in(&program, "", "", "", true);
    repository.commit("develop");
    repository.git(&["branch", "develop"]);
    fault(&repository);
    repository.git(&["add", "-A"]);
    judged(&repository, |root, log| {
        deps::shipped_narrow(root, &cargo, log, CLEAR)
    })
}

/// The file at `path` of `repository` with `from` written `to`, which it
/// holds.
fn rewritten(repository: &Repository, path: &str, from: &str, to: &str) {
    let text = std::fs::read_to_string(repository.root().join(path)).expect("the file");
    assert!(text.contains(from), "{path}: {text}");
    repository.write(path, &text.replace(from, to));
}

/// Verifies: REQ-DEP-299 (manifestreads, the breakers of the shipped
/// programs' narrow run). Technique: fault injection against the pinned
/// cargo-deny itself, each fault planted as a change over a base on
/// develop: a program's manifest turning clap's colour on, and
/// ci/deny-shipped.toml refusing a crate the program links; against a
/// change of a Rust file's contents alone. Oracle: specification -- each
/// fault fails the narrow run with the finding the whole run has; the Rust
/// file stands on the base's verdict.
#[test]
fn each_fault_beneath_what_the_shipped_graphs_rest_on_fails_the_narrow_run() {
    let contents = narrow_over_a_planted_fault(&|repository| {
        repository.write(
            "crates/atomos-cli/src/main.rs",
            "fn main() { let _ = 1; }\n",
        );
    });
    assert_eq!(contents.outcome, Outcome::Passed, "{}", contents.log);
    assert!(
        contents.log.contains("no program judged: against "),
        "{}",
        contents.log
    );
    let colour = narrow_over_a_planted_fault(&|repository| {
        rewritten(
            repository,
            PROGRAM,
            &format!("{CLAP} }}"),
            &format!("{CLAP}, features = [\"default\"] }}"),
        );
    });
    assert!(
        colour.failed.len() == 1
            && colour.failed[0].starts_with(
                "atomos-cli, a program a release ships, turns on a feature ci/deny-shipped.toml \
                 refuses (decision 0156)"
            ),
        "{}",
        colour.log
    );
    let refused = narrow_over_a_planted_fault(&|repository| {
        repository.write(
            "ci/deny-shipped.toml",
            "[bans]\ndeny = [{ crate = \"atomos-alpha\" }]\n",
        );
    });
    assert!(
        refused.failed.len() == 1
            && refused.failed[0].starts_with(
                "atomos-cli, a program a release ships, has atomos-alpha in its graph as a release \
                 builds it"
            ),
        "{}",
        refused.log
    );
}

/// Verifies: REQ-DEP-299 (manifestreads, the breakers of the shipped
/// programs' narrow run). Technique: fault injection against the pinned
/// cargo-deny itself: a lock that no longer fits the manifests, and a new
/// program that links regex. Oracle: specification -- each fails the
/// narrow run with the finding the whole run has.
#[test]
fn a_lock_or_a_program_planted_beneath_the_shipped_graphs_fails_the_narrow_run() {
    let unfit = narrow_over_a_planted_fault(&|repository| {
        let lock = std::fs::read_to_string(repository.root().join("Cargo.lock")).expect("the lock");
        let kept: Vec<&str> = lock
            .split("\n[[package]]\n")
            .filter(|package| !package.starts_with("name = \"clap_builder\""))
            .collect();
        repository.write("Cargo.lock", &kept.join("\n[[package]]\n"));
    });
    assert!(
        unfit.failed.len() == 1
            && unfit.failed[0].starts_with("cargo deny could not judge atomos-cli's graph: ")
            && unfit.failed[0].contains("--frozen"),
        "{}",
        unfit.log
    );
    let new = narrow_over_a_planted_fault(&|repository| {
        repository.write(
            "crates/atomos-new/Cargo.toml",
            &member(
                "atomos-new",
                "cli",
                "A new program.",
                "\n[dependencies]\nregex = { workspace = true }\n",
            ),
        );
        repository.write("crates/atomos-new/src/main.rs", "fn main() {}\n");
        repository.enrol("crates/atomos-new");
        rewritten(
            repository,
            PROGRAM,
            "[\"target/release/atomos-cli\", \"usr/bin/\", \"755\"]",
            "[\"target/release/atomos-cli\", \"usr/bin/\", \"755\"], [\"target/release/atomos-new\", \
             \"usr/bin/\", \"755\"]",
        );
        repository.lock(".");
    });
    assert!(
        new.failed.iter().any(|finding| finding.starts_with(
            "atomos-new, a program a release ships, has regex in its graph as a release builds it"
        )),
        "{}",
        new.log
    );
}

/// Verifies: REQ-CI-57. Technique: equivalence partitioning over the
/// packages the plane geometry replaces -- `kurbo`, and `vello_cpu` with
/// the two crates only it brought, `vello_common` and `peniko` -- each
/// taken by a member of its own name, and a geometry crate of no banned
/// name, which passes. Oracle: specification (decision 0423 point 5:
/// `kurbo`, `vello_cpu`, `vello_common` and `peniko` are banned to every
/// crate by ci/owners.tsv's rows of the plane geometry), judged by the
/// pinned cargo-deny over the repository's own deny.toml.
#[test]
fn the_real_cargo_deny_refuses_every_package_the_plane_geometry_replaced() {
    let cargo = Program::new(toolchain_cargo());
    for (dependency, banned) in [
        ("kurbo", true),
        ("vello_cpu", true),
        ("vello_common", true),
        ("peniko", true),
        ("plane", false),
    ] {
        let repository = Repository::standing_in(
            "",
            "",
            "",
            &format!("{dependency} = {{ path = \"../../stand-ins/{dependency}\" }}"),
            false,
        );
        repository.write(
            &format!("stand-ins/{dependency}/Cargo.toml"),
            &format!(
                "[package]\nname = \"{dependency}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                 license = \"Apache-2.0\"\npublish = false\n"
            ),
        );
        repository.write(&format!("stand-ins/{dependency}/src/lib.rs"), "");
        repository.lock(".");
        repository.git(&["add", "-A"]);
        let deny = judged(&repository, |root, log| {
            deps::deny(root, &cargo, log, false, false)
        });
        let refused: Vec<String> = banned
            .then(|| {
                format!(
                    "cargo deny: error[banned]: crate '{dependency} = 0.1.0' is explicitly banned"
                )
            })
            .into_iter()
            .collect();
        assert_eq!(deny.failed, refused, "{dependency}: {}", deny.log);
        if banned {
            assert!(
                deny.log
                    .contains("plane geometry: replaced by its one owner, atomos-geometry"),
                "{dependency}: {}",
                deny.log
            );
        } else {
            assert_eq!(deny.outcome, Outcome::Passed, "{dependency}: {}", deny.log);
        }
    }
}

/// A job of the stage, over the repository's root and its log.
type Job<'a> = dyn FnOnce(&Path, File) -> Outcome + 'a;

/// What a job came to: its outcome and its findings, each its `FAIL` line
/// without the mark, and the rest of its log.
struct Judged {
    outcome: Outcome,
    failed: Vec<String>,
    log: String,
}

/// The job `job` run over `repository`, its log in the test's directory.
fn judged(repository: &Repository, job: impl FnOnce(&Path, File) -> Outcome) -> Judged {
    let path = repository.path("job.log");
    let outcome = job(&repository.root(), File::create(&path).expect("the log"));
    let log = std::fs::read_to_string(&path).expect("the log, read");
    let failed = log
        .lines()
        .filter_map(|line| line.strip_prefix("  FAIL  "))
        .map(str::to_owned)
        .collect();
    Judged {
        outcome,
        failed,
        log,
    }
}

/// A current advisory snapshot, its copy `copy`.
fn current(copy: &str) -> Current {
    Current {
        held: copy.to_owned(),
        said: "the advisory snapshot was refreshed 1 hour ago".to_owned(),
    }
}

/// Verifies: REQ-DEP-1, REQ-DEP-2, REQ-DEP-24, REQ-DEP-4, REQ-DEP-6, REQ-DEP-165.
/// Technique: scenarios, a workspace that keeps every rule. Oracle:
/// specification -- each job's outcome and notes, the arguments each tool
/// got, both locks' bytes unchanged.
#[test]
fn a_clean_graph_passes_every_job_and_every_tool_is_asked_locked() {
    let repository = Repository::new();
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let locks = repository.locks();
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    for said in [
        "0 member(s) licensed GPL-3.0-or-later (none)",
        "0 program(s) link copyleft code beyond their crate's licence: none",
        "every package of Cargo.lock comes from crates.io, is a member under crates/ or is the fuzz targets' own",
        "every package of fuzz/Cargo.lock comes from crates.io",
        "no -sys crate compiles a copy of its library; every C library is Debian's",
    ] {
        assert!(graph.log.contains(said), "{said}: {}", graph.log);
    }
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(shipped.outcome, Outcome::Passed, "{}", shipped.log);
    assert!(
        shipped
            .log
            .contains("1 program(s) a release ships, of 1 package(s)"),
        "{}",
        shipped.log
    );
    for fuzz in [false, true] {
        let deny = judged(&repository, |root, log| {
            deps::deny(root, cargo, log, fuzz, true)
        });
        assert_eq!(deny.outcome, Outcome::Passed, "{}", deny.log);
    }
    let audit = judged(&repository, |root, log| {
        deps::audit(root, cargo, log, &Ok(current("/db/advisory-db-0123")))
    });
    assert_eq!(audit.outcome, Outcome::Passed, "{}", audit.log);
    assert!(
        audit
            .log
            .contains("the advisory snapshot was refreshed 1 hour ago"),
        "{}",
        audit.log
    );
    let machete = judged(&repository, |root, log| deps::machete(root, cargo, log));
    assert_eq!(machete.outcome, Outcome::Passed, "{}", machete.log);
    // Offline; the lock held by the driver's cargo itself, whose global
    // `--locked` the stand-in is not handed (`Program::cargo`).
    for call in repository.calls("metadata") {
        assert!(call.contains(" --offline"), "{call}");
    }
    let deny = repository.calls("deny");
    assert_eq!(deny.len(), 3, "{deny:?}");
    assert!(
        deny.iter().all(|call| call.starts_with("deny --frozen")),
        "{deny:?}"
    );
    assert!(
        deny.iter()
            .any(|call| call.contains("crates/atomos-cli/Cargo.toml")
                && call.contains("--exclude-dev")
                && call.ends_with("ci/deny-shipped.toml check bans")),
        "{deny:?}"
    );
    assert!(
        deny.iter().any(
            |call| call == "deny --frozen --color never check bans licenses sources advisories"
        ),
        "{deny:?}"
    );
    assert!(
        deny.iter().any(|call| call.contains("fuzz/Cargo.toml")
            && call.ends_with("check bans licenses sources advisories")),
        "{deny:?}"
    );
    assert_eq!(
        repository.calls("audit"),
        ["audit --no-fetch --db /db/advisory-db-0123"]
    );
    let machete = repository.calls("machete");
    assert!(
        machete.len() == 1
            && machete[0].starts_with("machete --with-metadata ")
            && machete[0].contains("/crates ")
            && machete[0].ends_with("/fuzz"),
        "{machete:?}"
    );
    assert_eq!(repository.locks(), locks, "a job changes no lock");
}

/// The crates laid in their places, by name and place, as the move lays
/// them (roadmap M3.82): one in a domain's folder, one in a component's.
const PLACED: [(&str, &str); 2] = [
    ("atomos-beta", "foundation"),
    ("atomos-gamma", "desktop/apps/clocks"),
];

/// `repository`'s workspace with the crates of [`PLACED`] as members beside
/// its flat ones, each laid in its place with its manifest and an empty
/// library, all of it added to the index.
fn with_placed_members(repository: &Repository) {
    let members: Vec<String> = PLACED
        .iter()
        .map(|(name, place)| format!(", \"crates/{place}/{name}\""))
        .collect();
    repository.write(
        "Cargo.toml",
        &root(
            &format!(
                "\"crates/atomos-alpha\", \"crates/atomos-cli\"{}",
                members.concat()
            ),
            "",
        ),
    );
    for (name, place) in PLACED {
        repository.write(
            &format!("crates/{place}/{name}/Cargo.toml"),
            &member(name, place, "A placed library.", ""),
        );
        repository.write(&format!("crates/{place}/{name}/src/lib.rs"), "");
    }
    repository.git(&["add", "."]);
}

/// The findings of a graph job at the page of the dependency tables. The
/// stand-ins are built from a path, which the sources' rule finds beside
/// them, so the job fails whatever the page holds: every finding not at the
/// page is asserted to be that rule's, of a stand-in, and none else.
fn at_the_page(judged: &Judged) -> Vec<String> {
    let (page, beside): (Vec<String>, Vec<String>) = judged
        .failed
        .iter()
        .cloned()
        .partition(|line| line.starts_with("docs/dependencies.md: "));
    for line in &beside {
        assert!(
            line.contains("/stand-ins/")
                && line.contains("built from a path, and no member of the workspace under crates/"),
            "a finding beside the page that is no stand-in's path: {line}\n{}",
            judged.log
        );
    }
    page
}

/// Verifies: REQ-DEP-19, STD-STRUCT-15. Technique: breaker, a lock and a
/// licence moved and the page not written again -- the class of 48 of the
/// 67 stage-2 reds of the page's test between 2026-12-26 and 12-30, and the
/// fixture of that cause (the report of dependencypage). Oracle:
/// specification -- the graph job of stage 1 holds the index's page to its
/// writing and names each row that differs with the column and the source
/// it is written from; written again and staged, no row of the page is a
/// finding.
#[test]
fn a_lock_moved_without_the_page_reds_the_graph_job_at_the_row_and_its_source() {
    let regex = "regex = { workspace = true }";
    let repository = Repository::standing_in(regex, "", "", "", true);
    let cargo = repository.cargo(&[]);
    let cargo = &Program::new(cargo);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(at_the_page(&graph), Vec::<String>::new(), "{}", graph.log);
    repository.write(
        "stand-ins/regex/Cargo.toml",
        &STAND_INS[2]
            .1
            .replace("1.13.2", "1.14.0")
            .replace("Apache-2.0", "MIT"),
    );
    repository.lock(".");
    repository.git(&["add", "-A"]);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(
        at_the_page(&graph),
        [
            "docs/dependencies.md: `regex` (Linked by a member): Version held `1.13.2`, written \
             `1.14.0`, from Cargo.lock and fuzz/Cargo.lock; Licence held `Apache-2.0`, written \
             `MIT`, from the licences cargo metadata reads"
        ],
        "{}",
        graph.log
    );
    assert!(
        graph.log.contains(
            "docs/dependencies.md is not what the index's sources write: write it again with \
             `cargo xtask build generated dependencies` and stage it"
        ),
        "{}",
        graph.log
    );
    // Written again and staged: held. Written and not staged: the index's
    // page is judged, never the working tree's.
    repository.paged();
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(at_the_page(&graph), Vec::<String>::new(), "{}", graph.log);
    std::fs::write(repository.root().join("docs/dependencies.md"), "by hand\n").expect("written");
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(at_the_page(&graph), Vec::<String>::new(), "{}", graph.log);
    // A page the index does not hold is a finding of its own.
    repository.git(&["rm", "-q", "-f", "--cached", "docs/dependencies.md"]);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(
        at_the_page(&graph),
        ["docs/dependencies.md: not there as a file that can be read"],
        "{}",
        graph.log
    );
}

/// Verifies: REQ-DEP-19, STD-STRUCT-15. Technique: breaker, two blocks on
/// one base that each add a member's use of one dependency and write the
/// page for their own tree, folded into one tree that keeps one block's
/// page -- the class of 19 of the 67 stage-2 reds of the page's test between
/// 2026-12-26 and 12-30, a QA line's top pinned with such a page, and the
/// fixture of that cause (the report of dependencypage). Oracle:
/// specification -- the fold's tree reds the graph job at the row, its `Used
/// by` held as either block wrote it and written with both blocks' members,
/// from the manifests; written again for the fold and staged, no row of the
/// page is a finding.
#[test]
fn a_fold_that_keeps_one_block_s_page_reds_the_graph_job_at_the_users_both_blocks_moved() {
    let regex = "regex = { workspace = true }";
    let repository = Repository::standing_in(regex, "", "", "", true);
    let cargo = &Program::new(repository.cargo(&[]));
    let page = repository.root().join("docs/dependencies.md");
    let uses = |alpha: &str, helper: &str| {
        for (name, sentence, with) in [
            ("atomos-alpha", "The library.", alpha),
            ("atomos-helper", "A helper.", helper),
        ] {
            let more = format!("\n[dependencies]\n{with}\n");
            let path = format!("crates/{name}/Cargo.toml");
            repository.write(&path, &member(name, "foundation", sentence, &more));
        }
        repository.lock(".");
        repository.git(&["add", "-A"]);
    };
    // Each block on the base, its page written for its own tree.
    let mut pages = Vec::new();
    for (alpha, helper) in [(regex, ""), ("", regex)] {
        uses(alpha, helper);
        repository.paged();
        pages.push(std::fs::read(&page).expect("the block's page"));
    }
    // The fold: both blocks' members, the lock written for them, and the
    // page as one block or the other wrote it.
    uses(regex, regex);
    for (held, users) in pages.iter().zip(["alpha, cli", "cli, helper"]) {
        std::fs::write(&page, held).expect("written");
        repository.git(&["add", "docs/dependencies.md"]);
        let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
        assert_eq!(
            at_the_page(&graph),
            [format!(
                "docs/dependencies.md: `regex` (Linked by a member): Used by held `{users}`, \
                 written `alpha, cli, helper`, from the manifests"
            )],
            "{}",
            graph.log
        );
    }
    repository.paged();
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(at_the_page(&graph), Vec::<String>::new(), "{}", graph.log);
}

/// Verifies: REQ-DEP-19. Technique: error guessing, a tree whose tables
/// cannot be read -- its lock gone from the index -- while Cargo still says
/// both graphs. Oracle: specification -- the page is not held where the
/// tables cannot be read: that is C-DEPS-1's finding, said once by the
/// rules, and the graph job says nothing of the page.
#[test]
fn a_tree_whose_tables_cannot_be_read_leaves_its_page_unjudged() {
    let repository = Repository::new();
    repository.git(&["rm", "-q", "--cached", "Cargo.lock"]);
    let cargo = repository.cargo(&[("@METADATA@", "ghost"), ("@METADATA_FUZZ@", "ghost")]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    let ghosts = ["Cargo.lock", "fuzz/Cargo.lock"].map(|lock| {
        format!(
            "ghost 0.1.0 from /nowhere/ghost/Cargo.toml in {lock}: built from a path, and no \
             member of the workspace under crates/"
        )
    });
    // Both graphs said: the page is reached, and the tables are not read.
    for ghost in &ghosts {
        assert!(
            graph
                .failed
                .iter()
                .any(|failed| failed.starts_with(ghost.as_str())),
            "{ghost}: {}",
            graph.log
        );
    }
    assert!(
        !graph.log.contains("docs/dependencies.md"),
        "the page is said: {}",
        graph.log
    );
}

/// Verifies: REQ-CI-499 (cargo-machete over the crates a change touched;
/// the rulescost2 block). Technique: state-transition over the repository,
/// a member flat, one in a domain's folder and one in a component's as the
/// move lays them: no commit, a clean tree, a staged change to one crate,
/// then to the placed ones as well, asked narrow as the commit tier asks
/// it. Oracle: specification -- every crate where there is no ancestor on
/// develop or the tree is clean, the touched crates alone otherwise,
/// wherever the manifests lay them, and the fuzz targets always, each run
/// saying which.
#[test]
fn machete_in_the_commit_tier_judges_the_crates_a_change_touched() {
    let repository = Repository::new();
    with_placed_members(&repository);
    let cargo = &Program::new(repository.cargo(&[]));
    let run = || narrow(deps::Job::Machete, &repository, cargo, Given::default());
    let last = || repository.calls("machete").pop().unwrap_or_default();
    let baseless = run();
    assert_eq!(baseless.outcome, Outcome::Passed, "{}", baseless.log);
    assert!(
        baseless.log.contains("no ancestor on develop"),
        "{}",
        baseless.log
    );
    assert!(last().contains("/crates "), "{}", last());
    repository.commit("develop");
    repository.git(&["branch", "develop"]);
    let clean = run();
    assert!(clean.log.contains("the tree is clean"), "{}", clean.log);
    repository.write("crates/atomos-alpha/src/lib.rs", "pub fn f() {}\n");
    repository.git(&["add", "."]);
    let touched = run();
    assert_eq!(touched.outcome, Outcome::Passed, "{}", touched.log);
    assert!(
        touched.log.contains("1 package(s) judged"),
        "{}",
        touched.log
    );
    let called = last();
    assert!(
        called.starts_with("machete --with-metadata ")
            && called.contains("/crates/atomos-alpha ")
            && !called.contains("atomos-cli")
            && !called.contains("atomos-beta")
            && !called.contains("atomos-gamma")
            && called.ends_with("/fuzz"),
        "{called}"
    );
    for (name, place) in PLACED {
        repository.write(
            &format!("crates/{place}/{name}/src/lib.rs"),
            "pub fn g() {}\n",
        );
    }
    repository.git(&["add", "."]);
    let all = run();
    assert_eq!(all.outcome, Outcome::Passed, "{}", all.log);
    assert!(all.log.contains("3 package(s) judged"), "{}", all.log);
    let called = last();
    assert!(
        called.contains("/crates/atomos-alpha ")
            && PLACED
                .iter()
                .all(|(name, place)| called.contains(&format!("/crates/{place}/{name} ")))
            && !called.contains("atomos-cli"),
        "{called}"
    );
    let shared = deps::shared(&repository.root()).expect("the run's files");
    assert!(
        shared
            .path()
            .join("crates/atomos-alpha/src/lib.rs")
            .is_file()
    );
    drop(shared);
    repository.git(&["rm", "-q", "-r", "--cached", "crates"]);
    let unlisted = run();
    assert!(
        unlisted
            .failed
            .iter()
            .any(|why| why.contains("could not be listed")),
        "{}",
        unlisted.log
    );
    repository.git(&["rm", "-q", "--cached", "rust-toolchain.toml"]);
    let unpinned = run();
    assert!(
        matches!(unpinned.outcome, Outcome::Failed(_)),
        "{}",
        unpinned.log
    );
}

/// The gate's word that develop has no open red of the shipped programs'
/// job: its commit, named by the branch.
const CLEAR: Given<'static> = Given {
    named: None,
    green: None,
    clear: Some("develop"),
};

/// `job` over `repository` with the test's `cargo`, asked as the commit
/// tier asks it: narrow, the gate handing `given`.
fn narrow(job: deps::Job, repository: &Repository, cargo: &Program, given: Given<'_>) -> Judged {
    let advisories = Ok(current("/db"));
    judged(repository, |root, log| {
        deps::run(job, root, cargo, log, &advisories, Some(given))
    })
}

/// Whether the shipped programs' narrow job over `repository` asked
/// cargo-deny, having passed and said `said`.
fn narrow_judging(repository: &Repository, cargo: &Program, said: &str) -> bool {
    let before = repository.calls("deny").len();
    let run = narrow(deps::Job::Shipped, repository, cargo, CLEAR);
    assert_eq!(run.outcome, Outcome::Passed, "{}", run.log);
    assert!(run.log.contains(said), "{said}: {}", run.log);
    repository.calls("deny").len() > before
}

/// `repository` as its HEAD holds it, nothing staged or beside.
fn undone_in(repository: &Repository) {
    repository.git(&["reset", "-q", "--hard", "HEAD"]);
    repository.git(&["clean", "-q", "-f", "-d"]);
}

/// `repository` with cargo-deny's row in its list of tools, the driver and
/// a crate the driver links from the workspace -- the job's own code, both
/// -- locked and committed as `develop`: the list of tools written.
fn driven(repository: &Repository) -> String {
    let tools = format!(
        "{TOOLS}cargo\tcargo-deny\t0.20.2\tdeps\tcrates/atomos-ci/src/deps/mod.rs (deny)\tthe \
         shipped programs' graphs\n"
    );
    repository.write("ci/tools.tsv", &tools);
    for (path, text) in [
        (
            "Cargo.toml",
            root(
                "\"crates/atomos-alpha\", \"crates/atomos-beta\", \"crates/atomos-ci\", \
                 \"crates/atomos-cli\"",
                "\n[workspace.dependencies]\natomos-beta = { path = \"crates/atomos-beta\" }\n",
            ),
        ),
        (
            "crates/atomos-ci/Cargo.toml",
            member(
                "atomos-ci",
                "foundation",
                "The driver.",
                "\n[dependencies]\natomos-beta = { workspace = true }\n",
            ),
        ),
        ("crates/atomos-ci/src/lib.rs", String::new()),
        (
            "crates/atomos-beta/Cargo.toml",
            member("atomos-beta", "foundation", "A crate the driver links.", ""),
        ),
        ("crates/atomos-beta/src/lib.rs", String::new()),
    ] {
        repository.write(path, &text);
    }
    repository.lock(".");
    repository.git(&["add", "."]);
    repository.commit("develop");
    repository.git(&["branch", "develop"]);
    tools
}

/// Verifies: REQ-DEP-299 (the shipped programs' graphs stand on their base's
/// verdict where nothing it rests on moved; manifestreads, roadmap M0.213 step
/// 2). Technique: state transition over the repository -- no develop, a clean
/// tree, then a staged change of each kind the verdict does or does not rest
/// on, each undone before the next. Oracle: specification -- no program judged,
/// the base said, where only a Rust file's contents or a part of the list of
/// tools other than cargo-deny's row moved; every program judged, what moved
/// said, otherwise; cargo-deny handed each program's Rust empty and the other
/// tools theirs whole.
#[test]
fn the_shipped_graphs_stand_on_their_base_where_nothing_they_rest_on_moved() {
    let repository = Repository::new();
    let cargo = &Program::new(repository.cargo(&[]));
    let judging = |said: &str| narrow_judging(&repository, cargo, said);
    let undone = || undone_in(&repository);
    assert!(judging(
        "every program judged: the tree has no ancestor on develop"
    ));
    let tools = driven(&repository);
    assert!(judging("every program judged: the tree is clean"));
    // cargo-deny is handed the program's Rust empty, the workspace's
    // cargo-deny its whole.
    let sizes = std::fs::read_to_string(repository.path("sizes")).expect("the sizes");
    assert!(sizes.lines().all(|line| line == "deny 0"), "{sizes}");
    let deny = judged(&repository, |root, log| {
        deps::deny(root, cargo, log, false, true)
    });
    assert_eq!(deny.outcome, Outcome::Passed, "{}", deny.log);
    let sizes = std::fs::read_to_string(repository.path("sizes")).expect("the sizes");
    assert_eq!(sizes.lines().last(), Some("deny 13"), "{sizes}");
    // A Rust file's contents alone: its base's verdict stands.
    let standing = "no program judged: against ";
    repository.write("crates/atomos-cli/src/main.rs", "fn main() { f() }\n");
    repository.git(&["add", "."]);
    assert!(!judging(standing));
    undone();
    // A Rust file added or removed, a manifest, the lock, a configuration,
    // the pin, a toolchain file anywhere, the driver's code and a crate's it
    // links: every program judged.
    for (path, text) in [
        ("crates/atomos-cli/src/bin/other.rs", Some("fn main() {}\n")),
        ("crates/atomos-alpha/src/lib.rs", None),
        (
            "crates/atomos-cli/Cargo.toml",
            Some(&*format!("{}\n# moved\n", cli())),
        ),
        ("Cargo.lock", Some("# moved\n")),
        ("ci/deny-shipped.toml", Some("[bans]\n")),
        ("deny.toml", Some("# moved\n")),
        ("rust-toolchain.toml", Some(&*format!("{PIN}# moved\n"))),
        ("crates/atomos-ci/src/lib.rs", Some("// moved\n")),
        ("crates/atomos-ci/src/deps/mod.rs", Some("// moved\n")),
        ("crates/atomos-beta/src/lib.rs", Some("// moved\n")),
    ] {
        match text {
            Some(text) => {
                repository.write(path, text);
                repository.git(&["add", "-f", path]);
            }
            None => repository.git(&["rm", "-q", path]),
        }
        let status = if text.is_none() { "D" } else { "" };
        assert!(judging(&format!("{path} ({status}")), "{path}");
        undone();
    }
    // The list of tools: another row moved stands, cargo-deny's judges.
    repository.write(
        "ci/tools.tsv",
        &format!("{tools}package\tcurl\t-\tall\tci/host-setup.sh\tthe network\n"),
    );
    repository.git(&["add", "."]);
    assert!(!judging(standing));
    undone();
    repository.write(
        "ci/tools.tsv",
        &tools.replace("cargo-deny\t0.", "cargo-deny\t9."),
    );
    repository.git(&["add", "."]);
    assert!(judging("ci/tools.tsv (M)"));
}

/// Verifies: REQ-DEP-299 (the coordinator's ruling of 2027-01-01 on
/// manifestreads' review, decision 1 (a)). Technique: decision table over
/// what the gate hands -- nothing, a clearance of a name that is no
/// commit, one of an object that is no commit, develop's clearance, the
/// base recorded green -- over a change that moved nothing the verdict
/// rests on. Oracle: specification -- the job stands only on a base whose
/// own verdict is known green, and otherwise judges every program, saying
/// why.
#[test]
fn the_shipped_graphs_stand_only_on_a_base_whose_own_verdict_is_known_green() {
    let repository = Repository::new();
    let cargo = &Program::new(repository.cargo(&[]));
    driven(&repository);
    repository.write("crates/atomos-cli/src/main.rs", "fn main() { f() }\n");
    repository.git(&["add", "."]);
    assert!(
        narrow(deps::Job::Shipped, &repository, cargo, CLEAR)
            .log
            .contains("no program judged: against ")
    );
    // No word, or a word of what is no commit: every program judged (a
    // commit that is not the base: `deps::tests`).
    let unvouched = "the change moved nothing the verdict rests on, but the gate names that \
                     commit neither recorded green (ATOMOS_GREEN_BASE) nor clear of an open red \
                     of this job (ATOMOS_SHIPPED_CLEAR)";
    for clear in [None, Some("nowhere"), Some("HEAD~0:Cargo.toml")] {
        let run = narrow(
            deps::Job::Shipped,
            &repository,
            cargo,
            Given { clear, ..CLEAR },
        );
        assert!(
            run.outcome == Outcome::Passed && run.log.contains(unvouched),
            "{clear:?}: {}",
            run.log
        );
    }
    let green = Given {
        named: Some("develop"),
        green: Some("develop"),
        clear: None,
    };
    let green = narrow(deps::Job::Shipped, &repository, cargo, green);
    assert!(
        green.log.contains("no program judged: against ") && green.log.contains("recorded green"),
        "{}",
        green.log
    );
}

/// Verifies: REQ-DEP-299 (manifestreads). Technique: fault injection over
/// the repository of [`driven`] -- a toolchain file below the pin, more
/// paths moved than the log names, the driver's manifest gone from the
/// index, a workspace manifest of no TOML, the base's tree gone from the
/// objects, no pin. Oracle: specification -- every program judged, what
/// moved or why said; a toolchain file or no pin its finding.
#[test]
fn the_shipped_graphs_are_judged_where_what_they_rest_on_cannot_be_compared() {
    let repository = Repository::new();
    let cargo = &Program::new(repository.cargo(&[]));
    let run = || narrow(deps::Job::Shipped, &repository, cargo, CLEAR);
    let judging = |said: &str| narrow_judging(&repository, cargo, said);
    let undone = || undone_in(&repository);
    driven(&repository);
    // A toolchain file beside the pin, below it: every program judged, and
    // the file is its finding.
    repository.write("crates/atomos-cli/rust-toolchain", "nightly\n");
    repository.git(&["add", "."]);
    let toolchain = run();
    assert!(
        matches!(toolchain.outcome, Outcome::Failed(_))
            && toolchain
                .log
                .contains("crates/atomos-cli/rust-toolchain (A)"),
        "{}",
        toolchain.log
    );
    undone();
    // More paths moved than the log names: the count said, the rest left.
    for crate_ in 0..9 {
        repository.write(
            &format!("crates/atomos-cli/src/bin/p{crate_}.rs"),
            "fn main() {}\n",
        );
    }
    repository.git(&["add", "."]);
    assert!(judging(
        "moved 9 path(s) the verdict rests on: crates/atomos-cli/src/bin/p0.rs (A)"
    ));
    let many = run();
    assert!(
        many.log.contains("p7.rs (A), ...") && !many.log.contains("p8.rs (A)"),
        "{}",
        many.log
    );
    undone();
    // The driver's manifest gone from the index: its code cannot be found,
    // and every program is judged.
    let unfound = "every program judged: the job's own code could not be found: ";
    repository.git(&["rm", "-q", "--cached", "crates/atomos-ci/Cargo.toml"]);
    let driverless = run();
    assert!(
        driverless.log.contains(&format!(
            "{unfound}crates/atomos-ci/Cargo.toml of the index could not be read"
        )),
        "{}",
        driverless.log
    );
    repository.git(&["add", "crates/atomos-ci/Cargo.toml"]);
    repository.write("Cargo.toml", "[workspace\n");
    repository.git(&["add", "Cargo.toml"]);
    let unparsed = run();
    assert!(
        unparsed.log.contains(&format!(
            "{unfound}Cargo.toml of the index is refused by the one reader of a manifest"
        )),
        "{}",
        unparsed.log
    );
    undone();
    // The base's tree gone from the objects: what moved cannot be read.
    repository.write("crates/atomos-cli/src/main.rs", "fn main() { f() }\n");
    repository.git(&["add", "."]);
    repository.commit("a line");
    repository.write("crates/atomos-cli/src/main.rs", "fn main() { g() }\n");
    repository.git(&["add", "."]);
    let tree = repository.output(&["rev-parse", "develop^{tree}"]);
    let object = repository
        .root()
        .join(".git/objects")
        .join(&tree[..2])
        .join(&tree[2..]);
    std::fs::remove_file(&object).expect("the base's tree removed");
    let unread = run();
    assert!(
        unread
            .log
            .contains("every program judged: what the change moved against ")
            && unread.log.contains(" could not be read: "),
        "{}",
        unread.log
    );
    undone();
    // No pin: every program judged, and the pin is its finding.
    repository.git(&["rm", "-q", "--cached", "rust-toolchain.toml"]);
    let unpinned = run();
    assert!(
        matches!(unpinned.outcome, Outcome::Failed(_)),
        "{}",
        unpinned.log
    );
}

/// Verifies: REQ-DEP-1 (manifestreads, what a check would no longer see
/// (b)): where a change of the workspace's manifest leaves rustfmt nothing
/// to judge, `cargo fmt` does not run, and the graph's job is what holds
/// that Cargo accepts every member's manifest. Technique: fault injection,
/// a member naming a key of `[workspace.dependencies]` the change removed.
/// Oracle: specification -- the graph's job fails, saying Cargo could not
/// resolve the workspace.
#[test]
fn a_member_naming_a_removed_workspace_dependency_fails_the_graph() {
    let repository = Repository::new();
    let cargo = &Program::new(repository.cargo(&[]));
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        &member(
            "atomos-alpha",
            "foundation",
            "The library.",
            "\n[dependencies]\ngone = { workspace = true }\n",
        ),
    );
    repository.git(&["add", "."]);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert!(
        graph.failed.iter().any(|finding| finding
            .starts_with("what workspace resolves could not be said")
            && finding.contains("failed to load manifest for workspace member")
            && finding.contains("crates/atomos-alpha")),
        "{}",
        graph.log
    );
}

/// Verifies: REQ-DEP-299 (manifestreads). Technique: equivalence
/// partitioning over `ci/deny-shipped.toml`'s tables -- the ones the job
/// knows, a table cargo-deny reads the sources by, a key the job does not
/// know, a file of no TOML. Oracle: specification -- what it holds said,
/// or the job failed before any graph is judged, naming the file.
#[test]
fn the_shipped_graphs_configuration_holds_only_what_the_job_knows() {
    let repository = Repository::new();
    let cargo = &Program::new(repository.cargo(&[]));
    repository.write(
        "ci/deny-shipped.toml",
        "[graph]\ntargets = [\"x86_64-unknown-linux-gnu\"]\n\n[bans]\nmultiple-versions = \"allow\"\ndeny = [{ crate = \"regex\", wrappers = [\"tss-esapi\"], reason = \"why\" }, { crate = \"openssl-src\" }]\n\n[[bans.features]]\ncrate = \"clap_builder\"\ndeny = [\"color\"]\nreason = \"why\"\n",
    );
    repository.git(&["add", "."]);
    let held = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(held.outcome, Outcome::Passed, "{}", held.log);
    assert!(
        held.log.contains(
            "ci/deny-shipped.toml refuses the crates regex (but beneath tss-esapi); openssl-src \
             and the features clap_builder: color, on the targets x86_64-unknown-linux-gnu, more \
             than one version allow"
        ),
        "{}",
        held.log
    );
    for text in [
        "[bans.build]\nexecutables = \"deny\"\n",
        "[bans]\nskip-tree = []\n",
        "[advisories]\n",
        "[bans\n",
    ] {
        repository.write("ci/deny-shipped.toml", text);
        repository.git(&["add", "."]);
        let before = repository.calls("deny").len();
        let refused = judged(&repository, |root, log| deps::shipped(root, cargo, log));
        assert!(
            refused.failed.len() == 1
                && refused.failed[0].starts_with(
                    "ci/deny-shipped.toml holds what the shipped programs' job does not read"
                ),
            "{text}: {}",
            refused.log
        );
        assert_eq!(repository.calls("deny").len(), before, "{text}");
    }
    // Gone from the index: the job fails, judging no graph.
    repository.git(&["rm", "-q", "--cached", "ci/deny-shipped.toml"]);
    let gone = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert!(
        gone.failed.len() == 1
            && gone.failed[0].starts_with("ci/deny-shipped.toml could not be read: "),
        "{}",
        gone.log
    );
    let minimal = "[bans]\n";
    repository.write("ci/deny-shipped.toml", minimal);
    repository.git(&["add", "."]);
    let said = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert!(
        said.log.contains(
            "refuses the crates none and the features none, on the targets none, more than one \
             version as cargo-deny takes it"
        ),
        "{}",
        said.log
    );
}

/// Verifies: REQ-DEP-1, REQ-DEP-7. Technique: fault injection, a member
/// added and the lock not written again. Oracle: specification -- the
/// graph's one finding, the shipped job stopping at its first program with
/// what cargo-deny said, both locks' bytes.
#[test]
fn a_lock_that_no_longer_fits_is_one_finding_and_never_rewritten() {
    let repository = Repository::new();
    repository.write(
        "Cargo.toml",
        &root(
            "\"crates/atomos-alpha\", \"crates/atomos-beta\", \"crates/atomos-cli\"",
            "\n[workspace.dependencies]\natomos-beta = { path = \"crates/atomos-beta\" }\n",
        ),
    );
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        &member(
            "atomos-alpha",
            "foundation",
            "The library.",
            "\n[dependencies]\natomos-beta = { workspace = true }\n",
        ),
    );
    repository.write(
        "crates/atomos-beta/Cargo.toml",
        &member("atomos-beta", "foundation", "Another.", ""),
    );
    repository.write("crates/atomos-beta/src/lib.rs", "");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[("@SHIPPED@", "broken")]);
    let cargo = &Program::cargo_at(cargo);
    let locks = repository.locks();
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(graph.failed.len(), 1, "{:?}", graph.failed);
    assert!(
        graph.failed[0].starts_with(
            "what workspace resolves could not be said (decisions 0103, 0149): cargo metadata could not say what workspace resolves: error:"
        ),
        "{:?}",
        graph.failed
    );
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(
        shipped.failed,
        [
            "cargo deny could not judge atomos-cli's graph: error: cannot update the lock file because --frozen was passed to prevent this"
        ]
    );
    assert_eq!(
        repository.locks(),
        locks,
        "the lock is judged, never rewritten"
    );
}

/// Verifies: REQ-DEP-4, REQ-DEP-278. Technique: equivalence partitions over what
/// cargo-deny refuses in a shipped program's graph -- a feature and two
/// crates at once, one of them said twice. Oracle: specification
/// (decisions 0156 and 0437) -- the feature said once for the program, and
/// each crate once by its own name.
#[test]
fn a_crate_and_a_feature_refused_in_what_ships_are_each_said_once() {
    let repository = Repository::new();
    let cargo = repository.cargo(&[("@SHIPPED@", "refused")]);
    let cargo = &Program::new(cargo);
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(
        shipped.failed,
        [
            "atomos-cli, a program a release ships, turns on a feature ci/deny-shipped.toml refuses (decision 0156): cargo tree -e features -i <crate> -p atomos-cli names what asks for it; atomos-output alone decides whether a terminal is coloured",
            "atomos-cli, a program a release ships, has regex in its graph as a release builds it, build scripts' dependencies too, and ci/deny-shipped.toml refuses it there (its entry says why): cargo tree -e no-dev -i regex -p atomos-cli names what brings it in",
            "atomos-cli, a program a release ships, has tss-esapi in its graph as a release builds it, build scripts' dependencies too, and ci/deny-shipped.toml refuses it there (its entry says why): cargo tree -e no-dev -i tss-esapi -p atomos-cli names what brings it in",
        ],
        "{}",
        shipped.log
    );
}

/// Verifies: REQ-DEP-4, REQ-DEP-7. Technique: equivalence
/// partitions over what a tool says as it fails -- coded diagnostics, an
/// error without a code, nothing. Oracle: specification -- the shipped job
/// names the program; the deny job each diagnostic once; a tool without a
/// code its last error; one that says none points to its output.
#[test]
fn a_banned_feature_and_each_coded_diagnostic_are_named_once() {
    let repository = Repository::new();
    let cargo = repository.cargo(&[
        ("@SHIPPED@", "banned"),
        ("@DENY@", "banned"),
        ("@DENY_FUZZ@", "broken"),
        ("@AUDIT@", "broken"),
        ("@MACHETE@", "unsaid"),
    ]);
    let cargo = &Program::cargo_at(cargo);
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(shipped.failed.len(), 1, "{:?}", shipped.failed);
    assert!(
        shipped.failed[0].starts_with(
            "atomos-cli, a program a release ships, turns on a feature ci/deny-shipped.toml refuses (decision 0156)"
        ),
        "{:?}",
        shipped.failed
    );
    let deny = judged(&repository, |root, log| {
        deps::deny(root, cargo, log, false, true)
    });
    assert_eq!(
        deny.failed,
        [
            "cargo deny: error[feature-banned]: feature 'color' for crate 'clap_builder = 4.6.7' is explicitly denied"
        ]
    );
    assert_eq!(
        deny.outcome,
        Outcome::Failed("cargo deny failed".to_owned())
    );
    let fuzz = judged(&repository, |root, log| {
        deps::deny(root, cargo, log, true, true)
    });
    assert_eq!(
        fuzz.failed,
        [
            "cargo deny (fuzz) failed: error: cannot update the lock file because --frozen was passed to prevent this"
        ]
    );
    let audit = judged(&repository, |root, log| {
        deps::audit(root, cargo, log, &Ok(current("/db/advisory-db-0123")))
    });
    assert_eq!(
        audit.failed,
        [
            "cargo audit failed: error: cannot update the lock file because --frozen was passed to prevent this"
        ]
    );
    let machete = judged(&repository, |root, log| deps::machete(root, cargo, log));
    assert_eq!(
        machete.failed,
        ["cargo machete failed; what it said is above"]
    );
    assert!(
        machete
            .log
            .contains("atomos-alpha -- ./crates/atomos-alpha/Cargo.toml: serde")
    );
}

/// Verifies: REQ-CI-15. Technique: equivalence partitions, no current
/// snapshot. Oracle: specification -- the audit's finding with the command
/// that refreshes it, no audit started, cargo-deny asked without
/// advisories.
#[test]
fn without_a_current_snapshot_the_advisories_are_not_judged_and_the_rest_is() {
    let repository = Repository::new();
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let audit = judged(&repository, |root, log| {
        deps::audit(
            root,
            cargo,
            log,
            &Err(NotCurrent::Placeless(Kind::Advisories)),
        )
    });
    assert_eq!(
        audit.failed,
        [
            "the advisories are not judged: the advisory snapshot: neither its variable nor HOME is set; refresh it with cargo xtask schedule run advisory-snapshot"
        ]
    );
    assert_eq!(repository.calls("audit"), Vec::<String>::new());
    let deny = judged(&repository, |root, log| {
        deps::deny(root, cargo, log, false, false)
    });
    assert_eq!(deny.outcome, Outcome::Passed, "{}", deny.log);
    assert_eq!(
        repository.calls("deny"),
        ["deny --frozen --color never check bans licenses sources"]
    );
}

/// Verifies: REQ-DEP-2, REQ-DEP-24. Technique: equivalence partitions, a
/// class per cause -- a [patch] table in a manifest (Cargo's configuration
/// is its own test's), a path outside crates/, a licence none of atomos's, a GPL
/// member unattributed, its text missing. Oracle:
/// specification -- the graph's findings, one per cause.
#[test]
fn a_source_no_rule_allows_and_a_licence_outside_the_rule_are_each_found() {
    let repository = Repository::new();
    repository.write(
        "Cargo.toml",
        &root(
            "\"crates/atomos-alpha\", \"crates/atomos-cli\", \"elsewhere\"",
            "\n[patch.crates-io]\n",
        ),
    );
    repository.write(
        "elsewhere/Cargo.toml",
        &member("elsewhere", "foundation", "Elsewhere.", ""),
    );
    repository.write("elsewhere/src/lib.rs", "");
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\nedition.workspace = true\nlicense = \"GPL-3.0-or-later\"\npublish.workspace = true\nversion.workspace = true\n",
    );
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &cli().replace("license.workspace = true", "license = \"MIT\""),
    );
    repository.lock(".");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    let wanted = [
        "LICENSES/GPL-3.0-or-later.txt is missing, and 1 crate(s) or program(s) are under it: atomos-alpha (§11)",
        "workspace: atomos-cli is licensed \"MIT\", none of",
        "workspace: atomos-alpha is licensed GPL-3.0-or-later and has no ATTRIBUTION.md",
        "Cargo.toml has a [patch] table, which no rule allows (decision 0149)",
        "elsewhere 0.1.0 from ",
    ];
    for want in wanted {
        assert_eq!(
            graph
                .failed
                .iter()
                .filter(|line| line.starts_with(want))
                .count(),
            1,
            "{want}: {:#?}",
            graph.failed
        );
    }
    assert_eq!(graph.failed.len(), wanted.len(), "{:#?}", graph.failed);
}

/// Verifies: REQ-DEP-1, REQ-DEP-2. Technique: equivalence partitioning
/// over where a change stands -- staged and taken back in the working
/// tree, or written and never staged. Oracle: specification -- the index
/// is judged, and what Cargo and the tools were handed is the index's.
#[test]
fn the_jobs_judge_what_the_index_holds_and_never_the_working_tree() {
    // A member built from a path outside crates/, staged, then taken back
    // in the working tree: the commit would hold it.
    let repository = Repository::new();
    let staged = root(
        "\"crates/atomos-alpha\", \"crates/atomos-cli\", \"elsewhere\"",
        "",
    );
    let clean = std::fs::read_to_string(repository.root().join("Cargo.toml")).expect("read");
    let lock = std::fs::read(repository.root().join("Cargo.lock")).expect("read");
    repository.write("Cargo.toml", &staged);
    repository.write(
        "elsewhere/Cargo.toml",
        &member("elsewhere", "foundation", "Elsewhere.", ""),
    );
    repository.write("elsewhere/src/lib.rs", "");
    repository.lock(".");
    repository.git(&["add", "."]);
    repository.write("Cargo.toml", &clean);
    std::fs::write(repository.root().join("Cargo.lock"), &lock).expect("written");
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert!(
        graph.failed.len() == 1 && graph.failed[0].starts_with("elsewhere 0.1.0 from "),
        "{:#?}",
        graph.failed
    );
    // Written and never staged: a manifest's [patch], a configuration of
    // Cargo's, a member's licence. The index holds none, so no job sees
    // one, and every tool is handed the index's files out of the
    // repository.
    let repository = Repository::new();
    repository.write(
        "Cargo.toml",
        &root(
            "\"crates/atomos-alpha\", \"crates/atomos-cli\"",
            "\n[patch.crates-io]\n",
        ),
    );
    repository.write(".cargo/config.toml", "[patch.crates-io]\n");
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &cli().replace("license.workspace = true", "license = \"MIT\""),
    );
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    for fuzz in [false, true] {
        let deny = judged(&repository, |root, log| {
            deps::deny(root, cargo, log, fuzz, false)
        });
        assert_eq!(deny.outcome, Outcome::Passed, "{}", deny.log);
    }
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(shipped.outcome, Outcome::Passed, "{}", shipped.log);
    let machete = judged(&repository, |root, log| deps::machete(root, cargo, log));
    assert_eq!(machete.outcome, Outcome::Passed, "{}", machete.log);
    let audit = judged(&repository, |root, log| {
        deps::audit(root, cargo, log, &Ok(current("/db")))
    });
    assert_eq!(audit.outcome, Outcome::Passed, "{}", audit.log);
    let calls = std::fs::read_to_string(repository.path("calls")).expect("the calls");
    let within = repository.root().display().to_string();
    for call in calls.lines() {
        assert!(!call.contains(&within), "handed the working tree: {call}");
    }
    let places = std::fs::read_to_string(repository.path("places")).expect("the places");
    assert_eq!(places.lines().count(), calls.lines().count(), "{places}");
    for place in places.lines() {
        assert!(
            !place.starts_with(&within) && place.contains("atomos-ci-index-"),
            "run in {place}"
        );
    }
}

/// Verifies: REQ-DEP-7, REQ-DEP-8. Technique: syntax -- a policy that is no
/// TOML, the fuzz targets' manifest not in
/// the index, Cargo's answers out of their form or unsaid, assets that name
/// no program, a root manifest that is no TOML. Oracle: specification --
/// the graph's and the shipped job's findings, one per cause.
#[test]
fn files_the_jobs_cannot_read_are_each_one_finding() {
    let repository = Repository::new();
    repository.write("deny.toml", "[licenses\n");
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &member("atomos-cli", "cli", "The program.", ""),
    );
    repository.git(&["add", "."]);
    repository.git(&["rm", "-q", "--cached", "fuzz/Cargo.toml"]);
    let cargo = repository.cargo(&[("@METADATA@", "junk"), ("@METADATA_FUZZ@", "mute")]);
    let cargo = &Program::cargo_at(cargo);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    let wanted = [
        "what workspace resolves could not be said (decisions 0103, 0149): cargo metadata's answer for workspace is not in its form: it is no JSON, at line 1, column ",
        "what fuzz resolves could not be said (decisions 0103, 0149): cargo metadata could not say what fuzz resolves: warning: nothing resolved",
        "the licence rule: deny.toml is no TOML: ",
        "fuzz/Cargo.toml is not there, and the sources of the crates are read from it (decision 0149)",
    ];
    for want in wanted {
        assert_eq!(
            graph
                .failed
                .iter()
                .filter(|line| line.starts_with(want))
                .count(),
            1,
            "{want}: {:#?}",
            graph.failed
        );
    }
    assert_eq!(graph.failed.len(), wanted.len(), "{:#?}", graph.failed);
    // An answer out of form is said by its fault's kind and place, never by
    // its own words.
    assert!(
        graph
            .failed
            .iter()
            .all(|line| !line.contains("not the answer")),
        "{:#?}",
        graph.failed
    );
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(
        shipped.failed,
        [
            "the programs a release ships could not be read: the Debian package's assets name no program the workspace builds"
        ]
    );
    repository.write("Cargo.toml", "[workspace\n");
    repository.git(&["add", "Cargo.toml"]);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(
        graph
            .failed
            .iter()
            .filter(|line| line.starts_with("Cargo.toml is no TOML ("))
            .count(),
        1,
        "{:#?}",
        graph.failed
    );
}

/// Verifies: REQ-DEP-7. Technique: equivalence partitions of the file the
/// cache epochs read, derived where a tree is put together, in a workspace
/// that builds them -- not there, other than cargo resolves, as cargo
/// resolves. Oracle: specification -- a stale copy is a finding, with the
/// change and the command that writes it, until the landing derives each
/// candidate (decision 0252, amended 2026-12-28; the coordinator's ruling
/// of 2026-12-28).
#[test]
fn a_derived_file_not_as_derived_fails_with_its_change_and_its_command() {
    const FILE: &str = DERIVED_FILE;
    let repository = derived_workspace();
    let job = || derived_job(&repository);
    let absent = job();
    assert_eq!(absent.failed.len(), 1, "{:#?}", absent.failed);
    assert!(
        absent.failed[0].starts_with(&format!(
            "{FILE} is not as derived: `cargo xtask build derived` writes it"
        )),
        "{:#?}",
        absent.failed
    );
    assert!(
        absent
            .log
            .contains("\n+ # @generated by `cargo xtask build features`, never by hand"),
        "{}",
        absent.log
    );
    assert!(
        matches!(&absent.outcome, Outcome::Failed(said)
            if said == "1 finding(s) of the derived files"),
        "{:?}",
        absent.outcome
    );
    repository.write(FILE, "workspace\tatomos-alpha 0.0.9\t-\n");
    repository.git(&["add", FILE]);
    let stale = job();
    assert!(
        matches!(stale.outcome, Outcome::Failed(_)),
        "{:?}",
        stale.outcome
    );
    assert!(
        stale.log.contains("\n- workspace\tatomos-alpha 0.0.9\t-\n"),
        "{}",
        stale.log
    );
    // As derived: what the job derives, written back, holds.
    let derived = atomos_ci::features::generated(&repository.root(), &Program::new(CARGO))
        .expect("derived")
        .resolved;
    repository.write(FILE, &derived);
    repository.git(&["add", FILE]);
    let held = job();
    assert!(
        matches!(held.outcome, Outcome::Passed),
        "{:?}",
        held.outcome
    );
    assert_eq!(
        held.log,
        format!(
            "        {FILE} is as derived, byte for byte\n        {SET} is what the driver \
             derives, byte for byte\n"
        )
    );
    // The release set is judged, never derived: a changed one is refused,
    // the resolved features as derived beside it.
    repository.write(SET, "atomos-alpha\n");
    repository.git(&["add", SET]);
    let changed = job();
    assert!(
        changed.failed.len() == 1
            && changed.failed[0].starts_with(&format!(
                "{SET} is not what the driver derives from this workspace's lock, manifests and \
                 table of programs"
            )),
        "{:#?}",
        changed.failed
    );
}

/// The derived file of the deps stage's tests.
const DERIVED_FILE: &str = "crates/atomos-epoch/data/resolved-features.tsv";

/// The registry naming [`DERIVED_FILE`] derived.
const DERIVED_REGISTRY: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[derived:]\twhy\n\
                                crates/atomos-epoch/data/resolved-features.tsv\tcargo xtask \
                                build features\tCargo.lock\tderived: pure\tthe features\n";

/// The workspace with a crate that reads the resolved features, its
/// registry naming them derived and `.gitattributes` merging them so, and
/// no copy of the file: every file staged.
fn derived_workspace() -> Repository {
    let repository = Repository::new();
    repository.write(
        "Cargo.toml",
        &root(
            "\"crates/atomos-alpha\", \"crates/atomos-cli\", \"crates/atomos-epoch\"",
            "",
        ),
    );
    repository.write(
        "crates/atomos-epoch/Cargo.toml",
        &member("atomos-epoch", "build", "The epochs.", ""),
    );
    repository.write("crates/atomos-epoch/src/lib.rs", "");
    repository.write("ci/generated.tsv", DERIVED_REGISTRY);
    repository.write(
        ".gitattributes",
        &format!("{DERIVED_FILE} merge=atomos-derived\n"),
    );
    repository.lock(".");
    // The release set, judged beside the derived files and never derived,
    // as the driver derives it.
    let set = atomos_ci::features::generated(&repository.root(), &Program::new(CARGO))
        .expect("derived")
        .set;
    repository.write(SET, &set);
    repository.git(&["add", "."]);
    repository
}

/// The release set beside [`DERIVED_FILE`], which the same job judges.
const SET: &str = atomos_ci::release::set::PATH;

/// The deps stage's job of the derived files over `repository`.
fn derived_job(repository: &Repository) -> Judged {
    judged(repository, |root, log| {
        deps::derived(root, &Program::new(CARGO), log)
    })
}

/// Verifies: REQ-DEP-7. Technique: error guessing -- the table and
/// `.gitattributes` disagreeing, and a row whose derivation the program
/// does not run. Oracle: specification -- each a finding with its cause,
/// never a pass of what was not derived (decision 0252, amended
/// 2026-12-28).
#[test]
fn a_table_the_attribute_disagrees_with_and_a_derivation_not_run_fail() {
    const FILE: &str = DERIVED_FILE;
    let repository = derived_workspace();
    repository.write(".gitattributes", "");
    repository.git(&["add", ".gitattributes"]);
    let disagreeing = derived_job(&repository);
    assert_eq!(
        disagreeing.failed[0],
        format!(
            "{FILE} is derived (ci/generated.tsv), and .gitattributes names no \
             merge=atomos-derived for it: a pick would stop on it"
        ),
        "{:#?}",
        disagreeing.failed
    );
    repository.write(
        "ci/generated.tsv",
        &DERIVED_REGISTRY.replace("cargo xtask build features", "cargo xtask other"),
    );
    repository.git(&["add", "ci/generated.tsv"]);
    let underived = derived_job(&repository);
    assert_eq!(
        underived.failed,
        [format!(
            "{FILE}: `derived:` names `cargo xtask other`, which `cargo xtask build derived` does not \
             run: it runs cargo xtask build features"
        )]
    );
    assert!(
        matches!(&underived.outcome, Outcome::Failed(said)
            if said == "1 finding(s) of the derived files"),
        "{:?}",
        underived.outcome
    );
}

/// Verifies: REQ-DEP-8. Technique: state transition -- each tool's job
/// asked to end while its tool runs, as the driver ends the jobs still
/// running once one has failed; and a tool that ends of itself by a
/// signal. Oracle: specification -- the job asked to end is cancelled and
/// says no finding of a tool it did not let finish (row 101 of the open
/// reds: "cargo deny could not hold atomos-dyndns's graph" beside another
/// job's red), while a tool's own end by a signal stays a failure.
#[test]
fn a_job_asked_to_end_is_cancelled_with_no_finding_and_a_tool_s_own_signal_fails() {
    let repository = Repository::new();
    let held = repository.cargo(&[
        ("@METADATA@", "held"),
        ("@SHIPPED@", "held"),
        ("@DENY@", "held"),
        ("@AUDIT@", "held"),
        ("@MACHETE@", "held"),
    ]);
    // Asked to end before the tool could end of itself, by the job's stop
    // -- the driver's own signal, which ends a job of the pipeline, is the
    // other end asked for (`supervision::Error::asked`, its own test).
    let stop = Stop::new();
    stop.set();
    let cargo = &Program::new(&held).until(Arc::new(stop));
    let jobs: [(&str, Box<Job<'_>>); 5] = [
        ("graph", Box::new(|root, log| deps::graph(root, cargo, log))),
        (
            "shipped",
            Box::new(|root, log| deps::shipped(root, cargo, log)),
        ),
        (
            "deny",
            Box::new(|root, log| deps::deny(root, cargo, log, false, true)),
        ),
        (
            "audit",
            Box::new(|root, log| deps::audit(root, cargo, log, &Ok(current("/db")))),
        ),
        (
            "machete",
            Box::new(|root, log| deps::machete(root, cargo, log)),
        ),
    ];
    for (job, run) in jobs {
        let ran = judged(&repository, run);
        assert_eq!(ran.outcome, Outcome::Cancelled, "{job}: {}", ran.log);
        assert!(ran.failed.is_empty(), "{job}: {}", ran.log);
        assert!(
            ran.log
                .contains("was ended, as the job that started it was asked to end"),
            "{job}: {}",
            ran.log
        );
    }
    // A cargo-deny that ends of itself by a signal, asked by no one: no
    // graph judged, and no pass.
    let signalled = repository.cargo(&[("@SHIPPED@", "signalled")]);
    let shipped = judged(&repository, |root, log| {
        deps::shipped(root, &Program::new(&signalled), log)
    });
    assert_eq!(
        shipped.failed,
        ["cargo deny could not judge atomos-cli's graph: it said no error"],
        "{}",
        shipped.log
    );
    assert!(
        matches!(&shipped.outcome, Outcome::Failed(said)
            if said == "1 finding(s) of the shipped programs' graphs"),
        "{:?}",
        shipped.outcome
    );
}

/// Verifies: REQ-DEP-8. Technique: fault injection -- a cargo that cannot
/// be started, no repository. Oracle: specification -- each job's one
/// finding, never a pass of a check that did not run (§10).
#[test]
fn a_cargo_that_cannot_be_started_or_no_repository_fails_each_job_named() {
    let repository = Repository::new();
    let cargo = repository.path("no-cargo-here");
    let cargo = &Program::cargo_at(cargo);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(graph.failed.len(), 2, "{:?}", graph.failed);
    for (line, project) in graph.failed.iter().zip(["workspace", "fuzz"]) {
        assert!(
            line.starts_with(&format!(
                "what {project} resolves could not be said (decisions 0103, 0149): "
            )),
            "{line}"
        );
    }
    let shipped = judged(&repository, |root, log| deps::shipped(root, cargo, log));
    assert_eq!(shipped.failed.len(), 1, "{:?}", shipped.failed);
    assert!(
        shipped.failed[0].starts_with("cargo deny could not hold atomos-cli's graph: "),
        "{:?}",
        shipped.failed
    );
    let jobs: [(&str, Box<Job<'_>>); 3] = [
        (
            "cargo deny",
            Box::new(|root, log| deps::deny(root, cargo, log, false, true)),
        ),
        (
            "cargo audit",
            Box::new(|root, log| deps::audit(root, cargo, log, &Ok(current("/db")))),
        ),
        (
            "cargo machete",
            Box::new(|root, log| deps::machete(root, cargo, log)),
        ),
    ];
    for (what, job) in jobs {
        let ran = judged(&repository, job);
        assert!(
            ran.failed.len() == 1
                && ran.failed[0].starts_with(&format!("{what} could not be run: ")),
            "{what}: {:?}",
            ran.failed
        );
    }
    // Outside a repository, no job: none has an index to judge -- each
    // started as the driver starts it.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    let cargo = &Program::new(CARGO);
    for job in [
        deps::Job::Graph,
        deps::Job::Shipped,
        deps::Job::Deny { fuzz: false },
        deps::Job::Deny { fuzz: true },
        deps::Job::Audit,
        deps::Job::Machete,
        deps::Job::Derived,
    ] {
        let path = elsewhere.path().join("job.log");
        let outcome = deps::run(
            job,
            elsewhere.path(),
            cargo,
            File::create(&path).expect("the log"),
            &Ok(current("/db")),
            None,
        );
        assert!(
            matches!(&outcome, Outcome::Failed(said)
                if said.starts_with("1 finding(s) of ") || said.starts_with("the index could not be read: ")),
            "{outcome:?}"
        );
        let log = std::fs::read_to_string(&path).expect("the log, read");
        assert!(
            log.starts_with("  FAIL  the index could not be read: "),
            "{log}"
        );
    }
}

/// Verifies: REQ-DEP-24. Technique: equivalence partitions, a GPL member
/// that keeps every condition. Oracle: specification -- the graph passes
/// and names the desktop's member.
#[test]
fn a_ported_crate_attributed_and_licensed_passes_the_rule() {
    let repository = Repository::new();
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\nedition.workspace = true\nlicense = \"GPL-3.0-or-later\"\npublish.workspace = true\nversion.workspace = true\n",
    );
    repository.write("crates/atomos-alpha/ATTRIBUTION.md", "# What it ports\n");
    repository.write("LICENSES/GPL-3.0-or-later.txt", "the licence\n");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    assert!(
        graph
            .log
            .contains("1 member(s) licensed GPL-3.0-or-later (atomos-alpha)"),
        "{}",
        graph.log
    );
}

/// A shared part's manifest: `atomos-alpha` offered under MIT beside
/// Apache-2.0, adopted from rustix's release under `licence`.
fn shared(licence: &str) -> String {
    format!(
        "[package]\nname = \"atomos-alpha\"\nedition.workspace = true\nlicense = \"MIT OR Apache-2.0\"\npublish.workspace = true\nversion.workspace = true\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"78fc28619c8989d5a51b5e9d2aa50debdfbb0ede0659b117f31a1bf800072f51\"\nfollows = \"1.1.7\"\nlicence = \"{licence}\"\nname = \"rustix\"\nsource = \"crates.io\"\nversion = \"1.1.6\"\n"
    )
}

/// Verifies: REQ-DEP-286. Technique: scenario -- a shared part adopted
/// from code whose licence offers MIT, attributed, with its two licences'
/// texts; then without the MIT licence's text; then adopted from code whose
/// licence does not offer MIT; then having only studied code of that
/// licence, whose behaviour it follows and none of whose code it holds.
/// Oracle: specification (D-20261230-0011-3, D-20261230-0011-4) -- the
/// graph passes and names the shared part, each breaker is its one
/// finding, read from the index's manifest, and studied code is none.
#[test]
fn a_shared_part_passes_with_its_texts_and_an_origin_that_offers_mit() {
    let repository = Repository::new();
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        &shared("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"),
    );
    repository.write("crates/atomos-alpha/ATTRIBUTION.md", "# Its origin\n");
    repository.write("LICENSES/Apache-2.0.txt", "the licence\n");
    repository.write("LICENSES/MIT.txt", "the licence\n");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let graph = || {
        judged(&repository, |root, log| {
            deps::graph(root, &Program::new(&cargo), log)
        })
    };
    let passed = graph();
    assert_eq!(passed.outcome, Outcome::Passed, "{}", passed.log);
    assert!(
        passed.log.contains(
            "1 shared part(s) offered under MIT OR Apache-2.0, permissive in their whole graph (atomos-alpha)"
        ),
        "{}",
        passed.log
    );
    repository.git(&["rm", "-q", "--cached", "LICENSES/MIT.txt"]);
    let untexted = graph();
    assert!(
        matches!(untexted.outcome, Outcome::Failed(_)),
        "{}",
        untexted.log
    );
    assert_eq!(
        untexted.failed,
        [
            "LICENSES/MIT.txt is missing, and 1 crate(s) or program(s) are under it: atomos-alpha (§11)"
        ],
        "{}",
        untexted.log
    );
    repository.write("crates/atomos-alpha/Cargo.toml", &shared("BSD-3-Clause"));
    repository.git(&["add", "."]);
    let foreign = graph();
    assert!(
        matches!(foreign.outcome, Outcome::Failed(_)),
        "{}",
        foreign.log
    );
    assert_eq!(
        foreign.failed,
        [
            "workspace: atomos-alpha, a shared part offered under MIT OR Apache-2.0, holds code of rustix, licensed \"BSD-3-Clause\", which does not offer MIT: an origin whose terms do not offer it is the coordinator's to judge before the part is offered, and until then the part stays Apache-2.0 (D-20261230-0011-3)"
        ],
        "{}",
        foreign.log
    );
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\nedition.workspace = true\nlicense = \"MIT OR Apache-2.0\"\npublish.workspace = true\nversion.workspace = true\n\n[package.metadata.atomos.origin]\nkind = \"studied\"\n\n[[package.metadata.atomos.origin.upstream]]\nlicence = \"LGPL-2.1-or-later\"\nname = \"glibc\"\nsource = \"git+https://sourceware.org/git/glibc.git\"\nversion = \"2.41\"\n",
    );
    repository.git(&["add", "."]);
    let studied = graph();
    assert_eq!(studied.outcome, Outcome::Passed, "{}", studied.log);
}

/// Verifies: REQ-DEP-24. Technique: scenario, a member under the ports'
/// licence and the Adwaita theme's (the icon pack, decision 0393), first
/// without the LGPL's text, then with it. Oracle: specification (decision
/// 0103's marking) -- the finding names the text missing and the member;
/// written, the graph passes and names the member among the GPL's.
#[test]
fn a_crate_that_holds_the_theme_under_the_lgpl_needs_the_lgpl_s_text() {
    let repository = Repository::new();
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\nedition.workspace = true\nlicense = \"GPL-3.0-or-later AND LGPL-3.0-only\"\npublish.workspace = true\nversion.workspace = true\n",
    );
    repository.write("crates/atomos-alpha/ATTRIBUTION.md", "# What it holds\n");
    repository.write("LICENSES/GPL-3.0-or-later.txt", "the licence\n");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(
        graph.failed,
        [
            "LICENSES/LGPL-3.0-only.txt is missing, and 1 crate(s) or program(s) are under it: atomos-alpha (§11)"
        ],
        "{}",
        graph.log
    );
    repository.write("LICENSES/LGPL-3.0-only.txt", "the licence\n");
    repository.git(&["add", "."]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    assert!(
        graph
            .log
            .contains("1 member(s) licensed GPL-3.0-or-later (atomos-alpha)"),
        "{}",
        graph.log
    );
}

/// Verifies: REQ-DEP-24. Technique: scenario, the Apache-2.0 program
/// linking a GPL crate, first with its licence undeclared, then declared.
/// Oracle: specification (D-20261224-1329-2) -- the finding names the
/// declaration to write; written, the graph passes and its report names
/// the program, its licence and what makes it so.
#[test]
fn a_program_that_links_gpl_code_passes_once_it_declares_the_gpl() {
    let repository = Repository::new();
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\nedition.workspace = true\nlicense = \"GPL-3.0-or-later\"\npublish.workspace = true\nversion.workspace = true\n",
    );
    repository.write("crates/atomos-alpha/ATTRIBUTION.md", "# What it ports\n");
    repository.write("LICENSES/GPL-3.0-or-later.txt", "the licence\n");
    repository.write(
        "Cargo.toml",
        &root("\"crates/atomos-alpha\", \"crates/atomos-cli\"", LIBRARY),
    );
    let linking = "\n[dependencies]\natomos-alpha = { workspace = true }\n";
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &format!("{}{linking}", cli()),
    );
    repository.lock(".");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(
        graph.failed,
        [
            "workspace: atomos-cli links atomos-alpha (GPL-3.0-or-later) and is conveyed under GPL-3.0-or-later, not Apache-2.0: declare `licence = \"GPL-3.0-or-later\"` in its [package.metadata.atomos] (D-20261224-1329-2)"
        ],
        "{}",
        graph.log
    );
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &format!(
            "{}{linking}",
            // Beside the domain, in the one [package.metadata.atomos].
            cli().replace(
                "\n[package.metadata.deb]",
                "licence = \"GPL-3.0-or-later\"\n\n[package.metadata.deb]"
            )
        ),
    );
    repository.git(&["add", "."]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    assert!(
        graph.log.contains(
            "1 program(s) link copyleft code beyond their crate's licence: atomos-cli conveyed under GPL-3.0-or-later, not Apache-2.0, by atomos-alpha (GPL-3.0-or-later)"
        ),
        "{}",
        graph.log
    );
}

/// Verifies: REQ-DEP-24, REQ-CI-529. Technique: equivalence partitions, a
/// crate of crates.io for each class of licence linked by the command
/// line: permissive, bzip2's, weak and strong copyleft, no source, and
/// GPL-2.0-only. Oracle: specification (CONTRIBUTING §11) -- the graph's
/// findings, each with its way out, and its report.
#[test]
fn each_class_of_licence_a_program_links_is_taken_or_refused() {
    let repository = Repository::new();
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let classes = [
        ("permissive", "MIT"),
        ("bzip", "bzip2-1.0.6"),
        ("weak", "LGPL-2.1-or-later"),
        ("strong", "GPL-3.0-or-later"),
        ("shut", "LicenseRef-Proprietary"),
        ("old", "GPL-2.0-only"),
    ];
    let mut packages = vec![
        "{\"id\":\"cli\",\"name\":\"atomos-cli\",\"version\":\"0.1.0\",\"source\":null,\"manifest_path\":\"@ROOT@/crates/atomos-cli/Cargo.toml\",\"license\":\"Apache-2.0\",\"targets\":[{\"name\":\"atomos-cli\",\"kind\":[\"bin\"],\"src_path\":\"@ROOT@/crates/atomos-cli/src/main.rs\"}]}".to_owned(),
    ];
    let mut edges = Vec::new();
    for (name, licence) in classes {
        packages.push(format!(
            "{{\"id\":\"{name}\",\"name\":\"{name}\",\"version\":\"1.0.0\",\"source\":\"{registry}\",\"manifest_path\":\"/registry/{name}/Cargo.toml\",\"license\":\"{licence}\"}}"
        ));
        edges.push(format!(
            "{{\"pkg\":\"{name}\",\"name\":\"{name}\",\"dep_kinds\":[{{\"kind\":null}}]}}"
        ));
    }
    let nodes: Vec<String> =
        std::iter::once(format!("{{\"id\":\"cli\",\"deps\":[{}]}}", edges.join(",")))
            .chain(
                classes
                    .iter()
                    .map(|(name, _)| format!("{{\"id\":\"{name}\"}}")),
            )
            .collect();
    let answer = repository.path("metadata.json");
    std::fs::write(
        &answer,
        format!(
            "{{\"packages\":[{}],\"workspace_members\":[\"cli\"],\"resolve\":{{\"nodes\":[{}]}}}}",
            packages.join(","),
            nodes.join(",")
        ),
    )
    .expect("the answer written");
    let cargo = repository.cargo(&[("@METADATA@", &format!("file:{}", answer.display()))]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(
        graph.failed,
        [
            "LICENSES/GPL-3.0-or-later.txt is missing, and 1 crate(s) or program(s) are under it: atomos-cli (§11)",
            "workspace: shut is licensed \"LicenseRef-Proprietary\", of which no alternative is an open licence the table classes: take a crate whose source is open, or, where its licence is open, class it in atomos-ci's deps::licences and list it in deny.toml (D-20261223-0809-6)",
            "workspace: old is licensed \"GPL-2.0-only\", and GPL-2.0-only can be joined neither with atomos's Apache-2.0 nor with the GPL, version 3: take a release of it under a licence that joins them (for GPL-2.0-only, GPL-2.0-or-later), another crate, or its authors' grant of one (D-20261224-1329-2)",
            "workspace: atomos-cli links strong (GPL-3.0-or-later) and is conveyed under GPL-3.0-or-later, not Apache-2.0: declare `licence = \"GPL-3.0-or-later\"` in its [package.metadata.atomos] (D-20261224-1329-2)",
        ],
        "{}",
        graph.log
    );
    assert!(
        graph.log.contains(
            "1 program(s) link copyleft code beyond their crate's licence: atomos-cli conveyed under GPL-3.0-or-later, not Apache-2.0, by strong (GPL-3.0-or-later), weak (LGPL-2.1-or-later)"
        ),
        "{}",
        graph.log
    );
}

/// Verifies: REQ-DEP-11. Technique: equivalence partitioning over how a
/// member declares `tempfile` -- built into a program, a development
/// dependency, the test kit's own. Oracle: specification -- the program
/// alone is found, named, and the graph without it passes saying who
/// may build it in.
#[test]
fn tempfile_built_into_a_program_is_found_and_a_test_s_is_not() {
    let repository = Repository::new();
    repository.write(
        "Cargo.toml",
        &root(
            "\"crates/atomos-alpha\", \"crates/atomos-cli\", \"crates/atomos-testkit\", \"crates/tempfile\"",
            &format!(
                "{LIBRARY}atomos-testkit = {{ path = \"crates/atomos-testkit\" }}\n\
                 tempfile = {{ path = \"crates/tempfile\" }}\n"
            ),
        ),
    );
    repository.write(
        "crates/tempfile/Cargo.toml",
        &member("tempfile", "foundation", "A test's directory.", ""),
    );
    repository.write("crates/tempfile/src/lib.rs", "");
    repository.write(
        "crates/atomos-testkit/Cargo.toml",
        &member(
            "atomos-testkit",
            "test",
            "The test kit.",
            "\n[dependencies]\ntempfile = { workspace = true }\n",
        ),
    );
    repository.write("crates/atomos-testkit/src/lib.rs", "");
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        &member(
            "atomos-alpha",
            "foundation",
            "The library.",
            "\n[dev-dependencies]\natomos-testkit = { workspace = true }\ntempfile = { workspace = true }\n",
        ),
    );
    let program = |more: &str| {
        cli().replace(
            "\n[package.metadata.deb]",
            &format!("\n[dependencies]\natomos-alpha = {{ workspace = true }}\n{more}\n[package.metadata.deb]"),
        )
    };
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &program("tempfile = { workspace = true }\n"),
    );
    repository.lock(".");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(
        graph.failed,
        [
            "atomos-cli builds tempfile in, which only a test may (decision 0052, REQ-DEP-11): a test's directory is a development dependency; a program's temporary directory and the files it replaces are atomos_syscall_process's (CONTRIBUTING §5d rule 52)"
        ],
        "{}",
        graph.log
    );
    repository.write("crates/atomos-cli/Cargo.toml", &program(""));
    repository.lock(".");
    repository.git(&["add", "."]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    assert!(
        graph.log.contains(
            "tempfile is built into no member but atomos-ci, atomos-desktop-testkit, atomos-manual-build, atomos-testkit, atomos-watch, atomos-xtask"
        ),
        "{}",
        graph.log
    );
}

/// Verifies: REQ-DEP-2. Technique: equivalence partitions, a path package
/// whose manifest no file system holds. Oracle: specification -- the
/// graph's finding, the path as Cargo said it.
#[test]
fn a_package_built_from_a_path_no_file_system_holds_is_an_outsider() {
    let repository = Repository::new();
    let cargo = repository.cargo(&[("@METADATA@", "ghost")]);
    let graph = judged(&repository, |root, log| {
        deps::graph(root, &Program::new(&cargo), log)
    });
    assert_eq!(graph.failed.len(), 1, "{:?}", graph.failed);
    assert!(
        graph.failed[0].starts_with(
            "ghost 0.1.0 from /nowhere/ghost/Cargo.toml in Cargo.lock: built from a path, and no member of the workspace under crates/"
        ),
        "{:?}",
        graph.failed
    );
}

/// Verifies: REQ-DEP-2. Technique: equivalence partitioning over what a
/// configuration of Cargo's holds -- the repository's own, every key it
/// uses; a file it includes, which Cargo 1.100.1 reads, a `[patch]` in it
/// reaching the resolver, at the root and below it; a file that is no
/// UTF-8. Oracle: specification -- the repository's own passes; a key no
/// rule allows is one finding naming the file and its line, Cargo is not
/// asked what it resolves under it, and no tool is started under it.
#[test]
fn a_configuration_of_cargo_s_holds_the_keys_the_repository_uses_alone() {
    let repository = Repository::new();
    repository.write(
        ".cargo/config.toml",
        include_str!("../../../.cargo/config.toml"),
    );
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(graph.outcome, Outcome::Passed, "{}", graph.log);
    std::fs::remove_file(repository.path("calls")).expect("the calls");
    repository.write(".cargo/config.toml", "include = [\"other.toml\"]\n");
    repository.write(
        ".cargo/other.toml",
        "[patch.crates-io]\nserde = { path = \"../serde\" }\n",
    );
    repository.write(
        "crates/atomos-alpha/.cargo/config",
        "[[include]]\npath = \"/elsewhere/config.toml\"\n",
    );
    std::fs::create_dir_all(repository.root().join("fuzz/.cargo")).expect("made");
    std::fs::write(
        repository.root().join("fuzz/.cargo/config.toml"),
        b"# \xff\n",
    )
    .expect("written");
    repository.git(&["add", "."]);
    let graph = judged(&repository, |root, log| deps::graph(root, cargo, log));
    let refused = "is no setting of Cargo's configuration the repository uses: only [target.x86_64-unknown-linux-gnu] rustflags and rustdocflags, which choose the processor, compress the debug sections and name the hash table's form, and [env] CFLAGS_x86_64_unknown_linux_gnu, which chooses the processor and the build profile's C flags, the same for each sanitizer's target, x86_64-unknown-linux-gnuasan and x86_64-unknown-linux-gnutsan, with [target.<its triple>.tss2-esys] rustc-link-lib and version, and [alias] xtask, each as the repository writes it; anything else could take a crate from elsewhere or run a program unread (decision 0149)";
    assert_eq!(
        graph.failed,
        [
            format!(".cargo/config.toml, line 1, \"include = [\\\"other.toml\\\"]\", {refused}"),
            format!("crates/atomos-alpha/.cargo/config, line 1, \"[[include]]\", {refused}"),
            "fuzz/.cargo/config.toml is no UTF-8, the one encoding Cargo reads a configuration in (decision 0149)".to_owned(),
        ],
        "{}",
        graph.log
    );
    assert!(
        graph.log.contains(
            "what Cargo resolves is not asked while a configuration of its own or the toolchain's pin is refused"
        ),
        "{}",
        graph.log
    );
    let deny = judged(&repository, |root, log| {
        deps::deny(root, cargo, log, false, true)
    });
    assert_eq!(
        deny.failed,
        [
            "Cargo is not run under a configuration of its own the graph's job refuses: .cargo/config.toml, crates/atomos-alpha/.cargo/config, fuzz/.cargo/config.toml"
        ]
    );
    assert_eq!(
        std::fs::read_to_string(repository.path("calls")).unwrap_or_default(),
        "",
        "neither the graph nor a tool is asked of Cargo"
    );
}

/// Verifies: REQ-DEP-1, REQ-DEP-2. Technique: equivalence partitioning over
/// where a symbolic link stands -- `.cargo` itself, linked to a directory
/// out of the repository whose configuration holds a `[patch]`; a member's
/// directory, an ancestor of its manifest and its sources. Git's pathspecs
/// name neither: a link is no directory to it, and nothing beneath it is
/// listed. Oracle: specification -- every job refuses the index, naming
/// each link above what it reads -- the shipped programs' job, which reads
/// under crates/ first, the member's alone -- and no tool is started.
#[test]
fn a_symbolic_link_above_what_cargo_reads_is_refused_by_every_job() {
    let repository = Repository::new();
    let outside = repository.path("outside");
    std::fs::create_dir_all(outside.join("configuration")).expect("made");
    std::fs::write(
        outside.join("configuration/config.toml"),
        "[source.crates-io]\nreplace-with = \"elsewhere\"\n",
    )
    .expect("written");
    std::fs::create_dir_all(outside.join("gamma/src")).expect("made");
    std::fs::write(
        outside.join("gamma/Cargo.toml"),
        member("atomos-gamma", "foundation", "Another.", ""),
    )
    .expect("written");
    std::fs::write(outside.join("gamma/src/lib.rs"), "").expect("written");
    std::os::unix::fs::symlink(
        outside.join("configuration"),
        repository.root().join(".cargo"),
    )
    .expect("linked");
    std::os::unix::fs::symlink(
        outside.join("gamma"),
        repository.root().join("crates/atomos-gamma"),
    )
    .expect("linked");
    repository.git(&["add", "."]);
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let refused = "the index could not be read: the tree read holds symbolic links that Cargo and the tools would follow and the rules do not read: ";
    let both = format!("{refused}.cargo, crates/atomos-gamma");
    // The shipped programs are read under crates/ first, which reaches the
    // member's link and not `.cargo`.
    let member = format!("{refused}crates/atomos-gamma");
    let jobs: [(&str, Box<Job<'_>>); 6] = [
        (&both, Box::new(|root, log| deps::graph(root, cargo, log))),
        (
            &member,
            Box::new(|root, log| deps::shipped(root, cargo, log)),
        ),
        (
            &both,
            Box::new(|root, log| deps::deny(root, cargo, log, false, true)),
        ),
        (
            &both,
            Box::new(|root, log| deps::deny(root, cargo, log, true, true)),
        ),
        (
            &both,
            Box::new(|root, log| deps::audit(root, cargo, log, &Ok(current("/db")))),
        ),
        (&both, Box::new(|root, log| deps::machete(root, cargo, log))),
    ];
    for (named, job) in jobs {
        let ran = judged(&repository, job);
        assert_eq!(ran.failed, [named], "{}", ran.log);
    }
    assert_eq!(
        std::fs::read_to_string(repository.path("calls")).unwrap_or_default(),
        "",
        "no tool is started"
    );
}

/// Verifies: REQ-DEP-10. Technique: equivalence partitioning over the pin
/// the index holds -- one that names a toolchain by its path, under which
/// rustup 1.29.3 runs that directory's `bin/cargo` for `cargo deny` and
/// `cargo metadata` (tried, 2026-12-23); one that names a custom
/// toolchain; one with a key rustup may learn later; one that is no
/// UTF-8; none; one that is a symbolic link -- each in place of the
/// workspace's own, under which every job of the clean graph passes. Oracle:
/// specification -- every job refuses before it starts a program, naming
/// the pin and why; the graph's job names it once as its finding; no tool
/// is started.
#[test]
fn a_pin_of_the_toolchain_no_rule_allows_is_refused_before_any_job_starts_a_program() {
    let refused = "is no setting of a toolchain file atomos reads: only [toolchain] and its channel, components, targets and profile, each once and as the repository writes it; anything else -- a path to a toolchain, a setting rustup learns later -- could run programs nobody read";
    let outside = tempfile::tempdir().expect("a directory of the test's own");
    let path = format!("path = \"{}\"", outside.path().display());
    let cases = [
        (
            format!("[toolchain]\n{path}\n"),
            format!("rust-toolchain.toml, line 2, {path:?}, {refused} (§2)"),
        ),
        (
            "[toolchain]\nchannel = \"atomos\"\n".to_owned(),
            "rust-toolchain.toml, line 2: the channel \"atomos\" is no release of Rust's by its whole version, such as 1.100.1: a channel moves under the pin (§2), and any other name is a toolchain a machine links to any directory (§2)".to_owned(),
        ),
        (
            format!("{PIN}rustup-learns = \"x\"\n"),
            format!(
                "rust-toolchain.toml, line {}, \"rustup-learns = \\\"x\\\"\", {refused} (§2)",
                PIN.lines().count() + 1
            ),
        ),
    ];
    for (pin, finding) in cases {
        let repository = Repository::new();
        repository.write("rust-toolchain.toml", &pin);
        repository.git(&["add", "."]);
        refused_by_every_job(&repository, &finding);
    }
    let repository = Repository::new();
    std::fs::write(repository.root().join("rust-toolchain.toml"), b"# \xff\n").expect("written");
    repository.git(&["add", "."]);
    refused_by_every_job(
        &repository,
        "rust-toolchain.toml, is no UTF-8, the one encoding rustup reads a toolchain file in (§2)",
    );
    let repository = Repository::new();
    repository.git(&["rm", "-q", "--cached", "rust-toolchain.toml"]);
    refused_by_every_job(
        &repository,
        "rust-toolchain.toml, is not in the index, and rustup would run whichever toolchain the machine takes by default (§2)",
    );
    let repository = Repository::new();
    std::fs::write(outside.path().join("pin.toml"), PIN).expect("written");
    std::fs::remove_file(repository.root().join("rust-toolchain.toml")).expect("removed");
    std::os::unix::fs::symlink(
        outside.path().join("pin.toml"),
        repository.root().join("rust-toolchain.toml"),
    )
    .expect("linked");
    repository.git(&["add", "."]);
    refused_by_every_job(
        &repository,
        "rust-toolchain.toml, is a symbolic link, which rustup follows and no rule reads (§2)",
    );
}

/// Verifies: REQ-DEP-10. Technique: error guessing over the toolchain
/// files rustup obeys beside the pin -- one without an extension at the
/// root, which rustup takes before `rust-toolchain.toml`; a copy of the
/// workspace's own pin in a member's directory, the nearest to whatever
/// starts there; one without an extension in the fuzz targets' directory
/// that is a symbolic link -- each beside the workspace's own pin. Oracle:
/// specification -- every job refuses before it starts a program, naming
/// the file; no tool is started.
#[test]
fn a_toolchain_file_beside_the_pin_is_refused_before_any_job_starts_a_program() {
    let beside = "a toolchain file beside rust-toolchain.toml, the one pin: rustup runs the toolchain it names for every program started at or below its directory, before the pin, and no rule reads it (§2)";
    let outside = tempfile::tempdir().expect("a directory of the test's own");
    for (path, text) in [
        (
            "rust-toolchain",
            format!("[toolchain]\npath = \"{}\"\n", outside.path().display()),
        ),
        ("crates/atomos-alpha/rust-toolchain.toml", PIN.to_owned()),
    ] {
        let repository = Repository::new();
        repository.write(path, &text);
        repository.git(&["add", "."]);
        refused_by_every_job(&repository, &format!("{path}, {beside}"));
    }
    let repository = Repository::new();
    std::fs::write(outside.path().join("pin"), PIN).expect("written");
    std::os::unix::fs::symlink(
        outside.path().join("pin"),
        repository.root().join("fuzz/rust-toolchain"),
    )
    .expect("linked");
    repository.git(&["add", "."]);
    refused_by_every_job(&repository, &format!("fuzz/rust-toolchain, {beside}"));
}

/// Verifies: REQ-DEP-10. Technique: scenario, the driver handed a
/// toolchain of rustup's other than the pin's release and rustup let
/// install one, as rustup hands the driver the toolchain it started it
/// under -- the environment every job's cargo is started in. Oracle:
/// specification -- every tool of every job, and Cargo asked for the
/// graph, is started under the release the pin names, with installing
/// refused.
#[test]
fn every_job_runs_cargo_under_the_pinned_release_over_a_toolchain_handed_to_the_driver() {
    let repository = Repository::new();
    let cargo = repository.cargo(&[]);
    let cargo = &Program::new(cargo)
        .env("RUSTUP_TOOLCHAIN", "foreign-x86_64-unknown-linux-gnu")
        .env("RUSTUP_AUTO_INSTALL", "1");
    let jobs: [Box<Job<'_>>; 6] = [
        Box::new(|root, log| deps::graph(root, cargo, log)),
        Box::new(|root, log| deps::shipped(root, cargo, log)),
        Box::new(|root, log| deps::deny(root, cargo, log, false, true)),
        Box::new(|root, log| deps::deny(root, cargo, log, true, true)),
        Box::new(|root, log| deps::audit(root, cargo, log, &Ok(current("/db")))),
        Box::new(|root, log| deps::machete(root, cargo, log)),
    ];
    for job in jobs {
        let ran = judged(&repository, job);
        assert_eq!(ran.outcome, Outcome::Passed, "{}", ran.log);
    }
    let release = atomos_toolchain_file::read(PIN).expect("the workspace's own pin");
    let calls = std::fs::read_to_string(repository.path("calls")).expect("the calls");
    let toolchains = std::fs::read_to_string(repository.path("toolchains")).expect("noted");
    // Nine: the graph's twice (the workspace's and the fuzz targets'), the
    // build program's twice (its packages, and those that ask pkg-config),
    // and the five tools'.
    assert_eq!(calls.lines().count(), 9, "{calls}");
    assert_eq!(
        toolchains.lines().collect::<Vec<_>>(),
        vec![format!("{release} 0"); 9],
        "{calls}"
    );
}

/// Every job over `repository` refused with `finding`, the graph's as its
/// finding, the others' as why they could not begin, and no tool started.
fn refused_by_every_job(repository: &Repository, finding: &str) {
    let cargo = repository.cargo(&[]);
    let cargo = &Program::cargo_at(cargo);
    let graph = judged(repository, |root, log| deps::graph(root, cargo, log));
    assert_eq!(graph.failed, [finding], "{}", graph.log);
    assert!(
        graph.log.contains(
            "what Cargo resolves is not asked while a configuration of its own or the toolchain's pin is refused"
        ),
        "{}",
        graph.log
    );
    let unbegun = format!(
        "no program is run under a toolchain the pin does not name as a release: {finding}"
    );
    let jobs: [Box<Job<'_>>; 5] = [
        Box::new(|root, log| deps::shipped(root, cargo, log)),
        Box::new(|root, log| deps::deny(root, cargo, log, false, true)),
        Box::new(|root, log| deps::deny(root, cargo, log, true, true)),
        Box::new(|root, log| deps::audit(root, cargo, log, &Ok(current("/db")))),
        Box::new(|root, log| deps::machete(root, cargo, log)),
    ];
    for job in jobs {
        let ran = judged(repository, job);
        assert_eq!(ran.failed, [unbegun.as_str()], "{}", ran.log);
    }
    assert_eq!(
        std::fs::read_to_string(repository.path("calls")).unwrap_or_default(),
        "",
        "no tool is started"
    );
}
