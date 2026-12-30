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

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_ci::process::Program;
use atomos_ci::run::Outcome;
use atomos_ci::snapshot::{Current, Kind, NotCurrent};
use atomos_ci::{deps, generate};
use atomos_syscall_process::supervision::Stop;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The cargo that built the tests: the one that says the graph.
const CARGO: &str = env!("CARGO");

/// The test's cargo, its answers written in: the graph asked of the real
/// one, or answered out of its form (`junk`), with no error said
/// (`mute`), naming a package built from a path no file system holds
/// (`ghost`), or as a file of the test's own says it, the directory it is
/// asked in for `@ROOT@` (`file:<path>`); the build program's graph asked
/// of the real one (`tree`); each tool passing, refusing with coded diagnostics
/// (`banned`; `refused`, a crate and a feature), stopping on a lock that no longer fits (`broken`),
/// failing with no error said (`unsaid`), ending of itself by a signal
/// (`signalled`), or -- the graph too -- never ending of itself, until it
/// is ended (`held`) -- each call noted, the
/// directory it was started in, and the toolchain rustup would run it
/// under and whether rustup may install one.
const FAKE: &str = r#"#!/bin/bash
locked=()
[ "$1" != --locked ] || { locked=(--locked); shift; }
printf '%s\n' "$*" >> @CALLS@
printf '%s\n' "$PWD" >> @PLACES@
printf '%s %s\n' "${RUSTUP_TOOLCHAIN-unset}" "${RUSTUP_AUTO_INSTALL-unset}" >> @TOOLCHAINS@
case "$1" in
    metadata)
        case "$PWD" in */fuzz) answer=@METADATA_FUZZ@ ;; *) answer=@METADATA@ ;; esac
        case "$answer" in
            junk) echo "not the answer's form"; exit 0 ;;
            ghost)
                echo '{"packages":[{"id":"ghost","name":"ghost","version":"0.1.0","source":null,"manifest_path":"/nowhere/ghost/Cargo.toml","license":"Apache-2.0"}],"workspace_members":[],"resolve":{"nodes":[{"id":"ghost"}]}}'
                exit 0 ;;
            mute) echo "warning: nothing resolved" >&2; exit 101 ;;
            file:*) sed "s#@ROOT@#$PWD#g" "${answer#file:}"; exit 0 ;;
            held) exec sleep 600 ;;
        esac
        exec @CARGO@ "${locked[@]}" "$@" ;;
    tree) exec @CARGO@ "${locked[@]}" "$@" ;;
    deny) case "$*" in
        *deny-shipped.toml*) answer=@SHIPPED@ ;;
        *fuzz/Cargo.toml*) answer=@DENY_FUZZ@ ;;
        *) answer=@DENY@ ;;
    esac ;;
    audit) answer=@AUDIT@ ;;
    machete)
        # cargo-machete asks `cargo metadata`: never of the network.
        [ "${CARGO_NET_OFFLINE-}" = true ] || { echo "error: asked online" >&2; exit 101; }
        answer=@MACHETE@ ;;
    *) echo "the test's cargo knows no $1" >&2; exit 101 ;;
esac
case "$answer" in
    banned)
        for _ in 1 2; do
            echo "error[feature-banned]: feature 'color' for crate 'clap_builder = 4.6.7' is explicitly denied" >&2
        done
        exit 1 ;;
    refused)
        for _ in 1 2; do
            echo "error[banned]: crate 'regex = 1.13.2' is explicitly banned" >&2
        done
        echo "error[banned]: crate 'tss-esapi = 7.7.0' is explicitly banned" >&2
        echo "error[feature-banned]: feature 'color' for crate 'clap_builder = 4.6.7' is explicitly denied" >&2
        exit 1 ;;
    broken)
        echo "    Blocking waiting for file lock on package cache" >&2
        echo "error: cannot update the lock file because --frozen was passed to prevent this" >&2
        echo "help: remove the --frozen flag" >&2
        exit 101 ;;
    unsaid) echo "atomos-alpha -- ./crates/atomos-alpha/Cargo.toml: serde"; exit 1 ;;
    held) exec sleep 600 ;;
    signalled) kill -TERM $$ ;;
    *) echo "$1: ok"; exit 0 ;;
esac
"#;

/// Every answer of the test's cargo a test may write: its placeholder.
const ANSWERS: [&str; 7] = [
    "@METADATA@",
    "@METADATA_FUZZ@",
    "@SHIPPED@",
    "@DENY@",
    "@DENY_FUZZ@",
    "@AUDIT@",
    "@MACHETE@",
];

/// A member's manifest: `name`, at `place` of the domain table (§5d rule
/// 2), described by `sentence`, licensed as the workspace is, with `more`
/// after its declaration.
fn member(name: &str, place: &str, sentence: &str, more: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nedition.workspace = true\nlicense.workspace = true\npublish.workspace = true\nversion.workspace = true\ndescription = \"{sentence}\"\n\n[package.metadata.atomos]\ndomain = \"{place}\"\n{more}"
    )
}

/// The command-line interface's manifest: the one program a release ships.
fn cli() -> String {
    member(
        "atomos-cli",
        "cli",
        "The program.",
        "\n[package.metadata.deb]\nassets = [[\"target/release/atomos-cli\", \"usr/bin/\", \"755\"]]\n",
    )
}

/// cargo-deny's configuration as §11 has it: every licence of the table a
/// program can carry listed, no crate excepted.
fn deny() -> String {
    let listed: Vec<String> = deps::licences::listed()
        .map(|id| format!("\"{id}\""))
        .collect();
    format!("[licenses]\nallow = [{}]\n", listed.join(", "))
}

/// A README whose first step installs what a build from source needs, as
/// the README's own does: Git, a C toolchain and rustup.
const README: &str = "# atomos\n\n<!-- debian-13: source -->\n```sh\nsudo apt install git \
                      build-essential rustup\n```\n";

/// A list of the host's tools in its form: Git, which the first step
/// installs.
const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
                     package\tgit\t-\tall\tci/host-setup.sh\tthe repository\n";

/// The workspace's own pin of the toolchain, as it is.
const PIN: &str = include_str!("../../../rust-toolchain.toml");

/// The root manifest, its members `members`, with `more` after it.
fn root(members: &str, more: &str) -> String {
    format!(
        "[workspace]\nresolver = \"3\"\nmembers = [{members}]\n\n[workspace.package]\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n{more}"
    )
}

/// A repository of the test's own, its cargo beside it, in a directory
/// removed when the test ends.
struct Repository {
    directory: tempfile::TempDir,
}

impl Repository {
    /// The workspace every rule of the stage passes, both locks written by
    /// the real cargo, every file staged.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let repository = Self { directory };
        for (path, text) in [
            (
                "ci/deny-shipped.toml",
                "[[bans.features]]\ncrate = \"clap_builder\"\ndeny = [\"color\"]\n",
            ),
            ("deny.toml", &deny()),
            (
                "CONTRIBUTING.md",
                "# Contributing\n\n## §5 Workspace\n\n| Crate | Responsibility |\n| --- | --- |\n| `atomos-alpha` | The library. |\n| `atomos-cli` | The program. |\n\n## §6 Next\n",
            ),
            (
                "docs/decisions/0001-nothing.md",
                "# 0001 -- nothing external\n",
            ),
            (
                "Cargo.toml",
                &root("\"crates/atomos-alpha\", \"crates/atomos-cli\"", ""),
            ),
            (
                "crates/atomos-alpha/Cargo.toml",
                &member("atomos-alpha", "foundation", "The library.", ""),
            ),
            ("crates/atomos-alpha/src/lib.rs", ""),
            ("crates/atomos-cli/Cargo.toml", &cli()),
            ("crates/atomos-cli/src/main.rs", "fn main() {}\n"),
            // The table of programs the release set takes the Desktop's
            // from: none, for the fixture builds no image.
            (
                "crates/atomos-programs/programs.tsv",
                "# The fixture's programs: none an image carries.\n",
            ),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"atomos-fuzz\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.0.0\"\n\n[workspace]\n",
            ),
            ("fuzz/src/lib.rs", ""),
            ("rust-toolchain.toml", PIN),
            // What says which C libraries the build program may link: the
            // README's first step and the list of the host's tools.
            ("README.md", README),
            ("ci/tools.tsv", TOOLS),
        ] {
            repository.write(path, text);
        }
        repository.lock(".");
        repository.lock("fuzz");
        atomos_testkit::repository::made(&repository.root(), &[]);
        repository.git(&["add", "."]);
        repository.paged();
        repository
    }

    /// The page of the dependency tables written for the working tree, as
    /// `cargo xtask build generated dependencies` writes it, and staged: what a
    /// change that moves a lock writes beside it.
    fn paged(&self) {
        let root = self.root();
        let licences =
            generate::licences(&root, &Program::cargo()).expect("the licences, from Cargo");
        generate::dependencies(&root, &licences, true).expect("the page written");
        self.git(&["add", "docs/dependencies.md"]);
    }

    /// The repository.
    fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
    }

    /// `text` written to `path` in the repository.
    fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// The lock of the project in `directory` written by the real cargo.
    fn lock(&self, directory: &str) {
        let said = Run::new(CARGO)
            .args(["generate-lockfile", "--offline"])
            .current_dir(self.root().join(directory))
            .timeout(Timeout::Start)
            .output()
            .expect("cargo ran");
        assert!(said.status.success(), "the lock of {directory}: {said:?}");
    }

    /// Git asked in the repository.
    fn git(&self, arguments: &[&str]) {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(self.root())
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    }

    /// The test's cargo, answering as `answers` -- placeholder and answer
    /// -- writes it, every other answer a pass.
    fn cargo(&self, answers: &[(&str, &str)]) -> PathBuf {
        let mut script = FAKE
            .replace("@CALLS@", &self.path("calls").display().to_string())
            .replace("@PLACES@", &self.path("places").display().to_string())
            .replace(
                "@TOOLCHAINS@",
                &self.path("toolchains").display().to_string(),
            )
            .replace("@CARGO@", CARGO);
        for placeholder in ANSWERS {
            let answer = answers
                .iter()
                .find(|(name, _)| *name == placeholder)
                .map_or("pass", |(_, answer)| answer);
            script = script.replace(placeholder, answer);
        }
        let program = self.path("cargo");
        atomos_testkit::executable::write(&program, script, 0o755);
        program
    }

    /// `path` beside the repository.
    fn path(&self, path: &str) -> PathBuf {
        self.directory.path().join(path)
    }

    /// The calls of the test's cargo, each its arguments, of `tool`.
    fn calls(&self, tool: &str) -> Vec<String> {
        std::fs::read_to_string(self.path("calls"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.split(' ').next() == Some(tool))
            .map(str::to_owned)
            .collect()
    }

    /// Both locks, as the repository holds them.
    fn locks(&self) -> (Vec<u8>, Vec<u8>) {
        let read = |path: &str| std::fs::read(self.root().join(path)).expect("a lock");
        (read("Cargo.lock"), read("fuzz/Cargo.lock"))
    }
}

/// Crates standing in for clap, `clap_builder`, regex and tss-esapi, by
/// path, so that the real cargo-deny resolves their features and their
/// graph offline: clap's `color` on by default and handed to
/// `clap_builder`'s, as the real crates have it, and tss-esapi depending on
/// regex, as the real one does. Out of the workspace's members, as a crate
/// of the registry is: cargo-deny turns on every feature of every member.
const STAND_INS: [(&str, &str); 8] = [
    (
        "stand-ins/clap_builder/Cargo.toml",
        "[package]\nname = \"clap_builder\"\nversion = \"4.6.7\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n\n[features]\ncolor = []\n",
    ),
    (
        "stand-ins/clap/Cargo.toml",
        "[package]\nname = \"clap\"\nversion = \"4.6.7\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n\n[dependencies]\nclap_builder = { path = \"../clap_builder\" }\n\n[features]\ndefault = [\"color\"]\ncolor = [\"clap_builder/color\"]\n",
    ),
    (
        "stand-ins/regex/Cargo.toml",
        "[package]\nname = \"regex\"\nversion = \"1.13.2\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n",
    ),
    (
        "stand-ins/tss-esapi/Cargo.toml",
        "[package]\nname = \"tss-esapi\"\nversion = \"7.7.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n\n[dependencies]\nregex = { path = \"../regex\" }\n",
    ),
    ("stand-ins/clap_builder/src/lib.rs", ""),
    ("stand-ins/clap/src/lib.rs", ""),
    ("stand-ins/regex/src/lib.rs", ""),
    ("stand-ins/tss-esapi/src/lib.rs", ""),
];

/// A dependency on the clap standing in, from a member, written `more`:
/// taken from the workspace, as every member takes its crates, without
/// clap's defaults unless it asks for them.
const CLAP: &str = "clap = { workspace = true";

/// The workspace's dependencies of [`Repository::standing_in`]: the
/// stand-ins, clap once more under another name, and the library.
const STANDING_IN: &str = "\n[workspace.dependencies]\n\
     arguments = { package = \"clap\", path = \"stand-ins/clap\", default-features = false }\n\
     atomos-alpha = { path = \"crates/atomos-alpha\" }\n\
     clap = { path = \"stand-ins/clap\", default-features = false }\n\
     regex = { path = \"stand-ins/regex\" }\n\
     tss-esapi = { path = \"stand-ins/tss-esapi\" }\n";

impl Repository {
    /// The repository with the stand-ins ([`STAND_INS`]), held by the
    /// repository's own configurations of cargo-deny, the program a
    /// release ships depending on `program` and its tests on `tests`, a
    /// library it may link -- `atomos-alpha` -- on `library`, and a member
    /// no program links -- `atomos-helper` -- on `helper`; locked by the
    /// real cargo where `locked`, every file staged.
    fn standing_in(program: &str, tests: &str, library: &str, helper: &str, locked: bool) -> Self {
        let repository = Self::new();
        for (path, text) in STAND_INS {
            repository.write(path, text);
        }
        for (path, text) in [
            ("deny.toml", include_str!("../../../deny.toml")),
            (
                "ci/deny-shipped.toml",
                include_str!("../../../ci/deny-shipped.toml"),
            ),
            // The directory of the table of programs holds no crate here.
            (
                "Cargo.toml",
                &root(
                    "\"crates/*\"]\nexclude = [\"crates/atomos-programs\", \"stand-ins\"",
                    STANDING_IN,
                ),
            ),
            (
                "crates/atomos-cli/Cargo.toml",
                &format!(
                    "{}\n[dependencies]\n{program}\n\n[dev-dependencies]\n{tests}\n",
                    cli()
                ),
            ),
            (
                "crates/atomos-alpha/Cargo.toml",
                &member(
                    "atomos-alpha",
                    "foundation",
                    "The library.",
                    &format!("\n[dependencies]\n{library}\n"),
                ),
            ),
            (
                "crates/atomos-helper/Cargo.toml",
                &member(
                    "atomos-helper",
                    "foundation",
                    "A helper.",
                    &format!("\n[dependencies]\n{helper}\n"),
                ),
            ),
            ("crates/atomos-helper/src/lib.rs", ""),
        ] {
            repository.write(path, text);
        }
        if locked {
            repository.lock(".");
        } else {
            std::fs::remove_file(repository.root().join("Cargo.lock")).expect("removed");
        }
        repository.git(&["add", "-A"]);
        if locked {
            repository.paged();
        }
        repository
    }
}

/// The cargo of the machine's toolchain, which finds the pinned cargo-deny
/// along `PATH` (ci/tools.tsv).
fn toolchain_cargo() -> std::ffi::OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| CARGO.into())
}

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
/// shipped program comes by regex -- itself, through a member it links,
/// through that member's build script -- against the ways it may: beneath
/// tss-esapi, the one wrapper, and in its tests. Oracle: specification
/// (decision 0437), judged by the pinned cargo-deny itself over the
/// repository's own ci/deny-shipped.toml; the finding names regex and the
/// `cargo tree` that shows a build script's edge too.
#[test]
fn the_real_cargo_deny_refuses_regex_in_what_ships_but_beneath_tss_esapi() {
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
            "regex beside tss-esapi, a second crate bringing it in",
            format!("tss-esapi = {{ workspace = true }}\n{alpha}"),
            regex.to_owned(),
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
    // regex where it may stand: beneath tss-esapi alone, through a member,
    // and in the program's tests and a member the program does not link.
    let repository = Repository::standing_in(
        alpha,
        regex,
        "tss-esapi = { workspace = true }",
        regex,
        true,
    );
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
/// then to the placed ones as well. Oracle: specification -- every crate
/// where there is no ancestor on develop or the tree is clean, the touched
/// crates alone otherwise, wherever the manifests lay them, and the fuzz
/// targets always, each run saying which.
#[test]
fn machete_in_the_commit_tier_judges_the_crates_a_change_touched() {
    let repository = Repository::new();
    with_placed_members(&repository);
    let cargo = &Program::new(repository.cargo(&[]));
    let run = || {
        judged(&repository, |root, log| {
            deps::machete_touched(root, cargo, log)
        })
    };
    let last = || repository.calls("machete").pop().unwrap_or_default();
    let baseless = run();
    assert_eq!(baseless.outcome, Outcome::Passed, "{}", baseless.log);
    assert!(
        baseless.log.contains("no ancestor on develop"),
        "{}",
        baseless.log
    );
    assert!(last().contains("/crates "), "{}", last());
    let commit = [
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "-c",
        "commit.gpgsign=false",
    ];
    repository.git(&[&commit[..], &["commit", "-q", "-m", "develop"]].concat());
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
            false,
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
    let linking = "\n[dependencies]\natomos-alpha = { path = \"../atomos-alpha\" }\n";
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
            "",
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
            "\n[dependencies]\ntempfile = { path = \"../tempfile\" }\n",
        ),
    );
    repository.write("crates/atomos-testkit/src/lib.rs", "");
    repository.write(
        "crates/atomos-alpha/Cargo.toml",
        &member(
            "atomos-alpha",
            "foundation",
            "The library.",
            "\n[dev-dependencies]\natomos-testkit = { path = \"../atomos-testkit\" }\ntempfile = { path = \"../tempfile\" }\n",
        ),
    );
    let program = |more: &str| {
        cli().replace(
            "\n[package.metadata.deb]",
            &format!("\n[dependencies]\natomos-alpha = {{ path = \"../atomos-alpha\" }}\n{more}\n[package.metadata.deb]"),
        )
    };
    repository.write(
        "crates/atomos-cli/Cargo.toml",
        &program("tempfile = { path = \"../tempfile\" }\n"),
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
