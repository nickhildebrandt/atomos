// SPDX-License-Identifier: Apache-2.0

//! The repository of the `deps` stage's tests (`tests/deps.rs`): a
//! workspace of the test's own, its graph said by the real `cargo
//! metadata`, and the test's cargo beside it answering for cargo-deny,
//! cargo-audit and cargo-machete as each test writes it.

use std::path::PathBuf;

use atomos_ci::process::Program;
use atomos_ci::{deps, generate};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The cargo that built the tests: the one that says the graph.
pub(crate) const CARGO: &str = env!("CARGO");

/// The test's cargo, its answers written in: the graph asked of the real
/// one, or answered out of its form (`junk`), with no error said
/// (`mute`), naming a package built from a path no file system holds
/// (`ghost`), or as a file of the test's own says it, the directory it is
/// asked in for `@ROOT@` (`file:<path>`); the build program's graph asked
/// of the real one (`tree`); each tool passing, refusing with coded
/// diagnostics (`banned`; `refused`, a crate and a feature), stopping on a
/// lock that no longer fits (`broken`), failing with no error said
/// (`unsaid`), ending of itself by a signal (`signalled`), or -- the graph
/// too -- never ending of itself, until it is ended (`held`) -- each call
/// noted, the directory it was started in, the toolchain rustup would run
/// it under and whether rustup may install one, and how many bytes the
/// program's `src/main.rs` it was handed holds.
const FAKE: &str = r#"#!/bin/bash
locked=()
[ "$1" != --locked ] || { locked=(--locked); shift; }
printf '%s\n' "$*" >> @CALLS@
printf '%s\n' "$PWD" >> @PLACES@
printf '%s %s\n' "${RUSTUP_TOOLCHAIN-unset}" "${RUSTUP_AUTO_INSTALL-unset}" >> @TOOLCHAINS@
printf '%s %s\n' "$1" "$(wc -c 2>/dev/null < crates/atomos-cli/src/main.rs || echo none)" >> @SIZES@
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
pub(crate) fn member(name: &str, place: &str, sentence: &str, more: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nedition.workspace = true\nlicense.workspace = true\npublish.workspace = true\nversion.workspace = true\ndescription = \"{sentence}\"\n\n[package.metadata.atomos]\ndomain = \"{place}\"\n{more}"
    )
}

/// The command-line interface's manifest: the one program a release ships.
pub(crate) fn cli() -> String {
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
pub(crate) const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
                     package\tgit\t-\tall\tci/host-setup.sh\tthe repository\n";

/// The workspace's own pin of the toolchain, as it is.
pub(crate) const PIN: &str = include_str!("../../../../rust-toolchain.toml");

/// The root manifest, its members `members`, with `more` after it.
pub(crate) fn root(members: &str, more: &str) -> String {
    format!(
        "[workspace]\nresolver = \"3\"\nmembers = [{members}]\n\n[workspace.package]\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n{more}"
    )
}

/// A repository of the test's own, its cargo beside it, in a directory
/// removed when the test ends.
pub(crate) struct Repository {
    directory: tempfile::TempDir,
}

impl Repository {
    /// The workspace every rule of the stage passes, both locks written by
    /// the real cargo, every file staged.
    pub(crate) fn new() -> Self {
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
    pub(crate) fn paged(&self) {
        let root = self.root();
        let licences =
            generate::licences(&root, &Program::cargo()).expect("the licences, from Cargo");
        generate::dependencies(&root, &licences, true).expect("the page written");
        self.git(&["add", "docs/dependencies.md"]);
    }

    /// The repository.
    pub(crate) fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
    }

    /// `text` written to `path` in the repository.
    pub(crate) fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// The crate at `directory` made a member of the workspace.
    pub(crate) fn enrol(&self, directory: &str) {
        let manifest = self.root().join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest).expect("the root manifest");
        let listed = text.replacen("members = [", &format!("members = [\"{directory}\", "), 1);
        assert_ne!(listed, text, "a root manifest that lists its members");
        std::fs::write(manifest, listed).expect("written");
    }

    /// The lock of the project in `directory` written by the real cargo.
    pub(crate) fn lock(&self, directory: &str) {
        let said = Run::new(CARGO)
            .args(["generate-lockfile", "--offline"])
            .current_dir(self.root().join(directory))
            .timeout(Timeout::Start)
            .output()
            .expect("cargo ran");
        assert!(said.status.success(), "the lock of {directory}: {said:?}");
    }

    /// What is staged, committed by a name of the test's own and no
    /// address.
    pub(crate) fn commit(&self, message: &str) {
        self.git(&[
            "-c",
            "user.name=atomos",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            message,
        ]);
    }

    /// What Git asked in the repository answers, its last line's end left.
    pub(crate) fn output(&self, arguments: &[&str]) -> String {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(self.root())
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.stdout).trim_end().to_owned()
    }

    /// Git asked in the repository.
    pub(crate) fn git(&self, arguments: &[&str]) {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(self.root())
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    }

    /// The test's cargo, answering as `answers` -- placeholder and answer
    /// -- writes it, every other answer a pass.
    pub(crate) fn cargo(&self, answers: &[(&str, &str)]) -> PathBuf {
        let mut script = FAKE
            .replace("@CALLS@", &self.path("calls").display().to_string())
            .replace("@PLACES@", &self.path("places").display().to_string())
            .replace(
                "@TOOLCHAINS@",
                &self.path("toolchains").display().to_string(),
            )
            .replace("@SIZES@", &self.path("sizes").display().to_string())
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
    pub(crate) fn path(&self, path: &str) -> PathBuf {
        self.directory.path().join(path)
    }

    /// The calls of the test's cargo, each its arguments, of `tool`.
    pub(crate) fn calls(&self, tool: &str) -> Vec<String> {
        std::fs::read_to_string(self.path("calls"))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.split(' ').next() == Some(tool))
            .map(str::to_owned)
            .collect()
    }

    /// Both locks, as the repository holds them.
    pub(crate) fn locks(&self) -> (Vec<u8>, Vec<u8>) {
        let read = |path: &str| std::fs::read(self.root().join(path)).expect("a lock");
        (read("Cargo.lock"), read("fuzz/Cargo.lock"))
    }
}

/// Crates standing in for clap, `clap_builder`, regex, a foreign crate
/// built on regex, `searcher`, and loom, by path, so that the real
/// cargo-deny resolves their features and their graph offline: clap's
/// `color` on by default and handed to `clap_builder`'s, as the real crates
/// have it, and `searcher` depending on regex, as tss-esapi did before
/// M3.309 took it out. Out of the workspace's members, as a crate of the
/// registry is: cargo-deny turns on every feature of every member.
pub(crate) const STAND_INS: [(&str, &str); 10] = [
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
        "stand-ins/searcher/Cargo.toml",
        "[package]\nname = \"searcher\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\n\n[dependencies]\nregex = { path = \"../regex\" }\n",
    ),
    ("stand-ins/clap_builder/src/lib.rs", ""),
    ("stand-ins/clap/src/lib.rs", ""),
    ("stand-ins/regex/src/lib.rs", ""),
    ("stand-ins/searcher/src/lib.rs", ""),
    (
        "stand-ins/loom/Cargo.toml",
        "[package]\nname = \"loom\"\nversion = \"0.7.3\"\nedition = \"2024\"\nlicense = \"MIT\"\npublish = false\n",
    ),
    ("stand-ins/loom/src/lib.rs", ""),
];

/// A dependency on the clap standing in, from a member, written `more`:
/// taken from the workspace, as every member takes its crates, without
/// clap's defaults unless it asks for them.
pub(crate) const CLAP: &str = "clap = { workspace = true";

/// The workspace's dependency on the library, which a member takes from
/// it, wherever the folders of the two lie.
pub(crate) const LIBRARY: &str =
    "\n[workspace.dependencies]\natomos-alpha = { path = \"crates/atomos-alpha\" }\n";

/// The workspace's dependencies of [`Repository::standing_in`]: the
/// stand-ins, clap once more under another name, and the library.
const STANDING_IN: &str = "\n[workspace.dependencies]\n\
     arguments = { package = \"clap\", path = \"stand-ins/clap\", default-features = false }\n\
     atomos-alpha = { path = \"crates/atomos-alpha\" }\n\
     clap = { path = \"stand-ins/clap\", default-features = false }\n\
     loom = { path = \"stand-ins/loom\" }\n\
     regex = { path = \"stand-ins/regex\" }\n\
     searcher = { path = \"stand-ins/searcher\" }\n";

impl Repository {
    /// The repository with the stand-ins ([`STAND_INS`]), held by the
    /// repository's own configurations of cargo-deny, the program a
    /// release ships depending on `program` and its tests on `tests`, a
    /// library it may link -- `atomos-alpha` -- on `library`, and a member
    /// no program links -- `atomos-helper` -- on `helper`; locked by the
    /// real cargo where `locked`, every file staged.
    pub(crate) fn standing_in(
        program: &str,
        tests: &str,
        library: &str,
        helper: &str,
        locked: bool,
    ) -> Self {
        let repository = Self::new();
        for (path, text) in STAND_INS {
            repository.write(path, text);
        }
        for (path, text) in [
            ("deny.toml", include_str!("../../../../deny.toml")),
            (
                "ci/deny-shipped.toml",
                include_str!("../../../../ci/deny-shipped.toml"),
            ),
            (
                "Cargo.toml",
                &root(
                    "\"crates/atomos-alpha\", \"crates/atomos-ci\", \"crates/atomos-cli\", \
                     \"crates/atomos-helper\"]\nexclude = [\"stand-ins\"",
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
            // The driver, whose code the shipped programs' verdict rests
            // on ([`deps::shipped_narrow`]).
            (
                "crates/atomos-ci/Cargo.toml",
                &member("atomos-ci", "foundation", "The driver.", ""),
            ),
            ("crates/atomos-ci/src/lib.rs", ""),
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
pub(crate) fn toolchain_cargo() -> std::ffi::OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| CARGO.into())
}
