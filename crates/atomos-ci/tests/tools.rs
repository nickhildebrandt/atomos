// SPDX-License-Identifier: Apache-2.0

//! The one list of the host's tools, `ci/tools.tsv`, as the repository
//! holds it: it reads, its page `docs/host-tools.md` is what it writes, and
//! the two scripts that install from it agree with it -- Vale's version,
//! and the packages `ci/host-setup.sh` reads from the list rather than
//! from a list of its own (decision 0200).
//!
//! `cargo xtask build generated host-tools` writes the page again.

use std::path::{Path, PathBuf};

use atomos_ci::model::Stage;
use atomos_ci::tools::{self, Tool};
use atomos_conformance::pins::vale;
use atomos_conformance::tools::Kind;

/// The list, `atomos_conformance::tools::LIST` in the repository.
const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv");

/// The page written from it, `tools::PAGE`.
const PAGE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/host-tools.md");

/// The installer of Vale, which pins its version.
const INSTALL_VALE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/install-vale.sh");

/// The root's part of the setup, `atomos_conformance::tools::HOST_SETUP`.
const HOST_SETUP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/host-setup.sh");

#[test]
fn the_paths_read_are_the_library_s() {
    for (path, named) in [
        (LIST, atomos_conformance::tools::LIST),
        (PAGE, tools::PAGE),
        (HOST_SETUP, atomos_conformance::tools::HOST_SETUP),
        (INSTALL_VALE, vale::SCRIPT),
    ] {
        assert!(Path::new(path).ends_with(named), "{path} is not {named}");
    }
}

/// The repository's list, read.
fn listed() -> Vec<Tool> {
    tools::read_file(Path::new(LIST))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Requirement (decision 0059; archreview r6, R6-1): the mutation stage
/// runs the crates' tests -- cargo-mutants' baseline and every mutant -- so
/// every tool a stage that runs the tests needs, it needs too. Oracle: the
/// repository's own list, row by row.
#[test]
fn the_mutation_stage_needs_every_tool_running_the_tests_needs() {
    let tests: Vec<Tool> = listed()
        .into_iter()
        .filter(|tool| tool.stages.contains(&Stage::Affected))
        .collect();
    assert!(!tests.is_empty(), "no tool the tests need");
    for tool in tests {
        assert!(
            tool.stages.contains(&Stage::Mutation),
            "{} is needed by the tests and not by the mutants",
            tool.name
        );
    }
}

/// Requirement (decision 0318): every stage that builds the programs a
/// release ships builds them by `cargo xtask build programs`, which
/// compiles the atomos Desktop's settings schemas with GLib's
/// `glib-compile-schemas`; so each of them needs the package that holds
/// it, named, not reached through another package's dependencies. Oracle:
/// the stages that build by it in ci/legacy.sh -- effect, package,
/// measurements and the bench --, and the repository's own list.
#[test]
fn every_stage_that_builds_the_programs_needs_the_schemas_compiler() {
    let compiler = listed()
        .into_iter()
        .find(|tool| tool.name == "libglib2.0-bin")
        .expect("the package of glib-compile-schemas");
    for stage in [
        Stage::Effect,
        Stage::Package,
        Stage::Measurements,
        Stage::Bench,
    ] {
        assert!(
            compiler.stages.contains(&stage),
            "{stage:?} builds the programs and does not name libglib2.0-bin"
        );
    }
}

#[test]
fn the_list_reads_and_names_every_kind_a_stage_needs() {
    let tools = listed();
    assert!(tools.len() > 50, "{} rows", tools.len());
    for kind in Kind::ALL {
        assert!(
            tools.iter().any(|tool| tool.kind == kind),
            "no row of kind {}",
            kind.word()
        );
    }
    for tool in &tools {
        // A row names a stage, or is a tool of a measurement done by hand,
        // which no stage asks for.
        assert!(
            !tool.stages.is_empty() || tool.written == "by-hand",
            "{} names no stage",
            tool.name
        );
        // A cargo program and a script's are pinned, a package may be,
        // nothing else is.
        match tool.kind {
            Kind::Cargo | Kind::Program => assert!(tool.version.is_some(), "{}", tool.name),
            Kind::Package => {}
            _ => assert_eq!(tool.version, None, "{}", tool.name),
        }
    }
    // What every stage needs before anything: Git and Python.
    for name in ["git", "python3"] {
        let row = tools.iter().find(|tool| tool.name == name).expect("listed");
        assert_eq!(
            row.stages.len(),
            Stage::ALL.len(),
            "{name} is every stage's"
        );
    }
}

/// The repository's root: the list's path, its own name taken off its
/// end -- named by the list and the page, never the root, so that a change
/// to either runs this test (M0.27).
fn checkout_root() -> &'static Path {
    let root = Path::new(
        LIST.strip_suffix(atomos_conformance::tools::LIST)
            .expect("the list's path ends with its name"),
    );
    assert_eq!(root.join(tools::PAGE), Path::new(PAGE));
    root
}

/// The page is what the list writes, as `cargo xtask validate generated
/// host-tools` compares it: the stage-2 holder of the row of
/// ci/generated.tsv (class P, its oracle the writer run now on the list).
///
/// Verifies: STD-STRUCT-15.
#[test]
fn the_page_is_what_the_list_writes() {
    let compared = atomos_ci::generate::host_tools(checkout_root(), false)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        compared.held(),
        "{} is not what {} writes; write it again with cargo xtask build generated host-tools. What \
         differs, the page as held against it as written:\n  {}",
        tools::PAGE,
        atomos_conformance::tools::LIST,
        compared.said().join("\n  ")
    );
}

/// Vale is installed at the version the list pins, as the installer's one
/// reader reads its pin ([`vale::read`]), which the pins' rule C-PINS-1
/// holds in stage 1 too.
#[test]
fn vale_is_installed_at_the_version_the_list_pins() {
    let script = std::fs::read_to_string(INSTALL_VALE).expect("read");
    let pinned =
        vale::read(&script).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let row = listed()
        .into_iter()
        .find(|tool| tool.name == "vale")
        .expect("vale is listed");
    assert_eq!(row.kind, Kind::Program);
    assert_eq!(row.version.as_deref(), Some(pinned.version.as_str()));
}

/// Verifies: REQ-CI-676. Technique: syntax. Oracle: specification -- the
/// root's script builds `ProVerif` at the version the list's row pins, from
/// its maker's HTTPS address, held to a SHA-256 of 64 hexadecimal digits:
/// fetched, then checked, the script ended where the check fails, and only
/// then unpacked, built and installed, in that order.
#[test]
fn proverif_is_built_at_the_version_the_list_pins_and_held_to_its_digest() {
    let script = std::fs::read_to_string(HOST_SETUP).expect("read");
    let assigned = |name: &str| {
        script
            .lines()
            .find_map(|line| line.trim().strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("ci/host-setup.sh assigns {name}"))
            .to_owned()
    };
    let row = listed()
        .into_iter()
        .find(|tool| tool.name == "proverif")
        .expect("proverif is listed");
    assert_eq!(row.kind, Kind::Program);
    assert_eq!(
        row.version.as_deref(),
        Some(assigned("proverif_version").as_str())
    );
    let digest = assigned("proverif_sha256");
    assert!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{digest}"
    );
    assert_eq!(
        assigned("proverif_url"),
        "\"https://bblanche.gitlabpages.inria.fr/proverif/proverif${proverif_version}.tar.gz\""
    );
    let block = script
        .split_once("if named proverif; then")
        .and_then(|(_, after)| after.split_once("\nfi\n"))
        .map(|(block, _)| block)
        .expect("ci/host-setup.sh has a block for the row proverif");
    let steps = [
        "-- curl ",
        "| sha256sum --check --status; then",
        "exit 1",
        "-- tar --extract",
        "-- ./build -nointeract",
        "install -D --mode 0755",
    ];
    // Each step found after the one before it: the order of the steps.
    let mut after = 0;
    for step in steps {
        let found = block[after..]
            .find(step)
            .unwrap_or_else(|| panic!("the block runs {step:?} after its step before"));
        after += found + step.len();
    }
}

/// Verifies: REQ-CI-676. Technique: syntax. Oracle: specification -- each
/// program the root's script installs by a block of its own (`if named
/// <row>; then`) is named where the list's header and the page say what
/// that script installs, and in the row of `curl`, which fetches it.
#[test]
fn every_program_the_root_s_script_installs_is_named_where_the_list_and_the_page_say_so() {
    let script = std::fs::read_to_string(HOST_SETUP).expect("read");
    let list = std::fs::read_to_string(LIST).expect("read");
    let page = std::fs::read_to_string(PAGE).expect("read");
    // The words between `from` and the first `to` after it, of `text`,
    // lower-cased.
    let between = |text: &str, from: &str, to: &str| {
        let (_, after) = text
            .split_once(from)
            .unwrap_or_else(|| panic!("{from:?} is said"));
        let (said, _) = after
            .split_once(to)
            .unwrap_or_else(|| panic!("{to:?} follows {from:?}"));
        said.replace(['#', '\n'], " ").to_lowercase()
    };
    let header = between(&list, "installs what it lacks --", "as root");
    let setup = between(&page, "installs what the machine lacks", "as root");
    let rows = listed();
    let curl = rows
        .iter()
        .find(|tool| tool.name == "curl")
        .expect("curl is listed")
        .why
        .to_lowercase();
    let installed: Vec<&Tool> = rows
        .iter()
        .filter(|tool| {
            tool.kind == Kind::Program && script.contains(&format!("if named {}; then", tool.name))
        })
        .collect();
    assert_eq!(
        installed
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["vale", "proverif"]
    );
    for tool in installed {
        for (where_said, said) in [
            ("the list's header", &header),
            ("the page", &setup),
            ("the row curl", &curl),
        ] {
            assert!(
                said.contains(&tool.name),
                "{where_said} does not name {}: {said}",
                tool.name
            );
        }
    }
}

#[test]
fn the_root_s_script_installs_the_list_s_packages_and_no_list_of_its_own() {
    let script = std::fs::read_to_string(HOST_SETUP).expect("read");
    assert!(
        script.contains(r#"awk -F '\t' '$1 == "package" { print $2 "\t" $3 }' "$here/tools.tsv""#),
        "ci/host-setup.sh reads its packages from ci/tools.tsv"
    );
    // No package of the list is installed by a command of the script's own:
    // no line outside its comments names one, but as what the script asks
    // of it -- whether it is a row named (`named`), or installed
    // (`installed`, dpkg's word) -- or as a program it runs as the person
    // (`runuser -u "$who" -- curl`, ProVerif's fetch), which uses the
    // package and installs nothing.
    let words: Vec<&str> = script
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(|line| {
            line.split(|character: char| character.is_whitespace() || character == ';')
        })
        .filter(|word| !word.is_empty())
        .collect();
    let asked = |at: usize| {
        at.checked_sub(1)
            .and_then(|before| words.get(before))
            .is_some_and(|before| ["named", "installed"].contains(before))
            || (at >= 4 && words[at - 4..at] == ["runuser", "-u", "\"$who\"", "--"])
    };
    for tool in listed().iter().filter(|tool| tool.kind == Kind::Package) {
        let named = words
            .iter()
            .enumerate()
            .any(|(at, word)| *word == tool.name && !asked(at));
        assert!(!named, "ci/host-setup.sh names {} itself", tool.name);
    }
}

/// The commands of the root's script, found on its `PATH`, that need root,
/// change the machine or read its state, each replaced by a stand-in that
/// notes its call: `id` answers as root, `getent` finds the group lanes
/// where the run says so, `dpkg-query` says installed the packages the run
/// had before and those `apt-get` installed since, `loginctl` lists two
/// slots' managers, `runuser` notes the directory its command would run in,
/// `apt-config` names a directory of the run's own as APT's (beside the
/// calls noted, `<file>.apt/`), `apt-cache` says a package is built from
/// the source its name begins with, up to its first `-` (QEMU's emulator
/// from `qemu`), and the rest do nothing. The steps of the rows not named -- the files
/// under `/etc` and Vale's installer -- are not run at all.
const ROOT_S_COMMANDS: [&str; 14] = [
    "id",
    "getent",
    "dpkg-query",
    "loginctl",
    "apt-get",
    "apt-mark",
    "apt-config",
    "apt-cache",
    "systemctl",
    "runuser",
    "udevadm",
    "setfacl",
    "sysctl",
    "usermod",
];

/// The account the stand-ins' run is set up for, as `sudo` names it.
const SETUP_ACCOUNT: &str = "atomos-host-setup-test";

/// The variable that names the file the stand-ins note their calls in;
/// beside it, `<file>.installed` holds the packages installed, a line each,
/// and `<file>.lanes` is there where the machine has the group lanes.
const NOTED: &str = "ATOMOS_HOST_SETUP_CALLS";

/// The user ID the stand-in of `id` gives the person.
const PERSON_ID: u32 = 4242;

/// What the stand-in of `command` does, after noting its call: `id -u`
/// answers 0, root's, and `id -u <who>` the person's, [`PERSON_ID`];
/// `runuser -l <who> -c '... && cd <dir> && <steps>'` resolves its `cd`
/// alone, as bash reads the quoting the script wrote, and notes where it
/// would run, never the steps themselves.
fn stand_in(command: &str) -> String {
    let after = match command {
        "id" => format!("if [ $# -eq 1 ]; then echo 0; else echo {PERSON_ID}; fi\n"),
        "getent" => format!("[ -e \"${NOTED}.lanes\" ]\n"),
        "dpkg-query" => format!(
            "if grep -qx -- \"${{!#}}\" \"${NOTED}.installed\"; then printf installed; else exit 1; fi\n"
        ),
        "apt-get" => format!(
            "for package in \"${{@:5}}\"; do printf '%s\\n' \"${{package%%=*}}\"; done >> \"${NOTED}.installed\"\n"
        ),
        "loginctl" => "printf '1001 lane01 yes active\\n1002 lane02 yes active\\n'\n".to_owned(),
        "apt-config" => format!(
            "mkdir -p \"${NOTED}.apt/sources.list.d\" \"${NOTED}.apt/preferences.d\"\n\
             printf \"apt_etc='%s/'\\n\" \"${NOTED}.apt\"\n"
        ),
        "apt-cache" => "package=${2%%=*}\nprintf 'Package: %s\\nSource: %s (1)\\n' \"$package\" \"${package%%-*}\"\n".to_owned(),
        "runuser" => format!(
            "before=${{4%%cd *}}\n\
             change=${{4#\"$before\"}}\n\
             directory=$(eval \"${{change%%&&*}}\" && pwd) || exit 1\n\
             printf 'in %s:%s\\n' \"$directory\" \"${{change#*&&}}\" >> \"${NOTED}\"\n"
        ),
        _ => String::new(),
    };
    format!("#!/bin/bash\nprintf '%s\\n' \"${{0##*/}} $*\" >> \"${NOTED}\"\n{after}")
}

/// `ci/host-setup.sh` run under `set -u` to its end for the rows `named`,
/// with the root's commands replaced by [`stand_in`]s on the `PATH`, on a
/// machine that has the packages `before` installed and is a gate host
/// where `gate_host`: the calls noted, in order, the checkout the script is
/// part of, and the source and the preferences it gave APT (empty where it
/// gave none). The run must succeed, say no unset variable and end
/// with its last word.
fn set_up(named: &[&str], before: &[&str], gate_host: bool) -> (Vec<String>, PathBuf, [String; 2]) {
    let place = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let stand_ins = place.path().join("bin");
    std::fs::create_dir(&stand_ins).expect("its directory of stand-ins");
    let noted = place.path().join("calls");
    let state = |ending: &str| PathBuf::from(format!("{}.{ending}", noted.display()));
    std::fs::write(
        state("installed"),
        before
            .iter()
            .flat_map(|package| [*package, "\n"])
            .collect::<String>(),
    )
    .expect("the packages there before");
    if gate_host {
        std::fs::write(state("lanes"), "").expect("the group lanes");
    }
    for command in ROOT_S_COMMANDS {
        atomos_testkit::executable::write(stand_ins.join(command), stand_in(command), 0o755);
    }
    let script = std::fs::canonicalize(HOST_SETUP).expect("the script's path");
    let checkout = script
        .parent()
        .and_then(Path::parent)
        .expect("the checkout the script is in")
        .to_owned();
    let path = std::env::var("PATH").unwrap_or_default();
    let ran = atomos_testkit::run::Run::new("/bin/bash")
        .args(std::iter::once(script.as_os_str()).chain(named.iter().map(std::ffi::OsStr::new)))
        .env("PATH", format!("{}:{path}", stand_ins.display()))
        .env("SUDO_USER", SETUP_ACCOUNT)
        .env(NOTED, &noted)
        .env("LC_ALL", "C")
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "ci/host-setup.sh failed: {said}");
    assert!(!said.contains("unbound variable"), "{said}");
    assert!(said.ends_with("host-setup: done\n"), "{said}");
    let calls = std::fs::read_to_string(&noted).expect("the calls noted");
    let given = |file: &str| std::fs::read_to_string(state("apt").join(file)).unwrap_or_default();
    (
        calls.lines().map(str::to_owned).collect(),
        checkout,
        [
            given("sources.list.d/atomos-pinned.sources"),
            given("preferences.d/atomos-pinned"),
        ],
    )
}

/// The calls of the setup up to the snapshot's, the person's user ID asked
/// first: what the machine's own rows made of it.
fn before_the_snapshot(calls: &[String]) -> &[String] {
    let at = calls
        .iter()
        .position(|call| *call == format!("id -u {SETUP_ACCOUNT}"))
        .unwrap_or_else(|| panic!("the person's ID is asked: {calls:#?}"));
    &calls[..at]
}

#[test]
fn the_root_s_script_sets_up_a_package_row_and_the_snapshot_in_its_checkout() {
    // The oracle is the calls in their order: the packages installed from
    // the list, then the advisory snapshot refreshed and its timer
    // installed as the person, in the checkout the script is part of; no
    // row's own step not named runs, and no variable is found unset on the
    // way. An unset variable inside a command substitution ends only that
    // subshell, and the command runs with the value empty: the checkout's,
    // unset until 2026-12-22, sent the snapshot's commands to the person's
    // home (`cd` with no directory), which the directory the `runuser`
    // stand-in resolves finds. A row's other steps are not run here: each
    // needs root and writes under `/etc` or `/usr/local`.
    let (calls, checkout, _) = set_up(&["pipewire"], &[], false);
    // Root asked for; whether the machine is a gate host and had PipeWire,
    // asked before anything is installed; the package installed; and, as
    // this setup brought PipeWire, its session units masked.
    assert_eq!(
        before_the_snapshot(&calls),
        [
            "id -u",
            "getent group lanes",
            "dpkg-query -W -f=${db:Status-Status} pipewire",
            "apt-get install -y --no-install-recommends --allow-downgrades pipewire",
            "dpkg-query -W -f=${db:Status-Status} pipewire",
            "systemctl --global mask pipewire.socket pipewire.service",
        ]
    );
    // The person's own user ID asked, and the snapshot's commands run as
    // the person with the runtime directory of that ID -- the person's user
    // manager, which installs the timer, is reached through it -- in the
    // checkout.
    assert_eq!(calls.len(), 9, "{calls:#?}");
    assert_eq!(calls[6], format!("id -u {SETUP_ACCOUNT}"));
    // The command as bash runs it: the script's line breaks inside it are
    // continuations, its indentation spaces between words.
    let command = calls[7].split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        command.starts_with(&format!(
            "runuser -l {SETUP_ACCOUNT} -c export XDG_RUNTIME_DIR=/run/user/{PERSON_ID} && cd "
        )),
        "{command}"
    );
    let resolved = format!("in {}:", checkout.display());
    assert!(
        calls[8].starts_with(&resolved),
        "{} is not {resolved}...",
        calls[8]
    );
    for step in [
        "cargo xtask schedule run --checkout . advisory-snapshot",
        "cargo xtask schedule run toolchain-snapshot",
        "cargo xtask schedule install",
    ] {
        assert!(calls[8].contains(step), "{} runs no {step}", calls[8]);
    }
}

/// Verifies: REQ-CI-379. Technique: decision table (a gate host or not;
/// PipeWire there before or brought now). Oracle: specification (a gate
/// host's session units masked whatever was there before, and stopped in
/// every manager that runs them; a person's own machine keeps the sound it
/// had).
#[test]
fn a_gate_host_s_pipewire_is_masked_and_stopped_whatever_was_there_before() {
    let (calls, _, _) = set_up(&["pipewire"], &["pipewire"], true);
    assert_eq!(
        before_the_snapshot(&calls),
        [
            "id -u",
            "getent group lanes",
            "dpkg-query -W -f=${db:Status-Status} pipewire",
            "apt-get install -y --no-install-recommends --allow-downgrades pipewire",
            "dpkg-query -W -f=${db:Status-Status} pipewire",
            "systemctl --global mask pipewire.socket pipewire.service",
            "loginctl list-users --no-legend",
            "systemctl --user --machine=lane01@ stop pipewire.socket pipewire.service",
            "systemctl --user --machine=lane02@ stop pipewire.socket pipewire.service",
        ]
    );
    // No gate host, and PipeWire there before: its sound kept.
    let (calls, _, _) = set_up(&["pipewire"], &["pipewire"], false);
    assert!(
        !before_the_snapshot(&calls)
            .iter()
            .any(|call| call.starts_with("systemctl") || call.starts_with("loginctl")),
        "{calls:#?}"
    );
}

/// Technique: partition -- two pinned rows of one source package, one of
/// another, and an unpinned row set up in one run. Oracle: specification
/// (`ci/tools.tsv`'s header and the coordinator's ruling of 2026-12-30 on
/// block virgltests' review, finding 3: a pinned package installed as
/// `<name>=<version>` from snapshot.debian.org of one fixed date, its
/// Release checked with Debian's key and only its Valid-Until not asked,
/// the source limited by APT's pinning to the pinned versions of their
/// source packages, and no hold; an unpinned one by its name alone).
#[test]
fn the_root_s_script_installs_a_pinned_package_from_the_snapshot_by_pinning_alone() {
    let version = |name: &str| {
        listed()
            .into_iter()
            .find(|tool| tool.name == name)
            .and_then(|tool| tool.version)
            .unwrap_or_else(|| panic!("{name} is pinned"))
    };
    let (emulator, opengl) = (
        atomos_qemu::machine::QEMU_PACKAGE,
        atomos_qemu::machine::QEMU_OPENGL_PACKAGE,
    );
    let (epoxy, qemu) = (version("libepoxy0"), version(emulator));
    assert_eq!(version(opengl), qemu);
    let (calls, _, [source, preferences]) = set_up(
        &["libepoxy0", emulator, opengl, "pipewire"],
        &["pipewire"],
        false,
    );
    assert_eq!(
        before_the_snapshot(&calls),
        [
            "id -u".to_owned(),
            "getent group lanes".to_owned(),
            "dpkg-query -W -f=${db:Status-Status} pipewire".to_owned(),
            "apt-config shell apt_etc Dir::Etc/d".to_owned(),
            "apt-get update".to_owned(),
            format!("apt-cache show libepoxy0={epoxy}"),
            format!("apt-cache show {emulator}={qemu}"),
            format!("apt-cache show {opengl}={qemu}"),
            format!("apt-mark unhold libepoxy0 {emulator} {opengl}"),
            format!(
                "apt-get install -y --no-install-recommends --allow-downgrades \
                 libepoxy0={epoxy} pipewire {emulator}={qemu} {opengl}={qemu}"
            ),
            "dpkg-query -W -f=${db:Status-Status} pipewire".to_owned(),
        ]
    );
    assert!(
        source.starts_with("Types: deb\nURIs: https://snapshot.debian.org/archive/debian/"),
        "{source}"
    );
    assert!(
        source.ends_with(
            "/\nSuites: trixie\nComponents: main\n\
             Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg\n\
             Check-Valid-Until: no\n"
        ),
        "{source}"
    );
    // One stanza for each source package, its packages at the row's
    // version: QEMU's two rows one.
    assert_eq!(
        preferences,
        format!(
            "Package: *\nPin: origin \"snapshot.debian.org\"\nPin-Priority: -1\n\n\
             Package: src:libepoxy0\nPin: version {epoxy}\nPin-Priority: 1001\n\n\
             Package: src:qemu\nPin: version {qemu}\nPin-Priority: 1001\n"
        )
    );
}

/// The rows of the host's drawer of every machine's 3D screen are pinned,
/// and the render node they draw on is a setting of the same stages: the
/// stages that boot a machine, as /dev/kvm is theirs. Technique: the
/// repository's data, read by the list's one reader. Oracle: specification
/// (vgemroute, section 8: the drawer's packages pinned, whose version moves
/// a reference picture).
#[test]
fn the_host_s_drawer_is_pinned_for_every_stage_that_boots_a_machine() {
    let tools = listed();
    let kvm = tools
        .iter()
        .find(|tool| tool.name == "/dev/kvm")
        .expect("/dev/kvm is listed");
    for name in [
        atomos_qemu::machine::QEMU_PACKAGE,
        atomos_qemu::machine::QEMU_OPENGL_PACKAGE,
        "libvirglrenderer1",
        "mesa-libgallium",
        "libgl1-mesa-dri",
        "libegl-mesa0",
        "libgbm1",
        "libllvm19",
        "libepoxy0",
    ] {
        let row = tools
            .iter()
            .find(|tool| tool.kind == Kind::Package && tool.name == name)
            .unwrap_or_else(|| panic!("{name} is listed"));
        assert!(row.version.is_some(), "{name} is pinned");
        assert!(
            kvm.stages.iter().all(|stage| row.stages.contains(stage)),
            "{name} is every stage's that boots a machine"
        );
    }
    for (kind, name) in [
        (Kind::Setting, "render-node"),
        (Kind::Package, "linux-image-amd64"),
    ] {
        let row = tools
            .iter()
            .find(|tool| tool.kind == kind && tool.name == name)
            .unwrap_or_else(|| panic!("{name} is listed"));
        assert_eq!(row.stages, kvm.stages, "{name}");
    }
}

#[test]
fn a_device_the_tests_open_is_listed_for_them_and_given_to_the_person() {
    // /dev/udmabuf, which Debian gives the kvm group alone: the tests that
    // make DMA-BUFs of memory open it (atomos-syscall's `dmabuf`, the
    // graphics, protocol and compositor tests), so a machine whose person
    // lacks it is refused by the preflight, not failed by their panics --
    // and the root's script gives it.
    let row = listed()
        .into_iter()
        .find(|tool| tool.name == "/dev/udmabuf")
        .expect("/dev/udmabuf is listed");
    assert_eq!(row.kind, Kind::Device);
    for stage in [Stage::Affected, Stage::Mechanism, Stage::Coverage] {
        assert!(row.stages.contains(&stage), "{}", stage.word());
    }
    let script = std::fs::read_to_string(HOST_SETUP).expect("read");
    assert!(
        script
            .contains("if named /dev/udmabuf; then\n    setfacl -m \"u:${who}:rw\" /dev/udmabuf\n")
    );
}

/// `ci/host-setup.sh` run with `arguments` as an ordinary user, `person`
/// the one who ran sudo where it is not empty: its status and what it said.
fn host_setup_by(person: &str, arguments: &[&str]) -> (Option<i32>, String) {
    let mut command = atomos_testkit::run::command("bash");
    command
        .arg(HOST_SETUP)
        .args(arguments)
        .env_remove("SUDO_USER");
    if !person.is_empty() {
        command.env("SUDO_USER", person);
    }
    let out = command.output().expect("bash runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// `ci/host-setup.sh`'s command line, as an ordinary user runs it: read
/// before root is asked for, so that a wrong one is refused as anyone runs
/// it. Boundary values of `--slots` (1 and 999 the ends, 0 and 1000 just
/// outside; 99 and 100 where the slots' names pass from two digits to
/// three), words that are no count, a count missing, a run account of
/// `--runs` that is no lower-case word with a letter first or is a slot's
/// name, and a row the list does not have are each refused with status 1
/// and the reason; a right line gets as far as the refusal to run without
/// root.
#[test]
fn the_root_s_script_reads_its_command_line_before_it_asks_for_root() {
    let run = |arguments: &[&str]| host_setup_by("", arguments);
    let root = atomos_testkit::run::command("id")
        .arg("-u")
        .output()
        .is_ok_and(|out| out.stdout.trim_ascii() == b"0");
    for count in ["0", "1000", "0100", "abc", "1x", "-1", ""] {
        assert_eq!(
            run(&["--slots", count]),
            (
                Some(1),
                format!("host-setup: --slots takes a count from 1 to 999, not '{count}'\n")
            ),
            "--slots {count:?}"
        );
    }
    assert_eq!(
        run(&["--slots"]),
        (
            Some(1),
            "host-setup: --slots takes a count from 1 to 999, not ''\n".to_owned()
        )
    );
    for name in ["lane07", "QA", "1qa", "qa-1", "", "qa,lane100"] {
        let refused = name.rsplit(',').next().unwrap_or_default();
        assert_eq!(
            run(&["--slots", "2", "--runs", name]),
            (
                Some(1),
                format!(
                    "host-setup: --runs takes lower-case words, a letter first, none a slot's name, not '{refused}'\n"
                )
            ),
            "--runs {name:?}"
        );
    }
    let (status, said) = run(&["--slots", "2", "no-such-row"]);
    assert_eq!(status, Some(1));
    assert!(
        said.ends_with("/ci/tools.tsv\n")
            && said.starts_with("host-setup: no-such-row is no row of "),
        "{said}"
    );
    if !root {
        for arguments in [
            &["--slots", "1", "subordinate-ids"][..],
            &["--slots", "99", "subordinate-ids"][..],
            &["--slots", "100", "subordinate-ids"][..],
            &["--slots", "999", "subordinate-ids"][..],
            &["--slots", "2", "--runs", "qa,research", "subordinate-ids"][..],
            &["subordinate-ids"][..],
        ] {
            let (status, said) = run(arguments);
            assert_eq!(status, Some(1), "{arguments:?}");
            assert!(
                said.starts_with("host-setup: run it as root: sudo bash "),
                "{arguments:?}: {said}"
            );
        }
    }
}

/// Verifies: REQ-CI-381. Technique: equivalence partitioning of a row's
/// columns as `ci/host-setup.sh` reads the list, as an ordinary user runs
/// it: fewer than the list's six -- refused at its line, before root is
/// asked for --, six, and more than six, a column the list gains, which
/// the script reads on and gets as far as the refusal to run without root.
/// Oracle: the script's own account of the list's form (archreview
/// finding 6: no row drops out of a machine's setup without a word).
#[test]
fn the_root_s_script_refuses_a_row_short_of_the_list_s_columns() {
    let run = |list: &str| {
        let place = tempfile::Builder::new()
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory");
        let ci = place.path().join("ci");
        std::fs::create_dir(&ci).expect("its ci/");
        std::fs::copy(HOST_SETUP, ci.join("host-setup.sh")).expect("the script copied");
        std::fs::write(ci.join("tools.tsv"), list).expect("the list written");
        let out = atomos_testkit::run::command("bash")
            .arg(ci.join("host-setup.sh"))
            .env_remove("SUDO_USER")
            .output()
            .expect("bash runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            ci,
        )
    };
    let header = "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n";
    let (status, said, ci) = run(&format!(
        "{header}package\tgit\t-\tall\tcrates/a/src/lib.rs\tthe tree\n\n\
         package\tsystemd\t-\ttests\twhy\n"
    ));
    assert_eq!(status, Some(1), "{said}");
    assert_eq!(
        said,
        format!(
            "host-setup: line 5 of {} has 5 column(s), not the list's six or more: kind, name, \
             version, stages, used by and why\n",
            ci.join("tools.tsv").display()
        )
    );
    let root = atomos_testkit::run::command("id")
        .arg("-u")
        .output()
        .is_ok_and(|out| out.stdout.trim_ascii() == b"0");
    if !root {
        let (status, said, _) = run(&format!(
            "{header}package\tgit\t-\tall\tcrates/a/src/lib.rs\tthe tree\n\
             package\tsystemd\t-\ttests\tcrates/a/src/lib.rs\towner: a\twhy\n"
        ));
        assert_eq!(status, Some(1), "{said}");
        assert!(
            said.starts_with("host-setup: run it as root: sudo bash "),
            "{said}"
        );
    }
}

/// Verifies: REQ-CI-6205. Technique: partition -- a run account of
/// `--runs` named as a keeper, the candidate stage, the runs' group, root
/// or the person who ran sudo, or named twice. Oracle: specification --
/// CONTRIBUTING §2: the setup takes over no account it keeps for another,
/// and each is refused with status 1 and the reason before root is asked
/// for.
#[test]
fn a_run_account_named_as_another_or_twice_is_refused_before_root() {
    for (person, name) in [
        ("", "toolchain"),
        ("", "toolbuild"),
        ("", "advisories"),
        ("", "releases"),
        ("", "crates"),
        ("", "candidate"),
        ("", "lanes"),
        ("", "root"),
        ("someone", "qa,someone"),
    ] {
        let refused = name.rsplit(',').next().unwrap_or_default();
        assert_eq!(
            host_setup_by(person, &["--slots", "2", "--runs", name]),
            (
                Some(1),
                format!(
                    "host-setup: --runs takes no name the setup keeps for another account or group, not '{refused}'\n"
                )
            ),
            "--runs {name:?}"
        );
    }
    assert_eq!(
        host_setup_by("", &["--slots", "2", "--runs", "qa,research,qa"]),
        (Some(1), "host-setup: --runs names 'qa' twice\n".to_owned())
    );
}
