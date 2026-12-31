// SPDX-License-Identifier: Apache-2.0

//! The host's tools' own tests, in a file of their own beside the list's
//! reader they hold (C-LENGTH-1: the module grew past 3000 lines with them).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use super::{
    Error, Host, Installs, Kind, Left, Linked, Malformed, Missing, Pin, Scope, Tool, group,
    installed, lacking, linking, missing, named, page, provide, read, read_file, said_missing,
    setup, state, subordinate_ids,
};
use crate::model::Stage;
use crate::process::Program;

/// Verifies: CLI-021, `--for`. Technique: partition -- the stages'
/// words, a word of none, a word that is no text. Oracle:
/// specification (the stages' words, comma-separated).
#[test]
fn a_scope_is_read_of_the_stages_words_alone() {
    use std::os::unix::ffi::OsStrExt;

    use atomos_arguments::FromArgument;
    let read = |word: &[u8]| Scope::from_argument(std::ffi::OsStr::from_bytes(word));
    assert_eq!(
        read(b"docs,docbuild").map(|scope| scope.0),
        Ok(vec![Stage::Docs, Stage::Docbuild])
    );
    assert!(read(b"pakage").is_err());
    assert!(read(b"docs,\xff").is_err());
}

/// Verifies: CLI-021, `--for`'s groups. Technique: partition -- each
/// group the tree declares, a word of none. Oracle: specification (the
/// groups the command line's tree checks `--for` against).
#[test]
fn the_tree_s_groups_are_the_scope_s_own() {
    for word in atomos_task_grammar::tools::GROUPS {
        assert!(group(word).is_some(), "{word}");
    }
    assert!(group("docs").is_none());
}

/// Verifies: CLI-041, `doctor --json`'s document. Technique: partition
/// -- a row `setup` gives, a device it cannot. Oracle: specification
/// (the list's rows as written; a device only the machine can offer).
#[test]
fn the_state_names_each_row_lacking_and_whether_setup_gives_it() {
    let list = "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
                device\t/nonexistent/kvm\t-\teffect\tci/host-setup.sh\tmachines\n";
    let (directory, look) = checkout(list, 0);
    let lacked = state(directory.path(), &Stage::ALL, &look).expect("looked");
    let named: Vec<(&str, &str, bool)> = lacked
        .iter()
        .map(|row| (row.name.as_str(), row.kind, row.given_by_setup))
        .collect();
    assert_eq!(
        named,
        [
            ("git", "package", true),
            ("/nonexistent/kvm", "device", false)
        ]
    );
}

const LIST: &str = "# kind\tname\tversion\tstages\tused by\twhy\n\
                    package\tgit\t-\tall\tci/host-setup.sh\tthe tree is read through it\n\
                    \n\
                    cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences and bans\n\
                    program\tvale\t3.31.0\tdocs,docbuild\tci/host-setup.sh\tthe manual's style\n\
                    device\t/dev/null\t-\teffect\tci/host-setup.sh\tanything\n\
                    setting\tsubordinate-ids\t-\ttests\tci/host-setup.sh\tthe build sandbox\n\
                    device\t/dev/zero\t-\tcompile\tci/host-setup.sh\tanything compiled\n\
                    package\tfixture-tools\t-\ttests\tci/host-setup.sh\towner: atomos-alpha\t\
                    spellings: command fixture-tool run\tthrough: atomos_alpha::run\t\
                    unreached: a script\tthe fixture's programs\n";

#[test]
fn the_list_reads_into_rows_with_their_stages() {
    let tools = read(LIST).expect("read");
    assert_eq!(tools.len(), 7);
    // The owned spellings' columns the one reader keeps, C-SPELLINGS-1's
    // to read, and nothing here does.
    assert_eq!(
        (
            tools[6].name.as_str(),
            tools[6].written.as_str(),
            tools[6].keyed.len(),
            tools[6].why.as_str()
        ),
        ("fixture-tools", "tests", 4, "the fixture's programs")
    );
    assert_eq!(tools[0].stages.len(), Stage::ALL.len());
    assert_eq!(tools[1].version.as_deref(), Some("0.20.2"));
    assert_eq!(tools[2].stages, [Stage::Docs, Stage::Docbuild]);
    assert_eq!(
        tools[4].stages,
        [
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Mutation,
            Stage::Budgets,
            Stage::Sanitizers
        ]
    );
    assert!(!tools[5].stages.contains(&Stage::Docs) && tools[5].stages.contains(&Stage::Clippy));
    assert_eq!(
        tools[1].install(),
        "cargo install --locked cargo-deny --version 0.20.2"
    );
    assert_eq!(tools[0].install(), "sudo bash ci/host-setup.sh");
    assert_eq!(
        tools[3].install(),
        "the machine has to offer it: no setup can"
    );
    // A group said as a sentence lists it.
    assert_eq!(
        super::words(&[Stage::Clippy, Stage::Replay, Stage::Fuzz]),
        "clippy, replay and fuzz"
    );
    assert_eq!(super::words(&[Stage::Replay]), "replay");
    assert_eq!(super::words(&[]), "");
    let workspace = super::group("workspace").expect("a group");
    assert!(
        workspace.contains(&Stage::Clippy) && !workspace.contains(&Stage::Contract),
        "{workspace:?}"
    );
    for kind in Kind::ALL {
        assert_ne!(kind.word(), "");
    }
}

/// A checkout whose list is `list`, its root's script and cargo
/// written as programs that leave a mark in the checkout -- the root's
/// the names it was handed, in `asked` -- and say `status`, and the
/// host as the marks make it: Git installed once the root's script was
/// asked for it, and nothing else.
fn checkout(list: &str, status: u8) -> (tempfile::TempDir, impl Fn() -> Host) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().to_owned();
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::create_dir_all(root.join("bin")).expect("made");
    std::fs::write(
        root.join("ci/tools.tsv"),
        format!("# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n{list}"),
    )
    .expect("written");
    std::fs::write(
        root.join("ci/host-setup.sh"),
        "printf '%s\\n' \"$@\" > asked\n",
    )
    .expect("written");
    // sudo runs what it is handed; cargo leaves the tool it installed.
    atomos_testkit::executable::write(
        root.join("bin/sudo"),
        format!("#!/bin/sh\n\"$@\"\nexit {status}\n"),
        0o755,
    );
    atomos_testkit::executable::write(
        root.join("bin/cargo"),
        format!(
            "#!/bin/sh\nprintf '#!/bin/sh\\necho \"%s %s\"\\n' \"$3\" \"$5\" > \"bin/$3\"; chmod +x \"bin/$3\"\nexit {status}\n"
        ),
        0o755,
    );
    // rustc says a sysroot of the checkout's own; rustup adds a
    // target's standard library under it.
    atomos_testkit::executable::write(
        root.join("bin/rustc"),
        format!(
            "#!/bin/sh\necho '{}/sysroot'\nexit {status}\n",
            root.display()
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        root.join("bin/rustup"),
        format!("#!/bin/sh\nmkdir -p \"sysroot/lib/rustlib/$3/lib\"\nexit {status}\n"),
        0o755,
    );
    let look = move || Host {
        packages: std::fs::read_to_string(root.join("asked"))
            .unwrap_or_default()
            .lines()
            .filter(|name| *name == "git")
            .map(|name| (name.to_owned(), String::new()))
            .collect(),
        path: vec![root.join("bin")],
        user: "nick".to_owned(),
        subordinate: (
            "nick:100000:65536\n".to_owned(),
            "nick:100000:65536\n".to_owned(),
        ),
        ..Host::default()
    };
    (directory, look)
}

#[test]
fn the_setup_installs_what_is_lacking_root_only_for_what_needs_it() {
    let list = "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
                cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n\
                device\t/nonexistent/kvm\t-\teffect\tci/host-setup.sh\tmachines\n";
    let (output, _kept) = atomos_output::Output::kept(false);
    let (directory, look) = checkout(list, 0);
    assert_eq!(
        named(
            &setup(
                directory.path(),
                Installs::Nothing,
                &Stage::ALL,
                &output,
                &look
            )
            .expect("looked")
            .lacking
        ),
        "package git, cargo cargo-deny 0.20.2",
        "only said, the device not among what a setup gives"
    );
    assert!(
        !directory.path().join("asked").exists(),
        "nothing installed by doctor"
    );
    assert_eq!(
        setup(
            directory.path(),
            Installs::Everything,
            &Stage::ALL,
            &output,
            &look
        )
        .expect("set up"),
        Left::default()
    );
    assert!(
        directory.path().join("asked").exists(),
        "the root's part ran"
    );
    assert!(
        directory.path().join("bin/cargo-deny").exists(),
        "cargo installed its tool"
    );
    assert_eq!(
        Left::default(),
        setup(
            directory.path(),
            Installs::Everything,
            &Stage::ALL,
            &output,
            &look
        )
        .expect("again"),
        "nothing left, KVM said only"
    );
    // Only a cargo tool lacking: no root asked for.
    let (directory, look) = checkout(
        "cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n",
        0,
    );
    assert_eq!(
        setup(
            directory.path(),
            Installs::Everything,
            &Stage::ALL,
            &output,
            &look
        )
        .expect("set up"),
        Left::default()
    );
    assert!(
        !directory.path().join("asked").exists(),
        "root not asked for a cargo tool"
    );
}

#[test]
fn a_failed_installer_ends_the_setup_said_with_what_is_left() {
    let list = "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
                cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n\
                device\t/nonexistent/kvm\t-\teffect\tci/host-setup.sh\tmachines\n";
    let (output, _kept) = atomos_output::Output::kept(false);
    // An installer that fails stops the setup, which looks again: Git,
    // which the root's script installed before it failed, is had; the
    // cargo tool, whose installer never ran, is still lacking.
    let (directory, look) = checkout(list, 1);
    let left = setup(
        directory.path(),
        Installs::Everything,
        &Stage::ALL,
        &output,
        &look,
    )
    .expect("ran");
    assert_eq!(named(&left.lacking), "cargo cargo-deny 0.20.2");
    let root = directory.path().display();
    assert_eq!(
        left.failed,
        Some(format!(
            "{root}/bin/sudo bash {root}/ci/host-setup.sh git /nonexistent/kvm ended with \
             status 1"
        ))
    );
    assert!(
        !directory.path().join("bin/cargo-deny").exists(),
        "no installer after the failed one"
    );
    // An installer that fails having given every row -- a step of the
    // root's script beyond the rows failed -- still fails the setup.
    let (directory, look) = checkout("package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n", 1);
    let left = setup(
        directory.path(),
        Installs::Everything,
        &Stage::ALL,
        &output,
        &look,
    )
    .expect("ran");
    let root = directory.path().display();
    assert_eq!(
        left,
        Left {
            lacking: Vec::new(),
            failed: Some(format!(
                "{root}/bin/sudo bash {root}/ci/host-setup.sh git ended with status 1"
            )),
        }
    );
    // One that ends well, and gives nothing: still lacking.
    let (directory, look) = checkout("package\tvim\t-\tall\tci/host-setup.sh\tan editor\n", 0);
    let left = setup(
        directory.path(),
        Installs::Everything,
        &Stage::ALL,
        &output,
        &look,
    )
    .expect("ran");
    assert_eq!(left.failed, None);
    assert_eq!(named(&left.lacking), "package vim");
}

#[test]
fn a_setup_without_its_installer_or_its_list_fails_by_name() {
    let output = atomos_output::Output::new(false);
    let (directory, _) = checkout("package\tvim\t-\tall\tci/host-setup.sh\tan editor\n", 0);
    // No sudo to be found, or no list.
    let bare = || Host::default();
    assert_eq!(
        setup(
            directory.path(),
            Installs::Everything,
            &Stage::ALL,
            &output,
            &bare
        )
        .map_err(|error| atomos_error::said(&error)),
        Err("sudo, which the setup runs, is not found along PATH".to_owned())
    );
    assert!(
        setup(
            &directory.path().join("nowhere"),
            Installs::Everything,
            &Stage::ALL,
            &output,
            &bare
        )
        .is_err()
    );
}

#[test]
fn a_setup_s_scope_is_read_from_stages_and_groups() {
    assert_eq!(super::scope("package"), Ok(vec![Stage::Package]));
    assert_eq!(
        super::scope("coverage,tests,docs"),
        Ok(vec![
            Stage::Docs,
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Mutation,
            Stage::Budgets,
            Stage::Sanitizers
        ])
    );
    assert_eq!(super::scope("all"), Ok(Stage::ALL.to_vec()));
    assert_eq!(
        super::scope("package,pakage").map_err(|error| error.to_string()),
        Err("unknown stage: pakage".to_owned())
    );
    assert!(super::scope("").is_err());
}

/// The formal models are proven by `ProVerif` and compile nothing: a row
/// of the models stage alone -- `OCaml`, `ProVerif` -- is not asked for by a
/// setup for the stages that compile, and is by one for the models (the
/// coordinator's finding of 2026-12-31: `setup --for compile` asked a
/// build machine for both and ended unset).
#[test]
fn a_row_of_the_models_stage_alone_is_not_asked_for_by_a_setup_to_compile() {
    let tools = super::read(
        "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
         package\tocaml\t-\tmodels\tci/host-setup.sh (ocamlopt)\tProVerif is built with it\n",
    )
    .expect("read");
    let host = super::Host::default();
    let compile = super::scope("compile").expect("a group");
    assert!(!compile.contains(&Stage::Models));
    assert!(compile.contains(&Stage::Clippy));
    assert_eq!(super::lacking(&tools, &compile, &host), []);
    assert_eq!(super::lacking(&tools, &[Stage::Models], &host).len(), 1);
}

/// The mutation stage runs the crates' tests -- cargo-mutants'
/// baseline and every mutant -- and the sanitizers' stage those its
/// decision table chooses, so the `tests` group holds them.
#[test]
fn the_tests_group_holds_every_stage_that_runs_the_crates_tests() {
    assert_eq!(
        super::words(&super::group("tests").unwrap_or_default()),
        "affected, mechanism, coverage, flakes, mutation, budgets and sanitizers"
    );
}

#[test]
fn a_setup_for_a_stage_installs_what_that_stage_needs_and_nothing_else() {
    let list = "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
                package\tdpkg-dev\t-\tpackage\tci/host-setup.sh\tthe package's dependencies\n\
                package\tweston\t-\ttests\tci/host-setup.sh\tthe UI tests' compositor\n\
                cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n\
                cargo\tcargo-deb\t3.8.0\tpackage\tci/host-setup.sh\tthe package\n\
                device\t/nonexistent/kvm\t-\teffect\tci/host-setup.sh\tmachines\n\
                device\t/nonexistent/vhost-net\t-\tpackage\tci/host-setup.sh\tlinks\n";
    let (output, _kept) = atomos_output::Output::kept(false);
    let (directory, look) = checkout(list, 0);
    // dpkg-dev stays lacking in this fixture, which installs Git alone.
    assert_eq!(
        named(
            &setup(
                directory.path(),
                Installs::Everything,
                &[Stage::Package],
                &output,
                &look
            )
            .expect("ran")
            .lacking
        ),
        "package dpkg-dev"
    );
    let asked = std::fs::read_to_string(directory.path().join("asked")).expect("asked");
    assert_eq!(
        asked, "git\ndpkg-dev\n/nonexistent/vhost-net\n",
        "the root's script is handed the package stage's rows alone"
    );
    assert!(directory.path().join("bin/cargo-deb").exists());
    assert!(
        !directory.path().join("bin/cargo-deny").exists(),
        "no tool of another stage"
    );
}

/// Verifies: REQ-CI-436. Technique: state transition -- a target
/// lacking, added, had -- and equivalence partitioning of how its look
/// fails: no rustc, one that will not start, one that fails. Oracle:
/// rustup's layout, a target's standard library under the sysroot's
/// `lib/rustlib/<target>/lib`, and Q-642: the person adds it, never the
/// root's script.
#[test]
fn a_target_of_the_toolchain_is_added_by_rustup_as_the_person() {
    let list =
        "target\tx86_64-unknown-linux-gnuasan\t-\tsanitizers\tci/host-setup.sh\tAddressSanitizer\n";
    let tools = read(list).expect("read");
    assert_eq!(tools[0].kind, Kind::Target);
    assert_eq!(
        tools[0].install(),
        "rustup target add x86_64-unknown-linux-gnuasan"
    );
    let output = atomos_output::Output::new(false);
    let (directory, look) = checkout(list, 0);
    let lacked = lacking(&tools, &[Stage::Sanitizers], &look());
    assert_eq!(lacked.len(), 1);
    assert!(
        lacked[0]
            .found
            .starts_with("not installed for the toolchain of "),
        "{}",
        lacked[0].found
    );
    assert_eq!(
        setup(
            directory.path(),
            Installs::Everything,
            &[Stage::Sanitizers],
            &output,
            &look
        )
        .expect("set up"),
        Left::default()
    );
    assert!(!directory.path().join("asked").exists(), "no root's part");
    assert!(
        directory
            .path()
            .join("sysroot/lib/rustlib/x86_64-unknown-linux-gnuasan/lib")
            .is_dir()
    );
    assert_eq!(lacking(&tools, &[Stage::Sanitizers], &look()), Vec::new());
    // A rustc that fails, one that will not start, and none.
    let (_failing, look_failing) = checkout(list, 1);
    assert!(
        lacking(&tools, &[Stage::Sanitizers], &look_failing())[0]
            .found
            .ends_with("--print sysroot ended with status 1")
    );
    let unstartable = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(unstartable.path().join("rustc"), "not a program").expect("written");
    let found = |path: Vec<PathBuf>| {
        lacking(
            &tools,
            &[Stage::Sanitizers],
            &Host {
                path,
                ..Host::default()
            },
        )[0]
        .found
        .clone()
    };
    assert!(found(vec![unstartable.path().to_owned()]).contains("rustc"));
    assert_eq!(found(Vec::new()), "rustc is not found along PATH");
    assert!(page(&tools).contains(
        "## Targets of the pinned toolchain\n\n| Name | Version | Stages | Why |\n| --- | --- | --- | --- |\n\
         | `x86_64-unknown-linux-gnuasan` | the pin's | sanitizers | AddressSanitizer |\n"
    ));
    assert_eq!(
        read("target\tx86_64-unknown-linux-gnuasan\t1.101.0\tsanitizers\tci/host-setup.sh\twhy\n")
            .map_err(|error| error.why),
        Err("a target row names no version, but -".to_owned())
    );
}

/// Verifies: REQ-CI-382. Technique: partition (a package pinned at no Debian
/// version, a word of no stage, and a row out of the form, which the list's
/// one reader refuses). Oracle: specification (a package's pin is a Debian
/// version, Debian Policy 5.6.12; a row's stages are the pipeline's, a stage
/// or a group of the list's; the rest of the row is the reader's,
/// `atomos_conformance::tools`, whose own tests hold each refusal).
#[test]
fn a_row_of_no_stage_is_named_by_its_line() {
    let said = |text: &str| read(text).map_err(|error| atomos_error::said(&error));
    assert_eq!(
        said("package\tgit\t2.47_3\tall\tci/host-setup.sh\twhy\n"),
        Err(
            "ci/tools.tsv, line 1: a package row pins no Debian version: \"2.47_3\": a character \
             Debian Policy 5.6.12 does not allow in a version"
                .to_owned()
        )
    );
    assert_eq!(
        said("package\tgit\t-\tlnt\tci/host-setup.sh\twhy\n"),
        Err("ci/tools.tsv, line 1: unknown stage: lnt".to_owned())
    );
    assert_eq!(
        said(
            "package\tgit\t-\tall\tci/host-setup.sh\twhy\npackage\tgit\t-\tdocs\tci/host-setup.sh\twhy\n"
        ),
        Err("ci/tools.tsv, line 2: package git is listed twice".to_owned())
    );
    assert_eq!(read("").expect("no rows"), []);
    assert!(matches!(read("x"), Err(Malformed { line: 1, .. })));
}

/// Verifies: REQ-CI-6087. Technique: partition (the list's header
/// declaring a row's columns, and another column). Oracle:
/// specification (CONTRIBUTING §10: a list declares its columns, and
/// its reader reads them).
#[test]
fn the_list_s_header_declares_the_columns_a_row_is_read_by() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let path = directory.path().join("tools.tsv");
    let row = "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n";
    std::fs::write(
        &path,
        format!("# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n{row}"),
    )
    .expect("written");
    assert_eq!(read_file(&path).expect("read").len(), 1);
    std::fs::write(
        &path,
        format!("# kind: data\n# columns:\tkind\tname\tversion\twhy\n{row}"),
    )
    .expect("written");
    let refused = read_file(&path).expect_err("other columns");
    assert!(matches!(refused, Error::Undeclared(_)), "{refused:?}");
    assert!(
        atomos_error::said(&refused).starts_with(
            "ci/tools.tsv does not declare the columns a row is read by: declares the \
             columns `kind name version why`"
        ),
        "{refused:?}"
    );
}

#[test]
fn an_installer_that_will_not_start_is_said() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(
        root.join("ci/tools.tsv"),
        "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n\
         package\tvim\t-\tall\tci/host-setup.sh\tan editor\n",
    )
    .expect("written");
    // A file of sudo's name along PATH that is no program.
    std::fs::write(root.join("sudo"), "not a program").expect("written");
    let look = || Host {
        path: vec![root.to_owned()],
        ..Host::default()
    };
    let error = setup(
        root,
        Installs::Everything,
        &Stage::ALL,
        &atomos_output::Output::kept(false).0,
        &look,
    )
    .expect_err("not started");
    let said = atomos_error::said(&error);
    assert!(said.contains("could not be started"), "{said}");
}

/// A program for x86-64, as the one writer of a test's ELF files makes
/// one: linked dynamically where it names `interpreter`, else
/// statically.
fn linked(interpreter: Option<&str>) -> Vec<u8> {
    let mut program = atomos_testkit::elf::Builder::new();
    program.file_type(2);
    match interpreter {
        Some(path) => program.interpreter(path),
        None => program.statically_linked(),
    };
    program.bytes()
}

/// Verifies: REQ-CI-379. Technique: partition. Oracle: specification.
/// A program that names its loader is linked dynamically, one that
/// names none statically, and what the one reader of ELF does not read
/// as a program for this machine is said with its reason.
#[test]
fn a_program_is_linked_dynamically_where_it_asks_for_an_interpreter() {
    assert_eq!(linking(&linked(None)), Linked::Statically);
    let dynamic = linked(Some("/lib64/ld-linux-x86-64.so.2"));
    assert_eq!(linking(&dynamic), Linked::Dynamically);
    // A script, nothing, a 32-bit program, a big-endian one: what the
    // reader says of each.
    for (bytes, why) in [
        (b"#!/bin/sh\n".to_vec(), atomos_elf::Error::NotElf),
        (Vec::new(), atomos_elf::Error::Short),
        (
            [&dynamic[..4], &[1], &dynamic[5..]].concat(),
            atomos_elf::Error::Not64Bit,
        ),
        (
            [&dynamic[..5], &[2], &dynamic[6..]].concat(),
            atomos_elf::Error::BigEndian,
        ),
        (dynamic[..0x30].to_vec(), atomos_elf::Error::HeaderCut),
    ] {
        assert_eq!(linking(&bytes), Linked::Unreadable(why));
    }
}

#[test]
fn a_package_whose_program_must_be_static_is_lacking_while_it_is_not() {
    let tools = read("package\tbusybox-static\t-\ttests\tci/host-setup.sh\tthe sandbox's root\n")
        .expect("read");
    let found = |linked: Option<Linked>| {
        let host = Host {
            packages: BTreeMap::from([("busybox-static".to_owned(), "1.37.0-6".to_owned())]),
            linked: linked
                .map(|linked| (PathBuf::from("/usr/bin/busybox"), linked))
                .into_iter()
                .collect(),
            ..Host::default()
        };
        lacking(&tools, &[Stage::Affected], &host)
            .into_iter()
            .map(|missing| missing.found)
            .collect::<Vec<_>>()
    };
    assert_eq!(found(Some(Linked::Statically)), Vec::<String>::new());
    // Debian's busybox, which replaced the static one's program.
    assert_eq!(
        found(Some(Linked::Dynamically)),
        [
            "installed, and /usr/bin/busybox is linked dynamically: a test starts it in a root that holds no library"
        ]
    );
    assert_eq!(
        found(Some(Linked::Unreadable(atomos_elf::Error::NotElf))),
        ["installed, and /usr/bin/busybox cannot be read as a program: it is not an ELF binary"]
    );
    assert_eq!(
        found(None),
        ["installed, and /usr/bin/busybox was not looked at"]
    );
    assert_eq!(
        lacking(&tools, &[Stage::Affected], &Host::default())[0].found,
        "not installed"
    );
}

/// Verifies: REQ-CI-379. Technique: partition. Oracle: specification.
///
/// The build sandbox's range is looked for as `newuidmap` grants it
/// (roadmap M15.115). Partitioned over how a line names the person
/// and gives the range -- by name, by user id, in hexadecimal, run on
/// across lines, too few ids, another's -- and over the `subid:`
/// source. Against shadow 4.17.5's `find_range`, `have_range` and
/// `nss_init`, as `atomos_accounts::subid` reads them.
#[test]
fn the_sandbox_s_range_is_looked_for_as_newuidmap_grants_it() {
    let host = |subuid: &str, subgid: &str, nsswitch: &str| Host {
        user: "nick".to_owned(),
        subordinate: (subuid.to_owned(), subgid.to_owned()),
        nsswitch: nsswitch.to_owned(),
        passwd: "root:x:0:0::/:/bin/sh\nnick:x:1000:1000::/home/nick:/bin/sh\n".to_owned(),
        ..Host::default()
    };
    for (subuid, subgid) in [
        ("nick:100000:65536\n", "nick:100000:65536\n"),
        ("1000:100000:65536\n", "nick:0x186a0:0x10000\n"),
        (
            "nick:100000:1000\nnick:101000:64535\n",
            "nick:100000:65535\n",
        ),
    ] {
        assert_eq!(
            subordinate_ids(&host(subuid, subgid, "")),
            None,
            "{subuid}{subgid}"
        );
    }
    for (subuid, subgid) in [
        ("nick:1:2\n", "nick:1:2\n"),
        ("nick:100000:65536\n", "other:100000:65536\n"),
        ("", "nick:100000:65536\n"),
    ] {
        let lacking = subordinate_ids(&host(subuid, subgid, "subid: files\n")).expect("lacking");
        assert!(
            lacking.starts_with("no range of 65535 subordinate IDs for \"nick\""),
            "{lacking}"
        );
        assert!(lacking.contains("`subid: files`"), "{lacking}");
    }
    // A library the programs ask instead of the files: theirs to say.
    assert_eq!(subordinate_ids(&host("", "", "subid:\tsss\n")), None);
}

#[test]
fn the_host_is_read_from_its_files_and_its_environment() {
    let files = |path: &str| match path {
        "/var/lib/dpkg/status" => {
            b"Package: git\nStatus: install ok installed\nVersion: 1:2.47.3-0+deb13u1\n".to_vec()
        }
        "/etc/subuid" => b"ada:1:2\n".to_vec(),
        "/etc/nsswitch.conf" => b"subid: sss\n".to_vec(),
        "/etc/passwd" => b"ada:x:1:1::/:/bin/sh\n".to_vec(),
        "/proc/sys/kernel/osrelease" => b"6.12.122+deb13-amd64\n".to_vec(),
        "/proc/sys/kernel/perf_event_paranoid" => b"2\n".to_vec(),
        "/proc/sys/vm/dirty_bytes" => b"4294967296\n".to_vec(),
        "/proc/sys/vm/dirty_background_bytes" => b"1073741824\n".to_vec(),
        "/proc/sys/kernel/yama/ptrace_scope" => b"1\n".to_vec(),
        "/usr/bin/busybox" => linked(None),
        "/etc/group" => b"root:x:0:\nlanes:x:999:lane01\n".to_vec(),
        "/usr/lib/systemd/user/pipewire.socket" => b"[Socket]\n".to_vec(),
        // Listening at another's runtime directory, and connected at
        // the user's own: none of it serves the user.
        "/proc/net/unix" => b"Num       RefCount Protocol Flags    Type St Inode Path\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 1 /run/user/2/pipewire-0\n\
            0000000000000000: 00000003 00000000 00000000 0001 03 2 /run/user/1/pipewire-0\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 3\n"
            .to_vec(),
        _ => Vec::new(),
    };
    let variables = |name: &str| match name {
        "PATH" => Some("/a:/b".into()),
        "LOGNAME" => Some("ada".into()),
        "XDG_RUNTIME_DIR" => Some("/run/user/1".into()),
        _ => None,
    };
    let links = |path: &str| {
        path.starts_with("/etc/systemd/user/pipewire.")
            .then(|| PathBuf::from("/dev/null"))
    };
    let host = Host::read(&files, &links, &variables);
    assert_eq!(
        host.packages,
        BTreeMap::from([("git".to_owned(), "1:2.47.3-0+deb13u1".to_owned())])
    );
    assert_eq!(host.unread, None);
    assert_eq!(host.kernel, "6.12.122+deb13-amd64");
    assert_eq!(host.path, [PathBuf::from("/a"), PathBuf::from("/b")]);
    assert_eq!(host.user, "ada", "the login's name where USER is not set");
    assert_eq!(host.subordinate, ("ada:1:2\n".to_owned(), String::new()));
    assert_eq!(host.writeback, ["4294967296", "1073741824"]);
    assert_eq!(host.nsswitch, "subid: sss\n");
    assert_eq!(host.passwd, "ada:x:1:1::/:/bin/sh\n");
    assert_eq!(host.ptrace_scope, "1");
    assert_eq!(
        host.linked.get(std::path::Path::new("/usr/bin/busybox")),
        Some(&Linked::Statically)
    );
    assert_eq!(
        (
            host.gate_host,
            host.session_daemon_masked,
            host.session_daemon_served.clone()
        ),
        (true, Some(true), None)
    );
    // The user's own manager listening: served.
    let served = Host::read(&files, &links, &|name| {
        (name == "XDG_RUNTIME_DIR").then(|| "/run/user/2".into())
    });
    assert_eq!(
        served.session_daemon_served,
        Some(PathBuf::from("/run/user/2/pipewire-0"))
    );
    // The socket masked, the service not: not masked.
    let half = Host::read(
        &files,
        &|path| (path == "/etc/systemd/user/pipewire.socket").then(|| PathBuf::from("/dev/null")),
        &variables,
    );
    assert_eq!(half.session_daemon_masked, Some(false));
    let named = Host::read(&files, &|_| None, &|name| {
        (name == "USER").then(|| "bob".into())
    });
    assert_eq!(named.user, "bob");
    // Installed and linked elsewhere, or not at all: not masked.
    assert_eq!(named.session_daemon_masked, Some(false));
    // A status file that does not read: no package, and why kept.
    let broken = Host::read(
        &|path| match path {
            "/var/lib/dpkg/status" => b"Package: git\n".to_vec(),
            _ => Vec::new(),
        },
        &|_| None,
        &|_| None,
    );
    assert!(broken.packages.is_empty());
    assert_eq!(broken.unread, installed("Package: git\n").err());
    // This machine's own look at an empty list lacks nothing.
    assert_eq!(missing(Path::new("."), &[], &Stage::ALL), []);
}

/// A machine whose files and environment say nothing has nothing: no
/// path, no user, no Yama scope and no kernel's release, no gate host and
/// no session daemon, and its programs unreadable.
#[test]
fn a_host_that_says_nothing_has_nothing() {
    let bare = Host::read(&|_| Vec::new(), &|_| None, &|_| None);
    assert!(
        bare.path.is_empty()
            && bare.user.is_empty()
            && bare.ptrace_scope.is_empty()
            && bare.kernel.is_empty()
    );
    assert_eq!(
        (
            bare.gate_host,
            bare.session_daemon_masked,
            bare.session_daemon_served
        ),
        (false, None, None)
    );
    assert_eq!(
        bare.linked.get(std::path::Path::new("/usr/bin/busybox")),
        Some(&Linked::Unreadable(atomos_elf::Error::Short))
    );
}

/// Verifies: REQ-CI-379. Technique: decision-table (a gate host or
/// not; PipeWire's session units installed or not, masked or not;
/// served by the run's own manager or not). Oracle: specification (a
/// gate host holds its declared state; another machine keeps its
/// sound).
#[test]
fn a_gate_host_lacks_its_state_while_pipewire_s_session_units_are_not_masked() {
    let tools =
        read("setting\tpipewire-session\t-\ttests\tci/host-setup.sh\tone state\n").expect("read");
    let socket = PathBuf::from("/run/user/1/pipewire-0");
    let found = |gate_host: bool, session_daemon_masked: Option<bool>, served: bool| {
        let host = Host {
            gate_host,
            session_daemon_masked,
            session_daemon_served: served.then(|| socket.clone()),
            ..Host::default()
        };
        lacking(&tools, &[Stage::Affected], &host)
            .into_iter()
            .map(|missing| missing.found)
            .collect::<Vec<_>>()
    };
    let gate_host = "this machine is a gate host (its group lanes), and ";
    assert_eq!(
        found(true, Some(false), false),
        [format!(
            "{gate_host}PipeWire's session units are not masked"
        )]
    );
    assert_eq!(
        found(true, Some(true), true),
        [format!(
            "{gate_host}this user's manager serves PipeWire at /run/user/1/pipewire-0"
        )]
    );
    assert_eq!(
        found(true, Some(false), true),
        [format!(
            "{gate_host}PipeWire's session units are not masked, and this user's manager serves PipeWire at /run/user/1/pipewire-0"
        )]
    );
    for (gate_host, masked, served) in [
        (true, Some(true), false),
        (true, None, false),
        (false, Some(false), true),
        (false, None, false),
    ] {
        assert_eq!(found(gate_host, masked, served), Vec::<String>::new());
    }
}

/// Verifies: REQ-CI-379. Technique: decision-table (a gate host or not;
/// Yama's scope 0, 1, 2, 3, no Yama, or no number). Oracle:
/// specification: Yama's `ptrace_scope` (the kernel's
/// `Documentation/admin-guide/LSM/Yama.rst`) -- from 1 on, a process
/// traces its own descendants alone, so that no process of a run steers
/// the runner whose exit is the run's verdict (attack-r14-1); a person's
/// own machine keeps its debugger.
#[test]
fn a_gate_host_whose_runs_may_trace_beyond_their_descendants_lacks_the_ptrace_scope() {
    let tools = read("setting\tptrace-scope\t-\tall\tci/host-setup.sh\tthe runner out of reach\n")
        .expect("read");
    let found = |gate_host: bool, scope: &str| {
        let host = Host {
            gate_host,
            ptrace_scope: scope.to_owned(),
            ..Host::default()
        };
        lacking(&tools, &[Stage::Clippy], &host)
            .into_iter()
            .map(|missing| missing.found)
            .collect::<Vec<_>>()
    };
    let gate_host = "this machine is a gate host (its group lanes), and a process of a run may \
                     trace another than its own descendants: ";
    assert_eq!(
        found(true, "0"),
        [format!(
            "{gate_host}/proc/sys/kernel/yama/ptrace_scope says \"0\""
        )]
    );
    assert_eq!(
        found(true, "all"),
        [format!(
            "{gate_host}/proc/sys/kernel/yama/ptrace_scope says \"all\""
        )]
    );
    assert_eq!(
        found(true, ""),
        [format!(
            "{gate_host}/proc/sys/kernel/yama/ptrace_scope cannot be read: the kernel has no Yama"
        )]
    );
    for (gate_host, scope) in [
        (true, "1"),
        (true, "2"),
        (true, "3"),
        (false, "0"),
        (false, ""),
    ] {
        assert_eq!(found(gate_host, scope), Vec::<String>::new());
    }
    // Every stage asks for it: the driver itself is compiled before any
    // stage, its dependencies' build-time code with it.
    let host = Host {
        gate_host: true,
        ..Host::default()
    };
    assert_eq!(lacking(&tools, &[Stage::Format], &host).len(), 1);
}

/// Verifies: REQ-CI-379. Technique: partition (both bounds in bytes;
/// either nought, as the kernel's default says a share; either unread
/// or no number). Oracle: specification: `proc_sys_vm(5)` and measurement
/// 0501 -- a machine that runs a tier's guests bounds the data waiting
/// to be written in bytes, its ceiling and where writing begins.
#[test]
fn a_machine_whose_data_waiting_is_bounded_by_a_share_lacks_the_dirty_ceiling() {
    let tools = read("setting\tdirty-ceiling\t-\teffect\tci/host-setup.sh\tmeasurement 0501\n")
        .expect("read");
    let found = |dirty: &str, background: &str| {
        let host = Host {
            writeback: [dirty.to_owned(), background.to_owned()],
            ..Host::default()
        };
        lacking(&tools, &[Stage::Effect], &host)
            .into_iter()
            .map(|missing| missing.found)
            .collect::<Vec<_>>()
    };
    assert_eq!(found("4294967296", "1073741824"), Vec::<String>::new());
    let share = "the data waiting to be written is bounded by a share of the free memory, not \
                 in bytes: ";
    assert_eq!(
        found("0", "1073741824"),
        [format!("{share}/proc/sys/vm/dirty_bytes says \"0\"")]
    );
    assert_eq!(
        found("4294967296", ""),
        [format!(
            "{share}/proc/sys/vm/dirty_background_bytes says \"\""
        )]
    );
    assert_eq!(
        found("0", "a gibibyte"),
        [format!(
            "{share}/proc/sys/vm/dirty_bytes says \"0\", and \
             /proc/sys/vm/dirty_background_bytes says \"a gibibyte\""
        )]
    );
    assert_eq!(
        lacking(&tools, &[Stage::Affected], &Host::default()),
        Vec::new(),
        "a stage that runs no guests does not ask for it"
    );
}

/// Verifies: REQ-CI-379, REQ-CI-641. Technique: boundary-value (a
/// machine of exactly the least memory the biggest single guest needs
/// beside what it keeps, and one of a mebibyte less) and error guessing
/// (a file that does not say what the reckoning needs; no page size; a
/// row of memory other than the guests'). Oracle: specification: the
/// coordinator's ruling 2 on guestroom -- the preflight says the least
/// memory with the machine's own, both figures.
#[test]
fn a_machine_short_of_the_biggest_guest_s_least_memory_lacks_it_naming_both_figures() {
    let tools =
        read("memory\tguests\t-\teffect\tci/host-setup.sh\tmeasurement 0501\n").expect("read");
    assert_eq!(tools[0].kind, Kind::Memory);
    assert_eq!(
        tools[0].install(),
        "the machine has to offer it: no setup can"
    );
    // A kernel that holds 1 GiB and keeps 1024 pages of 4 KiB free,
    // 4 GiB of data waiting: 1028 + 4096 + 20480 + 16448 MiB at least.
    let least: u64 = 1028 + 4096 + 20 * 1024 + 16 * 1024 + 64;
    let host = |mebibytes: u64, page: Option<u64>| Host {
        memory: [
            format!(
                "MemTotal: {} kB\nMemFree: {} kB\nBuffers: 0 kB\nCached: 0 kB\n\
                 SwapCached: 0 kB\nAnonPages: 0 kB\n",
                mebibytes * 1024,
                (mebibytes - 1024) * 1024
            ),
            "Node 0, zone   Normal\n        high     1024\n        managed  9000000\n        \
             protection: (0, 0)\n"
                .to_owned(),
            "4294967296\n".to_owned(),
            "20\n".to_owned(),
        ],
        page,
        ..Host::default()
    };
    let found = |host: &Host| {
        lacking(&tools, &[Stage::Effect], host)
            .into_iter()
            .map(|missing| missing.found)
            .collect::<Vec<_>>()
    };
    assert_eq!(found(&host(least, Some(4096))), Vec::<String>::new());
    assert_eq!(
        found(&host(least - 1, Some(4096))),
        [
            "this machine's memory, 41.0\u{a0}GiB, is less than the 41.1\u{a0}GiB the biggest \
             single guest needs beside what the host keeps: the guest, 16.0\u{a0}GiB, \
             4\u{a0}GiB of data waiting to be written, 1.0\u{a0}GiB the kernel holds and keeps \
             free now, and 20\u{a0}GiB the build's working set (measurement 0501)"
        ]
    );
    assert_eq!(
        found(&host(16 * 1024, Some(4096))),
        [
            "this machine's memory, 16\u{a0}GiB, is less than the 41.1\u{a0}GiB the biggest \
             single guest needs beside what the host keeps: the guest, 16.0\u{a0}GiB, \
             4\u{a0}GiB of data waiting to be written, 1.0\u{a0}GiB the kernel holds and keeps \
             free now, and 20\u{a0}GiB the build's working set (measurement 0501)"
        ]
    );
    assert_eq!(
        found(&host(least, None)),
        ["the size of a page of memory could not be asked"]
    );
    assert_eq!(
        found(&Host {
            page: Some(4096),
            ..Host::default()
        }),
        [
            "the kernel's files (/proc/meminfo, /proc/zoneinfo, /proc/sys/vm/dirty_bytes, \
             /proc/sys/vm/dirty_ratio) do not say MemTotal in kilobytes"
        ]
    );
    assert_eq!(
        lacking(&tools, &[Stage::Affected], &Host::default()),
        Vec::new(),
        "a stage that runs no guests does not ask for it"
    );
    assert_eq!(
        read("memory\tall\t-\teffect\tci/host-setup.sh\tanything\n"),
        Err(Malformed {
            line: 1,
            why: "unknown memory \"all\", not \"guests\"".to_owned()
        })
    );
}

/// Verifies: REQ-CI-379. Technique: partition (a row of `by-hand`
/// alone, and with a stage; a setting of it). Oracle: specification
/// (no stage asks for a tool of a measurement done by hand; the setup
/// of every row still names it).
#[test]
fn a_tool_of_a_measurement_by_hand_is_asked_for_by_no_stage() {
    let tools = read(
        "package\thyperfine\t-\tby-hand\tci/host-setup.sh\tmeasurement 0172\n\
         setting\tperf-events\t-\tby-hand\tci/host-setup.sh\tmeasurement 0123\n\
         package\tiperf3\t-\tby-hand,affected\tci/host-setup.sh\tmeasurement 0045\n",
    )
    .expect("read");
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool.stages.clone())
            .collect::<Vec<_>>(),
        [vec![], vec![], vec![Stage::Affected]]
    );
    assert_eq!(tools[0].written, "by-hand");
    let lacked: Vec<String> = lacking(&tools, &Stage::ALL, &Host::default())
        .into_iter()
        .map(|missing| missing.tool.name)
        .collect();
    assert_eq!(lacked, ["iperf3"]);
    assert_eq!(super::lacks(&tools[1], &Host::default()), None);
    assert_eq!(super::scope("by-hand"), Ok(Vec::new()));
}

#[test]
fn a_stage_named_twice_is_needed_once_and_a_program_that_will_not_start_is_said() {
    let tools =
        read("program\tvale\t3.31.0\tdocs,tests,affected\tci/host-setup.sh\twhy\n").expect("read");
    assert_eq!(
        tools[0].stages,
        [
            Stage::Docs,
            Stage::Affected,
            Stage::Mechanism,
            Stage::Coverage,
            Stage::Flakes,
            Stage::Mutation,
            Stage::Budgets,
            Stage::Sanitizers
        ]
    );
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    // A file of its name that is no program: found, and not started.
    std::fs::write(directory.path().join("vale"), "not a program").expect("written");
    let host = Host {
        path: vec![directory.path().to_owned()],
        ..Host::default()
    };
    let lacked = lacking(&tools, &[Stage::Docs], &host);
    assert_eq!(lacked.len(), 1);
    assert!(
        lacked[0].found.contains("could not be started"),
        "{}",
        lacked[0].found
    );
}

/// Technique: one equivalence class per want, flag and state that
/// decides whether a package is settled, and a database that does not
/// read; oracle: dpkg(1)'s definitions of each, as
/// `atomos_debian::status::Status::settled` holds them.
#[test]
fn dpkg_s_status_says_what_is_installed() {
    // Held is installed: before decision 0273 this reader took only
    // `install ok installed`, and a package on hold read as missing.
    // One about to be removed, or needing to be installed again, is
    // not settled.
    let status = "Package: git\nStatus: install ok installed\nVersion: 1\n\n\
                  Package: vim\nStatus: deinstall ok config-files\n\n\
                  Package: make\nStatus: hold ok installed\n\n\
                  Package: curl\nStatus: deinstall ok installed\n\n\
                  Package: wget\nStatus: install reinstreq installed\n\n\
                  Package: gcc\nStatus: install ok unpacked\n\n\
                  Package: bash\nStatus: install ok installed\n";
    assert_eq!(
        installed(status),
        Ok(BTreeMap::from([
            ("bash".to_owned(), String::new()),
            ("git".to_owned(), "1".to_owned()),
            ("make".to_owned(), String::new())
        ]))
    );
    assert!(installed("Package: git\n").is_err());
}

/// Technique: partition -- a pinned package installed at its version, at
/// another (another revision; the same without its epoch), and not at all;
/// a package the list does not pin, at any version. Oracle: specification
/// (`ci/tools.tsv`'s header: a pinned package is installed at the version
/// its row writes, verbatim, as dpkg's status writes its `Version`; the
/// preflight names both).
#[test]
fn a_pinned_package_is_held_at_its_version_and_lacking_at_another_naming_both() {
    let tools = read(
        "package\tlibepoxy0\t1.5.10-2\teffect\tci/host-setup.sh\tthe host's drawer\n\
         package\tlibllvm19\t1:19.1.7-3+b1\teffect\tci/host-setup.sh\tthe drawer's compiler\n\
         package\tgit\t-\teffect\tci/host-setup.sh\tthe tree\n",
    )
    .expect("read");
    assert_eq!(tools[0].version.as_deref(), Some("1.5.10-2"));
    assert_eq!(tools[1].version.as_deref(), Some("1:19.1.7-3+b1"));
    assert_eq!(tools[2].version, None);
    assert_eq!(tools[0].install(), "sudo bash ci/host-setup.sh");
    let host = |installed: &[(&str, &str)]| Host {
        packages: installed
            .iter()
            .map(|(name, version)| ((*name).to_owned(), (*version).to_owned()))
            .collect(),
        ..Host::default()
    };
    let found = |installed: &[(&str, &str)]| {
        lacking(&tools, &[Stage::Effect], &host(installed))
            .into_iter()
            .map(|missing| (missing.tool.name, missing.found))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        found(&[
            ("libepoxy0", "1.5.10-2"),
            ("libllvm19", "1:19.1.7-3+b1"),
            ("git", "1:2.47.3-0+deb13u1"),
        ]),
        []
    );
    let moved = [
        ("libepoxy0", "1.5.10-3"),
        ("libllvm19", "19.1.7-3+b1"),
        ("git", "1:2.39.5-0+deb12u2"),
    ];
    assert_eq!(
        found(&moved),
        [
            (
                "libepoxy0".to_owned(),
                "installed at 1.5.10-3, pinned 1.5.10-2".to_owned()
            ),
            (
                "libllvm19".to_owned(),
                "installed at 19.1.7-3+b1, pinned 1:19.1.7-3+b1".to_owned()
            ),
        ]
    );
    assert_eq!(
        found(&[]),
        ["libepoxy0", "libllvm19", "git"].map(|name| (name.to_owned(), "not installed".to_owned()))
    );
    let said = said_missing(&lacking(&tools, &[Stage::Effect], &host(&moved)));
    assert!(
        said.contains(
            "\n  package libepoxy0 1.5.10-2: installed at 1.5.10-3, pinned 1.5.10-2 -- sudo bash \
             ci/host-setup.sh; needed by effect\n"
        ),
        "{said}"
    );
    // The page writes the version pinned, and Debian 13's where none is.
    let written = page(&tools);
    assert!(
        written.contains("| `libepoxy0` | 1.5.10-2 | effect | the host's drawer |\n"),
        "{written}"
    );
    assert!(
        written.contains("| `git` | Debian 13's | effect | the tree |\n"),
        "{written}"
    );
}

/// Technique: the repository's data, the list read by its one reader.
/// Oracle: specification (the references of every machine's 3D screen are
/// keyed by the host's Mesa version, `atomos_qemu::render::MESA`: each of
/// Mesa's packages of the host's drawer is pinned at exactly that version,
/// so a moved pin moves the key with it).
#[test]
fn the_host_s_mesa_rows_are_pinned_at_the_version_the_references_are_keyed_by() {
    let tools = read_file(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/tools.tsv"
    )))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for name in [
        "libgl1-mesa-dri",
        "libegl-mesa0",
        "mesa-libgallium",
        "libgbm1",
    ] {
        let row = tools
            .iter()
            .find(|tool| tool.kind == Kind::Package && tool.name == name)
            .unwrap_or_else(|| panic!("{name} is a package row of ci/tools.tsv"));
        assert_eq!(
            row.version.as_deref(),
            Some(atomos_qemu::render::MESA),
            "{name}"
        );
    }
}

/// Technique: partition -- vgem's node there and open; there and refused
/// to the person; not there, another card's nodes beside it; no directory
/// of nodes at all, as on Debian's cloud kernel. Oracle: specification
/// (the setting `render-node`: vgem's render node, as udev names it by its
/// device's path, open for reading and writing; what is there named where
/// it is not).
#[test]
fn a_machine_lacks_the_render_node_until_vgem_s_node_opens_naming_what_is_there() {
    use std::os::unix::fs::OpenOptionsExt as _;
    assert_eq!(
        super::VGEM_RENDER_NODE,
        "/dev/dri/by-path/platform-vgem-render"
    );
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let by_path = directory.path().join("by-path");
    let node = by_path.join("platform-vgem-render");
    let kernel = "6.12.122+deb13-cloud-amd64";
    assert_eq!(
        super::render_node_lacks(&node, kernel),
        Some(format!(
            "{} is not there: vgem is not loaded on the running kernel, {kernel}; {} names no \
             device: no DRM device has a node",
            node.display(),
            by_path.display()
        ))
    );
    std::fs::create_dir(&by_path).expect("made");
    for other in ["pci-0000:0c:00.0-render", "pci-0000:0c:00.0-card"] {
        std::fs::write(by_path.join(other), "").expect("written");
    }
    assert_eq!(
        super::render_node_lacks(&node, kernel),
        Some(format!(
            "{} is not there: vgem is not loaded on the running kernel, {kernel}; {} names \
             pci-0000:0c:00.0-card, pci-0000:0c:00.0-render",
            node.display(),
            by_path.display()
        ))
    );
    std::fs::write(&node, "").expect("written");
    assert_eq!(super::render_node_lacks(&node, kernel), None);
    // Made again to be read alone, as a node of the group render is to one
    // outside it -- but for root, whom no mode refuses.
    std::fs::remove_file(&node).expect("removed");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&node)
        .expect("made read alone");
    if std::fs::OpenOptions::new().write(true).open(&node).is_err() {
        let refused = super::render_node_lacks(&node, kernel).expect("refused");
        assert!(
            refused.starts_with(&format!(
                "{} is there and not to be opened for reading and writing: ",
                node.display()
            )),
            "{refused}"
        );
    }
    let tools =
        read("setting\trender-node\t-\teffect,measurements\tci/host-setup.sh\tvgem's node\n")
            .expect("read");
    assert_eq!(tools[0].install(), "sudo bash ci/host-setup.sh");
    assert_eq!(
        lacking(&tools, &[Stage::Affected], &Host::default()),
        Vec::new(),
        "a stage that boots no machine does not ask for it"
    );
    // The setting asked of a host: vgem's own node, on its running kernel.
    let host = Host {
        kernel: kernel.to_owned(),
        ..Host::default()
    };
    assert_eq!(
        super::lacks(&tools[0], &host),
        super::render_node_lacks(std::path::Path::new(super::VGEM_RENDER_NODE), kernel)
    );
}

/// A program `name` that says `said` when asked its version, written by
/// a process of its own (§5d rule 36).
fn program(directory: &std::path::Path, name: &str, said: &str) {
    atomos_testkit::executable::write(
        directory.join(name),
        format!("#!/bin/sh\necho '{said}'\n"),
        0o755,
    );
}

/// `bindgen-cli` installs `bindgen`, which is no cargo subcommand: it
/// is looked for under its program's name and asked `--version` alone,
/// as it says its version only so.
#[test]
fn a_cargo_package_whose_program_is_named_otherwise_is_looked_for_as_that_program() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    atomos_testkit::executable::write(
        directory.path().join("bindgen"),
        "#!/bin/sh\n[ \"$#:$1\" = '1:--version' ] && echo 'bindgen 0.73.2'\n",
        0o755,
    );
    let tools = read("cargo\tbindgen-cli\t0.73.2\tdeps\tci/host-setup.sh\tthe binding\n")
        .expect("a row of its own");
    assert_eq!(tools[0].program(), "bindgen");
    assert_eq!(
        tools[0].install(),
        "cargo install --locked bindgen-cli --version 0.73.2"
    );
    let host = Host {
        path: vec![directory.path().to_owned()],
        ..Host::default()
    };
    assert_eq!(lacking(&tools, &[Stage::Deps], &host), []);
    let older =
        read("cargo\tbindgen-cli\t0.72.1\tdeps\tci/host-setup.sh\tthe binding\n").expect("a row");
    let lacked = lacking(&older, &[Stage::Deps], &host);
    assert!(
        lacked[0]
            .found
            .ends_with("says \"bindgen 0.73.2\", not 0.72.1"),
        "{lacked:?}"
    );
    // A package row of the same name is looked for under that name.
    let package =
        read("program\tbindgen-cli\t0.73.2\tdeps\tci/host-setup.sh\tthe binding\n").expect("a row");
    assert_eq!(package[0].program(), "bindgen-cli");
}

/// Verifies: REQ-CI-676. Technique: equivalence partitioning of what a
/// program says. Oracle: specification -- `ProVerif` knows no `--version`:
/// it is asked `-help`, whose first line names its version before a full
/// stop, which is not part of it; another version is said as found.
#[test]
fn a_program_that_names_its_version_in_its_help_is_asked_for_its_help() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    atomos_testkit::executable::write(
        directory.path().join("proverif"),
        "#!/bin/sh\n[ \"$#:$1\" = '1:-help' ] && echo 'Proverif 2.05. Cryptographic protocol verifier'\n",
        0o755,
    );
    let host = Host {
        path: vec![directory.path().to_owned()],
        ..Host::default()
    };
    let tools =
        read("program\tproverif\t2.05\tmodels\tci/host-setup.sh\tthe models\n").expect("a row");
    assert_eq!(lacking(&tools, &[Stage::Models], &host), []);
    let older =
        read("program\tproverif\t2.04\tmodels\tci/host-setup.sh\tthe models\n").expect("a row");
    let lacked = lacking(&older, &[Stage::Models], &host);
    assert!(
        lacked[0]
            .found
            .ends_with("says \"Proverif 2.05. Cryptographic protocol verifier\", not 2.04"),
        "{lacked:?}"
    );
    assert_eq!(lacked[0].tool.install(), "sudo bash ci/host-setup.sh");
}

#[test]
fn the_preflight_names_what_the_stages_need_and_the_machine_lacks() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    // A cargo tool says its version only when asked as cargo asks it.
    atomos_testkit::executable::write(
        directory.path().join("cargo-deny"),
        "#!/bin/sh\n[ \"$1 $2 $CARGO\" = 'deny --version cargo' ] && echo 'cargo-deny 0.20.2'\n",
        0o755,
    );
    program(directory.path(), "vale", "vale version 3.12.0");
    let tools = read(LIST).expect("read");
    let host = Host {
        packages: BTreeMap::from([
            ("git".to_owned(), "1:2.47.3-0+deb13u1".to_owned()),
            ("fixture-tools".to_owned(), String::new()),
        ]),
        path: vec![PathBuf::from("/nonexistent"), directory.path().to_owned()],
        user: "nick".to_owned(),
        subordinate: ("nick:100000:65536\n".to_owned(), "other:1:2\n".to_owned()),
        ..Host::default()
    };
    assert_eq!(lacking(&tools, &[Stage::Deps, Stage::Format], &host), []);
    // A status that does not read lacks every package, and says why.
    let unread = Host {
        unread: installed("Package: git\n").err(),
        ..host.clone()
    };
    let lacked = lacking(&tools, &[Stage::Deps, Stage::Format], &unread);
    assert!(
        lacked
            .iter()
            .any(|missing| missing.found.starts_with("dpkg's status does not read")),
        "{lacked:?}"
    );
    let lacked = lacking(&tools, &Stage::ALL, &host);
    let names: Vec<(&str, &str)> = lacked
        .iter()
        .map(|missing| (missing.tool.name.as_str(), missing.found.as_str()))
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(
        names[0].0 == "vale"
            && names[0]
                .1
                .ends_with("says \"vale version 3.12.0\", not 3.31.0"),
        "{names:?}"
    );
    assert_eq!(names[1].0, "subordinate-ids");
    let said = said_missing(&lacked);
    assert!(said.starts_with("this machine lacks 2 thing(s) the run needs, so it starts no job:\n  program vale 3.31.0: "), "{said}");
    assert!(
        said.contains("-- sudo bash ci/host-setup.sh; needed by docs,docbuild"),
        "{said}"
    );
    let bare = Host::default();
    let lacked = lacking(&tools, &[Stage::Deps, Stage::Effect], &bare);
    let found: Vec<&str> = lacked
        .iter()
        .map(|missing| missing.found.as_str())
        .collect();
    assert_eq!(found, ["not installed", "not found along PATH"]);
    let device = Tool {
        kind: Kind::Device,
        name: "/nonexistent/kvm".to_owned(),
        version: None,
        stages: vec![Stage::Effect],
        written: "effect".to_owned(),
        used_by: String::new(),
        why: "machines".to_owned(),
        line: 1,
        keyed: Vec::new(),
    };
    let lacked = lacking(&[device], &[Stage::Effect], &bare);
    assert!(
        lacked[0]
            .found
            .starts_with("not to be opened for reading and writing: "),
        "{lacked:?}"
    );
    assert_ne!(Host::this().path, Vec::<PathBuf>::new());
}

#[test]
fn the_page_lists_every_row_under_its_kind() {
    let written = page(&read(LIST).expect("read"));
    assert!(written.contains("\n## Debian's packages\n\n| Name | Version | Stages | Why |\n| --- | --- | --- | --- |\n| `git` | Debian 13's | all | the tree is read through it |\n"), "{written}");
    assert!(
        written.contains("| `vale` | 3.31.0 | docs, docbuild | the manual's style |"),
        "{written}"
    );
    assert!(!page(&[]).contains("##"));
}

/// The release the fixtures' checkout pins.
const PINNED: &str = "1.101.0";

/// A checkout that pins [`PINNED`] and whose list is `list`, on a
/// machine whose installers are programs of the fixture's: rustup
/// installs the release into the fixture's rustup home -- its list of
/// components and a rustc that answers `-vV` as the release's would --
/// cargo installs a cargo-afl that says its version and builds its
/// runtime into the fixture's data directory -- by its install too,
/// where `install-builds-runtime` is there, as cargo-afl 0.18.2's does
/// (measured 2026-12-28) -- and sudo leaves a mark.
/// Each installer ends with `status`, and each program writes what it
/// was asked, under which release, into `asked.log`.
fn pinned(list: &str, status: u8) -> (tempfile::TempDir, impl Fn() -> Host) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path().to_owned();
    for folder in ["ci", "bin"] {
        std::fs::create_dir_all(root.join(folder)).expect("made");
    }
    std::fs::write(
        root.join("ci/tools.tsv"),
        format!("# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n{list}"),
    )
    .expect("written");
    std::fs::write(
        root.join("rust-toolchain.toml"),
        format!("[toolchain]\nchannel = \"{PINNED}\"\n"),
    )
    .expect("written");
    let at = root.display();
    let log = format!(
        "echo \"$(basename \"$0\") $* in $PWD under ${{RUSTUP_TOOLCHAIN:-none}}\" >> {at}/asked.log"
    );
    atomos_testkit::executable::write(
        root.join("rustc"),
        format!(
            "#!/bin/sh\n{log}\nprintf 'rustc {PINNED} (4fe83d8f9 2026-12-11)\\nrelease: {PINNED}\\ncommit-hash: 4fe83d8f90123456789abcdef\\n'\n"
        ),
        0o755,
    );
    let toolchain = format!("{at}/rustup/toolchains/{PINNED}-x86_64-unknown-linux-gnu");
    atomos_testkit::executable::write(
        root.join("bin/rustup"),
        format!(
            "#!/bin/sh\n{log}\nmkdir -p {toolchain}/lib/rustlib {toolchain}/bin\n\
             [ {status} -eq 0 ] && echo rustc-x86_64-unknown-linux-gnu > {toolchain}/lib/rustlib/components \
             && cp {at}/rustc {toolchain}/bin/rustc\n\
             exit {status}\n"
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        root.join("bin/cargo"),
        format!(
            "#!/bin/sh\n{log}\nbuilt() {{ mkdir -p {at}/data/afl.rs/rustc-{PINNED}-4fe83d8/afl.rs-0.18.2/afl-llvm && \
             touch {at}/data/afl.rs/rustc-{PINNED}-4fe83d8/afl.rs-0.18.2/afl-llvm/afl-compiler-rt.o; }}\n\
             case \"$1\" in\n\
             install) printf '#!/bin/sh\\necho \"%s %s\"\\n' \"$3\" \"$5\" > {at}/bin/$3; chmod +x {at}/bin/$3; \
             [ -e {at}/install-builds-runtime ] && built ;;\n\
             afl) built ;;\n\
             esac\nexit {status}\n"
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        root.join("bin/sudo"),
        format!("#!/bin/sh\n{log}\nexit {status}\n"),
        0o755,
    );
    let look = move || Host {
        path: vec![root.join("bin")],
        pin: Pin::of(&root),
        rustup_home: Some(root.join("rustup")),
        data_home: Some(root.join("data")),
        ..Host::default()
    };
    (directory, look)
}

/// What the fixture's installers were asked, a line each.
fn asked(root: &Path) -> Vec<String> {
    std::fs::read_to_string(root.join("asked.log"))
        .unwrap_or_default()
        .lines()
        .map(|line| line.replace(&root.display().to_string(), "<root>"))
        .collect()
}

/// Verifies: REQ-CI-6118. Technique: state transition -- a
/// machine without the pinned release, without cargo-afl and without
/// its runtime, set up as a scheduled job sets it up, then again once
/// it has all three. Oracle: specification -- the release from the pin
/// by rustup first, in the checkout; cargo's installs under that
/// release alone; root never asked; nothing installed a second time.
#[test]
fn a_job_installs_the_pinned_release_and_its_tools_as_the_person_and_root_is_never_asked() {
    let list = "toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n\
                package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
                cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe campaigns\n";
    let output = atomos_output::Output::new(false);
    let (directory, look) = pinned(list, 0);
    let root = directory.path();
    let before: Vec<String> = lacking(
        &read_file(&root.join(super::LIST)).expect("read"),
        &[Stage::Fuzz],
        &look(),
    )
    .into_iter()
    .map(|missing| format!("{} {}", missing.tool.name, missing.found))
    .collect();
    assert_eq!(before.len(), 3, "{before:?}");
    assert!(
        before[0].starts_with(&format!(
            "rust rustup holds no toolchain {PINNED}, the release rust-toolchain.toml pins: "
        )),
        "{before:?}"
    );
    assert!(
        before[2].starts_with("cargo-afl not found along PATH"),
        "{before:?}"
    );
    // Git is root's: the job's setup installs the rest, and fails on it.
    assert_ne!(
        setup(
            root,
            Installs::ThePersonsPart,
            &[Stage::Fuzz],
            &output,
            &look
        )
        .expect("ran"),
        Left::default()
    );
    // The release's own rustc is asked for its commit once rustup
    // installed it, by its path, which no variable of rustup's can turn
    // to another release; the installers run in the checkout.
    let (compiler, installers): (Vec<String>, Vec<String>) = asked(root)
        .into_iter()
        .partition(|line| line.starts_with("rustc "));
    assert!(
        !compiler.is_empty()
            && compiler
                .iter()
                .all(|line| line.starts_with("rustc -vV in ")),
        "{compiler:?}"
    );
    assert_eq!(
        installers,
        [
            "rustup toolchain install 1.101.0 --no-self-update in <root> under none",
            "cargo install --locked cargo-afl --version 0.18.2 in <root> under 1.101.0",
            "cargo afl config --build in <root> under 1.101.0",
        ]
    );
    let left: Vec<String> = lacking(
        &read_file(&root.join(super::LIST)).expect("read"),
        &[Stage::Fuzz],
        &look(),
    )
    .into_iter()
    .map(|missing| missing.tool.name)
    .collect();
    assert_eq!(left, ["git"]);
    assert!(matches!(
        provide(root, Stage::Fuzz, &output, &look),
        Err(super::Unprovided::Lacking { stage: "fuzz", .. })
    ));
    // Without the root's row, the job has what it builds with, and its
    // next run installs nothing.
    std::fs::write(
        root.join(super::LIST),
        format!(
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n{}",
            list.replace("package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n", "")
        ),
    )
    .expect("written");
    std::fs::remove_file(root.join("asked.log")).expect("removed");
    assert_eq!(
        provide(root, Stage::Fuzz, &output, &look).map_err(|why| atomos_error::said(&why)),
        Ok(PINNED.to_owned())
    );
    assert!(
        asked(root).iter().all(|line| line.starts_with("rustc -vV")),
        "nothing installed again: {:?}",
        asked(root)
    );
}

/// Verifies: REQ-CI-6118. Technique: error guessing -- the breaker of the
/// job's install: rustup cannot install the pinned release. Oracle:
/// specification -- the job fails by name, and builds nothing with any
/// toolchain.
#[test]
fn a_pin_that_cannot_be_installed_fails_the_job_by_name_and_builds_nothing() {
    let list = "toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n\
                cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe campaigns\n";
    let output = atomos_output::Output::new(false);
    let (directory, look) = pinned(list, 1);
    let root = directory.path();
    let failed = provide(root, Stage::Fuzz, &output, &look).expect_err("not installed");
    assert_eq!(
        atomos_error::said(&failed),
        "this machine lacks what the stage fuzz needs -- the release rust-toolchain.toml \
         names, a tool of ci/tools.tsv, or root's part of it -- each said above, so the job \
         builds nothing, with no other toolchain either"
    );
    // rustup asked once, and nothing after it: no cargo built anything.
    assert_eq!(
        asked(root)
            .iter()
            .filter(|line| !line.starts_with("rustc"))
            .cloned()
            .collect::<Vec<_>>(),
        ["rustup toolchain install 1.101.0 --no-self-update in <root> under none"]
    );
    // No rustup to be found at all: said by its name.
    let bare = || Host {
        pin: Pin::of(root),
        ..Host::default()
    };
    assert_eq!(
        provide(root, Stage::Fuzz, &output, &bare).map_err(|why| atomos_error::said(&why)),
        Err("rustup, which the setup runs, is not found along PATH".to_owned())
    );
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning over the pin
/// -- read and naming a release, refused, absent, not looked at -- and
/// over where rustup's home is. Oracle: specification -- the
/// toolchain row is lacking with the reason of each, and a pin that
/// names no release gives a job nothing to build under.
#[test]
fn the_toolchain_row_says_why_the_pinned_release_is_lacking() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let tools = read("toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n").expect("read");
    assert_eq!(tools[0].kind, Kind::Toolchain);
    assert_eq!(
        tools[0].install(),
        "cargo xtask setup, which hands rustup the release rust-toolchain.toml names by name, with what it names besides"
    );
    let found = |host: &Host| super::lacks(&tools[0], host);
    assert_eq!(Pin::Unread.release(), None);
    assert_eq!(
        found(&Host::default()).as_deref(),
        Some("no checkout's rust-toolchain.toml was read, so no release is known")
    );
    let absent = Pin::of(root);
    assert!(
        matches!(&absent, Pin::Refused(why) if why.contains("rust-toolchain.toml could not be read: ")),
        "{absent:?}"
    );
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    )
    .expect("written");
    let refused = Pin::of(root);
    assert!(
        matches!(&refused, Pin::Refused(why) if why.starts_with("rust-toolchain.toml is refused: ")),
        "{refused:?}"
    );
    let host = Host {
        pin: refused.clone(),
        ..Host::default()
    };
    assert_eq!(found(&host), refused.unnamed());
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.101.0\"\n",
    )
    .expect("written");
    let pin = Pin::of(root);
    assert_eq!(pin.release(), Some("1.101.0"));
    assert_eq!(pin.unnamed(), None);
    let homeless = Host {
        pin: pin.clone(),
        ..Host::default()
    };
    assert_eq!(
        found(&homeless).as_deref(),
        Some("rustup's home is unknown: neither RUSTUP_HOME nor HOME names an absolute path")
    );
    let components =
        root.join("toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib/components");
    let held = Host {
        pin,
        rustup_home: Some(root.to_owned()),
        ..Host::default()
    };
    assert_eq!(
        found(&held),
        Some(format!(
            "rustup holds no toolchain 1.101.0, the release rust-toolchain.toml pins: {} is not there",
            components.display()
        ))
    );
    std::fs::create_dir_all(components.parent().expect("its folder")).expect("made");
    std::fs::write(&components, "rustc-x86_64-unknown-linux-gnu\n").expect("written");
    assert_eq!(found(&held), None);
    // A toolchain row names no version, and no toolchain but Rust's.
    let said = |text: &str| read(text).map_err(|error| atomos_error::said(&error));
    assert_eq!(
        said("toolchain\trust\t1.101.0\tall\tci/host-setup.sh\twhy\n"),
        Err("ci/tools.tsv, line 1: a toolchain row names no version, but -".to_owned())
    );
    assert_eq!(
        said("toolchain\tgo\t-\tall\tci/host-setup.sh\twhy\n"),
        Err("ci/tools.tsv, line 1: unknown toolchain \"go\"".to_owned())
    );
    assert!(Host::of(root).pin.release().is_some());
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning over a
/// component's name -- with the host's target or without, `-preview`
/// or not -- and a component missing. Oracle: specification -- rustup's
/// list of a toolchain's installed components and the pin's names.
#[test]
fn the_pinned_release_lacks_each_component_the_pin_names_and_rustup_did_not_install() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let tools = read("toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n").expect("read");
    let found = |host: &Host| super::lacks(&tools[0], host);
    let components =
        root.join("toolchains/1.101.0-x86_64-unknown-linux-gnu/lib/rustlib/components");
    std::fs::create_dir_all(components.parent().expect("its folder")).expect("made");
    // The components the pin names, each as rustup's list writes it:
    // with the host's target or without, `-preview` or not.
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.101.0\"\ncomponents = [\"clippy\", \"llvm-tools-preview\", \"rust-src\"]\n",
    )
    .expect("written");
    let held = Host {
        pin: Pin::of(root),
        rustup_home: Some(root.to_owned()),
        ..Host::default()
    };
    std::fs::write(
        &components,
        "rustc-x86_64-unknown-linux-gnu\nclippy-preview-x86_64-unknown-linux-gnu\nrust-src\n",
    )
    .expect("written");
    assert_eq!(
        found(&held).as_deref(),
        Some(
            "rustup holds 1.101.0 without the component(s) rust-toolchain.toml names: llvm-tools-preview"
        )
    );
    std::fs::write(
        &components,
        "rustc-x86_64-unknown-linux-gnu\nclippy-preview-x86_64-unknown-linux-gnu\nrust-src\nllvm-tools-x86_64-unknown-linux-gnu\n",
    )
    .expect("written");
    assert_eq!(found(&held), None);
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning -- a pin
/// of every setting, of the release alone, of none; the toolchain row
/// lacking or not. Oracle: specification -- rustup handed by name what
/// the pin names (Debian 13's rustup 1.27.1 refuses `toolchain install`
/// without a name), and nothing where the row is had or no release is
/// named.
#[test]
fn rustup_is_handed_by_name_what_the_pin_names() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    std::fs::create_dir_all(root.join("bin")).expect("made");
    atomos_testkit::executable::write(root.join("bin/rustup"), "#!/bin/sh\n", 0o755);
    let tools = read("toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n").expect("read");
    let lacked = [Missing {
        tool: tools[0].clone(),
        found: String::new(),
    }];
    let step = |pin: &str, lacked: &[Missing]| {
        std::fs::write(root.join("rust-toolchain.toml"), pin).expect("written");
        let host = Host {
            path: vec![root.join("bin")],
            pin: Pin::of(root),
            ..Host::default()
        };
        super::toolchain_step(root, &host, lacked)
            .expect("rustup found")
            .map(|step| {
                assert_eq!(step.within, Some(super::TOOLCHAIN_INSTALLED));
                step.program
                    .said()
                    .replace(&root.display().to_string(), "<root>")
            })
    };
    assert_eq!(
        step(
            "[toolchain]\nchannel = \"1.101.0\"\ncomponents = [\"clippy\", \"rust-src\"]\n\
             targets = [\"x86_64-unknown-linux-gnu\"]\nprofile = \"minimal\"\n",
            &lacked
        )
        .as_deref(),
        Some(
            "<root>/bin/rustup toolchain install 1.101.0 --no-self-update --profile=minimal \
             --component=clippy --component=rust-src --target=x86_64-unknown-linux-gnu"
        )
    );
    assert_eq!(
        step("[toolchain]\nchannel = \"1.101.0\"\n", &lacked).as_deref(),
        Some("<root>/bin/rustup toolchain install 1.101.0 --no-self-update")
    );
    assert_eq!(step("[toolchain]\nchannel = \"1.101.0\"\n", &[]), None);
    assert_eq!(step("[toolchain]\npath = \"/opt\"\n", &lacked), None);
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning over the
/// variables -- `HOME` alone, `RUSTUP_HOME` and `XDG_DATA_HOME` set, a
/// relative one. Oracle: specification -- rustup's home and the XDG
/// base directory specification.
#[test]
fn rustup_s_home_and_the_data_directory_are_read_from_the_variables() {
    // rustup's home from its variable, else beneath the home; the data
    // directory as the person's directories say it.
    let variables = |names: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            names
                .iter()
                .find(|(named, _)| *named == name)
                .map(|(_, value)| std::ffi::OsString::from(value))
        }
    };
    let none = |_: &str| Vec::new();
    let looked = Host::read(&none, &|_| None, &variables(&[("HOME", "/h")]));
    assert_eq!(looked.rustup_home, Some(PathBuf::from("/h/.rustup")));
    assert_eq!(looked.data_home, Some(PathBuf::from("/h/.local/share")));
    assert_eq!(looked.pin, Pin::Unread);
    let looked = Host::read(
        &none,
        &|_| None,
        &variables(&[
            ("HOME", "/h"),
            ("RUSTUP_HOME", "/r"),
            ("XDG_DATA_HOME", "/d"),
        ]),
    );
    assert_eq!(looked.rustup_home, Some(PathBuf::from("/r")));
    assert_eq!(looked.data_home, Some(PathBuf::from("/d")));
    let looked = Host::read(&none, &|_| None, &variables(&[("RUSTUP_HOME", "r")]));
    assert_eq!((looked.rustup_home, looked.data_home), (None, None));
    // A relative one beside a home: unknown, not the home's.
    let looked = Host::read(
        &none,
        &|_| None,
        &variables(&[("HOME", "/h"), ("RUSTUP_HOME", "r")]),
    );
    assert_eq!(looked.rustup_home, None);
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning over what
/// the runtime's look needs -- another cargo program, no release, no
/// data directory, no rustup home, no rustc of the release, one that is
/// no program, one that fails, one that names no release, one that
/// names no commit -- and the runtime there or not. Oracle:
/// specification -- cargo-afl's own place of its runtime
/// (`cargo-afl-common` 0.18.2, `object_file_path`).
#[test]
fn cargo_afl_lacks_its_runtime_until_it_is_built_for_the_pinned_release() {
    let tools = read(
        "cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe campaigns\n\
         cargo\tcargo-deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n",
    )
    .expect("read");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let compiler = root.join("toolchains/1.101.0-x86_64-unknown-linux-gnu/bin/rustc");
    let rustc = |answer: &str, status: u8| {
        atomos_testkit::executable::write(
            &compiler,
            format!("#!/bin/sh\nprintf '{answer}'\necho refused >&2\nexit {status}\n"),
            0o755,
        );
    };
    let host = |pin: Pin, data: bool, rustup: bool| Host {
        pin,
        data_home: data.then(|| root.join("data")),
        rustup_home: rustup.then(|| root.to_owned()),
        ..Host::default()
    };
    let release = || {
        Pin::Release(atomos_toolchain_file::Pin {
            release: "1.101.0".to_owned(),
            components: Vec::new(),
            targets: Vec::new(),
            profile: None,
        })
    };
    let found = |host: &Host| super::runtime_lacks(&tools[0], host);
    let pinned = || host(release(), true, true);
    assert_eq!(super::runtime_lacks(&tools[1], &pinned()), None);
    assert_eq!(
        found(&host(Pin::Unread, true, true)).as_deref(),
        Some(
            "its AFL++ runtime is not known built: no checkout's rust-toolchain.toml was \
             read, so no release is known"
        )
    );
    assert_eq!(
        found(&host(release(), false, true)).as_deref(),
        Some(
            "its AFL++ runtime is not known built: the person's data directory is unknown: \
             neither XDG_DATA_HOME nor HOME names an absolute path"
        )
    );
    assert_eq!(
        found(&host(release(), true, false)).as_deref(),
        Some(
            "its AFL++ runtime is not known built: rustup's home is unknown: neither \
             RUSTUP_HOME nor HOME names an absolute path"
        )
    );
    // No rustc of the release, and one that is no program: neither
    // can be started, and no other rustc is asked instead.
    for made in [false, true] {
        if made {
            std::fs::create_dir_all(compiler.parent().expect("its folder")).expect("made");
            std::fs::write(&compiler, "not a program").expect("written");
        }
        assert!(
            found(&pinned()).is_some_and(|why| why
                .starts_with("its AFL++ runtime is not known built: ")
                && why.contains("could not be started")),
            "{:?}",
            found(&pinned())
        );
    }
    std::fs::remove_file(&compiler).expect("removed");
    rustc("", 1);
    assert_eq!(
        found(&pinned()).as_deref(),
        Some(
            "its AFL++ runtime is not known built: rustc -vV of 1.101.0 ended with status 1: refused"
        )
    );
    rustc("rustc 1.101.0\\n", 0);
    assert_eq!(
        found(&pinned()).as_deref(),
        Some("its AFL++ runtime is not known built: rustc -vV of 1.101.0 names no release")
    );
    // A rustc that names no commit: cargo-afl's directory is the
    // release's alone.
    rustc("release: 1.101.0\\ncommit-hash: unknown\\n", 0);
    let bare = root.join("data/afl.rs/rustc-1.101.0/afl.rs-0.18.2/afl-llvm/afl-compiler-rt.o");
    assert_eq!(
        found(&pinned()),
        Some(format!(
            "its AFL++ runtime is not built for Rust 1.101.0: {} is not there",
            bare.display()
        ))
    );
    std::fs::create_dir_all(bare.parent().expect("its folder")).expect("made");
    std::fs::write(&bare, "").expect("written");
    assert_eq!(found(&pinned()), None);
    // A runtime built for another commit, or another version of
    // cargo-afl, is none of the pinned release's.
    rustc("release: 1.101.0\\ncommit-hash: 4fe83d8f90123\\n", 0);
    assert!(
        found(&pinned()).is_some_and(|why| why.contains("rustc-1.101.0-4fe83d8/afl.rs-0.18.2/"))
    );
}

/// Verifies: REQ-CI-6118. Technique: state transition -- the release
/// lacking while cargo-afl and its runtime for it are there (a
/// toolchain removed and installed again), and a raised pin whose
/// runtime is not built yet. Oracle: specification -- what cargo-afl
/// builds for the release is judged once rustup holds the release: the
/// runtime there is not built again (`cargo afl config --build` refuses
/// a runtime that is built), and the one missing is built, and nothing
/// else; a runtime cargo-afl's own install built is looked at after the
/// install and not built again either.
#[test]
fn what_a_release_needs_built_is_judged_once_rustup_holds_it() {
    let list = "toolchain\trust\t-\tall\tci/host-setup.sh\tthe pin\n\
                cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe campaigns\n";
    let output = atomos_output::Output::new(false);
    let (directory, look) = pinned(list, 0);
    let root = directory.path();
    atomos_testkit::executable::write(
        root.join("bin/cargo-afl"),
        "#!/bin/sh\necho 'cargo-afl 0.18.2'\n",
        0o755,
    );
    let runtime = root.join(format!(
        "data/afl.rs/rustc-{PINNED}-4fe83d8/afl.rs-0.18.2/afl-llvm/afl-compiler-rt.o"
    ));
    std::fs::create_dir_all(runtime.parent().expect("its folder")).expect("made");
    std::fs::write(&runtime, "").expect("written");
    let installers = || {
        asked(root)
            .into_iter()
            .filter(|line| !line.starts_with("rustc "))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        provide(root, Stage::Fuzz, &output, &look).map_err(|why| atomos_error::said(&why)),
        Ok(PINNED.to_owned())
    );
    assert_eq!(
        installers(),
        ["rustup toolchain install 1.101.0 --no-self-update in <root> under none"]
    );
    // The pin raised: the new release installed, and its runtime built.
    std::fs::remove_dir_all(root.join("rustup")).expect("removed");
    std::fs::remove_file(&runtime).expect("removed");
    std::fs::remove_file(root.join("asked.log")).expect("removed");
    assert_eq!(
        provide(root, Stage::Fuzz, &output, &look).map_err(|why| atomos_error::said(&why)),
        Ok(PINNED.to_owned())
    );
    assert_eq!(
        installers(),
        [
            "rustup toolchain install 1.101.0 --no-self-update in <root> under none",
            "cargo afl config --build in <root> under 1.101.0",
        ]
    );
    // cargo-afl installed again, its install building the runtime.
    std::fs::remove_file(root.join("bin/cargo-afl")).expect("removed");
    std::fs::remove_file(&runtime).expect("removed");
    std::fs::remove_file(root.join("asked.log")).expect("removed");
    std::fs::write(root.join("install-builds-runtime"), "").expect("written");
    assert_eq!(
        provide(root, Stage::Fuzz, &output, &look).map_err(|why| atomos_error::said(&why)),
        Ok(PINNED.to_owned())
    );
    assert_eq!(
        installers(),
        ["cargo install --locked cargo-afl --version 0.18.2 in <root> under 1.101.0"]
    );
    assert!(runtime.exists());
}

/// Verifies: REQ-CI-6118. Technique: error guessing -- an install a
/// stalled network holds, a step that fails, a step that ends well, a
/// step held by no deadline. Oracle: specification -- a step past its
/// deadline is ended at it and fails the setup, said, as one that ends
/// with a failing status does.
#[test]
fn a_step_past_its_deadline_is_ended_and_fails_the_setup() {
    let output = atomos_output::Output::new(false);
    let step = |script: &str, within: Option<Duration>| super::Step {
        program: Program::new("sh").args(["-c", script]),
        within,
    };
    let began = std::time::Instant::now();
    let overran = super::ran(
        &step(
            &format!("sleep {}", Timeout::Answer.duration().as_secs()),
            Some(Duration::ZERO),
        ),
        &output,
    )
    .expect("ran");
    assert!(
        overran
            .as_deref()
            .is_some_and(|why| why.contains("ran past its deadline")),
        "{overran:?}"
    );
    assert!(
        began.elapsed() < Timeout::Answer.duration(),
        "ended at its deadline, not at its own end"
    );
    assert_eq!(
        super::ran(&step("exit 3", Some(Timeout::Start.duration())), &output).expect("ran"),
        Some("sh -c exit 3 ended with status 3".to_owned())
    );
    assert_eq!(
        super::ran(&step("exit 0", Some(Timeout::Start.duration())), &output).expect("ran"),
        None
    );
    assert_eq!(
        super::ran(&step("exit 0", None), &output).expect("ran"),
        None
    );
    assert!(matches!(
        super::ran(
            &super::Step {
                program: Program::new("/nowhere/atomos-no-program"),
                within: Some(Timeout::Start.duration()),
            },
            &output
        ),
        Err(Error::Program(
            atomos_syscall_process::supervision::Error::Start { .. }
        ))
    ));
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning -- a pin
/// that names no release, where the list asks for no toolchain and the
/// stage lacks a cargo program and its runtime. Oracle: specification
/// -- a job builds under the release its checkout pins and none other,
/// so it has none to build under, and installs nothing under another.
#[test]
fn a_job_whose_checkout_pins_no_release_has_none_to_build_under() {
    let (directory, look) = pinned(
        "cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe campaigns\n",
        0,
    );
    let root = directory.path();
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\npath = \"/opt\"\n",
    )
    .expect("written");
    let output = atomos_output::Output::new(false);
    let failed = provide(root, Stage::Fuzz, &output, &look).expect_err("unpinned");
    let said = atomos_error::said(&failed);
    assert!(
        said.starts_with("rust-toolchain.toml is refused: ")
            && said.ends_with(
                ": the job builds with the release the checkout pins, and with none other"
            ),
        "{said}"
    );
    assert_eq!(asked(root), Vec::<String>::new(), "nothing installed");
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning -- each
/// installer cargo runs. Oracle: specification -- `cargo install` held
/// to its measured deadline, AFL++'s runtime build to its own, root's
/// part to none, as `sudo` may ask the person at the terminal.
#[test]
fn each_cargo_step_is_held_to_its_own_deadline() {
    let list = "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
                cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe campaigns\n";
    let (directory, look) = pinned(list, 0);
    let root = directory.path();
    let host = look();
    let lacked = lacking(
        &read_file(&root.join(super::LIST)).expect("read"),
        &[Stage::Fuzz],
        &host,
    );
    let held = |steps: Vec<super::Step>| {
        steps
            .into_iter()
            .map(|step| {
                (
                    step.program
                        .said()
                        .replace(&root.display().to_string(), "<root>"),
                    step.within,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        held(super::steps(root, Installs::Everything, &host, &lacked, &[]).expect("found")),
        [
            (
                "<root>/bin/sudo bash <root>/ci/host-setup.sh git".to_owned(),
                None
            ),
            (
                "<root>/bin/cargo install --locked cargo-afl --version 0.18.2".to_owned(),
                Some(super::PROGRAM_INSTALLED)
            ),
        ]
    );
    assert_eq!(
        held(super::runtimes(root, &host, &lacked).expect("found")),
        [(
            "<root>/bin/cargo afl config --build".to_owned(),
            Some(super::RUNTIME_BUILT)
        )]
    );
}

/// Verifies: REQ-CI-6118. Technique: equivalence partitioning -- a setup
/// for the `deps` stage and for another, and a `cargo` that fetches and
/// one that fails. Oracle: specification -- the stage resolves the
/// workspace and the fuzz targets without the network, so a setup for it
/// fetches what both locks name, and fails where it cannot.
#[test]
fn a_setup_fetches_what_the_deps_stage_resolves_without_the_network() {
    let (directory, look) = pinned("", 0);
    let root = directory.path();
    let cargo = |status: u8| {
        atomos_testkit::executable::write(
            root.join("bin/cargo"),
            format!("#!/bin/sh\necho \"$*\" >> fetched\nexit {status}\n"),
            0o755,
        );
    };
    let output = atomos_output::Output::new(false);
    cargo(0);
    assert_eq!(
        super::fetched(root, &[Stage::Clippy], &output, &look).expect("asked"),
        None
    );
    assert!(!root.join("fetched").exists(), "no other stage asks for it");
    assert_eq!(
        super::fetched(root, &[Stage::Deps], &output, &look).expect("asked"),
        None
    );
    assert_eq!(
        std::fs::read_to_string(root.join("fetched")).expect("fetched"),
        "--locked fetch --manifest-path Cargo.toml\n\
         --locked fetch --manifest-path fuzz/Cargo.toml\n"
    );
    cargo(101);
    let why = super::fetched(root, &[Stage::Deps], &output, &look)
        .expect("asked")
        .expect("it failed");
    assert!(
        why.ends_with("fetch --manifest-path Cargo.toml ended with status 101"),
        "{why}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_list_is_read_or_refused_by_its_line(text in "[a-z\\-\\t,#\\n0-9./]{0,200}") {
        match read(&text) {
            Ok(tools) => for tool in tools {
                prop_assert!(
                    !tool.stages.is_empty() || tool.written.split(',').all(|word| word == "by-hand")
                );
            },
            Err(error) => prop_assert!(error.line >= 1),
        }
    }
}

/// Verifies: REQ-CI-379, REQ-CI-655. Technique: decision table over
/// the places, each there and its kind or not. Oracle: specification --
/// the flakes stage's setting is lacking while a place is not its
/// kind, saying what each is; this machine's places are asked of its
/// kernel, every one; a place not there is named with the command that
/// lays it.
#[test]
fn the_flakes_stage_lacks_its_places_while_one_is_not_its_kind() {
    use crate::flakes::conditions::Place;
    let tools = read("setting\tflakes-file-systems\t-\tflakes\tci/host-setup.sh\ttwo places\n")
        .expect("read");
    let found = |file_systems: Vec<(Place, Option<String>)>| {
        let host = Host {
            file_systems,
            ..Host::default()
        };
        lacking(&tools, &[Stage::Flakes], &host)
            .into_iter()
            .map(|missing| missing.found)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        found(vec![(Place::Xfs, None), (Place::Ext4, None)]),
        Vec::<String>::new()
    );
    assert_eq!(
        found(vec![
            (
                Place::Xfs,
                Some("/srv/flakes-xfs is ext4, not xfs".to_owned())
            ),
            (
                Place::Ext4,
                Some("/srv/flakes-ext4 is not there".to_owned())
            ),
        ]),
        ["/srv/flakes-xfs is ext4, not xfs; /srv/flakes-ext4 is not there"]
    );
    let asked: Vec<Place> = Host::this()
        .file_systems
        .iter()
        .map(|(place, _)| *place)
        .collect();
    assert_eq!(asked, Place::ALL);
    // A machine without its places: the refusal names each place and
    // the command that lays them.
    let nowhere = tempfile::tempdir().expect("a directory of the test's own");
    let missing = found(super::places_found(Some(nowhere.path().as_os_str())));
    assert_eq!(missing.len(), 1, "{missing:?}");
    for place in Place::ALL {
        let at = nowhere.path().join(place.word());
        assert!(
            missing[0].contains(&format!("{} is not there", at.display())),
            "{missing:?}"
        );
    }
    assert!(
        missing[0].contains("lay it with: sudo bash ci/host-setup.sh xfsprogs flakes-file-systems"),
        "{missing:?}"
    );
}
