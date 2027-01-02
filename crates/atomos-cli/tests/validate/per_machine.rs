// SPDX-License-Identifier: Apache-2.0

//! A project's machines each bound by the settings file that names it
//! (roadmap M3.198): `validate` and `build` of a project whose machines
//! each have a file of their own, and the files refused before anything is
//! built -- one of no machine, and a second of a machine bound already.

use super::{atomos, directory};

/// A project of two stateless machines, `gw` and `files`, each with one
/// network `lan` it names no socket for, so that each is refused unbound;
/// a settings file for each and for `nas`, which the project has not,
/// binding `lan` to a slot of its own; a second file naming `gw`
/// (`again`), and one naming no machine (`class`). For the scenarios of
/// roadmap M3.198.
fn per_machine(name: &str) -> tempfile::TempDir {
    let temporary = directory(name);
    let at = temporary.path();
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: test\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: lan\n    \
         internet: none\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
         instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "files"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "networks:\n  - network: lan\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    for (machine, slot) in [("gw", "10"), ("files", "11"), ("nas", "12")] {
        std::fs::write(
            at.join(format!("{machine}.settings.yaml")),
            format!(
                "hostname: {machine}\nnetworks:\n  - network: lan\n    socket: \
                 pci-0000:00:{slot}.0\n    tagged: false\n"
            ),
        )
        .expect("the settings");
    }
    std::fs::write(at.join("again.settings.yaml"), "hostname: gw\n").expect("the settings");
    std::fs::write(at.join("class.settings.yaml"), "networks: []\n").expect("the settings");
    temporary
}

/// `atomos` run with `words` in `at`: whether it succeeded, and all it
/// said.
fn ran_in(at: &std::path::Path, words: &[&str]) -> (bool, String) {
    let out = atomos().args(words).current_dir(at).output().expect("run");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Verifies: REQ-CONFIG-716. Technique: scenario. Oracle: specification.
pub(super) fn each_machine_of_a_project_is_bound_by_the_settings_file_that_names_it() {
    // Requirement: roadmap M3.198 -- `--settings` given once for each
    // machine, each file to the machine its `hostname` names. Technique:
    // scenario over a project of two stateless machines, each refused
    // unbound ([`per_machine`]): no file, both (in another order than the
    // project's), one, several files named alone, one machine named.
    // Oracle: what each machine is bound by, as `validate` says it.
    let temporary = per_machine("per-machine");
    let at = temporary.path();
    let ran = |words: &[&str]| ran_in(at, words);
    // No file: the first machine's network is bound nowhere, and the
    // refusal names the file that would bind it.
    let (valid, said) = ran(&["validate", "."]);
    assert!(!valid, "{said}");
    assert!(
        said.contains("the network lan is bound to no socket")
            && said.contains("the settings file whose `hostname` is gw"),
        "{said}"
    );
    // A file for each, given in another order than the machines': each
    // machine bound by its own.
    let (valid, said) = ran(&[
        "validate",
        ".",
        "--settings",
        "files.settings.yaml",
        "--settings",
        "gw.settings.yaml",
    ]);
    assert!(valid, "{said}");
    assert_eq!(said.matches("Configuration valid").count(), 2, "{said}");
    // One file: its machine bound, the other refused as bound by none --
    // never by the other's.
    let (valid, said) = ran(&["validate", ".", "--settings", "gw.settings.yaml"]);
    assert!(!valid, "{said}");
    assert!(
        said.contains("the network lan is bound to no socket")
            && said.contains("the settings file whose `hostname` is files"),
        "{said}"
    );
    // Files named alone, several: each checked by itself, every refusal
    // said and the command failing.
    std::fs::write(at.join("broken.settings.yaml"), "hostname: [gw\n").expect("broken");
    std::fs::write(at.join("misnamed.settings.yaml"), "hostname: Gw_1\n").expect("misnamed");
    let (valid, said) = ran(&[
        "validate",
        "--settings",
        "broken.settings.yaml",
        "--settings",
        "gw.settings.yaml",
        "--settings",
        "misnamed.settings.yaml",
    ]);
    assert!(!valid, "{said}");
    assert!(
        said.matches("Settings usable").count() == 1
            && said.contains("broken.settings.yaml:")
            && said.contains("Gw_1"),
        "{said}"
    );
    // One machine named: a file of another machine of the project is no
    // file of this command's, and is refused as one, naming the machine.
    let (valid, said) = ran(&["validate", "gw", "--settings", "files.settings.yaml"]);
    assert!(!valid, "{said}");
    assert!(
        said.contains(
            "files.settings.yaml is the settings of files, as its `hostname` says: a machine of \
             the project that this command does not build -- it builds and binds gw alone"
        ),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-716. Technique: scenario. Oracle: specification.
pub(super) fn a_settings_file_of_no_machine_or_of_one_bound_already_is_refused_before_anything_is_built()
 {
    // Requirement: roadmap M3.198 -- the match happens before anything is
    // built or bound, in `validate`, `build` and `test` alike, and refuses
    // a file naming no machine of the command's, two for one machine, and
    // one naming none where several are built. Technique: scenario over
    // the project of [`per_machine`], each refusal in each command, then
    // one machine tested and an image built already. Oracle: the
    // refusals' sentences, and nothing read before them.
    let temporary = per_machine("per-machine-refused");
    let at = temporary.path();
    let ran = |words: &[&str]| ran_in(at, words);
    let refusals = [
        (
            "nas.settings.yaml",
            "nas.settings.yaml is the settings of nas, as its `hostname` says, and the project \
             has no machine of that name: this command binds gw, files"
                .to_owned(),
        ),
        (
            "again.settings.yaml",
            "gw.settings.yaml and again.settings.yaml are both the settings of gw, and a machine \
             is bound by one: give --settings one file for each machine"
                .to_owned(),
        ),
        (
            "class.settings.yaml",
            "class.settings.yaml names no machine -- it has no `hostname` -- and this command \
             binds several: gw, files."
                .to_owned(),
        ),
    ];
    for command in [&["validate", "."][..], &["build"], &["test", "--yes"]] {
        for (file, refusal) in &refusals {
            let mut words = command.to_vec();
            words.extend(["--settings", "gw.settings.yaml", "--settings", file]);
            let (passed, said) = ran(&words);
            assert!(!passed, "{words:?}: {said}");
            assert!(said.contains(refusal.as_str()), "{words:?}: {said}");
            assert!(
                !said.contains("Validate ") && !said.contains("Build "),
                "{words:?}: nothing is read before: {said}"
            );
        }
    }
    // One machine of the project tested: every machine is built, the
    // others to be booted beside it, so a file without a `hostname` names
    // none of them; and an image built already takes no settings.
    let (passed, said) = ran(&["test", "gw", "--yes", "--settings", "class.settings.yaml"]);
    assert!(!passed, "{said}");
    assert!(
        said.contains(
            "class.settings.yaml names no machine -- it has no `hostname` -- and this \
                       command binds several: gw, files."
        ),
        "{said}"
    );
    std::fs::write(at.join("gw.efi"), b"MZ\0\0an image").expect("an image");
    let (passed, said) = ran(&["test", "gw.efi", "--yes", "--settings", "gw.settings.yaml"]);
    assert!(!passed, "{said}");
    assert!(
        said.contains("--settings gw.settings.yaml binds a configuration as it is built, and ")
            && said.contains(
                "gw.efi is an image built already, bound by the settings its build was given"
            ),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-716. Technique: scenario. Oracle: specification.
///
/// The office as it ships, its settings files among its files (finding
/// realuse-r17-4): built for a test with the two files, each machine is
/// bound by its own and its build goes on past the binding, to what a
/// checkout of the example lacks -- the gateway to the project's vault its
/// own is made from, the file store to the daemon a test lays. Breaker: the
/// same command without the files, each machine refused before it is built
/// as its networks are bound to no socket, naming the file that binds them.
/// `atomos build --test` rather than `atomos test`: each builds a machine
/// for a test by the one function, bound alike (`build::build`,
/// `Wanted::ATest`), and `atomos test` first asks the machine it runs on for
/// QEMU, its firmware and swtpm (`testing::needed`), which a machine that
/// runs this target need not have.
pub(super) fn the_settings_the_office_ships_bind_both_machines_of_a_build_for_a_test() {
    // Requirement: roadmap M3.198 -- a test of a project's machine takes a
    // settings file for each machine, each the machine's its `hostname`
    // names, and refuses an installed machine with a network on no socket
    // before it is built. Technique: scenario over a copy of
    // examples/office, with its two settings files and without them.
    // Oracle: the refusals that come after the binding -- `own_vault`'s of
    // a machine whose vault opens by its TPM, the program directory's of the
    // test's daemon -- and the one that comes in its place without them.
    let temporary = directory("office-bound");
    let office = temporary.path().join("office");
    super::common::copied(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office"),
        &office,
    );
    // Every program an image takes but the daemon a test lays, beside the
    // copy: nothing of them runs.
    let programs = super::common::stand_ins_but(temporary.path(), &[]);
    let kept = temporary.path().join("cache");
    let cache = kept.to_str().expect("a path that is text");
    let built = |settings: &[&str]| {
        let mut words = vec![
            "--yes",
            "build",
            "--test",
            "--programs",
            programs.as_str(),
            "--cache",
            cache,
        ];
        words.extend(settings);
        ran_in(&office, &words)
    };
    let (passed, said) = built(&[
        "--settings",
        "gw01.settings.yaml",
        "--settings",
        "files.settings.yaml",
    ]);
    assert!(!passed, "{said}");
    assert!(
        said.contains(
            "the machine's vault opens by its tpm at boot, so the image carries a vault of its \
             own, made from the project's -- and there is no vault to make it from at"
        ) && said.contains("atomos-testd is not in "),
        "{said}"
    );
    let (passed, said) = built(&[]);
    assert!(!passed, "{said}");
    assert!(
        said.contains("are bound to no socket -- on the machine its installer binds them")
            && said.contains("the settings file whose `hostname` is gw01")
            && said.contains(
                "the network private is bound to no socket -- on the machine its installer \
                 binds it"
            )
            && said.contains("the settings file whose `hostname` is files"),
        "{said}"
    );
}
