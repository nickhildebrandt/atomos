// SPDX-License-Identifier: Apache-2.0

//! Where the `atomos` a test starts keeps its state: in the tests' own
//! directory, never in a home it is given, and never in a directory of its
//! own another program made open.

use std::path::Path;

use crate::{PHRASE, common, project_with, says_whole};

/// `atomos admin init ada` in a project of its own, as a person whose home
/// is `home` -- with the tests' own state directory where `state` says so
/// ([`common::state`]), with none named otherwise: whether it founded the
/// project, and what it said.
fn founded_at_home(home: &Path, state: bool) -> (bool, String) {
    let directory = project_with("");
    let at = directory.path();
    let mut environment = vec![("HOME", Some(home))];
    if !state {
        environment.push(("XDG_STATE_HOME", None));
    }
    let (code, said) = common::exited_in(
        at,
        &common::administrator_key(at),
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
        &environment,
    );
    (code == Some(0), said)
}

/// The permissions of `path`, as `ls -l` shows them in octal.
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::symlink_metadata(path)
        .expect("there")
        .permissions()
        .mode()
        & 0o7777
}

#[test]
fn a_test_s_atomos_keeps_its_key_in_the_tests_state_directory_and_never_in_the_home() {
    // Every atomos a test starts keeps its state in the tests' own
    // directory (`common::atomos`): a home it is given is left untouched --
    // nothing another program made there, nor anything it lacks, is the
    // test's concern (roadmap M0.125).
    let home = atomos_testkit::directory!();
    let (ok, said) = founded_at_home(home.path(), true);
    assert!(ok, "{said}");
    assert_eq!(
        std::fs::read_dir(home.path()).expect("read").count(),
        0,
        "nothing written in the home"
    );
    let state = common::state();
    assert!(state.is_absolute(), "{}", state.display());
    assert_eq!(mode_of(&state.join("atomos")), 0o700);
    assert_eq!(mode_of(&state.join("atomos/journal.key")), 0o600);
}

#[test]
fn an_atomos_started_past_the_tests_state_keeps_nothing_and_says_where_it_was_refused() {
    // Requirement: no atomos a test starts reads or writes the state of the
    // person or the gate running the tests, whoever started it (roadmap
    // M0.144). Technique: a breaker -- the tests' own `atomos` started by
    // the testkit, not by `common::atomos`, so not handed `common::state`.
    // Oracle: the testkit's closed state directory
    // (`atomos_testkit::run::NO_STATE`), which atomos names in its refusal,
    // and the project's declaration as it was: no administrator founded,
    // no public key sealed beside it.
    let place = project_with("");
    let at = place.path();
    let declared = || std::fs::read(at.join("atomos.project.yaml")).expect("the project");
    let before = declared();
    let produced = atomos_testkit::run::Run::new(common::released::alone())
        .args(["admin", "init", "ada", "--mail", "ada@example.org"])
        .current_dir(at)
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(at))
        .stdin(format!("{PHRASE}\n{PHRASE}\n"))
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    assert!(!produced.status.success(), "{said}");
    assert!(
        says_whole(&said, atomos_testkit::run::NO_STATE),
        "refused where the testkit closed its state: {said}"
    );
    assert_eq!(declared(), before, "nothing founded: {said}");
    assert!(
        !common::administrator_key(at).with_extension("pub").exists(),
        "no public key sealed: {said}"
    );
}

#[test]
fn admin_init_keeps_its_key_beside_another_program_s_state_and_refuses_its_own_directory_made_open()
{
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    // Another program's state, made at 0700 before atomos ever ran, beside
    // atomos's directory -- where the CI's driver keeps its times (roadmap
    // M0.125; that the driver keeps them there and nowhere else is
    // atomos-xtask's test on a fresh home). atomos, its state in the home
    // as a person's is, founds the project and leaves the other alone.
    let place = atomos_testkit::directory!();
    let home = place.path();
    let state = home.join(".local/state");
    let ci = state.join("atomos-ci/machine");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&ci)
        .expect("the CI's directory");
    std::fs::write(
        ci.join("stages.tsv"),
        "1766000000\tcommit\ta\t1.0\tok\tformat\n",
    )
    .expect("its times");
    let (ok, said) = founded_at_home(home, false);
    assert!(ok, "{said}");
    assert_eq!(mode_of(&state.join("atomos")), 0o700);
    assert_eq!(mode_of(&state.join("atomos/journal.key")), 0o600);
    assert_eq!(
        std::fs::read_to_string(ci.join("stages.tsv")).expect("still there"),
        "1766000000\tcommit\ta\t1.0\tok\tformat\n",
        "the CI's times are not atomos's to touch"
    );
    // atomos's own directory made first by another program, at 0755, as
    // the CI's driver made it before M0.125: refused, and nothing founded.
    let held = atomos_testkit::directory!();
    let shared = held.path();
    let theirs = shared.join(".local/state/atomos");
    std::fs::create_dir_all(theirs.join("ci")).expect("made by another program");
    std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o755)).expect("set");
    let (ok, said) = founded_at_home(shared, false);
    assert!(!ok, "{said}");
    assert!(says_whole(&said, &theirs.display().to_string()), "{said}");
    assert!(
        says_whole(&said, "its mode is 0755, where it is to be 0700"),
        "{said}"
    );
}
