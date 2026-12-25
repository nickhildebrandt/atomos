// SPDX-License-Identifier: Apache-2.0

//! `atomos init`, as somebody starting a project runs it (Q-223): in a
//! directory named for the machine, the passphrase from standard input as a
//! script gives it.

#[expect(
    dead_code,
    reason = "`run` and a summary read back: this target makes its directories itself"
)]
mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use common::run;

/// A directory of this test's own, named as a project is, in a parent of
/// the test's own: the parent, and the directory.
fn named_directory(name: &str) -> (tempfile::TempDir, PathBuf) {
    let parent = tempfile::Builder::new()
        .prefix(&format!("atomos-init-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = parent.path().join(name);
    std::fs::create_dir(&at).expect("a directory");
    (parent, at)
}

const PHRASE: &str = "a passphrase for the new project";

#[test]
fn a_path_wider_than_the_summary_s_column_is_said_whole_and_read_back_whole() {
    // Without a terminal, at the hundred columns a log has: a project whose
    // paths no column beside a label has room for. Each is said whole, on
    // lines of its own from the frame's left edge, and the frame holds
    // around the rest (decision 0028); read back as the acceptance tests
    // read a build's.
    let (_parent, deep) =
        named_directory("a-directory-named-at-such-length-that-no-column-holds-its-paths");
    let at = deep.join("gw");
    std::fs::create_dir(&at).expect("the project's directory");
    // Told no headcount: the site is written without one, said among what
    // is next, and asked for by `validate` (decision 0154).
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("how many work from the site: write it in the project's file"),
        "{said}"
    );
    let (ok, asked) = run(&at, &["--yes", "validate"], &[]);
    assert!(
        !ok && asked.contains("`sites.people` is not written")
            && asked.contains("people: <count>  # how many people work from the site"),
        "{asked}"
    );
    // The administrator's key, made in the project's directory: wider than
    // the whole frame, so on a line of its own under its row, past the
    // frame's right edge, and what follows it on the next.
    let key = common::administrator_key(&at).display().to_string();
    assert!(key.len() > 100, "wider than the frame: {key}");
    assert_eq!(
        common::summary::report_line(&said, "Key"),
        format!("{key}, made now"),
        "{said}"
    );
    assert!(
        said.lines()
            .any(|line| line == format!("\u{2502} {key}, \u{2502}")),
        "on one line, never cut:\n{said}"
    );
    assert_eq!(
        common::summary::report_line(&said, "Secure Boot"),
        "db key and certificate made in ./atomos.project.keys/gw",
        "{said}"
    );
    let framed: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.starts_with('\u{250c}'))
        .take_while(|line| !line.starts_with('\u{2514}'))
        .collect();
    assert!(
        framed
            .iter()
            .filter(|line| !line.contains(&key))
            .all(|line| line.chars().count() == 100),
        "{said}"
    );
}

#[test]
fn a_project_made_by_init_validates_and_its_secrets_stay_out_of_git() {
    let (_parent, at) = named_directory("Office-GW");
    std::fs::write(at.join(".gitignore"), "target/").expect("one there already");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    // A project, and its one machine named after the directory, as a name
    // and a host name both take it.
    assert!(at.join("atomos.project.yaml").is_file(), "{said}");
    assert!(at.join("office-gw.atomos.yaml").is_file(), "{said}");
    let mode = |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&at.join("atomos.project.vault")), 0o600);
    assert_eq!(mode(&at.join("atomos.project.keys")), 0o700);
    // The machine's Secure Boot db key, the builder's alone, and its
    // certificate (Q-405): what every build signs with.
    let machine_keys = at.join("atomos.project.keys/office-gw");
    assert_eq!(mode(&machine_keys), 0o700);
    assert_eq!(mode(&machine_keys.join("secure-boot-db.key")), 0o600);
    assert_eq!(mode(&machine_keys.join("secure-boot-db.crt")), 0o644);
    assert!(said.contains("db key and certificate made in"), "{said}");
    // And its own PCR policy key (decision 0065): what its images sign the
    // policy with, made here so that no build makes one unasked.
    assert_eq!(mode(&machine_keys.join("pcr-policy.key")), 0o600);
    assert!(said.contains("pcr-policy.key made in"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("there"),
        "target/\n# The private halves of the keys atomos makes.\n/atomos.project.keys/\n",
        "the keys, and not the vault, which is committed"
    );
    // What it wrote is a project, taken from the directory as it is.
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && said.contains("office-gw.atomos.yaml"), "{said}");
    // A second init where there is one is refused.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    // Each named, in the order of their names, whatever order the file
    // system lists them in.
    assert!(
        !ok && said.contains(
            "holds a configuration already -- atomos.project.vault, atomos.project.yaml, \
             office-gw.atomos.yaml --"
        ),
        "{said}"
    );
}

#[test]
fn a_vault_there_already_is_refused_and_kept_as_it_is() {
    // init takes back out what it made where it cannot finish; a vault of
    // before is never what it made, so it does not start beside one.
    let (_parent, at) = named_directory("lab");
    let vault = at.join("atomos.project.vault");
    std::fs::write(&vault, "a vault of before").expect("written");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("holds a configuration already")
            && said.contains("atomos.project.vault"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&vault).expect("still there"),
        "a vault of before"
    );
    assert!(
        !at.join("atomos.project.yaml").exists(),
        "nothing made: {said}"
    );
}

#[test]
fn a_weak_passphrase_leaves_nothing_behind_to_start_again_from() {
    let (_parent, at) = named_directory("lab");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &["lab", "lab"],
    );
    assert!(!ok && said.contains("too weak"), "{said}");
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing left: {said}"
    );
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
}

/// Verifies: REQ-VAULT-287. Technique: scenario. Oracle: specification.
/// A founding cut short after the vault is written -- the recovery key's
/// file cannot be written in a directory that is read-only -- takes back everything init made, the vault
/// and its lock's directory among them, so that init runs again from
/// nothing.
#[test]
fn a_founding_cut_short_after_its_vault_leaves_nothing_behind() {
    let (parent, at) = named_directory("lab");
    let unwritable = parent.path().join("unwritable");
    std::fs::create_dir(&unwritable).expect("a directory");
    std::fs::set_permissions(&unwritable, std::fs::Permissions::from_mode(0o500))
        .expect("read-only");
    let nowhere = unwritable.join("recovery.key");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
            "--recovery-key-file",
            nowhere.to_str().expect("a path in UTF-8"),
        ],
        &[PHRASE, PHRASE],
    );
    std::fs::set_permissions(&unwritable, std::fs::Permissions::from_mode(0o700))
        .expect("writable again");
    assert!(!ok && said.contains("recovery.key"), "{said}");
    let left: Vec<_> = std::fs::read_dir(&at)
        .expect("readable")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    // Only the person's key, made where they had none: theirs, not the
    // project's, kept where this test keeps it.
    assert_eq!(left, [".administrator"], "{said}");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
}

#[test]
fn what_is_there_already_is_kept_and_said_and_a_directory_that_is_not_there_is_refused() {
    let (_parent, at) = named_directory("kept");
    // The keys directory made by hand, and a .gitignore that says it.
    std::fs::create_dir(at.join("atomos.project.keys")).expect("made");
    std::fs::set_permissions(
        at.join("atomos.project.keys"),
        std::fs::Permissions::from_mode(0o700),
    )
    .expect("the operator's alone");
    let gitignore = "/atomos.project.keys/\n";
    std::fs::write(at.join(".gitignore"), gitignore).expect("written");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    assert!(said.contains("said it already"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("there"),
        gitignore,
        "nothing said twice"
    );
    // Named, and not there.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--proprietary=true",
            "--people=4",
            "--mail",
            "ada@example.org",
            "missing",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(!ok && said.contains("reading missing"), "{said}");
}

#[test]
fn the_project_s_consent_is_asked_and_never_given_for_anybody() {
    // Q-521: under `--yes` nobody is there to ask, and nothing answers for
    // the person -- refused before anything is written.
    let (_parent, at) = named_directory("consent");
    let (ok, said) = run(
        &at,
        &["--yes", "init", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("say --proprietary true or --proprietary false"),
        "{said}"
    );
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing made: {said}"
    );
    // Asked, a line that is neither answer -- a passphrase meant for the
    // next question -- is refused without saying it.
    let (ok, said) = run(
        &at,
        &["init", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("was answered with none of true, false"),
        "{said}"
    );
    assert!(!said.contains(PHRASE), "the answer is not said: {said}");
    assert!(
        std::fs::read_dir(&at).expect("readable").next().is_none(),
        "nothing made: {said}"
    );
    // Asked and answered `false`: written so, and the installation the
    // project's one machine is raises what it goes without, which the
    // project acknowledges before it builds.
    let (ok, said) = run(
        &at,
        &["init", "--mail", "ada@example.org", "--people", "4"],
        &["false", PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    assert!(project.contains("\nproprietary: false\n"), "{project}");
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(!ok && said.contains("proprietary-left-out"), "{said}");
}
