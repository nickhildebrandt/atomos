// SPDX-License-Identifier: Apache-2.0

//! One administrator without a plane (the owner, D-20261225-0852 and
//! D-20261229-2152-16), from the outside: `atomos admin add` by the
//! administrator refuses a second person before anything is asked or
//! written, and admits them where the project writes its plane; where the
//! administrator is gone, the recovery key admits a successor
//! (D-20261229-2152-17), and `atomos validate` refuses the project until
//! the successor has removed the one gone. The register's side of the same
//! count is `register.rs`'s.

use std::path::{Path, PathBuf};

use crate::common::{PHRASE, Workspace, opened, run, run_as, says_whole};

/// The sentence of the one count, as both of its callers say it.
const ONE: &str = "has no Management Plane, and a project without one has one administrator \
                   (D-20261229-2152-16)";

/// A project `atomos init` founds in a directory of this test's own,
/// `name`, with ada its one administrator and no plane, and the words of
/// its recovery key as it printed them.
fn founded_alone(name: &str) -> (Workspace, String) {
    let at = Workspace::new(name);
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    (at, crate::printed_words(&said))
}

/// `name`, asking in `at` with a key of their own: the key's file, and its
/// fingerprint, which an admission vouches for.
fn asking(at: &Path, name: &str) -> (PathBuf, String) {
    let key = at.join(format!("{name}/id_atomos"));
    crate::common::asks(at, &key, name, PHRASE);
    let fingerprint = opened(&key).public().expect("public").fingerprint();
    (key, fingerprint)
}

/// Verifies: REQ-IDENTITY-324. Technique: scenario. Oracle: specification.
///
/// The administrator's grant of a second person, of `full` or of a single
/// right, is refused with the count's sentence -- the decision, the one
/// administrator, the second, and the way to several -- before her
/// passphrase is asked and with every file as it was; once the project
/// writes its plane, the same grant is taken, and the project validates.
#[test]
fn the_administrator_s_grant_of_a_second_person_is_refused_without_a_plane_and_taken_with_one() {
    let (at, _) = founded_alone("one-administrator");
    let (bert, fingerprint) = asking(&at, "bert");
    let before = crate::common::every_file(&at);
    for right in ["--right=full", "--right=lock"] {
        let (ok, said) = run(
            &at,
            &["admin", "add", "bert", right, "--fingerprint", &fingerprint],
            &[],
        );
        assert!(
            !ok && says_whole(&said, ONE)
                && says_whole(&said, "ada, where bert would be a second")
                && says_whole(&said, "whose atomos Identity admits them")
                && says_whole(
                    &said,
                    "nothing was changed -- name one administrator, or set up a plane"
                ),
            "{right}: {said}"
        );
        assert!(
            crate::common::every_file(&at) == before,
            "{right}: a file changed"
        );
    }
    crate::common::founding::plane_on_its_machine(&at);
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Administrator admitted"), "{said}");
    let (ok, said) = run_as(&at, &bert, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

/// Verifies: REQ-IDENTITY-329. Technique: scenario. Oracle: specification.
///
/// Ada's key is lost, and the project without a plane is not lost with it
/// (D-20261229-2152-17): the recovery key admits bert beside her entry,
/// whatever their number; `atomos validate` refuses the project at bert's
/// admission until one of the two is removed; bert, who holds `full`,
/// removes ada -- the recovery key replaced, as she vouched for it -- and
/// the project validates again, the use of the recovery key said.
#[test]
fn the_recovery_key_admits_a_successor_and_the_project_validates_once_the_one_gone_is_removed() {
    let (at, words) = founded_alone("one-successor");
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
    std::fs::remove_file(crate::common::administrator_key(&at)).expect("lost");
    let (bert, _) = asking(&at, "bert");
    let (ok, said) = crate::recovered(&at, (&bert, "bert"), "--right=full", &words);
    assert!(
        ok && said.contains("Administrator admitted by the recovery key"),
        "{said}"
    );
    let (ok, said) = run_as(&at, &bert, &["--yes", "validate"], &[]);
    assert!(
        !ok && says_whole(&said, "admits bert beside ada, and writes no `plane`")
            && says_whole(&said, ONE)
            && says_whole(&said, "name one administrator, or set up a plane"),
        "{said}"
    );
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run_as(
        &at,
        &bert,
        &[
            "admin",
            "remove",
            "ada",
            "--rotate-recovery",
            "--recovery-key-output",
            &paper,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Administrator removed"), "{said}");
    let (ok, said) = run_as(&at, &bert, &["--yes", "validate"], &[]);
    assert!(ok && said.contains("warning[recovery-key-used]"), "{said}");
}
