// SPDX-License-Identifier: Apache-2.0

//! `atomos admin add <name> --key` from the outside: the public key a
//! person sent is vouched for by the fingerprint they read to the owner,
//! or on the terminal, before anything is signed, sealed or written
//! (REQ-IDENTITY-336) -- a key swapped on its way refused, showing both
//! fingerprints, and every file of the project, its vault and the
//! owner's key among them, as it was, byte for byte.

use std::path::Path;

use atomos_vault::administrator::{PrivateKey, PublicKey};

use crate::common::founding::plane_on_its_machine;
use crate::common::{Workspace, answered_at_a_terminal, every_file};
use crate::{PHRASE, admitted_in, founded, opens, printed_words, project_with, run, stored};

/// The question a key said by name and fingerprint is vouched for with on
/// the terminal.
const COMPARED: &str = "Is each fingerprint the one its holder has?";

/// A project in a directory of this test's own whose first administrator
/// is ada, with `isp` in its vault: a project with a plane, whose
/// administrators are as many as its owners admit (Q-511).
fn given_key_project(name: &str) -> Workspace {
    let at = project_with(&format!("given-key-{name}"), "");
    founded(&at);
    at
}

/// A key of its own, and its public half: the one a person has, or the
/// one put in its place.
fn someone_s_key() -> (PrivateKey, PublicKey) {
    let key = PrivateKey::generate().expect("a key");
    let public = key.public().expect("its public half");
    (key, public)
}

/// `atomos admin add bert --right=full` in `at`, by ada, with the key
/// `key` and `more` after it, her passphrase on standard input -- no
/// terminal.
fn bert_added(at: &Path, key: &PublicKey, more: &[&str]) -> (bool, String) {
    let key = key.to_string();
    let mut arguments = vec![
        "admin",
        "add",
        "bert",
        "--right=full",
        "--mail=bert@example.org",
        "--key",
        &key,
    ];
    arguments.extend_from_slice(more);
    run(at, &arguments, &[PHRASE])
}

/// Verifies: REQ-IDENTITY-336. Technique: partition. Oracle:
/// specification. Escape: ESC-63.
/// bert reads his fingerprint to ada; the key that reaches her is
/// mallory's. Held to bert's fingerprint, it is refused, the refusal
/// showing mallory's and bert's; bert's own key given with his and another
/// fingerprint is refused too, naming the other. After each the project's
/// file, its vault and ada's key are as they were, byte for byte.
#[test]
fn a_key_swapped_on_its_way_is_refused_by_the_fingerprint_its_holder_read() {
    let at = given_key_project("swapped");
    let (_, bert) = someone_s_key();
    let (_, mallory) = someone_s_key();
    let (bert_s, mallory_s) = (bert.fingerprint(), mallory.fingerprint());
    let before = every_file(&at);

    let (ok, said) = bert_added(&at, &mallory, &["--fingerprint", &bert_s]);
    assert!(
        !ok && said.contains(&mallory_s)
            && said.contains(&bert_s)
            && said.contains("nothing was changed"),
        "{said}"
    );
    assert!(every_file(&at) == before, "nothing written");

    let (ok, said) = bert_added(
        &at,
        &bert,
        &["--fingerprint", &bert_s, "--fingerprint", &mallory_s],
    );
    assert!(
        !ok && said.contains(&format!("{mallory_s} was given, and is nobody's")),
        "{said}"
    );
    assert!(every_file(&at) == before, "nothing written");
}

/// A project of one machine, `gw`, without a plane, which keeps its
/// admission register beside its file (decision 0379 item 15).
const WITHOUT_A_PLANE: &str = "name: office\nsites:\n  - name: berlin\n    \
                               timezone: Europe/Berlin\nmachines:\n  - name: gw\n    \
                               instances: one\n";

/// Verifies: REQ-IDENTITY-336. Technique: partition. Oracle:
/// specification. Escape: ESC-63.
/// In a project without a plane, whose admission register `gw`'s
/// admission founded beside its file, a key swapped on its way is refused
/// by the fingerprint its holder read, showing both, before the grant is
/// judged or logged: the register, the project's file, its vault and
/// ada's key are as they were, byte for byte. The grant is the recovery
/// key's, as a second person there is (D-20261229-2152-16, -17).
#[test]
fn a_key_swapped_on_its_way_is_refused_and_the_register_kept_as_it_was() {
    let at = Workspace::new("admin-given-key-register");
    std::fs::write(at.join("atomos.project.yaml"), WITHOUT_A_PLANE).expect("a project");
    std::fs::write(at.join("gw.atomos.yaml"), "# gw, with nothing to build\n").expect("gw");
    atomos_config::recommended::write(&at).expect("its choices written");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = stored(&at, &["vault", "set", "isp"], (PHRASE, "hunter2"));
    assert!(ok, "{said}");
    std::fs::write(at.join("gw.ek.pub"), "the public area of gw's EK").expect("its identity");
    let (ok, said) = run(
        &at,
        &["device", "admit", "gw", "--identity", "gw.ek.pub"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let register = at.join("atomos.project.register");
    assert!(register.is_dir(), "a register founded");
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (_, bert) = someone_s_key();
    let (_, mallory) = someone_s_key();
    let (bert_s, mallory_s) = (bert.fingerprint(), mallory.fingerprint());
    let before = every_file(&at);
    assert!(
        before
            .iter()
            .any(|(path, _, _)| path.starts_with(&register)),
        "the register among the files held"
    );

    let (ok, said) = bert_added(
        &at,
        &mallory,
        &[
            "--recovery",
            "--recovery-key-file",
            &paper,
            "--fingerprint",
            &bert_s,
        ],
    );
    assert!(
        !ok && said.contains(&mallory_s)
            && said.contains(&bert_s)
            && said.contains("nothing was changed"),
        "{said}"
    );
    assert!(every_file(&at) == before, "nothing written");
}

/// Verifies: REQ-IDENTITY-336. Technique: partition. Oracle:
/// specification. Escape: ESC-63.
/// The recovery key admits by the same way: a key given with `--recovery`
/// and swapped on its way is refused by the fingerprint its holder read,
/// showing both, before the recovery key is read, and every file is as it
/// was, byte for byte.
#[test]
fn a_key_swapped_on_its_way_is_refused_where_the_recovery_key_admits() {
    let at = Workspace::new("admin-given-key-recovery");
    let (ok, said) = run(
        &at,
        &[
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
    let words = printed_words(&said);
    plane_on_its_machine(&at);
    let (_, bert) = someone_s_key();
    let (_, mallory) = someone_s_key();
    let (bert_s, mallory_s) = (bert.fingerprint(), mallory.fingerprint());
    let key = mallory.to_string();
    let before = every_file(&at);
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--recovery",
            "--mail=bert@example.org",
            "--key",
            &key,
            "--fingerprint",
            &bert_s,
        ],
        &[&words],
    );
    assert!(
        !ok && said.contains(&mallory_s)
            && said.contains(&bert_s)
            && said.contains("nothing was changed"),
        "{said}"
    );
    assert!(every_file(&at) == before, "nothing written");
}

/// Verifies: REQ-IDENTITY-336. Technique: partition. Oracle:
/// specification. Escape: ESC-63.
/// A key given with no fingerprint where nobody is asked -- no terminal,
/// or `--yes` -- is refused, the refusal saying the key's fingerprint and
/// naming `--fingerprint`; never admitted in silence. Every file is as it
/// was, byte for byte.
#[test]
fn a_key_given_without_its_fingerprint_where_nobody_is_asked_is_refused() {
    let at = given_key_project("unattended");
    let (_, mallory) = someone_s_key();
    let mallory_s = mallory.fingerprint();
    let before = every_file(&at);

    // No terminal: the passphrase from the file its flag names, nothing
    // typed (CLI-026).
    let (_held, passphrase) = super::common::passphrase_file(PHRASE);
    let key = mallory.to_string();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            &key,
            "--passphrase-file",
            &passphrase.display().to_string(),
        ],
        &[],
    );
    assert!(
        !ok && said.contains(&mallory_s) && said.contains("--fingerprint"),
        "{said}"
    );
    assert!(every_file(&at) == before, "nothing written");

    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "admin",
            "add",
            "bert",
            "--right=full",
            "--mail=bert@example.org",
            "--key",
            &key,
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains(&mallory_s) && said.contains("--fingerprint"),
        "{said}"
    );
    assert!(every_file(&at) == before, "nothing written");
}

/// Verifies: REQ-IDENTITY-336. Technique: partition. Oracle:
/// specification. Escape: ESC-63.
/// bert's own key with the fingerprint he read is admitted, nobody asked:
/// the file lists him with that key, and the vault is encrypted to it.
#[test]
fn a_key_given_with_its_own_fingerprint_is_admitted_and_the_vault_sealed_to_it() {
    let at = given_key_project("vouched");
    let (bert_s_own, bert) = someone_s_key();
    let bert_s = bert.fingerprint();
    assert!(!opens(&at, &bert_s_own), "not bert's before");
    let (ok, said) = bert_added(&at, &bert, &["--fingerprint", &bert_s]);
    assert!(ok && said.contains("Administrator admitted"), "{said}");
    let admitted: Vec<(String, String)> = admitted_in(&at)
        .into_iter()
        .map(|each| (each.name, each.key.fingerprint()))
        .collect();
    assert!(
        admitted.contains(&("bert".to_owned(), bert_s)),
        "{admitted:?}"
    );
    assert!(opens(&at, &bert_s_own), "the vault encrypted to bert's key");
}

/// Verifies: REQ-IDENTITY-336. Technique: scenario. Oracle:
/// specification. Escape: ESC-63.
/// No fingerprint given, and ada at a terminal: the command shows the
/// key's fingerprint and asks her to compare it. Answered `no`, it refuses
/// and every file is as it was; answered `yes`, her passphrase then
/// asked, it admits the key.
#[test]
fn a_key_given_without_its_fingerprint_is_shown_and_asked_for_at_a_terminal() {
    let at = given_key_project("asked");
    let key = crate::common::administrator_key(&at);
    let (bert_s_own, bert) = someone_s_key();
    let given = bert.to_string();
    let arguments = [
        "admin",
        "add",
        "bert",
        "--right=full",
        "--mail=bert@example.org",
        "--key",
        &given,
    ];
    let before = every_file(&at);

    let ran = answered_at_a_terminal(&at, &key, &arguments, &[(COMPARED, "no")]);
    assert!(
        ran.ended
            && !ran.ok
            && ran.shown.contains(&format!(
                "bert will be listed and admitted with bert ({}). {COMPARED}",
                bert.fingerprint()
            ))
            && ran.shown.contains("not confirmed, and nothing was changed"),
        "{}\n{}",
        ran.said,
        ran.shown
    );
    assert!(every_file(&at) == before, "nothing written");

    let ran = answered_at_a_terminal(
        &at,
        &key,
        &arguments,
        &[
            (COMPARED, "yes"),
            ("the passphrase of your administrator key", PHRASE),
        ],
    );
    assert!(ran.ended && ran.ok, "{}\n{}", ran.said, ran.shown);
    assert!(
        admitted_in(&at)
            .iter()
            .any(|each| each.name == "bert" && each.key.fingerprint() == bert.fingerprint()),
        "bert admitted with the key given"
    );
    assert!(opens(&at, &bert_s_own), "the vault encrypted to bert's key");
}
