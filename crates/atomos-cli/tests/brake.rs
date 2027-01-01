// SPDX-License-Identifier: Apache-2.0

//! `atomos approve` and `atomos brake show` from the outside (decision
//! 0097): an approval names every act it covers, as the machine counts it
//! against the version before, and is shown before it is signed; a release
//! that takes a machine from one administrator to two -- of a project that
//! writes its plane, as one without has one -- is approved only with the
//! recovery key; one of several -- a project with a plane, as
//! one without has one administrator (D-20261229-2152-16) -- approves by
//! four eyes, the same key never twice; a release held back is published
//! once its approval is complete; what the project recorded is shown, its
//! alerts first in every run; and acts past a limit are confirmed by one
//! owner with a reason (`atomos admin confirm --statement`).

#[expect(
    dead_code,
    reason = "a build's keys, a program's stand-in and the manual's reader: this target signs \
              approvals and builds nothing"
)]
mod common;

use std::path::Path;

use atomos_brake::class::Class;
use atomos_syscall_process::replacement::{self, Existing, Name};
use atomos_update::manifest::{Declared, Held, Manifest};
use atomos_vault::administrator::{Administrator, PrivateKey, PublicKey};

use common::{PHRASE, Workspace, opened, run, run_as, says_whole};

/// A project made by `atomos init` in a directory of this test's own,
/// administered by `ada`, whose key is the test's, with its recovery key in
/// `recovery.txt` beside it -- written there and read back from it, as a
/// script makes one: the directory, and the project's name -- its
/// machine's too.
fn project_of_ada(name: &str) -> (Workspace, String) {
    let at = Workspace::new(&format!("brake-{name}"));
    let recovery = at.join("recovery.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--administrator",
            "ada",
            "--mail",
            "ada@example.org",
            "--recovery-key-output",
            &recovery,
            "--recovery-key-file",
            &recovery,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let name = project
        .lines()
        .find_map(|line| line.strip_prefix("name: "))
        .expect("a name")
        .to_owned();
    (at, name)
}

/// The project in `at` given a second machine, `second`, beside the one
/// `atomos init` made.
fn with_second(at: &Path) {
    let file = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&file).expect("the project");
    assert_eq!(
        project.matches("    instances: one\n").count(),
        1,
        "{project}"
    );
    std::fs::write(
        &file,
        project.replace(
            "    instances: one\n",
            "    instances: one\n  - name: second\n    instances: one\n",
        ),
    )
    .expect("written");
}

/// `name`, an administrator of `key`: the key made today and good for a
/// year, the most a key is (Q-389), so that it signs on the day the test
/// runs and reads in the lists of the image and of a manifest.
fn administrator(name: &str, key: PublicKey) -> Administrator {
    let created = atomos_vault::administrator::Day::today();
    Administrator {
        name: name.to_owned(),
        key,
        created,
        expires: created.years_later(1),
    }
}

/// The recovery key of the project in `at`, from the file `atomos init`
/// wrote its words to, verified against the key the project lists: its
/// public half, as the image declares it.
fn recovery_of(at: &Path) -> PublicKey {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let listed = atomos_config::schema::recovery::read(
        "atomos.project.yaml",
        read.recovery.as_ref().expect("a recovery key"),
    )
    .expect("it reads")
    .key;
    atomos_vault::administrator::RecoveryKey::read(
        &std::fs::read_to_string(at.join("recovery.txt")).expect("the recovery key"),
        &read.recovery.as_ref().expect("a recovery key").scope.value,
        &listed,
    )
    .expect("it reads")
    .key
    .public()
    .expect("public")
}

/// `anna` admitted to the project in `at` by `ada`, her key in `at`: the
/// key's file. The project writes its plane first, as one without has one
/// administrator (D-20261229-2152-16).
fn anna_admitted(at: &Path) -> std::path::PathBuf {
    common::founding::plane_on_its_machine(at);
    let anna = at.join("anna/id_atomos");
    let (ok, said) = run_as(
        at,
        &anna,
        &["admin", "init", "anna", "--mail", "anna@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    let (ok, said) = run(
        at,
        // An owner: a machine takes approvals from owners alone (decision
        // 0096).
        &[
            "admin",
            "add",
            "anna",
            "--fingerprint",
            &fingerprint,
            "--right",
            "full",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    anna
}

/// A manifest of `version` of the machine of the project `name`, declaring
/// `administrators`, signed with `key` and written as `file` into the
/// versions kept of the machine in the keys directories under `to`, as
/// `atomos publish` keeps what it pushes. Its SHA-256, the statement a
/// machine names it by.
fn published(
    (to, name): (&Path, &str),
    (file, version): (&str, &str),
    declared: Declared,
    key: &PrivateKey,
) -> [u8; 32] {
    published_for((to, name, name), (file, version), declared, key)
}

/// [`published`], of the machine `machine` of the project `name`.
fn published_for(
    (to, name, machine): (&Path, &str, &str),
    (file, version): (&str, &str),
    declared: Declared,
    key: &PrivateKey,
) -> [u8; 32] {
    let held = Held {
        bytes: 1,
        sha256: [1; 32],
    };
    let manifest = Manifest {
        project: name.to_owned(),
        machine: machine.to_owned(),
        version: version.to_owned(),
        requires: None,
        follows: None,
        root_hash: [2; 32],
        system: held,
        verity: held,
        uki: held,
        requirements: atomos_hardware::requirements::Requirements::default(),
        expires: "2099-01-15".parse().expect("a day"),
        declared,
        deadline: None,
    };
    let directory = to.join(machine).join("published");
    std::fs::create_dir_all(&directory).expect("made");
    let signed = manifest.signed(key).expect("signed");
    std::fs::write(directory.join(file), &signed).expect("written");
    atomos_cryptography::digest::content(signed.as_bytes())
}

/// The approval written beside the manifest whose SHA-256 is `statement`
/// in `directory`, as the machine asks for it.
fn approval_beside(directory: &Path, statement: [u8; 32]) -> atomos_brake::approval::Signed {
    let named = directory.join(format!(
        "approval.{}",
        atomos_hexadecimal::encode(statement)
    ));
    atomos_brake::approval::read(&std::fs::read(&named).expect("an approval")).expect("read")
}

/// A project of ada, with its recovery key, and under its `published` a
/// release by ada that adds bert, the version before kept beside it: the
/// directory, the project's name and the release's statement. The
/// manifests are made by hand, as a machine reads them, and not by atomos:
/// the project's file has no plane, and atomos builds no release of two
/// administrators of a project without one (D-20261229-2152-16) -- only one
/// that writes its plane steps from one to two, which the machine's brake
/// judges alike.
fn bert_released() -> (Workspace, String, [u8; 32]) {
    let (at, name) = project_of_ada("recovery");
    let ada = opened(&common::administrator_key(&at));
    let to = at.join("atomos.project.keys");
    let ada_alone = vec![administrator("ada", ada.public().expect("public"))];
    let declared = |administrators: Vec<Administrator>| Declared {
        recovery: Some(recovery_of(&at)),
        ..Declared::administrators(administrators)
    };
    published(
        (&to, &name),
        ("manifest.before", "20261216t0000z"),
        declared(ada_alone.clone()),
        &ada,
    );
    let mut with_bert = ada_alone.clone();
    with_bert.push(administrator(
        "bert",
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    ));
    let statement = published(
        (&to, &name),
        ("manifest", "20261216t0100z"),
        declared(with_bert),
        &ada,
    );
    (at, name, statement)
}

/// Verifies: CLI-026 -- the key that signs an approval can be had before
/// any act is shown: an administrator's passphrase nobody is there to
/// type, or the recovery key's file not there, refused first. Technique:
/// one case for each key that signs, a script's run. Oracle: the refusal's
/// words, and no act said.
#[test]
fn an_approval_whose_signing_key_cannot_be_had_is_refused_before_any_act_is_shown() {
    let (at, _, statement) = bert_released();
    let statement_hex = atomos_hexadecimal::encode(statement);
    for (arguments, refused) in [
        (
            &["--yes", "approve", &statement_hex][..],
            "--yes says nobody is there to type it: name its file with --passphrase-file",
        ),
        (
            &[
                "--yes",
                "approve",
                &statement_hex,
                "--recovery",
                "--recovery-key-file",
                "not-there.txt",
            ],
            "reading the recovery key's 27 words, as they stand on the paper from not-there.txt",
        ),
    ] {
        let (ok, said) = run(&at, arguments, &[]);
        assert!(!ok && said.contains(refused), "{arguments:?}: {said}");
        assert!(
            !says_whole(&said, "administrator grants"),
            "{arguments:?}: {said}"
        );
    }
}

#[test]
fn a_second_administrator_is_admitted_to_a_project_of_one_with_the_recovery_key() {
    let (at, name, statement) = bert_released();
    let to = at.join("atomos.project.keys");
    let statement_hex = atomos_hexadecimal::encode(statement);
    // Ada alone: every act shown, the approval signed -- and short of the
    // recovery key, which going from one administrator to two needs.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "approve",
            &statement_hex,
            "--because",
            "bert joins the team",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(says_whole(&said, "1 administrator grant: bert"), "{said}");
    assert!(says_whole(&said, "1 publication: 20261216t0100z"), "{said}");
    assert!(
        says_whole(&said, "Approval awaiting another signature")
            && says_whole(&said, "the recovery key's signature"),
        "{said}"
    );
    let directory = to.join(&name).join("published");
    let first = approval_beside(&directory, statement);
    assert_eq!(first.signatures.len(), 1);
    assert_eq!(first.approval.because, "bert joins the team");
    let acts: Vec<(Class, u64, Vec<String>)> = first.approval.statements[0]
        .acts
        .iter()
        .map(|act| (act.class, act.weight, act.objects.clone()))
        .collect();
    assert_eq!(
        acts,
        [
            (Class::Publications, 1, vec!["20261216t0100z".to_owned()]),
            (Class::AdministratorGrants, 1, vec!["bert".to_owned()]),
        ]
    );
    // The same key again: refused, nothing signed twice.
    let (ok, said) = run(&at, &["--yes", "approve", &statement_hex], &[PHRASE]);
    assert!(
        !ok && said.contains("signed with this key already"),
        "{said}"
    );
    // Another reason than the one signed: refused.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "approve",
            &statement_hex,
            "--because",
            "another reason",
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("leave out --because"), "{said}");
    // The recovery key, read from its file -- its paper copied with the
    // 14th word wrong, which is corrected and said: complete, and
    // recorded.
    let file = at.join("recovery.txt");
    let written = std::fs::read_to_string(&file).expect("the recovery key");
    let mut words: Vec<&str> = written
        .split_whitespace()
        .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
        .collect();
    let right = words[13].to_owned();
    words[13] = if words[13] == "zoo" { "zone" } else { "zoo" };
    std::fs::write(&file, words.join(" ")).expect("miscopied");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "approve",
            &statement_hex,
            "--recovery",
            "--recovery-key-file",
            "recovery.txt",
        ],
        &[],
    );
    assert!(ok, "{said}");
    // Down a pipe, the word corrected is no word of it: its place alone
    // (CLI-044); a terminal shows it (`admin.rs`'s recovery test).
    assert!(
        said.contains("Recovery key read") && says_whole(&said, "word 14 is miscopied"),
        "{said}"
    );
    assert!(!said.contains(&format!("'{right}'")), "{said}");
    assert!(!said.contains("is probably"), "{said}");
    assert!(says_whole(&said, "Approved"), "{said}");
    assert_eq!(approval_beside(&directory, statement).signatures.len(), 2);
    let (ok, shown) = run(&at, &["brake", "show"], &[]);
    assert!(ok, "{shown}");
    assert!(
        shown.contains(&format!("Released: {statement_hex} administrator grants by ada, 1 (bert), by ada and the recovery key")),
        "{shown}"
    );
    assert!(shown.contains(", an approval beside it"), "{shown}");
}

/// Verifies: REQ-CONFIG-724, REQ-BUILD-696. Technique: partition over the
/// commands that read the project's file and no machine of it -- an
/// approval, the brake's record shown -- and over whether the brake keeps
/// a record, whose alerts every command says first and which read the
/// project's file for its limits once more. Oracle: R139-7's rule -- none
/// of them builds an image, so the project's command ran in none of them,
/// its alerts' reading among them; each went through all the same.
#[test]
fn an_approval_and_the_brake_s_record_shown_run_no_variable_s_command() {
    let (at, _, statement) = bert_released();
    common::counting_variable(&at, "stamp");
    let ran_none = |what: &str, (ok, said): (bool, String)| {
        assert!(ok, "{said}");
        assert_eq!(common::runs_of(&at, "stamp"), 0, "{what}: {said}");
    };
    let approval = [
        "--yes",
        "approve",
        &atomos_hexadecimal::encode(statement),
        "--because",
        "bert joins the team",
    ];
    ran_none("brake show", run(&at, &["brake", "show"], &[]));
    ran_none("approve", run(&at, &approval, &[PHRASE]));
    let records = at.join("atomos.project.brake");
    std::fs::create_dir_all(&records).expect("the records");
    std::fs::write(records.join("elsewhere.record"), "changed by hand\n").expect("written");
    ran_none("brake show, a record", run(&at, &["brake", "show"], &[]));
}

#[test]
fn several_administrators_approve_by_four_eyes_and_a_plan_is_published_once_complete() {
    let (at, name) = project_of_ada("four-eyes");
    let anna_key = anna_admitted(&at);
    let ada = opened(&common::administrator_key(&at));
    let anna = opened(&anna_key);
    let to = at.join("atomos.project.keys");
    let both = vec![
        administrator("ada", ada.public().expect("public")),
        administrator("anna", anna.public().expect("public")),
    ];
    published(
        (&to, &name),
        ("manifest", "20261216t0000z"),
        Declared::administrators(both.clone()),
        &ada,
    );
    // A release held back that removes anna: four eyes, as several are
    // there; recorded nowhere until approved.
    let statement = published(
        (&to, &name),
        ("manifest.planned", "20261216t0100z"),
        Declared::administrators(both[..1].to_vec()),
        &ada,
    );
    let approve = |key: &Path, extra: &[&str]| {
        let mut arguments = vec!["--yes", "approve", "--machine", &name];
        arguments.extend_from_slice(extra);
        run_as(&at, key, &arguments, &[PHRASE])
    };
    let (ok, said) = approve(
        &common::administrator_key(&at),
        &["--because", "anna leaves the team"],
    );
    assert!(ok, "{said}");
    assert!(says_whole(&said, "1 administrator removal: anna"), "{said}");
    assert!(
        says_whole(&said, "held back until complete") && says_whole(&said, "2 signatures"),
        "{said}"
    );
    let directory = to.join(&name).join("published");
    assert!(
        directory.join("manifest.planned").is_file(),
        "held back still"
    );
    // The second administrator: shown what the first signed, co-signing
    // completes it, and the release is put in place.
    let (ok, said) = approve(&anna_key, &[]);
    assert!(ok, "{said}");
    assert!(says_whole(&said, "held back and now published"), "{said}");
    assert!(!directory.join("manifest.planned").exists());
    assert_eq!(
        atomos_cryptography::digest::content(
            &std::fs::read(directory.join("manifest")).expect("published")
        ),
        statement
    );
    assert_eq!(approval_beside(&directory, statement).signatures.len(), 2);
    let (ok, shown) = run(&at, &["brake", "show"], &[]);
    assert!(ok && shown.contains("Planned: "), "{shown}");
}

/// A project of ada, and under its `published` a release by ada that adds
/// three administrators, the version before kept beside it: the directory,
/// the project's name and the release's statement.
fn three_granted(label: &str) -> (Workspace, String, [u8; 32]) {
    let (at, name) = project_of_ada(label);
    let ada = opened(&common::administrator_key(&at));
    let to = at.join("atomos.project.keys");
    let ada_alone = vec![administrator("ada", ada.public().expect("public"))];
    let mut more = ada_alone.clone();
    for number in 0..3 {
        more.push(administrator(
            &format!("granted-{number}"),
            PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
        ));
    }
    published(
        (&to, &name),
        ("manifest.before", "20261216t0000z"),
        Declared::administrators(ada_alone),
        &ada,
    );
    let statement = published(
        (&to, &name),
        ("manifest", "20261216t0100z"),
        Declared::administrators(more),
        &ada,
    );
    (at, name, statement)
}

/// The manifest at `file`, as ada of the project in `at` signed it: held
/// to her key, then read, as atomos reads one (REQ-SIGN-215).
fn signed_by_ada(at: &Path, file: &Path) -> Manifest {
    let bytes = std::fs::read(file).expect("the manifest");
    let ada = opened(&common::administrator_key(at));
    let administrators = [administrator("ada", ada.public().expect("public"))];
    let verifier = atomos_update::verifier::Ed25519 {
        administrators: &administrators,
    };
    let apart = atomos_update::manifest::separated(&bytes).expect("held apart");
    let vouched =
        atomos_update::verifier::Verifier::authenticated(&verifier, &apart).expect("ada's");
    atomos_update::manifest::read(&vouched)
        .expect("it reads")
        .manifest()
        .clone()
}

/// The release of `name` under `at`'s `published`, of `statement`,
/// recorded in the project's record as a machine blocks it: three grants
/// to a project of one want the recovery key.
fn recorded_blocked(at: &Path, name: &str, statement: [u8; 32]) {
    recorded_as(
        at,
        (name, statement),
        &atomos_brake::ledger::Outcome::Blocked(atomos_brake::ledger::Block::Consent),
    );
}

/// The release of `name` under `at`'s `published`, of `statement`,
/// recorded in the project's record with `outcome`.
fn recorded_as(
    at: &Path,
    (name, statement): (&str, [u8; 32]),
    outcome: &atomos_brake::ledger::Outcome,
) {
    let kept = at.join("atomos.project.keys").join(name).join("published");
    let manifest = signed_by_ada(at, &kept.join("manifest"));
    let before = signed_by_ada(at, &kept.join("manifest.before"));
    let mut ledger = atomos_brake::ledger::Ledger::default();
    let acts = atomos_update::braked::acts(
        &before.declared,
        &atomos_update::braked::Publish {
            statement,
            signer: "ada",
            version: &manifest.version,
            follows: manifest.follows,
            declared: &manifest.declared,
        },
    );
    let now = atomos_brake::clock::Reading {
        wall: i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after 1970")
                .as_millis(),
        )
        .expect("in range"),
        synchronised: true,
        boot: None,
        tpm: None,
    };
    for act in &acts {
        ledger
            .append(
                now,
                atomos_brake::ledger::Record::Act(atomos_brake::ledger::Acted {
                    class: act.class,
                    actor: act.actor.clone(),
                    weight: act.weight,
                    objects: act.objects.clone(),
                    statement,
                    outcome: outcome.clone(),
                }),
            )
            .expect("appended");
    }
    let records = at.join("atomos.project.brake");
    std::fs::create_dir_all(&records).expect("made");
    std::fs::write(records.join(format!("{name}.record")), ledger.text()).expect("recorded");
}

#[test]
fn what_is_blocked_is_said_first_by_every_run() {
    let (at, name, statement) = three_granted("alerts");
    recorded_blocked(&at, &name, statement);
    // Every run says it first -- before what the command says.
    let (ok, said) = run(&at, &["validate"], &[]);
    let alert = format!("{name}: 3 administrator grants by ada blocked until approved");
    assert!(said.contains(&alert), "{ok} {said}");
    let (_, shown) = run(&at, &["brake", "show"], &[]);
    assert!(
        shown.contains(&format!("ALERT: {}", &alert[name.len() + 2..])),
        "{shown}"
    );
}

/// `atomos admin confirm --statement` and `arguments` in the project in
/// `at`, run by the person whose key is `key`, their passphrase typed:
/// whether it succeeded, and what it said.
fn confirming(at: &Path, key: &Path, arguments: &[&str]) -> (bool, String) {
    let mut asked = vec!["admin", "confirm", "--statement"];
    asked.extend_from_slice(arguments);
    run_as(at, key, &asked, &[PHRASE])
}

/// `erin` admitted to the project in `at` by `ada` with a right narrower
/// than `full`, her key in `at`: the key's file. The project writes its
/// plane first, as one without has one administrator (D-20261229-2152-16).
fn erin_of_diagnostics(at: &Path) -> std::path::PathBuf {
    common::founding::plane_on_its_machine(at);
    let erin = at.join("erin/id_atomos");
    common::asks(at, &erin, "erin", PHRASE);
    let fingerprint = opened(&erin).public().expect("public").fingerprint();
    let (ok, said) = run(
        at,
        &[
            "admin",
            "add",
            "erin",
            "--right=diagnostics",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    erin
}

/// The record at `record` written again with every confirmation's reason
/// changed to `because`, chained anew, so that it reads.
fn reason_changed(record: &Path, because: &str) {
    let read = atomos_brake::ledger::Ledger::read(&std::fs::read(record).expect("the record"))
        .expect("it reads");
    let mut changed = atomos_brake::ledger::Ledger::default();
    for entry in read.entries() {
        let mut entered = entry.record.clone();
        if let atomos_brake::ledger::Record::Confirmed(confirmed) = &mut entered {
            because.clone_into(&mut confirmed.because);
        }
        changed.append(entry.at, entered).expect("appended");
    }
    std::fs::write(record, changed.text()).expect("written");
}

/// The record at `record` written again with every confirmation made
/// `days` days earlier, chained anew: the time a confirmation names is the
/// clock of the computer that wrote it, which its owner may have set back.
fn confirmations_set_back(record: &Path, days: i64) {
    let read = atomos_brake::ledger::Ledger::read(&std::fs::read(record).expect("the record"))
        .expect("it reads");
    let mut changed = atomos_brake::ledger::Ledger::default();
    for entry in read.entries() {
        let mut at = entry.at;
        if matches!(entry.record, atomos_brake::ledger::Record::Confirmed(_)) {
            at.wall -= days * 86_400_000;
        }
        changed.append(at, entry.record.clone()).expect("appended");
    }
    std::fs::write(record, changed.text()).expect("written");
}

/// In the project in `at`, `atomos admin confirm` of the statement `named`
/// by the person whose key is `key`, refused for each fault of what is
/// written: a reason blank or of two lines, a statement that is none, and
/// one whose acts wait for no confirmation.
fn refused_as_written(at: &Path, key: &Path, named: &str) {
    let other = "ab".repeat(32);
    for (arguments, refusal) in [
        ([named, "--because", " "], "on one line"),
        ([named, "--because", "two\nlines"], "on one line"),
        (["abc", "--because", "why"], "names no statement"),
        (
            [other.as_str(), "--because", "why"],
            "waits to be confirmed",
        ),
    ] {
        let (ok, said) = confirming(at, key, &arguments);
        assert!(!ok && said.contains(refusal), "{arguments:?}: {said}");
    }
}

/// `atomos validate` in the project in `at`, run by the person whose key is
/// `key` on a computer of their own, whose state is `state`: what it said.
fn validated_on(at: &Path, key: &Path, state: &Path) -> String {
    let (_, said) = common::exited_in(
        at,
        key,
        &["validate"],
        &[],
        &[(atomos_testkit::run::STATE_HOME, Some(state))],
    );
    said
}

/// In the project in `at`, whose record of `name` holds confirmations: a
/// project file that does not read names no owners, and its confirmations
/// are taken as written -- none said void, no confirmed act's `alert`
/// said again -- and that they were held to nobody is said once.
fn an_unread_project_voids_no_confirmation(at: &Path, name: &str, alert: &str) {
    let file = at.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&file).expect("the project");
    std::fs::write(&file, format!("{written}not: [yaml\n")).expect("written");
    let (_, said) = run(at, &["validate"], &[]);
    assert!(
        said.contains(&format!(
            "{name}: the confirmations in its record are held to no owner, as the project \
             does not read"
        )) && !said.contains("closes nothing")
            && !said.contains(alert),
        "{said}"
    );
    std::fs::write(&file, written).expect("written");
}

/// Verifies: REQ-UPDATE-283. Technique: scenario. Oracle: specification.
/// Acts a machine did past a limit are said first by every run until one
/// holder of `full` -- their actor too -- confirms them with a reason
/// signed (decision 0418 item 4): a reason, a statement or a key of nobody
/// who holds `full` is refused and writes nothing, a rehearsal writes
/// nothing, and the confirmation ends the reminder, never the record,
/// which `atomos brake show` keeps with who confirmed and why -- and every
/// run, another owner's too, tells of the acts with who confirmed them and
/// why. A confirmation changed by hand closes nothing and is said, and
/// another owner confirms the acts again.
#[test]
fn acts_past_a_limit_are_said_first_until_one_owner_confirms_them() {
    let (at, name, statement) = three_granted("exceeded");
    recorded_as(
        &at,
        (&name, statement),
        &atomos_brake::ledger::Outcome::Exceeded,
    );
    let named = atomos_hexadecimal::encode(statement);
    let alert = format!(
        "{name}: 3 administrator grants by ada done past a limit of the velocity brake, in \
         {named}, open until one administrator who holds `full` confirms it"
    );
    let (_, said) = run(&at, &["validate"], &[]);
    assert!(said.contains(&alert), "{said}");
    let record = at.join(format!("atomos.project.brake/{name}.record"));
    let before = std::fs::read_to_string(&record).expect("the record");
    let ada = common::administrator_key(&at);
    refused_as_written(&at, &ada, &named);
    let arguments = [
        named.as_str(),
        "--because",
        "ada granted the three new colleagues their rights",
    ];
    let (ok, said) = confirming(&at, &erin_of_diagnostics(&at), &arguments);
    assert!(
        !ok && said.contains("one the project admits with `full`"),
        "{said}"
    );
    let (ok, said) = confirming(&at, &ada, &[&arguments[..], &["--dry-run"]].concat());
    assert!(
        ok && said.contains("Acts past a limit would be confirmed")
            && says_whole(&said, "By ada")
            && said.contains("3 administrator grants by ada"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&record).expect("the record"),
        before
    );
    // Ada, whose acts they were, confirms them herself: the reminder
    // ends, and anna, another owner, is told of the acts at her next run on
    // her own computer, with who confirmed them and why -- nobody closes
    // the alarm about their own act unseen -- once there.
    let (ok, said) = confirming(&at, &ada, &arguments);
    assert!(ok && said.contains("Acts past a limit confirmed"), "{said}");
    let anna = anna_admitted(&at);
    let told = format!(
        "note: {name}: 3 administrator grants by ada done past a limit of the velocity brake, \
         in {named}, confirmed by ada: ada granted the three new colleagues their rights"
    );
    let annas = at.join("anna/state");
    let said = validated_on(&at, &anna, &annas);
    assert!(said.contains(&told) && !said.contains(&alert), "{said}");
    let said = validated_on(&at, &anna, &annas);
    assert!(!said.contains(&told) && !said.contains(&alert), "{said}");
    // A confirmation written by a clock set back eight days is told all the
    // same, at the first run of a computer that has not said it.
    confirmations_set_back(&record, 8);
    let said = validated_on(&at, &anna, &at.join("anna/laptop"));
    assert!(said.contains(&told) && !said.contains(&alert), "{said}");
    let (ok, shown) = run(&at, &["brake", "show"], &[]);
    assert!(
        ok && shown.contains(&format!(
            "Confirmed past a limit: {named}, by ada: ada granted the three new colleagues \
             their rights"
        )),
        "{shown}"
    );
    let (ok, said) = confirming(&at, &ada, &arguments);
    assert!(!ok && said.contains("waits to be confirmed"), "{said}");
    // A reason changed and the record chained anew closes nothing, and is
    // said: the acts are said again until an owner confirms them -- anna,
    // another owner, this time.
    reason_changed(&record, "three colleagues");
    let unheld =
        format!("the confirmation of {named} by ada closes nothing: its signature does not hold");
    let (_, said) = run(&at, &["validate"], &[]);
    assert!(
        said.contains(&format!("{name}: {unheld}")) && said.contains(&alert),
        "{said}"
    );
    let (_, shown) = run(&at, &["brake", "show"], &[]);
    assert!(shown.contains(&format!("ALERT: {unheld}")), "{shown}");
    let (ok, said) = confirming(&at, &anna, &arguments);
    assert!(
        ok && said.contains("Acts past a limit confirmed") && says_whole(&said, "By anna"),
        "{said}"
    );
    let (_, said) = run(&at, &["validate"], &[]);
    assert!(
        !said.contains(&alert)
            && said.contains(&unheld)
            && said.contains(&format!("in {named}, confirmed by anna: ada granted")),
        "{said}"
    );
    an_unread_project_voids_no_confirmation(&at, &name, &alert);
    // A record changed by hand does not read, and is said.
    std::fs::write(&record, "changed by hand\n").expect("written");
    let (ok, said) = confirming(&at, &ada, &arguments);
    assert!(!ok && said.contains("does not read"), "{said}");
}

/// Verifies: REQ-SIGN-219. Technique: scenario. Oracle: specification.
/// A publication the project keeps is held to its owners by every key the
/// project's file names for them before a line of it is read: one an owner
/// signed before renewing their key is read, and shown, after.
#[test]
fn a_publication_kept_is_read_by_the_key_that_signed_it_after_a_renewal() {
    let (at, name) = project_of_ada("renewed");
    let ada = common::administrator_key(&at);
    let key = opened(&ada);
    let to = at.join("atomos.project.keys");
    let statement = published(
        (&to, &name),
        ("manifest", "20261216t0100z"),
        Declared::administrators(vec![administrator("ada", key.public().expect("public"))]),
        &key,
    );
    let line = format!(
        "{name}: 20261216t0100z published, {}",
        atomos_hexadecimal::encode(statement)
    );
    let (ok, shown) = run(&at, &["brake", "show"], &[]);
    assert!(ok && shown.contains(&line), "{shown}");
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    // The key it was signed with is now the one the file keeps under
    // `renewed`.
    assert!(ok && said.contains("Key renewed"), "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let old = key.public().expect("public").to_string();
    let old = old.split(' ').nth(1).expect("its key");
    assert!(
        project.contains(&format!("    renewed:\n      - key: ssh-ed25519 {old}")),
        "{project}"
    );
    let (ok, shown) = run(&at, &["brake", "show"], &[]);
    assert!(ok && shown.contains(&line), "{shown}");
}

#[test]
fn an_approval_names_what_it_covers_and_nothing_unnamed_is_approved() {
    let (at, name, statement) = three_granted("unnamed");
    let ada = opened(&common::administrator_key(&at));
    let to = at.join("atomos.project.keys");
    // An approval there that names fewer acts than counted now: refused,
    // nothing signed.
    let narrow = atomos_brake::approval::Approval {
        project: name.clone(),
        because: "fewer".to_owned(),
        statements: vec![atomos_brake::approval::Statement {
            digest: statement,
            actor: "ada".to_owned(),
            acts: vec![atomos_brake::approval::Named {
                class: Class::AdministratorGrants,
                weight: 1,
                objects: vec!["granted-0".to_owned()],
            }],
        }],
    }
    .signed(&ada)
    .expect("signed");
    let beside = to.join(&name).join("published").join(format!(
        "approval.{}",
        atomos_hexadecimal::encode(statement)
    ));
    std::fs::write(&beside, narrow.text()).expect("written");
    let (ok, said) = run(
        &at,
        &["--yes", "approve", &atomos_hexadecimal::encode(statement)],
        &[PHRASE],
    );
    assert!(!ok && said.contains("names other acts"), "{said}");
    std::fs::remove_file(&beside).expect("taken away");
    // What is not a statement, or none published, or nothing named.
    for (arguments, refusal) in [
        (
            vec!["approve", "abc"],
            "is no statement: the SHA-256 of a manifest, 64 hexadecimal digits",
        ),
        (vec!["approve", &"00".repeat(32)], "no publication kept is"),
        (vec!["approve"], "name what to approve"),
        (vec!["approve", "--machine", "nowhere"], "is no machine of"),
    ] {
        let (ok, said) = run(&at, &arguments, &[PHRASE]);
        assert!(!ok && said.contains(refusal), "{arguments:?}: {said}");
    }
    // No reason given for a first signature: refused. A person carries the
    // statement here, so it is read in either case: written in upper case
    // it is the same publication, and refused for the same want of a
    // reason, not as no statement.
    for written in [
        atomos_hexadecimal::encode(statement),
        atomos_hexadecimal::encode_upper(statement),
    ] {
        let (ok, said) = run(&at, &["--yes", "approve", &written], &[PHRASE]);
        assert!(!ok && said.contains("says why"), "{written}: {said}");
    }
}

/// `atomos --yes approve <arguments>` in `at` as the
/// administrator of `key` -- its passphrase handed as a script hands it,
/// where the recovery key does not sign in its place: whether it
/// succeeded, and what it said.
fn approving(at: &Path, key: &Path, arguments: &[&str]) -> (bool, String) {
    let mut all = vec!["--yes", "approve"];
    all.extend_from_slice(arguments);
    let typed: &[&str] = if arguments.contains(&"--recovery") {
        &[]
    } else {
        &[PHRASE]
    };
    run_as(at, key, &all, typed)
}

#[test]
fn an_approval_is_signed_only_as_read_and_by_a_key_of_the_project_s() {
    let (at, _, statement) = three_granted("unsigned");
    let ada = common::administrator_key(&at);
    let hex = atomos_hexadecimal::encode(statement);
    let because = ["--because", "three join the team"];
    let refused = |arguments: &[&str], why: &str| {
        let (ok, said) = approving(&at, &ada, arguments);
        assert!(!ok && said.contains(why), "{arguments:?}: {said}");
    };
    // Nobody at a terminal to read the acts, and no --yes: nothing signed
    // -- the passphrase from its file, which a person's run may name.
    let (_held, passphrase) = common::passphrase_file(PHRASE);
    let file = passphrase.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "approve",
            &hex,
            "--because",
            "r",
            "--passphrase-file",
            &file,
        ],
        &[],
    );
    assert!(
        !ok && said.contains("an approval is signed only once a person read its acts"),
        "{said}"
    );
    // A key the project does not admit, and a recovery key not its own.
    let stranger = at.join("stranger/id_atomos");
    let (ok, said) = run_as(
        &at,
        &stranger,
        &["admin", "init", "eve", "--mail", "eve@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = approving(&at, &stranger, &[&hex, because[0], because[1]]);
    assert!(
        !ok && said.contains("is no administrator's the project admits"),
        "{said}"
    );
    std::fs::write(
        at.join("other.txt"),
        common::recovery::another_projects("elsewhere"),
    )
    .expect("written");
    refused(
        &[
            &hex,
            because[0],
            because[1],
            "--recovery",
            "--recovery-key-file",
            "other.txt",
        ],
        "not the project's recovery key",
    );
}

#[test]
fn an_approval_is_refused_for_what_it_cannot_count_or_read() {
    let (at, name, statement) = three_granted("uncounted");
    with_second(&at);
    let ada = common::administrator_key(&at);
    let hex = atomos_hexadecimal::encode(statement);
    let refused = |arguments: &[&str], why: &str| {
        let (ok, said) = approving(&at, &ada, arguments);
        assert!(!ok && said.contains(why), "{arguments:?}: {said}");
    };
    // A machine of the project nothing was published to.
    refused(
        &["--machine", "second", "--because", "x"],
        "second has no publication kept in",
    );
    // --against for more than one machine; a release of another machine;
    // --against that cannot be read, or is no manifest.
    refused(
        &["--machine", &name, "--machine", "second", "--against", "x"],
        "--against names what one machine runs",
    );
    let to = at.join("atomos.project.keys");
    // A machine that is none of the project's; and one whose versions are
    // kept elsewhere, where another machine's publication lies.
    refused(&["--machine", "other"], "is no machine of");
    let other = at.join("other-keys");
    std::fs::create_dir_all(other.join("published")).expect("made");
    std::fs::copy(
        to.join(&name).join("published").join("manifest"),
        other.join("published/manifest"),
    )
    .expect("copied");
    refused(
        &["--machine", "other", "--keys", &other.display().to_string()],
        "is approved only as other of",
    );
    refused(
        &[
            "--machine",
            &name,
            "--machine",
            "other",
            "--keys",
            &other.display().to_string(),
        ],
        "--keys names where one machine's versions are kept",
    );
    refused(
        &["--machine", &name, "--against", "nowhere"],
        "reading nowhere",
    );
    std::fs::write(at.join("garbage"), "no manifest").expect("written");
    refused(
        &["--machine", &name, "--against", "garbage"],
        "garbage does not read",
    );
    // Nothing published before, to count against.
    let before = to.join(&name).join("published").join("manifest.before");
    common::moved(&before, &at.join("kept"));
    refused(&["--machine", &name], "nothing was published to");
    common::moved(&at.join("kept"), &before);
    // A project file that does not read: no machine to look in for a
    // statement.
    let project = at.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("read");
    std::fs::write(&project, "machines: [").expect("written");
    let (ok, said) = run(&at, &["approve", &hex], &[PHRASE]);
    assert!(!ok, "{said}");
    std::fs::write(&project, text).expect("written back");
    // An approval beside that cannot be read.
    let beside = to
        .join(&name)
        .join("published")
        .join(format!("approval.{hex}"));
    std::fs::create_dir(&beside).expect("a directory in its place");
    refused(&[&hex], "reading");
    std::fs::remove_dir(&beside).expect("removed");
    // A release signed by no administrator the project admits.
    let foreign = PrivateKey::generate().expect("a key");
    let elsewhere = at.join("elsewhere");
    published(
        (&elsewhere, &name),
        ("manifest", "20261216t0200z"),
        Declared::administrators(vec![administrator(
            "eve",
            foreign.public().expect("public"),
        )]),
        &foreign,
    );
    let (ok, said) = run_as(
        &at,
        &ada,
        &[
            "--yes",
            "approve",
            "--machine",
            &name,
            "--keys",
            &elsewhere.join(&name).display().to_string(),
            "--against",
            &before.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("is signed by no owner of the project"),
        "{said}"
    );
}

/// Verifies: REQ-SIGN-219. Technique: fault-injection. Oracle: specification.
/// What `--against` names is held to the project's owners before a line of it
/// is read, as the publication is: one signed by a key the project does not
/// admit is refused by the check that refused.
#[test]
fn what_against_names_is_held_to_the_owners_before_a_line_of_it_is_read() {
    let (at, name, _) = three_granted("against");
    let ada = common::administrator_key(&at);
    let foreign = PrivateKey::generate().expect("a key");
    let elsewhere = at.join("elsewhere");
    published(
        (&elsewhere, &name),
        ("manifest", "20261216t0200z"),
        Declared::administrators(vec![administrator(
            "eve",
            foreign.public().expect("public"),
        )]),
        &foreign,
    );
    let against = elsewhere.join(&name).join("published").join("manifest");
    let against = against.display().to_string();
    let (ok, said) = approving(&at, &ada, &["--machine", &name, "--against", &against]);
    assert!(
        !ok && said.contains(&format!(
            "{against} is signed by no owner of the project by any key its file names for them"
        )),
        "{said}"
    );
    assert!(
        said.contains("which no administrator of the project holds"),
        "{said}"
    );
}

#[test]
fn an_approval_that_cannot_be_written_or_put_in_place_is_said() {
    let (at, name, statement) = bert_released();
    let ada = common::administrator_key(&at);
    let hex = atomos_hexadecimal::encode(statement);
    let directory = at.join("atomos.project.keys").join(&name).join("published");
    let recovered = [
        "--because",
        "bert joins the team",
        "--recovery",
        "--recovery-key-file",
        "recovery.txt",
    ];
    // Where the approval goes, a directory nothing can be written into:
    // nothing written. Root writes into any directory: only where this is
    // not root.
    if !atomos_syscall::process::geteuid().is_root() {
        use std::os::unix::fs::PermissionsExt as _;

        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own project's directory to provoke a refusal"
        )]
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let mut arguments = vec![hex.as_str()];
        arguments.extend(recovered);
        let (ok, said) = approving(&at, &ada, &arguments);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own project's directory again for cleanup"
        )]
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("writable again");
        assert!(!ok && said.contains("writing "), "{said}");
    }
    // A release held back, complete with the recovery key, over a
    // published manifest that is no file: it is not put in place.
    replacement::moved(
        Name::path(&directory.join("manifest")),
        Name::path(&directory.join("manifest.planned")),
        Existing::Refused,
    )
    .expect("held back");
    std::fs::create_dir_all(directory.join("manifest/inside")).expect("in its place");
    let before = directory.join("manifest.before").display().to_string();
    let mut arguments = vec!["--machine", name.as_str(), "--against", before.as_str()];
    arguments.extend(recovered);
    let (ok, said) = approving(&at, &ada, &arguments);
    assert!(!ok && said.contains("in place"), "{said}");
    assert!(
        directory.join("manifest.planned").is_file(),
        "held back still"
    );
}

#[test]
fn an_approval_that_does_not_hold_is_refused_and_writes_nothing() {
    let (at, name, statement) = three_granted("unheld");
    let ada = common::administrator_key(&at);
    let hex = atomos_hexadecimal::encode(statement);
    let because = ["--because", "three join the team"];
    let refused = |arguments: &[&str], why: &str| {
        let (ok, said) = approving(&at, &ada, arguments);
        assert!(!ok && said.contains(why), "{arguments:?}: {said}");
    };
    let to = at.join("atomos.project.keys");
    let before = to.join(&name).join("published").join("manifest.before");
    let beside = to
        .join(&name)
        .join("published")
        .join(format!("approval.{hex}"));
    // An approval beside of another project, naming these acts: co-signed
    // by the recovery key, it holds for no machine, and nothing is written.
    let (ok, said) = approving(&at, &ada, &[&hex, because[0], because[1]]);
    assert!(ok, "{said}");
    let mut foreign_approval = approval_beside(&to.join(&name).join("published"), statement);
    foreign_approval.approval.project = "elsewhere".to_owned();
    let resigned = foreign_approval
        .approval
        .clone()
        .signed(&opened(&ada))
        .expect("signed");
    std::fs::write(&beside, resigned.text()).expect("written");
    refused(
        &[&hex, "--recovery", "--recovery-key-file", "recovery.txt"],
        "does not hold for",
    );
    assert_eq!(
        approval_beside(&to.join(&name).join("published"), statement).text(),
        resigned.text()
    );
    // The same reason again, by the key that signed: the reason holds,
    // the key does not.
    std::fs::remove_file(&beside).expect("removed");
    let (ok, said) = approving(&at, &ada, &[&hex, because[0], because[1]]);
    assert!(ok, "{said}");
    refused(
        &[&hex, because[0], because[1]],
        "signed with this key already",
    );
    // Counted against what --against names: the same acts.
    std::fs::remove_file(&beside).expect("removed");
    let (ok, said) = approving(
        &at,
        &ada,
        &[
            "--machine",
            &name,
            "--against",
            &before.display().to_string(),
            because[0],
            because[1],
        ],
    );
    assert!(
        ok && says_whole(
            &said,
            "3 administrator grants: granted-0, granted-1, granted-2"
        ),
        "{said}"
    );
    // A recovery key in the project's file that does not read: refused as
    // the project is read.
    let file = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&file).expect("the project");
    let key = recovery_of(&at).to_string();
    std::fs::write(&file, project.replacen(&key, "ssh-ed25519 nothing", 1)).expect("spoilt");
    let (ok, said) = approving(&at, &ada, &[&hex]);
    assert!(!ok && said.contains("recovery"), "{said}");
}

#[test]
fn one_approval_names_several_machines_and_a_co_signer_the_actor_added_is_no_second_pair() {
    let (at, name) = project_of_ada("several");
    with_second(&at);
    let anna_key = anna_admitted(&at);
    let ada_key = common::administrator_key(&at);
    let ada = opened(&ada_key);
    let anna = opened(&anna_key);
    let to = at.join("atomos.project.keys");
    let both = vec![
        administrator("ada", ada.public().expect("public")),
        administrator("anna", anna.public().expect("public")),
    ];
    let mut three = both.clone();
    three.push(administrator(
        "cleo",
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    ));
    let mut statements = Vec::new();
    for machine in [name.as_str(), "second"] {
        published_for(
            (&to, &name, machine),
            ("manifest.before", "20261216t0000z"),
            Declared::administrators(both.clone()),
            &ada,
        );
        statements.push(published_for(
            (&to, &name, machine),
            ("manifest", "20261216t0100z"),
            Declared::administrators(three.clone()),
            &ada,
        ));
    }
    // The project's record says ada added anna today, on the first
    // machine.
    let now = atomos_brake::clock::Reading {
        wall: i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after 1970")
                .as_millis(),
        )
        .expect("in range"),
        synchronised: true,
        boot: None,
        tpm: None,
    };
    let mut ledger = atomos_brake::ledger::Ledger::default();
    ledger
        .append(
            now,
            atomos_brake::ledger::Record::Act(atomos_brake::ledger::Acted {
                class: Class::AdministratorGrants,
                actor: "ada".to_owned(),
                weight: 1,
                objects: vec!["anna".to_owned()],
                statement: [5; 32],
                outcome: atomos_brake::ledger::Outcome::Executed,
            }),
        )
        .expect("appended");
    let records = at.join("atomos.project.brake");
    std::fs::create_dir_all(&records).expect("made");
    std::fs::write(records.join(format!("{name}.record")), ledger.text()).expect("recorded");
    let machines = ["--machine", name.as_str(), "--machine", "second"];
    // ada signs one approval of both, written beside each.
    let mut arguments = machines.to_vec();
    arguments.extend(["--because", "cleo joins the team"]);
    let (ok, said) = approving(&at, &ada_key, &arguments);
    assert!(ok && says_whole(&said, "2 signatures"), "{said}");
    for (machine, statement) in [name.as_str(), "second"].iter().zip(&statements) {
        assert_eq!(
            approval_beside(&to.join(machine).join("published"), *statement)
                .signatures
                .len(),
            1
        );
    }
    // The same beside each: read as one, and ada's key signed it.
    let (ok, said) = approving(&at, &ada_key, &machines);
    assert!(
        !ok && said.contains("signed with this key already"),
        "{said}"
    );
    // anna co-signs: four eyes on the second machine; on the first, ada
    // added her today, and she is no second pair of eyes there.
    let (ok, said) = approving(&at, &anna_key, &machines);
    assert!(ok, "{said}");
    assert!(
        says_whole(
            &said,
            "a signature of an administrator neither ada nor one ada added in the last day"
        ),
        "{said}"
    );
    // One taken away: the approvals beside differ, and one names them all.
    std::fs::remove_file(to.join("second").join("published").join(format!(
        "approval.{}",
        atomos_hexadecimal::encode(statements[1])
    )))
    .expect("removed");
    let (ok, said) = approving(&at, &ada_key, &machines);
    assert!(!ok && said.contains("differ"), "{said}");
}

#[test]
fn an_approval_by_a_key_the_machine_does_not_trust_names_the_signature_it_still_needs() {
    // The security review, finding 2: an approval no administrator the
    // machine runs with and not the recovery key signed releases nothing.
    // ada is the project's administrator, but the version the machine
    // runs trusts cleo alone: her signature is passed over, and the
    // approval says what it still needs -- nothing recorded as approved.
    let (at, name) = project_of_ada("untrusted");
    let ada_key = common::administrator_key(&at);
    let ada = opened(&ada_key);
    let to = at.join("atomos.project.keys");
    let cleo = administrator(
        "cleo",
        PrivateKey::generate()
            .expect("a key")
            .public()
            .expect("public"),
    );
    published_for(
        (&to, &name, &name),
        ("manifest.before", "20261216t0000z"),
        Declared::administrators(vec![cleo.clone()]),
        &ada,
    );
    published_for(
        (&to, &name, &name),
        ("manifest", "20261216t0100z"),
        Declared::administrators(vec![
            cleo,
            administrator("ada", ada.public().expect("public")),
        ]),
        &ada,
    );
    let (ok, said) = approving(
        &at,
        &ada_key,
        &["--machine", name.as_str(), "--because", "ada joins cleo"],
    );
    assert!(ok, "{said}");
    assert!(
        says_whole(
            &said,
            "a signature of an administrator it runs with, or the recovery key's"
        ),
        "{said}"
    );
    assert!(
        !at.join("atomos.project.brake")
            .join(format!("{name}.record"))
            .is_file(),
        "recorded as approved"
    );
}
