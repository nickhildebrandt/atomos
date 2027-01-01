// SPDX-License-Identifier: Apache-2.0

//! `atomos device` from the outside (decision 0379 item 15): the admission
//! register of a project without a plane, written by its one
//! administrator's command line in `atomos.project.register` -- founded by
//! the first act, a machine admitted, locked, ordered wiped, unlocked,
//! revoked and lifted, an infrastructure machine locked only by its name,
//! an act rehearsed writing nothing, an act refused making nothing, a
//! project with a plane refused, the administrator list's acts judged by
//! the register -- its rule and its velocity brake -- before the project's
//! file is written, a second person's grant refused by the one count of a
//! project without a plane before the register is asked
//! (D-20261229-2152-16) and a successor's, by the recovery key, judged by
//! its rule and logged (D-20261229-2152-17, D-20261228-0305-4), the recovery key
//! named by the register at its founding and at every replacement, an act
//! kept pending finished or discarded by the next command, and the register
//! following a renewed key in one act -- a renewal it missed finished by the
//! next run -- and a grant of a right this version does not know, as a
//! later version logs it, read with the rest and said once a run.

#[expect(
    dead_code,
    reason = "a frame's text read whole: no summary of this target's is asked for a path"
)]
mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_ledger::key;
use atomos_register::act::{Act, ActId, Body, Kind};
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::{self, Kept, Read};
use atomos_register::standing::Standing;
use atomos_syscall_process::replacement::{self, Existing, Name};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{Day, PublicKey, RecoveryKey};

use common::{PHRASE, Workspace, opened, run, says_whole};

/// A project of two machines at one site: `gw`, its router, and `laptop`.
const PROJECT: &str = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n\
                       machines:\n  - name: gw\n    instances: one\n  - name: laptop\n    \
                       instances: one\n";

/// A directory of this test's own, with [`PROJECT`] -- and `more` after it
/// -- and its one administrator, ada.
fn administered_project(name: &str, more: &str) -> Workspace {
    administered(name, &format!("{PROJECT}{more}"))
}

/// A directory of this test's own, with the project's file `project` of
/// the machines `gw` and `laptop`, and its one administrator, ada.
fn administered(name: &str, project: &str) -> Workspace {
    let at = Workspace::new(&format!("register-{name}"));
    std::fs::write(at.join("atomos.project.yaml"), project).expect("a project");
    for machine in ["gw", "laptop"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            format!("# {machine}, with nothing to build\n"),
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    at
}

/// An endorsement key's public area of `machine`'s own, in a file of `at`.
fn identity(at: &Path, machine: &str) -> String {
    let file = format!("{machine}.ek.pub");
    std::fs::write(at.join(&file), format!("the public area of {machine}'s EK")).expect("written");
    file
}

/// `atomos device admit <machine>` in `at`, as `role`.
fn admit_machine(at: &Path, machine: &str, role: &str) -> (bool, String) {
    let file = identity(at, machine);
    run(
        at,
        &[
            "device",
            "admit",
            machine,
            "--identity",
            &file,
            "--role",
            role,
        ],
        &[PHRASE],
    )
}

/// `atomos device <verb> <machine>` in `at`.
fn decided(at: &Path, verb: &str, machine: &str) -> (bool, String) {
    run(at, &["device", verb, machine], &[PHRASE])
}

/// The register in `at`, read as a push reads it: by its verifier, from its
/// log alone.
fn register(at: &Path) -> Read {
    let root = at.join("atomos.project.register");
    let written = std::fs::read_to_string(root.join("verifier")).expect("the verifier");
    let verifier = key::read(written.trim_end()).expect("a verifier key");
    kept::read(&root, "office", &[verifier]).expect("it reads")
}

/// The project's file in `at`, read.
fn project_file(at: &Path) -> atomos_config::project::Project {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    atomos_config::project::read("atomos.project.yaml", &project).expect("it reads")
}

/// The recovery key the project's file in `at` names, where it names one.
fn recovery(at: &Path) -> Option<PublicKey> {
    project_file(at).recovery.as_ref().map(|recovery| {
        atomos_config::schema::recovery::read("atomos.project.yaml", recovery)
            .expect("it reads")
            .key
    })
}

/// The register in `at` opened by a writer of the test's own, with the
/// checkpoint key whose seed the vault keeps -- opened with `key`: what
/// logs an act the command line never signs, a recovery key's.
fn writer(at: &Path, key: &Path) -> Kept<key::Composite> {
    Kept::open(
        &at.join("atomos.project.register"),
        checkpoint_key(at, key),
        "office",
    )
    .expect("the register")
}

/// The checkpoint key of the register in `at`, from the seed its vault
/// keeps -- opened with `key`.
fn checkpoint_key(at: &Path, key: &Path) -> key::Composite {
    let vault = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let open = atomos_vault::project::Vault::open(&vault, &opened(key)).expect("it opens");
    let held = open.get("register_checkpoint").expect("the seed");
    let seed: [u8; 32] = held.expose_secret().try_into().expect("32 bytes");
    key::Composite::new(
        &atomos_register::checkpoint::origin("office"),
        &atomos_secret::Key::new(Box::new(seed)),
    )
    .expect("the checkpoint key")
}

/// An act of the register of `office`, `kind` of the administrator's key
/// whose id is `about`, carrying `body`.
fn act(kind: Kind, about: Id, body: Body) -> Act {
    Act {
        project: "office".to_owned(),
        kind,
        id: ActId::new().expect("an id"),
        subject: Subject::Administrator,
        about,
        body,
    }
}

/// The recovery key printed to `file` in `at`, read as a person types it
/// and verified against the key the project in `at` lists.
fn printed(at: &Path, file: &str) -> RecoveryKey {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let recovery = read.recovery.as_ref().expect("a recovery key");
    let listed = atomos_config::schema::recovery::read("atomos.project.yaml", recovery)
        .expect("it reads")
        .key;
    RecoveryKey::read(
        &std::fs::read_to_string(at.join(file)).expect("the paper"),
        &recovery.scope.value,
        &listed,
    )
    .expect("a key")
    .key
}

/// Where `machine` stands in the register in `at`.
fn standing_of(at: &Path, machine: &str) -> Standing {
    let read = register(at);
    let (_, held) = read
        .register
        .named(machine, &[Subject::Device])
        .expect("admitted");
    held.standing
}

#[test]
fn a_machine_is_admitted_locked_ordered_wiped_revoked_and_lifted_by_the_one_administrator() {
    let at = administered_project("standings", "");

    // Nothing to act on before it is admitted.
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        !ok && said.contains("admits no machine named laptop"),
        "{said}"
    );
    assert!(!at.join("atomos.project.register").exists());

    // The first act founds the register: ada's key, `full`, then laptop.
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok && said.contains("is founded"), "{said}");
    assert!(said.contains("admitted"), "{said}");
    let read = register(&at);
    assert_eq!(read.entries.len(), 2);
    let ada = opened(&common::administrator_key(&at))
        .public()
        .expect("public");
    let founding = read.entries[0].act.act();
    assert_eq!(founding.kind, Kind::Grant);
    // Until the day the project's file says her key expires.
    let expiring = atomos_config::schema::administrators::admitted(
        "atomos.project.yaml",
        &project_file(&at).administrators,
    )[0]
    .expires;
    assert!(
        matches!(&founding.body, Body::Grant { key, expires, .. } if *key == ada && *expires == expiring),
        "{founding:?}"
    );
    assert_eq!(read.register.persons(), 1);
    // A project's file that names no recovery key: the register names none.
    assert_eq!(read.register.recovery(), None);
    assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
    // Its checkpoint key's seed kept in the vault, never printed.
    let vault = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let sealed = atomos_vault::project::read(&vault).expect("a vault");
    assert!(
        sealed.names().any(|name| name == "register_checkpoint"),
        "{:?}",
        sealed.names().collect::<Vec<_>>()
    );

    // Admitted once.
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(!ok && said.contains("is admitted"), "{said}");

    // Each act in the standing it applies to, and refused in another.
    let (ok, said) = decided(&at, "wipe", "laptop");
    assert!(!ok && said.contains("is admitted"), "{said}");
    for (verb, now) in [("lock", Standing::Locked), ("wipe", Standing::WipeOrdered)] {
        let (ok, said) = decided(&at, verb, "laptop");
        assert!(ok && said.contains(now.word()), "{said}");
        assert_eq!(standing_of(&at, "laptop"), now);
    }
    let (ok, said) = decided(&at, "unlock", "laptop");
    assert!(!ok && said.contains("is to be wiped"), "{said}");
    for (verb, now) in [
        ("revoke", Standing::Revoked),
        ("lift", Standing::Admitted),
        ("lock", Standing::Locked),
        ("unlock", Standing::Admitted),
    ] {
        let (ok, said) = decided(&at, verb, "laptop");
        assert!(ok && said.contains(now.word()), "{said}");
        assert_eq!(standing_of(&at, "laptop"), now);
    }
    // Every act logged once, in order, the founding first.
    let kinds: Vec<Kind> = register(&at)
        .entries
        .iter()
        .map(|entry| entry.act.act().kind.clone())
        .collect();
    assert_eq!(
        kinds,
        [
            Kind::Grant,
            Kind::Admit,
            Kind::Lock,
            Kind::Wipe,
            Kind::Revoke,
            Kind::Lift,
            Kind::Lock,
            Kind::Unlock
        ]
    );
}

#[test]
fn an_infrastructure_machine_is_locked_only_by_its_name_once_its_site_is_said() {
    let at = administered_project("infrastructure", "");
    let (ok, said) = admit_machine(&at, "gw", "infrastructure");
    assert!(ok, "{said}");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");

    // Under --yes, its name is the confirmation: none, or another, locks
    // nothing, and says what stands at its site.
    let (ok, said) = run(&at, &["--yes", "device", "lock", "gw"], &[PHRASE]);
    assert!(
        !ok && said.contains("--yes=gw") && said.contains("at the site berlin stand laptop"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes=laptop", "device", "lock", "gw"], &[PHRASE]);
    assert!(
        !ok && said.contains("names another machine than gw"),
        "{said}"
    );
    assert_eq!(standing_of(&at, "gw"), Standing::Admitted);
    // Rehearsed, the name given is checked as the run checks it, none is
    // asked for -- the passphrase's file named, never read -- and with
    // neither a terminal nor --yes the lock is refused as its run is.
    let (_held, phrase) = common::passphrase_file(PHRASE);
    let named = |arguments: &[&str]| -> Vec<String> {
        (arguments.iter().map(|argument| (*argument).to_owned()))
            .chain(["--passphrase-file".to_owned(), phrase.display().to_string()])
            .collect()
    };
    for (arguments, refusal) in [
        (
            &["--yes", "device", "lock", "gw", "-n"][..],
            "under --yes as well: --yes=gw",
        ),
        (
            &["--yes=laptop", "device", "lock", "gw", "-n"],
            "names another machine than gw",
        ),
        (
            &["device", "lock", "gw", "-n"],
            "typed on a terminal or given as --yes=gw where nobody is asked",
        ),
    ] {
        let (ok, said) = run(&at, &named(arguments), &[]);
        assert!(
            !ok && said.contains(refusal) && said.contains("Nothing was locked"),
            "{arguments:?}: {said}"
        );
    }
    let (ok, said) = run(
        &at,
        &named(&["--yes=gw", "device", "lock", "gw", "-n"]),
        &[],
    );
    assert!(ok && says_whole(&said, "Standing locked"), "{said}");
    assert_eq!(standing_of(&at, "gw"), Standing::Admitted);

    let (ok, said) = run(&at, &["--yes=gw", "device", "lock", "gw"], &[PHRASE]);
    assert!(ok && said.contains("locked"), "{said}");
    assert_eq!(standing_of(&at, "gw"), Standing::Locked);

    // A name given to --yes is read by a lock alone.
    let (ok, said) = run(&at, &["--yes=gw", "device", "unlock", "gw"], &[PHRASE]);
    assert!(!ok && said.contains("confirms none of these"), "{said}");
    // An endpoint's lock asks for no name, and reads none given.
    let (ok, said) = run(
        &at,
        &["--yes=laptop", "device", "lock", "laptop"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("laptop serves no others") && said.contains("Nothing was locked"),
        "{said}"
    );
    assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
    let (ok, said) = run(&at, &["--yes", "device", "lock", "laptop"], &[PHRASE]);
    assert!(ok, "{said}");
}

/// Verifies: CLI-060, CLI-055. Technique: partition. Oracle: specification.
///
/// At a terminal, a rehearsed lock of an infrastructure machine says what
/// stands at its site and that its run asks for the machine's name, and
/// asks for nothing itself: it ends by itself with nothing typed, says the
/// standing the lock would leave, and locks nothing.
#[test]
fn a_rehearsed_lock_at_a_terminal_says_what_its_run_asks_and_asks_nothing() {
    let at = administered_project("rehearsed-terminal", "");
    for (machine, role) in [("gw", "infrastructure"), ("laptop", "endpoint")] {
        let (ok, said) = admit_machine(&at, machine, role);
        assert!(ok, "{said}");
    }
    let ran = common::at_a_terminal(
        &at,
        &common::administrator_key(&at),
        &["device", "lock", "gw", "-n"],
    );
    let shown = ran.shown.as_str();
    assert!(
        ran.ended && ran.ok && says_whole(&ran.said, "Standing locked"),
        "{}{shown}",
        ran.said
    );
    assert!(
        says_whole(shown, "gw serves others: at the site berlin stand laptop")
            && says_whole(
                shown,
                "A run is confirmed by its name, typed on this terminal"
            ),
        "{shown}"
    );
    assert_eq!(standing_of(&at, "gw"), Standing::Admitted);
}

/// The bytes of the project's file and of its vault in `at`.
fn files(at: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(at.join("atomos.project.yaml")).expect("the project"),
        std::fs::read(at.join("atomos.project.vault")).expect("the vault"),
    )
}

/// The recovery key ada makes in `at`, its words written to `paper` there.
fn recovery_made(at: &Path, paper: &str) -> String {
    let paper = at.join(paper).display().to_string();
    let (ok, said) = run(
        at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    paper
}

/// `name`, asking with a key of their own in `at`, admitted to `right` by
/// the recovery key whose words are in `paper`: their key's file. The
/// project has no plane, so its one administrator admits nobody beside
/// them (D-20261229-2152-16): a second person in its file is the recovery
/// key's, as a successor is (D-20261229-2152-17). Where the test's ada is
/// still there to act after, this is the recovery key beside a present
/// administrator, which D-20261229-2152-18 rules out.
fn appointed(at: &Path, name: &str, right: &str, paper: &str) -> std::path::PathBuf {
    let key = at.join(format!(".{name}/id_atomos"));
    common::asks(at, &key, name, PHRASE);
    let fingerprint = opened(&key).public().expect("public").fingerprint();
    let (ok, said) = common::run_as(
        at,
        &key,
        &[
            "admin",
            "add",
            name,
            "--recovery",
            "--recovery-key-file",
            paper,
            &format!("--right={right}"),
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    key
}

#[test]
fn an_act_refused_makes_nothing_for_it_and_founds_nothing() {
    let at = administered_project("refused", "");
    let paper = recovery_made(&at, "paper.txt");
    // Ada is gone: Ben is her successor, admitted by the recovery key
    // (D-20261229-2152-17, -18).
    std::fs::remove_file(common::administrator_key(&at)).expect("ada's key gone");
    let ben = appointed(&at, "ben", "enrol", &paper);
    let before = files(&at);

    // Ben may enrol, and is no owner: the register's founding is refused
    // before its directory, its log, its verifier or the vault's seed is
    // made.
    let file = identity(&at, "laptop");
    let (ok, said) = common::run_as(
        &at,
        &ben,
        &["device", "admit", "laptop", "--identity", &file],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("is founded by one of the project's owners"),
        "{said}"
    );
    assert!(!at.join("atomos.project.register").exists());
    assert_eq!(files(&at), before);
}

/// Verifies: REQ-IDENTITY-324, REQ-IDENTITY-329. Technique: scenario. Oracle: specification.
///
/// One administrator without a plane (D-20261225-0852,
/// D-20261229-2152-16), with a register: ada founds it, and the recovery
/// key made after is an act of its own; her grant of a second person is
/// refused by the one count before the register is asked, with every file
/// and the log as they were; once her key is gone, the recovery key's grant
/// of a successor is judged by the register's rule and logged
/// (D-20261229-2152-17), whatever their number, and `atomos validate`
/// refuses the project of two persons and no plane.
#[test]
fn a_second_person_is_refused_before_the_register_and_a_successor_is_logged_by_its_rule() {
    let at = administered_project("listing", "");
    let carl = at.join(".carl/id_atomos");
    common::asks(&at, &carl, "carl", PHRASE);
    let fingerprint = opened(&carl).public().expect("public").fingerprint();

    // Ada's first act founds the register; the recovery key she makes
    // after is an act of its own.
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok && said.contains("is founded"), "{said}");
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(ok && said.contains("logs the recovery"), "{said}");
    let read = register(&at);
    let kinds: Vec<Kind> = read
        .entries
        .iter()
        .map(|entry| entry.act.act().kind.clone())
        .collect();
    assert_eq!(kinds, [Kind::Grant, Kind::Admit, Kind::Recovery]);
    assert_eq!(read.register.recovery(), recovery(&at).as_ref());
    let before = files(&at);
    let entries = read.entries.len();

    // Ada's grant of a second person: refused by the one count before the
    // register is asked, and nothing is written.
    let add = [
        "admin",
        "add",
        "carl",
        "--right=lock",
        "--fingerprint",
        &fingerprint,
    ];
    let (ok, said) = run(&at, &add, &[PHRASE]);
    assert!(
        !ok && common::says_whole(
            &said,
            "has no Management Plane, and a project without one has one administrator \
             (D-20261229-2152-16)"
        ) && !said.contains("refuses the grant"),
        "{said}"
    );
    assert_eq!(files(&at), before);
    assert_eq!(register(&at).entries.len(), entries);

    // Ada's key is gone: the recovery key's grant of a successor is judged
    // by the register's rule and logged. Carl is in force, the register's
    // second person, admitted by one who may sign it (D-20261228-0305-4).
    std::fs::remove_file(common::administrator_key(&at)).expect("ada's key gone");
    let recovered = [
        "admin",
        "add",
        "carl",
        "--recovery",
        "--recovery-key-file",
        &paper,
        "--right=full",
        "--fingerprint",
        &fingerprint,
    ];
    let (ok, said) = common::run_as(&at, &carl, &recovered, &[PHRASE]);
    assert!(ok && said.contains("logs the grant"), "{said}");
    let read = register(&at);
    assert_eq!(read.entries.len(), entries + 1);
    assert_eq!(read.register.persons(), 2);
    let carl_public = opened(&carl).public().expect("public");
    assert!(read.register.administrator(&carl_public).is_some());
    // Nothing refused was kept pending.
    assert!(!at.join("atomos.project.register/pending").exists());

    // Two persons in a project without a plane: refused.
    let (ok, said) = common::run_as(&at, &carl, &["--yes", "validate"], &[]);
    assert!(
        !ok && common::says_whole(&said, "admits carl beside ada, and writes no `plane`"),
        "{said}"
    );
}

#[test]
fn a_renewal_the_register_missed_is_finished_by_the_next_run_and_not_made_again() {
    let at = administered_project("renewal-resumed", "");
    let file = common::administrator_key(&at);
    let before = opened(&file).public().expect("public");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");

    // The register cannot be written: the renewal is in the files, and not
    // in the register.
    let root = at.join("atomos.project.register");
    let mode = |bits| std::fs::Permissions::from_mode(bits);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own register to provoke a refusal"
    )]
    std::fs::set_permissions(&root, mode(0o555)).expect("read-only");
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own register again"
    )]
    std::fs::set_permissions(&root, mode(0o755)).expect("writable");
    assert!(!ok, "{said}");
    let renewed = opened(&file).public().expect("public");
    assert_ne!(renewed, before);
    let read = register(&at);
    assert_eq!(
        read.register.administrator(&before).map(|key| key.standing),
        Some(Standing::Admitted)
    );

    // The key before signs what is missing: it is kept until it has.
    let (ok, said) = run(&at, &["key", "retire", "administrator"], &[PHRASE]);
    assert!(!ok && said.contains("lists the key before"), "{said}");

    // The next run finishes it in the register, and renews nothing anew.
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        ok && said.contains("Renewal finished") && said.contains("holds the renewed key"),
        "{said}"
    );
    assert_eq!(opened(&file).public().expect("public"), renewed);
    let read = register(&at);
    let standings = |key| {
        read.register
            .administrator(key)
            .map(|administrator| administrator.standing)
    };
    assert_eq!(
        (standings(&renewed), standings(&before)),
        (Some(Standing::Admitted), Some(Standing::Removed))
    );
    // Logged once, as one act.
    let renewals = read
        .entries
        .iter()
        .filter(|entry| entry.act.act().kind == Kind::Renewal)
        .count();
    assert_eq!((renewals, read.entries.len()), (1, 3));
    // Finished, the key before goes.
    let (ok, said) = run(&at, &["key", "retire", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
}

/// Verifies: CLI-060. Technique: state-transition. Oracle: specification.
///
/// A rehearsal before the register is founded and after: judged by the
/// register's rule as the administrator's key would sign it -- known by its
/// public half, the passphrase's file named and never read (a rehearsal
/// checks where it would come from, as its run does), so nothing asked and
/// nothing signed -- and nothing written; an act the rule refuses refused.
#[test]
fn a_rehearsed_act_is_judged_as_the_key_would_sign_it_and_asks_and_writes_nothing() {
    let at = administered_project("rehearsed", "");
    let vault = at.join("atomos.project.vault");
    let sealed = std::fs::read(&vault).expect("the vault");
    let fingerprint = opened(&common::administrator_key(&at))
        .public()
        .expect("public")
        .fingerprint();

    let (_held, phrase) = common::passphrase_file(PHRASE);
    let phrase = phrase.display().to_string();
    // Before the register is founded: the founding said, and nothing made
    // -- no register, no seed in the vault.
    let file = identity(&at, "laptop");
    let (ok, said) = run(
        &at,
        &[
            "device",
            "admit",
            "laptop",
            "--identity",
            &file,
            "-n",
            "--passphrase-file",
            &phrase,
        ],
        &[],
    );
    assert!(
        ok && said.contains("would be founded")
            && says_whole(&said, "Act would be logged in the admission register")
            && says_whole(&said, &format!("Would be signed by ada, key {fingerprint}")),
        "{said}"
    );
    assert!(said.contains("admitted"), "{said}");
    assert!(!at.join("atomos.project.register").exists());
    assert_eq!(std::fs::read(&vault).expect("the vault"), sealed);

    // Once it is: a lock rehearsed from elsewhere, by `-p`, judged and not
    // logged; an act the rule refuses refused in the rehearsal as well.
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let elsewhere = at.parent().expect("a directory above");
    let project = at.to_str().expect("a path in UTF-8");
    let key = common::administrator_key(&at);
    let (ok, said) = common::run_as(
        elsewhere,
        &key,
        &[
            "device",
            "lock",
            "laptop",
            "--dry-run",
            "-p",
            project,
            "--passphrase-file",
            &phrase,
        ],
        &[],
    );
    assert!(ok && said.contains(Standing::Locked.word()), "{said}");
    let (ok, said) = common::run_as(
        elsewhere,
        &key,
        &[
            "device",
            "wipe",
            "laptop",
            "-n",
            "--project",
            project,
            "--passphrase-file",
            &phrase,
        ],
        &[],
    );
    assert!(!ok && said.contains("is admitted"), "{said}");
    assert_eq!(register(&at).entries.len(), 2);
    assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
}

#[test]
fn a_project_with_a_plane_keeps_no_register_beside_its_file() {
    let at = administered_project("plane", "plane: gw\n");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(
        !ok && said.contains("runs its plane on gw") && said.contains("item 15"),
        "{said}"
    );
    assert!(!at.join("atomos.project.register").exists());
}

#[test]
fn a_renewed_key_is_one_act_granting_the_same_person_the_new_key_in_place_of_the_old() {
    let at = administered_project("renewed", "");
    let file = common::administrator_key(&at);
    let before = opened(&file).public().expect("public");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let entries = register(&at).entries.len();

    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("holds the renewed key"), "{said}");
    let after = opened(&file).public().expect("public");
    let read = register(&at);
    // One entry: the renewal, signed by the key before alone.
    assert_eq!(read.entries.len(), entries + 1);
    let renewal = &read.entries[entries].act;
    assert_eq!(renewal.act().kind, Kind::Renewal);
    assert_eq!(renewal.signatures().len(), 1);
    // The one administrator's own new key: the same person, the same
    // rights, until the day the project's file says it expires.
    let new = read.register.administrator(&after).expect("granted");
    let old = read.register.administrator(&before).expect("listed");
    assert_eq!(new.person, old.person);
    assert_eq!(new.rights, old.rights);
    let expiring = atomos_config::schema::administrators::admitted(
        "atomos.project.yaml",
        &project_file(&at).administrators,
    )[0]
    .expires;
    assert_eq!(new.expires, expiring);
    assert_eq!(
        (new.standing, old.standing),
        (Standing::Admitted, Standing::Removed)
    );
    assert_eq!(read.register.persons(), 1);

    // The renewed key acts, alone, as the one administrator.
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(ok, "{said}");
    assert_eq!(standing_of(&at, "laptop"), Standing::Locked);

    // A renewing key found in place with no key before beside it finishes
    // the renewal in the files, and logs nothing: no key is there to sign
    // the register's acts.
    let entries = register(&at).entries.len();
    let mut previous = file.clone().into_os_string();
    previous.push(".previous");
    std::fs::remove_file(&previous).expect("the key before taken away");
    let mut renewing = file.clone().into_os_string();
    renewing.push(".renewing");
    std::fs::copy(&file, &renewing).expect("the key in place, as renewing");
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        ok && said.contains("Renewal finished") && !said.contains("holds the renewed key"),
        "{said}"
    );
    assert_eq!(register(&at).entries.len(), entries);
}

/// Two sites, each machine of the project's file placed at its own.
const SITED: &str = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n  \
                     - name: hamburg\n    timezone: Europe/Berlin\nmachines:\n  - name: gw\n    \
                     instances: one\n    site: berlin\n  - name: laptop\n    instances: one\n    \
                     site: hamburg\n";

/// `atomos device admit <machine>` in `at` with `more` arguments and the
/// identity in `file`.
fn admitted_with(at: &Path, machine: &str, file: &str, more: &[&str]) -> (bool, String) {
    let mut arguments = vec!["device", "admit", machine, "--identity", file];
    arguments.extend_from_slice(more);
    run(at, &arguments, &[PHRASE])
}

#[test]
fn a_machine_is_admitted_by_what_identifies_it_and_refused_by_what_does_not() {
    let at = administered("identities", SITED);
    let (ok, said) = admit_machine(&at, "gw", "infrastructure");
    assert!(ok, "{said}");
    let file = identity(&at, "laptop");
    // A key bound to it: 64 lowercase hexadecimal digits, each once, and no
    // more than an act carries.
    let digits = |at: usize| format!("{at:064x}");
    for (keys, refused) in [
        (vec!["xyz".to_owned()], "is no key's SHA-256"),
        (vec!["AB".repeat(32)], "is no key's SHA-256"),
        (vec![digits(1), digits(1)], "is given twice"),
        ((0..=16).map(digits).collect(), "would not read back"),
    ] {
        let mut more = vec![];
        for key in &keys {
            more.extend(["--key-sha256", key.as_str()]);
        }
        let (ok, said) = admitted_with(&at, "laptop", &file, &more);
        assert!(!ok && said.contains(refused), "{said}");
    }
    let (ok, said) = admitted_with(&at, "laptop", &file, &["--key-sha256", &digits(7)]);
    assert!(ok, "{said}");
    let read = register(&at);
    let (_, laptop) = read
        .register
        .named("laptop", &[Subject::Device])
        .expect("laptop");
    // Placed where its entry places it.
    assert_eq!(laptop.admission.site.as_deref(), Some("hamburg"));
    assert_eq!(
        laptop.admission.keys,
        [[0; 32]].map(|mut key| {
            key[31] = 7;
            key
        })
    );

    // A foreign device by its WireGuard key, a guest by its virtual TPM's,
    // each at a site given: the register's machines, which the project's
    // file does not name.
    let phone = at.join("phone.key");
    std::fs::write(&phone, "not a key\n").expect("written");
    let (ok, said) = admitted_with(
        &at,
        "phone",
        "phone.key",
        &["--subject", "foreign", "--site", "berlin"],
    );
    assert!(!ok && said.contains("holds no WireGuard key"), "{said}");
    std::fs::write(&phone, format!("{}=\n", "A".repeat(43))).expect("written");
    let (ok, said) = admitted_with(
        &at,
        "phone",
        "phone.key",
        &["--subject", "foreign", "--site", "berlin"],
    );
    assert!(ok, "{said}");
    let guest = identity(&at, "vm");
    let (ok, said) = admitted_with(&at, "vm", &guest, &["--subject", "guest"]);
    assert!(ok, "{said}");
    let read = register(&at);
    assert!(read.register.named("phone", &[Subject::Foreign]).is_some());
    assert!(read.register.named("vm", &[Subject::Guest]).is_some());

    // An identity of no bytes, or more than an act carries; a name or a
    // site the register does not write.
    std::fs::write(at.join("empty.pub"), b"").expect("written");
    std::fs::write(at.join("large.pub"), vec![b'k'; 4097]).expect("written");
    let entries = read.entries.len();
    for (machine, file, more, refused) in [
        ("tablet", "empty.pub", &[][..], "is 0 bytes"),
        ("tablet", "large.pub", &[][..], "is 4097 bytes"),
        (
            "Tablet",
            "laptop.ek.pub",
            &[][..],
            "the machine \"Tablet\" is no name",
        ),
        (
            "tablet",
            "laptop.ek.pub",
            &["--site", "Berlin"][..],
            "the site \"Berlin\" is no name",
        ),
    ] {
        let (ok, said) = admitted_with(&at, machine, file, more);
        assert!(!ok && said.contains(refused), "{said}");
    }
    assert_eq!(register(&at).entries.len(), entries);

    // gw's lock says what stands at berlin: the phone, which the register
    // alone places there -- not laptop, at hamburg.
    let (ok, said) = run(&at, &["--yes", "device", "lock", "gw"], &[PHRASE]);
    assert!(
        !ok && said.contains("at the site berlin stand phone,"),
        "{said}"
    );
    // Nobody at a terminal to type its name -- the passphrase from its
    // file: nothing is locked.
    let (_held, passphrase) = common::passphrase_file(PHRASE);
    let file = passphrase.display().to_string();
    let (ok, said) = run(
        &at,
        &["device", "lock", "gw", "--passphrase-file", &file],
        &[],
    );
    assert!(
        !ok && said.contains("typed on a terminal or given as --yes=gw"),
        "{said}"
    );
    assert_eq!(standing_of(&at, "gw"), Standing::Admitted);
}

#[test]
fn an_infrastructure_machine_placed_at_no_site_is_locked_with_nothing_said_beside_it() {
    let at = administered_project("no-site", "");
    // A project's directory nobody may write, its keys' directory, where
    // the vault's lock is taken, there: the checkpoint key's seed cannot be
    // kept, and the register is not begun.
    let mode = |bits| std::fs::Permissions::from_mode(bits);
    identity(&at, "gw");
    let keys = at.join("atomos.project.keys");
    std::fs::create_dir_all(&keys).expect("made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the keys directory it just made its keys mode"
    )]
    std::fs::set_permissions(&keys, mode(0o700)).expect("its own");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes its own project directory to provoke a refusal"
    )]
    std::fs::set_permissions(&*at, mode(0o555)).expect("read-only");
    let (ok, said) = admit_machine(&at, "gw", "infrastructure");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own project directory again"
    )]
    std::fs::set_permissions(&*at, mode(0o755)).expect("writable");
    assert!(
        !ok && said.contains("keeping register_checkpoint_begun in"),
        "{said}"
    );
    assert!(!at.join("atomos.project.register").exists());

    let (ok, said) = admit_machine(&at, "gw", "infrastructure");
    assert!(ok, "{said}");

    // A router the project's file does not name, and no site given: placed
    // nowhere, and nothing said to stand beside it.
    let (ok, said) = admit_machine(&at, "router", "infrastructure");
    assert!(ok, "{said}");
    let root = at.join("atomos.project.register");
    let read = kept::read(&root, "office", &[verifier(&at)]).expect("it reads");
    let (_, router) = read
        .register
        .named("router", &[Subject::Device])
        .expect("router");
    assert_eq!(router.admission.site, None);
    let (ok, said) = run(&at, &["--yes", "device", "lock", "router"], &[PHRASE]);
    assert!(
        !ok && said.contains(
            "router serves others, and nothing else the register or the project's file knows \
             stands at no site."
        ),
        "{said}"
    );
    let (ok, said) = run(
        &at,
        &["--yes=router", "device", "lock", "router"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
}

/// The register's verifier in `at`.
fn verifier(at: &Path) -> key::Verifier {
    let written =
        std::fs::read_to_string(at.join("atomos.project.register/verifier")).expect("the verifier");
    key::read(written.trim_end()).expect("a verifier key")
}

#[test]
fn a_register_whose_verifier_is_gone_or_another_s_is_read_by_nobody() {
    let at = administered_project("verifier", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let root = at.join("atomos.project.register");
    let file = root.join("verifier");
    let kept = std::fs::read_to_string(&file).expect("the verifier");

    // Gone: the register the vault proves begun is lost. No key: it does not
    // read. Nothing is decided either way.
    std::fs::remove_file(&file).expect("taken away");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        !ok && said.contains("the admission register of office is lost: ")
            && said.contains("atomos.project.register holds no verifier"),
        "{said}"
    );
    std::fs::write(&file, "no key\n").expect("written");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(!ok && said.contains("is no verifier key"), "{said}");

    // Another key's: the head is not its.
    let mut other = key::Composite::new(
        &atomos_register::checkpoint::origin("office"),
        &atomos_secret::Key::new(Box::new([9; 32])),
    )
    .expect("a key");
    let others = key::Verifier::of(&other).expect("its verifier").write();
    std::fs::write(&file, format!("{others}\n")).expect("written");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(!ok && said.contains("reading the register in"), "{said}");

    // The head signed by that key beside the writer's: it reads, and its
    // writer, whose key the vault keeps, refuses the verifier as not its.
    let head = root.join("checkpoint");
    let mut note = atomos_ledger::note::read(&std::fs::read_to_string(&head).expect("the head"))
        .expect("a note");
    let checkpoint = atomos_ledger::checkpoint::read(&note.text).expect("a checkpoint");
    let signed =
        atomos_ledger::note::read(&checkpoint.signed(&mut other).expect("signed")).expect("a note");
    note.signatures.extend(signed.signatures);
    std::fs::write(&head, note.write()).expect("written");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        !ok && said.contains("is not the verifier of the checkpoint key"),
        "{said}"
    );
    std::fs::write(&file, kept).expect("written back");
    assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
}

#[test]
fn the_velocity_brake_s_alerts_and_alarms_are_said_with_the_acts_they_were_logged_with() {
    let at = administered_project(
        "brake",
        "brake:\n  device_locks: [1/h, 1/d]\n  project:\n    device_locks: [1/h, 1/d]\n",
    );
    for (machine, role) in [("gw", "infrastructure"), ("laptop", "endpoint")] {
        let (ok, said) = admit_machine(&at, machine, role);
        assert!(ok, "{said}");
    }
    let router = identity(&at, "gw-2");
    let (ok, said) = admitted_with(
        &at,
        "gw-2",
        &router,
        &["--role", "infrastructure", "--site", "berlin"],
    );
    assert!(ok, "{said}");

    // The first lock is at half the limit of one: a note.
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        ok && said.contains(
            "the device_locks acts of yours over the last hour are 1, half the \
                             limit of 1 or more"
        ),
        "{said}"
    );
    // The second past it, the project's too: logged, and alarmed.
    let (ok, said) = run(&at, &["--yes=gw", "device", "lock", "gw"], &[PHRASE]);
    assert!(
        ok && said.contains(
            "the device_locks acts of the project's over the last day are 2, past \
                             the limit of 1"
        ),
        "{said}"
    );
    // A second infrastructure machine locked in a day.
    let (ok, said) = run(&at, &["--yes=gw-2", "device", "lock", "gw-2"], &[PHRASE]);
    assert!(
        ok && said.contains("the infrastructure machines you locked over the last day are 2"),
        "{said}"
    );
    assert_eq!(standing_of(&at, "gw-2"), Standing::Locked);
}

#[test]
fn the_administrator_list_s_change_of_a_key_the_register_does_not_list_logs_nothing() {
    let at = administered_project("unlisted", "");
    let paper = recovery_made(&at, "paper.txt");
    let ben = appointed(&at, "ben", "full", &paper);
    // Carl, appointed before the register is, is in the file alone.
    let carl = appointed(&at, "carl", "lock", &paper);
    let file = identity(&at, "laptop");
    let (ok, said) = common::run_as(
        &at,
        &ben,
        &["device", "admit", "laptop", "--identity", &file],
        &[PHRASE],
    );
    assert!(ok && said.contains("is founded"), "{said}");
    let entries = register(&at).entries.len();
    // His rights appointed anew are no scope of the register's.
    let (ok, said) = common::run_as(
        &at,
        &ben,
        &["admin", "set", "carl", "--right=diagnostics"],
        &[PHRASE],
    );
    assert!(ok && !said.contains("logs the"), "{said}");
    assert!(carl.exists());
    // Ada is in the file, and not in the register Ben founded: her renewal,
    // and her removal of Carl, log nothing.
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        ok && said.contains("Key renewed") && !said.contains("holds the renewed key"),
        "{said}"
    );
    let (ok, said) = run(&at, &["admin", "remove", "carl"], &[PHRASE]);
    assert!(ok && !said.contains("logs the"), "{said}");
    assert_eq!(register(&at).entries.len(), entries);

    // Ben's own key, which he takes out of the list himself, having
    // admitted nobody: the register logs its removal once the file no
    // longer lists it.
    let ben_public = opened(&ben).public().expect("public");
    let (ok, said) = common::run_as(&at, &ben, &["admin", "remove", "ben"], &[PHRASE]);
    assert!(ok && said.contains("logs the removal"), "{said}");
    let read = register(&at);
    assert_eq!(read.entries.len(), entries + 1);
    assert_eq!(
        read.register
            .administrator(&ben_public)
            .map(|administrator| administrator.standing),
        Some(Standing::Removed)
    );
}

/// Milliseconds since the epoch, now: when a writer of the test's own logs.
fn milliseconds_now() -> u64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970");
    u64::try_from(since.as_millis()).expect("counted")
}

/// `enrol`, on every machine of the project.
fn enrol() -> Grants {
    Grants::new(vec![Grant {
        right: Right::Enrol,
        scope: Scope::Project,
    }])
    .expect("grants")
}

#[test]
fn the_register_names_the_recovery_key_at_its_founding_and_at_every_replacement() {
    let at = administered_project("recovery-named", "");
    // Ben, in the file before the register is: admitted by a recovery key
    // made before it, which nothing logs then.
    let zero = recovery_made(&at, "zero.txt");
    appointed(&at, "ben", "full", &zero);
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    // The register's founding names the key the file names.
    let named = printed(&at, "zero.txt").public().expect("public");
    assert_eq!(register(&at).register.recovery(), Some(&named));

    // Replaced where the register is: an act of its own names it.
    let first = at.join("first.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "rotate", "recovery", "--recovery-key-output", &first],
        &[PHRASE],
    );
    assert!(ok && said.contains("logs the recovery"), "{said}");
    let named = printed(&at, "first.txt").public().expect("public");
    assert_eq!(register(&at).register.recovery(), Some(&named));
    assert_eq!(recovery(&at), Some(named));

    // An act the recovery key signs: laptop locked by it.
    let mut kept = writer(&at, &common::administrator_key(&at));
    let (laptop, _) = kept
        .register()
        .named("laptop", &[Subject::Device])
        .expect("admitted");
    let lock = Act {
        project: "office".to_owned(),
        kind: Kind::Lock,
        id: ActId::new().expect("an id"),
        subject: Subject::Device,
        about: *laptop,
        body: Body::Bare,
    };
    let signed = lock
        .signed(printed(&at, "first.txt").key())
        .expect("signed");
    kept.offer(
        signed,
        milliseconds_now(),
        &atomos_brake::limits::Limits::default(),
    )
    .expect("logged");
    drop(kept);

    // Replaced: named anew, and what the key before signed replays from
    // the log alone.
    let second = at.join("second.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-output",
            &second,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("logs the recovery"), "{said}");
    let read = register(&at);
    let named = printed(&at, "second.txt").public().expect("public");
    assert_eq!(read.register.recovery(), Some(&named));
    assert_eq!(recovery(&at), Some(named));
    assert_eq!(standing_of(&at, "laptop"), Standing::Locked);

    // Replaced as Ben leaves: named anew, and his removal -- a key the
    // register does not list -- logs nothing.
    let third = at.join("third.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "remove",
            "ben",
            "--rotate-recovery",
            "--recovery-key-output",
            &third,
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("logs the recovery") && !said.contains("logs the removal"),
        "{said}"
    );
    let read = register(&at);
    let named = printed(&at, "third.txt").public().expect("public");
    assert_eq!(read.register.recovery(), Some(&named));
    let recoveries = read
        .entries
        .iter()
        .filter(|entry| entry.act.act().kind == Kind::Recovery)
        .count();
    assert_eq!(recoveries, 4);
}

/// Every directory below the register's in `at` -- its log's, not its
/// staging -- set to `bits`: a log nothing more is appended to, beside a
/// directory that is written still.
fn log_directories(at: &Path, bits: u32) {
    fn each(directory: &Path, bits: u32) {
        for entry in std::fs::read_dir(directory).expect("listed") {
            let path = entry.expect("an entry").path();
            let hidden = path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('.'));
            if path.is_dir() && !hidden {
                each(&path, bits);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "made here: the test gives its own project's directories a mode"
                )]
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bits))
                    .expect("set");
            }
        }
    }
    each(&at.join("atomos.project.register"), bits);
}

#[test]
fn an_act_the_register_could_not_log_once_the_file_was_written_is_logged_by_the_next_command() {
    let at = administered_project("pending-finished", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let entries = register(&at).entries.len();

    // The log takes nothing more: the act naming the recovery key is
    // judged and kept pending, the files are written, and the log refuses
    // it -- the key said all the same.
    log_directories(&at, 0o555);
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    log_directories(&at, 0o755);
    assert!(!ok && said.contains("Recovery key made"), "{said}");
    let made = recovery(&at).expect("the file names it");
    let pending = at.join("atomos.project.register/pending");
    let kept = std::fs::read_to_string(&pending).expect("kept pending");
    let read = register(&at);
    assert_eq!(
        (read.entries.len(), read.register.recovery()),
        (entries, None)
    );

    // The next command that writes the register logs it first.
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(ok && said.contains("logs the recovery"), "{said}");
    assert!(!pending.exists());
    let read = register(&at);
    assert_eq!(read.entries.len(), entries + 2);
    assert_eq!(read.register.recovery(), Some(&made));

    // One left after it was logged -- a run cut short before it took it
    // away -- is taken away, and not logged again.
    std::fs::write(&pending, kept).expect("written back");
    let (ok, said) = decided(&at, "unlock", "laptop");
    assert!(
        ok && !said.contains("logs the recovery") && !said.contains("discarded"),
        "{said}"
    );
    assert!(!pending.exists());
    assert_eq!(register(&at).entries.len(), entries + 3);
}

#[test]
fn a_pending_act_the_project_s_file_does_not_say_is_discarded_and_said() {
    let at = administered_project("pending-discarded", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let ada = opened(&common::administrator_key(&at));
    let read = register(&at);
    let about = read.register.key_id(&ada.public().expect("public"));
    let stranger = atomos_vault::administrator::PrivateKey::generate()
        .expect("a key")
        .public()
        .expect("public");
    let named = read.register.key_id(&stranger);
    let pending = at.join("atomos.project.register/pending");

    // Each as a run cut short before the file was written leaves it: a
    // scope the file does not give, a removal of a key it lists, a recovery
    // key it does not name, and an act nothing keeps pending.
    let acts = [
        act(Kind::Scope, about, Body::Scope(enrol().into())),
        act(Kind::Removal, about, Body::Bare),
        act(Kind::Recovery, named, Body::Recovery(stranger)),
        act(Kind::Suspend, about, Body::Bare),
    ];
    for (verb, act) in ["lock", "unlock", "lock", "unlock"].into_iter().zip(acts) {
        let before = register(&at);
        let id = act.id;
        let signed = act.signed(&ada).expect("signed");
        std::fs::write(&pending, signed.text()).expect("kept pending");
        let (ok, said) = decided(&at, verb, "laptop");
        assert!(ok && said.contains("is discarded"), "{said}");
        assert!(!pending.exists());
        let read = register(&at);
        assert!(!read.register.holds(&id));
        assert_eq!(read.entries.len(), before.entries.len() + 1);
        assert!(
            read.register
                .administrators()
                .eq(before.register.administrators()),
            "{:?}",
            read.register.administrators().collect::<Vec<_>>()
        );
        assert_eq!(read.register.recovery(), None);
    }

    // One that does not read is refused, and nothing is decided.
    std::fs::write(&pending, "no act\n").expect("written");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        !ok && said.contains("holds no act of the register's"),
        "{said}"
    );
    assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
}

#[test]
fn a_pending_act_another_command_holds_is_left_to_it_and_never_written_over() {
    let at = administered_project("pending-held", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let ada = opened(&common::administrator_key(&at));
    let about = register(&at)
        .register
        .key_id(&ada.public().expect("public"));
    let pending = at.join("atomos.project.register/pending");
    // Another command's act, pended and held while it writes the project's
    // file: the next command's start leaves it, as its own command logs it.
    let signed = act(Kind::Scope, about, Body::Scope(enrol().into()))
        .signed(&ada)
        .expect("signed");
    std::fs::write(&pending, signed.text()).expect("kept pending");
    let held = atomos_syscall_process::locked::Locked::exclusive(
        std::fs::File::open(&pending).expect("opened"),
    )
    .expect("held");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(ok && !said.contains("discarded"), "{said}");
    assert_eq!(
        std::fs::read_to_string(&pending).expect("left"),
        signed.text()
    );
    // A command whose act is to be pended meanwhile is refused, and nothing
    // of it is written: neither its act over the other nor the project's
    // file.
    let paper = at.join("paper.txt").display().to_string();
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("read");
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("another command's act of the register waits in")
            && said.contains("nothing was written"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("read"),
        project
    );
    assert_eq!(
        std::fs::read_to_string(&pending).expect("left"),
        signed.text()
    );
    // Let go -- its command cut short -- it is the next command's to
    // finish: discarded, as the file does not say it.
    drop(held);
    let (ok, said) = decided(&at, "unlock", "laptop");
    assert!(ok && said.contains("is discarded"), "{said}");
    assert!(!pending.exists());
}

#[test]
fn the_velocity_brake_refuses_a_list_act_before_the_file_is_written() {
    let at = administered_project(
        "braked-list",
        "brake:\n  project:\n    administrator_removals: [1/h, 1/d]\n",
    );
    let paper = recovery_made(&at, "paper.txt");
    let carl = appointed(&at, "carl", "full", &paper);
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");

    // Carl, an owner of the file, holds `enrol` alone in the register, and
    // Dave a key removed this hour: each granted, and Dave's removed, by the
    // recovery key beside the one administrator (Q-480), as the command
    // line does not without a plane.
    let carl_public = opened(&carl).public().expect("public");
    let dave = atomos_vault::administrator::PrivateKey::generate()
        .expect("a key")
        .public()
        .expect("public");
    let mut kept = writer(&at, &common::administrator_key(&at));
    let listed = kept.register();
    let seeded = atomos_vault::administrator::seed::Seed::generate()
        .expect("a seed")
        .identity()
        .and_then(|identity| identity.public())
        .expect("its keys");
    let granted = |(person, key): (u8, &PublicKey)| {
        act(
            Kind::Grant,
            listed.key_id(key),
            Body::Grant {
                person: atomos_register::act::Person([person; 16]),
                key: key.clone(),
                seeded: seeded.clone(),
                expires: Day::at(4_102_444_800),
                rights: enrol().into(),
            },
        )
    };
    let acts = [
        granted((3, &carl_public)),
        granted((4, &dave)),
        act(Kind::Removal, listed.key_id(&dave), Body::Bare),
    ];
    let recovery = printed(&at, "paper.txt");
    for act in acts {
        let signed = act.signed(recovery.key()).expect("signed");
        kept.offer(
            signed,
            milliseconds_now(),
            &atomos_brake::limits::Limits::default(),
        )
        .expect("logged");
    }
    drop(kept);
    let before = files(&at);
    let entries = register(&at).entries.len();

    // His own removal, alone and without `full`, past the project's limit
    // of one an hour: refused before the file is written.
    let (ok, said) = common::run_as(&at, &carl, &["admin", "remove", "carl"], &[PHRASE]);
    assert!(
        !ok && said.contains("refuses the removal") && said.contains("velocity brake"),
        "{said}"
    );
    assert_eq!(files(&at), before);
    assert_eq!(register(&at).entries.len(), entries);
    assert!(!at.join("atomos.project.register/pending").exists());
}

/// The names of the entries of the project's vault in `at`, read in the
/// clear, as a push reads them.
fn vault_names(at: &Path) -> Vec<String> {
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    atomos_vault::project::read(&written)
        .expect("a vault")
        .names()
        .map(str::to_owned)
        .collect()
}

/// The seed the project's vault in `at` keeps as `entry`, opened with the
/// administrator's key.
fn seed(at: &Path, entry: &str) -> [u8; 32] {
    let vault = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let ada = opened(&common::administrator_key(at));
    let open = atomos_vault::project::Vault::open(&vault, &ada).expect("it opens");
    let held = open.get(entry).expect("the seed");
    held.expose_secret().try_into().expect("32 bytes")
}

/// Whether `said` is the refusal of the register of `office` lost: its
/// directory, `atomos.project.register`, `what`.
fn lost(said: &str, what: &str) -> bool {
    said.contains("the admission register of office is lost: ")
        && said.contains(&format!(
            "atomos.project.register {what}, and the project's vault "
        ))
        && said.contains("keeps register_checkpoint, so a register was begun")
        && said.contains("Until it is put back, nothing is pushed to any machine")
        && said.contains("No command begins a new register in its place")
}

/// Verifies: D-20261225-0413-3, 0379. Technique: state-transition. Oracle:
/// specification.
///
/// A machine locked, to be wiped or revoked, and the register's directory taken
/// away: every act refused with exit 1 -- the one that would end its
/// standing, its rehearsal, an admission -- saying the register lost, and
/// nothing begun in its place; put back whole: the machine stands as the
/// register left it, and its standing is ended as before.
#[test]
fn a_register_taken_away_refuses_every_act_until_it_is_put_back_as_it_left_its_machines() {
    for (decided_first, standing, ended) in [
        (&["lock"][..], Standing::Locked, &["unlock"][..]),
        (
            &["lock", "wipe"][..],
            Standing::WipeOrdered,
            &["revoke", "lift"][..],
        ),
        (&["revoke"][..], Standing::Revoked, &["lift"][..]),
    ] {
        let at = administered_project(&format!("lost-{}", standing.word().replace(' ', "-")), "");
        let (ok, said) = admit_machine(&at, "laptop", "endpoint");
        assert!(ok, "{said}");
        for verb in decided_first {
            let (ok, said) = decided(&at, verb, "laptop");
            assert!(ok, "{said}");
        }
        let root = at.join("atomos.project.register");
        let aside = at.join("register-aside");
        replacement::moved(Name::path(&root), Name::path(&aside), Existing::Refused)
            .expect("taken away");
        let gw = identity(&at, "gw");
        for arguments in [
            vec!["device", ended[0], "laptop"],
            vec!["device", ended[0], "-n", "laptop"],
            vec!["device", "admit", "gw", "--identity", gw.as_str()],
        ] {
            let (code, said) = common::exited_as(
                &at,
                &common::administrator_key(&at),
                arguments.as_slice(),
                &[PHRASE],
            );
            assert_eq!(code, Some(1), "{arguments:?}: {said}");
            assert!(lost(&said, "is not there"), "{arguments:?}: {said}");
            assert!(!root.exists(), "{arguments:?}");
        }
        assert!(vault_names(&at).contains(&"register_checkpoint".to_owned()));

        replacement::moved(Name::path(&aside), Name::path(&root), Existing::Refused)
            .expect("put back");
        assert_eq!(standing_of(&at, "laptop"), standing);
        for verb in ended {
            let (ok, said) = decided(&at, verb, "laptop");
            assert!(ok, "{said}");
        }
        assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
    }
}

/// Verifies: D-20261225-0413-3, 0379. Technique: decision-table. Oracle:
/// specification.
///
/// What the project holds tells a register never begun from one lost,
/// never the directory alone: no seed and no directory, an act finds no
/// machine and makes nothing; the seed and no log, the register lost; a
/// register the vault keeps no seed for -- a vault of before it -- read,
/// and written by nobody until the vault that keeps its seed is back: each
/// act, its rehearsal too, refused once the vault its key opens says the
/// register was begun with another vault (brief registerbegunsealed item
/// 2; review 2, finding 1) -- never only that the names cannot tell.
#[test]
fn a_register_is_told_lost_from_never_begun_by_the_vault_s_seed() {
    let at = administered_project("seeded", "");
    let root = at.join("atomos.project.register");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        !ok && said.contains("admits no machine named laptop"),
        "{said}"
    );
    assert!(!root.exists());
    assert!(
        !vault_names(&at)
            .iter()
            .any(|name| name.starts_with("register_checkpoint"))
    );
    let vault = at.join("atomos.project.vault");
    let unseeded_vault = std::fs::read(&vault).expect("the vault of before its seed");
    // No seed, and a directory of a verifier and no log, or of a log and no
    // verifier: begun with another vault, no act on it, nor one begun.
    let other = key::Composite::new(
        &atomos_register::checkpoint::origin("office"),
        &atomos_secret::Key::new(Box::new([9; 32])),
    )
    .expect("a key");
    let others = key::Verifier::of(&other).expect("its verifier").write();
    std::fs::create_dir(&root).expect("made");
    std::fs::write(root.join("verifier"), format!("{others}\n")).expect("written");
    // Read from the vault the key opens, whose seal holds: begun with
    // another vault, said as such.
    let unseeded = |said: &str| {
        said.contains("holds a register the project's vault ")
            && said.contains("keeps no register_checkpoint for: it was begun with another vault")
    };
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(!ok && unseeded(&said), "{said}");
    assert!(!root.join("checkpoint").exists());
    std::fs::remove_file(root.join("verifier")).expect("taken away");
    drop(Kept::open(&root, other, "office").expect("a log"));
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(!ok && unseeded(&said), "{said}");
    std::fs::remove_dir_all(&root).expect("taken away");
    assert!(
        !vault_names(&at)
            .iter()
            .any(|name| name.starts_with("register_checkpoint"))
    );

    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    // Its log's head taken away: lost.
    let head = root.join("checkpoint");
    let kept_head = std::fs::read(&head).expect("the head");
    std::fs::remove_file(&head).expect("taken away");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(!ok && lost(&said, "holds no log"), "{said}");
    std::fs::write(&head, kept_head).expect("put back");

    // The vault of before its seed: the register reads, and no act is
    // logged in it.
    let sealed = put_back(&vault, &unseeded_vault);
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(!ok && unseeded(&said), "{said}");
    // Its rehearsal too, which asks for no key: refused as the names the
    // vault keeps in the clear tell it, naming what tells.
    let (ok, said) = run(&at, &["device", "lock", "-n", "laptop"], &[PHRASE]);
    assert!(
        !ok && said.contains("keep no register_checkpoint for it")
            && said.contains("`atomos vault verify`, which opens the vault, tells which"),
        "{said}"
    );
    assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);

    // The seed beside the seed of one being begun -- begun all the same,
    // so the register taken away is lost -- is register.rs's own test
    // (`the_seed_beside_a_begun_one_is_a_register_begun`): no command
    // writes such a vault, and a test lays one only through the vault's
    // guard.
    std::fs::write(&vault, sealed).expect("written back");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(ok, "{said}");
    assert_eq!(standing_of(&at, "laptop"), Standing::Locked);
}

/// Verifies: the brief registerbegunsealed, items 2 and 3 (review 2,
/// finding 1). Technique: decision-table. Oracle: specification.
///
/// A register directory beside a vault whose names keep no seed, refused
/// as what it is to each who asks: an owner, whose key opens the vault,
/// hears it was begun with another vault -- the opened vault tells -- never
/// that the names cannot tell; Carl, appointed to `lock`, whose key never
/// opens the vault, hears that the names cannot tell the two apart and that
/// `atomos vault verify` tells. Nothing is written either way.
#[test]
fn a_directory_the_vault_keeps_no_seed_for_is_refused_as_the_asker_s_key_can_tell() {
    let at = administered_project("asker", "");
    let paper = recovery_made(&at, "paper.txt");
    let carl = appointed(&at, "carl", "lock", &paper);
    let root = at.join("atomos.project.register");
    let other = key::Composite::new(
        &atomos_register::checkpoint::origin("office"),
        &atomos_secret::Key::new(Box::new([9; 32])),
    )
    .expect("a key");
    drop(Kept::open(&root, other, "office").expect("a log"));
    let before = files(&at);
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(
        !ok && said.contains("holds a register the project's vault ")
            && said.contains("keeps no register_checkpoint for: it was begun with another vault"),
        "{said}"
    );
    let (ok, said) = common::run_as(&at, &carl, &["device", "lock", "laptop"], &[PHRASE]);
    assert!(
        !ok && said.contains("holds a register, and the names the project's vault ")
            && said.contains(
                "keeps in the clear keep no register_checkpoint for it: it was begun with another \
                 vault, or the name was taken out of this one, which breaks its seal -- `atomos \
                 vault verify`, which opens the vault, tells which"
            ),
        "{said}"
    );
    assert!(files(&at) == before, "a file was written");
}

/// Verifies: the brief registerbegunsealed, item 2 (interdiff review 1,
/// finding 1). Technique: decision-table. Oracle: specification.
///
/// A register directory beside a vault whose names keep no seed, met by a
/// rehearsal -- `atomos admin set --dry-run` and `atomos key create
/// recovery --dry-run`, which never open the key, so never open the vault
/// -- refused as what a command that cannot tell says: that the
/// names cannot tell whether it was begun with another vault or the vault's
/// seal is broken, and that `atomos vault verify` tells; nothing is written.
/// With the directory taken away, each rehearses -- handed where the key's
/// passphrase comes from, as its run would be (CLI-060) -- and says that
/// the names cannot tell whether a register was begun, naming `atomos
/// vault verify` (interdiff review 2, finding 1); with the register begun,
/// each says the summary of what it would do alone.
#[test]
fn a_rehearsal_beside_a_directory_the_vault_keeps_no_seed_for_names_the_command_that_tells() {
    // The recovery key's rehearsal where the project has none; the
    // appointment's of carl, whom the recovery key admitted beside ada, as
    // a project without a plane has one administrator (D-20261229-2152-16).
    let at = administered_project("rehearsal-untold", "");
    let create = ["key", "create", "recovery", "--dry-run"];
    rehearsed_beside_a_directory_untold(&at, &create, "Recovery key would be made");
    let at = administered_project("rehearsal-untold-set", "");
    let paper = recovery_made(&at, "paper.txt");
    appointed(&at, "carl", "lock", &paper);
    let set = ["admin", "set", "carl", "--right=diagnostics", "--dry-run"];
    rehearsed_beside_a_directory_untold(&at, &set, "Administrator would be appointed anew");
}

/// `rehearsal`, a command's rehearsal in the project in `at` whose summary
/// is `title`: refused beside a register directory the vault's names keep
/// no seed for, naming `atomos vault verify`; with the directory taken
/// away, rehearsed and saying that the names cannot tell whether a register
/// was begun; with the register begun, the summary alone. Nothing is
/// written before the register is begun.
fn rehearsed_beside_a_directory_untold(at: &Path, rehearsal: &[&str], title: &str) {
    let root = at.join("atomos.project.register");
    let other = key::Composite::new(
        &atomos_register::checkpoint::origin("office"),
        &atomos_secret::Key::new(Box::new([9; 32])),
    )
    .expect("a key");
    drop(Kept::open(&root, other, "office").expect("a log"));
    let before = files(at);
    let untold = |said: &str| {
        said.contains("holds a register, and the names the project's vault ")
            && said.contains(
                "keeps in the clear keep no register_checkpoint for it: it was begun with another \
                 vault, or the name was taken out of this one, which breaks its seal -- `atomos \
                 vault verify`, which opens the vault, tells which",
            )
    };
    let (ok, said) = run(at, rehearsal, &[]);
    assert!(!ok && untold(&said), "{said}");
    assert!(files(at) == before, "a file was written");

    // No directory, and still names that cannot tell whether a register
    // was begun: none begun, or its seed's name and directory taken away,
    // which the act refuses as lost. It rehearses, and says so.
    std::fs::remove_dir_all(&root).expect("taken away");
    let noted = |said: &str| {
        said.contains("began an admission register cannot be told without the administrator's key")
            && said.contains(
                "keep no register_checkpoint -- none ever begun, or the name taken out of the \
                 vault, which only the vault opened, its seal checked, tells apart. `atomos vault \
                 verify` tells which, as the act does once the key opens the vault",
            )
    };
    let (ok, said) = run(at, rehearsal, &[PHRASE]);
    assert!(ok && said.contains(title) && noted(&said), "{said}");
    assert!(files(at) == before, "a file was written");

    // A vault that keeps the seed's name: the rehearsal says what the act
    // would do, every line of it the summary's.
    let (ok, said) = admit_machine(at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let (ok, said) = run(at, rehearsal, &[PHRASE]);
    assert!(
        ok && said.starts_with(&format!("\u{250c}\u{2500} {title} "))
            && said
                .lines()
                .all(|line| line.starts_with(['\u{250c}', '\u{2502}', '\u{2514}'])),
        "{said}"
    );
}

/// The bytes of the project's file, its vault and the administrator's key
/// in `at`: what a refused command leaves as it was.
fn administered_files(at: &Path) -> Vec<Vec<u8>> {
    [
        "atomos.project.yaml",
        "atomos.project.vault",
        ".administrator/id_atomos",
    ]
    .iter()
    .map(|file| std::fs::read(at.join(file)).expect("read"))
    .collect()
}

/// The project's vault `vault` put back as `before` held it -- a vault
/// from before the register's first act, copied whole as a person would
/// restore one, never sealed here. What it held, to write it back with.
fn put_back(vault: &Path, before: &[u8]) -> Vec<u8> {
    let sealed = std::fs::read(vault).expect("the vault");
    std::fs::write(vault, before).expect("put back");
    sealed
}

/// Verifies: D-20261225-0413-3. Technique: state-transition. Oracle:
/// specification.
///
/// A renewal of the administrator's key where the register is lost --
/// refused before the passphrase is asked (none is typed) -- or where the
/// vault keeps no seed for the register there, one that lists the key it
/// renews -- refused once the vault the key opens says it was begun with
/// another vault -- is refused before anything is written: the key, the
/// vault and the project's file as they were, as the register could not
/// log it; and at once, never waiting for the vault's lock the renewal
/// holds -- within the run's own bound ([`run`]), below that wait. With
/// the register and the vault put back, it renews the key and logs it.
#[test]
fn a_renewal_is_refused_before_anything_is_asked_while_the_register_takes_no_act() {
    let at = administered_project("renewal-lost", "");
    let vault = at.join("atomos.project.vault");
    let unseeded_vault = std::fs::read(&vault).expect("the vault of before its seed");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let root = at.join("atomos.project.register");
    let aside = at.join("register-aside");
    replacement::moved(Name::path(&root), Name::path(&aside), Existing::Refused)
        .expect("taken away");
    let before = administered_files(&at);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[]);
    assert!(!ok && lost(&said, "is not there"), "{said}");
    assert!(before == administered_files(&at), "a file was written");
    assert!(!root.exists());
    replacement::moved(Name::path(&aside), Name::path(&root), Existing::Refused).expect("put back");

    let sealed = put_back(&vault, &unseeded_vault);
    let before = administered_files(&at);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        !ok && said.contains("keeps no register_checkpoint for: it was begun with another vault"),
        "{said}"
    );
    assert!(before == administered_files(&at), "a file was written");
    std::fs::write(&vault, sealed).expect("written back");

    let entries = register(&at).entries.len();
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let read = register(&at);
    assert_eq!(read.entries.len(), entries + 1);
    assert_eq!(read.entries[entries].act.act().kind, Kind::Renewal);
}

/// Verifies: D-20261225-0413-3. Technique: state-transition. Oracle:
/// specification.
///
/// Every command that may log in the register while it is lost --
/// `atomos admin set`, its rehearsal, and `atomos admin remove`, `atomos
/// key create recovery` and `atomos key rotate recovery` -- is refused
/// before the passphrase is asked (none is typed) and before a word of a
/// new recovery key is shown or its paper written, every file as it was;
/// put back, the recovery key is made and logged. Ben, whom that key
/// admits beside ada -- a project without a plane has one administrator,
/// and a second in its file is the recovery key's (D-20261229-2152-16) --
/// is then neither set nor removed by her while it is lost.
#[test]
fn the_list_s_acts_and_the_recovery_key_are_refused_before_anything_is_asked_while_it_is_lost() {
    let at = administered_project("list-lost", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let root = at.join("atomos.project.register");
    let aside = at.join("register-aside");
    let away = || {
        replacement::moved(Name::path(&root), Name::path(&aside), Existing::Refused)
            .expect("taken away");
    };
    let back = || {
        replacement::moved(Name::path(&aside), Name::path(&root), Existing::Refused)
            .expect("put back");
    };
    let refused = |arguments: &[&str]| {
        let before = administered_files(&at);
        let (code, said) = common::exited_as(&at, &common::administrator_key(&at), arguments, &[]);
        assert_eq!(code, Some(1), "{arguments:?}: {said}");
        assert!(lost(&said, "is not there"), "{arguments:?}: {said}");
        assert!(
            before == administered_files(&at),
            "{arguments:?}: a file was written"
        );
        assert!(!root.exists(), "{arguments:?}");
    };
    let first = at.join("first.txt").display().to_string();
    away();
    refused(&["key", "create", "recovery", "--recovery-key-output", &first]);
    assert!(!at.join("first.txt").exists());
    back();

    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &first],
        &[PHRASE],
    );
    assert!(ok && said.contains("logs the recovery"), "{said}");
    let second = at.join("second.txt").display().to_string();
    away();
    refused(&[
        "key",
        "rotate",
        "recovery",
        "--recovery-key-output",
        &second,
    ]);
    assert!(!at.join("second.txt").exists());
    back();
    assert_eq!(register(&at).register.recovery(), recovery(&at).as_ref());

    let ben = appointed(&at, "ben", "lock", &first);
    assert!(ben.exists());
    away();
    refused(&["admin", "set", "ben", "--right=full"]);
    refused(&["admin", "set", "ben", "--right=full", "--dry-run"]);
    refused(&["admin", "remove", "ben"]);
    back();
}

/// Verifies: D-20261225-0413-3. Technique: specification-based. Oracle:
/// the brief's item 5.
///
/// The manual page of `atomos device` says what a register lost is, that
/// every push and act is refused, and the way back.
#[test]
fn the_device_manual_says_a_lost_register_refuses_every_push_and_act_and_the_way_back() {
    let at = Workspace::new("register-manual");
    let (ok, said) = run(&at, &["device", "--help"], &[]);
    assert!(ok, "{said}");
    let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
    for part in [
        "its verifier or its log is not there, the register is lost (D-20261225-0413-3)",
        "Every push, to any machine, and every act of the register, its rehearsal too, is \
         refused with exit 1 until the directory is put back whole from the newest copy the \
         project keeps, its version control or another copy of it",
        "a machine the register holds as locked, to be wiped or revoked stays so, and no \
         command begins a new register in its place",
    ] {
        assert!(said.contains(part), "{said}");
    }
}

/// Verifies: D-20261225-0413-3. Technique: fault-injection. Oracle:
/// specification.
///
/// A first write cut short at each step of its order -- the seed kept as
/// begun and the directory not made (a link to nowhere in its place); the
/// directory made and no head or verifier in it; the head signed and no
/// verifier; the verifier kept and the seed not renamed -- is read as no
/// register and finished by the next write with the seed it was begun
/// with, never taken for a loss; begun and then taken away, it is lost.
#[test]
fn a_first_write_cut_short_is_finished_by_the_next_and_a_begun_register_taken_away_is_lost() {
    let begun = |at: &Path| {
        let names = vault_names(at);
        (
            names.contains(&"register_checkpoint_begun".to_owned()),
            names.contains(&"register_checkpoint".to_owned()),
        )
    };
    let no_register = |at: &Path| {
        let (ok, said) = decided(at, "lock", "laptop");
        assert!(
            !ok && said.contains("admits no machine named laptop"),
            "{said}"
        );
    };
    for name in ["begun-made", "begun-headed"] {
        let at = administered_project(name, "");
        let root = at.join("atomos.project.register");
        // Cut before the directory is made: a link to nowhere where it is
        // to be, which a reader takes for nothing there and no directory
        // can be made at.
        std::os::unix::fs::symlink(at.join("nowhere"), &root).expect("a link");
        let (ok, said) = admit_machine(&at, "laptop", "endpoint");
        assert!(!ok && said.contains("beginning the register in"), "{said}");
        assert_eq!(begun(&at), (true, false));
        std::fs::remove_file(&root).expect("out of the way");
        no_register(&at);
        let seeded = seed(&at, "register_checkpoint_begun");
        if name == "begun-made" {
            // Cut as the directory is made, before its head and verifier.
            std::fs::create_dir(&root).expect("made");
            no_register(&at);
        } else {
            // Cut after the head is signed, before the verifier is kept;
            // then after it is kept, before the seed is renamed.
            let signer = key::Composite::new(
                &atomos_register::checkpoint::origin("office"),
                &atomos_secret::Key::new(Box::new(seeded)),
            )
            .expect("the checkpoint key");
            let verifier = key::Verifier::of(&signer).expect("its verifier").write();
            drop(Kept::open(&root, signer, "office").expect("the head"));
            no_register(&at);
            std::fs::write(root.join("verifier"), format!("{verifier}\n")).expect("kept");
            no_register(&at);
        }
        assert_eq!(begun(&at), (true, false));
        let (ok, said) = admit_machine(&at, "laptop", "endpoint");
        assert!(ok && said.contains("is founded"), "{said}");
        assert_eq!(begun(&at), (false, true));
        assert_eq!(seed(&at, "register_checkpoint"), seeded);
        assert_eq!(standing_of(&at, "laptop"), Standing::Admitted);
        assert_eq!(register(&at).entries.len(), 2);

        // Begun, and taken away: lost, and nothing begun again.
        replacement::moved(
            Name::path(&root),
            Name::path(&at.join("register-aside")),
            Existing::Refused,
        )
        .expect("taken away");
        let (ok, said) = admit_machine(&at, "gw", "endpoint");
        assert!(!ok && lost(&said, "is not there"), "{said}");
        assert!(!root.exists());
    }
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle: the
/// coordinator's ruling of 2026-12-29 on the register's entries in the
/// project's vault.
///
/// The register's seed is deleted, renamed and overwritten by no vault
/// command -- each refused before anything is asked, saying why and that
/// no command ends or resets a register, the vault as it was -- while an
/// ordinary entry is set, renamed and deleted as ever.
#[test]
fn the_vault_command_refuses_to_delete_rename_or_overwrite_the_register_s_seed() {
    let at = administered_project("seed-kept", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let kept = |said: &str| {
        said.contains(
            "\"register_checkpoint\": atomos keeps this entry for the project's register; \
             deleting it would make the register read as never begun",
        ) && said.contains("No command ends or resets a register")
    };
    let vault = at.join("atomos.project.vault");
    let before = std::fs::read(&vault).expect("the vault");
    for arguments in [
        &["vault", "delete", "register_checkpoint"][..],
        &["vault", "rename", "register_checkpoint", "kept"][..],
        &["vault", "rename", "kept", "register_checkpoint"][..],
    ] {
        let (ok, said) = run(&at, arguments, &[PHRASE]);
        assert!(!ok && kept(&said), "{arguments:?}: {said}");
    }
    let (ok, said) = common::stored(&at, &["vault", "set", "register_checkpoint"], (PHRASE, "x"));
    assert!(!ok && kept(&said), "overwritten: {said}");
    assert!(
        before == std::fs::read(&vault).expect("the vault"),
        "the vault was written"
    );

    // An ordinary entry, as ever.
    let (ok, said) = common::stored(&at, &["vault", "set", "isp"], (PHRASE, "hunter2"));
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "rename", "isp", "uplink"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["vault", "delete", "uplink"], &[PHRASE]);
    assert!(ok && said.contains("Entry deleted"), "{said}");
    let names = vault_names(&at);
    assert!(
        names.contains(&"register_checkpoint".to_owned()),
        "{names:?}"
    );
    assert!(
        !names.iter().any(|name| name == "isp" || name == "uplink"),
        "{names:?}"
    );
}

/// Verifies: decision 0379. Technique: scenario. Oracle: specification.
///
/// A later version's grant, appended to the register as its writer
/// appends it, then a lock rehearsed and a lock logged by this version: as
/// the coordinator ruled on finding unknownright-1, the grant's right gives
/// nothing and is named, once a run by each command that reads the
/// register however often it reads it, and every act still reads and logs.
#[test]
fn a_right_a_later_version_granted_is_said_once_a_run_and_the_register_is_read_on() {
    let at = administered_project("unknown-right", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let ada = common::administrator_key(&at);
    let kept = writer(&at, &ada);
    let entry = kept.read().entries.len();
    let listed = kept.register();
    let signer = opened(&ada);
    let person = listed
        .administrator(&signer.public().expect("public"))
        .map(|administrator| administrator.person)
        .expect("ada is listed");
    // Ada's second key, granted `rollout` and `administer` on the images
    // laptops by a later version: the same person, so her key alone signs.
    let second = atomos_vault::administrator::PrivateKey::generate().expect("a key");
    let public = second.public().expect("public");
    let granted = act(
        Kind::Grant,
        listed.key_id(&public),
        Body::Grant {
            person,
            key: public.clone(),
            seeded: atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .and_then(|identity| identity.public())
                .expect("its keys"),
            expires: Day::at(4_102_444_800),
            rights: Grants::full().into(),
        },
    );
    drop(kept);
    let text = granted.signed(&signer).expect("signed").text();
    let text = text.replacen(
        "right full\n",
        "right rollout\nright administer images laptops\n",
        1,
    );
    appended(&at, &ada, &text);
    let warning = format!(
        "warning[register-right-unknown]: this version does not know the right `administer \
         images laptops` granted to {} at entry {entry}; it gives nothing here",
        public.fingerprint()
    );
    // Rehearsed, read once; logged, read again by the writer: said once.
    for arguments in [
        &["device", "lock", "laptop", "-n"][..],
        &["device", "lock", "laptop"],
    ] {
        let (ok, said) = run(&at, arguments, &[PHRASE]);
        assert!(ok, "{said}");
        assert_eq!(said.matches(&warning).count(), 1, "{said}");
    }
    let read = register(&at);
    assert_eq!(read.entries.len(), entry + 2);
    assert_eq!(standing_of(&at, "laptop"), Standing::Locked);
    let second = read.register.administrator(&public).expect("granted");
    assert_eq!(
        second.rights.known(),
        &Grants::new(vec![Grant {
            right: Right::Rollout,
            scope: Scope::Project,
        }])
        .expect("grants")
    );
    // A later version's scope of Ada's own key to `rollout` and a right
    // this version does not know (`full` stands alone in every catalogue):
    // her renewal, of the same rights, is refused before anything is
    // written.
    let own = act(
        Kind::Scope,
        read.register.key_id(&signer.public().expect("public")),
        Body::Scope(Grants::full().into()),
    );
    let text = own.signed(&signer).expect("signed").text();
    appended(
        &at,
        &ada,
        &text.replacen("right full\n", "right rollout\nright administer\n", 1),
    );
    let files = [at.join("atomos.project.yaml"), ada.clone()];
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|file| std::fs::read(file).expect("read"))
        .collect();
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "atomos {} does not know the right `administer` the act grants, and logs no act it \
             cannot judge whole",
            env!("CARGO_PKG_VERSION")
        )) && said.contains("and nothing was written"),
        "{said}"
    );
    let after: Vec<Vec<u8>> = files
        .iter()
        .map(|file| std::fs::read(file).expect("read"))
        .collect();
    assert_eq!(before, after);
    assert_eq!(register(&at).entries.len(), entry + 3);
}

/// `text`, an act of a later version's -- its `right` lines changed after
/// it was signed -- read, signed anew with the key `key` holds and appended
/// to the register in `at` as that version's writer appends it.
fn appended(at: &Path, key: &Path, text: &str) {
    let later = atomos_register::act::read(text.as_bytes()).expect("it reads");
    let later = later
        .act()
        .clone()
        .signed(&opened(key))
        .expect("signed anew");
    let root = at.join("atomos.project.register");
    let mut log = atomos_ledger::log::Log::open(
        atomos_ledger::store::Directory::open(&root).expect("the store"),
        checkpoint_key(at, key),
        &atomos_register::checkpoint::origin("office"),
    )
    .expect("the log");
    let logged = atomos_register::entry::Entry {
        logged: 1_798_206_842_000,
        alarms: Vec::new(),
        act: later,
    }
    .text();
    log.append(&[logged.as_bytes()], None).expect("appended");
}

/// Every file under `from` copied to `to`, a directory's whole: a copy of
/// the register as it stands, which a person may put back.
fn register_copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("made");
    for item in std::fs::read_dir(from).expect("listed") {
        let item = item.expect("an item");
        if item.file_type().expect("a type").is_dir() {
            register_copied(&item.path(), &to.join(item.file_name()));
        } else {
            std::fs::copy(item.path(), to.join(item.file_name())).expect("copied");
        }
    }
}

/// The register's directory in `at` taken away, and `from` put in its
/// place whole.
fn register_put_back(at: &Path, from: &Path) {
    let root = at.join("atomos.project.register");
    std::fs::remove_dir_all(&root).expect("taken away");
    register_copied(from, &root);
}

/// Verifies: the brief registerbegunsealed, the addendum of 2026-12-30
/// 03:37 (the second fresh reader of 0r, finding 2). Technique:
/// state-transition. Oracle: specification.
///
/// The register put back from before an administrator's removal -- Carl
/// granted `full` by the recovery key, then Carl's own removal, the register
/// copied between -- is refused by every command that signs, never read:
/// the vault keeps the register's checkpoint after the removal, which the
/// removal's own command kept there once it logged it. Brought back, the
/// register is read and written again.
#[test]
fn a_register_put_back_from_before_a_removal_is_refused_never_read() {
    let at = administered_project("putback", "");
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let carl = at.join(".carl/id_atomos");
    common::asks(&at, &carl, "carl", PHRASE);
    let fingerprint = opened(&carl).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "carl",
            "--recovery",
            "--recovery-key-file",
            &paper,
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("logs the grant"), "{said}");
    let root = at.join("atomos.project.register");
    let before = at.join("register-before-the-removal");
    register_copied(&root, &before);
    let (ok, said) = common::run_as(&at, &carl, &["admin", "remove", "carl"], &[PHRASE]);
    assert!(ok && said.contains("logs the removal"), "{said}");
    assert_eq!(register(&at).entries.len(), 5);
    let newest = at.join("register-newest");
    register_copied(&root, &newest);

    register_put_back(&at, &before);
    assert_eq!(register(&at).entries.len(), 4);
    let unchanged = files(&at);
    for verb in ["lock", "unlock"] {
        let (ok, said) = decided(&at, verb, "laptop");
        assert!(
            !ok && said.contains("the register of office is refused as it is held to the highest")
                && said.contains(
                    "the register shown holds 4 acts, and the highest checkpoint of it held 5: a \
                     copy of it older than its newest acts was put back, which undoes them"
                ),
            "{said}"
        );
    }
    assert_eq!(files(&at), unchanged);
    assert_eq!(register(&at).entries.len(), 4);

    register_put_back(&at, &newest);
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(ok, "{said}");
    assert_eq!(standing_of(&at, "laptop"), Standing::Locked);
}

/// The bytes of the key files of `key`, an administrator's key in `at`, and
/// whether the key before and one being put in place are kept beside it.
fn key_files(key: &Path) -> (Vec<u8>, bool, bool) {
    let beside = |suffix: &str| {
        let mut name = key.as_os_str().to_owned();
        name.push(suffix);
        std::path::PathBuf::from(name).exists()
    };
    (
        std::fs::read(key).expect("the key"),
        beside(".previous"),
        beside(".renewing"),
    )
}

/// Verifies: the brief registerbegunsealed, item 2 (the coordinator's
/// passphrase rule; the self-review's finding 1), and the coordinator's
/// ruling of 2026-12-31 on its review, option (a). Technique:
/// decision-table. Oracle: decision 0096, decision 0379 item 15.
///
/// An administrator without `full` the register lists -- Carl, granted
/// `lock` by the recovery key -- removing that entry or renewing that key
/// with Carl's own key is refused before anything is written: the key does
/// not open the vault that keeps the register's seed, so the act could not
/// be logged, and a key put away would stay listed. Each refusal names the
/// key and says that nothing was changed, and ends there: no command logs
/// such an act yet, and no roadmap row is a step a person can take
/// (clarity-r72 N72-3). The register, the vault, the project's file and
/// Carl's key stay as they were, and Carl is still listed.
#[test]
fn an_act_of_oneself_the_register_cannot_log_is_refused_before_anything_is_written() {
    let at = administered_project("unlogged", "");
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "create", "recovery", "--recovery-key-output", &paper],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let carl = at.join(".carl/id_atomos");
    common::asks(&at, &carl, "carl", PHRASE);
    let fingerprint = opened(&carl).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "carl",
            "--recovery",
            "--recovery-key-file",
            &paper,
            "--right=lock",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("logs the grant"), "{said}");
    let entries = register(&at).entries.len();
    let unchanged = (files(&at), key_files(&carl));
    for (arguments, act) in [
        (&["admin", "remove", "carl"][..], "your removal"),
        (
            &["key", "rotate", "administrator"][..],
            "the renewal of your key",
        ),
    ] {
        let (ok, said) = common::run_as(&at, &carl, arguments, &[PHRASE]);
        // The refusal whole, to its end: the key, the act, that nothing was
        // changed, and no word after.
        let refusal = format!(
            "the register of office lists your key {fingerprint}, and its acts are logged with \
             the seed its vault keeps, which your key -- not `full`'s -- does not open: {act} \
             could not be logged, so it is refused, and nothing was changed -- the key, the \
             project's file, its vault and the register are as they were"
        );
        assert!(
            !ok && said.lines().any(|line| line.trim_end().ends_with(&refusal)),
            "{arguments:?}: {said}"
        );
        assert!(
            (files(&at), key_files(&carl)) == unchanged,
            "{arguments:?}: a file was written"
        );
        assert_eq!(register(&at).entries.len(), entries);
    }
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("carl"), "{said}");
}

/// Verifies: the brief registerbegunsealed, item 2 (the coordinator's
/// passphrase rule: a read that cannot tell says exactly that and names
/// the command that can). Technique: example. Oracle: specification.
///
/// An administrator without `full` -- Carl, appointed to `lock` where no
/// device was admitted, so that the names the vault keeps in the clear keep
/// no register's seed -- renewing that key, then removing that entry, with
/// Carl's own key, which never opens the vault: whether a register was
/// begun cannot be told without the vault, and each act says so, that it
/// logged nothing in one, and that an owner's `atomos vault verify` tells
/// -- a renewal finished after a run cut short with the new key in place
/// among them.
#[test]
fn an_act_of_oneself_where_no_register_can_be_told_says_so_naming_what_tells() {
    let at = administered_project("untold", "");
    let paper = recovery_made(&at, "paper.txt");
    let carl = appointed(&at, "carl", "lock", &paper);
    assert!(
        !vault_names(&at).contains(&"register_checkpoint".to_owned()),
        "{:?}",
        vault_names(&at)
    );
    let renewing = at.join(".carl/id_atomos.renewing");
    for (arguments, act, done) in [
        (
            &["key", "rotate", "administrator"][..],
            "the renewal of your key",
            "Key renewed",
        ),
        (
            &["key", "rotate", "administrator"][..],
            "the renewal of your key",
            "Renewal finished, which a run cut short began",
        ),
        (&["admin", "remove", "carl"][..], "your removal", ""),
    ] {
        if done.starts_with("Renewal finished") {
            // A run cut short after the new key was put in place, before
            // the key being put in place was taken away.
            std::fs::copy(&carl, &renewing).expect("left behind");
        }
        let (ok, said) = common::run_as(&at, &carl, arguments, &[PHRASE]);
        assert!(
            ok && said.contains(done)
                && said.contains(
                "began an admission register cannot be told without the administrator's key: \
                 the names its vault keeps in the clear keep no register_checkpoint -- none \
                 ever begun, or the name taken out of the vault"
            ) && said.contains(&format!(
                "a register's acts are logged with a key that opens the vault, and {act} logged \
                 nothing in one -- an owner's `atomos vault verify`, which opens it, tells \
                 whether its seal holds"
            )),
            "{arguments:?}: {said}"
        );
    }
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && !said.contains("carl"), "{said}");
}

/// Verifies: the coordinator's cut of 2026-12-29 (findings.tsv
/// foldtrainp-0r-4; brief registerbegunsealed). Technique: error guessing.
/// Oracle: specification.
///
/// The register's entries' names taken out of the vault's file by hand and
/// the register's directory deleted -- whoever can write the project's
/// directory can do both -- are never a project that keeps no register:
/// every command that signs opens the vault, whose seal the names taken out
/// broke, and refuses it, saying why -- `atomos device admit` begins no
/// register in its place, `atomos device lock` and `atomos admin add`
/// change nothing -- and nothing is written. With the directory still
/// there, the names alone cannot tell it from a register begun with
/// another vault; `atomos device admit` refuses it once the vault is open,
/// for its broken seal (review 2, finding 1).
#[test]
fn names_edited_out_of_the_vault_and_the_register_deleted_begin_and_pass_nothing() {
    let at = administered_project("editedout", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let vault = at.join("atomos.project.vault");
    let text = std::fs::read_to_string(&vault).expect("the vault");
    let edited: String = text
        .lines()
        .filter(|line| !line.starts_with("register_checkpoint"))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_ne!(edited, text);
    std::fs::write(&vault, edited).expect("edited");
    let refused = |said: &str| {
        said.contains(
            "the project's vault is refused, and nothing of the admission register or the \
             project ledger is read from it",
        ) && said.contains("the vault does not match its own seal")
    };
    let files = administered_files(&at);
    let (ok, said) = admit_machine(&at, "gw", "infrastructure");
    assert!(!ok && refused(&said), "{said}");
    assert_eq!(administered_files(&at), files);
    std::fs::remove_dir_all(at.join("atomos.project.register")).expect("deleted");
    let (ok, said) = admit_machine(&at, "gw", "infrastructure");
    assert!(!ok && refused(&said), "{said}");
    let (ok, said) = decided(&at, "lock", "laptop");
    assert!(!ok && refused(&said), "{said}");
    // Its rehearsal asks for no key, so opens no vault: the names alone
    // cannot tell, and it says so, naming what tells.
    let (ok, said) = run(&at, &["device", "lock", "-n", "laptop"], &[PHRASE]);
    assert!(
        !ok && said
            .contains("began an admission register cannot be told without the administrator's key")
            && said.contains("`atomos vault verify` tells which"),
        "{said}"
    );
    assert!(!at.join("atomos.project.register").exists());
    assert_eq!(administered_files(&at), files);
}

/// Verifies: the brief registerbegunsealed, its addendum realuse-r15-7.
/// Technique: partition. Oracle: specification.
///
/// `atomos validate` after the register's first act calls none of the
/// entries the command line keeps in the vault for itself an entry kept for
/// nothing -- the register's seed and the checkpoint of it held, which the
/// vault's commands refuse to delete -- and still names, by its name, an
/// entry nobody refers to: each answer held whole to its golden (review 2,
/// finding 3), so that any warning added or reworded shows.
#[test]
fn validate_calls_no_entry_the_command_line_keeps_one_kept_for_nothing() {
    let at = administered_project("validated", "");
    let (ok, said) = admit_machine(&at, "laptop", "endpoint");
    assert!(ok, "{said}");
    let names = vault_names(&at);
    for kept in ["register_checkpoint", "register_checkpoint_held"] {
        assert!(names.contains(&kept.to_owned()), "{names:?}");
    }
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/register");
    let (ok, said) = validated_as_installed(&at);
    assert!(ok, "{said}");
    atomos_testkit::golden::held(
        golden.join("validate-after-admit.txt"),
        as_shown(&at, &said),
    );
    let (ok, said) = common::stored(
        &at,
        &["--yes", "vault", "set", "stale"],
        (PHRASE, "a secret"),
    );
    assert!(ok, "{said}");
    let (ok, said) = validated_as_installed(&at);
    assert!(ok, "{said}");
    atomos_testkit::golden::held(
        golden.join("validate-with-an-entry-nobody-reads.txt"),
        as_shown(&at, &said),
    );
}

/// `atomos validate .` in the project at `at`, run as a person who
/// installed atomos runs it ([`common::released::installed`]): atomos's own
/// programs beside it, so that what a build here lacks is the project's
/// alone -- its keys -- and the answer names no directory of this computer.
fn validated_as_installed(at: &Path) -> (bool, String) {
    let produced = atomos_testkit::run::Run::new(common::released::installed())
        .env(atomos_testkit::run::STATE_HOME, common::state())
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(at))
        .current_dir(at)
        .args(["validate", "."])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (produced.status.success(), common::said(&produced))
}

/// `said` in the project at `at` as its golden keeps it: the project's
/// directory, which differs from run to run, as `<project>`, and each
/// step's time, with the gap before it, as one `[..]`
/// ([`atomos_terminal_text::transcript::time_as_field`]).
fn as_shown(at: &Path, said: &str) -> String {
    let directory = at.display().to_string();
    said.lines()
        .map(|line| {
            atomos_terminal_text::transcript::time_as_field(&line.replace(&directory, "<project>"))
                + "\n"
        })
        .collect()
}
