// SPDX-License-Identifier: Apache-2.0

//! `atomos admin` from the outside: a key expires, is said to before it
//! does, and is renewed -- signed by the key before, the vault following it,
//! and every file as it was where the renewal fails or is cut short; and the
//! project's one recovery key -- printed by `atomos init` and typed back, made
//! for a project that has none and replaced, admitting an administrator where
//! none is left, every use said until it is confirmed.

#[expect(
    dead_code,
    reason = "a program's stand-in and another's key: this target runs as one administrator"
)]
mod common;

#[path = "admin/editing.rs"]
mod editing;
#[path = "admin/given_key.rs"]
mod given_key;
#[path = "admin/machine_vault.rs"]
mod machine_vault;
#[path = "admin/reference.rs"]
mod reference;
#[path = "admin/seeded.rs"]
mod seeded;
#[path = "admin/sheet.rs"]
mod sheet;

use std::path::Path;

use atomos_secret::{Buffer, SecretBox};
use atomos_vault::administrator::{
    Administrator, Appointment, Day, PrivateKey, PublicKey, RecoveryKey,
};
use atomos_vault::project::Vault;

use common::founding::{admits, beside, files_of, founded, project_with, public_of};
use common::{PHRASE, Workspace, commanded, opened, run, run_as, says_whole, stored};

/// Today, as the administrators' days are counted.
fn today() -> Day {
    Day::today()
}

/// The project's plane written on its one machine, the one `atomos init`
/// made in `at`: a managed project, whose plane -- atomos Identity with it
/// -- runs nowhere while the test does, as when Identity is down (Q-353):
/// what an administrator and the recovery key do from their own computer
/// needs none of it. The machine the plane runs on never sleeps, so the
/// `sleep` line `atomos init` wrote goes.
fn plane_on_its_machine(at: &Path) {
    let file = std::fs::read_dir(at)
        .expect("the project's directory")
        .map(|entry| entry.expect("an entry").path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".atomos.yaml"))
        })
        .expect("the machine's file");
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".atomos.yaml"))
        .expect("a machine's name")
        .to_owned();
    let machine = std::fs::read_to_string(&file).expect("the machine");
    assert!(machine.contains("\nsleep: allowed\n"), "{machine}");
    std::fs::write(&file, machine.replace("\nsleep: allowed\n", "\n")).expect("written");
    // Before the administrators, which a test may add an entry to by hand.
    let project = at.join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("the project");
    let plane = format!("plane: {name}\n");
    let text = match text.find("\nadministrators:\n") {
        Some(at) => format!("{}\n{plane}{}", &text[..at], &text[at + 1..]),
        None => format!("{text}{plane}"),
    };
    std::fs::write(&project, text).expect("written");
}

/// The project's directory at `at` given `mode`: a test closes it and opens
/// it again.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test closes and opens its own project directory"
)]
fn moded(at: &Path, mode: u32) {
    std::fs::set_permissions(at, std::os::unix::fs::PermissionsExt::from_mode(mode))
        .expect("its mode");
}

/// `text`, each line indented by `spaces`.
fn indented(text: &str, spaces: usize) -> String {
    let indent = " ".repeat(spaces);
    text.lines()
        .flat_map(|line| [indent.as_str(), line, "\n"])
        .collect()
}

/// The entry of `name`, whose key is `key`, from `created` to `expires`,
/// admitted by `by` -- their name and key.
fn listed(
    name: &str,
    key: &PrivateKey,
    (created, expires): (Day, Day),
    by: (&str, &PrivateKey),
) -> String {
    let record = Administrator {
        name: name.to_owned(),
        key: key.public().expect("public"),
        created,
        expires,
    };
    let owner = Appointment::owner(&format!("{name}@example.org"));
    let signature = record
        .admitted_by(by.1, &owner)
        .expect("signed")
        .to_string();
    format!(
        "  - name: {name}\n    mail: {name}@example.org\n    key: {}\n    created: {created}\n    \
         expires: {expires}\n    rights:\n      - right: full\n    admitted:\n      by: {}\n      \
         signature: |\n{}",
        record.key,
        by.0,
        indented(&signature, 8)
    )
}

/// `key`, kept at `file` under [`PHRASE`], its public half beside it.
fn kept(file: &Path, key: &PrivateKey) {
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    let written = key
        .written(&SecretBox::new(Box::from(PHRASE)))
        .expect("encrypted");
    std::fs::write(file, written.expose_secret()).expect("written");
    std::fs::write(
        public_of(file),
        format!("{}\n", key.public().expect("public")),
    )
    .expect("written");
}

/// Who the administrators of the project in `at` are, as its file says
/// them: what a vault written for it keeps.
fn anchor_of(at: &Path) -> atomos_vault::project::Anchor {
    let path = at.join("atomos.project.yaml");
    let display = path.display().to_string();
    let source = std::fs::read_to_string(&path).expect("the project");
    let read = atomos_config::project::read(&display, &source).expect("it reads");
    read.with_places(|places| {
        atomos_config::schema::administrators::anchor(
            &display,
            &read.administrators,
            places,
            read.recovery.as_ref(),
        )
    })
}

/// The project's vault in `at`, encrypted to `keys`, holding `isp`, and
/// keeping who the project's file says its administrators are.
fn vault_for(at: &Path, keys: &[&PrivateKey]) {
    let public: Vec<PublicKey> = keys
        .iter()
        .map(|key| key.public().expect("public"))
        .collect();
    let mut vault = Vault::create(&public).expect("made");
    vault.anchored(&anchor_of(at)).expect("anchored");
    vault
        .put("isp", &Buffer::from(&b"hunter2"[..]))
        .expect("put");
    #[expect(
        clippy::disallowed_methods,
        reason = "a project's vault as its holders' keys would write it, laid down before any \
                  command of the test runs: the fixture the commands are held to"
    )]
    let sealed = vault.written().expect("sealed");
    std::fs::write(at.join("atomos.project.vault"), sealed).expect("written");
}

/// Whether `key` opens the project's vault in `at`.
fn opens(at: &Path, key: &PrivateKey) -> bool {
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    Vault::open(&written, key).is_ok()
}

/// What the project in `at` lists, read as atomos reads it: every
/// administrator it admits.
fn admitted_in(at: &Path) -> Vec<Administrator> {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    atomos_config::schema::administrators::admitted("atomos.project.yaml", &read.administrators)
}

#[test]
fn one_key_is_made_for_tests_that_admit_their_administrator_all_at_once() {
    // The acceptance tests' shared key (M0.58, defect 2), in seconds rather
    // than at stage 3: eight tests that each find no key, started at once,
    // each admit the one administrator -- one key made, by whichever takes
    // the lock first, and opened by the seven after it. Without the lock,
    // each makes one and all but one refuse ("made meanwhile").
    let key_at = Workspace::new("admin-at-once");
    let key = key_at.join("shared/id_atomos");
    let projects: Vec<Workspace> = (0..8)
        .map(|index| project_with(&format!("at-once-{index}"), ""))
        .collect();
    std::thread::scope(|all| {
        for project in &projects {
            let key = &key;
            all.spawn(move || {
                common::administrator::admitted_at(key, project.as_os_str(), PHRASE);
            });
        }
    });
    let made = std::fs::read_to_string(public_of(&key)).expect("the one key's public half");
    for project in &projects {
        let admitted = admitted_in(project);
        assert_eq!(admitted.len(), 1, "{}", project.display());
        assert_eq!(
            format!("{}\n", admitted[0].key),
            made,
            "{}",
            project.display()
        );
    }
    let mut kept: Vec<String> = std::fs::read_dir(key.parent().expect("its directory"))
        .expect("the key's directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    kept.sort();
    assert_eq!(
        kept,
        ["id_atomos", "id_atomos.pub", "id_atomos.seed", "lock"]
    );
}

#[test]
fn an_administrator_s_key_past_its_day_is_refused_by_validate_at_its_field() {
    let at = Workspace::new("admin-expired");
    let key = PrivateKey::generate().expect("a key");
    let entry = Administrator {
        name: "ada".to_owned(),
        key: key.public().expect("public"),
        created: "2020-01-01".parse().expect("a day"),
        expires: "2021-01-01".parse().expect("a day"),
    };
    let signature: String = entry
        .admitted_by(&key, &Appointment::owner("ada@example.org"))
        .expect("signed")
        .to_string()
        .lines()
        .flat_map(|line| ["        ", line, "\n"])
        .collect();
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
             name: gw\n    instances: one\nadministrators:\n  - name: ada\n    mail: \
             ada@example.org\n    key: {}\n    created: 2020-01-01\n    expires: 2021-01-01\n    \
             rights:\n      - right: full\n    admitted:\n      by: ada\n      signature: \
             |\n{signature}",
            entry.key
        ),
    )
    .expect("a project");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("administrators.expires") && said.contains("2021-01-01 for ada"),
        "{said}"
    );
}

#[test]
fn a_renewed_key_is_signed_by_the_one_before_and_the_vault_follows_it() {
    let at = project_with("renew", "");
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("Nobody"), "{said}");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = stored(&at, &["vault", "set", "isp"], (PHRASE, "hunter2"));
    assert!(ok, "{said}");
    let ada = common::administrator_key(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    // Asking, she renews nothing, and is listed as asking.
    let (ok, said) = run_as(&at, &anna, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(!ok && said.contains("is no administrator's"), "{said}");
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("asks to be admitted"), "{said}");
    admits(&at, &anna, "anna");

    let before = opened(&ada);
    let old_text = std::fs::read_to_string(&ada).expect("the key");
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let after = opened(&ada);
    assert_ne!(
        after.public().expect("public"),
        before.public().expect("public")
    );
    assert!(
        said.contains(&after.public().expect("public").fingerprint())
            && said.contains(&format!(
                "{}, good to",
                before.public().expect("public").fingerprint()
            )),
        "{said}"
    );

    // The project names the new key, keeps the old one under `renewed`, and
    // reads: anna's admission signed again by ada's new key.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains(&format!("    key: {}\n", after.public().expect("public")))
            && project.contains(&format!(
                "    renewed:\n      - key: {}\n",
                before.public().expect("public")
            )),
        "{project}"
    );
    let listed = admitted_in(&at);
    assert_eq!(listed[0].key, after.public().expect("public"));
    assert_eq!(listed[0].created, today());
    assert_eq!(listed[0].expires, today().years_later(1));

    // The vault opens with the new key and anna's, and not with the old.
    assert!(opens(&at, &after) && opens(&at, &opened(&anna)));
    assert!(!opens(&at, &before));
    let (ok, said) = run(&at, &["vault", "show", "isp", "--reveal"], &[PHRASE]);
    assert!(ok && said.contains("hunter2"), "{said}");

    // The key before is kept for the other projects; nothing is left over.
    assert_eq!(
        std::fs::read_to_string(beside(&ada, ".previous")).expect("kept"),
        old_text
    );
    assert!(!beside(&ada, ".renewing").exists());
    assert_eq!(
        std::fs::read_to_string(public_of(&ada)).expect("the public key"),
        format!("{}\n", after.public().expect("public"))
    );

    // Anna renews hers, admitted by ada's new key over her entry as it is.
    let (ok, said) = run_as(&at, &anna, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(opens(&at, &opened(&anna)) && opens(&at, &after));
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(
        ok && said.contains("ada (you)")
            && said.contains("the first, admitted by themselves, renewed once")
            && said.contains("admitted by ada, renewed once")
            && said.contains(&format!("expires {}, in ", today().years_later(1))),
        "{said}"
    );
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok && !said.contains("warning[administrator-key"), "{said}");

    // Ada renews again the same day: the key before her first is gone, and
    // the chain is two long.
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    assert_eq!(
        opened(&beside(&ada, ".previous")).public().expect("public"),
        after.public().expect("public")
    );
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("renewed 2 times"), "{said}");
}

#[test]
fn a_renewal_that_fails_leaves_every_file_as_it_was() {
    let at = project_with("renew-fails", "");
    let ada = founded(&at);
    let before = files_of(&at);
    // The project's directory read-only: the project's file and its vault
    // cannot be written beside themselves, the new key beside the old can.
    let writable = |mode| moded(&at, mode);
    // The lock's directory is there, as a command on the project makes it.
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("made");
    writable(0o500);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    writable(0o700);
    assert!(
        !ok && said.contains("nothing was renewed") && said.contains("could not be written"),
        "{said}"
    );
    assert_eq!(files_of(&at), before);
    assert!(opens(&at, &opened(&ada)));

    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(opens(&at, &opened(&ada)));
}

/// The files the vault's own write keeps beside it in the keys directory
/// of the project in `at` -- its copies, and the keys it took out -- as
/// they are: one written in the same write as the vault, so that a run cut
/// short before the vault was written leaves them as they were.
fn kept_beside_the_vault(at: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    let keys = at.join("atomos.project.keys");
    ["1", "2", "3", "taken-out"]
        .iter()
        .map(|suffix| keys.join(format!("atomos.project.vault.{suffix}")))
        .map(|path| {
            let bytes = std::fs::read(&path).ok();
            (path, bytes)
        })
        .collect()
}

/// `files` put back as [`kept_beside_the_vault`] read them: each there as
/// it was, and one that was not there taken away.
fn laid_back(files: &[(std::path::PathBuf, Option<Vec<u8>>)]) {
    for (path, bytes) in files {
        match bytes {
            Some(bytes) => std::fs::write(path, bytes).expect("written"),
            None if path.exists() => std::fs::remove_file(path).expect("taken away"),
            None => {}
        }
    }
}

#[test]
fn a_renewal_cut_short_is_finished_by_the_next_or_begun_anew() {
    let at = project_with("renew-cut", "");
    let ada = founded(&at);
    // Another administrator beside her, whose key the renewal leaves alone.
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    admits(&at, &anna, "anna");
    let before = files_of(&at);
    let kept_before = kept_beside_the_vault(&at);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let after = files_of(&at);
    let kept_after = kept_beside_the_vault(&at);
    let new = opened(&ada);
    let [project, vault, key, public] =
        [0, 1, 2, 3].map(|index| (before[index].clone(), after[index].clone()));

    // The files as a run cut short leaves them: `which` says, of the project,
    // its vault and the key, whether each was written.
    let cut = |which: [bool; 3]| {
        for (file, (was, is), written) in [
            (at.join("atomos.project.yaml"), &project, which[0]),
            (at.join("atomos.project.vault"), &vault, which[1]),
            (ada.clone(), &key, which[2]),
        ] {
            let text = if written { is } else { was };
            std::fs::write(file, text.as_deref().expect("there")).expect("written");
        }
        laid_back(if which[1] { &kept_after } else { &kept_before });
        let public_text = if which[2] { &public.1 } else { &public.0 };
        std::fs::write(public_of(&ada), public_text.as_deref().expect("there")).expect("written");
        std::fs::write(beside(&ada, ".renewing"), key.1.as_deref().expect("there"))
            .expect("written");
    };
    for which in [
        [true, false, false],
        [true, true, false],
        [true, true, true],
    ] {
        cut(which);
        let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
        assert!(
            ok && said.contains("Renewal finished, which a run cut short began"),
            "{which:?}: {said}"
        );
        assert_eq!(
            opened(&ada).public().expect("public"),
            new.public().expect("public"),
            "{which:?}"
        );
        assert!(opens(&at, &new) && opens(&at, &opened(&anna)), "{which:?}");
        assert!(!beside(&ada, ".renewing").exists(), "{which:?}");
        assert_eq!(
            std::fs::read_to_string(beside(&ada, ".previous")).ok(),
            key.0.clone(),
            "{which:?}"
        );
    }

    // Cut short before the project named the new key: begun anew, with
    // another.
    cut([false, false, false]);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let again = opened(&ada).public().expect("public");
    assert!(again != new.public().expect("public") && opens(&at, &opened(&ada)));
    assert!(!beside(&ada, ".renewing").exists());
}

#[test]
fn a_key_near_its_day_is_said_and_one_past_its_renewal_refused() {
    let ada = PrivateKey::generate().expect("a key");
    let bert = PrivateKey::generate().expect("a key");
    let expired = today().days_later(-5);
    let lapsed = today().days_later(-31);
    let soon = today().days_later(10);
    let entries = |ada_expires: Day| {
        format!(
            "administrators:\n{}{}",
            listed(
                "ada",
                &ada,
                (ada_expires.days_later(-365), ada_expires),
                ("ada", &ada)
            ),
            listed("bert", &bert, (soon.days_later(-365), soon), ("ada", &ada))
        )
    };

    // Within the month after ada's key expired: said, hers to her more
    // strongly, and bert's coming day too; her key admits nobody.
    let at = project_with("expiry", &entries(expired));
    kept(&common::administrator_key(&at), &ada);
    vault_for(&at, &[&ada, &bert]);
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(ok, "{said}");
    assert!(
        said.contains(&format!(
            "warning[own-administrator-key-expiring]: YOUR administrator key, ada's here, expired \
             on {expired}"
        )) && said.contains(&format!(
            "warning[administrator-key-expiring]: bert's key expires on {soon} -- in 10 days"
        )),
        "{said}"
    );
    let carl = PrivateKey::generate()
        .expect("a key")
        .public()
        .expect("public");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "carl",
            "--right=full",
            "--mail=carl@example.org",
            "--key",
            &carl.to_string(),
            "--fingerprint",
            &carl.fingerprint(),
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("signs nothing new"), "{said}");
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(
        ok && said.contains(&format!(
            "expired {expired}; renews itself until the day before {}",
            expired.days_later(30)
        )) && said.contains(&format!("expires {soon}, in 10 days")),
        "{said}"
    );
    // Renewed, it is said no more.
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        ok && !said.contains("own-administrator-key-expiring")
            && said.contains("warning[administrator-key-expiring]: bert's"),
        "{said}"
    );
    assert!(opens(&at, &opened(&common::administrator_key(&at))));

    // Past that month, refused by every command that reads the project, and
    // renewing too.
    let at = project_with("lapsed", &entries(lapsed));
    kept(&common::administrator_key(&at), &ada);
    vault_for(&at, &[&ada, &bert]);
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("administrators.expires")
            && said.contains(&format!("{lapsed} for ada, your own key"))
            && said.contains("atomos admin remove ada"),
        "{said}"
    );
    let before = files_of(&at);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        !ok && said.contains(&format!(
            "renewed itself until the day before {}",
            lapsed.days_later(30)
        )),
        "{said}"
    );
    assert_eq!(files_of(&at), before);
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("renews itself no more"), "{said}");
}

#[test]
fn a_renewal_is_carried_to_another_project_signed_by_the_key_before() {
    let first = project_with("carry-first", "");
    let ada = founded(&first);
    let second = project_with("carry-second", "");
    let (ok, said) = run_as(
        &second,
        &ada,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let third = project_with("carry-third", "");
    let (ok, said) = run_as(
        &third,
        &ada,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let old = opened(&ada);
    let (ok, said) = run(&first, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        ok && says_whole(&said, "Rotate the key in each other project you administer")
            && commanded(&said, "atomos key rotate administrator")
            && commanded(&said, "atomos key retire administrator"),
        "{said}"
    );
    let new = opened(&ada);

    // The second still lists the old key, which opens its vault, and the new
    // one does not -- until the renewal is carried there.
    assert!(opens(&second, &old) && !opens(&second, &new));
    let (ok, said) = run_as(
        &second,
        &ada,
        &["key", "rotate", "administrator"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Key renewed here, as it was in another project"),
        "{said}"
    );
    assert_eq!(admitted_in(&second)[0].key, new.public().expect("public"));
    assert_eq!(
        opened(&ada).public().expect("public"),
        new.public().expect("public")
    );
    assert!(opens(&second, &new) && !opens(&second, &old));
    // Every project renewed, the key before is forgotten -- not while a
    // project still lists it.
    let (ok, said) = run_as(&third, &ada, &["key", "retire", "administrator"], &[PHRASE]);
    assert!(
        !ok && said.contains("`atomos key rotate administrator` there first"),
        "{said}"
    );
    assert!(beside(&ada, ".previous").exists());
    let (ok, said) = run_as(
        &second,
        &ada,
        &["key", "retire", "administrator"],
        &[PHRASE],
    );
    assert!(ok && said.contains("Key before forgotten"), "{said}");
    assert!(!beside(&ada, ".previous").exists());
    // Run again, it renews the key the second project lists now: a new one.
    let (ok, said) = run_as(
        &second,
        &ada,
        &["key", "rotate", "administrator"],
        &[PHRASE],
    );
    assert!(ok && said.contains("Key renewed"), "{said}");
}

#[test]
fn a_renewal_changed_after_it_was_signed_is_refused_where_the_project_is_read() {
    let at = project_with("renew-forged", "");
    founded(&at);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    // The new key's year stretched to ten.
    let expires = today().years_later(1);
    let stretched = project.replacen(
        &format!("    expires: {expires}\n"),
        &format!("    expires: {}\n", today().years_later(10)),
        1,
    );
    assert_ne!(stretched, project);
    std::fs::write(at.join("atomos.project.yaml"), stretched).expect("written");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("administrators.expires") && said.contains("a year at most"),
        "{said}"
    );
    // Eve's key put in as ada's next -- vouching for the keys of ada's seed
    // too, as whoever holds a key can (decision 0452) -- with a renewal eve
    // signed herself.
    let eve = PrivateKey::generate().expect("a key");
    let ada = admitted_in_text(&project);
    let forged_entry = Administrator {
        key: eve.public().expect("public"),
        ..ada.clone()
    };
    let forged = project.replace(
        &ada.key.to_string(),
        &eve.public().expect("public").to_string(),
    );
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let seeded = atomos_config::schema::administrators::seeded(
        "atomos.project.yaml",
        &read.administrators[0],
    )
    .expect("they read")
    .expect("the keys of ada's seed");
    let proof_by_eve = forged_entry
        .seeded_by(&eve, &seeded)
        .expect("signed")
        .to_string();
    let proof_at = forged.find("    proof: |\n").expect("a proof") + "    proof: |\n".len();
    let end = "-----END SSH SIGNATURE-----\n";
    let proof_end = forged[proof_at..].find(end).expect("its end") + proof_at + end.len();
    let forged = format!(
        "{}{}\n{}",
        &forged[..proof_at],
        indented(&proof_by_eve, 6),
        &forged[proof_end..]
    );
    let renewal_by_eve = forged_entry.renewed_with(&eve).expect("signed").to_string();
    let start = forged.find("    renewed:").expect("renewed");
    let signature_at = forged[start..].find("signature: |\n").expect("a signature")
        + start
        + "signature: |\n".len();
    let forged = format!(
        "{}{}",
        &forged[..signature_at],
        indented(&renewal_by_eve, 10)
    );
    std::fs::write(at.join("atomos.project.yaml"), forged).expect("written");
    let (ok, said) = run(&at, &["validate"], &[]);
    assert!(
        !ok && said.contains("administrators.renewed.signature"),
        "{said}"
    );
}

/// The first administrator the project's text `project` admits.
fn admitted_in_text(project: &str) -> Administrator {
    let read = atomos_config::project::read("atomos.project.yaml", project).expect("it reads");
    atomos_config::schema::administrators::admitted("atomos.project.yaml", &read.administrators)
        .remove(0)
}

#[test]
#[ignore = "an oracle: needs the pinned ssh-keygen, and the mechanism stage runs it"]
fn ssh_keygen_verifies_a_renewal_for_its_own_namespace_and_no_other() {
    let at = project_with("renew-ssh-keygen", "");
    let (ok, said) = run(
        &at,
        &["admin", "init", "ada", "--mail=ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let before = admitted_in(&at);
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let after = admitted_in(&at);
    assert_ne!(before[0].key, after[0].key);

    // The renewal in the file, verified by the pinned ssh-keygen for its own
    // namespace and for no other.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let start = project.find("    renewed:").expect("renewed");
    let mut armoured = String::new();
    for line in project[start..]
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("-----BEGIN"))
    {
        armoured.push_str(line);
        armoured.push('\n');
        if line.starts_with("-----END") {
            break;
        }
    }
    std::fs::write(at.join("renewal.sig"), armoured).expect("written");
    std::fs::write(at.join("statement"), after[0].statement()).expect("written");
    let check = |namespace: &str| {
        let out = atomos_testkit::run::pinned("ssh-keygen")
            .args([
                "-Y",
                "check-novalidate",
                "-n",
                namespace,
                "-s",
                "renewal.sig",
            ])
            .current_dir(&*at)
            .stdin(std::fs::File::open(at.join("statement")).expect("the statement"))
            .output()
            .expect("unshare runs");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (ok, said) = check("atomos-administrator-renewal");
    assert!(ok, "{said}");
    let (ok, said) = check("atomos-administrator");
    assert!(!ok, "an admission's namespace: {said}");
}

/// The 27 words of the recovery key `said` showed, in order, as a person
/// types them back from its rows: each word after its position, the frame
/// around them left out.
fn printed_words(said: &str) -> String {
    let tokens: Vec<&str> = said
        .split(|character: char| character.is_whitespace() || character == '\u{2502}')
        .filter(|token| !token.is_empty())
        .collect();
    let mut words = Vec::new();
    for pair in tokens.windows(2) {
        if pair[0] == (words.len() + 1).to_string()
            && pair[1].bytes().all(|byte| byte.is_ascii_lowercase())
        {
            words.push(pair[1]);
        }
    }
    assert_eq!(words.len(), 27, "the key shown: {said}");
    words.join(" ")
}

/// The scope the project in `at` records its recovery key's derivation
/// under.
fn recovery_scope(at: &Path) -> String {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    atomos_config::project::read("atomos.project.yaml", &project)
        .expect("it reads")
        .recovery
        .expect("a recovery key")
        .scope
        .value
}

/// The recovery key whose words `written` holds, read as a person types it
/// and verified against the key the project in `at` lists.
fn key_of(at: &Path, written: &str) -> RecoveryKey {
    RecoveryKey::read(written, &recovery_scope(at), &listed_recovery(at))
        .expect("it reads back")
        .key
}

/// The recovery key the project in `at` lists.
fn listed_recovery(at: &Path) -> PublicKey {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    atomos_config::schema::recovery::read(
        "atomos.project.yaml",
        read.recovery.as_ref().expect("a recovery key"),
    )
    .expect("it reads")
    .key
}

/// `atomos admin init ada` in a project of its own, as a person whose home
/// is `home` -- with the tests' own state directory where `state` says so
/// ([`common::state`]), with none named otherwise: whether it founded the
/// project, and what it said.
fn founded_at_home(name: &str, home: &Path, state: bool) -> (bool, String) {
    let at = project_with(name, "");
    let mut environment = vec![("HOME", Some(home))];
    if !state {
        environment.push(("XDG_STATE_HOME", None));
    }
    let (code, said) = common::exited_in(
        &at,
        &common::administrator_key(&at),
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
    let home = Workspace::new("untouched-home");
    let (ok, said) = founded_at_home("untouched-home-founded", &home, true);
    assert!(ok, "{said}");
    assert_eq!(
        std::fs::read_dir(&*home).expect("read").count(),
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
    let at = project_with("unstated", "");
    let declared = || std::fs::read(at.join("atomos.project.yaml")).expect("the project");
    let before = declared();
    let produced = atomos_testkit::run::Run::new(common::released::alone())
        .args(["admin", "init", "ada", "--mail", "ada@example.org"])
        .current_dir(&*at)
        .env("ATOMOS_ADMIN_KEY", common::administrator_key(&at))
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
        !common::administrator_key(&at)
            .with_extension("pub")
            .exists(),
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
    let home = Workspace::new("fresh-home");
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
    let (ok, said) = founded_at_home("fresh-home-founded", &home, false);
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
    let shared = Workspace::new("shared-home");
    let theirs = shared.join(".local/state/atomos");
    std::fs::create_dir_all(theirs.join("ci")).expect("made by another program");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the directory it just made another program's mode"
    )]
    std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o755)).expect("set");
    let (ok, said) = founded_at_home("shared-home-refused", &shared, false);
    assert!(!ok, "{said}");
    assert!(says_whole(&said, &theirs.display().to_string()), "{said}");
    assert!(
        says_whole(&said, "its mode is 0755, where it is to be 0700"),
        "{said}"
    );
}

#[test]
fn init_prints_one_recovery_key_that_reads_back_opens_the_vault_and_is_kept_nowhere() {
    let at = Workspace::new("recovery-init");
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
    assert_eq!(
        said.matches("PROJECT RECOVERY KEY: opens ").count(),
        1,
        "shown once: {said}"
    );
    // The rows in columns, each word in a cell beside its position: never
    // a row's words run together; above them, the columns' names.
    assert!(
        said.lines()
            .skip_while(|line| !line.contains("The 27 words"))
            .nth(1)
            .is_some_and(|line| {
                line.split_whitespace()
                    .filter(|word| *word != "\u{2502}")
                    .eq(["Place", "Word", "Place", "Word", "Place", "Word"])
            }),
        "{said}"
    );
    let rows: Vec<Vec<&str>> = said
        .lines()
        .skip_while(|line| !line.contains("The 27 words"))
        .skip(2)
        .take_while(|line| !line.contains("Notice"))
        .map(|line| {
            line.trim_matches(|character: char| character == '\u{2502}' || character == ' ')
                .split("  ")
                .map(str::trim)
                .filter(|cell| !cell.is_empty())
                .collect()
        })
        .collect();
    assert_eq!(rows.len(), 9, "{said}");
    for (row, cells) in rows.iter().enumerate() {
        let first = row * 3 + 1;
        assert_eq!(cells.len(), 6, "{said}");
        for (column, position) in [first, first + 1, first + 2].iter().enumerate() {
            assert_eq!(cells[column * 2], position.to_string(), "{said}");
        }
    }
    let words = printed_words(&said);
    let key = key_of(&at, &words);
    assert_eq!(key.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, key.key()), "the vault opens with it");
    assert!(opens(&at, &opened(&common::administrator_key(&at))));
    // Nothing on the disk holds it: not the project, not the vault, not
    // the administrator's key directory.
    let some: Vec<&str> = words.split(' ').skip(10).take(4).collect();
    for (path, _, bytes) in common::every_file(&at) {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("PROJECT RECOVERY KEY") && !text.contains(&some.join(" ")),
            "{} holds the recovery key",
            path.display()
        );
    }
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("recovery-key-used"), "{said}");
    // Replaced before the vault holds anything, nothing is to be rotated.
    let paper = at.join("paper.txt").display().to_string();
    let (ok, said) = run(
        &at,
        &["key", "rotate", "recovery", "--recovery-key-file", &paper],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("nothing: the vault holds no entry"),
        "{said}"
    );
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(
        ok && said.contains("the recovery key")
            && said.contains("vouched for by ada")
            && said.contains("used 0 times"),
        "{said}"
    );
}

#[test]
fn a_phrase_the_summary_s_frame_wrapped_is_found_whole() {
    // A long path on lines of its own under its row, from the frame's left
    // edge, and the text after it between its words: read line by line,
    // the phrase is in none of them.
    let framed = "\u{250c}\u{2500} Project made \u{2500}\u{2510}\n\
                  \u{2502} Written to             \u{2502}\n\
                  \u{2502} /a/long/path/key.txt, for \u{2502}\n\
                  \u{2502} you alone              \u{2502}\n\
                  \u{2514}\u{2500}\u{2518}\n";
    assert!(!framed.contains("for you alone"));
    assert!(says_whole(
        framed,
        "Written to /a/long/path/key.txt, for you alone"
    ));
    assert!(!says_whole(framed, "for somebody else"));
}

#[test]
fn a_recovery_key_file_is_written_for_its_owner_alone_and_never_over_another() {
    use std::os::unix::fs::PermissionsExt as _;

    let at = Workspace::new("recovery-file");
    let file = at.join("paper/recovery.txt");
    let file_text = file.display().to_string();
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
            "--mail=ada@example.org",
            "--recovery-key-file",
            &file_text,
        ],
        &[PHRASE, PHRASE],
    );
    // The key's title, and none of its words: they are in the file alone.
    assert!(
        ok && said.contains("PROJECT RECOVERY KEY") && !said.contains("The 27 words"),
        "{said}"
    );
    // The path, however the frame wrapped it, and for whom.
    assert!(
        says_whole(&said, &format!("Written to {file_text}, for you alone")),
        "{said}"
    );
    let mode = std::fs::metadata(&file)
        .expect("written")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let key = key_of(&at, &std::fs::read_to_string(&file).expect("the key"));
    assert_eq!(key.public().expect("public"), listed_recovery(&at));

    // A file that is there is never written over, and nothing is made.
    let again = Workspace::new("recovery-file-again");
    let (ok, said) = run(
        &again,
        &[
            "--yes",
            "init",
            "--people=4",
            "--organisation=Example office",
            "--title=The office's machines",
            "--administrator",
            "ada",
            "--mail=ada@example.org",
            "--recovery-key-file",
            &file_text,
        ],
        &[PHRASE, PHRASE],
    );
    assert!(!ok && said.contains("is there already"), "{said}");
    assert!(
        std::fs::read_dir(&*again)
            .expect("readable")
            .next()
            .is_none(),
        "{said}"
    );
}

/// `words`, as typed on one line, with the word at each of `places`, from
/// zero, miscopied as another word of the list.
fn miscopied(words: &str, places: &[usize]) -> String {
    let mut miscopied: Vec<&str> = words.split(' ').collect();
    for place in places {
        miscopied[*place] = if miscopied[*place] == "zoo" {
            "zone"
        } else {
            "zoo"
        };
    }
    miscopied.join(" ")
}

/// Verifies: REQ-IDENTITY-325. Technique: scenario. Oracle: specification.
#[test]
fn the_recovery_key_admits_an_administrator_with_every_other_gone_and_the_use_is_said() {
    let at = Workspace::new("recovery-admits");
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
    let words = printed_words(&said);
    let key = key_of(&at, &words);
    plane_on_its_machine(&at);
    let (ok, said) = stored(&at, &["vault", "set", "isp"], (PHRASE, "hunter2"));
    assert!(ok, "{said}");
    // Ada's key is lost; bert asks.
    std::fs::remove_file(common::administrator_key(&at)).expect("lost");
    let bert = at.join("bert/id_atomos");
    common::asks(&at, &bert, "bert", PHRASE);
    let fingerprint = opened(&bert).public().expect("public").fingerprint();
    let add = [
        "admin",
        "add",
        "bert",
        "--right=full",
        "--recovery",
        "--fingerprint",
        &fingerprint,
    ];
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let vault = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");

    // Two words miscopied do not hold together, and nothing changes.
    let (ok, said) = run_as(&at, &bert, &add, &[&miscopied(&words, &[3, 20])]);
    assert!(!ok && said.contains("do not hold together"), "{said}");
    // Another project's recovery key is no key of this one.
    let others = common::recovery::another_projects("elsewhere");
    let (ok, said) = run_as(&at, &bert, &add, &[&others]);
    assert!(
        !ok && said.contains("not the project's recovery key"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        project
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        vault
    );

    // Typed in capitals on one line, one word miscopied, as a hand may:
    // corrected, and the paper's mistake said.
    let one_wrong = miscopied(&words, &[13]).to_uppercase();
    let (ok, said) = run_as(&at, &bert, &add, &[&one_wrong]);
    assert!(
        ok && said.contains("Administrator admitted by the recovery key")
            && says_whole(&said, "word 14 is probably"),
        "{said}"
    );
    let bert_key = opened(&bert);
    assert!(opens(&at, &bert_key));
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let isp = Vault::open(&written, &bert_key)
        .and_then(|vault| vault.get("isp"))
        .expect("bert reads it");
    assert_eq!(isp.expose_secret(), b"hunter2");
    assert_eq!(
        admitted_in(&at)
            .iter()
            .map(|each| each.name.as_str())
            .collect::<Vec<_>>(),
        ["ada", "bert"]
    );

    // Said by every command that reads a machine, until confirmed.
    let (ok, said) = run_as(&at, &bert, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("warning[recovery-key-used]") && said.contains(&fingerprint),
        "{said}"
    );
    let (ok, said) = run_as(&at, &bert, &["admin", "list"], &[]);
    assert!(
        ok && said.contains("admitted by the recovery key")
            && said.contains("used 1 time, 1 not confirmed"),
        "{said}"
    );
    confirmed_only_by_another(&at, &bert);

    replaced_as_ada_leaves(&at, &bert, &key);
    confirmed_by_nobody_yet(&at, &bert);
}

/// In the project in `at`, whose recovery key `key` -- ada vouched for it --
/// admitted bert, his key at `bert`: bert removes ada, the key that was
/// lost, only with the recovery key replaced, and the paper ada may hold
/// opens nothing written after.
fn replaced_as_ada_leaves(at: &Path, bert: &Path, key: &RecoveryKey) {
    // Bert, an administrator now, removes the key that was lost: ada vouched
    // for the recovery key, and may hold its paper -- only with it replaced.
    let (ok, said) = run_as(at, bert, &["admin", "remove", "ada"], &[PHRASE]);
    assert!(!ok && said.contains("--rotate-recovery"), "{said}");
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    // Where the words and the sheet go is said only of a key made anew.
    for flag in ["--recovery-key-file", "--blank-sheet-output"] {
        let (ok, said) = run_as(
            at,
            bert,
            &["admin", "remove", "ada", flag, &paper_text],
            &[PHRASE],
        );
        assert!(
            !ok && said.contains(&format!("{flag} writes the new recovery key")),
            "{said}"
        );
        assert!(!paper.exists(), "nothing is written");
    }
    let (ok, said) = run_as(
        at,
        bert,
        &[
            "admin",
            "remove",
            "ada",
            "--rotate-recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Recovery key replaced") && said.contains("Administrator removed"),
        "{said}"
    );
    assert!(
        !opens(at, key.key()),
        "the paper ada may hold opens nothing written after"
    );
    let new = key_of(at, &std::fs::read_to_string(&paper).expect("the key"));
    assert!(opens(at, new.key()));
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains("  made:\n    by: bert\n") && project.contains("      uses: 1\n"),
        "{project}"
    );
    // bert's use, made by the key replaced, is covered by the replacement.
    let (ok, said) = run_as(at, bert, &["--yes", "validate"], &[]);
    assert!(ok && said.contains("warning[recovery-key-used]"), "{said}");
}

/// In the project in `at`, whose recovery key admitted bert -- his key at
/// `bert` -- after which ada, the first, left: carl, whom bert admits, rests
/// on the use and cannot confirm it, and the use is said with why; bert
/// removes carl, and is told to replace the key where carl saw its paper.
fn confirmed_by_nobody_yet(at: &Path, bert: &Path) {
    let carl = at.join("carl/id_atomos");
    common::asks(at, &carl, "carl", PHRASE);
    let carl_s = opened(&carl).public().expect("public").fingerprint();
    let (ok, said) = run_as(
        at,
        bert,
        &[
            "admin",
            "add",
            "carl",
            "--right=full",
            "--fingerprint",
            &carl_s,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run_as(
        at,
        &carl,
        &["admin", "confirm", "bert", "--because", "bert said so"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("leads back through bert, whom the use admitted"),
        "{said}"
    );
    let (ok, said) = run_as(at, &carl, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("No administrator can confirm it yet"),
        "{said}"
    );
    let (ok, said) = run_as(at, bert, &["admin", "remove", "carl"], &[PHRASE]);
    assert!(
        ok && said.contains("where carl ever saw its paper"),
        "{said}"
    );
}

/// `atomos admin add <name> <right> --recovery` in `at`, run by the person
/// whose key is `held`, who asked, with the recovery key's `words` typed in
/// on one line and their fingerprint vouched for: whether it succeeded, and
/// what it said.
fn recovered(at: &Path, (held, name): (&Path, &str), right: &str, words: &str) -> (bool, String) {
    let fingerprint = opened(held).public().expect("public").fingerprint();
    run_as(
        at,
        held,
        &[
            "admin",
            "add",
            name,
            right,
            "--recovery",
            "--fingerprint",
            &fingerprint,
        ],
        &[&words.split_whitespace().collect::<Vec<_>>().join(" ")],
    )
}

/// `arguments`, a confirmation, rehearsed in `at` by `name`, whose key
/// is `key`: who would sign said, nothing asked -- standard input empty --
/// and the project as it was.
fn confirmation_rehearsed(at: &Path, (key, name): (&Path, &str), arguments: &[&str]) {
    let before = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let mut rehearsed = arguments.to_vec();
    rehearsed.push("--dry-run");
    let (ok, said) = run_as(at, key, &rehearsed, &[]);
    assert!(
        ok && said.contains("Use of the recovery key would be confirmed")
            && says_whole(&said, &format!("By {name}")),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        before
    );
}

/// Verifies: REQ-IDENTITY-325. Technique: scenario. Oracle: specification.
#[test]
fn an_administrator_admitted_independently_confirms_a_use_and_takes_it_with_them() {
    let at = Workspace::new("recovery-confirmed");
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
    let words = printed_words(&said);
    plane_on_its_machine(&at);
    let [dora, bert] = ["dora", "bert"].map(|name| at.join(format!("{name}/id_atomos")));
    for (name, held) in [("dora", &dora), ("bert", &bert)] {
        common::asks(&at, held, name, PHRASE);
    }
    let dora_s = opened(&dora).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "dora",
            "--right=full",
            "--fingerprint",
            &dora_s,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = recovered(&at, (&bert, "bert"), "--right=full", &words);
    assert!(ok, "{said}");
    // dora, whom ada admitted, rests on no use: her word clears it.
    let confirm = [
        "admin",
        "confirm",
        "bert",
        "--because",
        "ada asked bert to stand in",
    ];
    confirmation_rehearsed(&at, (&dora, "dora"), &confirm);
    let (ok, said) = run_as(&at, &dora, &confirm, &[PHRASE]);
    assert!(
        ok && said.contains("Use of the recovery key confirmed"),
        "{said}"
    );
    let (ok, said) = run_as(&at, &dora, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("recovery-key-used"), "{said}");
    let (ok, said) = run_as(&at, &dora, &confirm, &[PHRASE]);
    assert!(!ok && said.contains("waits to be confirmed"), "{said}");
    // Ada replaces the recovery key; dora, who signed of it -- the use she
    // confirmed -- does not leave by herself, which would leave that
    // signed by nobody.
    let paper = at.join("replaced.txt");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &paper.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let words = std::fs::read_to_string(&paper).expect("the paper");
    let (ok, said) = run_as(&at, &dora, &["admin", "remove", "dora"], &[PHRASE]);
    assert!(!ok && said.contains("signed of the recovery key"), "{said}");
    // Renewed, she signs it again; removed, she takes it with her.
    let (ok, said) = run_as(&at, &dora, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run_as(&at, &dora, &["--yes", "validate"], &[]);
    assert!(ok && !said.contains("recovery-key-used"), "{said}");
    let (ok, said) = run(&at, &["admin", "remove", "dora"], &[PHRASE]);
    assert!(
        ok && said.contains("where dora ever saw its paper"),
        "{said}"
    );
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(
        ok && said.contains("warning[recovery-key-used]")
            && said.contains("atomos admin confirm bert"),
        "{said}"
    );
    // The recovery key admits to a scoped right as well: the vault, which
    // it opens, stays the owners'.
    let carl = at.join("carl/id_atomos");
    common::asks(&at, &carl, "carl", PHRASE);
    let (ok, said) = recovered(&at, (&carl, "carl"), "--right=diagnostics", &words);
    assert!(
        ok && says_whole(&said, "not theirs: the owners' alone"),
        "{said}"
    );
    assert!(!opens(&at, &opened(&carl)));
}

/// In the project in `at`, whose recovery key admitted bert -- his key at
/// `bert` -- and nobody confirmed it: a confirmation written by hand
/// is refused, and bert confirms not his own.
fn confirmed_only_by_another(at: &Path, bert: &Path) {
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "{project}      confirmed:\n        by: ada\n        because: ada lost her key\n        \
             signature: |\n          -----BEGIN SSH SIGNATURE-----\n          AAAA\n          \
             -----END SSH SIGNATURE-----\n"
        ),
    )
    .expect("written");
    let (ok, said) = run_as(at, bert, &["--yes", "validate"], &[]);
    assert!(
        !ok && said.contains("recovery.used.confirmed.signature"),
        "{said}"
    );
    std::fs::write(at.join("atomos.project.yaml"), &project).expect("written");
    let (ok, said) = run_as(
        at,
        bert,
        &["admin", "confirm", "bert", "--because", "I needed it"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("the use admitted you"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        project
    );
}

#[test]
fn the_recovery_key_is_made_once_for_a_project_of_before_and_replaced_by_an_administrator() {
    let at = project_with("recovery-rotate", "");
    founded(&at);
    let first = at.join("first.txt");
    let second = at.join("second.txt");
    let (first_text, second_text) = (first.display().to_string(), second.display().to_string());

    // Nothing to admit with, and nothing to replace, before it is made.
    let (ok, said) = run(
        &at,
        &["admin", "add", "anna", "--right", "full", "--recovery"],
        &["anything"],
    );
    assert!(!ok && said.contains("has no recovery key"), "{said}");
    let (ok, said) = run(&at, &["key", "rotate", "recovery"], &[PHRASE]);
    assert!(!ok && said.contains("no recovery key to replace"), "{said}");
    let confirm = |because: &str| {
        run(
            &at,
            &["admin", "confirm", "anna", "--because", because],
            &[PHRASE],
        )
    };
    let (ok, said) = confirm("a reason");
    assert!(!ok && said.contains("no use of it to confirm"), "{said}");

    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &first_text,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Recovery key made"), "{said}");
    let old = key_of(&at, &std::fs::read_to_string(&first).expect("the key"));
    assert_eq!(old.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, old.key()));
    let (ok, said) = run(&at, &["key", "create", "recovery"], &[PHRASE]);
    assert!(!ok && said.contains("has a recovery key already"), "{said}");
    let (ok, said) = confirm("  ");
    assert!(!ok && said.contains("on one line"), "{said}");
    let (ok, said) = confirm("a reason");
    assert!(!ok && said.contains("waits to be confirmed"), "{said}");

    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &first_text,
        ],
        &[PHRASE],
    );
    assert!(!ok && said.contains("is there already"), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &second_text,
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Recovery key replaced"), "{said}");
    // What the old paper still opens is said for the project's one
    // machine, which keeps no vault: the devices of a machine no longer
    // listed with one, never none.
    let replaced = last_box(&said, "Recovery key replaced");
    assert!(
        replaced.contains(&still_opens(
            "every device installed from a machine the project no longer lists with a vault \
             (none it lists keeps one now)"
        )),
        "{said}"
    );
    let new = key_of(&at, &std::fs::read_to_string(&second).expect("the key"));
    assert_eq!(new.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, new.key()));
    assert!(
        !opens(&at, old.key()),
        "the old key opens nothing written after"
    );
    let ada = opened(&common::administrator_key(&at));
    let written = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let isp = Vault::open(&written, &ada)
        .and_then(|vault| vault.get("isp"))
        .expect("ada reads it");
    assert_eq!(isp.expose_secret(), b"hunter2");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains(&format!(
            "  rotated:\n    - key: {}\n",
            old.public().expect("public")
        )) && project.contains("      by: ada\n"),
        "{project}"
    );
    replaced_and_vouched_for_still(&at, &first_text);
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

/// The row *Still opens* of a replacement's summary, [`bare`], for the
/// devices `which`.
fn still_opens(which: &str) -> String {
    bare(&format!(
        "Still opens  the unlock key of {which}, escrowed to the old key on the ESPs of each \
         device installed from an image built while it was the project's: with a device's disk \
         or a copy of its ESP, the old paper opens that device's vault and pools until its \
         escrow is renewed, and an older copy of an ESP whatever is renewed"
    ))
}

#[test]
fn a_replacement_names_both_devices_of_a_project_the_old_paper_still_opens() {
    let at = project_with("recovery-devices", "");
    let file = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&file).expect("the project");
    let one = "machines:\n  - name: gw\n    instances: one\n";
    assert!(project.contains(one), "{project}");
    std::fs::write(
        &file,
        project.replace(
            one,
            "machines:\n  - name: gw\n    instances: one\n  - name: files\n    instances: one\n",
        ),
    )
    .expect("a second machine");
    // Each with a vault, for the encrypted pool that needs it.
    for machine in ["gw", "files"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
             encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    founded(&at);
    let (first, second) = (at.join("first.txt"), at.join("second.txt"));
    for (verb, words) in [("create", &first), ("rotate", &second)] {
        let (ok, said) = run(
            &at,
            &[
                "key",
                verb,
                "recovery",
                "--recovery-key-file",
                &words.display().to_string(),
            ],
            &[PHRASE],
        );
        assert!(ok, "{said}");
        if verb == "rotate" {
            // The command's own summary names both, as the project lists
            // them, and the devices of machines it no longer lists.
            assert!(
                last_box(&said, "Recovery key replaced").contains(&still_opens(
                    "gw, files and every device installed from a machine the project no longer \
                     lists with a vault"
                )),
                "{said}"
            );
        }
    }
}

/// In the project in `at`, whose recovery key was `old` -- a file -- before
/// ada replaced it: the old key admits nobody, a file that is not there is
/// read by nobody, and anna, admitted by ada, renews without vouching for
/// the key ada vouched for.
fn replaced_and_vouched_for_still(at: &Path, old: &str) {
    // The old key admits nobody any more, and a file that is not there is
    // read by nobody.
    let anna = at.join("anna/id_atomos");
    common::asks(at, &anna, "anna", PHRASE);
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    let missing = at.join("missing.txt").display().to_string();
    for (file, refused) in [
        (old, "not the project's recovery key"),
        (missing.as_str(), "reading the recovery key from"),
    ] {
        let (ok, said) = run(
            at,
            &[
                "admin",
                "add",
                "anna",
                "--right=full",
                "--recovery",
                "--recovery-key-file",
                file,
                "--fingerprint",
                &fingerprint,
            ],
            &[],
        );
        assert!(!ok && said.contains(refused), "{said}");
    }
    // An administrator who did not vouch for it renews, and ada's
    // vouching stands.
    let (ok, said) = run(
        at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run_as(at, &anna, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(project.contains("  made:\n    by: ada\n"), "{project}");
    // Ada renews: what she signed of the recovery key, her vouching and her
    // replacement, she signs again with the new key.
    let (ok, said) = run(at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let (ok, said) = run(at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
    // Anna removes her, replacing the key: ada's replacement is signed again
    // by anna, and the new key's words shown.
    let (ok, said) = run_as(
        at,
        &anna,
        &["admin", "remove", "ada", "--rotate-recovery"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("PROJECT RECOVERY KEY: opens ") && !said.contains("where ada ever saw"),
        "{said}"
    );
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        !project.contains("by: ada")
            && project.matches("      uses: 0\n      by: anna\n").count() == 2,
        "{project}"
    );
    let (ok, said) = run_as(at, &anna, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

#[test]
fn a_recovery_key_whose_vault_cannot_be_written_leaves_no_key_file_and_every_file_as_it_was() {
    let at = project_with("recovery-fails", "");
    founded(&at);
    let before = files_of(&at);
    // The key file in a directory of its own, the project's read-only: the
    // key file is written, and the project's file and its vault cannot be
    // written beside themselves after it.
    let papers = at.join("papers");
    std::fs::create_dir(&papers).expect("made");
    let paper = papers.join("paper.txt");
    let paper_text = paper.display().to_string();
    let writable = |mode| moded(&at, mode);
    // The lock's directory is there, as a command on the project makes it.
    std::fs::create_dir_all(at.join("atomos.project.keys")).expect("made");
    writable(0o500);
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[PHRASE],
    );
    writable(0o700);
    assert!(
        !ok && said.contains("no recovery key was made")
            && said.contains("was taken away again")
            && said.contains("could not be written"),
        "{said}"
    );
    assert!(
        !paper.exists(),
        "no file holds a key the project does not name"
    );
    assert_eq!(files_of(&at), before);

    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let key = key_of(&at, &std::fs::read_to_string(&paper).expect("the key"));
    assert_eq!(key.public().expect("public"), listed_recovery(&at));
    assert!(opens(&at, key.key()));
}

/// `text` with every space and frame line taken out, as [`says_whole`]
/// compares it.
fn bare(text: &str) -> String {
    text.chars()
        .filter(|character| {
            !character.is_whitespace() && !('\u{2500}'..='\u{257f}').contains(character)
        })
        .collect()
}

/// What the last box titled `title` in `said` holds below its title,
/// [`bare`].
fn last_box(said: &str, title: &str) -> String {
    let at = said.rfind(title).expect("the box") + title.len();
    let inside = &said[at..];
    bare(&inside[..inside.find('\u{2514}').expect("the box whole")])
}

/// One answer to a new key's words asked back: one word miscopied, the
/// fourteenth.
fn one_word_wrong() -> common::recovery::Typed {
    Box::new(|words: &str| Some(miscopied(words, &[13])))
}

/// One answer to a new key's words asked back: nothing, the end of input.
fn nothing_typed() -> common::recovery::Typed {
    Box::new(|_: &str| None)
}

#[test]
fn a_new_recovery_key_is_made_only_once_its_words_are_typed_back_whole() {
    let at = project_with("recovery-typed-back", "");
    founded(&at);
    let key = common::administrator_key(&at);
    let before = files_of(&at);
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    // A stop at every step -- before anything is typed back, after one
    // mistake, after two -- and the third mistake, which ends it: shown on
    // the terminal or written to a file, nothing is made, and the file is
    // taken away again.
    for (mistakes, stopped, ended) in [
        (0, true, "nothing was typed back"),
        (1, true, "nothing was typed back"),
        (2, true, "nothing was typed back"),
        (3, false, "did not match three times"),
    ] {
        for in_file in [false, true] {
            let mut arguments = vec!["key", "create", "recovery"];
            if in_file {
                arguments.extend(["--recovery-key-file", paper_text.as_str()]);
            }
            let answers = (0..mistakes)
                .map(|_| one_word_wrong())
                .chain(stopped.then(nothing_typed))
                .collect();
            let (code, said) =
                common::answered_in(&at, (&key, &arguments), (&[PHRASE], answers), &[]);
            assert!(
                code != Some(0)
                    && said.contains(ended)
                    && said
                        .contains("Nothing was made: the project and its vault are as they were"),
                "{said}"
            );
            assert_eq!(
                said.matches(common::recovery::MISTAKEN).count(),
                mistakes.min(2),
                "{said}"
            );
            if mistakes > 0 {
                // A mistake names its place, and no word: neither what was
                // typed nor what is right.
                assert_eq!(
                    last_box(&said, common::recovery::MISTAKEN),
                    bare(
                        "Paper word 14 on your paper is not the code's: compare it with the \
                         words shown and correct it Again type the 27 words back from your \
                         paper once more; a third mistake ends it"
                    ),
                    "{said}"
                );
            }
            assert_eq!(files_of(&at), before, "{said}");
            assert!(!paper.exists(), "{said}");
        }
    }
    // Typed back right after a mistake: made, and recorded so.
    let (code, said) = common::answered_in(
        &at,
        (&key, &["key", "create", "recovery"]),
        (&[PHRASE], vec![one_word_wrong(), common::recovery::right()]),
        &[],
    );
    assert!(
        code == Some(0) && said.contains("Recovery key made") && says_whole(&said, "Recorded made"),
        "{said}"
    );
    let made = key_of(
        &at,
        &common::recovery::shown_words(&said).expect("the words shown"),
    );
    assert!(opens(&at, made.key()));
}

#[test]
fn a_replacement_and_a_first_key_stopped_before_their_words_are_typed_back_change_nothing() {
    // Replaced: the old key stays the project's, and opens the vault.
    let at = Workspace::new("recovery-rotate-stopped");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "init",
            "--people=4",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let old = key_of(&at, &printed_words(&said));
    let key = common::administrator_key(&at);
    let before = files_of(&at);
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    let sheet = at.join("sheet.txt");
    let sheet_text = sheet.display().to_string();
    for arguments in [
        &["key", "rotate", "recovery"][..],
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &paper_text,
        ],
        &[
            "key",
            "rotate",
            "recovery",
            "--blank-sheet-output",
            &sheet_text,
        ],
    ] {
        let (code, said) = common::answered_in(
            &at,
            (&key, arguments),
            (&[PHRASE], vec![nothing_typed()]),
            &[],
        );
        assert!(
            code != Some(0) && said.contains("nothing was typed back"),
            "{said}"
        );
        // The emergency sheet written first goes with the key that was not
        // made: nothing is left in the way of the run after.
        if arguments.contains(&"--blank-sheet-output") {
            assert!(
                said.contains("Emergency sheet written")
                    && said.contains("the emergency sheet of a key that was not made"),
                "{said}"
            );
        }
        assert_eq!(files_of(&at), before, "{said}");
        assert!(!paper.exists(), "{said}");
        assert!(!sheet.exists(), "{said}");
        assert!(opens(&at, old.key()));
    }
    // A first key, by init: no project is made.
    let fresh = Workspace::new("recovery-init-stopped");
    let arguments = [
        "--yes",
        "init",
        "--people=4",
        "--mail=ada@example.org",
        "--administrator",
        "ada",
    ];
    let (code, said) = common::answered_in(
        &fresh,
        (&common::administrator_key(&fresh), &arguments),
        (&[PHRASE, PHRASE], vec![nothing_typed()]),
        &[],
    );
    assert!(
        code != Some(0) && said.contains("nothing was typed back"),
        "{said}"
    );
    for made in ["atomos.project.yaml", "atomos.project.vault"] {
        assert!(!fresh.join(made).exists(), "{made}: {said}");
    }
}

#[test]
fn a_renewal_vouches_for_the_recovery_key_again_and_the_vault_keeps_it() {
    let at = Workspace::new("recovery-renew");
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
    let key = key_of(&at, &printed_words(&said));
    let before = opened(&common::administrator_key(&at));
    let (ok, said) = run(&at, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok && said.contains("Key renewed"), "{said}");
    let after = opened(&common::administrator_key(&at));
    assert_ne!(
        after.public().expect("public"),
        before.public().expect("public")
    );
    assert!(opens(&at, key.key()), "still encrypted to the recovery key");
    assert!(opens(&at, &after));
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let read = atomos_config::project::read("atomos.project.yaml", &project).expect("it reads");
    let made = &read.recovery.as_ref().expect("a recovery key").made;
    let signature =
        atomos_vault::administrator::Signature::read(&made.signature.value).expect("a signature");
    assert_eq!(signature.signer(), &after.public().expect("public"));
    let (ok, said) = run(&at, &["--yes", "validate"], &[]);
    assert!(ok, "{said}");
}

/// A directory of this test's own whose `gw` refers to the vault's `isp`,
/// which it opens at boot by passphrase, and is bound to its socket: a
/// build of it opens the project's vault before anything takes minutes.
/// Its one network the internet reaches into, it names it for the receiver
/// of pushed versions (decision 0098), which nothing derives there.
fn vaulted_gw(name: &str) -> Workspace {
    let at = project_with(name, "");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  - \
         name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\nplane: gw\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: false\n    \
         pppoe:\n      username: ISP-user\n      \
         password: vault:isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("gw");
    // Its choices written before its project admits the administrator the
    // last of them needs, which a project of nobody's refuses.
    atomos_config::recommended::write(&at).expect("its choices written");
    let gw = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("gw");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        format!(
            // The digest: the framed digest (`digest::framed`, domain "atomos finding facts") of
            // "reached-from-the-internet", "updates", "updates.reachable_from: wan", as an
            // independent implementation (Python's hashlib over the length-prefixed fields)
            // computes it.
            "{gw}updates:\n  reachable_from: [wan]\nacknowledge:\n  - warning: \
             reached-from-the-internet\n    subject: updates\n    digest: \
             475fb972084c51425c495b7360ba692d4e8649dc4e4e61c666d6ebeb746bd88b\n    because: the \
             tests' machine is never booted\n"
        ),
    )
    .expect("gw");
    at
}

/// `atomos build` of `gw` in `at`, made by [`vaulted_gw`]: a build that
/// stops before anything is fetched, with what it said.
fn built_to_its_init(at: &Path) -> String {
    built_to_its_init_as(at, &common::administrator_key(at))
}

/// [`built_to_its_init`], with the administrator key at `key`.
fn built_to_its_init_as(at: &Path, key: &Path) -> String {
    let programs = common::stand_ins_but(at, &["atomos-init"]);
    let (ok, said) = run_as(
        at,
        key,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[PHRASE],
    );
    assert!(!ok, "{said}");
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
    said
}

#[test]
fn a_recovery_block_put_back_from_before_its_rotation_is_refused_at_build() {
    let at = vaulted_gw("anchor-rollback");
    founded(&at);
    let (first, second) = (at.join("first.txt"), at.join("second.txt"));
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-file",
            &first.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let before_rotation =
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let vault = at.join("atomos.project.vault");
    let vault_before = std::fs::read_to_string(&vault).expect("the vault");
    let (ok, said) = run(
        &at,
        &[
            "key",
            "rotate",
            "recovery",
            "--recovery-key-file",
            &second.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let rotated = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    // Held to the vault, the build goes on past it, to the init it lacks.
    let said = built_to_its_init(&at);
    assert!(
        said.contains("Bring the machine's vault") && said.contains("atomos-init is not in"),
        "{said}"
    );

    // The block of before, validly signed in its day, put back: it reads,
    // and the vault, which only a key holder writes, says otherwise.
    std::fs::write(at.join("atomos.project.yaml"), &before_rotation).expect("put back");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    let old = key_of(&at, &std::fs::read_to_string(&first).expect("the key"))
        .public()
        .expect("public")
        .fingerprint();
    let said = built_to_its_init(&at);
    assert!(
        said.contains("says other administrators than its vault")
            && said.contains(&format!(
                "the project's file says {old}, replaced 0 time(s)"
            ))
            && said.contains("replaced 1 time(s)"),
        "{said}"
    );
    let (ok, said) = stored(&at, &["vault", "set", "other"], (PHRASE, "x"));
    assert!(!ok && said.contains("says other administrators"), "{said}");
    // Its vault of before put back with it, as a revert of the rotation
    // puts both back: sealed to the key this computer took out of it.
    let vault_rotated = std::fs::read_to_string(&vault).expect("the vault");
    std::fs::write(&vault, &vault_before).expect("put back");
    let said = built_to_its_init(&at);
    assert!(
        said.contains(&format!(
            "is sealed to the recovery key ({old}), which a write on this computer took out of it"
        )),
        "{said}"
    );
    std::fs::write(&vault, &vault_rotated).expect("as it is");
    std::fs::write(at.join("atomos.project.yaml"), &rotated).expect("as it is");
    let (ok, said) = stored(&at, &["vault", "set", "other"], (PHRASE, "x"));
    assert!(ok, "{said}");
}

/// What Git does not keep of a project: the keys directory, which its
/// `.gitignore` names, where a test keeps its administrators' own keys, and
/// the program a build's stand-ins are laid from.
const UNCOMMITTED: [&str; 4] = ["atomos.project.keys", ".administrator", "carl", "program"];

/// Whether `name`, a path in a project, is none Git keeps: [`UNCOMMITTED`],
/// or the stand-ins of a build's programs
/// ([`common::stand_ins_named`]).
fn uncommitted(name: &Path) -> bool {
    UNCOMMITTED.iter().any(|not| name == Path::new(not))
        || name
            .to_str()
            .is_some_and(|name| name.starts_with("programs-"))
}

/// The files of the project in `at` a repository keeps, each by its path
/// in it, as they are: every one but [`UNCOMMITTED`].
fn committed(at: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut directories = vec![at.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            let name = path.strip_prefix(at).expect("in it").to_path_buf();
            if uncommitted(&name) {
                continue;
            }
            if path.is_dir() {
                directories.push(path);
            } else {
                files.push((name, std::fs::read(&path).expect("read")));
            }
        }
    }
    files.sort();
    files
}

/// The project in `to` made what `files` say, as a pull or a revert
/// leaves it: each file written as it is there, and one that is not there
/// taken away.
fn as_committed_in(to: &Path, files: &[(std::path::PathBuf, Vec<u8>)]) {
    for (name, _) in committed(to) {
        if !files.iter().any(|(there, _)| *there == name) {
            std::fs::remove_file(to.join(name)).expect("taken away");
        }
    }
    for (name, bytes) in files {
        let path = to.join(name);
        std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
        std::fs::write(path, bytes).expect("written");
    }
}

/// Where realuse-r35's story stands once carl removed ada
/// ([`ada_removed_by_carl`]).
struct CarlsRemoval(
    /// ada's computer, where she founded the project.
    Workspace,
    /// ada's administrator key.
    std::path::PathBuf,
    /// carl's administrator key.
    std::path::PathBuf,
    /// carl's computer, the one that wrote the removal.
    Workspace,
    /// The files the repository kept before the removal ([`committed`]).
    Vec<(std::path::PathBuf, Vec<u8>)>,
);

/// realuse-r35's story up to the removal, in workspaces named after
/// `name`: ada founds the project, made by [`vaulted_gw`], and admits
/// carl; carl, on another computer, pulls it and removes ada.
fn ada_removed_by_carl(name: &str) -> CarlsRemoval {
    let ada_s = vaulted_gw(name);
    let ada = founded(&ada_s);
    let carl = ada_s.join("carl/id_atomos");
    common::asks(&ada_s, &carl, "carl", PHRASE);
    admits(&ada_s, &carl, "carl");
    let before = committed(&ada_s);
    let carl_s = Workspace::new(&format!("{name}-carl"));
    as_committed_in(&carl_s, &before);
    let (ok, said) = run_as(&carl_s, &carl, &["admin", "remove", "ada"], &[PHRASE]);
    assert!(ok, "{said}");
    CarlsRemoval(ada_s, ada, carl, carl_s, before)
}

/// The words in which a command on carl's computer refuses the vault once
/// it is sealed again to ada's key at `ada`, which carl's removal took out
/// of it: her key, the ways it can have come back, and both ways out.
fn ada_readmitted(ada: &Path) -> [String; 4] {
    let fingerprint = opened(ada).public().expect("public").fingerprint();
    [
        format!("is sealed to ada ({fingerprint}), which a write on this computer took out of it"),
        "by a revert or a copy put back, or by an admission made on another computer".to_owned(),
        "`atomos vault restore -p ".to_owned(),
        "`atomos vault accept -p ".to_owned(),
    ]
}

/// Verifies: REQ-VAULT-368; decision 0057 ("leaving rotates what the leaver
/// could read") and decision 0096 as amended 2027-01-01 (realuse-r35-2).
/// Technique: realuse-r35's story across two computers and one repository
/// -- ada founds the project and admits carl; carl, on another computer,
/// removes ada and pushes; ada, removed, reverts that commit and pushes,
/// and carl pulls. A pull and a revert are the committed files put as the
/// commit says (Git itself is an external command, CONTRIBUTING section 3).
/// Oracle: carl's build past the vault after the removal; after the revert,
/// refused before it fetches anything, in the one sentence naming ada's key
/// and both ways out; the restore asking for the project's file; past the
/// vault again once the revert is reverted. Escape: ESC-64.
#[test]
fn a_removal_the_one_removed_puts_back_is_refused_where_it_was_written() {
    let CarlsRemoval(ada_s, ada, carl, carl_s, before) = ada_removed_by_carl("put-back-removed");
    let reached_its_init = |said: &str| {
        said.contains("Bring the machine's vault") && said.contains("atomos-init is not in")
    };
    let said = built_to_its_init_as(&carl_s, &carl);
    assert!(reached_its_init(&said), "past the vault: {said}");
    // What carl commits and pushes: the removal and what the build wrote.
    let removed = committed(&carl_s);
    as_committed_in(&ada_s, &removed);
    as_committed_in(&ada_s, &before);
    as_committed_in(&carl_s, &committed(&ada_s));
    let said = built_to_its_init_as(&carl_s, &carl);
    for words in ada_readmitted(&ada) {
        assert!(said.contains(&words), "{words}: {said}");
    }
    // The restore asks for the project's file the revert put back too --
    // carl is the first administrator of the vault it would put back.
    let (ok, said) = run_as(&carl_s, &carl, &["vault", "restore"], &[PHRASE]);
    assert!(
        !ok && said.contains(
            "this project's vault from after a change of its administrators, which the \
             project's file was put back from, and nothing was put back"
        ),
        "{said}"
    );
    // The revert reverted: the build goes on past the vault.
    as_committed_in(&carl_s, &removed);
    assert!(reached_its_init(&built_to_its_init_as(&carl_s, &carl)));
}

/// Verifies: REQ-VAULT-368. Technique: scenario. Oracle: specification.
/// realuse-r35's story with nothing written between the removal and its
/// revert: ada founds the project and admits carl; carl, on another
/// computer, removes ada and pushes; ada reverts that commit at once and
/// pushes, and carl pulls -- no build and no other write of the vault in
/// between. The vault put back then holds, by name, every entry and
/// compartment the vault of the removal holds, and is none of the vaults
/// this computer wrote before it: its copies find it in step, and its
/// anchor agrees with the list of administrators put back with it. Only
/// the record of the keys this computer took out of the vault finds it. On
/// carl's computer, the one that wrote the removal, the build stops before
/// it writes or fetches anything, and a write of the vault before it
/// writes anything, each in the one sentence naming ada's key and both
/// ways out; the vault put back stays as it is, since only `atomos vault
/// restore` puts another in its place. Decision 0096 as amended 2027-01-01
/// names the build and every guarded write as the places that refuse it,
/// and says that `atomos validate` opens no vault; `atomos vault verify`
/// and `atomos admin list`, which write nothing, are named by neither and
/// read it as any other vault. Escape: ESC-64.
#[test]
fn a_removal_put_back_with_nothing_written_since_is_refused_where_it_was_written() {
    // ada's workspace is bound to the end: her key and carl's lie in it.
    let CarlsRemoval(_ada_s, ada, carl, carl_s, before) = ada_removed_by_carl("put-back-untouched");
    // ada reverts carl's removal at once, and carl pulls the revert: the
    // committed files of before.
    as_committed_in(&carl_s, &before);
    let vault = carl_s.join("atomos.project.vault");
    let put_back = std::fs::read(&vault).expect("the vault");
    let readmitted = ada_readmitted(&ada);
    let refused = |said: &str, stops: &str| {
        said.contains(stops) && readmitted.iter().all(|words| said.contains(words.as_str()))
    };
    let said = built_to_its_init_as(&carl_s, &carl);
    // Judged with the write's, so that a red says what each of the two did.
    let built = refused(&said, "the build stops before it writes anything: ");
    let (ok, written) = run_as(
        &carl_s,
        &carl,
        &["vault", "set", "other", "--file", "-"],
        &[PHRASE, "x"],
    );
    assert!(
        built && !ok && refused(&written, "nothing is written: "),
        "the build: {said}\nthe write: {written}"
    );
    assert_eq!(std::fs::read(&vault).expect("the vault"), put_back);
}

#[test]
fn an_entry_put_back_in_the_list_by_hand_is_refused_at_build() {
    let at = vaulted_gw("anchor-entry");
    founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    admits(&at, &anna, "anna");
    let with_anna = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(ok, "{said}");

    // Her entry, admitted by ada's own signature, written in again: it
    // reads, and the vault knows she left.
    std::fs::write(at.join("atomos.project.yaml"), &with_anna).expect("written in by hand");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    let said = built_to_its_init(&at);
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    assert!(
        said.contains(&format!(
            "{fingerprint}, whom the project's file admits and the vault does not"
        )),
        "{said}"
    );
}

#[test]
fn a_scoped_admission_narrowed_or_removed_and_put_back_by_hand_is_refused_at_build() {
    // Decision 0096: dora's admission to `rollout`, validly signed by ada,
    // outlives its narrowing and her removal in the repository's history;
    // the vault's anchor keeps what ada last wrote, and holds the file to it.
    let at = vaulted_gw("anchor-scoped");
    founded(&at);
    let dora = at.join("dora/id_atomos");
    common::asks(&at, &dora, "dora", PHRASE);
    let fingerprint = opened(&dora).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "dora",
            "--right=rollout",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(
        ok && says_whole(&said, "it keeps their admission"),
        "{said}"
    );
    let project = at.join("atomos.project.yaml");
    let wide = std::fs::read_to_string(&project).expect("the project");
    let (ok, said) = run(
        &at,
        &["admin", "set", "dora", "--right", "diagnostics"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(
        !opens(&at, &opened(&dora)),
        "the vault is the owners' still"
    );
    let narrowed = std::fs::read_to_string(&project).expect("the project");
    let said = built_to_its_init(&at);
    assert!(said.contains("Bring the machine's vault"), "{said}");

    // The wider admission put back: it reads, and the vault says otherwise.
    std::fs::write(&project, &wide).expect("put back");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    let said = built_to_its_init(&at);
    assert!(
        said.contains(&format!("{fingerprint}: the vault keeps them appointed as"))
            && said.contains("right: diagnostics")
            && said.contains("says \"mail: dora@"),
        "{said}"
    );

    // Removed by ada, and put back: the vault knows she left.
    std::fs::write(&project, &narrowed).expect("as it is");
    let (ok, said) = run(&at, &["admin", "remove", "dora"], &[PHRASE]);
    assert!(
        ok && says_whole(&said, "Vault not encrypted anew"),
        "{said}"
    );
    std::fs::write(&project, &narrowed).expect("put back");
    let said = built_to_its_init(&at);
    assert!(
        said.contains(&format!("{fingerprint}, appointed as"))
            && said.contains("by the vault not at all"),
        "{said}"
    );
}

#[test]
fn a_vault_that_keeps_no_anchor_is_refused_where_it_is_opened() {
    // No project's vault atomos writes is without one: such a file is of an
    // atomos before, which is not read (decision 0082).
    let at = project_with("anchor-none", "");
    let ada = founded(&at);
    let key = opened(&ada);
    let mut unanchored = Vault::create(&[key.public().expect("public")]).expect("a vault");
    unanchored
        .put("isp", &Buffer::from(&b"hunter2"[..]))
        .expect("put");
    #[expect(
        clippy::disallowed_methods,
        reason = "a vault no command of atomos writes, laid down by hand: what the command is \
                  refused by"
    )]
    let written = unanchored.written().expect("written");
    assert!(!written.contains("\nanchor "));
    std::fs::write(at.join("atomos.project.vault"), &written).expect("put back");
    let (ok, said) = stored(&at, &["vault", "set", "other"], (PHRASE, "x"));
    assert!(
        !ok && said.contains("keeps no anchor") && said.contains("decision 0082"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault"),
        written
    );
}

#[test]
fn a_vault_is_held_to_whom_it_is_encrypted_to() {
    // A holder of the vault's key encrypted it to a stranger in anna's
    // place: its anchor agrees with the file, and its recipients do not.
    let at = project_with("anchor-recipients", "");
    let ada = founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let anna_s = opened(&anna).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=full",
            "--fingerprint",
            &anna_s,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let stranger = PrivateKey::generate()
        .expect("a key")
        .public()
        .expect("public");
    let path = at.join("atomos.project.vault");
    let held = Vault::open(
        &std::fs::read_to_string(&path).expect("the vault"),
        &opened(&ada),
    )
    .expect("opens");
    let other = held
        .rekeyed(&[opened(&ada).public().expect("public"), stranger.clone()])
        .expect("rekeyed");
    #[expect(
        clippy::disallowed_methods,
        reason = "a vault encrypted to a stranger behind the project's back: what the command is \
                  refused by"
    )]
    let sealed = other.written().expect("written");
    std::fs::write(&path, sealed).expect("put back");
    let (ok, said) = run(&at, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(
        !ok && said.contains(&format!("is not encrypted to: anna ({anna_s})"))
            && said.contains(&format!(
                "the file does not list: {}",
                stranger.fingerprint()
            )),
        "{said}"
    );
}

#[test]
fn a_renewal_of_another_than_the_first_cut_short_is_finished_by_the_next() {
    let at = project_with("renew-cut-anna", "");
    founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    admits(&at, &anna, "anna");
    let read = |path: &Path| std::fs::read_to_string(path).expect("there");
    let (vault, key, public) = (
        read(&at.join("atomos.project.vault")),
        read(&anna),
        read(&public_of(&anna)),
    );
    let kept = kept_beside_the_vault(&at);
    let (ok, said) = run_as(&at, &anna, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(ok, "{said}");
    let new = read(&anna);

    // Cut short once the project named her new key: the vault, what its
    // write keeps beside it and her key as they were, the new one kept
    // beside it.
    std::fs::write(at.join("atomos.project.vault"), &vault).expect("written");
    laid_back(&kept);
    std::fs::write(&anna, &key).expect("written");
    std::fs::write(public_of(&anna), &public).expect("written");
    std::fs::write(beside(&anna, ".renewing"), &new).expect("written");
    let (ok, said) = run_as(&at, &anna, &["key", "rotate", "administrator"], &[PHRASE]);
    assert!(
        ok && said.contains("Renewal finished, which a run cut short began"),
        "{said}"
    );
    assert!(opens(&at, &opened(&anna)));
    let (ok, said) = stored(&at, &["vault", "set", "other"], (PHRASE, "x"));
    assert!(ok, "{said}");
}

#[test]
fn one_who_asked_is_appointed_nothing_and_one_listed_by_key_names_a_mail() {
    // Decision 0096: one who asked holds no right yet, to be changed; nobody
    // of a name holds nothing at all; and one listed now, with their key, is
    // listed with their address too -- refused, each, before anything asks.
    let at = project_with("rights-refused", "");
    founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let (ok, said) = run(&at, &["admin", "set", "anna", "--right=lock"], &[]);
    assert!(!ok && said.contains("anna asks to be admitted"), "{said}");
    let (ok, said) = run(&at, &["admin", "set", "nobody", "--right=lock"], &[]);
    assert!(
        !ok && said.contains("lists nobody called \"nobody\""),
        "{said}"
    );
    let carl = PrivateKey::generate()
        .expect("a key")
        .public()
        .expect("public")
        .to_string();
    let (ok, said) = run(
        &at,
        &["admin", "add", "carl", "--right=lock", "--key", &carl],
        &[],
    );
    assert!(
        !ok && said.contains("give their mail with --mail"),
        "{said}"
    );
}

#[test]
fn scoped_rights_open_no_vault_and_only_an_owner_appoints() {
    // Decision 0096: anna admitted to look and to lock at berlin, as an
    // external -- the vault not hers; she appoints nobody, herself neither;
    // ada makes her an owner and the vault follows, takes it back and the
    // vault is encrypted anew without her; ada keeps hers, as her own
    // admission and anna's stand on it; anna leaves by herself, at once.
    let at = project_with("rights", "");
    let ada = founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let fingerprint = opened(&anna).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "add",
            "anna",
            "--right=diagnostics",
            "--right=lock:sites=berlin",
            "--external",
            "true",
            "--fingerprint",
            &fingerprint,
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert!(
        said.contains("diagnostics; lock on berlin, external"),
        "{said}"
    );
    assert!(!opens(&at, &opened(&anna)), "the vault is the owners'");
    assert!(opens(&at, &opened(&ada)));
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        project.contains(
            "    external: true\n    rights:\n      - right: diagnostics\n      - right: lock\n        \
             sites:\n          - berlin\n"
        ),
        "{project}"
    );
    let (ok, said) = run(&at, &["admin", "list"], &[]);
    assert!(ok && said.contains("anna@example.org"), "{said}");

    // Anna appoints nobody.
    let (ok, said) = run_as(
        &at,
        &anna,
        &["admin", "set", "anna", "--right", "full"],
        &[PHRASE],
    );
    assert!(!ok && said.contains("`full`"), "{said}");
    // A right the catalogue refuses, and nothing changed.
    let (ok, said) = run(&at, &["admin", "set", "anna", "--right", "owner"], &[]);
    assert!(!ok && said.contains("names no right"), "{said}");
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "set",
            "anna",
            "--right=diagnostics",
            "--right=lock:sites=berlin",
        ],
        &[],
    );
    assert!(!ok && said.contains("appointed so already"), "{said}");

    // Ada makes her an owner, and staff: the vault is hers as well.
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "set",
            "anna",
            "--right",
            "full",
            "--external",
            "false",
        ],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("encrypted to their key as well"),
        "{said}"
    );
    assert!(opens(&at, &opened(&anna)));
    assert!(admitted_in(&at).iter().any(|entry| entry.name == "anna"));
    // And takes it back: encrypted anew without her, each entry said.
    let (ok, said) = run(
        &at,
        &["admin", "set", "anna", "--right", "diagnostics"],
        &[PHRASE],
    );
    assert!(ok && said.contains("isp"), "{said}");
    assert!(!opens(&at, &opened(&anna)));
    assert!(opens(&at, &opened(&ada)));
    // Ada's `full` carries her admission and anna's.
    let (ok, said) = run(
        &at,
        &["admin", "set", "ada", "--right", "diagnostics"],
        &[PHRASE],
    );
    assert!(
        !ok && said.contains("ada admitted themselves, anna"),
        "{said}"
    );

    // Anna leaves by herself: she admitted nobody.
    let (ok, said) = run_as(&at, &anna, &["admin", "remove", "anna"], &[PHRASE]);
    assert!(ok, "{said}");
    assert!(admitted_in(&at).iter().all(|entry| entry.name != "anna"));
    assert!(opens(&at, &opened(&ada)));
}

#[test]
fn a_scoped_administrator_renews_here_and_elsewhere_and_the_vault_stays_the_owners() {
    // Decision 0096: bert holds `diagnostics` in two projects. His renewal
    // touches no vault -- it was never his -- and leaves the key his
    // admission is over as it was, so each vault's anchor holds still.
    let first = project_with("scoped-renew-first", "");
    founded(&first);
    let second = project_with("scoped-renew-second", "");
    founded(&second);
    let bert = first.join("bert/id_atomos");
    common::asks(&first, &bert, "bert", PHRASE);
    let (ok, said) = run_as(
        &second,
        &bert,
        &["admin", "init", "bert", "--mail", "bert@example.org"],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let fingerprint = opened(&bert).public().expect("public").fingerprint();
    for at in [&first, &second] {
        let (ok, said) = run(
            at,
            &[
                "admin",
                "add",
                "bert",
                "--right=diagnostics",
                "--fingerprint",
                &fingerprint,
            ],
            &[PHRASE],
        );
        assert!(ok, "{said}");
    }
    let (ok, said) = run_as(
        &first,
        &bert,
        &["key", "rotate", "administrator"],
        &[PHRASE],
    );
    assert!(
        ok && says_whole(&said, "not theirs: it is the owners' alone (decision 0096)"),
        "{said}"
    );
    let (ok, said) = run_as(
        &second,
        &bert,
        &["key", "rotate", "administrator"],
        &[PHRASE],
    );
    assert!(
        ok && said.contains("Key renewed here, as it was in another project"),
        "{said}"
    );
    for at in [&first, &second] {
        assert!(!opens(at, &opened(&bert)), "never his");
        assert_eq!(
            admitted_in(at)
                .iter()
                .find(|entry| entry.name == "bert")
                .expect("listed")
                .key,
            opened(&bert).public().expect("public")
        );
        // The vault opened, and held to the list: the anchor agrees.
        let (ok, said) = stored(at, &["vault", "set", "other"], (PHRASE, "x"));
        assert!(ok, "{said}");
    }
}

#[test]
fn an_owner_who_admitted_nobody_leaves_by_themselves_and_the_vault_without_them() {
    // Decision 0096: dora, admitted to `full` by ada, admitted nobody and
    // signed nothing of a recovery key: she removes herself, and her key
    // opens the vault once more, to encrypt it anew for those who stay.
    let at = project_with("owner-leaves", "");
    let ada = founded(&at);
    let dora = at.join("dora/id_atomos");
    common::asks(&at, &dora, "dora", PHRASE);
    admits(&at, &dora, "dora");
    assert!(opens(&at, &opened(&dora)));
    let (ok, said) = run_as(&at, &dora, &["admin", "remove", "dora"], &[PHRASE]);
    assert!(
        ok && says_whole(&said, "encrypted anew to the 1 who stay"),
        "{said}"
    );
    assert!(said.contains("isp"), "every secret she could read: {said}");
    assert!(admitted_in(&at).iter().all(|entry| entry.name != "dora"));
    assert!(!opens(&at, &opened(&dora)) && opens(&at, &opened(&ada)));
    let (ok, said) = stored(&at, &["vault", "set", "other"], (PHRASE, "x"));
    assert!(ok, "{said}");
}

#[test]
fn an_administrator_is_listed_with_a_mail_address_and_admitted_to_a_right() {
    // Neither is guessed (decision 0096): no `--mail`, or one with a name
    // around the address, and nothing is written; no `--right`, and nobody
    // is admitted.
    let at = project_with("mail", "");
    let before = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    std::fs::create_dir(at.join("elsewhere")).expect("a directory for a project");
    for (arguments, said_of) in [
        (&["admin", "init", "ada"][..], "--mail <address>"),
        (
            &["admin", "init", "ada", "--mail", "Ada <ada@example.org>"][..],
            "is no mail address",
        ),
        (
            &[
                "--yes",
                "init",
                "--people=4",
                "--organisation=Example office",
                "--title=The office's machines",
                "--administrator",
                "ada",
                "elsewhere",
            ][..],
            "--mail <address>",
        ),
    ] {
        let (ok, said) = run(&at, arguments, &[PHRASE, PHRASE]);
        assert!(!ok && said.contains(said_of), "{arguments:?}: {said}");
    }
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project"),
        before
    );
    assert_eq!(
        std::fs::read_dir(at.join("elsewhere"))
            .expect("there")
            .count(),
        0,
        "init wrote nothing"
    );
    let _ada = founded(&at);
    let anna = at.join("anna/id_atomos");
    common::asks(&at, &anna, "anna", PHRASE);
    let (ok, said) = run(&at, &["admin", "add", "anna"], &[PHRASE]);
    assert!(!ok && said.contains("--right full"), "{said}");
    assert!(admitted_in(&at).iter().all(|entry| entry.name != "anna"));
}
