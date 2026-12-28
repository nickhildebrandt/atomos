// SPDX-License-Identifier: Apache-2.0

//! The project's lock list through the binary: `atomos build --locked` and
//! `atomos lock update` refuse what they cannot build from before anything
//! is fetched -- no lock list, one that does not read, no project -- and a
//! build held to one is refused an archive the lock list names no state of.
//! What a build takes of the archive by it is the engine's, tested there
//! against snapshot.debian.org's fixtures; what it writes back and says, the
//! command's own tests. And the one line a build says before it reads any
//! machine of a project: what is proprietary in an image.

#[expect(
    dead_code,
    reason = "the project directory alone: this target runs nothing through `run`"
)]
mod common;

use std::path::Path;

use atomos_engine::lock::{Kind, Lock};
use atomos_testkit::timeout::Timeout;

use common::Workspace;

/// A project of `machines`, each a machine file saying `machine`.
fn project_saying(name: &str, machines: &[&str], machine: &str) -> Workspace {
    let at = Workspace::new(&format!("lock-{name}"));
    let listed = machines
        .iter()
        .map(|machine| format!("  - name: {machine}\n    instances: one\n"))
        .collect::<Vec<_>>()
        .concat();
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n\
             {listed}"
        ),
    )
    .expect("a project");
    for each in machines {
        std::fs::write(at.join(format!("{each}.atomos.yaml")), machine).expect("a machine");
    }
    // Their choices written, where the machines read at all: a test of one
    // that does not reads it as written.
    if atomos_config::project::image("machine.atomos.yaml", machine).is_ok() {
        atomos_config::recommended::write(&at).expect("its choices written");
    }
    at
}

/// What `atomos --yes <arguments>` in `at` exits with, and says.
fn exited_and_said(at: &Path, arguments: &[&str]) -> (Option<i32>, String) {
    let produced = common::atomos()
        .env("ATOMOS_ADMIN_KEY", at.join(".administrator/id_atomos"))
        .args(["--yes"])
        .args(arguments)
        .current_dir(at)
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.code(), said)
}

#[test]
fn the_stand_ins_of_the_whole_table_lie_in_a_directory_of_a_bounded_name() {
    // Requirement: the directory of programs a test hands `--programs` is
    // named by what it holds, within the 255 bytes a name may have, however
    // many programs the table grows to. Technique: boundary -- every program
    // of the table at once, its full length; and equivalence -- two sets
    // apart. Oracle: NAME_MAX, the length the name is built to, and each
    // program laid in it.
    let every: Vec<&str> = atomos_programs::PROGRAMS
        .iter()
        .map(|program| program.name)
        .collect();
    assert!(every.len() > 40, "the whole table: {}", every.len());
    let named = common::stand_ins_named(&every);
    assert_eq!(named.len(), "programs-".len() + 16, "{named}");
    assert_ne!(named, common::stand_ins_named(&every[1..]));
    let at = Workspace::new("lock-stand-ins");
    let laid = common::stand_ins(&at, &every);
    assert_eq!(Path::new(&laid), at.join(&named));
    for name in &every {
        assert!(Path::new(&laid).join(name).is_file(), "{name} in {laid}");
    }
}

#[test]
fn a_build_held_to_a_lock_list_there_is_none_of_is_refused_before_anything_is_read() {
    let at = project_saying(
        "none",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    let (code, said) = exited_and_said(
        &at,
        &["build", "gw.atomos.yaml", "--locked", "--cache", "cache"],
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("--locked builds from the project's lock list, and there is none at ")
            && said.contains("atomos.project.lock: `atomos lock update` writes one"),
        "{said}"
    );
    assert!(!said.contains("Read configuration"), "{said}");
    assert!(!at.join("cache").exists(), "nothing was opened: {said}");
    // And a record's inputs are the record's: the two are one too many.
    let (code, said) = exited_and_said(
        &at,
        &["build", "--locked", "--from-record", "gw.manifest.json"],
    );
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("cannot be used with"), "{said}");
}

#[test]
fn a_lock_list_that_does_not_read_is_refused_by_a_build_and_by_its_update() {
    let at = project_saying(
        "unread",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    std::fs::write(at.join("atomos.project.lock"), "package vim\n").expect("written");
    let (code, said) = exited_and_said(&at, &["build", "gw.atomos.yaml", "--cache", "cache"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("reading the lock list "), "{said}");
    assert!(said.contains("line 1"), "{said}");
    let (code, said) = exited_and_said(&at, &["lock", "update", "--cache", "cache"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("reading the lock list ") && said.contains("move it away"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.lock")).expect("there"),
        "package vim\n",
        "left as it was"
    );
}

#[test]
fn a_lock_list_is_raised_for_a_project_and_every_machine_of_it_is_built() {
    // No project here.
    let nowhere = Workspace::new("lock-nowhere");
    let (code, said) = exited_and_said(&nowhere, &["lock", "update", "--cache", "cache"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(!nowhere.join("atomos.project.lock").exists());
    // Machines that do not read: the first one's build stops it, and no
    // lock list is written.
    let at = project_saying("unbuilt", &["gw", "nas"], "users: 3\n");
    let (code, said) = exited_and_said(&at, &["lock", "update", "--cache", "cache"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("gw.atomos.yaml"), "{said}");
    assert!(!at.join("atomos.project.lock").exists(), "{said}");
    // One machine whose build stops at its init, before it fetches
    // anything: no lock list either.
    let alone = project_saying(
        "alone",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    let programs = common::stand_ins(
        &alone,
        &[
            "atomos-time",
            "atomos-setup",
            "atomos-power",
            "atomos-node-health",
            "atomos-resident",
            "atomos-node",
        ],
    );
    let (code, said) = exited_and_said(
        &alone,
        &[
            "lock",
            "update",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(
        common::says_whole(&said, &format!("atomos-init is not in {programs}")),
        "{said}"
    );
    assert!(!alone.join("atomos.project.lock").exists(), "{said}");
}

/// Verifies: REQ-UPDATE-194. Technique: partition (a lock list holding no
/// input of the build). Oracle: specification (refused before anything is
/// fetched, naming the command that locks it; nothing written).
#[test]
fn a_build_held_to_a_lock_list_of_nothing_is_refused_before_it_fetches_and_writes_nothing() {
    let at = project_saying(
        "held",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    let programs = held_programs(&at);
    // A lock list of nothing: no atomos, no configuration of the machine,
    // no state of the archive -- refused by the first, before anything is
    // fetched (roadmap M9.78).
    std::fs::write(at.join("atomos.project.lock"), Lock::default().text()).expect("written");
    let (code, said) = exited_and_said(
        &at,
        &[
            "build",
            "gw.atomos.yaml",
            "--locked",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
    );
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("not as locked: this atomos, ")
            && said.contains(
                "is not the one the lock list holds, none: `atomos lock update` locks it, and \
                 so does a build without --locked"
            ),
        "{said}"
    );
    // Held to it, the build writes nothing back, and places nothing.
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.lock")).expect("there"),
        Lock::default().text()
    );
    assert!(!at.join("gw.efi").exists(), "{said}");
}

/// What follows `after` in `said`, to the first character that is no
/// letter, digit or dash: a value a refusal names.
fn named_after<'a>(said: &'a str, after: &str) -> &'a str {
    let at = said
        .find(after)
        .unwrap_or_else(|| panic!("{after:?} is not said: {said}"))
        + after.len();
    let rest = &said[at..];
    let end = rest
        .find(|letter: char| !(letter.is_ascii_alphanumeric() || letter == '-'))
        .unwrap_or(rest.len());
    &rest[..end]
}

/// The stand-ins of the programs a build of `gw` in `at` takes, in a
/// directory of their own: what `--programs` names.
fn held_programs(at: &Path) -> String {
    common::stand_ins(
        at,
        &[
            "atomos-init",
            "atomos-time",
            "atomos-setup",
            "atomos-power",
            "atomos-node-health",
            "atomos-resident",
            "atomos-node",
        ],
    )
}

/// `atomos build gw.atomos.yaml --locked` in `at`, of `lock` and with
/// `more` arguments, refused: what it says.
fn held_to(at: &Path, lock: &Lock, more: &[&str]) -> String {
    std::fs::write(at.join("atomos.project.lock"), lock.text()).expect("written");
    let programs = held_programs(at);
    let mut arguments = vec![
        "build",
        "gw.atomos.yaml",
        "--locked",
        "--programs",
        &programs,
        "--cache",
        "cache",
    ];
    arguments.extend_from_slice(more);
    let (code, said) = exited_and_said(at, &arguments);
    assert_eq!(code, Some(1), "{said}");
    said
}

/// A lock list of `gw`'s configuration and keys, as given, built by
/// `atomos`.
fn locking(configuration: &str, keys: Option<&str>, atomos: &str) -> Lock {
    let lock = Lock::default().with(Kind::Configuration, "gw", configuration, 1);
    match keys {
        Some(keys) => lock.with(Kind::Keys, "gw", keys, 1),
        None => lock,
    }
    .built_by(atomos, 1)
}

/// Verifies: REQ-UPDATE-194. Technique: state-transition (a lock list of no
/// atomos, of this atomos and another configuration, of no keys, of other
/// keys, of all as this build takes them; the machine's file changed).
/// Oracle: specification (a build held to the lock list takes the
/// configuration and the keys it holds and refuses others, naming both; the
/// same configuration read twice is the same).
#[test]
fn a_build_held_to_the_lock_list_takes_the_configuration_it_locked_and_no_other() {
    let at = project_saying(
        "configured",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    let held = |lock: &Lock| held_to(&at, lock, &[]);
    // This atomos, as it names itself where the lock list holds none.
    let said = held(&Lock::default());
    let atomos = named_after(&said, "not as locked: this atomos, ").to_owned();
    // This configuration, as it is named where the lock list holds another.
    let other = "a".repeat(64);
    let said = held(&locking(&other, None, &atomos));
    assert!(
        said.contains("not as locked: the configuration of gw is not what the lock list holds")
            && said.contains(&format!(
                ", and the lock list's {other}: `atomos lock update`"
            )),
        "{said}"
    );
    let configuration = named_after(&said, "its SHA-256 is ").to_owned();
    assert_eq!(configuration.len(), 64, "{said}");
    // The keys: none held, then others than the build's, named.
    let said = held(&locking(&configuration, None, &atomos));
    assert!(
        said.contains("not as locked: the lock list holds no keys of gw: `atomos lock update`"),
        "{said}"
    );
    let said = held(&locking(&configuration, Some(&other), &atomos));
    assert!(
        said.contains("not as locked: the keys of gw are not what the lock list holds"),
        "{said}"
    );
    let keys = named_after(&said, "their SHA-256 is ").to_owned();
    assert_eq!(keys.len(), 64, "{said}");
    // All as this build takes them: taken, read again by another run, and
    // the build goes on to what the lock list does not hold, the archive.
    let locked = locking(&configuration, Some(&keys), &atomos);
    let said = held(&locked);
    assert!(
        !said.contains("this atomos, ") && !said.contains("not as locked: the "),
        "{said}"
    );
    assert!(
        said.contains("the lock list names no state of the archive"),
        "{said}"
    );
    // The machine's file changed: another configuration, named.
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n  - name: ada\n    service: false\n",
    )
    .expect("changed");
    atomos_config::recommended::write(&at).expect("its choices written");
    let said = held(&locked);
    let changed = named_after(&said, "its SHA-256 is ");
    assert!(changed.len() == 64 && changed != configuration, "{said}");
}

/// Verifies: REQ-UPDATE-194. Technique: scenario (a project of `gw` and
/// `nas`; `gw` held to the lock list a build of it left, then a line of
/// `nas`'s file changed). Oracle: the coordinator's ruling on the review of
/// 2026-12-27, finding 1 -- `atomos build --locked gw` is never refused for
/// a line `gw` does not read.
#[test]
fn a_build_held_to_the_lock_list_takes_its_machine_whatever_another_machine_s_file_says() {
    let at = project_saying(
        "peers",
        &["gw", "nas"],
        "users:\n  - name: nick\n    service: false\n",
    );
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    let held = |lock: &Lock| held_to(&at, lock, &[]);
    let said = held(&Lock::default());
    let atomos = named_after(&said, "not as locked: this atomos, ").to_owned();
    let other = "a".repeat(64);
    let said = held(&locking(&other, None, &atomos));
    let configuration = named_after(&said, "its SHA-256 is ").to_owned();
    let said = held(&locking(&configuration, Some(&other), &atomos));
    let keys = named_after(&said, "their SHA-256 is ").to_owned();
    let locked = locking(&configuration, Some(&keys), &atomos);
    let taken = |said: &str| {
        !said.contains("not as locked: the ")
            && said.contains("the lock list names no state of the archive")
    };
    let said = held(&locked);
    assert!(taken(&said), "{said}");
    // nas's file changed: gw, which reads none of it, is taken as it was.
    std::fs::write(
        at.join("nas.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n  - name: ada\n    service: false\n",
    )
    .expect("changed");
    atomos_config::recommended::write(&at).expect("its choices written");
    let said = held(&locked);
    assert!(taken(&said), "{said}");
}

/// Verifies: REQ-UPDATE-194. Technique: partition (the machine's own keys,
/// or those `--keys` names). Oracle: the coordinator's ruling on the review
/// of 2026-12-24, finding 1 -- the same project with `--keys X` builds
/// `--locked` from a lock list of the keys in X, and without it is refused,
/// naming the keys.
#[test]
fn a_build_held_to_the_lock_list_takes_the_keys_it_is_given_as_locked() {
    let at = project_saying(
        "keyed",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    common::signing_keys(&at.join("elsewhere"));
    let given: &[&str] = &["--keys", "elsewhere"];
    // What this atomos and this configuration are, and the keys in X.
    let said = held_to(&at, &Lock::default(), given);
    let atomos = named_after(&said, "not as locked: this atomos, ").to_owned();
    let other = "a".repeat(64);
    let said = held_to(&at, &locking(&other, None, &atomos), given);
    let configuration = named_after(&said, "its SHA-256 is ").to_owned();
    let said = held_to(&at, &locking(&configuration, Some(&other), &atomos), given);
    let elsewhere = named_after(&said, "their SHA-256 is ").to_owned();
    let said = held_to(&at, &locking(&configuration, Some(&other), &atomos), &[]);
    let own = named_after(&said, "their SHA-256 is ").to_owned();
    assert!(
        elsewhere.len() == 64 && own.len() == 64 && elsewhere != own,
        "{elsewhere} {own}"
    );
    // Locked with the keys in X: taken with --keys X, refused without.
    let locked = locking(&configuration, Some(&elsewhere), &atomos);
    let said = held_to(&at, &locked, given);
    assert!(
        !said.contains("this atomos, ")
            && !said.contains("not as locked: the ")
            && said.contains("the lock list names no state of the archive"),
        "{said}"
    );
    let said = held_to(&at, &locked, &[]);
    assert!(
        said.contains(&format!(
            "not as locked: the keys of gw are not what the lock list holds -- their SHA-256 is \
             {own}, and the lock list's {elsewhere}"
        )),
        "{said}"
    );
}

#[test]
fn a_build_whose_db_key_is_not_its_certificate_s_is_refused_before_it_builds() {
    // Every build signs (Q-405): a key and a certificate that are not each
    // other's would sign what no firmware believes, so the build stops,
    // naming where they are, and writes nothing.
    let at = project_saying(
        "mismatched",
        &["gw"],
        "users:\n  - name: nick\n    service: false\n",
    );
    common::signing_keys(&at.join("atomos.project.keys/gw"));
    let (_, another) =
        atomos_build_signer::secure_boot::made_for_a_project("another").expect("another key");
    std::fs::write(at.join("atomos.project.keys/secure-boot-db.crt"), another).expect("written");
    let programs = common::stand_ins(
        &at,
        &[
            "atomos-init",
            "atomos-time",
            "atomos-setup",
            "atomos-power",
            "atomos-node-health",
            "atomos-resident",
            "atomos-node",
        ],
    );
    let (code, said) = exited_and_said(
        &at,
        &[
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
    );
    assert_eq!(code, Some(1), "{said}");
    // The signer beside the build opened them, and refuses the build its
    // certificate, saying why (roadmap M15.155).
    assert!(
        said.contains(
            "the signer refused secure-boot-db.certificate: the Secure Boot db key in \
             ./atomos.project.keys: secure boot: the db key is not the key of the db certificate \
             beside it"
        ),
        "{said}"
    );
    assert!(!at.join("gw.efi").exists(), "{said}");
}

/// Requirement: `atomos build` says once, before it reads any machine,
/// that an atomos image carries the proprietary parts its hardware needs
/// and that building one agrees to their terms, naming the manual's page
/// (D-20261229-1147-10) -- once for the command, however many machines it
/// builds. Technique: a project of two machines whose files do not read, so
/// that the build stops at the project before its first machine.
/// Oracle: the owner's one line, counted, and said before the refusal.
#[test]
fn a_build_of_two_machines_says_once_what_is_proprietary_before_either() {
    let at = project_saying("proprietary-said", &["gw", "files"], "nonsense: 1\n");
    let (code, said) = exited_and_said(&at, &["build", "--cache", "cache"]);
    assert_eq!(code, Some(1), "{said}");
    let note = "an atomos image carries the proprietary parts its hardware needs";
    assert_eq!(said.matches(note).count(), 1, "{said}");
    assert!(
        said.contains("manual/src/concepts/what-is-not-free.md"),
        "{said}"
    );
    let refused = said.find("nonsense").expect("the machine's key refused");
    assert!(said.find(note) < Some(refused), "{said}");
}
