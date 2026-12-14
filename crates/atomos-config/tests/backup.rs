// SPDX-License-Identifier: Apache-2.0

//! A machine's backup, as its file and its project write it (round 15, V6):
//! a target declared once in the project and named by the machine, never an
//! address of the machine's own (Q-271), the keys from the vault, and only
//! where there is a pool.

mod common;

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::backup::sftp_parts;

use common::projects::machine;

const PROJECT: &str = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
machines:
  - name: files
    instances: one
backups:
  - name: nas
    url: sftp://restic@nas.example.com/srv/restic
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll
";

/// A machine with a pool, its vault opened by a passphrase, and `backup`
/// as `written` says.
fn files(written: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
         mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n\
         {written}"
    )
}

fn refused_field(result: Result<atomos_config::schema::Config, Error>) -> String {
    match result {
        Err(Error::Invalid(invalid)) => invalid.field,
        Err(Error::Contradiction(contradiction)) => contradiction.primary.field,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

const NAMED: &str = "backup:\n  to: nas\n  login_key: vault:backup-ssh\n  repository_key: vault:backup-repository\n";

#[test]
fn a_machine_backs_up_to_the_target_its_project_names() {
    let config = machine(PROJECT, "files", &files(NAMED)).expect("assembles");
    let backup = config.backup.as_ref().expect("a backup");
    assert_eq!(backup.days(), 1, "every day unless written");
    assert_eq!(backup.calendar(), "daily");
    // The project's target, by the name the machine wrote.
    let target = backup.target.as_ref().expect("the target found");
    assert_eq!(
        (
            target.name.value.as_str(),
            target.url.value.as_str(),
            target.host_key.value.as_str()
        ),
        (
            "nas",
            "sftp://restic@nas.example.com/srv/restic",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll"
        )
    );
    // Both keys are the vault's, and asked for as any reference is.
    let referenced: Vec<&str> = config
        .references()
        .iter()
        .map(|reference| reference.field)
        .collect();
    assert!(referenced.contains(&"backup.login_key"), "{referenced:?}");
    assert!(
        referenced.contains(&"backup.repository_key"),
        "{referenced:?}"
    );
    // Built where the vault opens at boot: it takes ZFS's snapshots (M19.6).
    assert!(
        !atomos_config::unbuilt::derive(&config)
            .iter()
            .any(|unbuilt| unbuilt.entry.id == "unbuilt-backup")
    );
}

#[test]
fn a_backup_s_keys_are_references_to_entries_a_person_names() {
    // The secret itself written where its reference belongs, and an entry
    // atomos keeps for one machine -- the CA's key -- each refused at its
    // field, the secret not repeated.
    for (written, field) in [
        ("login_key: vault:backup-ssh", "backup.login_key"),
        (
            "repository_key: vault:backup-repository",
            "backup.repository_key",
        ),
    ] {
        let (name, _) = written.split_once(": ").unwrap_or_default();
        for (instead, problem) in [
            ("hunter2secret", "a value where a vault reference belongs"),
            ("vault:ca_root", "not a usable entry name"),
        ] {
            let source = files(&NAMED.replace(written, &format!("{name}: {instead}")));
            let Err(Error::Invalid(refused)) = machine(PROJECT, "files", &source) else {
                panic!("{field} as {instead} is refused");
            };
            assert_eq!(
                (refused.field.as_str(), refused.problem.as_str()),
                (field, problem)
            );
            assert!(
                !refused.found.contains("hunter2secret"),
                "{}",
                refused.found
            );
        }
    }
}

#[test]
fn a_target_the_project_does_not_declare_is_refused_at_the_name() {
    // A host key beside the name is no field of a machine's backup at all:
    // the target's, in the project (tests/spellings.rs).
    let elsewhere = NAMED.replace("to: nas", "to: offsite");
    assert_eq!(
        refused_field(machine(PROJECT, "files", &files(&elsewhere))),
        "backup.to"
    );
}

#[test]
fn an_address_in_a_machine_s_backup_is_refused_and_told_to_name_the_project_s_target() {
    // As a machine's file wrote it before every machine was one of a project
    // (Q-271): the address. Refused at it, with what to write instead -- the
    // target in the project, the name here.
    let written = "backup:\n  to: sftp://restic@192.0.2.10:2222/srv/restic/files\n  login_key: \
                   vault:backup-ssh\n  repository_key: vault:backup-repository\n";
    let refused = |source: &str| match machine(PROJECT, "files", &files(source)) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("expected a refusal, got {other:?}"),
    };
    let invalid = refused(written);
    assert_eq!(
        (
            invalid.field.as_str(),
            invalid.location.line,
            invalid.location.column
        ),
        ("backup.to", 11, 7),
        "at the address"
    );
    assert_eq!(invalid.problem, "an address where a target's name belongs");
    assert_eq!(
        invalid.expected,
        "the name of a target in the project's `backups`: nas"
    );
    assert_eq!(
        invalid.found,
        "\"sftp://restic@192.0.2.10:2222/srv/restic/files\""
    );
    assert!(
        invalid
            .remedy
            .contains("declare the target once in the project file"),
        "{}",
        invalid.remedy
    );
    assert!(invalid.remedy.contains("`to: nas`"), "{}", invalid.remedy);
    // Without the keys, and with an address of another scheme alike: an
    // address is never a name.
    for to in [
        "sftp://restic@nas.example.com/srv/restic",
        "rest:https://backup.example.com/files",
    ] {
        let bare = format!("backup:\n  to: {to}\n");
        let invalid = refused(&bare);
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            ("backup.to", 11),
            "{to}"
        );
        assert_eq!(invalid.problem, "an address where a target's name belongs");
    }
}

#[test]
fn a_backup_of_a_machine_with_no_pool_is_a_contradiction() {
    let source = format!("vault:\n  unlock: passphrase\n{NAMED}");
    assert_eq!(
        refused_field(machine(PROJECT, "files", &source)),
        "backup.to"
    );
}

#[test]
fn a_project_s_target_is_held_to_an_address_a_host_key_and_one_name() {
    for (from, to, field) in [
        (
            "url: sftp://restic@nas.example.com/srv/restic",
            "url: https://nas.example.com/restic",
            "backups.url",
        ),
        (
            "host_key: ssh-ed25519",
            "host_key: ssh-dss",
            "backups.host_key",
        ),
    ] {
        let project_source = PROJECT.replace(from, to);
        match project::read("atomos.project.yaml", &project_source) {
            Err(Error::Invalid(invalid)) => assert_eq!(invalid.field, field),
            other => panic!("{to}: {other:?}"),
        }
    }
    let twice = format!(
        "{PROJECT}  - name: nas\n    url: sftp://restic@other.example.com/srv\n    host_key: \
         ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly\n"
    );
    assert!(project::read("atomos.project.yaml", &twice).is_err());
}

#[test]
fn an_sftp_address_is_its_user_its_host_its_port_and_its_directory() {
    assert_eq!(
        sftp_parts("sftp://restic@nas.example.com/srv/restic"),
        Some(("restic", "nas.example.com", 22, "/srv/restic"))
    );
    assert_eq!(
        sftp_parts("sftp://restic@192.0.2.10:2222/srv"),
        Some(("restic", "192.0.2.10", 2222, "/srv"))
    );
    for refused in [
        "sftp://nas.example.com/srv",
        "sftp://restic@nas.example.com",
        "sftp://restic@nas.example.com/",
        "sftp://restic@nas.example.com:0/srv",
        "sftp://Restic@nas.example.com/srv",
        "sftp://restic@nas.example.com/srv//x",
        "sftp://restic@nas.example.com/srv restic",
        "sftp://restic@nas.example.com/$(id)",
    ] {
        assert_eq!(sftp_parts(refused), None, "{refused}");
    }
}

#[test]
fn every_claim_of_the_backup_is_built_where_the_vault_opens_at_boot() {
    use atomos_config::expectations::{Check, derive};
    // Where the vault opens at boot, each claim is asked as it is (M19.6).
    let opened = derive(&machine(PROJECT, "files", &files(NAMED)).expect("assembles"));
    let ids: Vec<&str> = opened
        .iter()
        .filter(|claim| claim.id.starts_with("backup:"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "backup:scheduled/data",
            "backup:ran/data",
            "backup:released/data",
            "backup:from_snapshots/data",
            "backup:unprivileged/data",
            "backup:restorable/data",
            "backup:restorer/data",
            "backup:key/data",
            "backup:repository/data",
            "backup:target",
            "backup:host_key",
        ]
    );
    for claim in opened
        .iter()
        .filter(|claim| claim.id.starts_with("backup:"))
    {
        assert!(
            !matches!(claim.check, Check::Unbuilt { .. }),
            "{} is said to be not built",
            claim.id
        );
    }
}

#[test]
fn a_restore_is_claimed_to_run_as_its_own_account_and_never_as_root() {
    use atomos_config::expectations::{Breaker, Check, derive};
    let claims = derive(&machine(PROJECT, "files", &files(NAMED)).expect("assembles"));
    let restorer = claims
        .iter()
        .find(|claim| claim.id == "backup:restorer/data")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &restorer.check else {
        panic!("a yes or no: {:?}", restorer.check);
    };
    // Broken by giving the restore back to root.
    let Breaker::Commands { breaks, .. } = &restorer.breaker else {
        panic!("{:?}", restorer.breaker);
    };
    assert!(breaks.contains("User=root"), "{breaks}");
    // What systemd says of each unit and what the account is decide it.
    let holds = |user: &str, dynamic: &str, account: &str| {
        let temporary = tempfile::tempdir().expect("a directory");
        let at = temporary.path();
        for (tool, script) in [
            (
                "systemctl",
                format!(
                    "case \"$*\" in \
                     'show --property=User --value atomos-restore-data.service'|\
                     'show --property=User --value atomos-restore-check-data.service') \
                     echo {user} ;; \
                     'show --property=DynamicUser --value '*) echo {dynamic} ;; \
                     *) exit 2 ;; esac"
                ),
            ),
            (
                "getent",
                format!("[ \"$*\" = 'passwd atomos-restore' ] && echo '{account}'"),
            ),
        ] {
            atomos_testkit::executable::write(
                at.join(tool),
                format!("#!/bin/sh\n{script}\n"),
                0o755,
            );
        }
        std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", at.display()))
            .status()
            .expect("sh runs")
            .success()
    };
    let account = "atomos-restore:x:944:944:atomos-restore:/nonexistent:/usr/sbin/nologin";
    assert!(holds("atomos-restore", "no", account));
    assert!(!holds("root", "no", account));
    assert!(!holds("", "yes", account));
    assert!(!holds(
        "atomos-restore",
        "no",
        "atomos-restore:x:944:944:atomos-restore:/home/r:/bin/sh"
    ));
}

#[test]
fn every_claim_of_the_backup_is_derived_and_not_built_where_the_vault_does_not_open() {
    use atomos_config::expectations::{Check, derive};
    let opened = derive(&machine(PROJECT, "files", &files(NAMED)).expect("assembles"));
    // The address is the target's, said of its line in the project file --
    // not of the name the machine's `to` says.
    let target = opened
        .iter()
        .find(|claim| claim.id == "backup:target")
        .expect("claimed");
    assert_eq!(
        (
            target.origin.field.as_str(),
            target.origin.line,
            target.origin.file()
        ),
        ("backups.url", Some(10), "atomos.project.yaml: ".to_owned())
    );
    // The host key is the target's, said of its line in the project file.
    let pinned = opened
        .iter()
        .find(|claim| claim.id == "backup:host_key")
        .expect("claimed");
    assert_eq!(
        (
            pinned.origin.field.as_str(),
            pinned.origin.line,
            pinned.origin.file()
        ),
        (
            "backups.host_key",
            Some(11),
            "atomos.project.yaml: ".to_owned()
        )
    );
    assert_eq!(
        pinned.check,
        Check::FileContains {
            path: "/etc/atomos/backup/known_hosts".to_owned(),
            needle: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll".to_owned(),
        }
    );
    // Where a TPM opens it, nothing gives the unit its keys: not built.
    let config = machine(
        PROJECT,
        "files",
        &files(NAMED).replace("unlock: passphrase", "unlock: tpm"),
    )
    .expect("assembles");
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .any(|unbuilt| unbuilt.entry.id == "unbuilt-backup")
    );
    let claims = derive(&config);
    for id in [
        "backup:scheduled/data",
        "backup:ran/data",
        "backup:key/data",
        "backup:repository/data",
        "backup:target",
        "backup:host_key",
    ] {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no {id}"));
        assert!(
            matches!(claim.check, Check::Unbuilt { .. }),
            "{id} is said to be not built: {:?}",
            claim.check
        );
    }
    let target = claims
        .iter()
        .find(|claim| claim.id == "backup:target")
        .expect("there");
    let Check::Unbuilt { claim, .. } = &target.check else {
        panic!("unbuilt");
    };
    assert_eq!(
        **claim,
        Check::FileContains {
            path: "/etc/atomos/backup/settings".to_owned(),
            needle: "to=sftp://restic@nas.example.com/srv/restic\n".to_owned(),
        },
        "the project's address, not the name"
    );
}

#[test]
fn the_timer_is_asked_for_the_calendar_its_interval_is_as_systemd_shows_it() {
    use atomos_config::expectations::{Check, derive};
    for (written, shown) in [
        ("", "OnCalendar=*-*-* 00:00:00"),
        ("  every: 7d\n", "OnCalendar=Mon *-*-* 00:00:00"),
        ("  every: 3d\n", "OnCalendar=*-*-01/3 00:00:00"),
    ] {
        let claims = derive(
            &machine(PROJECT, "files", &files(&format!("{NAMED}{written}"))).expect("assembles"),
        );
        let scheduled = claims
            .iter()
            .find(|claim| claim.id == "backup:scheduled/data")
            .expect("claimed");
        let Check::CommandSucceeds { argv } = &scheduled.check else {
            panic!("asked by a command: {:?}", scheduled.check);
        };
        assert!(
            argv.last().is_some_and(|script| script.contains(shown)),
            "{shown} in {argv:?}"
        );
    }
}

#[test]
fn a_backup_takes_every_dataset_atomos_makes_on_its_pool_and_breaks_each_new_claim() {
    use atomos_config::expectations::{Breaker, Check, derive};
    // The declared dataset, the journal's, PostgreSQL's and the runtime
    // vault's on the first pool, each at its place (M19.6); none of a pool
    // the configuration does not declare.
    let written = files(NAMED).replace(
        "\nbackup:",
        "\npostgres:\n  databases:\n    - name: notes\nbackup:",
    );
    let config = machine(PROJECT, "files", &written).expect("assembles");
    assert_eq!(
        config.backed_up("data"),
        [
            ("srv", "/srv"),
            ("atomos-journal", "/var/log/journal"),
            ("atomos-postgresql", "/var/lib/postgresql"),
            ("atomos-keyring", "/var/lib/atomos-keyring/vault"),
        ]
    );
    assert_eq!(config.backed_up("elsewhere"), []);
    let claims = derive(&config);
    let breaks = |id: &str| {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no {id}"));
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            panic!("{id} is broken by commands");
        };
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{id} is asked by a command");
        };
        (breaks.clone(), argv.join(" "))
    };
    // Snapshots taken and never let go, the live dataset where its snapshot
    // belongs, and restic given the power to administer and to mount.
    let (broken, asked) = breaks("backup:released/data");
    assert!(
        broken.contains("atomos-backup-snapshot-data.service.d'")
            && broken.contains("[Service]\nExecStopPost='"),
        "{broken}"
    );
    assert!(
        asked.contains("systemctl start atomos-backup-data.service")
            && asked.contains("--property=ActiveState --value atomos-backup-snapshot-data.service")
            && asked.contains("zfs list -H -t snapshot -o name -r 'data'")
            && asked.contains("' /run/atomos-backup/data/'"),
        "{asked}"
    );
    let (broken, asked) = breaks("backup:unprivileged/data");
    assert!(
        broken.contains("atomos-backup-data.service.d'")
            && broken.contains("CapabilityBoundingSet=CAP_SYS_ADMIN")
            && broken.contains("SystemCallFilter=@mount"),
        "{broken}"
    );
    assert!(
        asked.contains("grep -qiw cap_sys_admin")
            && asked.contains("grep -q /dev/zfs")
            && asked.contains("mount|umount|umount2|move_mount")
            && asked.ends_with("systemctl start atomos-backup-data.service"),
        "{asked}"
    );
    let (broken, asked) = breaks("backup:from_snapshots/data");
    assert!(
        broken.contains("BindReadOnlyPaths=/srv:/run/atomos-backup/data/srv"),
        "{broken}"
    );
    assert!(
        asked.contains("_SYSTEMD_INVOCATION_ID=$run")
            && asked
                .contains("snapshots alone, each mounted read-only at /run/atomos-backup/data:"),
        "{asked}"
    );
}

#[test]
fn a_backup_is_made_every_whole_day_to_every_thirtieth_and_at_no_other_interval() {
    for every in ["7d", "30d"] {
        let written = format!("backup:\n  to: nas\n  every: {every}\n");
        assert!(
            machine(PROJECT, "files", &files(&written)).is_ok(),
            "{every}"
        );
    }
    for every in ["12h", "31d", "36h"] {
        let written = format!("backup:\n  to: nas\n  every: {every}\n");
        let refused = machine(PROJECT, "files", &files(&written));
        assert_eq!(refused_field(refused), "backup.every", "{every}");
    }
}

#[test]
fn a_key_atomos_would_keep_under_a_name_the_vault_cannot_take_is_refused() {
    // Fifty characters: `backup_login_` and the name fit the vault's 64,
    // `backup_repository_` and the name do not; fifty-two, neither does.
    for (length, field) in [(50, "backup.repository_key"), (52, "backup.login_key")] {
        let long = format!("files-{}", "x".repeat(length - 6));
        let project = PROJECT.replace("  - name: files\n", &format!("  - name: {long}\n"));
        let refused = machine(&project, &long, &files("backup:\n  to: nas\n"));
        let Err(Error::Invalid(invalid)) = refused else {
            panic!("expected a refusal, got {refused:?}");
        };
        assert_eq!(invalid.field, field, "{length}");
        assert!(
            invalid.to_string().contains("shorten the machine's name"),
            "{invalid}"
        );
        // Written by a person, the entry is theirs to name.
        assert!(machine(&project, &long, &files(NAMED)).is_ok());
    }
}
