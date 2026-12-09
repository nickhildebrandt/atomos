// SPDX-License-Identifier: Apache-2.0

//! A machine's backup, as its file and its project write it (round 15, V6):
//! a target named once in the project, or an SFTP address in a machine's
//! file of its own, the keys from the vault, and only where there is a pool.

use atomos_config::ConfigError;
use atomos_config::project;
use atomos_config::schema::backup::sftp_parts;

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
    to: sftp://restic@nas.example.com/srv/restic
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll
";

/// A machine with a pool, its vault opened by a passphrase, and `backup`
/// as `written` says.
fn files(written: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nstorage:\n  pools:\n    - name: data\n      disks: 1\n      \
         enforce_integrity: false\n      subvolumes:\n        - name: srv\n          path: /srv\n\
         {written}"
    )
}

fn assembled(project_source: &str, source: &str) -> Result<atomos_config::Config, ConfigError> {
    let project = project::read("atomos.project.yaml", project_source)?;
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == "files")
        .expect("an entry");
    let file = entry.file();
    let read = project::machine(&file, source, entry)?;
    project::assemble(&project, "atomos.project.yaml", entry, read, &file)
}

fn refused_field(result: Result<atomos_config::Config, ConfigError>) -> String {
    match result {
        Err(ConfigError::Invalid(invalid)) => invalid.field,
        Err(ConfigError::Contradiction(contradiction)) => contradiction.primary.field,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

const NAMED: &str =
    "backup:\n  to: nas\n  key: vault:backup-ssh\n  repository: vault:backup-repository\n";

#[test]
fn a_machine_backs_up_to_the_target_its_project_names() {
    let config = assembled(PROJECT, &files(NAMED)).expect("assembles");
    let backup = config.backup.as_ref().expect("a backup");
    assert_eq!(backup.days(), 1, "every day unless written");
    assert_eq!(backup.calendar(), "daily");
    assert_eq!(
        backup.sftp(),
        Some((
            "sftp://restic@nas.example.com/srv/restic",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll"
        ))
    );
    // Both keys are the vault's, and asked for as any reference is.
    let referenced: Vec<&str> = config
        .references()
        .iter()
        .map(|reference| reference.field)
        .collect();
    assert!(referenced.contains(&"backup.key"), "{referenced:?}");
    assert!(referenced.contains(&"backup.repository"), "{referenced:?}");
    // Built, with the vault opened at boot: nothing says otherwise.
    assert!(
        !atomos_config::unbuilt::derive(&config)
            .iter()
            .any(|unbuilt| unbuilt.entry.id == "unbuilt-backup")
    );
}

#[test]
fn a_target_nothing_names_is_refused_and_so_is_a_host_key_beside_a_name() {
    let elsewhere = NAMED.replace("to: nas", "to: offsite");
    assert_eq!(
        refused_field(assembled(PROJECT, &files(&elsewhere))),
        "backup.to"
    );
    let beside = format!("{NAMED}  host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly\n");
    assert_eq!(
        refused_field(assembled(PROJECT, &files(&beside))),
        "backup.host_key"
    );
}

#[test]
fn a_machine_s_own_file_writes_the_address_and_its_host_key() {
    let written = "backup:\n  to: sftp://restic@192.0.2.10:2222/srv/restic/files\n  host_key: \
                   ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY\n  key: \
                   vault:backup-ssh\n  repository: vault:backup-repository\n  every: 7d\n";
    let config = atomos_config::parse(
        "files.atomos.yaml",
        &format!("name: files\n{}", files(written)),
    )
    .expect("parses");
    let backup = config.backup.as_ref().expect("a backup");
    assert_eq!(backup.days(), 7);
    assert_eq!(backup.calendar(), "weekly");
    assert!(backup.sftp().is_some());
    // Without a host key, whoever answers would be trusted.
    let bare = "backup:\n  to: sftp://restic@nas.example.com/srv/restic\n  key: vault:backup-ssh\n  \
                repository: vault:backup-repository\n";
    assert_eq!(
        refused_field(atomos_config::parse(
            "files.atomos.yaml",
            &format!("name: files\n{}", files(bare))
        )),
        "backup.host_key"
    );
}

#[test]
fn a_backup_of_a_machine_with_no_pool_is_a_contradiction() {
    let source = format!("name: files\nvault:\n  unlock: passphrase\n{NAMED}").replace(
        "to: nas",
        "to: sftp://restic@nas.example.com/srv/restic\n  host_key: \
                              ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly",
    );
    assert_eq!(
        refused_field(atomos_config::parse("files.atomos.yaml", &source)),
        "backup.to"
    );
}

#[test]
fn a_project_s_target_is_held_to_an_address_a_host_key_and_one_name() {
    for (from, to, field) in [
        (
            "to: sftp://restic@nas.example.com/srv/restic",
            "to: https://nas.example.com/restic",
            "backups.to",
        ),
        (
            "host_key: ssh-ed25519",
            "host_key: ssh-dss",
            "backups.host_key",
        ),
    ] {
        let project_source = PROJECT.replace(from, to);
        match project::read("atomos.project.yaml", &project_source) {
            Err(ConfigError::Invalid(invalid)) => assert_eq!(invalid.field, field),
            other => panic!("{to}: {other:?}"),
        }
    }
    let twice = format!(
        "{PROJECT}  - name: nas\n    to: sftp://restic@other.example.com/srv\n    host_key: \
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
fn every_claim_of_the_backup_is_derived_and_not_built_where_the_vault_does_not_open() {
    use atomos_config::expectations::{Check, derive};
    // Where the vault opens at boot, each claim is asked as it is.
    let opened = derive(&assembled(PROJECT, &files(NAMED)).expect("assembles"));
    for id in ["backup:scheduled/data", "backup:ran/data", "backup:target"] {
        let claim = opened.iter().find(|claim| claim.id == id).expect("claimed");
        assert!(!matches!(claim.check, Check::Unbuilt { .. }), "{id}");
    }
    // Where a TPM opens it, nothing gives the unit its keys: not built.
    let config = assembled(
        PROJECT,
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
        let claims =
            derive(&assembled(PROJECT, &files(&format!("{NAMED}{written}"))).expect("assembles"));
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
