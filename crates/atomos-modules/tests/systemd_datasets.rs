// SPDX-License-Identifier: Apache-2.0

//! A ZFS dataset's mount, and a dataset's or a snapshot's held for as long
//! as a service needs it (decision 0054, M19.6): the mount units the unit
//! writer writes for what ZFS keeps, apart from the services it renders.

use atomos_modulekit::rootfs::{Content, Owner, Rootfs};
use atomos_modules::systemd::{self, Service, Stage};
use atomos_program_manifest::{Device, ProgramManifest};

/// A dataset of the pool `data` at `/srv/papers`, needing its import.
fn papers() -> systemd::Dataset {
    systemd::Dataset {
        name: "data/papers".to_owned(),
        path: "/srv/papers".to_owned(),
        options: vec!["noexec".to_owned()],
        needs: vec!["atomos-pool-import-data.service".to_owned()],
        keyed: false,
        held: "/run/atomos-pools/held/data+papers".to_owned(),
        because: "The dataset papers of the pool data".to_owned(),
    }
}

#[test]
fn a_dataset_is_mounted_once_what_it_needs_has_started_and_not_waited_for_before() {
    let mut rootfs = Rootfs::new();
    systemd::dataset(&mut rootfs, atomos_modules::systemd::ID, &papers())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/srv-papers.mount")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    for line in [
        "Requires=atomos-pool-import-data.service\n",
        "After=atomos-pool-import-data.service\n",
        "What=data/papers\n",
        "Where=/srv/papers\n",
        "Type=zfs\n",
        "Options=nodev,nosuid,noexec\n",
        // From when it starts, not from when it was asked for: the import
        // before it waits for the disks.
        "TimeoutSec=10s\n",
        "WantedBy=local-fs.target\n",
        // Held, never failed, where its pool's act laid that it lost it.
        "AssertPathExists=!/run/atomos-pools/held/data+papers\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!unit.contains("JobTimeoutSec"), "{unit}");
    assert!(!unit.contains("DefaultDependencies"), "{unit}");
    assert!(rootfs.exists("/etc/systemd/system/local-fs.target.wants/srv-papers.mount"));

    // One that waits for a key: not among the local filesystems everything
    // waits for, and stopped as every mount is.
    let mut rootfs = Rootfs::new();
    systemd::dataset(
        &mut rootfs,
        atomos_modules::systemd::ID,
        &systemd::Dataset {
            needs: vec![
                "atomos-pool-import-data.service".to_owned(),
                "atomos-pool-key-data.service".to_owned(),
            ],
            keyed: true,
            ..papers()
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/srv-papers.mount")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    for line in [
        "DefaultDependencies=no\n",
        "Requires=atomos-pool-import-data.service atomos-pool-key-data.service\n",
        "After=local-fs-pre.target atomos-pool-import-data.service atomos-pool-key-data.service\n",
        "Conflicts=umount.target\n",
        "Before=umount.target\n",
        "AssertPathExists=!/run/atomos-pools/held/data+papers\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
}

#[test]
fn a_dataset_that_cannot_be_said_is_refused() {
    for (dataset, named) in [
        (
            systemd::Dataset {
                path: "srv".to_owned(),
                ..papers()
            },
            "not an absolute path",
        ),
        (
            systemd::Dataset {
                name: "papers".to_owned(),
                ..papers()
            },
            "is not a dataset of a pool",
        ),
        (
            systemd::Dataset {
                name: "data//papers".to_owned(),
                ..papers()
            },
            "is not a dataset of a pool",
        ),
        (
            systemd::Dataset {
                name: "data/pa pers".to_owned(),
                ..papers()
            },
            "is not a dataset of a pool",
        ),
        (
            systemd::Dataset {
                name: "/papers".to_owned(),
                ..papers()
            },
            "is not a dataset of a pool",
        ),
        (
            systemd::Dataset {
                needs: Vec::new(),
                ..papers()
            },
            "no unit is named that imports it",
        ),
        (
            systemd::Dataset {
                held: "held/data+papers".to_owned(),
                ..papers()
            },
            "\"held/data+papers\" is no absolute path of one file that holds it",
        ),
        (
            systemd::Dataset {
                held: "/run/held/data papers".to_owned(),
                ..papers()
            },
            "is no absolute path of one file that holds it",
        ),
        (
            systemd::Dataset {
                needs: vec!["import".to_owned()],
                ..papers()
            },
            "\"import\" is not a unit's name",
        ),
        (
            systemd::Dataset {
                needs: vec!["a b.service".to_owned()],
                ..papers()
            },
            "is not a unit's name",
        ),
        (
            systemd::Dataset {
                options: vec!["noexec,exec".to_owned()],
                ..papers()
            },
            "is not one mount option",
        ),
        (
            systemd::Dataset {
                options: vec![String::new()],
                ..papers()
            },
            "is not one mount option",
        ),
        (
            systemd::Dataset {
                because: "a\nb".to_owned(),
                ..papers()
            },
            "cannot be one line of a unit",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let error = systemd::dataset(&mut rootfs, atomos_modules::systemd::ID, &dataset)
            .expect_err("it cannot be said");
        let said = error.to_string();
        assert!(said.contains(named), "{named}: {said}");
        assert!(!rootfs.exists("/etc/systemd/system/srv-papers.mount"));
    }
}

/// A backup's snapshot of `data/srv`, held for as long as the backup needs
/// it.
fn snapshot_held() -> systemd::Held {
    systemd::Held {
        name: "data/srv@atomos-backup".to_owned(),
        path: "/run/atomos-backup/data/srv".to_owned(),
        options: vec!["ro".to_owned(), "noexec".to_owned()],
        holder: "atomos-backup-snapshot-data.service".to_owned(),
        because: "The snapshot of data/srv its backup reads".to_owned(),
    }
}

#[test]
fn a_held_snapshot_is_mounted_while_its_maker_runs_and_needed_and_enabled_by_nothing() {
    let mut rootfs = Rootfs::new();
    let name = systemd::held(&mut rootfs, atomos_modules::systemd::ID, &snapshot_held())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(name, "run-atomos\\x2dbackup-data-srv.mount");
    let unit = String::from_utf8(
        rootfs
            .read(&format!("/etc/systemd/system/{name}"))
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    for line in [
        "DefaultDependencies=no\n",
        "BindsTo=atomos-backup-snapshot-data.service\n",
        "After=local-fs-pre.target atomos-backup-snapshot-data.service\n",
        "StopWhenUnneeded=yes\n",
        "Conflicts=umount.target\n",
        "Before=umount.target\n",
        "What=data/srv@atomos-backup\n",
        "Where=/run/atomos-backup/data/srv\n",
        "Type=zfs\n",
        "Options=nodev,nosuid,ro,noexec\n",
        // The directories above it root's alone.
        "DirectoryMode=0700\n",
        "TimeoutSec=10s\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!unit.contains("[Install]"), "{unit}");
    assert!(!rootfs.exists(&format!("/etc/systemd/system/local-fs.target.wants/{name}")));
    // A dataset of a pool, held the same way.
    let mut rootfs = Rootfs::new();
    systemd::held(
        &mut rootfs,
        atomos_modules::systemd::ID,
        &systemd::Held {
            name: "data/atomos-restore-check".to_owned(),
            path: "/run/atomos-restore-check/data".to_owned(),
            ..snapshot_held()
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(rootfs.exists("/etc/systemd/system/run-atomos\\x2drestore\\x2dcheck-data.mount"));
}

#[test]
fn a_held_mount_that_cannot_be_said_is_refused() {
    for (held, named) in [
        (
            systemd::Held {
                path: "run/atomos-backup".to_owned(),
                ..snapshot_held()
            },
            "not an absolute path",
        ),
        (
            systemd::Held {
                name: "srv@atomos-backup".to_owned(),
                ..snapshot_held()
            },
            "is neither a dataset of a pool nor a snapshot of one",
        ),
        (
            systemd::Held {
                name: "data/srv@".to_owned(),
                ..snapshot_held()
            },
            "is neither a dataset of a pool nor a snapshot of one",
        ),
        (
            systemd::Held {
                name: "data/srv@a b".to_owned(),
                ..snapshot_held()
            },
            "is neither a dataset of a pool nor a snapshot of one",
        ),
        (
            systemd::Held {
                holder: "snapshot".to_owned(),
                ..snapshot_held()
            },
            "\"snapshot\" is not a unit's name",
        ),
        (
            systemd::Held {
                options: vec!["ro,rw".to_owned()],
                ..snapshot_held()
            },
            "is not one mount option",
        ),
    ] {
        let mut rootfs = Rootfs::new();
        let error = systemd::held(&mut rootfs, atomos_modules::systemd::ID, &held)
            .expect_err("it cannot be said");
        let said = error.to_string();
        assert!(said.contains(named), "{named}: {said}");
        assert!(!rootfs.exists("/etc/systemd/system/run-atomos\\x2dbackup-data-srv.mount"));
    }
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_a_held_snapshot_s_mount_and_the_unit_that_takes_it() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-held-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let mut rootfs = Rootfs::new();
    let name = systemd::held(&mut rootfs, atomos_modules::systemd::ID, &snapshot_held())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut taking = ProgramManifest::new("atomos-backup-snapshot-data", "Take the snapshots")
        .running(&["/usr/bin/true"]);
    taking.kind = atomos_program_manifest::Kind::Held;
    taking.restart = atomos_program_manifest::Restart::Never;
    taking.stop_after = vec![vec!["/usr/bin/true".to_owned(), "release".to_owned()]];
    taking.devices = vec![Device::Zfs];
    // As the backup's says, a user of the moment that reaches ZFS.
    taking.leaves_nothing = Some("it takes snapshots, which own no directory".to_owned());
    let taking = Service::declared(taking);
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, &taking)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut files = Vec::new();
    for unit in [name.as_str(), "atomos-backup-snapshot-data.service"] {
        let file = at.join(unit);
        std::fs::write(
            &file,
            rootfs
                .read(&format!("/etc/systemd/system/{unit}"))
                .expect("the unit"),
        )
        .expect("written");
        files.push(file);
    }
    let argv = atomos_testkit::systemd::verify(&files);
    let verified = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_a_dataset_s_mount_and_the_import_it_waits_for() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-dataset-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let mut rootfs = Rootfs::new();
    systemd::dataset(&mut rootfs, atomos_modules::systemd::ID, &papers())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut program = ProgramManifest::new("atomos-pool-import-data", "Import the pool data")
        .running(&["/usr/bin/true"]);
    program.kind = atomos_program_manifest::Kind::Standing;
    program.restart = atomos_program_manifest::Restart::Never;
    // Verified as a unit that halts the machine, as the early key's does.
    program.failing = atomos_program_manifest::Failing::Halts;
    program.devices = vec![Device::Zfs, Device::Disks];
    // As the storage module's runs: root, for what it makes.
    program.user = atomos_program_manifest::User::Root(atomos_program_manifest::Root::Storage);
    program.limits.time = Some("3min".to_owned());
    let mut import = Service::declared(program).at_boot(Stage::LocalFileSystems, "a test's reason");
    import.ordering = atomos_modules::systemd::Ordering::Early;
    import.halted = Some(atomos_modules::systemd::Halted::OnItsConsoles);
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, &import)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut files = Vec::new();
    for name in ["srv-papers.mount", "atomos-pool-import-data.service"] {
        let file = at.join(name);
        std::fs::write(
            &file,
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect("the unit"),
        )
        .expect("written");
        files.push(file);
    }
    let argv = atomos_testkit::systemd::verify(&files);
    let verified = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn the_place_a_mount_covers_beside_var_is_laid_in_the_image() {
    // STD-STRUCT-27: a start makes no directory beside /var for a mount,
    // and a mount that failed leaves the image's empty directory, not the
    // writable layer, to what is written into it.
    let laid = |rootfs: &Rootfs, path: &str| {
        rootfs
            .entry(path)
            .map(|entry| (matches!(entry.content, Content::Directory), entry.mode))
    };
    let mut rootfs = Rootfs::new();
    systemd::dataset(&mut rootfs, systemd::ID, &papers())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(laid(&rootfs, "/srv/papers"), Some((true, 0o755)));

    // As systemd writes the path, and a directory a module laid there
    // already is kept as it is.
    let mut rootfs = Rootfs::new();
    rootfs
        .directory("/srv/kept", 0o700, Owner::ROOT)
        .expect("a directory");
    for path in ["//srv/./papers/", "/srv/kept"] {
        systemd::mount(
            &mut rootfs,
            systemd::ID,
            &systemd::Mount {
                what: "/dev/disk/by-label/papers".to_owned(),
                path: path.to_owned(),
                kind: String::new(),
                options: Vec::new(),
                because: "The filesystem papers".to_owned(),
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    assert_eq!(laid(&rootfs, "/srv/papers"), Some((true, 0o755)));
    assert_eq!(laid(&rootfs, "/srv/kept"), Some((true, 0o700)));

    // Below /var every start writes, and nothing is laid.
    let mut rootfs = Rootfs::new();
    let below = systemd::Dataset {
        path: "/var/lib/papers".to_owned(),
        ..papers()
    };
    systemd::dataset(&mut rootfs, systemd::ID, &below)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(laid(&rootfs, "/var/lib/papers"), None);
    for (path, place) in [
        ("/srv//papers", Some("/srv/papers")),
        ("/variable", Some("/variable")),
        ("/var", None),
        ("/var/lib/papers", None),
    ] {
        assert_eq!(systemd::laid_place(path).as_deref(), place, "{path}");
    }

    // A place the image already holds a link at is refused, naming it.
    let mut rootfs = Rootfs::new();
    rootfs.link("/srv", "/var/srv").expect("a link");
    let refused = systemd::dataset(&mut rootfs, systemd::ID, &papers()).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("laying the mount's place /srv/papers"),
        "{said}"
    );
}
