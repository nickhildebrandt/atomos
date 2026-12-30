// SPDX-License-Identifier: Apache-2.0

//! The image's half of the pools (Q-061), on ZFS (decision 0054).
//!
//! What a build writes so that a machine imports its pools and mounts their
//! datasets: a unit that imports each pool, one that loads an encrypted
//! pool's key, one mount unit per dataset, ZFS loaded with its ARC's share,
//! and what looks after each pool. Whether the pool is there is the
//! machine's question -- the claims ask it.

mod common;

use std::fmt::Write as _;
use std::path::Path;

use atomos_journal::room::TESTED_JOURNALS;
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::sources::Sources;

use common::files::text;
use common::sandboxes::Recording;
use common::{build, built_example};

/// Three datasets, each with a mount of its own.
const INSTALLED: &str = "\
pools:
  - name: system
    disks: 2
    datasets:
      - name: www
        path: /var/www
      - name: srv
        path: /srv
      - name: metrics
        path: /var/lib/metrics
";

/// [`INSTALLED`], raising the detail of everything until a month after
/// today.
fn raising_everything() -> String {
    format!(
        "{INSTALLED}diagnostics:\n  debug: [everything]\n  expires: {}\n",
        atomos_vault::administrator::Day::of(std::time::SystemTime::now()).days_later(30)
    )
}

/// The rule of the owners' file the flagship's build writes for `place`.
fn owned_as(place: &atomos_config::state::Place) -> String {
    format!(
        "d {} {:04o} {} {} -\n",
        place.path, place.mode, place.user, place.group
    )
}

/// Whether `link` in the image points at `target`.
fn links(image: &atomos_modulekit::rootfs::Rootfs, link: &str, target: &str) -> bool {
    matches!(
        image.entry(link).map(|entry| &entry.content),
        Some(Content::Symlink(to)) if to == target
    )
}

/// Requirement: every place on the running machine's ESP that a unit is
/// written from names atomos's directory by its one spelling, byte for
/// byte -- the constants of atomos-config, which owns no spelling of its
/// own, held to the owner's, which PID 1 names the directory by. Technique:
/// exhaustive over the constants. Oracle: systemd 257, which leaves a
/// unit's place read-only where it differs from the kernel's name of the
/// directory by a byte (the `EROFS` of `atomos-pool-create-data` on
/// d28b778dd4c).
#[test]
fn every_place_on_the_esp_spells_atomos_s_directory_as_its_owner() {
    let directory = format!(
        "{}/{}/",
        atomos_init::esp::RUNNING_AT,
        atomos_init::esp::DIRECTORY
    );
    let ssh = format!("{}/", atomos_config::expectations::SSH_HOST_KEY_DIRECTORY);
    for place in [
        atomos_config::schema::storage::RECORD,
        atomos_config::schema::vault::SEALED,
        atomos_config::schema::vault::WRAPPED,
        atomos_config::expectations::SSH_HOST_KEY_SEALED,
        ssh.as_str(),
    ] {
        assert!(
            place.starts_with(&directory),
            "{place} is not in {directory}"
        );
    }
}

#[test]
fn every_dataset_is_mounted_by_a_unit_of_its_own_once_its_pool_is_imported() {
    let image = build(INSTALLED, &Recording::default());
    for (unit, path, dataset) in [
        ("var-www.mount", "/var/www", "system/www"),
        ("srv.mount", "/srv", "system/srv"),
        (
            "var-lib-metrics.mount",
            "/var/lib/metrics",
            "system/metrics",
        ),
        // And the journal, on the first pool, which nothing runs from.
        (
            "var-log-journal.mount",
            "/var/log/journal",
            "system/atomos-journal",
        ),
    ] {
        let mount = text(&image, &format!("/etc/systemd/system/{unit}"));
        for line in [
            format!("What={dataset}\n"),
            format!("Where={path}\n"),
            "Type=zfs\n".to_owned(),
            "Requires=atomos-pool-import-system.service\n".to_owned(),
            "After=atomos-pool-import-system.service\n".to_owned(),
            // Loud and fast once the pool is imported (Q-061).
            "TimeoutSec=10s\n".to_owned(),
            "WantedBy=local-fs.target\n".to_owned(),
        ] {
            assert!(mount.contains(&line), "{line:?} in {unit}:\n{mount}");
        }
        assert!(mount.contains("Options=nodev,nosuid"), "{mount}");
        assert_eq!(
            mount.contains("noexec"),
            unit == "var-log-journal.mount",
            "{mount}"
        );
        // Of a pool that is not encrypted, among the local filesystems.
        assert!(!mount.contains("DefaultDependencies=no"), "{mount}");
        assert!(
            links(
                &image,
                &format!("/etc/systemd/system/local-fs.target.wants/{unit}"),
                &format!("../{unit}")
            ),
            "{unit} is enabled"
        );
    }
}

#[test]
fn a_kept_place_is_its_service_s_from_every_start_though_the_service_has_not_started() {
    // The flagship keeps Kea's leases on its pool (decision 0094); its
    // networks' Keas start only where their cards are there, and systemd
    // gives a `StateDirectory=` its owner as the unit starts. So the place's
    // owner and mode are a tmpfiles rule as well, written from the state
    // model's own place, which `systemd-tmpfiles-setup.service` applies
    // after the local filesystems -- the place's dataset among them.
    let built = built_example("office/gw01.atomos.yaml");
    let owners = built.text(atomos_modules::storage::OWNERS);
    assert!(
        owners.contains("d /var/lib/kea 0750 _kea _kea -\n"),
        "{owners}"
    );
    // systemd's timers' records, root's as PID 1 makes them (roadmap
    // M24.61).
    assert!(
        owners.contains("d /var/lib/systemd/timers 0755 root root -\n"),
        "{owners}"
    );
    // Kea's leases, the threat feeds', the clock's saved time and the
    // timers' records, each once: every place the flagship keeps, and no
    // other.
    let rules: Vec<&str> = owners
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    let places = built.config.state_places();
    assert_eq!(rules.len(), places.len(), "{owners}");
    assert_eq!(places.len(), 4, "{places:?}");
    for place in places {
        assert!(owners.contains(&owned_as(place)), "{owners}");
        // Among the local filesystems, which the rule is applied after: a
        // mount that waited for a key of the vault's would be mounted over
        // it later.
        let unit = format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::storage::mount_point::mount_unit(place.path)
                .expect("a unit's name")
        );
        let mount = built.text(&unit);
        assert!(!mount.contains("DefaultDependencies=no"), "{mount}");
        assert!(mount.contains("WantedBy=local-fs.target\n"), "{mount}");
    }

    // A machine whose pool keeps no service's state but the clock's saved
    // time and systemd's timers' records, which every machine keeps, has
    // those places' rules alone to write.
    let image = build(INSTALLED, &Recording::default());
    let owners = text(&image, atomos_modules::storage::OWNERS);
    let rules: Vec<&str> = owners
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        rules,
        [
            "d /var/lib/systemd/timers 0755 root root -",
            "d /var/lib/systemd/timesync 0755 atomos-time atomos-time -"
        ],
        "{owners}"
    );
}

/// Verifies: decision 0352 (the review's finding 3). Technique:
/// equivalence-partitioning: raised on a pool, not raised on a pool.
/// Oracle: specification.
///
/// Where the image raises detail on a pool, the record has a dataset of its
/// own, mounted where nothing runs from it, its top journald's; where it
/// raises none, there is no such dataset. The record's directory in the
/// journal's, named by the machine's ID, is no line of `tmpfiles.d(5)`: a
/// line on a persistent place is a repair, which the image's audit refuses
/// beyond the closed list (`atomos_config::repairs`).
#[test]
fn the_record_has_a_dataset_of_its_own_where_raised_and_none_where_not() {
    let raised = build(&raising_everything(), &Recording::default());
    let owners = text(&raised, atomos_modules::storage::OWNERS);
    let rules: Vec<&str> = owners.lines().collect();
    assert!(!owners.contains("/var/log/journal/"), "{owners}");
    // The dataset journald's, as systemd gives a namespace's directory,
    // though nothing was said into it yet.
    assert!(
        rules.contains(&"d /var/log/atomos-record 2755 root systemd-journal -"),
        "{owners}"
    );
    let mount = text(
        &raised,
        "/etc/systemd/system/var-log-atomos\\x2drecord.mount",
    );
    assert!(
        mount.contains("What=system/atomos-record\n")
            && mount.lines().any(|line| {
                line.strip_prefix("Options=")
                    .is_some_and(|options| options.split(',').any(|one| one == "noexec"))
            }),
        "{mount}"
    );
    let unraised = build(INSTALLED, &Recording::default());
    let owners = text(&unraised, atomos_modules::storage::OWNERS);
    assert!(!owners.contains("atomos-record"), "{owners}");
    assert!(
        unraised
            .entry("/etc/systemd/system/var-log-atomos\\x2drecord.mount")
            .is_none()
    );
}

/// Requirement: a desktop machine with a pool that runs the scan service
/// (`atomos_config::schema::desktop::scans`) keeps the scanners' keys a
/// person confirmed in a dataset of its own on it, mounted at the scan
/// service's state directory, with room of its own, its root the service's
/// account's from every start; one that does not -- while the Desktop root
/// does not take the service, until its reach is held to the scanners
/// found -- keeps none of it (decision 0094, decision 0224, roadmap M22.261
/// and M22.130). Technique: one case, a desktop on a pool of three datasets.
/// Oracle: the state model's place, `atomos_config::state::SCANNER_KEYS`,
/// which the image's audit holds the unit to -- `StateDirectory=atomos-scand`
/// of the account `atomos-scand`, systemd's own mode 0755 -- and
/// tmpfiles.d(5)'s `d` line and systemd.mount(5)'s `What=` and `Where=`.
#[test]
fn a_desktop_on_a_pool_keeps_the_scanners_keys_in_a_dataset_where_it_runs_the_scan_service() {
    use atomos_config::state::SCANNER_KEYS;

    let source = format!(
        "{INSTALLED}users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n"
    );
    let runs = atomos_config::schema::desktop::scans(&common::alone(&source));
    let image = build(&source, &Recording::default());
    let owned = "d /var/lib/atomos-scand 0755 atomos-scand atomos-scand -\n";
    assert_eq!(owned_as(&SCANNER_KEYS), owned);
    let owners = text(&image, atomos_modules::storage::OWNERS);
    assert_eq!(owners.contains(owned), runs, "{owners}");
    let mount = format!(
        "/etc/systemd/system/{}",
        atomos_config::schema::storage::mount_point::mount_unit(SCANNER_KEYS.path)
            .expect("a unit's name")
    );
    assert_eq!(image.exists(&mount), runs);
    // Its room of its own: the least a place keeps, 64 MiB for its one
    // writer, set at every start.
    let room = image
        .entries()
        .keys()
        .filter(|path| {
            path.strip_prefix("etc/systemd/system/")
                .is_some_and(|unit| !unit.contains('/') && unit.ends_with(".service"))
        })
        .map(|path| text(&image, &format!("/{path}")))
        .find(|unit| unit.contains("ExecStart=/usr/lib/atomos/atomos-pools reserve system "))
        .expect("the unit that sets the room datasets keep");
    let least = atomos_config::state::LEAST_ROOM.to_string();
    let kept = room
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))
        .is_some_and(|start| {
            start
                .split(' ')
                .collect::<Vec<_>>()
                .windows(2)
                .any(|pair| pair == ["system/atomos-scand", least.as_str()])
        });
    assert_eq!(kept, runs, "{room}");
    // And every unit keeps what it keeps as the model writes it.
    atomos_engine::audit::every_state_is_classified(&image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-tmpfiles, and the mechanism stage runs it"]
fn systemd_tmpfiles_reads_the_owners_of_the_kept_places() {
    // The rule as the image's systemd-tmpfiles reads it -- Debian's, pinned
    // (decision 0077) -- in a root of the test's own whose
    // accounts are the places' own: a directory made of its owner and mode,
    // and an owner the root does not know refused.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-owners-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let built = built_example("office/gw01.atomos.yaml");
    let owners = built.text(atomos_modules::storage::OWNERS);
    let file = root.join(
        atomos_modules::storage::OWNERS
            .strip_prefix('/')
            .expect("absolute"),
    );
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    std::fs::create_dir_all(root.join("var/lib")).expect("made");
    std::fs::write(&file, &owners).expect("written");
    let name = file.file_name().expect("a name").to_owned();
    // The places the flagship keeps: those its rule names.
    let places: Vec<atomos_config::state::Place> =
        built.config.state_places().into_iter().copied().collect();
    // Every place's account and group, or all but the first's.
    let read = |known: &[atomos_config::state::Place]| {
        let (mut accounts, mut groups) = (String::new(), String::new());
        for (id, place) in (101..).zip(known) {
            let _ = writeln!(accounts, "{}:x:{id}:{id}::/:/bin/false", place.user);
            let _ = writeln!(groups, "{}:x:{id}:", place.group);
        }
        std::fs::write(root.join("etc/passwd"), accounts).expect("written");
        std::fs::write(root.join("etc/group"), groups).expect("written");
        atomos_testkit::run::pinned("systemd-tmpfiles")
            .arg(format!("--root={}", root.display()))
            .args(["--dry-run", "--create"])
            .arg(&name)
            .output()
            .expect("unshare runs")
    };
    let read_it = read(&places);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&read_it.stdout),
        String::from_utf8_lossy(&read_it.stderr)
    );
    assert!(read_it.status.success(), "{said}");
    for place in &places {
        assert!(
            said.contains(&format!(
                "Would create directory {}{}",
                root.display(),
                place.path
            )),
            "{said}"
        );
    }
    let unknown = read(&places[1..]);
    let said = String::from_utf8_lossy(&unknown.stderr);
    assert!(!unknown.status.success(), "{said}");
    assert!(
        said.contains(&format!("Failed to resolve user '{}'", places[0].user)),
        "{said}"
    );
}

/// Requirement: the places of a person's home the session sees are made
/// the person's and `0700` where they are not there, and a place the
/// person changed is kept as it is (the coordinator's ruling (b) of
/// 2026-12-23). Technique: the image's rule, its home and account the
/// test's own, applied by the image's systemd-tmpfiles -- Debian's, pinned
/// (decision 0077) -- in a root of the test's own as the person's unit
/// applies it, below the home alone (`--prefix`), to a fresh home and a
/// second time after a change. Oracle: tmpfiles.d(5)'s `:` prefix and
/// systemd-tmpfiles(8)'s `--prefix`. That a
/// link of the person's out of the home is not followed is the booted
/// machine's to show, where the home is the person's and `/etc` root's
/// (`desktop_shell`'s QEMU test): in a root of the test's every directory
/// is the test's own, and systemd refuses a path only where it passes from
/// one owner to another.
#[test]
#[ignore = "an oracle: needs the pinned systemd-tmpfiles, and the mechanism stage runs it"]
fn systemd_tmpfiles_makes_her_session_s_places_hers_and_keeps_what_she_changed() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let image = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
         [ada]\n",
        &Recording::default(),
    );
    let rules = text(&image, atomos_modules::storage::SESSION_PLACES);
    let temporary = tempfile::Builder::new()
        .prefix("atomos-places-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    let uid = std::fs::metadata(root).expect("its owner").uid();
    // The rule as the image lays it, for the test's account in its root.
    let file = root.join("places.conf");
    std::fs::write(&file, rules.replace(":ada", &format!(":{uid}"))).expect("written");
    std::fs::create_dir_all(root.join("home/ada")).expect("made");
    let applied = || {
        atomos_testkit::run::pinned("systemd-tmpfiles")
            .arg(format!("--root={}", root.display()))
            .args(as_her_unit_runs_it(&image, &file))
            .output()
            .expect("unshare runs")
    };
    let mode = |place: &str| {
        let path = root.join("home/ada").join(place);
        let metadata = std::fs::symlink_metadata(&path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        (metadata.mode() & 0o7777, metadata.uid())
    };
    let created = applied();
    assert!(created.status.success(), "{created:?}");
    for place in [".config", ".config/dconf"] {
        assert_eq!(mode(place), (0o700, uid), "{place}");
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test changes a directory in its own temporary root"
    )]
    std::fs::set_permissions(
        root.join("home/ada/.config/dconf"),
        std::fs::Permissions::from_mode(0o750),
    )
    .expect("changed");
    let again = applied();
    assert!(again.status.success(), "{again:?}");
    assert_eq!(mode(".config/dconf"), (0o750, uid));
}

#[test]
fn a_pool_is_imported_by_a_unit_of_its_own_within_a_time_limit_and_never_forced() {
    let image = build(INSTALLED, &Recording::default());
    let import = text(
        &image,
        "/etc/systemd/system/atomos-pool-import-system.service",
    );
    for line in [
        // Before the local filesystems, as what they are mounted from.
        "DefaultDependencies=no\n",
        // Once the pool is created, at the machine's first start (Q-370).
        "Requires=atomos-pool-create-system.service\n",
        "After=systemd-modules-load.service systemd-udev-trigger.service \
         atomos-pool-create-system.service\n",
        // Ended by a shutdown, never started in one: the ESP it reads the
        // GUID off is unmounted then -- and only once it has ended.
        "Conflicts=shutdown.target\n",
        "Before=shutdown.target\n",
        "RequiresMountsFor=/efi/EFI/ATOMOS\n",
        "Type=oneshot\n",
        "RemainAfterExit=yes\n",
        "Restart=no\n",
        "TimeoutStartSec=3min\n",
        // Root, so that every dataset it makes has root's root (Q-370's
        // first start), with the right to administer alone: root owns every
        // disk's node and the ESP's files, and overrides no permission.
        "User=root\nGroup=root\n",
        "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        "AmbientCapabilities=CAP_SYS_ADMIN\n",
        "DeviceAllow=/dev/zfs rw\n",
        "DeviceAllow=block-sd rw\n",
        "DevicePolicy=closed\n",
        "NoNewPrivileges=yes\n",
        "ProtectSystem=strict\n",
        "WantedBy=local-fs.target\n",
    ] {
        assert!(import.contains(line), "{line:?} in:\n{import}");
    }
    for line in ["DynamicUser=", "CAP_DAC_OVERRIDE", "ReadWritePaths="] {
        assert!(!import.contains(line), "{line:?} in:\n{import}");
    }
    // Asked of atomos-pools, which imports it through ZFS's libraries by
    // the GUID the machine created it with and from its members alone, never
    // forced, nothing of it mounted, no cache file (Q-370); its root given
    // every pool's root properties, and each dataset without a key made
    // where it is not there, never mounted -- the mount units mount it. No
    // shell, and neither `zpool` nor `zfs`.
    assert!(
        import.contains(
            "ExecStart=/usr/lib/atomos/atomos-pools import system internal standard \
             compression=lz4 atime=off xattr=sa acltype=posixacl setuid=off devices=off \
             mountpoint=legacy canmount=off "
        ),
        "{import}"
    );
    // Each declared dataset holds people's files: marked, so that the act
    // makes it with names in form D (the owner's D-20261224-0145, -0146).
    for dataset in ["system/www", "system/srv", "system/metrics"] {
        assert!(
            import.contains(&format!(" +{dataset}")),
            "{dataset} in:\n{import}"
        );
    }
    for word in ["/bin/sh", "zpool", "/usr/sbin/zfs", " -f"] {
        assert!(!import.contains(word), "{word:?} in:\n{import}");
    }
    // It waits for its disks as their nodes come and go in /dev, told by
    // inotify: a unit of root's opens no socket (§12b).
    assert!(!import.contains("AF_NETLINK"), "{import}");
    assert!(links(
        &image,
        "/etc/systemd/system/local-fs.target.wants/atomos-pool-import-system.service",
        "../atomos-pool-import-system.service"
    ));
    // A pool that is not encrypted has no key to load, and gives none.
    assert!(
        image
            .read("/etc/systemd/system/atomos-pool-key-system.service")
            .is_none()
    );
    assert!(image.read("/etc/atomos/credentials.d/storage").is_none());
}

#[test]
fn a_pool_that_says_external_is_created_and_imported_as_one_whose_disks_may_be_taken_out() {
    // Q-370: the configuration's field, carried by the units the image signs
    // to atomos-pools, which refuses a member on such a disk of any pool
    // whose units say internal.
    let image = build(
        &INSTALLED.replace("disks: 2\n", "disks: 2\n    external: true\n"),
        &Recording::default(),
    );
    let create = text(
        &image,
        "/etc/systemd/system/atomos-pool-create-system.service",
    );
    assert!(
        create.contains(
            "ExecStart=/usr/lib/atomos/atomos-pools create system 2 1 external cachefile=none \
             compatibility=openzfs-2.4 failmode=continue\n"
        ),
        "{create}"
    );
    let import = text(
        &image,
        "/etc/systemd/system/atomos-pool-import-system.service",
    );
    assert!(
        import.contains("ExecStart=/usr/lib/atomos/atomos-pools import system external standard "),
        "{import}"
    );
}

#[test]
fn a_pool_is_created_at_the_first_start_by_a_unit_of_its_own_and_never_forced() {
    // Q-370: on the members atomos-pools finds there and empty, with every
    // pool's properties, within a time limit.
    let image = build(INSTALLED, &Recording::default());
    let create = text(
        &image,
        "/etc/systemd/system/atomos-pool-create-system.service",
    );
    for line in [
        "DefaultDependencies=no\n",
        "After=systemd-modules-load.service systemd-udev-trigger.service\n",
        // Ended by a shutdown that comes while it runs, the ESP its GUID is
        // kept on unmounted only once it has ended: the next start finds
        // the pool as a power cut leaves it.
        "Conflicts=shutdown.target\n",
        "Before=shutdown.target\n",
        "RequiresMountsFor=/efi/EFI/ATOMOS\n",
        "Type=oneshot\n",
        "RemainAfterExit=yes\n",
        "Restart=no\n",
        "TimeoutStartSec=3min\n",
        // Root, so that the pool's root dataset is root's.
        "User=root\nGroup=root\n",
        // Stopped by `SIGTERM`, which atomos-pools holds off while the pool
        // is created, in a PID namespace of its own -- said for the
        // build's audit -- so that a stop systemd waits for never cuts the
        // creation.
        "PrivatePIDs=yes\n",
        "X-AtomosStopAnswered=it blocks SIGTERM and reads it from a signal descriptor of its \
         own (signalfd(2)), which the kernel lets reach the first process of a PID namespace, \
         and ends at it once its act may end\n",
        "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        "DeviceAllow=/dev/zfs rw\n",
        "DeviceAllow=block-sd rw\n",
        "DevicePolicy=closed\n",
        // The directory on the ESP the GUID is kept in, alone writable, and
        // never `-`: a unit that must write there fails at its start where
        // it is not.
        "ReadWritePaths=/efi/EFI/ATOMOS\n",
        "WantedBy=local-fs.target\n",
    ] {
        assert!(create.contains(line), "{line:?} in:\n{create}");
    }
    for line in ["DynamicUser=", "CAP_DAC_OVERRIDE", "ReadWritePaths=-"] {
        assert!(!create.contains(line), "{line:?} in:\n{create}");
    }
    // One argument vector, no shell (the owner's of 2026-12-22, evening
    // item 6.1): atomos-pools creates through ZFS's libraries with the
    // pool's own properties -- never forced, which it cannot say -- and
    // keeps the GUID; the root's are the import's.
    assert!(
        create.contains(
            "ExecStart=/usr/lib/atomos/atomos-pools create system 2 1 internal cachefile=none \
             compatibility=openzfs-2.4 failmode=wait\n"
        ),
        "{create}"
    );
    assert!(links(
        &image,
        "/etc/systemd/system/local-fs.target.wants/atomos-pool-create-system.service",
        "../atomos-pool-create-system.service"
    ));
    // And the import makes what has no key: here, every dataset -- the root's
    // properties set again first.
    let import = text(
        &image,
        "/etc/systemd/system/atomos-pool-import-system.service",
    );
    assert!(
        import.contains(
            "atomos-pools import system internal standard compression=lz4 atime=off xattr=sa \
             acltype=posixacl setuid=off devices=off mountpoint=legacy canmount=off "
        ),
        "{import}"
    );
    // People's files marked, programs' data not (the owner's
    // D-20261224-0145, -0146).
    assert!(import.contains(" +system/srv"), "{import}");
    assert!(import.contains(" system/atomos-journal"), "{import}");
    assert!(!import.contains("+system/atomos-"), "{import}");
}

/// Verifies: REQ-ZFS-20. Technique: specification. Oracle: specification
/// (`atomos_pools_model::datasets::held`, the program's own names; the
/// coordinator's rulings 2 (a) and 3 (b) of 2026-12-27). Each act of a
/// pool that gives it datasets -- its import, its key units, the early key's
/// -- is given the directory it lays its facts in, kept past it; each
/// dataset's mount asserts that its fact is not there, at the path the
/// program lays it; and the pool's unit without root says what it lost once
/// every such act has run, at every start.
#[test]
fn a_dataset_the_pool_lost_is_held_by_its_mount_s_assertion_and_said_without_root() {
    use atomos_pools_model::datasets::held;
    let image = build(ENCRYPTED_FIRST, &Recording::default());
    // The import's directory alone; each key's act's beside the one
    // systemd makes for it as it starts it, which its datasets' mounts are
    // conditioned on (REQ-ZFS-22).
    for (act, started) in [
        ("atomos-pool-import-system.service", ""),
        (
            "atomos-pool-key-system.service",
            " atomos-pools/started/atomos-pool-key-system",
        ),
        (
            "atomos-early-key.service",
            " atomos-pools/started/atomos-early-key",
        ),
    ] {
        let runtime = format!(
            "RuntimeDirectory={}{started}\nRuntimeDirectoryPreserve=yes\n",
            held::RUNTIME
        );
        let unit = text(&image, &format!("/etc/systemd/system/{act}"));
        assert!(unit.contains(&runtime), "{runtime:?} in {act}:\n{unit}");
    }
    for (mount, dataset, key) in [
        ("srv.mount", "system/srv", "atomos-pool-key-system"),
        (
            "var-log-journal.mount",
            "system/atomos-journal",
            "atomos-early-key",
        ),
    ] {
        let unit = text(&image, &format!("/etc/systemd/system/{mount}"));
        let asserted = format!("AssertPathExists=!{}\n", held::path(dataset));
        assert!(unit.contains(&asserted), "{asserted:?} in:\n{unit}");
        // Skipped -- never mounted, never failed -- where the act that
        // loads its key was not started at this start (REQ-ZFS-22).
        let skipped = format!("ConditionPathExists=/run/atomos-pools/started/{key}\n");
        assert!(unit.contains(&skipped), "{skipped:?} in:\n{unit}");
    }
    // The import proves every dataset the image names on the encrypted
    // pool, whether or not any key opens (REQ-ZFS-22).
    let import = text(
        &image,
        "/etc/systemd/system/atomos-pool-import-system.service",
    );
    assert!(
        import.contains(
            " canmount=off encrypted aes-256-gcm system/atomos-journal system/atomos-keyring \
             system/atomos-timers system/atomos-timesync system/srv beside system/atomos-backups \
             system/atomos-restore system/atomos-replaced \
             system/atomos-headroom\n"
        ),
        "{import}"
    );
    let lost = text(
        &image,
        "/etc/systemd/system/atomos-pool-lost-system.service",
    );
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-pools lost system\n",
        "Type=oneshot\n",
        "DynamicUser=yes\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "Requires=atomos-pool-import-system.service\n",
        "After=atomos-pool-import-system.service atomos-pool-key-system.service \
         atomos-early-key.service\n",
    ] {
        assert!(lost.contains(line), "{line:?} in:\n{lost}");
    }
    assert!(links(
        &image,
        "/etc/systemd/system/multi-user.target.wants/atomos-pool-lost-system.service",
        "../atomos-pool-lost-system.service"
    ));
}

/// Verifies: REQ-STORAGE-350. Technique: scenario. Oracle: specification.
/// ZFS loaded at boot, its ARC held to its share, its block cloning off,
/// and no set-ID file honoured in a snapshot it mounts itself.
#[test]
fn zfs_is_loaded_at_boot_with_its_arc_held_to_the_share_derived() {
    let image = build(INSTALLED, &Recording::default());
    assert!(text(&image, "/etc/modules-load.d/atomos-zfs.conf").ends_with("\nzfs\n"));
    // The share the ARC's unit reads, as its program reads it.
    let share = atomos_hardware::memory::Share::read(&text(&image, atomos_pools_model::arc::SHARE))
        .expect("a share atomos-pools reads");
    assert_eq!(share.percent(), 50);
    // Written on the machine at every start, once ZFS is loaded and before
    // any pool is created or imported, by root holding no capability, who
    // may write OpenZFS's parameter and nothing else.
    let unit = text(
        &image,
        &format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::storage::ARC_UNIT
        ),
    );
    for line in [
        format!(
            "ExecStart={} arc\n",
            atomos_config::schema::storage::CHECKER
        ),
        "User=root\n".to_owned(),
        "Type=oneshot\n".to_owned(),
        "DefaultDependencies=no\n".to_owned(),
        format!("ReadWritePaths=-{}\n", atomos_pools_model::arc::PARAMETER),
        "After=systemd-modules-load.service\n".to_owned(),
        // An early unit stops nothing of the shutdown and never starts
        // during it.
        "Conflicts=shutdown.target\n".to_owned(),
        "Before=atomos-pool-create-system.service atomos-pool-import-system.service \
         shutdown.target\n"
            .to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "ProtectKernelTunables=yes\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} not in\n{unit}");
    }
    assert!(image.exists(&format!(
        "/etc/systemd/system/local-fs.target.wants/{}",
        atomos_config::schema::storage::ARC_UNIT
    )));
    // kmod's file is the image's, a constant: block cloning off (Q-510, as
    // amended on 2026-12-24) and Direct I/O off (D-20261230-0913) from the
    // module's load, one line, and nothing of the ARC's, which only the
    // machine can work out.
    let options = text(&image, "/etc/modprobe.d/atomos-zfs.conf");
    let given: Vec<&str> = options
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    // And no set-ID file honoured in a snapshot OpenZFS mounts itself
    // (decision 0325, amended 2026-12-30).
    assert_eq!(
        given,
        ["options zfs zfs_bclone_enabled=0 zfs_dio_enabled=0 zfs_snapshot_no_setuid=1"],
        "{options}"
    );
    assert_eq!(
        atomos_modules::storage::BLOCK_CLONING_OFF,
        "zfs_bclone_enabled=0"
    );
    assert_eq!(atomos_modules::storage::DIRECT_IO_OFF, "zfs_dio_enabled=0");
    assert_eq!(
        atomos_modules::storage::SNAPSHOTS_NO_SETUID,
        "zfs_snapshot_no_setuid=1"
    );
}

/// Verifies: REQ-BOOT-205. Technique: partition. Oracle: decision 0054 and
/// D-20261230-0038-3.
#[test]
fn the_host_id_is_written_before_any_pool_by_root_holding_no_capability() {
    // Decision 0054: the machine's host ID, of its machine ID, written at
    // every start before any pool is created or imported -- by root holding
    // no capability, who may write the host ID's file and nothing else,
    // under a profile of its own enforced; the file laid empty by the build,
    // as the one path granted has to be there, and empty is no host ID to
    // OpenZFS, which reads four bytes or none.
    let image = build(INSTALLED, &Recording::default());
    let hostid = atomos_config::schema::storage::HOSTID_UNIT;
    let unit = text(&image, &format!("/etc/systemd/system/{hostid}"));
    for line in [
        format!(
            "ExecStart={} hostid\n",
            atomos_config::schema::storage::CHECKER
        ),
        "User=root\n".to_owned(),
        "Type=oneshot\n".to_owned(),
        "DefaultDependencies=no\n".to_owned(),
        format!("ReadWritePaths={}\n", atomos_pools_model::hostid::FILE),
        "Conflicts=shutdown.target\n".to_owned(),
        "Before=atomos-pool-create-system.service atomos-pool-import-system.service \
         shutdown.target\n"
            .to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "ProtectSystem=strict\n".to_owned(),
        "AppArmorProfile=atomos-zfs-hostid\n".to_owned(),
        "Wants=atomos-apparmor-profiles.service\n".to_owned(),
        "After=atomos-apparmor-profiles.service\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} not in\n{unit}");
    }
    // The one path it may write.
    assert_eq!(
        unit.lines()
            .filter(|line| line.starts_with("ReadWritePaths="))
            .count(),
        1,
        "{unit}"
    );
    assert!(image.exists(&format!(
        "/etc/systemd/system/local-fs.target.wants/{hostid}"
    )));
    assert!(atomos_config::expectations::is_enforced(hostid));
    assert_eq!(
        atomos_pools_model::hostid::FILE,
        atomos_modules::storage::HOSTID_FILE
    );
    let file = image
        .entry(atomos_pools_model::hostid::FILE)
        .expect("the host ID's file");
    assert_eq!((file.mode, file.owner.uid, file.owner.gid), (0o644, 0, 0));
    assert_eq!(text(&image, atomos_pools_model::hostid::FILE), "");
}

/// Verifies: REQ-RESOURCE-51. Technique: fault-injection -- a directory
/// where each of kmod's two ZFS files goes. Oracle: §11c (a write that
/// cannot be made stops the build, said): the file and the storage module
/// named, and the ARC's share, after both, not written.
#[test]
fn a_tree_that_will_not_take_zfs_s_files_says_which_and_writes_nothing_after_it() {
    // A directory where either of kmod's files goes: the build stops there,
    // naming the file, rather than a machine that imports a pool with ZFS
    // loaded late or with block cloning on -- and the ARC's share, written
    // after both, is not.
    for path in [
        "/etc/modules-load.d/atomos-zfs.conf",
        "/etc/modprobe.d/atomos-zfs.conf",
    ] {
        let mut image = common::image();
        image
            .put(path, atomos_modulekit::rootfs::Entry::directory(0o755))
            .expect("a directory");
        let why =
            common::try_build_into(&mut image, &common::alone(INSTALLED), &Recording::default())
                .expect_err("no file is written over a directory");
        assert!(why.contains(path) && why.contains("storage"), "{why}");
        assert!(!image.exists(atomos_pools_model::arc::SHARE), "{why}");
    }
}

/// An encrypted pool beside the first: its datasets mounted once its key is
/// loaded, which the keyring gives.
const ENCRYPTED: &str = "\
vault:
  unlock: passphrase
pools:
  - name: system
    disks: 1
    datasets:
      - name: srv
        path: /srv
  - name: safe
    disks: 1
    encrypted: true
    datasets:
      - name: papers
        path: /var/papers
";

#[test]
fn an_encrypted_pool_s_key_is_loaded_as_a_credential_and_written_nowhere() {
    let image = build(ENCRYPTED, &Recording::default());
    let key = text(&image, "/etc/systemd/system/atomos-pool-key-safe.service");
    for line in [
        // Once the pool is imported and the vault opened: a key the vault
        // derives is not loaded without it, and nothing else waits (Q-499).
        "Requires=atomos-pool-import-safe.service\n",
        "After=atomos-pool-import-safe.service\n",
        "Requires=atomos-vault-opened.service\nAfter=atomos-vault-opened.service\nConditionPathExists=/run/atomos-keyring/give\n",
        "LoadCredential=key:/run/atomos-keyring/give\n",
        // A oneshot that ends, and systemd takes its credentials with it.
        "Type=oneshot\n",
        "TimeoutStartSec=1min\n",
        "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        "DeviceAllow=/dev/zfs rw\n",
    ] {
        assert!(key.contains(line), "{line:?} in:\n{key}");
    }
    assert!(!key.contains("RemainAfterExit"), "{key}");
    // Read by atomos-pools into memory it wipes, and handed to ZFS's
    // library from there: no file names the key, and no shell runs.
    assert!(
        key.contains(
            "ExecStart=/usr/lib/atomos/atomos-pools key safe aes-256-gcm +safe/papers beside \
             safe/atomos-backups safe/atomos-restore safe/atomos-replaced \
             safe/atomos-headroom\n"
        ),
        "{key}"
    );
    assert!(
        !key.contains("/bin/sh") && !key.contains("file://"),
        "{key}"
    );
    // The keyring's table: the pool's key, given to that unit alone.
    let table = text(&image, "/etc/atomos/credentials.d/storage");
    assert!(
        table.ends_with("\npool\tatomos-pool-key-safe.service\tkey\tsafe\n"),
        "{table}"
    );
    assert_eq!(
        image
            .entry("/etc/atomos/credentials.d/storage")
            .map(|entry| entry.mode & 0o777),
        Some(0o600)
    );
    // Its dataset waits for the key, and not among the local filesystems
    // everything waits for: the keyring would wait for them.
    let mount = text(&image, "/etc/systemd/system/var-papers.mount");
    for line in [
        "DefaultDependencies=no\n",
        "Requires=atomos-pool-import-safe.service atomos-pool-key-safe.service\n",
        "Conflicts=umount.target\n",
    ] {
        assert!(mount.contains(line), "{line:?} in:\n{mount}");
    }
    // The first pool's, plain, are what they were -- and with it plain,
    // there is no early key (Q-399).
    let srv = text(&image, "/etc/systemd/system/srv.mount");
    assert!(!srv.contains("pool-key"), "{srv}");
    assert!(
        image
            .read("/etc/systemd/system/atomos-early-key.service")
            .is_none()
    );
    let journal = text(&image, "/etc/systemd/system/var-log-journal.mount");
    assert!(!journal.contains("early"), "{journal}");
}

/// An encrypted first pool: the journal's and the device vault's datasets
/// on it need a key before the vault is open (Q-399).
const ENCRYPTED_FIRST: &str = "\
vault:
  unlock: passphrase
pools:
  - name: system
    disks: 1
    encrypted: true
    datasets:
      - name: srv
        path: /srv
";

/// Requirement: REQ-BOOT-124, REQ-VAULT-113 and roadmap M4.60 -- where the
/// vault opens at boot, no pool is created or imported -- ZFS's parsing of
/// what is on the disks -- before the barrier that measures `atomos-pools`
/// into PCR 11 has closed the moment the vault's seal opens in; where no
/// vault opens at boot there is no such barrier to wait for. Technique:
/// equivalence partitioning over a vault opened at boot and none. Oracle:
/// systemd.unit(5) -- `Requires=` with `After=` starts the barrier first and
/// fails the pool's unit where it fails.
#[test]
fn no_pool_is_read_before_the_barrier_that_closes_the_seal_s_moment() {
    let image = build(ENCRYPTED_FIRST, &Recording::default());
    for unit in [
        "atomos-pool-create-system.service",
        "atomos-pool-import-system.service",
    ] {
        let text = text(&image, &format!("/etc/systemd/system/{unit}"));
        for directive in ["Requires=", "After="] {
            assert!(
                text.lines().any(|line| line.starts_with(directive)
                    && line
                        .split_whitespace()
                        .any(|named| named.ends_with("atomos-pcrphase-pools.service"))),
                "{directive} the barrier in {unit}:\n{text}"
            );
        }
    }
    let image = build(INSTALLED, &Recording::default());
    for unit in [
        "atomos-pool-create-system.service",
        "atomos-pool-import-system.service",
    ] {
        let text = text(&image, &format!("/etc/systemd/system/{unit}"));
        assert!(!text.contains("atomos-pcrphase-pools"), "{unit}:\n{text}");
    }
}

/// Verifies: M7.34. Technique: equivalence partitioning -- the journal
/// shipper's cursor kept on an encrypted pool, and on a plain one (a place
/// of `atomos_modules::systemd`'s asking places: required by its unit's
/// state directory, kept nowhere in memory; Bluetooth's bonds, the place
/// this test asked before, went with Bluetooth, cf9ab4f36c85). Oracle:
/// specification (the coordinator's ruling of 2026-12-30 22:13): the unit
/// that keeps its state on a dataset a key opens asks whether that dataset
/// is mounted, in a drop-in of its own beside the package's unit; on a
/// plain pool it asks nothing.
#[test]
fn a_place_kept_on_a_dataset_a_key_opens_is_asked_whether_it_is_mounted() {
    use atomos_config::state::CURSOR;

    // The journal shipper's project and its network: its cursor is kept
    // where the machine's pool keeps its journal.
    let project = "domain: office.example.com\ntelemetry:\n  to: \
                   https://telemetry.office.example.com:4318\nnetworks:\n  - name: lan\n    \
                   internet: outbound\n";
    let on_the_network = "networks:\n  - network: lan\n";
    let drop_in = format!(
        "/etc/systemd/system/{}.d/10-atomos-on-its-dataset.conf",
        atomos_config::schema::telemetry::UNIT
    );
    let image = common::build_case(
        (project, &format!("{on_the_network}{ENCRYPTED_FIRST}")),
        &Recording::default(),
    );
    let asked = text(&image, &drop_in);
    assert!(
        asked.ends_with(&format!("\nConditionPathIsMountPoint={}\n", CURSOR.path)),
        "{asked}"
    );
    let plain = common::build_case(
        (
            project,
            &format!("{on_the_network}vault:\n  unlock: passphrase\n{INSTALLED}"),
        ),
        &Recording::default(),
    );
    assert!(!plain.exists(&drop_in));
}

#[test]
fn an_encrypted_first_pool_s_early_datasets_are_opened_by_the_early_key_before_the_rest() {
    let image = build(ENCRYPTED_FIRST, &Recording::default());
    let early = text(&image, "/etc/systemd/system/atomos-early-key.service");
    for line in [
        // Before the local filesystems, once the pool is imported and the
        // early unit has opened the key -- never the keyring, which needs
        // one of these datasets first.
        "DefaultDependencies=no\n",
        // Wanted, never required: an early unit that fails leaves it
        // skipped by its condition, its datasets' mounts skipped and what
        // keeps its state there running in memory (Q-499).
        "Requires=atomos-pool-import-system.service\n",
        "Wants=atomos-early-unlock.service\n",
        "After=atomos-pool-import-system.service atomos-early-unlock.service\n",
        "LoadCredential=key:/run/atomos-early/give\n",
        // A key that does not load is said on the console, as one that does
        // not open is.
        "StandardError=journal+console\n",
        "Type=oneshot\n",
        "TimeoutStartSec=1min\n",
        // It makes a dataset at the first start, whose root is root's.
        "User=root\nGroup=root\n",
        "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        "DeviceAllow=/dev/zfs rw\n",
    ] {
        assert!(early.contains(line), "{line:?} in:\n{early}");
    }
    assert!(!early.contains("DynamicUser="), "{early}");
    assert!(!early.contains("atomos-keyring.service"), "{early}");
    assert!(
        early.contains(
            "ExecStart=/usr/lib/atomos/atomos-pools early-key system aes-256-gcm \
             system/atomos-journal system/atomos-timesync system/atomos-timers \
             system/atomos-keyring beside system/atomos-backups system/atomos-restore \
             system/atomos-replaced \
             system/atomos-headroom\n"
        ),
        "{early}"
    );
    assert!(!early.contains("/bin/sh"), "{early}");
    // Given the key alone, the same at every start (Q-370): the first makes
    // the datasets with it, read from the credential and kept nowhere.
    assert_eq!(early.matches("LoadCredential=").count(), 1, "{early}");
    // The journal's dataset waits for it, and stays among the local
    // filesystems: what gives its key waits for nothing that waits for them.
    let journal = text(&image, "/etc/systemd/system/var-log-journal.mount");
    assert!(
        journal.contains("Requires=atomos-pool-import-system.service atomos-early-key.service\n"),
        "{journal}"
    );
    assert!(!journal.contains("DefaultDependencies=no"), "{journal}");
    assert!(links(
        &image,
        "/etc/systemd/system/local-fs.target.wants/var-log-journal.mount",
        "../var-log-journal.mount"
    ));
    // The declared dataset has the pool's own key, which the keyring gives
    // once the vault is open -- and only it.
    let key = text(&image, "/etc/systemd/system/atomos-pool-key-system.service");
    assert!(
        key.contains(
            "ExecStart=/usr/lib/atomos/atomos-pools key system aes-256-gcm +system/srv beside \
             system/atomos-backups system/atomos-restore system/atomos-replaced \
             system/atomos-headroom\n"
        ),
        "{key}"
    );
    assert!(key.contains("User=root\nGroup=root\n"), "{key}");
    assert!(!key.contains("FailureAction"), "{key}");
    let srv = text(&image, "/etc/systemd/system/srv.mount");
    assert!(
        srv.contains("Requires=atomos-pool-import-system.service atomos-pool-key-system.service\n"),
        "{srv}"
    );
    assert!(srv.contains("DefaultDependencies=no\n"), "{srv}");
    // Room kept for both early datasets, once the pool is imported, at
    // every boot (Q-287): the journal's sized by the pool, the device
    // vault's 64 MiB.
    let reserve = text(
        &image,
        "/etc/systemd/system/atomos-pool-reserve-system.service",
    );
    for line in [
        "DefaultDependencies=no\n",
        // Once the early key's unit made the datasets, at the first start.
        "Requires=atomos-pool-import-system.service atomos-early-key.service\n",
        "After=atomos-pool-import-system.service atomos-early-key.service\n",
        "Type=oneshot\n",
        "TimeoutStartSec=1min\n",
        // Root's, through /dev/zfs, which is root's alone (attack-r35-1),
        // in a PID namespace of its own and with no socket.
        "User=root\nGroup=root\n",
        "PrivatePIDs=yes\n",
        "RestrictAddressFamilies=none\n",
        "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        "DeviceAllow=/dev/zfs rw\n",
    ] {
        assert!(reserve.contains(line), "{line:?} in:\n{reserve}");
    }
    assert!(
        reserve.contains(&format!(
            "ExecStart=/usr/lib/atomos/atomos-pools reserve system {TESTED_JOURNALS} no-record \
                 system/atomos-journal journal system/atomos-keyring 67108864 "
        )),
        "{reserve}"
    );
    assert!(links(
        &image,
        "/etc/systemd/system/local-fs.target.wants/atomos-pool-reserve-system.service",
        "../atomos-pool-reserve-system.service"
    ));
}

#[test]
fn every_pool_is_scrubbed_trimmed_and_its_health_and_room_checked() {
    let image = build(INSTALLED, &Recording::default());
    for (what, start, administers) in [
        (
            "scrub",
            "ExecStart=/usr/lib/atomos/atomos-pools scrub system\n",
            true,
        ),
        (
            "trim",
            "ExecStart=/usr/lib/atomos/atomos-pools trim system\n",
            true,
        ),
        (
            "device-errors",
            "ExecStart=/usr/lib/atomos/atomos-pools health system\n",
            false,
        ),
        (
            "pool-room",
            "ExecStart=/usr/lib/atomos/atomos-pools room system 90\n",
            false,
        ),
    ] {
        let unit = text(
            &image,
            &format!("/etc/systemd/system/atomos-{what}-system.service"),
        );
        for line in [
            start,
            "Type=oneshot\n",
            "Restart=no\n",
            // Root's, through /dev/zfs, which is root's alone
            // (attack-r35-1), in a PID namespace of its own and with no
            // socket, nor a user namespace of its own, where ZFS would show
            // it no pool.
            "User=root\nGroup=root\n",
            "PrivatePIDs=yes\n",
            "RestrictAddressFamilies=none\n",
            "After=atomos-pool-import-system.service\n",
            "DeviceAllow=/dev/zfs rw\n",
            "ProtectSystem=strict\n",
        ] {
            assert!(unit.contains(line), "{line:?} in:\n{unit}");
        }
        // In the machine's user namespace, where ZFS shows the pools: in
        // one of its own it would show none (decision 0327's measurement).
        assert!(!unit.contains("PrivateUsers="), "{unit}");
        assert_eq!(
            unit.contains("CapabilityBoundingSet=CAP_SYS_ADMIN\n"),
            administers,
            "{unit}"
        );
    }
    // The two that look -- the room watch, which the disk disturbance starts
    // and waits for, among them -- end by their own limit, killed at once
    // past it and given up within seconds (Q-296).
    for look in ["device-errors", "pool-room"] {
        let unit = text(
            &image,
            &format!("/etc/systemd/system/atomos-{look}-system.service"),
        );
        for line in [
            "TimeoutStartSec=30s\n",
            "KillSignal=SIGKILL\n",
            "TimeoutStopSec=5s\n",
        ] {
            assert!(unit.contains(line), "{line:?} in:\n{unit}");
        }
    }
    assert_eq!(
        atomos_modules::storage::LOOK_LIMIT.as_secs(),
        30,
        "the limit the units say"
    );
    for (timer, calendar) in [
        ("atomos-scrub-system.timer", "OnCalendar=monthly\n"),
        (
            "atomos-trim-system.timer",
            "OnCalendar=Sun *-*-* 03:00:00\n",
        ),
        ("atomos-device-errors-system.timer", "OnCalendar=daily\n"),
        ("atomos-pool-room-system.timer", "OnCalendar=daily\n"),
    ] {
        let unit = text(&image, &format!("/etc/systemd/system/{timer}"));
        assert!(unit.contains(calendar), "{unit}");
        assert!(unit.contains("Persistent=yes\n"), "{unit}");
        assert!(
            image
                .entry(&format!("/etc/systemd/system/timers.target.wants/{timer}"))
                .is_some(),
            "{timer} is enabled"
        );
    }
    assert!(
        !image
            .entries()
            .keys()
            .any(|path| path.contains("atomos-balance")),
    );
}

#[test]
fn zed_is_started_confined_with_its_state_where_it_may_write() {
    let image = build(INSTALLED, &Recording::default());
    // Started by the command OpenZFS's unit carries, once the module is
    // loaded: the drop-in orders it, and says nothing else of its start.
    let started = text(
        &image,
        "/etc/systemd/system/zfs-zed.service.d/20-atomos.conf",
    );
    assert_eq!(
        started,
        "# Written by atomos: what this image changes of zfs-zed.service.\n\
         # Changes here are replaced on the next build; change the configuration instead.\n\
         # zed reads the pools' events from the module this image loads: it starts\n\
         # once the module is loaded, or its unit's condition finds no ZFS.\n\
         [Unit]\n\
         After=systemd-modules-load.service\n"
    );
    let hardened = text(
        &image,
        "/etc/systemd/system/zfs-zed.service.d/90-atomos-hardening.conf",
    );
    for line in [
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
        "CapabilityBoundingSet=CAP_SYS_ADMIN\n",
        "DeviceAllow=/dev/zfs rw\n",
        "RuntimeDirectory=zfs-zed\n",
        "ProtectSystem=strict\n",
    ] {
        assert!(hardened.contains(line), "{line:?} in:\n{hardened}");
    }
    // Enabled by the image's preset, as the units' own [Install] sections
    // say: zed for zfs.target, zfs.target for multi-user.target, zed by its
    // alias as well. OpenZFS's own preset sorts after the image's.
    for (link, unit) in [
        ("zfs.target.wants/zfs-zed.service", "zfs-zed.service"),
        ("multi-user.target.wants/zfs.target", "zfs.target"),
        ("zed.service", "zfs-zed.service"),
    ] {
        assert!(
            links(
                &image,
                &format!("/etc/systemd/system/{link}"),
                &format!("/usr/lib/systemd/system/{unit}")
            ),
            "{link}"
        );
    }
}

#[test]
fn a_virtual_machine_s_pool_is_imported_as_an_installation_s_is() {
    let image = build(
        "target: vm\npools:\n  - name: data\n    \
         disks: 1\n    capacity: 2GiB\n    datasets:\n      - name: work\n        \
         path: /srv/work\n",
        &Recording::default(),
    );
    let unit = text(&image, "/etc/systemd/system/srv-work.mount");
    assert!(unit.contains("What=data/work\n"), "{unit}");
    assert!(
        image
            .read("/etc/systemd/system/atomos-pool-import-data.service")
            .is_some()
    );
}

#[test]
fn a_machine_without_pools_mounts_nothing_and_loads_no_zfs() {
    let image = build("", &Recording::default());
    assert!(
        !image.entries().keys().any(|path| std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "mount")),
        "no mount unit at all"
    );
    // Of what the build wrote: the stand-in image ships zed's unit, as a
    // root that carries every package a test asks for would.
    let stand_in = common::image();
    let written: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| !stand_in.entries().contains_key(*path))
        .collect();
    for absent in [
        "atomos-scrub",
        "atomos-pool-import",
        "atomos-zfs",
        "zfs-zed",
    ] {
        assert!(
            !written.iter().any(|path| path.contains(absent)),
            "{absent}"
        );
    }
}

/// Run the storage module's pool step as `inputs` say, on an empty image.
fn pools_set_up(inputs: &[(&str, &str)]) -> Result<(), atomos_modulekit::module::Error> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let mut step = Step::new(
        atomos_modules::storage::ID,
        "import the pools",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    // What a failed check does on the machine, which the planner gives
    // every step that sets the pools up.
    step = atomos_modules::systemd::Failed::Said.carry(step);
    for (key, value) in inputs {
        step = step.with(*key, *value);
    }
    atomos_modules::storage::Storage.run(&step, &mut build)
}

/// Steps the planner does not make, each with what its refusal says.
const NOT_MADE: [(&[(&str, &str)], &str); 22] = [
    (&[], "no pool"),
    (
        &[("pool:data", "plain 1 0 internal standard wait")],
        "no share of the memory",
    ),
    // A pool not said with its disks and its layout.
    (
        &[("pool:data", "plain"), ("arc", "50")],
        "the pool data said as",
    ),
    (
        &[("pool:data", "plain many single"), ("arc", "50")],
        "the pool data said as",
    ),
    // A pool said without its headroom and its failmode, or with one
    // that is none (Q-509; the roles' table).
    (
        &[("pool:data", "plain 1 0 internal"), ("arc", "50")],
        "the pool data said as",
    ),
    (
        &[
            ("pool:data", "plain 1 0 internal standard panic"),
            ("arc", "50"),
        ],
        "the pool data said as",
    ),
    (
        &[("pool:data", "plain 1 0 internal most wait"), ("arc", "50")],
        "the pool data's headroom said as \"most\"",
    ),
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "0"),
        ],
        "no share",
    ),
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "many"),
        ],
        "no share",
    ),
    (&[("arc", "50")], "no pool"),
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("mount:/srv", "data\nsrv\nyes\n0\nfiles\nwhy"),
        ],
        "the mount at /srv says",
    ),
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("mount:/srv", "data"),
        ],
        "the mount at /srv says",
    ),
    // Room said as no number, or without its dataset (Q-287).
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("reserve:data", "data/atomos-journal many"),
        ],
        "the room of data/atomos-journal said as",
    ),
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("reserve:data", "data/atomos-journal"),
        ],
        "the room of data said as",
    ),
    // The journals the journal's room is for said as no number.
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("reserve:data", "data/atomos-journal 134217728"),
            ("journals:data", "three"),
        ],
        "the journals of data said as no number",
    ),
    // A key no dataset is encrypted with (Q-399).
    (
        &[
            ("pool:data", "encrypted 1 0 internal standard wait"),
            ("arc", "50"),
            ("mount:/srv", "data\nsrv\n0\nvault\nfiles\nwhy"),
        ],
        "the mount at /srv says",
    ),
    // What a dataset holds said as neither people's files nor programs'
    // data.
    (
        &[
            ("pool:data", "encrypted 1 0 internal standard wait"),
            ("arc", "50"),
            ("mount:/srv", "data\nsrv\n0\npool\nsongs\nwhy"),
        ],
        "the mount at /srv says",
    ),
    // A pool's key unit said of a plain pool, or by another name than the
    // pool's (`Config::pool_key_unit`).
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("key:data", "atomos-pool-key-data.service"),
        ],
        "its key's unit as",
    ),
    (
        &[
            ("pool:data", "encrypted 1 0 internal standard wait"),
            ("arc", "50"),
            ("key:data", "atomos-pool-key-tank.service"),
        ],
        "its key's unit as \"atomos-pool-key-tank.service\"",
    ),
    // A key's unit said of a pool the step does not carry.
    (
        &[
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("key:tank", "atomos-pool-key-tank.service"),
        ],
        "\"key:tank\", a key's unit of a pool the step does not carry",
    ),
    // A dataset of the pool's own key on a pool said without the unit that
    // loads it, and that unit said of a pool with no such dataset.
    (
        &[
            ("pool:data", "encrypted 1 0 internal standard wait"),
            ("arc", "50"),
            ("mount:/srv", "data\nsrv\n0\npool\nfiles\nwhy"),
        ],
        "which has no unit that loads it",
    ),
    (
        &[
            ("pool:data", "encrypted 1 0 internal standard wait"),
            ("arc", "50"),
            ("key:data", "atomos-pool-key-data.service"),
        ],
        "with no dataset of its key",
    ),
];

#[test]
fn a_step_the_planner_does_not_make_is_refused_rather_than_guessed_at() {
    for (inputs, why) in NOT_MADE {
        let Err(error) = pools_set_up(inputs) else {
            panic!("{inputs:?} should be refused");
        };
        assert!(
            error.to_string().contains(why),
            "{inputs:?}: {}",
            atomos_error::said(&error)
        );
        assert!(
            error
                .to_string()
                .contains("which the planner does not produce"),
            "{}",
            atomos_error::said(&error)
        );
    }
    // And a pool with nothing mounted from it is a pool still.
    pools_set_up(&[
        ("pool:data", "plain 1 0 internal standard wait"),
        ("arc", "50"),
    ])
    .expect("set up");
    // Each key a dataset can have is read as the planner writes it: the
    // pool's own beside the unit that loads it.
    for key in ["plain", "pool", "early"] {
        let mounted = format!("data\nsrv\n0\n{key}\nfiles\nwhy");
        let mut inputs = vec![
            ("pool:data", "encrypted 1 0 internal standard wait"),
            ("arc", "50"),
            ("mount:/srv", mounted.as_str()),
        ];
        if key == "pool" {
            inputs.push(("key:data", "atomos-pool-key-data.service"));
        }
        pools_set_up(&inputs)
            .unwrap_or_else(|error| panic!("{key}: {}", atomos_error::said(&error)));
    }
}

/// Verifies: M7.34. Technique: error guessing, a place the image keeps
/// nowhere. Oracle: specification (the planner names only the places it
/// keeps): refused, naming it, rather than asked of no unit.
#[test]
fn a_place_asked_for_its_dataset_that_the_image_keeps_nowhere_is_refused() {
    let Err(error) = pools_set_up(&[
        ("pool:data", "plain 1 0 internal standard wait"),
        ("arc", "50"),
        ("asking:/var/lib/nothing", ""),
    ]) else {
        panic!("a place kept nowhere should be refused");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("a state place at /var/lib/nothing")
            && said.contains("which the planner does not produce"),
        "{said}"
    );
}

#[test]
fn a_kept_place_s_owner_the_planner_does_not_say_is_refused() {
    // A kept place's owner said as no account, group and octal mode.
    for value in ["_kea _kea", "_kea _kea 0789", "_kea _kea 17777"] {
        let inputs = [
            ("pool:data", "plain 1 0 internal standard wait"),
            ("arc", "50"),
            ("owned:/var/lib/kea", value),
        ];
        let Err(error) = pools_set_up(&inputs) else {
            panic!("{value:?} should be refused");
        };
        let said = error.to_string();
        assert!(
            said.contains(&format!("the place /var/lib/kea owned as {value:?}")),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            said.contains("which the planner does not produce"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-PERM-183. Technique: partition. Oracle: specification.
#[test]
fn a_person_s_home_is_made_given_or_left_by_what_holds_it() {
    // One partition each: a home below a dataset's top, made by the start
    // only where it is not there (`:`); a dataset's top that is a home,
    // root's as ZFS makes it, given at every start until roadmap M6.39's
    // dataset homes are made the measured way; and a dataset that holds no
    // home, which writes none.
    let rules_of = |image: &atomos_modulekit::rootfs::Rootfs| {
        text(image, atomos_config::schema::storage::HOMES_MADE)
            .lines()
            .filter(|line| line.starts_with("d "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let pooled = |datasets: &str| {
        build(
            &format!(
                "target: vm\nusers:\n  - name: ada\n    shell: /bin/bash\n    service: false\n  \
                 - name: bea\n    shell: /bin/bash\n    service: false\n  - name: svc\n    \
                 service: true\npools:\n  - name: data\n    capacity: 2GiB\n    disks: 1\n    \
                 datasets:\n{datasets}"
            ),
            &Recording::default(),
        )
    };
    // The versions machine's form: her home a dataset of its own.
    let image = pooled(
        "      - name: ada\n        path: /home/ada\n      - name: svc\n        path: \
         /home/svc\n      - name: srv\n        path: /srv\n",
    );
    assert_eq!(rules_of(&image), ["d /home/ada 0700 ada ada -"]);
    // One writer of her home, whichever block the configuration writes
    // first: the storage module, whose dataset is mounted there -- its mount
    // point, given to her at every start -- while her account names it as
    // her home and lays nothing there.
    let pools_first = build(
        "target: vm\npools:\n  - name: data\n    capacity: 2GiB\n    disks: 1\n    \
         datasets:\n      - name: ada\n        path: /home/ada\nusers:\n  - name: ada\n    \
         shell: /bin/bash\n    service: false\n",
        &Recording::default(),
    );
    for image in [&image, &pools_first] {
        assert_eq!(rules_of(image), ["d /home/ada 0700 ada ada -"]);
        let passwd = text(image, "/etc/passwd");
        let ada = passwd
            .lines()
            .find(|line| line.starts_with("ada:"))
            .expect("her account");
        assert_eq!(ada.split(':').nth(5), Some("/home/ada"), "{ada}");
    }
    // A dataset above the homes holds every person's: each made there where
    // it is not there yet, the dataset itself root's.
    let image = pooled("      - name: homes\n        path: /home\n");
    assert_eq!(
        rules_of(&image),
        [
            "d /home/ada :0700 :ada :ada -",
            "d /home/bea :0700 :bea :bea -"
        ]
    );
    // Both at once: her dataset given, his home in the dataset above made.
    let image = pooled(
        "      - name: homes\n        path: /home\n      - name: ada\n        path: /home/ada\n",
    );
    assert_eq!(
        rules_of(&image),
        [
            "d /home/ada 0700 ada ada -",
            "d /home/bea :0700 :bea :bea -"
        ]
    );
    let image = pooled("      - name: srv\n        path: /srv\n");
    assert!(!image.exists(atomos_config::schema::storage::HOMES_MADE));
}

/// Requirement: a person's home below a dataset's top is made the
/// person's and `0700` where it is not there, and left as it is found where
/// it is; a dataset's top that is a home is the person's and `0700` at every
/// start; the places of it the session sees are made in it after, by the
/// person's own unit. Technique: the image's homes' rule applied by
/// systemd-tmpfiles in a root of the test's own, as
/// `systemd-tmpfiles-setup.service` applies it, then the session's places
/// applied below the home alone, as the person's unit applies them
/// (`--prefix`): a home there already, open, and a home not there, below a
/// dataset above it; and a dataset's top at the home, open as ZFS makes it.
/// Oracle: tmpfiles.d(5)'s `d`, which adjusts what is there, and with its
/// mode, user and group marked `:` applies them only as it makes the
/// directory; and `--prefix`. The owner given by root is the booted
/// machine's to show (the versions machine's QEMU test): here every
/// directory is the test's.
///
/// Verifies: REQ-PERM-183. Technique: state-transition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs systemd-tmpfiles, and the mechanism stage runs it"]
fn systemd_tmpfiles_makes_a_home_not_there_hers_and_leaves_one_there_as_found() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let at = |datasets: &str| {
        build(
            &format!(
                "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                 users: [ada]\npools:\n  - name: data\n    disks: 1\n    \
                 datasets:\n{datasets}"
            ),
            &Recording::default(),
        )
    };
    let below = at("      - name: homes\n        path: /home\n");
    let given = at("      - name: ada\n        path: /home/ada\n");
    for (image, there, home) in [
        (&below, true, 0o755),
        (&below, false, 0o700),
        (&given, true, 0o700),
    ] {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-homes-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let uid = std::fs::metadata(root).expect("its owner").uid();
        let mut files = Vec::new();
        for (rules, name) in [
            (atomos_config::schema::storage::HOMES_MADE, "homes.conf"),
            (atomos_modules::storage::SESSION_PLACES, "session.conf"),
        ] {
            let file = root.join(name);
            let rules = text(image, rules)
                .replace(" ada ada ", &format!(" {uid} {uid} "))
                .replace(":ada", &format!(":{uid}"));
            std::fs::write(&file, rules).expect("written");
            files.push(file);
        }
        std::fs::create_dir_all(root.join("home")).expect("made");
        if there {
            std::fs::create_dir(root.join("home/ada")).expect("made");
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test gives the home it just made the mode a mount leaves"
            )]
            std::fs::set_permissions(
                root.join("home/ada"),
                std::fs::Permissions::from_mode(0o755),
            )
            .expect("opened, as a home somebody opened is");
        }
        // The homes' rule as systemd-tmpfiles-setup.service applies it, then
        // the places' as her unit does.
        let [homes, places] = &files[..] else {
            panic!("two files: {files:?}");
        };
        for words in [
            vec!["--create".to_owned(), homes.display().to_string()],
            as_her_unit_runs_it(image, places),
        ] {
            let applied = atomos_testkit::run::command("systemd-tmpfiles")
                .arg(format!("--root={}", root.display()))
                .args(words)
                .output()
                .expect("systemd-tmpfiles runs");
            assert!(applied.status.success(), "{applied:?}");
        }
        for (place, mode) in [
            ("home/ada", home),
            ("home/ada/.config", 0o700),
            ("home/ada/.config/dconf", 0o700),
        ] {
            let metadata = std::fs::symlink_metadata(root.join(place))
                .unwrap_or_else(|error| panic!("{place}: {}", atomos_error::said(&error)));
            assert!(metadata.is_dir(), "{place}");
            assert_eq!(
                (metadata.mode() & 0o7777, metadata.uid()),
                (mode, uid),
                "{place}, the home there before: {there}"
            );
        }
    }
}

/// The words ada's places unit of `image` runs systemd-tmpfiles with, read
/// from its `ExecStart=`, the test's rules `file` in place of the image's
/// -- so that an oracle applies the rules as the unit does, whatever the
/// unit comes to say.
fn as_her_unit_runs_it(image: &atomos_modulekit::rootfs::Rootfs, file: &Path) -> Vec<String> {
    let unit = text(
        image,
        &format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::desktop::places_unit("ada")
        ),
    );
    let line = unit
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart="))
        .unwrap_or_else(|| panic!("no ExecStart= in {unit}"));
    let mut words = line.split_whitespace();
    assert_eq!(words.next(), Some("/usr/bin/systemd-tmpfiles"), "{unit}");
    let words: Vec<String> = words
        .map(|word| {
            if word == atomos_modules::storage::SESSION_PLACES {
                file.display().to_string()
            } else {
                word.to_owned()
            }
        })
        .collect();
    assert!(
        words.contains(&file.display().to_string()),
        "the rules' file among {words:?}"
    );
    words
}

/// The service units of `image` written for the machine that run as root,
/// as the image keys their paths.
fn of_roots(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<String> {
    image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with("etc/systemd/system/")
                && path.ends_with(".service")
                && matches!(entry.content, Content::File(_))
        })
        .map(|(path, _)| format!("/{path}"))
        .filter(|path| text(image, path).contains("\nUser=root\n"))
        .collect()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn every_unit_of_roots_runs_in_a_pid_namespace_of_its_own_or_says_why_not_which_the_audit_holds() {
    use atomos_config::schema::storage::{create_unit, import_unit, key_unit};
    // kill(-1) from root reaches every process of root's -- the keyring,
    // and PID 1 -- whatever its capabilities: zfs, zpool and atomos-pools
    // need no process but their own, and read /proc/self alone.
    let image = build(ENCRYPTED, &Recording::default());
    let rooted = of_roots(&image);
    for unit in [
        create_unit("system"),
        import_unit("system"),
        create_unit("safe"),
        import_unit("safe"),
        key_unit("safe"),
    ] {
        assert!(
            rooted.contains(&format!("/etc/systemd/system/{unit}")),
            "{unit} among {rooted:?}"
        );
    }
    // Each in a PID namespace of its own, or saying why it runs among the
    // machine's processes: the keyring's three, which read which unit asks
    // them by the process number a question gives (M19.5, 2026-12-14).
    let machine_s = format!("\n{}=", atomos_config::accounts::MACHINE_PIDS);
    for path in &rooted {
        let unit = text(&image, path);
        let own = unit.contains("\nPrivatePIDs=yes\n");
        let said = unit.contains(&machine_s);
        assert!(own != said, "{path}:\n{unit}");
        if said {
            assert!(
                [
                    "atomos-keyring.service",
                    "atomos-early-unlock.service",
                    "atomos-ask-password-serial.service",
                ]
                .iter()
                .any(|unit| path.ends_with(&format!("/{unit}"))),
                "{path} runs among the machine's processes"
            );
        }
    }
    atomos_engine::audit::who_the_services_run_as(&image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The breaker: one of them in the machine's PID namespace is what the
    // image's audit refuses.
    let path = format!("/etc/systemd/system/{}", key_unit("safe"));
    let mut shared = image;
    let unit = text(&shared, &path).replace("PrivatePIDs=yes\n", "");
    shared
        .undergo(
            &[],
            vec![(
                path.trim_start_matches('/').to_owned(),
                atomos_modulekit::rootfs::Entry::file(unit, 0o644),
            )],
        )
        .expect("laid as a package lays it");
    let Err(atomos_engine::audit::Carries::RootSharesProcesses { unit }) =
        atomos_engine::audit::who_the_services_run_as(&shared)
    else {
        panic!("a key unit of root's in the machine's PID namespace is refused");
    };
    assert_eq!(unit, path);
}

/// Verifies: M19.76. Technique: scenario -- a machine with a pool built.
/// Oracle: specification -- udev(7): rule files are read in the lexical
/// order of their names, whatever directory holds them, `:=` makes a value
/// final, and a static node takes the owner and mode of every line that
/// names it, in their order, as udev starts.
///
/// ZFS's device root's alone (attack-r35-1): atomos's own rule of udev,
/// read after OpenZFS's `90-zfs.rules`, which opens it to everybody, its
/// values final, root's and `0644` as every rule; the one the claim
/// `storage:zfs_device` breaks by laying it aside.
#[test]
fn zfs_s_device_is_root_s_alone_by_a_rule_read_after_openzfs_s() {
    use atomos_config::schema::storage::ZFS_DEVICE_RULE;
    let image = build(INSTALLED, &Recording::default());
    let rule = text(&image, ZFS_DEVICE_RULE);
    assert!(
        rule.ends_with(
            "KERNEL==\"zfs\", SUBSYSTEM==\"misc\", MODE:=\"0600\", OWNER:=\"root\", \
             GROUP:=\"root\", OPTIONS+=\"static_node=zfs\"\n"
        ),
        "{rule}"
    );
    let entry = image.entry(ZFS_DEVICE_RULE).expect("laid");
    assert_eq!(
        (entry.mode, entry.owner),
        (0o644, atomos_modulekit::rootfs::Owner::ROOT)
    );
    let name = ZFS_DEVICE_RULE
        .rsplit_once('/')
        .map_or(ZFS_DEVICE_RULE, |(_, name)| name);
    assert!(
        name > "90-zfs.rules",
        "{name} is read before OpenZFS's rule"
    );
}

#[test]
fn the_pools_step_names_every_dataset_it_mounts_the_journal_among_them() {
    // Invariant of `Config::datasets`: the declared datasets, and the
    // journal on the pool that holds the machine's state -- so the step
    // always mounts something (a pool with no dataset is refused, and the
    // journal is there besides) and says what, in that order.
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;
    let config = common::alone(INSTALLED);
    let steps = atomos_modules::storage::Storage
        .steps(&config, &Generated::default())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let summaries: Vec<&str> = steps.iter().map(|step| step.summary.as_str()).collect();
    assert!(
        summaries.iter().any(|summary| summary.starts_with(
            "Create and import the pools system and mount /var/www, /srv, /var/lib/metrics, \
             /var/log/journal"
        )),
        "{summaries:?}"
    );
}

/// Run the storage module's step of `inputs` on `image`, which a test has
/// made ready first.
fn storage_step_on(
    mut image: atomos_modulekit::rootfs::Rootfs,
    inputs: &[(&str, &str)],
) -> Result<(), atomos_modulekit::module::Error> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut step = Step::new(
        atomos_modules::storage::ID,
        "mount what is there",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    for (key, value) in inputs {
        step = step.with(*key, *value);
    }
    atomos_modules::storage::Storage.run(
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &Recording::default(),
            written: &atomos_modulekit::written::Written::default(),
        },
    )
}

/// The stand-in image with a directory where the unit `unit` goes, which
/// the tree refuses to turn into a file.
fn a_directory_at_the_unit(unit: &str) -> atomos_modulekit::rootfs::Rootfs {
    let mut image = common::image();
    image
        .directory(
            &format!("/etc/systemd/system/{unit}"),
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    image
}

#[test]
fn a_unit_or_table_the_tree_cannot_hold_fails_the_build_by_its_path() {
    // Partition of what the module writes: a dataset's mount and the
    // keyring's table, each where the tree holds something it will not
    // replace (a found filesystem's mount is gone with `mounts`,
    // D-20261229-1348). Oracle: the module's contract, the tree's refusal
    // under the path or the part being written.
    let dataset = [
        ("pool:data", "plain 1 0 internal standard wait"),
        ("arc", "50"),
        ("mount:/srv", "data\nsrv\n0\nplain\nfiles\nThe dataset srv"),
        // What a key that does not load does, which the planner's pools
        // step carries (Q-499).
        ("a check that fails for good", "is said"),
    ];
    storage_step_on(common::image(), &dataset)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let refused = storage_step_on(a_directory_at_the_unit("srv.mount"), &dataset)
        .expect_err("a directory at the unit");
    let said = atomos_error::said(&refused);
    assert!(said.contains("/etc/systemd/system/srv.mount"), "{said}");

    let encrypted = [
        ("pool:data", "encrypted 1 0 internal standard wait"),
        ("arc", "50"),
        ("mount:/srv", "data\nsrv\n0\npool\nfiles\nThe dataset srv"),
        ("key:data", "atomos-pool-key-data.service"),
        // What a key that does not load does, which the planner's pools
        // step carries (Q-499).
        ("a check that fails for good", "is said"),
    ];
    storage_step_on(common::image(), &encrypted)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut image = common::image();
    image
        .write("/etc/atomos/credentials.d", b"a file\n", 0o644)
        .expect("written");
    let refused = storage_step_on(image, &encrypted).expect_err("no table's directory");
    assert_eq!(
        refused.to_string(),
        "storage: its part of the keyring's table"
    );
}
