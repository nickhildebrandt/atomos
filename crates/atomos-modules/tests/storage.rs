// SPDX-License-Identifier: Apache-2.0

//! The image's half of the pools (Q-061).
//!
//! What a build writes so that a machine mounts its pools: the tools, and one
//! mount unit per subvolume. Whether the pool is there is the machine's
//! question -- the claims ask it, and until the installer makes pools the
//! acceptance test excuses them by name.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing and remembers what it was asked for.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Recording {
    fn run(
        &self,
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(())
    }
}

fn build(source: &str, sandbox: &Recording) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

/// Two subvolumes with mounts of their own, and one a service keeps its
/// state on.
const INSTALLED: &str = "\
name: gw
apps:
  - name: metrics
    description: Counts things
    command: [/usr/bin/metrics]
    isolated: false
    subvolume: metrics
storage:
  pools:
    - name: system
      disks: 2
      subvolumes:
        - name: postgres
          mount: /var/lib/postgresql
        - name: srv
          mount: /srv
        - name: metrics
";

#[test]
fn every_subvolume_is_mounted_by_a_unit_of_its_own_from_the_pool_s_label() {
    let sandbox = Recording::default();
    let image = build(INSTALLED, &sandbox);
    for (unit, path, subvolume) in [
        (
            "var-lib-postgresql.mount",
            "/var/lib/postgresql",
            "postgres",
        ),
        ("srv.mount", "/srv", "srv"),
        (
            "var-lib-private-metrics.mount",
            "/var/lib/private/metrics",
            "metrics",
        ),
    ] {
        let mount = text(&image, &format!("/etc/systemd/system/{unit}"));
        for line in [
            "What=/dev/disk/by-label/system\n".to_owned(),
            format!("Where={path}\n"),
            "Type=btrfs\n".to_owned(),
            format!("Options=nodev,nosuid,subvol=/{subvolume}\n"),
            // Loud and fast: a missing pool is a broken machine (Q-061).
            "JobTimeoutSec=10s\n".to_owned(),
            "WantedBy=local-fs.target\n".to_owned(),
        ] {
            assert!(mount.contains(&line), "{line:?} in {unit}:\n{mount}");
        }
        assert!(
            matches!(
                image
                    .entry(&format!("/etc/systemd/system/local-fs.target.wants/{unit}"))
                    .map(|entry| &entry.content),
                Some(Content::Symlink(target)) if *target == format!("../{unit}")
            ),
            "{unit} is enabled"
        );
    }
    // And the pool's device is waited for no longer than its mounts wait.
    let patience = text(
        &image,
        "/etc/systemd/system/dev-disk-by\\x2dlabel-system.device.d/10-atomos-patience.conf",
    );
    assert!(
        patience.contains("JobRunningTimeoutSec=10s\n"),
        "{patience}"
    );
    let asked = sandbox.asked.lock().expect("ours");
    assert!(asked.iter().any(|word| word == "btrfs-progs"), "{asked:?}");
}

#[test]
fn every_pool_is_scrubbed_monthly_and_its_error_counters_checked_daily() {
    // V5: on the pool's first mount -- the one its claims ask about too --
    // each a oneshot under the baseline, started by a timer of its own.
    let image = build(INSTALLED, &Recording::default());
    let scrub = text(&image, "/etc/systemd/system/atomos-scrub-system.service");
    for line in [
        "ExecStart=/usr/bin/btrfs scrub start -B -c 3 /var/lib/postgresql\n",
        "Type=oneshot\n",
        "Restart=no\n",
        "DynamicUser=yes\n",
        "RequiresMountsFor=/var/lib/postgresql\n",
        // What a scrub that repairs writes, and what the kernel asks of one.
        "ReadWritePaths=/var/lib/postgresql\n",
        "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_ADMIN\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "ProtectSystem=strict\n",
    ] {
        assert!(scrub.contains(line), "{line:?} in:\n{scrub}");
    }
    let errors = text(
        &image,
        "/etc/systemd/system/atomos-device-errors-system.service",
    );
    for line in [
        "ExecStart=/usr/bin/btrfs device stats --check /var/lib/postgresql\n",
        "Type=oneshot\n",
        // It reads, and nothing more: a device's information is the
        // kernel's to give an administrator alone.
        "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_ADMIN\n",
        "RestrictAddressFamilies=none\n",
    ] {
        assert!(errors.contains(line), "{line:?} in:\n{errors}");
    }
    assert!(!errors.contains("ReadWritePaths="), "{errors}");
    let balance = text(&image, "/etc/systemd/system/atomos-balance-system.service");
    for line in [
        "ExecStart=/usr/bin/btrfs balance start -dusage=10 -musage=10 /var/lib/postgresql\n",
        "Type=oneshot\n",
        "ReadWritePaths=/var/lib/postgresql\n",
        "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SYS_ADMIN\n",
    ] {
        assert!(balance.contains(line), "{line:?} in:\n{balance}");
    }
    // How full it is, every day (Q-296): nine tenths, said at the warning
    // level, and the check failed.
    let room = text(
        &image,
        "/etc/systemd/system/atomos-pool-room-system.service",
    );
    assert!(
        room.contains("filesystem usage -b /var/lib/postgresql"),
        "{room}"
    );
    assert!(room.contains("-ge 90 ]"), "{room}");
    for (timer, calendar) in [
        ("atomos-pool-room-system.timer", "OnCalendar=daily\n"),
        ("atomos-scrub-system.timer", "OnCalendar=monthly\n"),
        // A week after the scrub, which reads the pool too.
        (
            "atomos-balance-system.timer",
            "OnCalendar=*-*-08 03:00:00\n",
        ),
        ("atomos-device-errors-system.timer", "OnCalendar=daily\n"),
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
}

#[test]
fn a_virtual_machine_s_pool_is_mounted_as_an_installation_s_is() {
    // Q-114, Q-118: the build makes it on the disk's partition, labelled with
    // its name, and it is found and mounted by that like any pool.
    let sandbox = Recording::default();
    let image = build(
        "name: runner\ntarget: vm\nstorage:\n  pools:\n    - name: data\n      \
         disks: 1\n      enforce_integrity: false\n      subvolumes:\n        - name: work\n          \
         mount: /srv/work\nvm:\n  pools:\n    - pool: data\n      size: 2GiB\n",
        &sandbox,
    );
    let unit = text(&image, "/etc/systemd/system/srv-work.mount");
    assert!(unit.contains("What=/dev/disk/by-label/data\n"), "{unit}");
    assert!(unit.contains("subvol=/work"), "{unit}");
    let asked = sandbox.asked.lock().expect("ours");
    assert!(asked.iter().any(|word| word == "btrfs-progs"), "{asked:?}");
}

#[test]
fn a_machine_without_pools_mounts_nothing() {
    let image = build("name: plain\n", &Recording::default());
    assert!(
        !image.entries().keys().any(|path| std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e == "mount")),
        "no mount unit at all"
    );
    assert!(
        !image
            .entries()
            .keys()
            .any(|path| path.contains("atomos-scrub") || path.contains("atomos-device-errors")),
        "and no pool to look after"
    );
}

#[test]
fn a_step_with_nothing_to_mount_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let sandbox = Recording::default();
    let mut image = base::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::Written::default(),
        images: &atomos_modulekit::images::NoImages,
        builds: &atomos_modulekit::builds::NoBuilds,
    };
    let Err(error) = atomos_modules::storage::Storage.run(
        &Step::new(
            "storage",
            "mount nothing",
            atomos_modulekit::Limit::minutes(1),
        ),
        &mut build,
    ) else {
        panic!("a step with nothing to mount should be refused");
    };
    assert!(error.to_string().contains("nothing to mount"), "{error}");
}

#[test]
fn a_filesystem_named_by_uuid_or_label_is_mounted_on_any_target_with_nothing_installed() {
    // A runner VM with no pools: the one storage it has (Q-114).
    let sandbox = Recording::default();
    let image = build(
        "name: runner\ntarget: vm\nmounts:\n  - path: /srv/cache\n    uuid: \
         0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n  - path: /var/lib/builds\n    label: scratch\n    \
         subvolume: data/builds\n",
        &sandbox,
    );
    let by_uuid = text(&image, "/etc/systemd/system/srv-cache.mount");
    for line in [
        "What=/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b\n",
        "Where=/srv/cache\n",
        "Options=nodev,nosuid\n",
        "WantedBy=local-fs.target\n",
    ] {
        assert!(by_uuid.contains(line), "{line:?} in:\n{by_uuid}");
    }
    assert!(
        !by_uuid.contains("Type="),
        "the kernel finds the type itself:\n{by_uuid}"
    );
    let subvolume = text(&image, "/etc/systemd/system/var-lib-builds.mount");
    for line in [
        "What=/dev/disk/by-label/scratch\n",
        "Type=btrfs\n",
        "Options=nodev,nosuid,subvol=/data/builds\n",
    ] {
        assert!(subvolume.contains(line), "{line:?} in:\n{subvolume}");
    }
    assert!(
        image
            .entry("/etc/systemd/system/local-fs.target.wants/srv-cache.mount")
            .is_some(),
        "enabled"
    );
    let patience = text(
        &image,
        "/etc/systemd/system/dev-disk-by\\x2duuid-0e5c1d2b\\x2d9a7f\\x2d4e63\\x2d8a1b\\x2d2c3d4e5f6a7b.device.d/10-atomos-patience.conf",
    );
    assert!(patience.contains("JobRunningTimeoutSec=10s"), "{patience}");
    assert!(
        !sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|word| word == "btrfs-progs"),
        "nothing is installed for a filesystem the kernel mounts"
    );
}
