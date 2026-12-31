// SPDX-License-Identifier: Apache-2.0

//! atomos Setup's half of every image (decision 0260, roadmap M8.29): what
//! the image declares its installation lays out, and the service that runs
//! Setup's install program -- and, of what the system's initialisation
//! pulls in, every unit of a pool's kept from starting in Setup.

mod common;

use atomos_installer::declared;

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// Two pools, the first holding the machine's state and its journal, the
/// second on a disk anybody can take out.
const TWO_POOLS: &str = "\
pools:
  - name: system
    disks: 2
    datasets:
      - name: srv
        path: /srv
  - name: carried
    disks: 1
    external: true
    datasets:
      - name: papers
        path: /var/papers
acknowledge:
  - warning: data-without-backup
    because: a test of what the image declares
  - warning: below-recommended-ports
    because: a test of what the image declares of its hardware
";

#[test]
fn an_image_declares_its_machine_and_each_pool_as_its_configuration_says_them() {
    // Requirement: M8.29, Setup lays disks out as `atomos install` does,
    // from what the image declares, which is derived once from the
    // configuration. Technique: example of two pools, the second external.
    // Oracle: the configuration's own fields and its `least_member`, the one
    // rule of the least a member holds.
    let config = common::alone(TWO_POOLS);
    let declared = atomos_modules::setup::declared(&config);
    assert_eq!(declared.machine, config.name.value.host_name());
    assert_eq!(declared.naming, atomos_settings::Naming::Itself);
    assert_eq!(declared.sessions, Vec::<String>::new());
    assert_eq!(
        declared.acknowledged.dimensions,
        [atomos_hardware::judged::Dimension::Ports].into()
    );
    assert!(declared.acknowledged.rules.is_empty());
    // What the build records and signs of the hardware is what the image
    // declares closed over the boot image: one rule, whichever installs it
    // (setupinstall review, finding 1).
    assert_eq!(
        declared.hardware,
        atomos_config::requirements::asked(&config, atomos_image::disk::BOOT_DISK)
    );
    // A machine held to a floor -- the Management Plane's, 16 GiB and an
    // NVMe disk of 256 GB (Q-513) -- carries it in its image, and is held
    // to it alike, the boot image's share among it. The plane is written:
    // a network served is no reason for one (D-20261229-2348-3).
    let plane = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\nplane: gw\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let uki = 100 << 20;
    let needs = judged(&plane, uki);
    assert_eq!(
        needs,
        atomos_config::requirements::derived(
            &plane,
            &atomos_config::requirements::Image {
                uki,
                fixed: atomos_image::disk::BOOT_DISK,
            }
        )
    );
    assert_eq!(
        (needs.minimum.memory, needs.minimum.nvme),
        (
            atomos_config::requirements::PLANE_MEMORY,
            atomos_config::requirements::PLANE_NVME
        )
    );
    let said: Vec<(&str, u32, u64, bool)> = declared
        .pools
        .iter()
        .map(|pool| (pool.name.as_str(), pool.disks, pool.least, pool.external))
        .collect();
    assert_eq!(
        said,
        [
            ("system", 2, config.least_member("system"), false),
            ("carried", 1, config.least_member("carried"), true),
        ]
    );
    // And the file the build writes reads back as it was declared, and the
    // floor the image carries as the configuration's, raised to the least
    // memory that holds what the machine holds of its own (decision 0152
    // §5 as amended 2026-12-27).
    let image = build(TWO_POOLS, &Recording::default());
    let file = text(&image, declared::FILE);
    assert_eq!(declared::read(&file), Ok(declared));
    let root = tempfile::tempdir().expect("a directory");
    let floor = root
        .path()
        .join(atomos_hardware::requirements::FLOOR_IN_IMAGE.trim_start_matches('/'));
    std::fs::create_dir_all(floor.parent().expect("a directory")).expect("made");
    std::fs::write(
        &floor,
        text(&image, atomos_hardware::requirements::FLOOR_IN_IMAGE),
    )
    .expect("written");
    assert_eq!(
        atomos_update::machine::Machine::under(root.path())
            .hardware_floor()
            .expect("the floor reads")
            .minimum,
        atomos_config::requirements::held_to(&config)
    );
}

/// What atomos Setup holds the machine `config` describes to once its UKI
/// is `uki` bytes, from the files its image carries alone: the
/// installation's file read back, and the floor's lines as the image
/// carries them, closed over the UKI by the installer's one rule.
fn judged(
    config: &atomos_config::schema::Config,
    uki: u64,
) -> atomos_hardware::requirements::Requirements {
    let file = atomos_modules::setup::declared(config).written();
    let read = declared::read(&file)
        .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
    let floor = atomos_config::requirements::held_to(config);
    let floor = atomos_hardware::requirements::read(
        &atomos_hardware::requirements::Requirements::new(&floor, &floor).lines(),
    )
    .expect("the floor's lines read");
    let uki = vec![0_u8; usize::try_from(uki).expect("a size")];
    atomos_installer::installation::Needs::declared(
        &read,
        &floor.minimum,
        &uki,
        atomos_hardware::fitness::Running::TheImage,
    )
    .requirements
}

/// The sizes of a UKI at which what `asked` needs changes its course: each
/// where one phase overtakes another as the largest, and where the whole
/// memory reaches above the memory the rest of the machine has all of below
/// 4 GiB -- each with the byte before and after it.
fn turning(asked: &atomos_hardware::asked::Asked) -> Vec<u64> {
    let mut sizes = Vec::new();
    for one in &asked.phases {
        for other in &asked.phases {
            if one.copies > other.copies && other.memory > one.memory {
                let gap = other.memory - one.memory;
                sizes.push(gap / u64::from(one.copies - other.copies));
            }
        }
    }
    // The least UKI whose minimum is held above `from`, searched for in
    // halves: what it needs never shrinks as the UKI grows.
    let above = |uki: u64| asked.memory(uki) > asked.above.from;
    let (mut low, mut high) = (0, 8 << 30);
    if above(high) && !above(low) {
        while low < high {
            let middle = low + (high - low) / 2;
            if above(middle) {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        sizes.push(low);
    }
    sizes
        .into_iter()
        .flat_map(|size| [size.saturating_sub(1), size, size.saturating_add(1)])
        .collect()
}

#[test]
fn setup_holds_every_machine_to_what_its_build_records_whatever_its_uki() {
    // Requirement: ruling (a) of the setupinstall fold, through decision
    // 0099 and measurement 0240 -- what atomos Setup holds a machine to,
    // from the files its image carries alone, is what the build records
    // for the same UKI. Technique: boundary-value over every configuration
    // there is, at UKI sizes around each change of the largest phase and
    // around 4 GiB, and a few between. Oracle: the configuration's own
    // derivation, `atomos_config::requirements::derived`.
    let configurations = common::projects::every_configuration();
    let mut turns = 0;
    for (shown, config) in &configurations {
        let asked = atomos_config::requirements::asked(config, atomos_image::disk::BOOT_DISK);
        let turned = turning(&asked);
        turns += turned.len();
        for uki in [0, 1 << 20, 64 << 20, 100 << 20, 1 << 30]
            .into_iter()
            .chain(turned)
        {
            assert_eq!(
                judged(config, uki),
                atomos_config::requirements::derived(
                    config,
                    &atomos_config::requirements::Image {
                        uki,
                        fixed: atomos_image::disk::BOOT_DISK,
                    }
                ),
                "{shown}, a UKI of {uki} bytes"
            );
        }
    }
    assert_ne!(turns, 0, "no configuration turns at any UKI");
}

#[test]
fn a_network_addressed_by_pppoe_is_declared_a_session_and_no_other() {
    // Requirement: the settings on the ESP are held to the socket rule,
    // which only the image can say (Q-121), on the machine itself
    // (setupinstall review, finding 1). Technique: example, a machine that
    // dials its uplink and has a network it does not dial. Oracle: the
    // configuration's PPPoE block.
    let config = common::on(
        "networks:\n  - name: external\n    internet: exposed\n  - name: lan\n    internet: \
         none\n",
        "networks:\n  - network: external\n    pppoe:\n      username: isp\n      password: \
         vault:isp\n  - network: lan\n    address: 10.0.0.1/24\nvault:\n  unlock: passphrase\n",
    );
    let declared = atomos_modules::setup::declared(&config);
    assert_eq!(declared.sessions, ["external"]);
    // A vault the passphrase opens at boot opens with the device's own key
    // too (D-20261224-0120), which atomos Setup makes as it installs.
    assert!(declared.keyed);
}

#[test]
fn a_vault_that_opens_at_boot_is_declared_keyed_and_no_other() {
    // Requirement: decision 0258 as amended 2026-12-27, the vault opens at
    // boot with the device's own key, which only atomos Setup makes as it
    // installs -- and until it does (roadmap M8.30), no installation writes
    // such a machine's disks, Setup's no more than the build PC's.
    // Technique: partition of the vault's unlock -- the TPM, a passphrase,
    // none. Oracle: the configuration's `vault.unlock`.
    for unlock in ["tpm", "passphrase"] {
        let keyed = common::alone(&format!(
            "target: installation\nvault:\n  unlock: {unlock}\npools:\n  - name: data\n    \
             disks: 1\n    encrypted: true\n    datasets:\n      - name: srv\n        \
             path: /srv\n"
        ));
        assert!(atomos_modules::setup::declared(&keyed).keyed, "{unlock}");
    }
    assert!(!atomos_modules::setup::declared(&common::alone("")).keyed);
}

#[test]
fn every_image_carries_setup_s_install_program_s_service_wanted_by_its_target() {
    // Requirement: M8.29, a program of its own in every image, wanted by
    // `atomos-setup.target`, installing the image onto the disks the
    // settings name. Technique: example, the smallest image. Oracle:
    // systemd.service(5) and systemd.exec(5) -- what each line asks of
    // systemd -- and decision 0260's target, which nothing of
    // `basic.target` may join.
    let image = build("", &Recording::default());
    let alone = declared::read(&text(&image, declared::FILE)).expect("it reads");
    assert_eq!(alone.machine, common::alone("").name.value);
    assert!(alone.pools.is_empty(), "{alone:?}");
    let unit = text(&image, "/etc/systemd/system/atomos-setup.service");
    for line in [
        "\nDefaultDependencies=no\n",
        "\nAfter=sysinit.target\n",
        "\nExecStart=/usr/lib/atomos/atomos-setup\n",
        "\nRuntimeMaxSec=151min\n",
        "\nDeviceAllow=block-sd rw\n",
        "\nDeviceAllow=block-device-mapper r\n",
        "\nReadWritePaths=/sys/firmware/efi/efivars\n",
        // What it cannot start without, the certificates it admits the UKI
        // by among them (roadmap M8.51): systemd refuses the unit where one
        // is missing.
        "\nReadOnlyPaths=/efi /usr/lib/atomos/installation /usr/lib/atomos/secure-boot-db.pem\n",
        "\nRuntimeDirectory=atomos-setup\n",
        "\nRuntimeDirectoryMode=0700\n",
        "\nStandardError=journal+console\n",
        "\nWantedBy=atomos-setup.target\n",
        // The kernel's command line, which ProcSubset=pid hides from it,
        // read by its manager as it starts it.
        "\nLoadCredential=kernel-command-line:/proc/cmdline\n",
        "\nProcSubset=pid\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    // Stopped by `SIGTERM` in its own PID namespace, which the program
    // answers by ending at once, said for the build's audit -- never
    // `SIGKILL` (roadmap M8.50).
    assert!(!unit.contains("\nKillSignal="), "{unit}");
    assert!(unit.contains("\nPrivatePIDs=yes\n"), "{unit}");
    assert!(
        unit.contains("\nX-AtomosStopAnswered=atomos-setup blocks SIGTERM"),
        "{unit}"
    );
    assert!(image.exists("/etc/systemd/system/atomos-setup.target.wants/atomos-setup.service"));
    // Started again once it is installed, and only then: what restarts the
    // machine runs nothing, and is started by the mark the program leaves
    // in its directory, kept past its run -- a path unit reaches a target
    // as the mark is there --, never by systemd's word that the program
    // succeeded, which systemd 257 may give while it still runs.
    assert!(unit.contains("\nRuntimeDirectoryPreserve=yes\n"), "{unit}");
    assert!(!unit.contains("OnSuccess="), "{unit}");
    let restart = text(&image, "/etc/systemd/system/atomos-setup-restart.service");
    for line in [
        "\nDefaultDependencies=no\n",
        "\nConditionPathExists=/run/atomos-setup/installed\n",
        "\nAfter=atomos-setup.service\n",
        "\nSuccessAction=reboot\n",
        "\nWantedBy=atomos-setup-installed.target\n",
    ] {
        assert!(restart.contains(line), "{line:?} in:\n{restart}");
    }
    assert!(!restart.contains("\nExecStart="), "{restart}");
    let path = text(&image, "/etc/systemd/system/atomos-setup-installed.path");
    for line in [
        "\nPathExists=/run/atomos-setup/installed\n",
        "\nUnit=atomos-setup-installed.target\n",
        "\nWantedBy=atomos-setup.target\n",
    ] {
        assert!(path.contains(line), "{line:?} in:\n{path}");
    }
    // Setup holds none of `basic.target`, which alone pulls in
    // `paths.target`: the path unit is Setup's own target's.
    assert!(
        image.exists("/etc/systemd/system/atomos-setup.target.wants/atomos-setup-installed.path")
    );
    assert!(!image.exists("/etc/systemd/system/paths.target.wants/atomos-setup-installed.path"));
    assert!(image.exists(
        "/etc/systemd/system/atomos-setup-installed.target.wants/atomos-setup-restart.service"
    ));
    assert!(
        !image.exists("/etc/systemd/system/atomos-setup.target.wants/atomos-setup-restart.service")
    );
}

#[test]
fn setup_s_service_stays_active_once_its_program_ended_so_an_early_count_stops_nothing() {
    // Requirement: M8.53, the half of Setup's unit that keeps an early
    // count from cutting the install short: active still once its program
    // ended, so that an end systemd 257 counts while the program runs (the
    // earlydone study, row S2) stops nothing of it. Technique: example,
    // the smallest image. Oracle: systemd.service(5)'s `RemainAfterExit=`.
    let image = build("", &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-setup.service");
    assert!(unit.contains("\nRemainAfterExit=yes\n"), "{unit}");
}

#[test]
fn setup_s_service_is_started_as_its_program_runs_so_its_last_line_is_the_program_s() {
    // Requirement: M8.50, the half of Setup's unit that leaves the
    // program's own last line the last on the console: started as its
    // program runs, its start over before the program is, so that systemd
    // has no status line of it to show after the program's own, as a unit
    // whose start is its run (`Type=oneshot`, bounded by
    // `TimeoutStartSec=`) has. Technique: example, the smallest image.
    // Oracle: systemd.service(5)'s `Type=`.
    let image = build("", &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-setup.service");
    assert!(unit.contains("\nType=exec\n"), "{unit}");
    assert!(!unit.contains("\nTimeoutStartSec="), "{unit}");
}

#[test]
fn no_unit_of_a_pool_s_and_no_mount_of_its_datasets_starts_in_setup() {
    // Requirement: M8.29, pools are created at the installed machine's
    // first start, never in Setup, whose initialisation pulls in the local
    // filesystems. Technique: example of two pools, every unit a pool
    // brings. Oracle: systemd.unit(5)'s ConditionKernelCommandLine=, `!`
    // and an assignment -- skipped where the kernel's line holds Setup's
    // parameter, which `atomos-init` admits as its last.
    let image = build(TWO_POOLS, &Recording::default());
    let skipped = "\nConditionKernelCommandLine=!systemd.unit=atomos-setup.target\n";
    for unit in [
        "atomos-pool-create-system.service",
        "atomos-pool-import-system.service",
        "atomos-pool-reserve-system.service",
        "atomos-pool-create-carried.service",
        "atomos-pool-import-carried.service",
        "srv.mount",
        "var-papers.mount",
    ] {
        let said = text(&image, &format!("/etc/systemd/system/{unit}"));
        assert!(said.contains(skipped), "{unit}:\n{said}");
    }
}
