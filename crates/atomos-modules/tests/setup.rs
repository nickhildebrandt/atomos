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
        atomos_config::requirements::asked(&config, atomos_boot_disk::disk::BOOT_DISK)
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
                fixed: atomos_boot_disk::disk::BOOT_DISK,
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
        let asked = atomos_config::requirements::asked(config, atomos_boot_disk::disk::BOOT_DISK);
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
                        fixed: atomos_boot_disk::disk::BOOT_DISK,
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

/// An encrypted first pool on a machine whose vault `way` opens at boot:
/// the pool's units and its early key's, and the vault's units, which those
/// pull in.
fn encrypted_first(way: &str) -> String {
    format!(
        "vault:\n  unlock: {way}\npools:\n  - name: system\n    disks: 1\n    \
         encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n"
    )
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
fn every_unit_only_a_unit_kept_out_of_setup_pulls_in_is_kept_out_of_setup_itself() {
    // Requirement: decision 0260 point 4 and M8.29 -- Setup reaches
    // nothing past `sysinit.target`: nothing of a pool's (Q-370), no keyring
    // and no vault. Its initialisation pulls in the local filesystems, and
    // with them every unit of a pool's, each skipped by its condition; a
    // unit skipped so still pulls in what it requires, wants or is bound to,
    // which runs unless its own condition skips it too (systemd.unit(5),
    // Conditions: "not suitable for conditionalizing unit dependencies").
    // Technique: a property over every example machine and the machines of
    // pools -- two of them, one external, and an encrypted first pool on
    // each way a vault opens at boot that a file writes -- each image's
    // units walked as systemd pulls them into Setup's start. Oracle:
    // systemd.unit(5)'s dependencies that start a unit (`Wants=`,
    // `Requires=`, `BindsTo=`, `Upholds=`, their `.wants/`, `.requires/`
    // and `.upholds/` links, `RequiresMountsFor=`), systemd's own
    // `sysinit.target` (`Wants=local-fs.target swap.target`), and the
    // parameter `atomos-init` admits as the last of Setup's kernel line.
    let mut cases: Vec<(String, atomos_modulekit::rootfs::Rootfs)> = vec![(
        "two pools".to_owned(),
        build(TWO_POOLS, &Recording::default()),
    )];
    for way in ["tpm", "passphrase"] {
        cases.push((
            format!("an encrypted first pool, the vault opened by {way}"),
            build(&encrypted_first(way), &Recording::default()),
        ));
    }
    for example in common::every_example_machine() {
        let (_, image) = common::example(&example);
        cases.push((example, image));
    }
    for (case, image) in &cases {
        let units = Units::of(image);
        // The walk reaches the pool's units: a walk that reached nothing
        // would hold of every image.
        assert!(
            units.pulled_into_setup().contains("local-fs.target"),
            "{case}: Setup's start pulls in no local filesystems"
        );
        let unskipped = units.pulled_in_by_skipped_units_alone();
        assert!(
            unskipped.is_empty(),
            "{case}: pulled into Setup by units kept out of it alone, and \
             started there: {unskipped:?}"
        );
    }
    // The units of a pool's and of the vault's, each pulled into Setup's
    // start and skipped there by its own condition.
    let skipped_there = |(case, image): &(String, atomos_modulekit::rootfs::Rootfs),
                         units: &[&str]| {
        let read = Units::of(image);
        let pulled = read.pulled_into_setup();
        for unit in units {
            assert!(pulled.contains(*unit), "{case}: {unit} is not pulled in");
            assert!(read.skipped(unit), "{case}: {unit} is not skipped");
        }
    };
    let of_a_pool = [
        "atomos-pool-create-system.service",
        "atomos-pool-import-system.service",
        "atomos-pool-reserve-system.service",
        "srv.mount",
    ];
    for case in &cases[..3] {
        skipped_there(case, &of_a_pool);
    }
    skipped_there(
        &cases[0],
        &[
            "atomos-pool-create-carried.service",
            "atomos-pool-import-carried.service",
            "var-papers.mount",
        ],
    );
    for case in &cases[1..3] {
        skipped_there(
            case,
            &[
                "atomos-pool-key-system.service",
                "atomos-early-unlock.service",
                "atomos-early-key.service",
                "var-log-journal.mount",
                "var-lib-systemd-timesync.mount",
                "var-lib-systemd-timers.mount",
                "var-lib-atomos\\x2dkeyring-vault.mount",
                "atomos-vault-opened.service",
                "atomos-keyring.service",
            ],
        );
    }
}

#[test]
fn a_unit_started_where_only_a_skipped_unit_pulls_it_in_is_found() {
    // Requirement: the walk above finds what it is for. Technique: error
    // guessing, a breaker of each kind of pull, each unit pulled in by one
    // kind alone -- a requirement, a want, a binding, an upholding, each
    // link `[Install]` makes, a mount a path needs and a mount above another
    // -- beside a unit a started unit pulls in as well, which runs there by
    // right, a want a drop-in empties, and a unit of systemd's own the image
    // only adds a drop-in to. Oracle: systemd.unit(5) and systemd.mount(5)
    // as above, read by hand.
    let skipped = skipped_in_setup();
    let units = Units::from_files(&[
        ("atomos-setup.target", "[Unit]\nRequires=sysinit.target\n"),
        (
            "pool.mount",
            &format!(
                "[Unit]\n{skipped}\nRequires=required.service\nWants=wanted.service \
                 emptied.service\nBindsTo=bound.service\nUpholds=upheld.service\n\
                 [Mount]\nWhere=/srv/pool\n"
            ),
        ),
        (
            "required.service",
            "[Unit]\nWants=systemd-tmpfiles-setup.service\n",
        ),
        ("wanted.service", "[Unit]\n"),
        ("emptied.service", "[Unit]\n"),
        ("bound.service", "[Unit]\n"),
        ("upheld.service", "[Unit]\n"),
        ("keyring.service", &format!("[Unit]\n{skipped}\n")),
        ("watch.path", "[Unit]\n"),
        ("linked-required.service", "[Unit]\n"),
        ("linked-upheld.service", "[Unit]\n"),
        (
            "early.service",
            &format!("[Unit]\n{skipped}\nRequiresMountsFor=/var/a\n"),
        ),
        ("var.mount", "[Unit]\n"),
        ("srv.mount", "[Unit]\n"),
        ("shared.service", "[Unit]\n"),
        ("own.service", "[Unit]\nWants=shared.service\n"),
        ("later.service", "[Unit]\n"),
    ])
    .dropped_in(
        "pool.mount",
        "[Unit]\nWants=\nWants=wanted.service keyring.service\n",
    )
    .dropped_in(
        "systemd-tmpfiles-setup.service",
        "[Unit]\nBefore=keyring.service\n",
    )
    .linked(&[
        ("local-fs.target.wants", "pool.mount"),
        ("local-fs.target.wants", "early.service"),
        ("keyring.service.wants", "watch.path"),
        ("pool.mount.requires", "linked-required.service"),
        ("pool.mount.requires", "shared.service"),
        ("pool.mount.upholds", "linked-upheld.service"),
        ("sysinit.target.wants", "own.service"),
        ("multi-user.target.wants", "later.service"),
    ]);
    assert_eq!(
        units.pulled_in_by_skipped_units_alone(),
        std::collections::BTreeSet::from(
            [
                "bound.service",
                "linked-required.service",
                "linked-upheld.service",
                "required.service",
                "srv.mount",
                "upheld.service",
                "var.mount",
                "wanted.service",
                "watch.path",
            ]
            .map(str::to_owned)
        )
    );
    let pulled = units.pulled_into_setup();
    for unit in ["later.service", "emptied.service"] {
        assert!(!pulled.contains(unit), "{unit}: {pulled:?}");
    }
    assert!(pulled.contains("shared.service"), "{pulled:?}");
}

/// What keeps a unit out of atomos Setup: the parameter `atomos-init` admits
/// as the last of the kernel's line there (decision 0260 point 3), negated
/// as systemd.unit(5)'s `ConditionKernelCommandLine=` reads an assignment
/// after a `!`.
fn skipped_in_setup() -> String {
    let (key, value) = atomos_boot_disk::boot::SETUP_PARAMETER;
    format!("ConditionKernelCommandLine=!{key}={value}")
}

/// Where the unit module writes units, under the image's root.
const UNITS: &str = "etc/systemd/system/";

/// The directives by which a unit starting starts another as well
/// (systemd.unit(5)); `Requisite=` starts nothing, and `OnFailure=` only a
/// unit that failed. Of what systemd adds by itself the walk follows the
/// mounts a path needs (`RequiresMountsFor=`) and the mounts above a mount;
/// not a unit's slice, which runs nothing, nor the mounts a unit's
/// directories and `PrivateTmp=` need, which are systemd's and the
/// packages' own, nor what a path or a timer unit starts once it fires.
const PULLING: [&str; 4] = ["Wants", "Requires", "BindsTo", "Upholds"];

/// The mount units of `path` and of every path above it -- `/` aside, which
/// is no unit of the image's -- each as systemd names it; `path`'s own
/// where `itself`.
fn mounts_down_to(path: &str, itself: bool) -> Vec<String> {
    let mut above = String::new();
    let mut mounts = Vec::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        above.push('/');
        above.push_str(part);
        mounts.push(
            atomos_config::schema::storage::mount_point::mount_unit(&above).expect("a unit's name"),
        );
    }
    if !itself {
        mounts.pop();
    }
    mounts
}

/// The directories of links `[Install]` makes, which say the same of the
/// unit they are named after.
const LINKS: [&str; 3] = [".wants", ".requires", ".upholds"];

/// systemd's own units Setup's start pulls in, whose files an image built
/// in process does not hold, and what each pulls in: `sysinit.target` --
/// as systemd's own file says it, `Wants=local-fs.target swap.target` --
/// and with it every target a start in Setup reaches before Setup's own on
/// the image's systemd, as its console says it under QEMU
/// (`installed_by_setup`'s targets of `sysinit.target`), which a unit of
/// the image's may be wanted by.
const SYSTEMD_S_OWN: [(&str, &[&str]); 1] = [(
    "sysinit.target",
    &[
        "local-fs.target",
        "swap.target",
        "local-fs-pre.target",
        "cryptsetup.target",
        "integritysetup.target",
        "veritysetup.target",
        "tpm2.target",
        "network-pre.target",
        "first-boot-complete.target",
    ],
)];

/// The units of an image as systemd reads them: each unit's text -- its
/// file and its drop-ins, read by the one reader of unit files
/// ([`atomos_unit_file::statements`]) -- the units whose file is the
/// image's own, and the units each directory of links names.
struct Units {
    /// Each unit's text, by its name.
    texts: std::collections::BTreeMap<String, String>,
    /// The units whose file the image holds: its own, beside systemd's and
    /// its packages', which it may change by a drop-in alone.
    own: std::collections::BTreeSet<String>,
    /// The units each unit's links name, by its name.
    links: std::collections::BTreeMap<String, Vec<String>>,
}

impl Units {
    /// The units the modules wrote into `image`.
    fn of(image: &atomos_modulekit::rootfs::Rootfs) -> Self {
        use atomos_modulekit::rootfs::Content;
        let mut units = Self::from_files(&[]);
        for (path, entry) in image.entries() {
            let Some(rest) = path.trim_start_matches('/').strip_prefix(UNITS) else {
                continue;
            };
            match (rest.split_once('/'), &entry.content) {
                (Some((directory, linked)), Content::Symlink(_)) => {
                    let named = LINKS.iter().find_map(|links| directory.strip_suffix(links));
                    if let Some(unit) = named {
                        units
                            .links
                            .entry(unit.to_owned())
                            .or_default()
                            .push(linked.to_owned());
                    }
                }
                (Some((directory, file)), Content::File(text)) => {
                    // A drop-in, read after its unit's file, as systemd reads
                    // it.
                    if let Some(unit) = directory.strip_suffix(".d")
                        && std::path::Path::new(file)
                            .extension()
                            .is_some_and(|extension| extension == "conf")
                    {
                        units.added(unit, text);
                    }
                }
                (None, Content::File(text)) => {
                    units.own.insert(rest.to_owned());
                    units.added(rest, text);
                }
                _ => {}
            }
        }
        units
    }

    /// The units `files` names, each the image's own by its text, and no
    /// link.
    fn from_files(files: &[(&str, &str)]) -> Self {
        Self {
            texts: files
                .iter()
                .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
                .collect(),
            own: files.iter().map(|(name, _)| (*name).to_owned()).collect(),
            links: std::collections::BTreeMap::new(),
        }
    }

    /// These units with the links `links` -- each a directory of links,
    /// `<unit>.wants`, and the unit one names.
    fn linked(mut self, links: &[(&str, &str)]) -> Self {
        for (directory, linked) in links {
            let unit = LINKS
                .iter()
                .find_map(|links| directory.strip_suffix(links))
                .expect("a directory of links");
            self.links
                .entry(unit.to_owned())
                .or_default()
                .push((*linked).to_owned());
        }
        self
    }

    /// These units with the drop-in `text` of `unit`, a unit whose own file
    /// is not the image's.
    fn dropped_in(mut self, unit: &str, text: &str) -> Self {
        self.added(unit, text.as_bytes());
        self
    }

    /// `text` read after what the unit `unit` said before.
    fn added(&mut self, unit: &str, text: &[u8]) {
        self.texts
            .entry(unit.to_owned())
            .or_default()
            .push_str(&String::from_utf8_lossy(text));
    }

    /// The text of `unit`: its own, after its template's where it is an
    /// instance of one; none for a unit of systemd's own the image changes
    /// nothing of.
    fn text(&self, unit: &str) -> Option<String> {
        let template = Self::template(unit).and_then(|template| self.texts.get(&template));
        let own = self.texts.get(unit);
        (template.is_some() || own.is_some()).then(|| {
            // An instance's own file and drop-ins, read after its
            // template's.
            format!(
                "{}{}",
                template.map_or("", String::as_str),
                own.map_or("", String::as_str)
            )
        })
    }

    /// The template `unit` is an instance of, where it is one.
    fn template(unit: &str) -> Option<String> {
        let (name, kind) = unit.rsplit_once('.')?;
        let (template, _) = name.split_once('@')?;
        Some(format!("{template}@.{kind}"))
    }

    /// Whether the file of `unit`, or of its template, is the image's own.
    fn is_own(&self, unit: &str) -> bool {
        self.own.contains(unit)
            || Self::template(unit).is_some_and(|template| self.own.contains(&template))
    }

    /// Whether `unit` is the image's and kept out of Setup by its condition.
    fn skipped(&self, unit: &str) -> bool {
        let skipped = skipped_in_setup();
        self.assigned(unit).iter().any(|(section, assignment)| {
            section == "Unit" && format!("{}={}", assignment.key, assignment.value) == skipped
        })
    }

    /// Every assignment of `unit`, each with its section's name, in the
    /// order systemd reads them: its file's, then its drop-ins'.
    fn assigned(&self, unit: &str) -> Vec<(String, atomos_unit_file::Assignment)> {
        let mut section = String::new();
        let mut assigned = Vec::new();
        for statement in atomos_unit_file::statements(&self.text(unit).unwrap_or_default()) {
            match statement {
                atomos_unit_file::Statement::Header { name, .. } => section = name,
                atomos_unit_file::Statement::Assigned(assignment) => {
                    assigned.push((section.clone(), assignment));
                }
                atomos_unit_file::Statement::PassedOver(_)
                | atomos_unit_file::Statement::Refused(_) => {}
            }
        }
        assigned
    }

    /// What starting `unit` starts as well: what its lines and its links
    /// say, a mount's the mounts above it, and what systemd's own units
    /// pull in ([`SYSTEMD_S_OWN`]).
    fn pulls(&self, unit: &str) -> Vec<String> {
        let mut said: std::collections::BTreeMap<&str, Vec<String>> =
            std::collections::BTreeMap::new();
        let mut mounted = Vec::new();
        let assigned = self.assigned(unit);
        for (section, assignment) in &assigned {
            let key = assignment.key.as_str();
            let values: Vec<String> = assignment
                .value
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            match (section.as_str(), key) {
                ("Unit", "RequiresMountsFor") => {
                    // The mount of every path above each path, itself
                    // included.
                    mounted.extend(values.iter().flat_map(|path| mounts_down_to(path, true)));
                }
                ("Unit", _) if PULLING.contains(&key) => {
                    // An empty assignment empties what was said before it.
                    let list = said.entry(key).or_default();
                    if values.is_empty() {
                        list.clear();
                    }
                    list.extend(values);
                }
                ("Mount", "Where") => {
                    // A mount requires every mount above it
                    // (systemd.mount(5)).
                    mounted.extend(values.iter().flat_map(|path| mounts_down_to(path, false)));
                }
                _ => {}
            }
        }
        let mut pulled: Vec<String> = self.links.get(unit).cloned().unwrap_or_default();
        pulled.extend(said.into_values().flatten());
        pulled.extend(mounted);
        for (own, pulls) in SYSTEMD_S_OWN {
            if own == unit {
                pulled.extend(pulls.iter().map(|pulled| (*pulled).to_owned()));
            }
        }
        pulled
    }

    /// The units Setup's start pulls in from `atomos-setup.target`, going on
    /// past a unit only where `through` holds of it.
    fn pulled_from_setup(
        &self,
        through: impl Fn(&str) -> bool,
    ) -> std::collections::BTreeSet<String> {
        let target = atomos_config::schema::SETUP_TARGET.to_owned();
        let mut pulled = std::collections::BTreeSet::from([target.clone()]);
        let mut next = vec![target];
        while let Some(unit) = next.pop() {
            if !through(&unit) {
                continue;
            }
            for found in self.pulls(&unit) {
                if pulled.insert(found.clone()) {
                    next.push(found);
                }
            }
        }
        pulled
    }

    /// Every unit Setup's start pulls in, skipped or not.
    fn pulled_into_setup(&self) -> std::collections::BTreeSet<String> {
        self.pulled_from_setup(|_| true)
    }

    /// The units of the image's own, not kept out of Setup, that its start
    /// pulls in through units kept out of it alone: each started there
    /// though nothing that runs there asks for it. systemd's own units and
    /// its packages' -- whose files an image built in process does not hold,
    /// nor what `sysinit.target` pulls in of them -- are none of them.
    fn pulled_in_by_skipped_units_alone(&self) -> std::collections::BTreeSet<String> {
        let running = self.pulled_from_setup(|unit| !self.skipped(unit));
        self.pulled_into_setup()
            .into_iter()
            .filter(|unit| !running.contains(unit))
            .filter(|unit| self.is_own(unit) && !self.skipped(unit))
            .collect()
    }
}
