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
    mirrored: false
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
    assert_eq!(declared.machine, config.name.value);
    assert_eq!(declared.naming, atomos_settings::Naming::Itself);
    assert_eq!(declared.sessions, Vec::<String>::new());
    assert!(!declared.updates);
    assert_eq!(
        declared.acknowledged,
        [atomos_hardware::judged::Dimension::Ports].into()
    );
    // What the build records and signs of the hardware is what the image
    // declares with the boot image's share added: one rule, whichever
    // installs it (setupinstall review, finding 1).
    let uki = 100 << 20;
    let image = atomos_config::requirements::Image {
        uki,
        fixed: atomos_image::disk::BOOT_DISK,
    };
    assert_eq!(
        declared.floor,
        atomos_hardware::requirements::Level::default()
    );
    assert_eq!(
        atomos_hardware::requirements::with_the_boot_image(
            &declared.hardware,
            &declared.floor,
            uki
        ),
        atomos_config::requirements::derived(&config, &image)
    );
    // A machine held to a floor -- the Management Plane's, 16 GiB and an
    // NVMe disk of 256 GB (Q-513) -- declares it, and is held to it alike,
    // the boot image's share among it.
    let plane = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = atomos_modules::setup::declared(&plane);
    assert_eq!(held.floor, atomos_config::requirements::floor(&plane));
    let needs =
        atomos_hardware::requirements::with_the_boot_image(&held.hardware, &held.floor, uki);
    assert_eq!(needs, atomos_config::requirements::derived(&plane, &image));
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
    // And the file the build writes reads back as it was declared.
    let image = build(TWO_POOLS, &Recording::default());
    let file = text(&image, declared::FILE);
    assert_eq!(declared::read(&file), Ok(declared));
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
    // A vault the passphrase opens is no vault Setup seals.
    assert!(!declared.sealed);
}

#[test]
fn a_vault_its_tpm_opens_is_declared_sealed_and_no_other() {
    // Requirement: decision 0258, only atomos Setup seals a vault to the
    // machine's TPM -- and until it does (roadmap M8.30), no installation
    // writes such a machine's disks, Setup's no more than the build PC's.
    // Technique: partition of the vault's unlock -- the TPM, none.
    // Oracle: the configuration's `vault.unlock`.
    let sealed = common::alone(
        "target: installation\nvault:\n  unlock: tpm\npools:\n  - name: data\n    disks: \
         1\n    mirrored: false\n    encrypted: true\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    assert!(atomos_modules::setup::declared(&sealed).sealed);
    assert!(!atomos_modules::setup::declared(&common::alone("")).sealed);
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
        "\nType=oneshot\n",
        "\nExecStart=/usr/lib/atomos/atomos-setup\n",
        "\nTimeoutStartSec=2h\n",
        "\nDeviceAllow=block-sd rw\n",
        "\nDeviceAllow=block-device-mapper r\n",
        "\nReadWritePaths=/sys/firmware/efi/efivars\n",
        "\nRuntimeDirectory=atomos-setup\n",
        "\nRuntimeDirectoryMode=0700\n",
        "\nStandardError=journal+console\n",
        "\nWantedBy=atomos-setup.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(image.exists("/etc/systemd/system/atomos-setup.target.wants/atomos-setup.service"));
    // Started again once it is installed, and only then: what restarts the
    // machine is the program's `OnSuccess=`, runs nothing, and starts on
    // the mark the program leaves in its directory, kept past its run.
    for line in [
        "\nOnSuccess=atomos-setup-restart.service\n",
        "\nRuntimeDirectoryPreserve=yes\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    let restart = text(&image, "/etc/systemd/system/atomos-setup-restart.service");
    for line in [
        "\nDefaultDependencies=no\n",
        "\nConditionPathExists=/run/atomos-setup/installed\n",
        "\nSuccessAction=reboot\n",
    ] {
        assert!(restart.contains(line), "{line:?} in:\n{restart}");
    }
    assert!(!restart.contains("\nExecStart="), "{restart}");
    assert!(
        !image.exists("/etc/systemd/system/atomos-setup.target.wants/atomos-setup-restart.service")
    );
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
