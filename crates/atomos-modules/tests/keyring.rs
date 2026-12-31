// SPDX-License-Identifier: Apache-2.0

//! `keyring`: the packages of the libraries `atomos-keyring` is linked
//! against, asked of apt with every vault, and with nothing else. Whether
//! the program then starts is the build's to check of the binary it puts
//! into the image, and the booted machine's to show by opening the vault.

mod common;

use atomos_config::schema::Config;
use atomos_engine::plan::{self, Auxiliary};

use common::files::text;
use common::sandboxes::Recording;

/// What apt was asked for in a build of `config`, and the plan's steps of
/// this module.
fn asked_and_steps(config: &Config) -> (Vec<String>, usize) {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
    let steps = plan::steps_of(&plan, atomos_modules::keyring::ID).len();
    let sandbox = Recording::default();
    common::build_config(config, &sandbox);
    (sandbox.installed(), steps)
}

#[test]
fn every_library_the_keyring_links_comes_with_a_vault() {
    // A machine that dials its uplink with a password from the vault.
    let (asked, steps) = asked_and_steps(&common::on(
        "networks:\n  - name: external\n    internet: exposed\n",
        "networks:\n  - network: external\n    pppoe:\n      username: isp\n      password: \
         vault:isp\nvault:\n  unlock: passphrase\n",
    ));
    // The libraries' step, the unit's that says the keyring's end, and the
    // units' that run the keyring.
    assert_eq!(steps, 3);
    for package in atomos_modules::keyring::LINKS {
        assert!(
            asked.contains(&(*package).to_owned()),
            "{package} in {asked:?}"
        );
    }
}

#[test]
fn a_machine_without_a_vault_has_no_keyring_and_none_of_its_libraries() {
    let (_, steps) = asked_and_steps(&common::alone(""));
    assert_eq!(steps, 0);
}

/// Debian's own package database, asked which package carries each library
/// the keyring is linked against (§7): every one comes with a package the
/// module installs, or with the C library's, which every image has. The
/// build machine's database, which is Debian 13's as the image is; a library
/// the program comes to link that no package here brings is one the image
/// would lack.
#[test]
#[ignore = "an oracle: needs dpkg, and the mechanism stage runs it"]
fn debian_says_the_keyring_s_libraries_come_with_the_packages_its_module_installs() {
    /// The C library's own packages, in every image Debian's base is.
    const EVERY_IMAGE: [&str; 2] = ["libc6", "libgcc-s1"];
    for library in atomos_keyring::LINKED {
        let out = atomos_testkit::run::command("dpkg")
            .args(["-S", &format!("/usr/lib/x86_64-linux-gnu/{library}")])
            .env("LANG", "C")
            .output()
            .expect("dpkg runs; the mechanism stage checks that it is installed");
        let said = String::from_utf8_lossy(&out.stdout);
        let package = said.split(':').next().unwrap_or_default().trim().to_owned();
        assert!(out.status.success(), "{library}: {said}");
        assert!(
            atomos_modules::keyring::LINKS.contains(&package.as_str())
                || EVERY_IMAGE.contains(&package.as_str()),
            "{library} comes with {package}, which nothing installs"
        );
    }
}

/// A machine whose vault its TPM opens (decision 0258): a password from the
/// vault, as [`every_library_the_keyring_links_comes_with_a_vault`] has.
const TPM: (&str, &str) = (
    "networks:\n  - name: external\n    internet: exposed\n",
    "networks:\n  - network: external\n    pppoe:\n      username: isp\n      password: \
     vault:isp\nvault:\n  unlock: tpm\n",
);

/// The keyring's unit.
const KEYRING: &str = "/etc/systemd/system/atomos-keyring.service";

/// Decision 0065's barrier.
const BARRIER: &str = "/etc/systemd/system/systemd-pcrphase-sysinit.service.d/10-atomos.conf";

#[test]
fn the_tpm_s_way_is_as_many_steps_as_every_other_with_the_barrier_laid() {
    // Decision 0258 as amended 2026-12-29: the early unit opens the seal
    // and the keyring takes the key from it, so the TPM's way plans what
    // every way plans -- the libraries, the TPM's stack among them for every
    // way, the unit that says the keyring's end, and the units -- and no
    // step that seals or runs a tool of the TPM's.
    let (asked, steps) = asked_and_steps(&common::on(TPM.0, TPM.1));
    assert_eq!(steps, 3);
    for package in atomos_modules::systemd::TPM_STACK {
        assert!(
            asked.contains(&(*package).to_owned()),
            "{package} in {asked:?}"
        );
    }
    // Decision 0065's barrier: the measurement that ends the moment holds,
    // or the machine stops, before any network -- where the TPM opens the
    // vault, and not where a person types its passphrase.
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let barrier = text(&image, BARRIER);
    for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
        assert!(barrier.contains(line), "{line:?}: {barrier}");
    }
    let typed = common::build_on(
        TPM.0,
        &TPM.1.replace("unlock: tpm", "unlock: passphrase"),
        &Recording::default(),
    );
    assert!(
        !typed.exists(BARRIER),
        "the barrier where no TPM opens the vault"
    );
}

#[test]
fn the_keyring_the_tpm_opens_the_vault_for_runs_in_the_moment_with_the_tpm_alone() {
    // Decision 0258 as amended 2026-12-29: the keyring takes the unlock key
    // the early unit opened from the seal; it keeps the TPM in its role, to
    // say the cause where it was handed nothing, before sysinit.target --
    // the moment the image's signed policy opens it -- and after every unit
    // of systemd's that measures into a PCR before then; ordered before
    // nothing the network is up by, and a vault that does not open halts
    // nothing (decision 0152 §7).
    let image = common::build_on(TPM.0, TPM.1, &Recording::default());
    let keyring = text(&image, KEYRING);
    for line in [
        "\nExecStart=/usr/lib/atomos/atomos-keyring tpm\n",
        "\nDefaultDependencies=no\n",
        "\nBefore=sysinit.target shutdown.target\n",
        "\nConflicts=shutdown.target\n",
        "\nTimeoutStartSec=1min\n",
        // And after systemd's tmpfiles, which make the bus's directory its
        // `/run` binds (decision 0327 as amended 2026-12-28).
        "\nAfter=tpm2.target systemd-tpm2-setup-early.service systemd-tpm2-setup.service \
         systemd-pcrmachine.service systemd-pcrfs-root.service systemd-tmpfiles-setup.service \
         atomos-early-unlock.service\n",
        // Never the early unit, which opens the seal and hands it the
        // unlock key (REQ-VAULT-117, roadmap M4.60): the target reached once
        // the keyring runs wants it, so that nothing the keyring pulls in
        // pulls it in again.
        "\nWants=systemd-tmpfiles-setup.service\n",
        "\nDevicePolicy=closed\n",
        "\nDeviceAllow=/dev/tpmrm0 rw\n",
        "\nSupplementaryGroups=tss\n",
        "\nCapabilityBoundingSet=\n",
        "\nRestrictAddressFamilies=AF_UNIX\n",
        "\nStandardError=journal+console\n",
    ] {
        assert!(keyring.contains(line), "{line:?}: {keyring}");
    }
    // Nothing halts the machine where it fails, and nothing of the
    // network's waits for it (Q-499; decision 0152 §7).
    for line in ["FailureAction=", "network-pre.target"] {
        assert!(!keyring.contains(line), "{line:?}: {keyring}");
    }
}

#[test]
fn the_barrier_is_one_file_of_one_writer_where_the_host_key_is_sealed_too() {
    // SSH on a machine without a pool seals its host key to the TPM and lays
    // decision 0065's barrier; the keyring's step shares it rather than
    // write it a second time (one file, one writer).
    let sealed_both = format!(
        "{}users:\n  - name: ada\n    service: false\nssh:\n  reachable_from: [external]\n  \
         users:\n    - user: ada\n      keys:\n        - ssh-ed25519 \
         AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n",
        TPM.1
    );
    let image = common::build_on(TPM.0, &sealed_both, &Recording::default());
    for unit in [KEYRING, BARRIER] {
        assert!(image.exists(unit), "{unit}");
    }
    assert!(image.exists("/etc/systemd/system/atomos-ssh-host-key-seal.service"));
}

/// Verifies: REQ-IMAGE-349. Technique: partition. Oracle: specification.
/// The step whose units seal the vault's passphrase to the TPM uses the
/// TPM Software Stack -- systemd's feature `tpm` and the device's TCTI --
/// as typed needs, each written as its interface's text; no other way of
/// opening the vault uses it (the ways: the TPM's, the passphrase's).
#[test]
fn the_tpm_s_way_needs_the_tpm_stack_and_the_passphrase_s_needs_nothing() {
    use std::collections::BTreeSet;

    let needs = |config: &Config| -> Vec<BTreeSet<atomos_composition::Need>> {
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::keyring::ID)
            .into_iter()
            .map(|planned| planned.step.uses.clone())
            .filter(|uses| !uses.is_empty())
            .collect()
    };
    let stack: BTreeSet<_> = atomos_modules::systemd::tpm_stack().into_iter().collect();
    assert_eq!(
        stack
            .iter()
            .map(atomos_composition::Need::text)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "interface:feature:systemd:tpm".to_owned(),
            "interface:soname:libtss2-tcti-device.so.0".to_owned(),
        ])
    );
    assert_eq!(needs(&common::on(TPM.0, TPM.1)), [stack]);
    assert_eq!(
        needs(&common::on(
            TPM.0,
            &TPM.1.replace("unlock: tpm", "unlock: passphrase")
        )),
        Vec::<BTreeSet<_>>::new()
    );
}

/// A machine whose vault its TPM opens and whose first pool is encrypted:
/// the early key opens its journal's and the device vault's datasets.
fn tpm_pooled(encrypted: bool) -> String {
    format!(
        "{}pools:\n  - name: data\n    disks: 1\n{}    datasets:\n      - name: srv\n        \
         path: /srv\n",
        TPM.1,
        if encrypted {
            "    encrypted: true\n"
        } else {
            ""
        }
    )
}

/// The units `unit` of `image` names in every line of `directive`.
fn units_named_in(
    image: &atomos_modulekit::rootfs::Rootfs,
    unit: &str,
    directive: &str,
) -> Vec<String> {
    let prefix = format!("{directive}=");
    text(image, &format!("/etc/systemd/system/{unit}"))
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

/// Whether systemd starts `first` before `then`: `then` after it, or it
/// before `then`, and `then` failing where `first` fails where `needed`.
fn starts_before(
    image: &atomos_modulekit::rootfs::Rootfs,
    (first, then): (&str, &str),
    needed: bool,
) -> bool {
    let ordered = units_named_in(image, then, "After")
        .iter()
        .any(|unit| unit == first)
        || units_named_in(image, first, "Before")
            .iter()
            .any(|unit| unit == then);
    let requires = units_named_in(image, then, "Requires")
        .iter()
        .any(|unit| unit == first)
        || units_named_in(image, then, "BindsTo")
            .iter()
            .any(|unit| unit == first);
    ordered && (requires || !needed)
}

/// Requirement: REQ-BOOT-124, REQ-VAULT-113 and roadmap M4.60 -- the start's
/// order where the TPM opens the vault: the early unit opens the unlock key
/// from the seal on the ESP; the barrier measures `atomos-pools`, which
/// closes the seal; only then is a pool created or imported, by the identity
/// the ESP holds; then the early key loaded and the early datasets mounted;
/// and the keyring, which takes the unlock key the early unit hands it,
/// after them -- each step failing where the one before it fails, but the
/// early key, which an early unit that fails leaves skipped (Q-499), and
/// nothing of a pool ordered before the seal is opened. Technique: state
/// transition -- the start's units as the states, systemd's ordering and
/// requirement lines as the transitions -- over an encrypted and a plain
/// pool. Oracle: systemd.unit(5): `After=`/`Before=` order a start,
/// `Requires=`/`BindsTo=` fail it with what it needs.
#[test]
fn the_tpm_s_seal_is_opened_and_closed_before_a_pool_is_read_and_the_key_loaded_after() {
    const EARLY: &str = "atomos-early-unlock.service";
    const PHASE: &str = "atomos-pcrphase-pools.service";
    const CREATE: &str = "atomos-pool-create-data.service";
    const IMPORT: &str = "atomos-pool-import-data.service";
    const KEY: &str = "atomos-early-key.service";
    const KEYRING_UNIT: &str = "atomos-keyring.service";
    const DEVICE_VAULT: &str = "var-lib-atomos\\x2dkeyring-vault.mount";
    let image = common::build_on(TPM.0, &tpm_pooled(true), &Recording::default());
    for (step, needed) in [
        ((EARLY, PHASE), false),
        ((PHASE, CREATE), true),
        ((PHASE, IMPORT), true),
        ((CREATE, IMPORT), true),
        ((IMPORT, KEY), true),
        // Wanted, never required: an early unit that fails leaves the key
        // skipped by its condition, and what keeps its state on the early
        // datasets runs on in memory (Q-499).
        ((EARLY, KEY), false),
    ] {
        assert!(starts_before(&image, step, needed), "{step:?}");
    }
    // The early datasets mounted with the early key, and the units that
    // place the device vault after its mount -- the keyring itself waits
    // for no device vault's mount (the coordinator's K3 of 2026-12-30).
    let mounts: Vec<String> = image
        .placed_units()
        .keys()
        .filter(|path| {
            std::path::Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "mount")
        })
        .filter_map(|path| path.rsplit('/').next())
        .map(str::to_owned)
        .filter(|mount| {
            units_named_in(&image, mount, "Requires")
                .iter()
                .any(|unit| unit == KEY)
        })
        .collect();
    assert!(!mounts.is_empty(), "the early datasets' mounts");
    for mount in &mounts {
        assert!(starts_before(&image, (KEY, mount), true), "{mount}");
    }
    assert!(mounts.contains(&DEVICE_VAULT.to_owned()), "{mounts:?}");
    for placing in [
        atomos_config::schema::vault::RECORD_UNIT,
        atomos_config::schema::vault::KEPT_UNIT,
    ] {
        assert!(
            starts_before(&image, (DEVICE_VAULT, placing), false),
            "{placing}"
        );
    }
    assert!(!starts_before(&image, (DEVICE_VAULT, KEYRING_UNIT), false));
    // The keyring takes the unlock key the early unit holds for it, which
    // ends with it.
    assert!(
        units_named_in(&image, EARLY, "BindsTo").contains(&KEYRING_UNIT.to_owned()),
        "the early unit bound to the keyring"
    );
    // Nothing of a pool before the seal is opened: the early unit is after
    // no pool's unit, and requires none.
    for directive in ["After", "Requires", "Wants"] {
        assert!(
            !units_named_in(&image, EARLY, directive)
                .iter()
                .any(|unit| unit.starts_with("atomos-pool-")),
            "{directive}"
        );
    }
    // A plain pool: the seal opened and closed before it all the same, no
    // early key.
    let plain = common::build_on(TPM.0, &tpm_pooled(false), &Recording::default());
    for step in [(EARLY, PHASE), (PHASE, CREATE), (PHASE, IMPORT)] {
        assert!(starts_before(&plain, step, step.0 != EARLY), "{step:?}");
    }
    assert!(!plain.exists(&format!("/etc/systemd/system/{KEY}")));
    // Pulled in by the target reached once the keyring runs, which takes
    // what it hands on, there being no early key to want it -- never by the
    // keyring, which would close a ring with that target's `Requisite=`.
    let handed = atomos_config::schema::vault::EARLY_HANDED_TARGET;
    assert!(
        units_named_in(&plain, handed, "Wants").contains(&EARLY.to_owned()),
        "the target the early unit hands over to wants it"
    );
    assert!(
        !units_named_in(&plain, KEYRING_UNIT, "Wants").contains(&EARLY.to_owned()),
        "the keyring wants the early unit"
    );
    assert!(starts_before(&plain, (EARLY, KEYRING_UNIT), false));
    // A person's passphrase: the barrier before the pools too, the early unit
    // after the pool it needs, as nothing of the vault is sealed to the
    // moment.
    let typed = common::build_on(
        TPM.0,
        &tpm_pooled(true).replace("unlock: tpm", "unlock: passphrase"),
        &Recording::default(),
    );
    for step in [(PHASE, IMPORT), (IMPORT, EARLY), (EARLY, KEY)] {
        assert!(
            starts_before(&typed, step, step != (EARLY, KEY)),
            "{step:?}"
        );
    }
}
