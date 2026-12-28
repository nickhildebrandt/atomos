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
    // The libraries' step, and the units' that run the keyring.
    assert_eq!(steps, 2);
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
    let keyring = atomos_programs::linkage("atomos-keyring").expect("a program a release ships");
    for library in keyring.libraries {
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

/// Verifies: REQ-VAULT-81. Technique: partition. Oracle: specification.
#[test]
fn the_tpm_s_way_is_as_many_steps_as_every_other_with_the_barrier_laid() {
    // Decision 0258 as amended 2026-12-23: the keyring opens the seal
    // itself, so the TPM's way plans what every way plans -- the libraries,
    // the TPM's stack among them for every way, and the units -- and no
    // step that seals or runs a tool of the TPM's.
    let (asked, steps) = asked_and_steps(&common::on(TPM.0, TPM.1));
    assert_eq!(steps, 2);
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
    // Decision 0258 as amended 2026-12-23: the keyring opens the seal from
    // the ESP itself, through the TPM in its role, before sysinit.target --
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
         systemd-pcrmachine.service systemd-pcrfs-root.service systemd-tmpfiles-setup.service\n",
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
