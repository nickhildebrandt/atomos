// SPDX-License-Identifier: Apache-2.0

//! The vault (Q-123): the way it opens, what reads it, and where it keeps
//! what the machine makes.

use super::{accepts, accepts_on, pool};
use crate::common::refusals::{
    expect_contradiction, expect_contradiction_on, expect_invalid, expect_invalid_on,
};

/// The project of a machine that dials: its network, `wan`.
const WAN: &str = "networks:\n  - name: wan\n    internet: none\n";

/// A machine whose uplink is a PPPoE session, its password in the vault,
/// with `rest` added at the end of its file.
fn dialled(rest: &str) -> String {
    format!(
        "networks:\n  - network: wan\n    pppoe:\n      username: isp\n      \
         password: vault:pppoe-isp\n{rest}"
    )
}

/// What the refusal of a vault nobody said the way of says: what needed it,
/// and that there is no default.
fn unsaid(c: &atomos_config::error::Contradiction) {
    assert!(
        c.problem.contains("nothing says how the vault opens"),
        "{}",
        c.problem
    );
    for way in [
        "`passphrase`",
        "`tpm`",
        "`hypervisor`",
        "There is no default",
    ] {
        assert!(c.remedy.contains(way), "{way}: {}", c.remedy);
    }
}

#[test]
fn a_referenced_secret_s_vault_says_how_it_opens() {
    // Q-405, D4: no way is a default -- the TPM opens nothing until the
    // installer seals a vault to it -- so the refusal points at what needs
    // the vault, on any target.
    for target in ["", "target: vm\n"] {
        let c = expect_contradiction_on(WAN, &dialled(target));
        assert_eq!(c.primary.field, "networks.pppoe.password", "{target}");
        assert_eq!(c.primary.location.line, 5, "{target}");
        unsaid(&c);
    }
    accepts_on(WAN, &dialled("vault:\n  unlock: passphrase\n"));
}

#[test]
fn an_encrypted_pool_s_key_is_in_a_vault_that_says_how_it_opens() {
    // Its key is derived from the vault and given at boot (decision 0054):
    // refused at the line that asked for the vault until the way is said.
    let encrypted = pool(
        "- name: data\n  disks: 1\n  mirrored: false\n  encrypted: true\n  datasets:\n    \
         - name: srv\n      path: /srv\n",
    );
    let c = expect_contradiction(&encrypted);
    assert_eq!(c.primary.field, "pools.encrypted");
    assert_eq!(c.primary.location.line, 5);
    unsaid(&c);
    accepts(&format!("{encrypted}vault:\n  unlock: passphrase\n"));
    // On a virtual machine likewise.
    let sized = encrypted.replace("disks: 1\n", "disks: 1\n    capacity: 1GiB\n");
    let c = expect_contradiction(&format!("{sized}target: vm\n"));
    assert_eq!(c.primary.field, "pools.encrypted");
    assert_eq!(c.primary.location.line, 6);
    accepts(&format!(
        "{sized}target: vm\nvault:\n  unlock: hypervisor\n"
    ));
    // Not encrypted, the pool needs none.
    accepts(&encrypted.replace("encrypted: true", "encrypted: false"));
}

#[test]
fn a_vault_nothing_reads_is_refused() {
    let c = expect_contradiction("vault:\n  unlock: passphrase\n");
    assert_eq!(c.primary.field, "vault.unlock");
    assert!(
        c.problem.contains("nothing references a secret"),
        "{}",
        c.problem
    );
}

/// The project of a machine on a network somebody else runs, `lan`.
const LAN: &str = "networks:\n  - name: lan\n    internet: none\n";

/// A machine with SSH on, an account to let in, and a pool: what keeps its
/// host key (Q-128).
fn keeping(rest: &str) -> String {
    format!(
        "networks:\n  - network: lan\nusers:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
         ada\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse \
         ada@laptop\npools:\n  - name: data\n    disks: \
         1\n    mirrored: false\n    datasets:\n      - name: \
         home\n        path: /srv/home\n{rest}"
    )
}

#[test]
fn a_host_key_kept_is_in_a_vault_that_says_how_it_opens() {
    // SSH and a pool: the key is made once and kept in the vault's runtime
    // half, so the vault opens -- as the file says, and refused at the ssh
    // block where it says nothing; opened for that alone it is not a vault
    // nothing reads.
    let c = expect_contradiction_on(LAN, &keeping(""));
    assert_eq!(c.primary.field, "ssh");
    unsaid(&c);
    accepts_on(LAN, &keeping("vault:\n  unlock: passphrase\n"));
    accepts_on(
        LAN,
        &keeping("target: vm\nvault:\n  unlock: hypervisor\n")
            .replace("mirrored: false\n", "mirrored: false\n    capacity: 1GiB\n"),
    );
    // Without a pool there is nothing to keep it on, and no vault is needed.
    let without_a_pool = keeping("");
    let at = without_a_pool.find("pools:").expect("the pool");
    accepts_on(LAN, &without_a_pool[..at]);
}

#[test]
fn the_runtime_vault_s_dataset_is_one_no_configuration_can_declare() {
    // The keyring's dataset is named so that no pool's own can be called the
    // same: `atomos-`, which a configuration's dataset name may not begin
    // with -- and every other dataset of atomos's own begins with it too.
    let name = atomos_config::schema::vault::RUNTIME_DATASET;
    let refused = expect_invalid(&pool(&format!(
        "- name: data\n  disks: 1\n  mirrored: false\n  datasets:\n    \
         - name: {name}\n      path: /srv/a\n"
    )));
    assert_eq!(refused.field, "pools.datasets.name");
    assert!(
        refused.problem.contains("atomos keeps for its own"),
        "{}",
        refused.problem
    );
    for own in [
        atomos_config::schema::journal::DATASET,
        atomos_config::schema::journal::SEALING_DATASET,
        atomos_config::schema::vault::RUNTIME_DATASET,
    ] {
        assert!(own.starts_with("atomos-"), "{own}");
    }
}

#[test]
fn a_virtual_machine_s_first_pool_makes_room_for_the_journal_and_the_runtime_vault() {
    // Sixteen datasets a pool. The first pool holds the journal's always
    // (Q-136), and the runtime vault's where the vault opens at boot (Q-128);
    // a second pool holds the configuration's alone.
    let datasets = |count: usize| {
        use std::fmt::Write as _;
        (0..count).fold(String::new(), |mut out, i| {
            let _ = write!(out, "        - name: s{i}\n          path: /srv/s{i}\n");
            out
        })
    };
    let machine = |count: usize, vault: &str| {
        format!(
            "target: vm\npools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    capacity: 1GiB\n    datasets:\n{}{vault}",
            datasets(count)
        )
    };
    accepts(&machine(15, ""));
    let refused = expect_invalid(&machine(16, ""));
    assert_eq!(
        refused.expected,
        "at most 15: of the 16 the pool is made with, the journal's is atomos's"
    );
    let dialled = dialled("vault:\n  unlock: hypervisor\n");
    accepts_on(WAN, &machine(14, &dialled));
    let refused = expect_invalid_on(WAN, &machine(15, &dialled));
    assert_eq!(
        refused.expected,
        "at most 14: of the 16 the pool is made with, the journal's and the runtime vault's \
         are atomos's"
    );
    // The second pool is the configuration's alone.
    let second = |count: usize| {
        format!(
            "target: vm\npools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    capacity: 1GiB\n    datasets:\n      - name: srv\n        \
             path: /srv\n  - name: more\n    disks: 1\n    mirrored: false\n    \
             capacity: 1GiB\n    datasets:\n{}",
            datasets(count).replace("/srv/", "/var/lib/")
        )
    };
    accepts(&second(16));
    expect_invalid(&second(17));
}

#[test]
fn a_tpm_is_an_installations_and_a_hypervisor_a_virtual_machines() {
    // The installer seals to a TPM, and only a virtual machine has a
    // hypervisor to hand it a credential: each refused elsewhere, by target.
    for (target, unlock, refused) in [
        ("vm", "tpm", true),
        ("installation", "tpm", false),
        ("installation", "hypervisor", true),
        ("vm", "hypervisor", false),
        ("installation", "passphrase", false),
        ("vm", "passphrase", false),
    ] {
        let source = dialled(&format!("target: {target}\nvault:\n  unlock: {unlock}\n"));
        if !refused {
            accepts_on(WAN, &source);
            continue;
        }
        let c = expect_contradiction_on(WAN, &source);
        assert_eq!(c.primary.field, "vault.unlock", "{target}/{unlock}");
        assert!(
            c.problem.contains(target),
            "{target}/{unlock}: {}",
            c.problem
        );
        assert_eq!(c.related[0].field, "target");
        assert!(c.remedy.contains("passphrase"), "{}", c.remedy);
    }
    // And with the target left to its default, which the refusal says.
    let c = expect_contradiction_on(WAN, &dialled("vault:\n  unlock: hypervisor\n"));
    assert!(c.problem.contains("(the default"), "{}", c.problem);
    assert_eq!(c.related.len(), 0, "{:?}", c.related);
}
