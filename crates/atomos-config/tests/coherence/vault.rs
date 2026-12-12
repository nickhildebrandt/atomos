// SPDX-License-Identifier: Apache-2.0

//! The vault (Q-123): the way it opens, what reads it, and where it keeps
//! what the machine makes.

use super::{accepts, pool};
use crate::common::refusals::{expect_contradiction, expect_invalid};

/// A machine whose uplink is a PPPoE session, its password in the vault,
/// with `rest` added at the end of the file.
fn dialled(rest: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: isp\n      password: vault:pppoe-isp\n{rest}"
    )
}

#[test]
fn a_referenced_secret_needs_the_way_its_vault_opens_and_there_is_no_default() {
    let c = expect_contradiction(&dialled(""));
    assert_eq!(c.primary.field, "networks.pppoe.password");
    assert_eq!(c.primary.location.line, 8);
    for way in ["`passphrase`", "`tpm`", "`hypervisor`", "no default"] {
        assert!(c.remedy.contains(way), "{way}: {}", c.remedy);
    }
    accepts(&dialled("vault:\n  unlock: passphrase\n"));
    accepts(&dialled("vault:\n  unlock: tpm\n"));
}

#[test]
fn an_encrypted_pool_needs_the_way_its_vault_opens() {
    // Its key is derived from the vault and given at boot (decision 0054):
    // and a vault opened for that alone is not one nothing reads.
    let encrypted = pool(
        "- name: data\n  disks: 1\n  mirrored: false\n  encrypted: true\n  subvolumes:\n    \
         - name: srv\n      path: /srv\n",
    );
    let c = expect_contradiction(&encrypted);
    assert_eq!(c.primary.field, "storage.pools.encrypted");
    assert_eq!(c.primary.location.line, 7);
    for way in ["`passphrase`", "`tpm`", "no default"] {
        assert!(c.remedy.contains(way), "{way}: {}", c.remedy);
    }
    accepts(&format!("{encrypted}vault:\n  unlock: passphrase\n"));
    // Not encrypted, the pool needs none.
    accepts(&encrypted.replace("encrypted: true", "encrypted: false"));
}

#[test]
fn a_vault_nothing_reads_is_refused() {
    let c = expect_contradiction("name: gw\nvault:\n  unlock: passphrase\n");
    assert_eq!(c.primary.field, "vault.unlock");
    assert!(
        c.problem.contains("nothing references a secret"),
        "{}",
        c.problem
    );
}

/// A machine with SSH on, an account to let in, and a pool: what keeps its
/// host key (Q-128).
fn keeping(rest: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: consumer\n    address: \
         dhcp\nusers:\n  - name: ada\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
         ada\n      keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse \
         ada@laptop\nstorage:\n  pools:\n    - name: data\n      disks: \
         1\n      mirrored: false\n\x20     subvolumes:\n        - name: \
         home\n          path: /srv/home\n{rest}"
    )
}

#[test]
fn a_host_key_kept_needs_the_way_its_vault_opens() {
    // SSH and a pool: the key is made once and kept in the vault's runtime
    // half, so the vault has to open -- and, opened for that alone, it is
    // not a vault nothing reads.
    let c = expect_contradiction(&keeping(""));
    assert_eq!(c.primary.field, "ssh");
    assert!(
        c.problem.contains("kept in the vault's runtime half"),
        "{}",
        c.problem
    );
    assert!(c.remedy.contains("atomos vault init"), "{}", c.remedy);
    accepts(&keeping("vault:\n  unlock: tpm\n"));
    accepts(&keeping(
        "target: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\nvault:\n  unlock: hypervisor\n",
    ));
    // Without a pool there is nothing to keep it on, and no vault is needed.
    let without_a_pool = keeping("");
    let at = without_a_pool.find("storage:").expect("the pool");
    accepts(&without_a_pool[..at]);
}

#[test]
fn the_runtime_vault_s_subvolume_is_one_no_configuration_can_declare() {
    // The keyring's subvolume is named so that no pool's own can be called the
    // same: `atomos-`, which a configuration's subvolume name may not begin
    // with -- and every other subvolume of atomos's own begins with it too.
    let name = atomos_config::schema::vault::RUNTIME_DATASET;
    let refused = expect_invalid(&pool(&format!(
        "- name: data\n  disks: 1\n  mirrored: false\n  subvolumes:\n    \
         - name: {name}\n      path: /srv/a\n"
    )));
    assert_eq!(refused.field, "storage.pools.subvolumes.name");
    assert!(
        refused.problem.contains("atomos keeps for its own"),
        "{}",
        refused.problem
    );
    for own in [
        atomos_config::schema::journal::DATASET,
        atomos_config::schema::postgres::DATASET,
    ] {
        assert!(own.starts_with("atomos-"), "{own}");
    }
}

#[test]
fn a_virtual_machine_s_first_pool_makes_room_for_the_journal_and_the_runtime_vault() {
    // Sixteen subvolumes a pool. The first pool holds the journal's always
    // (Q-136), and the runtime vault's where the vault opens at boot (Q-128);
    // a second pool holds the configuration's alone.
    let subvolumes = |count: usize| {
        use std::fmt::Write as _;
        (0..count).fold(String::new(), |mut out, i| {
            let _ = write!(out, "        - name: s{i}\n          path: /srv/s{i}\n");
            out
        })
    };
    let machine = |count: usize, vault: &str| {
        format!(
            "name: runner\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\nstorage:\n  pools:\n    \
             - name: data\n      disks: 1\n      mirrored: false\n      \
             subvolumes:\n{}{vault}",
            subvolumes(count)
        )
    };
    accepts(&machine(15, ""));
    let refused = expect_invalid(&machine(16, ""));
    assert_eq!(
        refused.expected,
        "at most 15: of the 16 the pool is made with, the journal's is atomos's"
    );
    let dialled = "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
                   pppoe:\n      username: isp\n      password: vault:pppoe-isp\n\
                   vault:\n  unlock: hypervisor\n";
    accepts(&machine(14, dialled));
    let refused = expect_invalid(&machine(15, dialled));
    assert_eq!(
        refused.expected,
        "at most 14: of the 16 the pool is made with, the journal's and the runtime vault's \
         are atomos's"
    );
    // The second pool is the configuration's alone.
    let second = |count: usize| {
        format!(
            "name: runner\ntarget: vm\nvm:\n  pools:\n    - pool: data\n      size: 1GiB\n    - pool: more\n      size: 1GiB\n\
             storage:\n  pools:\n    - name: data\n      disks: 1\n      \
             mirrored: false\n      subvolumes:\n        - name: srv\n          \
             path: /srv\n    - name: more\n      disks: 1\n      mirrored: false\n      \
             subvolumes:\n{}",
            subvolumes(count).replace("/srv/", "/var/lib/")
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
        ("network_boot", "tpm", true),
        ("installation", "tpm", false),
        ("installation", "hypervisor", true),
        ("network_boot", "hypervisor", true),
        ("vm", "hypervisor", false),
        ("network_boot", "passphrase", false),
        ("vm", "passphrase", false),
    ] {
        let source = dialled(&format!("target: {target}\nvault:\n  unlock: {unlock}\n"));
        if !refused {
            accepts(&source);
            continue;
        }
        let c = expect_contradiction(&source);
        assert_eq!(c.primary.field, "vault.unlock", "{target}/{unlock}");
        assert!(
            c.problem.contains(target),
            "{target}/{unlock}: {}",
            c.problem
        );
        assert_eq!(c.related[0].field, "target");
        assert!(c.remedy.contains("`passphrase`"), "{}", c.remedy);
    }
    // And with the target left to its default, which the refusal says.
    let c = expect_contradiction(&dialled("vault:\n  unlock: hypervisor\n"));
    assert!(c.problem.contains("(the default"), "{}", c.problem);
    assert_eq!(c.related.len(), 0, "{:?}", c.related);
}
