// SPDX-License-Identifier: Apache-2.0

//! The vault: the one way it opens.

use atomos_config::error::Error;

use crate::common::projects::{alone, on};

/// Verifies: REQ-CONFIG-459. Technique: partition. Oracle: specification.
///
/// The word `vault.unlock` is written with, over its partitions: `tpm` and
/// `passphrase`, the two ways a vault opens, each read as its way on a
/// machine whose CA is in the vault; `hypervisor`, the way Q-405 took away
/// -- the TPM opens the vault on every target, a virtual machine's through
/// its virtual TPM (decision 0063) --, refused at its value's line and
/// column, naming the question and the decision and saying what to write,
/// and never read as another way (decision 0082: nothing is translated
/// before 1.0); and a word that is no way at all, refused at the same
/// place naming the two ways. A key the block does
/// not take is refused as well.
#[test]
fn a_vault_opens_one_of_two_ways_and_a_hypervisor_is_refused_naming_its_decision() {
    use atomos_config::schema::vault::Unlock;
    for (written, way) in [("tpm", Unlock::Tpm), ("passphrase", Unlock::Passphrase)] {
        let machine = on(
            super::SERVED,
            &format!(
                "{}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
                super::SERVING.replace("passphrase", written)
            ),
        )
        .unwrap_or_else(|error| panic!("{written}: refused: {}", atomos_error::said(&error)));
        assert_eq!(
            machine.vault.as_ref().map(|block| block.value.unlock.value),
            Some(way),
            "{written}"
        );
        assert_eq!(way.word(), written);
    }
    let removed = alone("vault:\n  unlock: hypervisor\n").expect_err("no hypervisor");
    assert!(
        matches!(removed, Error::Parse { .. }),
        "{}",
        atomos_error::said(&removed)
    );
    let removed = removed.to_string();
    for said in [
        "gw.atomos.yaml:2:11:",
        "Q-405",
        "decision 0063",
        "virtual TPM",
        "`tpm`",
    ] {
        assert!(removed.contains(said), "{said}: {removed}");
    }
    let unknown = alone("vault:\n  unlock: hope\n")
        .expect_err("no such way")
        .to_string();
    assert!(
        unknown.contains("gw.atomos.yaml:2:11:")
            && unknown.contains("tpm")
            && unknown.contains("passphrase")
            && !unknown.contains("hope"),
        "{unknown}"
    );
    let error = alone("vault:\n  unlock: tpm\n  pcrs: [7]\n").expect_err("no such key");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-VAULT-333. Technique: partition. Oracle: specification.
///
/// A machine's vault opened at boot, over the partitions of what decides
/// it: no vault, and a vault of each way the schema reads -- the TPM, the
/// regular way (Q-405, decision 0258), and the passphrase typed at the
/// console, which remains until M20.4 -- each on a machine that runs a
/// network, whose CA is in the vault, and asks the resolvers it names about
/// every other name. The oracle is the rule `Vault::opens_at_boot`
/// documents (Q-115, decision 0031): every way opens it at boot, and a
/// machine without a vault has none to open.
#[test]
fn a_vault_opens_at_boot_by_every_way_and_a_machine_without_one_opens_none() {
    use atomos_config::schema::vault::Unlock;
    let serving = |file: &str| {
        on(
            super::SERVED,
            &format!(
                "{file}networks:\n  - network: lan\n    role: provider\n  - network: wan\n\
                 dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
            ),
        )
    };
    let table = [
        ("no vault", None, None, None),
        (
            "sealed to the TPM",
            Some("vault:\n  unlock: tpm\n"),
            Some(Unlock::Tpm),
            Some(Unlock::Tpm),
        ),
        (
            "typed at the console",
            Some("vault:\n  unlock: passphrase\n"),
            Some(Unlock::Passphrase),
            Some(Unlock::Passphrase),
        ),
    ];
    // Each machine is read in its turn: a table of machines read would be
    // a large array on the stack.
    for (partition, file, written, opened) in table {
        let machine = file
            .map_or_else(|| alone(""), serving)
            .unwrap_or_else(|error| panic!("{partition}: refused: {}", atomos_error::said(&error)));
        // The row is the partition it names.
        assert_eq!(
            machine.vault.as_ref().map(|block| block.value.unlock.value),
            written,
            "{partition}"
        );
        assert_eq!(
            machine
                .vault_opened_at_boot()
                .map(|block| block.value.unlock.value),
            opened,
            "{partition}"
        );
    }
}

#[test]
fn the_ca_root_is_rotated_by_the_name_of_the_compartment_it_is_kept_in() {
    // Technique: one source. Oracle: Q-485 -- the root is kept in a
    // compartment of its own, and `atomos key rotate ca-root` makes it
    // anew there: the name it is rotated by names that compartment.
    use atomos_vault::compartment::{Compartment, Kept, Signing};

    let named = Compartment::named(&format!(
        "signing/{}",
        atomos_config::schema::vault::CA_ROOT
    ))
    .expect("a compartment");
    assert_eq!(named.kept(), Kept::Signing(Signing::CaRoot));
    assert_eq!(named, Compartment::signing(Signing::CaRoot));
}
