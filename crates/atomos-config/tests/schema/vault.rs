// SPDX-License-Identifier: Apache-2.0

//! The vault: the one way it opens.

use atomos_config::error::Error;

use crate::common::projects::{alone, on};

#[test]
fn a_vault_opens_one_of_three_ways_and_says_nothing_else() {
    for bad in [
        "vault:\n  unlock: hope\n",
        "vault:\n  unlock: tpm\n  pcrs: [7]\n",
    ] {
        let error = alone(bad).expect_err("refused");
        assert!(
            matches!(error, Error::Parse { .. }),
            "{bad}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-VAULT-333. Technique: partition. Oracle: specification.
///
/// A machine's vault opened at boot, over the partitions of what decides
/// it: no vault, and a vault of each way the schema reads -- the TPM, the
/// regular way (Q-405, decision 0258), and the passphrase typed at the
/// console and the hypervisor's credential, which remain until M20.4 --
/// each on a machine that runs a network, whose CA is in the vault, and
/// asks the resolvers it names about every other name. The oracle is the
/// rule `Vault::opens_at_boot` documents (Q-115, decision 0031): every way
/// opens it at boot, and a machine without a vault has none to open.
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
        (
            "handed by the hypervisor",
            Some("target: vm\nvault:\n  unlock: hypervisor\n"),
            Some(Unlock::Hypervisor),
            Some(Unlock::Hypervisor),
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
