// SPDX-License-Identifier: Apache-2.0

//! The vault: the one way it opens.

use atomos_config::error::Error;

use crate::common::projects::alone;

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

#[test]
fn the_ca_root_is_rotated_by_the_name_of_the_compartment_it_is_kept_in() {
    // Technique: one source. Oracle: Q-485 -- the root is kept in a
    // compartment of its own, and `atomos vault rotate ca_root` makes it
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
