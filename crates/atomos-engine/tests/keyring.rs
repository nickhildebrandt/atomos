// SPDX-License-Identifier: Apache-2.0

//! The places the keyring answers at and reads from are the ones the build
//! writes into the image's units: one name each, on both sides, held equal
//! here -- the keyring runs on the target, and links nothing of the build that
//! says where it is (§5).

use atomos_config::schema::{storage, vault};

#[test]
fn the_keyring_answers_where_the_build_tells_units_it_does() {
    // What `LoadCredential=` names, and what a unit's condition asks.
    assert_eq!(atomos_keyring::give::SOCKET, vault::GIVE);
    assert_eq!(atomos_keyring::device_vault::MARKS, vault::KEPT);
    // The early unit's (Q-399): where it gives the early key, to which unit,
    // and which unit the vault's passphrase goes to.
    assert_eq!(atomos_keyring::early::SOCKET, vault::EARLY_GIVE);
    assert_eq!(atomos_keyring::early::KEY_UNIT, storage::EARLY_KEY_UNIT);
    assert_eq!(
        atomos_keyring::early::SOCKET,
        format!("{}/give", vault::EARLY_DIRECTORY)
    );
    assert_eq!(
        atomos_keyring::early::KEYRING_UNIT,
        "atomos-keyring.service"
    );
    // Where the atomos Network Manager asks for a network's secret, and
    // the one unit answered: the Network Manager's (roadmap M21.25).
    assert_eq!(atomos_keyring::networks::SOCKET, vault::NETWORKS);
    assert_eq!(
        Some(atomos_keyring::networks::ASKER),
        atomos_config::state::NETWORK.unit
    );
}

#[test]
fn the_keyring_reads_what_the_build_writes_where_it_writes_it() {
    assert_eq!(atomos_keyring::VAULT, vault::CARRIED);
}
