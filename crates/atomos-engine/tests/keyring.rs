// SPDX-License-Identifier: Apache-2.0

//! The places the keyring answers at and reads from are the ones the build
//! writes into the image's units: one name each, on both sides, held equal
//! here -- the keyring runs on the target, and links nothing of the build that
//! says where it is (§5).

use atomos_config::schema::{storage, vault};
use atomos_image::floor;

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
}

#[test]
fn the_keyring_reads_what_the_build_writes_where_it_writes_it() {
    assert_eq!(atomos_keyring::VAULT, vault::CARRIED);
    assert_eq!(
        atomos_keyring::credentials::TABLES,
        vault::CREDENTIAL_TABLES
    );
}

/// The one table of the TPM's NV indices atomos defines (state model 0094),
/// each by the constant that defines it, with what it holds.
fn nv_table() -> [(u32, &'static str); 5] {
    [
        (floor::INDEX, "the minimum version"),
        (floor::proven::INDEX, "the last version marked good"),
        (floor::LEDGER_ANCHOR.index, "the brake ledger's anchor"),
        (
            floor::first::INDEX,
            "the count the brake's ledger was begun at",
        ),
        (
            vault::MARK_INDEX,
            "the mark that the vault is sealed in full",
        ),
    ]
}

#[test]
fn the_nv_table_s_indices_are_distinct_over_the_whole_table() {
    // State model 0094: one table, one index each -- two that met would let
    // one writer's define or count stand for another's.
    let table = nv_table();
    let mut indices: Vec<u32> = table.iter().map(|(index, _)| *index).collect();
    indices.sort_unstable();
    indices.dedup();
    assert_eq!(indices.len(), table.len(), "{table:#x?}");
}

#[test]
fn the_nv_table_is_the_one_the_state_model_writes_down() {
    // Every index the code defines is a row of 0094's table, and every row
    // an index the code defines: the record and the code are one table.
    let record = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/decisions/0094-one-state-model.md"
    ))
    .expect("the state model is read");
    let mut written = record
        .lines()
        .filter_map(|line| line.strip_prefix("| `0x"))
        .filter_map(|row| row.split_once('`'))
        .map(|(index, _)| u32::from_str_radix(index, 16))
        .collect::<Result<Vec<u32>, _>>()
        .expect("each row of the table names its index in hexadecimal");
    written.sort_unstable();
    let mut defined: Vec<u32> = nv_table().iter().map(|(index, _)| *index).collect();
    defined.sort_unstable();
    assert_eq!(written, defined);
}

#[test]
fn the_vault_s_mark_is_a_counter_as_the_minimum_version_is() {
    // Decision 0258: defined and counted once, with the minimum version's
    // attributes -- a counter nobody but its owner counts.
    assert_eq!(vault::MARK_ATTRIBUTES, floor::ATTRIBUTES);
}
