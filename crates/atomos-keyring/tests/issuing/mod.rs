// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests that issue a router pair's certificates share:
//! the two halves the keyring runs, issued as it starts and kept as the
//! device vault is placed (the coordinator's K3 of 2026-12-30).

/// What the keyring issues at a start whose device vault `kept` is open
/// from the start: issued as it starts, then kept in the device vault or
/// given from it as it is placed -- the two halves the keyring runs
/// (`issue::issued_at_start`, `issue::kept_as_placed`), what each says in
/// turn.
pub(crate) fn issued_or_kept(
    table: &atomos_keyring::credentials::Table,
    vault: &atomos_vault::Vault,
    kept: &mut atomos_keyring::device_vault::Kept,
    now: std::time::SystemTime,
    periods: atomos_keyring::periods::Periods,
) -> (atomos_keyring::issue::Issued, Vec<atomos_journal::Said>) {
    let (mut issued, mut said, unissued) =
        atomos_keyring::issue::issued_at_start(table, vault, now, periods);
    said.extend(atomos_keyring::issue::kept_as_placed(
        table,
        &mut issued,
        &unissued,
        kept,
    ));
    (issued, said)
}
