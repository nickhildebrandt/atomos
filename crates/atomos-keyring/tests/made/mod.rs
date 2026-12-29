// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests that hold a device vault share: one opened, and
//! made where its file is not there, as the start whose pool's record holds
//! it planned makes it (D-20261225-0413-3).

/// The device vault at `place` opened, and made where its file is not
/// there, as the start whose pool's record holds it planned makes it: what
/// it said beside.
pub(crate) fn opened_or_made(
    place: atomos_keyring::device_vault::Place,
    key: atomos_vault::DeviceVaultKey,
    vault: &atomos_vault::Vault,
    marks: Option<std::path::PathBuf>,
) -> Result<
    (
        atomos_keyring::device_vault::Kept,
        Vec<atomos_journal::Said>,
    ),
    atomos_keyring::device_vault::Failure,
> {
    let mut kept = atomos_keyring::device_vault::Kept::open(place, key, vault, marks)?;
    let said = kept.make()?;
    Ok((kept, said))
}
