// SPDX-License-Identifier: Apache-2.0

//! What the tests of the device vault's keeps share: the one oracle of
//! what it holds.

use std::collections::BTreeMap;

use atomos_keyring::device_vault::Kept;

/// Whether `kept` holds exactly `model`: as many entries, each with the
/// secret the model has for its name.
pub(crate) fn holds_exactly<N: AsRef<str>, S: AsRef<[u8]>>(
    kept: &Kept,
    model: &BTreeMap<N, S>,
) -> bool {
    kept.len() == model.len()
        && model.iter().all(|(name, secret)| {
            kept.get(name.as_ref())
                .is_ok_and(|held| held.expose_secret().as_slice() == secret.as_ref())
        })
}
