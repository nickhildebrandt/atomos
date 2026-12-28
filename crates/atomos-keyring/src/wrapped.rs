// SPDX-License-Identifier: Apache-2.0

//! The device's own unlock key where a passphrase opens the vault -- typed,
//! or handed over by the hypervisor (D-20261224-0120; decision 0258 as
//! amended by devicekeypassphrase): wrapped under the image's unlock key by
//! the installation, beside the vault's master key wrapped under the
//! device's key, at the seal's place on every ESP of the boot set
//! (`atomos_tpm::device::WRAPPED`, `atomos_tpm::device::MASTER`).
//!
//! What a start reads here are the two wraps of each place, for their shape
//! alone: the passphrase's one derivation gives the image's key, which
//! opens a key wrap and nothing else, and the device's key it holds opens
//! the master wrap beside it ([`atomos_vault::Vault::open_on_device_by_passphrase`]).
//! A place whose wraps are not both there and whole is said and passed
//! over, as the TPM's way passes over a place without a seal.

use std::path::PathBuf;

use atomos_vault::{KeyWrap, MasterWrap, UnlockKey};

use crate::sealed::{self, Unwrapped};

/// What the boot set keeps of the device's key on a passphrase's way: the
/// two wraps of each place that keeps both whole, in the boot set's order,
/// and each place that does not, with why.
#[derive(Debug, Default)]
pub struct Kept {
    /// Each place's key wrap and master wrap, both read.
    pub wraps: Vec<(KeyWrap, MasterWrap)>,
    /// The place each of [`Kept::wraps`] was read at, in the same order.
    pub places: Vec<PathBuf>,
    /// The places that keep no two wraps which read, each with why: what a
    /// start says at the warning level.
    pub lacking: Vec<(PathBuf, Unwrapped)>,
}

impl Kept {
    /// The master wrap of the first place that opens with `device` -- the
    /// device's key the early unit handed on -- and that place: none where
    /// no place's opens with it.
    #[must_use]
    pub fn master_for(&self, device: &UnlockKey) -> Option<(&MasterWrap, &PathBuf)> {
        self.wraps
            .iter()
            .zip(&self.places)
            .find(|((_, master), _)| master.opens_with(device).is_ok())
            .map(|((_, master), place)| (master, place))
    }
}

/// The key wrap and the master wrap beside each of `seals` -- the seal's
/// place on each ESP of the boot set -- read no further than each is long.
#[must_use]
pub fn kept(seals: &[PathBuf]) -> Kept {
    let mut kept = Kept::default();
    for seal in seals {
        let (master, _) = atomos_tpm::device::beside(seal);
        let key = atomos_tpm::device::wrapped_beside(seal);
        let read = sealed::text(&key, KeyWrap::LARGEST)
            .and_then(|text| KeyWrap::read(&text).map_err(Unwrapped::Damaged))
            .and_then(|key| {
                sealed::text(&master, MasterWrap::LARGEST)
                    .and_then(|text| MasterWrap::read(&text).map_err(Unwrapped::Damaged))
                    .map(|master| (key, master))
            });
        match read {
            Ok(wraps) => {
                kept.wraps.push(wraps);
                kept.places.push(seal.clone());
            }
            Err(why) => kept.lacking.push((seal.clone(), why)),
        }
    }
    kept
}

/// What the running machine keeps, at the places it has
/// ([`sealed::Places::running`]).
#[must_use]
pub fn on_this_machine() -> Kept {
    kept(&sealed::Places::running().seals)
}

#[cfg(test)]
mod tests {
    use atomos_secret::SecretBox;

    use super::{Unwrapped, kept};

    /// Verifies: REQ-VAULT-346. Technique: specification. Oracle: the
    /// configuration's place of the key wrap, which the test's stand-in for
    /// atomos Setup holds its first start to: the running machine's key
    /// wrap is read there.
    #[test]
    fn the_running_machine_reads_its_key_wrap_where_the_configuration_puts_it() {
        let seals = super::sealed::Places::running().seals;
        assert_eq!(
            seals
                .iter()
                .map(|seal| atomos_tpm::device::wrapped_beside(seal))
                .collect::<Vec<_>>(),
            vec![std::path::PathBuf::from(
                atomos_config::schema::vault::WRAPPED
            )]
        );
        // Read there: where tests run, no ESP is, and the one place keeps
        // nothing and is said with why.
        let here = super::on_this_machine();
        assert!(here.wraps.is_empty() && here.places.is_empty());
        assert_eq!(
            here.lacking
                .iter()
                .map(|(place, _)| place)
                .collect::<Vec<_>>(),
            seals.iter().collect::<Vec<_>>()
        );
    }

    /// Verifies: REQ-VAULT-346. Technique: partition. Oracle:
    /// specification. Each place is read whole or said with why: no key
    /// wrap, a key wrap that is none, no master wrap, and both whole; the
    /// master wrap a handed device key opens is found at its place.
    #[test]
    fn each_place_keeps_its_two_wraps_or_is_said_with_why() {
        let directory = tempfile::tempdir().expect("a directory");
        let place = |name: &str| {
            let at = directory.path().join(name);
            std::fs::create_dir(&at).expect("made");
            at.join("vault.tpm")
        };
        let (none, unwrapped, alone, whole) = (
            place("none"),
            place("unwrapped"),
            place("alone"),
            place("whole"),
        );
        let image = atomos_vault::Vault::create(
            &SecretBox::new(Box::from("the image's")),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("a vault");
        let device = || atomos_vault::UnlockKey::unsealed(&[3; 32]).expect("32 bytes");
        let key = image.key_wrapped_for(&device()).expect("wrapped").written();
        let master = image.wrapped_for(&device()).expect("wrapped").written();
        let put = |seal: &std::path::Path, key: Option<&str>, master: Option<&str>| {
            if let Some(key) = key {
                std::fs::write(atomos_tpm::device::wrapped_beside(seal), key).expect("written");
            }
            if let Some(master) = master {
                std::fs::write(atomos_tpm::device::beside(seal).0, master).expect("written");
            }
        };
        put(&unwrapped, Some("no key wrap\n"), Some(&master));
        put(&alone, Some(&key), None);
        put(&whole, Some(&key), Some(&master));
        let found = kept(&[
            none.clone(),
            unwrapped.clone(),
            alone.clone(),
            whole.clone(),
        ]);
        assert_eq!(found.places, vec![whole.clone()]);
        assert_eq!(found.wraps.len(), 1);
        let lacking: Vec<_> = found
            .lacking
            .iter()
            .map(|(place, _)| place.clone())
            .collect();
        assert_eq!(lacking, vec![none, unwrapped, alone]);
        assert!(matches!(found.lacking[0].1, Unwrapped::Unread(_)));
        assert!(matches!(found.lacking[1].1, Unwrapped::Damaged(_)));
        assert!(matches!(found.lacking[2].1, Unwrapped::Unread(_)));
        let (_, at) = found.master_for(&device()).expect("found");
        assert_eq!(at, &whole);
        let another = atomos_vault::UnlockKey::unsealed(&[4; 32]).expect("32 bytes");
        assert!(found.master_for(&another).is_none());
    }
}
