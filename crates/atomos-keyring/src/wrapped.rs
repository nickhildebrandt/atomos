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
//!
//! A passphrase is derived here alone, in the keyring's one queue
//! ([`Kept::opened_by`]): one derivation after another, never two at once.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use atomos_secret::SecretBox;
use atomos_vault::{KeyWrap, MasterWrap, UnlockKey, Vault};

use crate::sealed::{self, Unwrapped};

/// The keyring's queue of derivations: a passphrase's turn to be derived,
/// held for the whole of the derivation, one at a time in the process.
///
/// What a derivation takes is the vault's cost -- the memory, and a thread
/// for each lane, its header asks for, which a vault keeps from when it was
/// made, up to `Cost::CEILING` (4 GiB, 64 lanes) -- and the keyring's unit
/// is bounded by that ceiling's lanes and never throttled, as everything
/// that needs a secret waits for it (the coordinator's ruling of 2026-12-31
/// on unitbounds' decision 2). Two derivations at once would take twice
/// that: twice the memory nothing throttles, on a machine whose
/// requirements count one, and twice the threads its tasks are bounded by,
/// where a derivation one of whose threads cannot start fails, the vault
/// shut. So each waits its turn.
static DERIVING: Mutex<()> = Mutex::new(());

/// `derive` run in its turn in the keyring's queue ([`DERIVING`]): after
/// every derivation asked before it has ended, and before any asked after
/// it starts. A derivation that panicked leaves the queue as it was: the
/// turn holds nothing.
fn in_turn<T>(derive: impl FnOnce() -> T) -> T {
    let _turn = DERIVING.lock().unwrap_or_else(PoisonError::into_inner);
    derive()
}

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

    /// The vault `written`, opened on this device with the device's own key
    /// that `passphrase` reaches in these wraps
    /// ([`Vault::open_on_device_by_passphrase`]): its one derivation made in
    /// its turn in the keyring's one queue, one after another, never beside
    /// another: two at once would take twice the cost the vault asks, which
    /// the keyring's unit neither throttles nor has the tasks for. The
    /// vault, and which of the wraps opened it.
    ///
    /// # Errors
    ///
    /// As [`Vault::open_on_device_by_passphrase`].
    pub fn opened_by(
        &self,
        written: &str,
        passphrase: &SecretBox<str>,
    ) -> Result<(Vault, usize), atomos_vault::Error> {
        in_turn(|| Vault::open_on_device_by_passphrase(written, passphrase, &self.wraps))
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
    use std::path::PathBuf;
    use std::sync::PoisonError;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Instant;

    use atomos_cryptography::password::Cost;
    use atomos_secret::SecretBox;
    use atomos_testkit::timeout::Timeout;
    use atomos_vault::{UnlockKey, Vault};

    use super::{DERIVING, Kept, Unwrapped, kept};

    /// Verifies: REQ-VAULT-346. Technique: scenario. Oracle: observation.
    ///
    /// A derivation asked through the keyring's own way ([`Kept::opened_by`])
    /// while another holds the keyring's queue ([`DERIVING`]) waits for its
    /// turn: it is not made while the queue is held -- for ten times as
    /// long as the same derivation took alone, it has not returned -- and
    /// once the queue is let go it is made, and opens the
    /// vault on the device with the key it reached. Derived for real, at the
    /// floor's cost, through the wraps the keyring reads.
    ///
    /// A way that took no turn would return while the queue is held,
    /// whatever its speed: the wait is measured against its own.
    #[test]
    fn a_derivation_asked_while_another_is_made_waits_for_its_turn() {
        let passphrase = || SecretBox::new(Box::from("the image's"));
        let image = Vault::create(&passphrase(), Cost::FLOOR).expect("a vault");
        let written = image.written().expect("written");
        let device = || UnlockKey::unsealed(&[3; 32]).expect("32 bytes");
        let kept = Kept {
            wraps: vec![(
                image.key_wrapped_for(&device()).expect("wrapped"),
                image.wrapped_for(&device()).expect("wrapped"),
            )],
            places: vec![PathBuf::from("/esp/vault.tpm")],
            lacking: Vec::new(),
        };
        let started = Instant::now();
        let (_, at) = kept
            .opened_by(&written, &passphrase())
            .expect("the keyring's way opens it");
        assert_eq!(at, 0);
        let alone = started.elapsed();
        let (told, heard) = mpsc::channel();
        let (kept, written, passphrase) = (&kept, &written, &passphrase);
        std::thread::scope(|scope| {
            let turn = DERIVING.lock().unwrap_or_else(PoisonError::into_inner);
            scope.spawn(move || {
                let opened = kept.opened_by(written, &passphrase());
                let _ = told.send(opened.ok().map(|(_, at)| at));
            });
            assert_eq!(
                heard.recv_timeout(alone * 10),
                Err(RecvTimeoutError::Timeout),
                "a derivation was made while another held the queue"
            );
            drop(turn);
            assert_eq!(
                heard.recv_timeout(Timeout::Answer.duration()),
                Ok(Some(0)),
                "the derivation was not made, or did not open the vault, once its turn came"
            );
        });
    }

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
