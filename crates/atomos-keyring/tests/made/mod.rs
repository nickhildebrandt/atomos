// SPDX-License-Identifier: Apache-2.0

//! What the keyring's tests that hold a device vault share: one opened, and
//! made where its file is not there, as the start whose pool's record holds
//! it planned makes it (D-20261225-0413-3); and its anchor in a TPM of the
//! test's own, a file beside the device vault's, so that a copy of the
//! vault's file put back leaves the anchor where it was, as a machine's TPM
//! does.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::path::{Path, PathBuf};

use atomos_keyring::device_vault::{Failure, Kept, Place};
use atomos_ledger::anchor::{Asked, Reading};
use atomos_tpm::anchor::{Anchor, Holder, Unanchored};

/// The count a counter of the test's own is begun at: above every count
/// the test's other anchors read, as a TPM begins a counter above every
/// count it ever had.
pub(crate) const BEGUN_AT: u64 = 1000;

/// A device vault's anchor, held in a file of its own: `counted <n>` or
/// `begun <n>`, none where it was never begun -- what a TPM's counter and
/// the record of its begin beside it say together. A file that cannot be
/// read or written is a TPM that does not answer.
#[derive(Debug)]
pub(crate) struct Beside {
    /// The file.
    pub(crate) at: PathBuf,
}

impl Holder for Beside {
    fn read(&mut self) -> Result<Reading, atomos_tpm::Error> {
        let unanswered = || atomos_tpm::Error::Missing(Anchor::DEVICE_VAULT.counter.index());
        let text = match std::fs::read_to_string(&self.at) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Reading::Undefined);
            }
            Err(_) => return Err(unanswered()),
        };
        match text.split_once(' ') {
            Some(("counted", count)) => count.parse().map(Reading::Counted),
            Some(("begun", count)) => count.parse().map(Reading::Begun),
            _ => return Err(unanswered()),
        }
        .map_err(|_| unanswered())
    }

    fn asked(&mut self, asked: Asked) -> Result<(), Unanchored> {
        let written = match asked {
            Asked::Nothing => return Ok(()),
            Asked::Begin => format!("begun {BEGUN_AT}"),
            Asked::Raise(count) => format!("counted {count}"),
        };
        std::fs::write(&self.at, written).map_err(|_| Unanchored::Unbegun(Anchor::DEVICE_VAULT))
    }
}

/// The anchor of the device vault at `place`: a file beside its file, or,
/// in memory, one at a path no test makes -- never asked, as nothing
/// anchors a device vault in memory.
pub(crate) fn anchor_beside(place: &Place) -> Box<dyn Holder> {
    Box::new(Beside {
        at: match place {
            Place::File(path) => anchor_at(path),
            Place::Memory => PathBuf::from("/nonexistent/atomos-keyring/anchor"),
        },
    })
}

/// Where the anchor of the device vault at `path` is kept.
pub(crate) fn anchor_at(path: &Path) -> PathBuf {
    path.with_extension("anchor")
}

/// The device vault at `place`, opened with `key` and held to its anchor
/// beside it ([`anchor_beside`]).
pub(crate) fn kept_open(
    place: Place,
    key: atomos_vault::DeviceVaultKey,
    vault: &atomos_vault::Vault,
    marks: Option<PathBuf>,
) -> Result<Kept, Failure> {
    let anchor = anchor_beside(&place);
    Kept::open(place, key, vault, marks, anchor)
}

/// The device vault at `place`, opened with `key` and held to its anchor
/// in the file `anchor`, apart from its directory as a machine's TPM is: a
/// fault a test lays on that directory never reaches it.
pub(crate) fn kept_apart(
    place: Place,
    key: atomos_vault::DeviceVaultKey,
    vault: &atomos_vault::Vault,
    anchor: &Path,
) -> Result<Kept, Failure> {
    let anchor = Box::new(Beside {
        at: anchor.to_owned(),
    });
    Kept::open(place, key, vault, None, anchor)
}

/// The device vault at `place` opened, and made where its file is not
/// there, as the start whose pool's record holds it planned makes it: what
/// it said beside.
pub(crate) fn opened_or_made(
    place: Place,
    key: atomos_vault::DeviceVaultKey,
    vault: &atomos_vault::Vault,
    marks: Option<PathBuf>,
) -> Result<(Kept, Vec<atomos_journal::Said>), Failure> {
    let mut kept = kept_open(place, key, vault, marks)?;
    let said = kept.make()?;
    Ok((kept, said))
}
