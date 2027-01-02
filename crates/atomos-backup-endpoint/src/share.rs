// SPDX-License-Identifier: Apache-2.0

//! Each admitted machine's own share of the endpoint's connections
//! (attack-r57-2): [`SHARE`] at once, held by a lock on one of its own
//! files below [`HELD`] for as long as its connection is served. A machine
//! taken over holds its own share full at most, and never another's: a
//! hub's restore slots for each machine it pulls stand whatever two others
//! ask meanwhile, whoever the address is, once the handshake named the
//! machine. The socket that is to hand the endpoint its connections comes
//! with the machines' pull and fetch (M10.46): its bounds are theirs to
//! set beside this one.

use std::path::{Path, PathBuf};

use atomos_backup_endpoint_interface::{HELD, SHARE};
use atomos_syscall_process::locked::{Locked, Untaken, opened};

use crate::Failed;

/// One of a machine's places in its share, held until it is dropped.
#[derive(Debug)]
pub struct Place {
    /// The lock that holds it.
    _held: Locked,
}

/// The files of `machine`'s share below `root`'s [`HELD`].
fn places(root: &Path, machine: &str) -> impl Iterator<Item = PathBuf> {
    let held = root.join(HELD.trim_start_matches('/'));
    let machine = machine.to_owned();
    (0..SHARE).map(move |place| held.join(format!("{machine}.{place}")))
}

/// A place of `machine`'s share, below `root`: the first free one, held
/// until it is dropped; `None` where each is held.
///
/// # Errors
///
/// [`Failed`] where a file of the share cannot be opened or locked: the
/// directory systemd makes for the endpoint is not there, or not its own.
pub fn taken(root: &Path, machine: &str) -> Result<Option<Place>, Failed> {
    for at in places(root, machine) {
        // Held by another instance: the next place. Refused by the kernel:
        // said as the file that could not be opened is.
        let tried = opened(&at, true).and_then(|file| match Locked::try_exclusive(file) {
            Err(Untaken::Held(_)) => Ok(None),
            tried => tried.map(Some).map_err(std::io::Error::from),
        });
        let held = tried.map_err(|error| {
            Failed::new(format!(
                "{machine}'s share of the connections, {}: {}",
                at.display(),
                atomos_error::said(&error)
            ))
        })?;
        if let Some(held) = held {
            return Ok(Some(Place { _held: held }));
        }
    }
    Ok(None)
}
