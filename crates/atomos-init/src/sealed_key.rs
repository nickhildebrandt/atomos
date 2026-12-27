// SPDX-License-Identifier: Apache-2.0

//! What PID 1 does with the secrets a machine keeps sealed to its TPM on the
//! ESP -- the SSH host key a machine whose vault keeps none (decision 0065),
//! and the vault's passphrase where the TPM opens the vault (decision 0258)
//! -- before anything opens them: each held to how atomos seals it
//! ([`atomos_init_interface::sealed_key::check`]), handed on to be opened
//! where it is sealed so, and why not left for the claim where it is not;
//! and the full seal spread over the boot set's other ESPs ([`spread`]).
//!
//! The credential's form, and why PID 1 reads its headers at all, are the
//! interface's ([`atomos_init_interface::sealed_key`]), which the TPM's
//! sealer and the claims share with PID 1.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_init_interface::policy;
use atomos_init_interface::sealed_key::{Form, Kept, LARGEST, Refusal, check};

/// What came of the sealed secret on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handed {
    /// The ESP keeps none -- a first boot, or a machine that seals none --
    /// and [`Kept::none`] says so.
    Nothing,
    /// It is sealed as atomos seals it, in the form named, and handed on to
    /// be opened -- a staged one said so at [`Kept::staged`].
    Handed(Form),
    /// It is not, and why is left for the claim.
    Refused(Refusal),
}

/// Why what came of the sealed secret could not be left in the new root.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be written.
    #[error("writing {}: {why}", path.display())]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// The secret `kept` seals on the ESP mounted at `esp`, held to the image's
/// PCR public key that [`crate::policy::hand`] handed into `root`: copied
/// to [`Kept::handed`] where it is sealed as atomos seals it -- and, where
/// staged, said so at [`Kept::staged`] -- why it is not written to
/// [`Kept::refused`] where it is not, and [`Kept::none`] written where the
/// ESP keeps none.
///
/// # Errors
///
/// [`Error::Unwritten`] where the copy, the mark or the refusal cannot be
/// written; nothing half written is left.
pub fn hand(esp: &Path, root: &Path, kept: &Kept) -> Result<Handed, Error> {
    let verdict = match read(&esp.join(kept.sealed)) {
        Ok(None) => Ok(None),
        Ok(Some(file)) => {
            let path = root.join(policy::TO).join(policy::KEY);
            match std::fs::read(&path) {
                Ok(key) => check(&file, &key, kept).map(|form| Some((file, form))),
                Err(why) if why.kind() == std::io::ErrorKind::NotFound => Err(Refusal::NoPolicy),
                Err(why) => Err(Refusal::PolicyUnread {
                    why: atomos_error::said(&why),
                }),
            }
        }
        Err(refusal) => Err(refusal),
    };
    match verdict {
        Ok(None) => {
            let said = format!("the ESP keeps no sealed {}\n", kept.what);
            left(&root.join(kept.none), said.as_bytes(), 0o444)?;
            Ok(Handed::Nothing)
        }
        Ok(Some((file, form))) => {
            let handed = root.join(kept.handed);
            left(&handed, &file, 0o400)?;
            if let (Form::Staged, Some(staged)) = (form, kept.staged) {
                let said = format!(
                    "the {} handed on is the one staged, which this start seals again in full\n",
                    kept.what
                );
                if let Err(error) = left(&root.join(staged), said.as_bytes(), 0o444) {
                    // A staged copy not said as one would be taken for the
                    // full seal, and never sealed again.
                    let _ = std::fs::remove_file(&handed);
                    return Err(error);
                }
            }
            Ok(Handed::Handed(form))
        }
        Err(refusal) => {
            let said = format!("{}\n", atomos_error::said(&refusal));
            left(&root.join(kept.refused), said.as_bytes(), 0o444)?;
            Ok(Handed::Refused(refusal))
        }
    }
}

/// What [`spread`] found on another ESP, and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spread {
    /// The ESP is another machine's, or no machine's: it keeps no ID, or
    /// another than this machine's. Nothing is written there.
    Another,
    /// It keeps the seal the machine started with already.
    Alike,
    /// It kept another -- the one atomos Setup staged, or none -- and keeps
    /// the machine's now.
    Replaced,
}

/// `kept`'s seal on `volume`, another ESP than the one the machine started
/// from, made `full`, the seal sealed in full that ESP keeps -- where
/// `volume` is of this machine's boot set, its ID `id` as the machine's:
/// atomos Setup stages the seal on every ESP of the boot set, and the
/// machine seals it again in full on the one it started from alone
/// (decision 0258). Put in place in one write of its directory entry, as
/// [`crate::esp::shared::Shared::put`] puts a file: what was there before
/// is read whole until then.
///
/// PID 1 reads here a volume that may be no one's it knows -- a removable
/// disk attached at boot among them -- so neither file is read past its
/// bound, whatever its directory entry says: an ID larger than
/// [`crate::esp::ID_LONGEST`] is none, and the volume another's; a seal
/// larger than [`LARGEST`] is no sealed key, and is replaced.
///
/// # Errors
///
/// What the volume said: a damaged chain, no room, or the disk.
pub fn spread(
    volume: &mut crate::esp::shared::Shared<'_>,
    kept: &Kept,
    (id, full): (&str, &[u8]),
) -> Result<Spread, crate::esp::shared::Error> {
    use crate::esp::shared::Error;
    let ours = match volume.file(crate::esp::ID_FILE, crate::esp::ID_LONGEST) {
        Ok(content) => content
            .and_then(|content| crate::esp::machine_id(&content))
            .is_some_and(|found| found == id),
        Err(Error::Larger { .. }) => false,
        Err(other) => return Err(other),
    };
    if !ours {
        return Ok(Spread::Another);
    }
    let alike = match volume.file(kept.sealed, LARGEST) {
        Ok(content) => content.as_deref() == Some(full),
        Err(Error::Larger { .. }) => false,
        Err(other) => return Err(other),
    };
    if alike {
        return Ok(Spread::Alike);
    }
    volume.put(kept.sealed, full)?;
    Ok(Spread::Replaced)
}

/// [`spread`] onto the ESP at `partition`, opened as a whole, and synced
/// where something was written.
///
/// # Errors
///
/// As [`spread`]; and an ESP that could not be opened or synced.
pub fn spread_onto(
    partition: &Path,
    kept: &Kept,
    sealed: (&str, &[u8]),
) -> Result<Spread, crate::esp::shared::Error> {
    use std::io::Seek as _;

    use crate::esp::shared::{Error, Shared};

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(partition)
        .map_err(Error::Io)?;
    let bytes = file.seek(std::io::SeekFrom::End(0)).map_err(Error::Io)?;
    let spread = spread(&mut Shared::open(&file, 0, bytes)?, kept, sealed)?;
    if spread == Spread::Replaced {
        file.sync_all().map_err(Error::Io)?;
    }
    Ok(spread)
}

/// `contents` written to `path` at `mode`, its directory made: nothing half
/// written left to be taken for the whole.
fn left(path: &Path, contents: &[u8], mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = path.parent().unwrap_or(path);
    if let Err(why) = std::fs::create_dir_all(directory)
        .and_then(|()| std::fs::write(path, contents))
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)))
    {
        let _ = std::fs::remove_file(path);
        return Err(Error::Unwritten {
            path: path.to_path_buf(),
            why,
        });
    }
    Ok(())
}

/// The file at `path`, [`LARGEST`] at most: nothing where there is none.
fn read(path: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(why) => {
            return Err(Refusal::Unread {
                why: atomos_error::said(&why),
            });
        }
    };
    let mut contents = Vec::new();
    file.take(u64::from(LARGEST) + 1)
        .read_to_end(&mut contents)
        .map_err(|why| Refusal::Unread {
            why: atomos_error::said(&why),
        })?;
    if contents.len() > LARGEST as usize {
        return Err(Refusal::Large);
    }
    Ok(Some(contents))
}
