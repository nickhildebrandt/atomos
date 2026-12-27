// SPDX-License-Identifier: Apache-2.0

//! What PID 1 does with the secret a machine keeps sealed to its TPM on the
//! ESP as a systemd credential -- the SSH host key a machine whose vault
//! keeps none (decision 0065) -- before anything opens it: held to how
//! atomos seals it ([`atomos_init_interface::sealed_key::check`]), handed
//! on to be opened where it is sealed so, and why not left for the claim
//! where it is not. The vault's seal is no credential and PID 1 reads none
//! of it: the keyring holds it to the moment and opens it itself (decision
//! 0258 as amended 2026-12-23).
//!
//! The credential's form, and why PID 1 reads its headers at all, are the
//! interface's ([`atomos_init_interface::sealed_key`]), which the TPM's
//! sealer and the claims share with PID 1.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_init_interface::policy;
use atomos_init_interface::sealed_key::{Kept, LARGEST, Refusal, check};

/// What came of the sealed secret on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handed {
    /// The ESP keeps none -- a first boot, or a machine that seals none --
    /// and [`Kept::none`] says so.
    Nothing,
    /// It is sealed as atomos seals it, and handed on to be opened.
    Handed,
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
/// to [`Kept::handed`] where it is sealed as atomos seals it, why it is not
/// written to [`Kept::refused`] where it is not, and [`Kept::none`] written
/// where the ESP keeps none.
///
/// # Errors
///
/// [`Error::Unwritten`] where the copy or the refusal cannot be written;
/// nothing half written is left.
pub fn hand(esp: &Path, root: &Path, kept: &Kept) -> Result<Handed, Error> {
    let verdict = match read(&esp.join(kept.sealed)) {
        Ok(None) => Ok(None),
        Ok(Some(file)) => {
            let path = root.join(policy::TO).join(policy::KEY);
            match std::fs::read(&path) {
                Ok(key) => check(&file, &key).map(|()| Some(file)),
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
        Ok(Some(file)) => {
            left(&root.join(kept.handed), &file, 0o400)?;
            Ok(Handed::Handed)
        }
        Err(refusal) => {
            let said = format!("{}\n", atomos_error::said(&refusal));
            left(&root.join(kept.refused), said.as_bytes(), 0o444)?;
            Ok(Handed::Refused(refusal))
        }
    }
}

/// `contents` written to `path` at `mode`, its directory made: nothing half
/// written left to be taken for the whole.
#[expect(
    clippy::disallowed_methods,
    reason = "what the sealed key's start leaves is read-only, 0444 or 0400: data, never started"
)]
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
