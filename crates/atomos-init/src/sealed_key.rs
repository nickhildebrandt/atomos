// SPDX-License-Identifier: Apache-2.0

//! What PID 1 does with the secret a machine keeps sealed to its TPM on the
//! ESP -- the SSH host key a machine whose vault keeps none (decision 0065)
//! -- before anything opens it: held to how atomos seals it
//! ([`atomos_init_interface::sealed_key::check`]), handed on to be opened
//! where it is sealed so, and why not left for the claim where it is not;
//! where the ESP keeps none, whether a key is to be made at this start (the
//! installation's mark), and the mark taken away once a key is put.
//!
//! The credential's form, and why PID 1 reads its headers at all, are the
//! interface's ([`atomos_init_interface::sealed_key`]), which the TPM's
//! sealer, the modules and the claims share with PID 1.

use std::path::{Path, PathBuf};

use atomos_init_interface::policy;
use atomos_init_interface::sealed_key::{Kept, LARGEST, Refusal, check};
use atomos_syscall_process::bounded;
use atomos_syscall_process::kept::Directory;

/// What came of the sealed secret on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handed {
    /// The ESP keeps none, and the installation's mark says one is to be
    /// made -- the installation's first start -- and [`Kept::to_make`] says
    /// so.
    ToMake,
    /// The ESP keeps none, and no mark: nothing is left, and no key is made.
    Missing,
    /// It is sealed as atomos seals it, and handed on to be opened.
    Handed,
    /// It is not, and why is left for the claim.
    Refused(Refusal),
}

atomos_error::error! {
    /// Why what came of the sealed secret could not be left in the new root.
    #[derive(Debug)]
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
}

/// The secret `kept` seals on the ESP mounted at `esp`, held to the image's
/// PCR public key that [`crate::policy::hand`] handed into `root`: copied
/// to [`Kept::handed`] where it is sealed as atomos seals it, why it is not
/// written to [`Kept::refused`] where it is not, and, where the ESP keeps
/// none, [`Kept::to_make`] written where the installation's mark is there
/// and nothing where it is not -- or where whether it is cannot be told.
///
/// # Errors
///
/// [`Error::Unwritten`] where the copy or the refusal cannot be written;
/// nothing half written is left.
pub fn hand(esp: &Path, root: &Path, kept: &Kept) -> Result<Handed, Error> {
    let verdict = match read(&esp.join(kept.sealed)) {
        Ok(None) => Ok(None),
        Ok(Some(file)) => {
            held_to_the_policy(
                &file,
                &root.join(policy::TO).join(atomos_image_names::policy::KEY),
            )
        }
        .map(|()| Some(file)),
        Err(refusal) => Err(refusal),
    };
    match verdict {
        Ok(None) if std::fs::symlink_metadata(esp.join(kept.mark)).is_ok() => {
            let said = format!(
                "the ESP keeps no sealed {}, and the installation's mark says one is to be made\n",
                kept.what
            );
            left(&root.join(kept.to_make), said.as_bytes(), 0o444)?;
            Ok(Handed::ToMake)
        }
        Ok(None) => Ok(Handed::Missing),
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

/// Whether `file`, a credential as `systemd-creds` writes it, is sealed as
/// atomos seals it ([`check`]) to the image's PCR public key at
/// `policy_key`, as `atomos-init` hands that on: what PID 1 holds a key on
/// the ESP to before it hands it on, and what the sealing holds a key it
/// sealed to before it puts it on the ESP ([`crate::sealing`]) -- so that
/// no key is kept there that a later start would refuse.
///
/// # Errors
///
/// [`Refusal::NoPolicy`] where no key is at `policy_key`,
/// [`Refusal::PolicyUnread`] where it cannot be read, and those of
/// [`check`].
pub fn held_to_the_policy(file: &[u8], policy_key: &Path) -> Result<(), Refusal> {
    match std::fs::read(policy_key) {
        Ok(key) => check(file, &key),
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => Err(Refusal::NoPolicy),
        Err(why) => Err(Refusal::PolicyUnread {
            why: atomos_error::said(&why),
        }),
    }
}

/// The installation's mark at `mark` taken away through its directory's
/// kept place's handle, which syncs the directory by the one directory
/// sync (CONTRIBUTING.md §5d rule 52) so that the removal is on the disk:
/// whether there was one -- none where neither it nor its directory is
/// there.
///
/// # Errors
///
/// What the kernel said where it could not be taken away, or the
/// directory not synced.
pub fn unmarked(mark: &Path) -> Result<bool, std::io::Error> {
    let not_there = |why: &std::io::Error| why.kind() == std::io::ErrorKind::NotFound;
    let directory = match Directory::handed(mark.parent().unwrap_or(Path::new("/"))) {
        Ok(directory) => directory,
        Err(why) if not_there(&why) => return Ok(false),
        Err(why) => return Err(why),
    };
    match directory.removed(mark.file_name().unwrap_or_default()) {
        Ok(()) => Ok(true),
        Err(why) if not_there(&why) => Ok(false),
        Err(why) => Err(why),
    }
}

/// The installation's mark of `kept` on the ESP mounted at `esp` taken
/// away, where PID 1 handed on the sealed key that lies there: a sealing cut
/// after it put the key and before it took the mark away finished, or a key
/// put beside a new installation's mark, so that no later loss of the key
/// reads as the installation's first start. Never beside a key refused: a
/// key is served only once its sealing took the mark away, so one refused
/// beside it was never served. Whether there was one.
///
/// # Errors
///
/// Those of [`unmarked`].
pub fn settled(esp: &Path, kept: &Kept) -> Result<bool, std::io::Error> {
    unmarked(&esp.join(kept.mark))
}

/// `contents` written to `path` at `mode`, its directory made: nothing half
/// written left to be taken for the whole.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the file written just here, given its mode before it is taken whole"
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

/// The file at `path`, [`LARGEST`] at most, read through the one bounded
/// read (`atomos_syscall_process::bounded`): nothing where there is none.
///
/// # Errors
///
/// [`Refusal::Unread`] where it cannot be read, [`Refusal::Large`] where
/// it is larger than any credential atomos seals.
pub fn read(path: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(why) => {
            return Err(Refusal::Unread {
                why: atomos_error::said(&why),
            });
        }
    };
    bounded::read(file, u64::from(LARGEST))
        .map(Some)
        .map_err(|error| match error {
            bounded::Error::Unread { source, .. } => Refusal::Unread {
                why: atomos_error::said(&source),
            },
            bounded::Error::Longer { .. } => Refusal::Large,
        })
}
