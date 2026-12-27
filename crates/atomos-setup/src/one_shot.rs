// SPDX-License-Identifier: Apache-2.0

//! atomos Setup started again until its disks are found (the setupinstall
//! review, finding 4): systemd-boot spends `LoaderEntryOneShot` as it
//! starts the entry the variable names, so a Setup that waits for a disk
//! udev has not recorded yet -- one cut off by a power cut, or
//! stopped by the wait's deadline -- would leave the next start to the
//! medium's default entry. Before the program waits, it names its own
//! entry there again ([`Armed::of`]); once every disk is found, it spends
//! the variable itself ([`Armed::spent`]), before anything is written.
//!
//! systemd-boot's variable is none the kernel knows, so efivarfs makes
//! its file immutable (`FS_IMMUTABLE_FL`, `efivar_variable_is_removable`
//! in `fs/efivarfs/vars.c`): opened again, it is refused. It is made new
//! -- where it is already there, somebody chose the next start, and it is
//! left to them -- and spent through the descriptor that made it: a write
//! of the attributes alone, which efivarfs hands the firmware as the
//! variable's deletion (`efivarfs_file_write`).

use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The attributes systemd-boot's variables carry: kept across a start,
/// and read by the boot loader and the running system
/// (`EFI_VARIABLE_NON_VOLATILE`, `_BOOTSERVICE_ACCESS`, `_RUNTIME_ACCESS`).
const ATTRIBUTES: [u8; 4] = [7, 0, 0, 0];

/// Why the next start could not be held to Setup, or let go.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The variable could not be made, or spent.
    #[error("{what} {}", path.display())]
    Written {
        /// What was done.
        what: &'static str,
        /// The variable's file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// `LoaderEntryOneShot`, made by this program and naming its own entry.
#[derive(Debug)]
pub(crate) struct Armed {
    file: std::fs::File,
    path: PathBuf,
}

impl Armed {
    /// The next start held to `entry`, the one systemd-boot started --
    /// atomos Setup's -- in the variables at `efivars`: nothing where the
    /// variable names a start already, somebody's choice, which is said.
    ///
    /// # Errors
    ///
    /// A variable that cannot be made.
    #[expect(
        clippy::disallowed_methods,
        reason = "the one-shot start variable is made new, 0644 as efivarfs gives one, and kept open to be spent"
    )]
    pub(crate) fn of(efivars: &Path, entry: &str) -> Result<Option<Self>, Error> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let path = efivars.join(atomos_init::slot::LOADER_ENTRY_ONE_SHOT);
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&path);
        let mut file = match made {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
            Err(source) => {
                return Err(Error::Written {
                    what: "making",
                    path,
                    source,
                });
            }
        };
        let mut value = ATTRIBUTES.to_vec();
        value.extend(
            format!("{entry}\0")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        written(
            &mut file,
            &value,
            ("naming atomos Setup the next start in", &path),
        )?;
        Ok(Some(Self { file, path }))
    }

    /// The variable spent, as systemd-boot spends it: deleted, through
    /// what made it.
    ///
    /// # Errors
    ///
    /// Where the firmware does not take it away: the machine would start
    /// Setup again.
    pub(crate) fn spent(mut self) -> Result<(), Error> {
        written(
            &mut self.file,
            &ATTRIBUTES,
            (
                "taking atomos Setup back as the next start from",
                &self.path,
            ),
        )
    }
}

/// `bytes` written to the variable's `file` at `path` at once -- efivarfs
/// hands the firmware what one write gives it -- `what` the writing does.
fn written(
    file: &mut std::fs::File,
    bytes: &[u8],
    (what, path): (&'static str, &Path),
) -> Result<(), Error> {
    file.write_all(bytes).map_err(|source| Error::Written {
        what,
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::Armed;

    #[test]
    fn setup_names_itself_the_next_start_and_spends_it_through_what_made_it() {
        // Requirement: the one-shot entry is spent only once the disks were
        // found (setupinstall review, finding 4). Technique: example of
        // each step on a directory standing for efivarfs, and the
        // partition -- the variable there already, a place it cannot be
        // made. Oracle: systemd-boot's encoding (four bytes of attributes,
        // UTF-16LE ended by a nought), read back by atomos-init's reader,
        // and efivarfs's deletion, a write of the attributes alone.
        let directory = tempfile::tempdir().expect("a directory");
        let efivars = directory.path();
        let path = efivars.join(atomos_init::slot::LOADER_ENTRY_ONE_SHOT);
        let armed = Armed::of(efivars, "atomos_20261223T0900Z.efi@setup")
            .expect("made")
            .expect("not there before");
        let value = std::fs::read(&path).expect("there");
        assert_eq!(value[..4], [7, 0, 0, 0]);
        assert_eq!(
            atomos_init::slot::text(&value).as_deref(),
            Some("atomos_20261223T0900Z.efi@setup")
        );
        assert_eq!(value[value.len() - 2..], [0, 0], "ended by a nought");
        // Somebody's choice of the next start, while it is there, is left.
        assert!(
            Armed::of(efivars, "atomos_20261223T0900Z.efi@setup")
                .expect("read")
                .is_none()
        );
        armed.spent().expect("spent");
        let after = std::fs::read(&path).expect("a directory keeps what a write gave it");
        assert_eq!(after[after.len() - 4..], [7, 0, 0, 0]);
        let refused = Armed::of(&efivars.join("absent"), "x").expect_err("nowhere to make it");
        assert!(
            atomos_error::said(&refused).starts_with("making "),
            "{}",
            atomos_error::said(&refused)
        );
        // A variable the firmware does not take away is said: the machine
        // would start Setup again.
        let full = Armed {
            file: std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .expect("the device that is always full"),
            path: path.clone(),
        };
        let said = atomos_error::said(&full.spent().expect_err("not taken away"));
        assert!(
            said.starts_with("taking atomos Setup back as the next start from "),
            "{said}"
        );
    }
}
