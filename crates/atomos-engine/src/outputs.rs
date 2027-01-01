// SPDX-License-Identifier: Apache-2.0

//! The file a build writes itself (Q-085, decision 0141): the UKI, of every
//! target alike -- the system for its slot beside it, which the caller
//! writes ([`atomos_image::disk::OwnedSystem`]). No build writes a disk:
//! every delivery is the installer's, laid out for where it goes -- a
//! virtual machine's disk too, as the one raw image every hypervisor
//! imports, in the sectors it presents, its pools' members marked by GUIDs
//! the installer draws as it writes it (Q-543, [`atomos_installer::layout`]).

use std::io::Write as _;

use crate::manifest;
use crate::progress::{self, Progress};

/// Where a build writes its UKI.
pub trait Outputs {
    /// An empty file for the UKI.
    ///
    /// # Errors
    ///
    /// Why there is none.
    fn open(&mut self) -> Result<Box<dyn std::io::Write + Send>, std::io::Error>;
}

atomos_error::error! {
    /// Why an output could not be written.
    #[derive(Debug)]
    pub enum Error {
        /// No file to write the UKI to.
        #[error("opening the file for the unified kernel image")]
        Open(#[source] std::io::Error),

        /// The UKI could not be written.
        #[error("writing the unified kernel image")]
        Write(#[source] std::io::Error),
    }
}

/// Write the UKI `uki` into `outputs`, hashed as it is written: the one
/// stage of `progress` [`crate::progress`] counts it as. The file as the
/// record names it.
///
/// # Errors
///
/// [`Error`]: a file that cannot be opened or written.
pub fn write(
    uki: &[u8],
    outputs: &mut dyn Outputs,
    progress: &dyn Progress,
) -> Result<manifest::Output, Error> {
    progress::stage(progress, 0, || {
        let mut file = outputs.open().map_err(Error::Open)?;
        let mut hashing = atomos_cryptography::digest::HashingWriter::new(&mut file);
        hashing.write_all(uki).map_err(Error::Write)?;
        let sha256 = atomos_hexadecimal::encode(hashing.finish());
        file.flush().map_err(Error::Write)?;
        Ok(manifest::Output {
            format: "uki",
            bytes: uki.len() as u64,
            sha256,
        })
    })
}

#[cfg(test)]
mod tests {
    //! What a build writes itself: its UKI.

    use super::{Outputs, write};

    /// Where a test's build writes its UKI: memory, shared with the test.
    #[derive(Default)]
    struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("held").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Outputs for Kept {
        fn open(&mut self) -> std::io::Result<Box<dyn std::io::Write + Send>> {
            Ok(Box::new(Shared(self.0.clone())))
        }
    }

    #[test]
    fn every_target_writes_its_uki_hashed_as_it_is_written() {
        // Decision 0141: the UKI of every target, recorded by its hash; no
        // disk is written by a build, and no list of a virtual machine's
        // members -- the installer draws their GUIDs (Q-543).
        let mut kept = Kept::default();
        let written = write(b"MZ uki", &mut kept, &crate::progress::Silent).expect("written");
        assert_eq!(*kept.0.lock().expect("held"), b"MZ uki");
        assert_eq!(written.format, "uki");
        assert_eq!(
            written.sha256,
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"MZ uki"))
        );
        assert_eq!(written.bytes, 6);
    }

    /// Where a build writes nothing: no file, or one that takes nothing.
    struct Refusing(bool);

    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk is full"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    impl Outputs for Refusing {
        fn open(&mut self) -> std::io::Result<Box<dyn std::io::Write + Send>> {
            if self.0 {
                Ok(Box::new(Full))
            } else {
                Err(std::io::Error::other("no room for a file"))
            }
        }
    }

    #[test]
    fn a_uki_that_cannot_be_written_says_why_once() {
        for (opens, says, cause) in [
            (
                false,
                "opening the file for the unified kernel image",
                "no room for a file",
            ),
            (true, "writing the unified kernel image", "the disk is full"),
        ] {
            let error = write(b"MZ uki", &mut Refusing(opens), &crate::progress::Silent)
                .expect_err("refused");
            let said = atomos_error::said(&error);
            assert!(said.starts_with(says), "{said}");
            assert_eq!(said.matches(cause).count(), 1, "{said}");
        }
    }
}
