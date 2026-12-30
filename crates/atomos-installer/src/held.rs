// SPDX-License-Identifier: Apache-2.0

//! A file an installation writes from, opened once -- never through a
//! link, and a regular file alone -- and held open, with the SHA-256 of
//! what it held, from the moment it is verified until it is written: what
//! is put at its name meanwhile is never read, and what was written to it
//! since is refused ([`Held::unchanged`]).

use std::path::{Path, PathBuf};

use crate::error::{Error, Said as _};

/// A file opened once and hashed through what was opened.
#[derive(Debug)]
pub struct Held {
    /// Its name, as it is said.
    pub path: PathBuf,
    /// What was opened.
    pub file: std::fs::File,
    /// How many bytes it held when it was opened.
    pub bytes: u64,
    /// The SHA-256 of what it held when it was opened, read through what was
    /// opened, as lower-case hexadecimal.
    pub sha256: String,
}

impl Held {
    /// The file at `path`, opened for reading (`O_NOFOLLOW`, and
    /// `O_NONBLOCK` so that a named pipe there cannot stall it), refused
    /// where it is anything but a regular file, and hashed through what was
    /// opened.
    ///
    /// # Errors
    ///
    /// A file not there or not to be read, a link, or what is no file.
    pub fn opened(path: &Path) -> Result<Self, Error> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = atomos_syscall::fs::OFlags::NOFOLLOW | atomos_syscall::fs::OFlags::NONBLOCK;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
            .said_with(|| {
                format!(
                    "reading {}, a file of the build, never through a link",
                    path.display()
                )
            })?;
        // What was opened asked what it is, and hashed through it: one
        // step, said as one.
        let (bytes, sha256) = file
            .metadata()
            .and_then(|found| {
                if !found.file_type().is_file() {
                    return Err(std::io::Error::other(
                        "it is no file a build writes, and nothing has been written: a build's \
                         files are regular files",
                    ));
                }
                Ok((found.len(), sha256_of(&mut &file)?))
            })
            .said_with(|| format!("reading {}, a file of the build", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            bytes,
            sha256,
        })
    }

    /// Everything it holds, read through what was opened, and held to the
    /// SHA-256 it was opened with: the bytes that were verified, or refused.
    ///
    /// # Errors
    ///
    /// What reading it said; a file that changed since it was opened.
    pub fn read(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        std::io::Seek::rewind(&mut &self.file)
            .and_then(|()| std::io::Read::read_to_end(&mut &self.file, &mut bytes))
            .said_with(|| format!("reading {}", self.path.display()))?;
        self.unchanged(&sha256_of(&mut bytes.as_slice())?)?;
        Ok(bytes)
    }

    /// Refused where `sha256`, of what was read of it now, is not what it
    /// held when it was opened: changed since, by whoever may write it.
    ///
    /// # Errors
    ///
    /// Another SHA-256.
    pub fn unchanged(&self, sha256: &str) -> Result<(), Error> {
        if sha256 != self.sha256 {
            return Err(Error::new(format!(
                "{} changed after it was held to its record: its SHA-256 is {sha256} now, and \
                 was {} -- what was read of it is not used",
                self.path.display(),
                self.sha256
            )));
        }
        Ok(())
    }
}

/// The SHA-256 of all `read` holds, as lower-case hexadecimal, read a
/// piece at a time ([`atomos_cryptography::digest::Hashing::update_from`]):
/// a system image is gigabytes.
///
/// # Errors
///
/// What reading it said.
pub fn sha256_of(read: &mut dyn std::io::Read) -> Result<String, std::io::Error> {
    let mut digest = atomos_cryptography::digest::Hashing::content();
    digest.update_from(read)?;
    Ok(atomos_hexadecimal::encode(digest.finish()))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Held, sha256_of};

    #[test]
    fn a_build_s_file_is_opened_once_never_through_a_link_and_read_as_it_was_verified() {
        // Requirement: what is written is what was verified (decision
        // 0133's one writer): a build's file opened once, by its own name,
        // never through a link, and read as it was hashed then. Technique:
        // state transition -- opened, replaced at its name, written to --
        // and partition of what is at the name. Oracle: SHA-256 (FIPS
        // 180-4) of the bytes written.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let file = at.join("gw.loader.efi");
        std::fs::write(&file, b"MZ, systemd-boot").expect("written");
        let held = Held::opened(&file).expect("opened");
        assert_eq!(held.bytes, 16);
        assert_eq!(
            held.sha256,
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"MZ, systemd-boot"))
        );
        // Another file put at its name: what was opened is read.
        let other = at.join("other");
        std::fs::write(&other, b"MZ, other things").expect("written");
        // Over it: the file opened keeps no name.
        moved(Name::path(&other), Name::path(&file), Existing::Replaced).expect("put in its place");
        assert_eq!(held.read().expect("as verified"), b"MZ, systemd-boot");
        // What was opened written to: refused.
        let held = Held::opened(&file).expect("opened");
        std::fs::write(&file, b"MZ, changed here").expect("written over");
        let said = atomos_error::said(&held.read().expect_err("changed"));
        assert!(
            said.contains("gw.loader.efi changed after it was held to its record"),
            "{said}"
        );
        // A link, and what is no file.
        let link = at.join("link.efi");
        std::os::unix::fs::symlink(&file, &link).expect("a link");
        let said = atomos_error::said(&Held::opened(&link).expect_err("a link"));
        assert!(said.contains("never through a link"), "{said}");
        let said = atomos_error::said(&Held::opened(at).expect_err("a directory"));
        assert!(said.contains("is no file a build writes"), "{said}");
        // What was opened, read and failing: said by its name.
        let failing = Held {
            path: at.to_path_buf(),
            file: std::fs::File::open(at).expect("a directory opened"),
            bytes: 0,
            sha256: String::new(),
        };
        let said = atomos_error::said(&failing.read().expect_err("a directory"));
        assert!(
            said.starts_with(&format!("reading {}", at.display())),
            "{said}"
        );
    }

    #[test]
    fn the_sha256_of_nothing_is_the_standard_s() {
        // Oracle: the empty message's SHA-256 (FIPS 180-4), a value no FIPS
        // prints.
        assert_eq!(
            sha256_of(&mut &b""[..]).expect("read"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
