// SPDX-License-Identifier: Apache-2.0

//! The files a test hands a machine through QEMU's firmware configuration,
//! written on the host: each text kept whole for whoever reads the run, and
//! packed by Zstandard beside it as what QEMU hands -- the machine unpacks
//! it ([`atomos_test_handed`], which says why it is packed, its name
//! and its bound). Packed as the image's squashfs packs a block
//! ([`atomos_image::squashfs::Zstd`]): in one call with the size known, so
//! that a frame's window is no larger than its text, by the libzstd `atomos`
//! links already -- no library more for the program, and none for the test
//! daemon, which unpacks alone.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_image::squashfs::{Compressor, Zstd};
use atomos_test_handed::{MOST, packed_name};

atomos_error::error! {
    /// A text that could not be handed.
    #[derive(Debug)]
    pub enum Unhandable {
        /// It is longer than a machine unpacks.
        #[error("{name} is {length} bytes, more than the {MOST} a machine unpacks of a handed file")]
        Overlong {
            /// The name it is handed under.
            name: String,
            /// How long it is.
            length: usize,
        },
        /// It or its packed file could not be written -- the packed one where
        /// the compressor refused what it packs.
        #[error("{} could not be written", path.display())]
        Unwritten {
            /// The file.
            path: PathBuf,
            /// What the file system said.
            #[source]
            why: std::io::Error,
        },
    }
}

/// `text` handed as `name` from `directory`: written there as `name`,
/// whole, for whoever reads the run, and packed as [`packed_name`], which
/// QEMU is told to hand -- each readable by this user alone, as what is
/// handed may hold a prober's logins, and each one handed before under the
/// name replaced, not reopened, so that it cannot keep a wider mode it was
/// made with. The packed file's path.
///
/// # Errors
///
/// [`Unhandable`]: a text longer than [`MOST`], or a file that could not be
/// written -- the packed one where the compressor refused what it packs.
pub fn written(directory: &Path, name: &str, text: &str) -> Result<PathBuf, Unhandable> {
    packed_by(directory, name, text, &Zstd::default())
}

/// [`written`], packed by `compressor`: what ships hands in
/// [`Zstd::default`], a test one that refuses.
fn packed_by(
    directory: &Path,
    name: &str,
    text: &str,
    compressor: &impl Compressor,
) -> Result<PathBuf, Unhandable> {
    if text.len() > MOST {
        return Err(Unhandable::Overlong {
            name: name.to_owned(),
            length: text.len(),
        });
    }
    replaced(&directory.join(name), |file| {
        file.write_all(text.as_bytes())
    })?;
    let file = directory.join(packed_name(name));
    let packed = compressor
        .compress(text.as_bytes())
        .map_err(|refused| Unhandable::Unwritten {
            path: file.clone(),
            why: refused.why,
        })?;
    replaced(&file, |opened| opened.write_all(&packed))?;
    Ok(file)
}

/// The file `path` made anew, of this user's alone, and written by
/// `write`.
fn replaced(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> Result<(), std::io::Error>,
) -> Result<(), Unhandable> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let unwritten = |why| Unhandable::Unwritten {
        path: path.to_owned(),
        why,
    };
    match std::fs::remove_file(path) {
        Err(why) if why.kind() != std::io::ErrorKind::NotFound => return Err(unwritten(why)),
        _ => {}
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut opened| write(&mut opened))
        .map_err(unwritten)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_test_handed::{MOST, packed_name, unpacked};

    use super::{Unhandable, packed_by, written};

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-handed-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    #[test]
    fn a_text_is_handed_packed_and_read_back_as_it_was() {
        // Requirement: what the machine reads is the text the test wrote,
        // byte for byte, the record of it beside the packed file. Technique:
        // equivalence partitions -- empty, one line, the size of the
        // flagship's claims. Oracle: the round trip through the machine's
        // own reader, and the files' modes.
        let directory = scratch();
        let claims = (0..3000).fold(String::new(), |mut claims, line| {
            writeln!(
                claims,
                "a:claim/{line}\t4\ta:-\tcommand-succeeds\tsh -c true"
            )
            .expect("written");
            claims
        });
        for (name, text) in [
            ("unasked", String::new()),
            ("wires", "uplink\tcard0\tuntagged\n".to_owned()),
            ("claims", claims),
        ] {
            let file = written(directory.path(), name, &text).expect("handed");
            assert_eq!(file, directory.path().join(packed_name(name)));
            let packed = std::fs::read(&file).expect("the packed file");
            assert_eq!(unpacked(name, &packed).expect("read back"), text);
            assert_eq!(
                std::fs::read_to_string(directory.path().join(name)).expect("the record"),
                text
            );
            for path in [&file, &directory.path().join(name)] {
                let mode = std::fs::metadata(path).expect("there").permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{}", path.display());
            }
        }
        let claims = std::fs::metadata(directory.path().join("claims")).expect("there");
        let packed = std::fs::metadata(directory.path().join("claims.zst")).expect("there");
        assert!(
            packed.len() * 6 < claims.len(),
            "{} bytes packed into {}",
            claims.len(),
            packed.len()
        );
    }

    #[test]
    fn a_file_handed_again_is_made_anew_with_its_own_mode() {
        let directory = scratch();
        let first = written(directory.path(), "logins", "one\n").expect("handed");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test widens the file it just handed to provoke a replacement"
        )]
        std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o644)).expect("widened");
        let again = written(directory.path(), "logins", "two\n").expect("handed again");
        let mode = std::fs::metadata(&again)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let packed = std::fs::read(&again).expect("the packed file");
        assert_eq!(unpacked("logins", &packed).expect("read"), "two\n");
    }

    #[test]
    fn a_text_longer_than_a_machine_unpacks_is_not_handed() {
        // Requirement: the host hands nothing the machine would refuse past
        // its bound. Technique: boundary -- the bound and one past it.
        // Oracle: the error, no packed file, and the machine's reader.
        let directory = scratch();
        let long = "a".repeat(MOST + 1);
        let Err(why) = written(directory.path(), "claims", &long) else {
            panic!("a text past the bound was handed");
        };
        assert!(
            matches!(&why, Unhandable::Overlong { name, length } if name == "claims" && *length == MOST + 1)
        );
        assert_eq!(
            why.to_string(),
            format!(
                "claims is {} bytes, more than the {MOST} a machine unpacks of a handed file",
                MOST + 1
            )
        );
        assert!(!directory.path().join("claims.zst").exists());
        let at_most = "a".repeat(MOST);
        let file = written(directory.path(), "claims", &at_most).expect("handed");
        let packed = std::fs::read(file).expect("the packed file");
        assert_eq!(unpacked("claims", &packed).expect("read").len(), MOST);
    }

    /// Requirement: the packed file the compressor refused is said by its
    /// path and the compressor's word, and is not left behind. Technique:
    /// error guessing, by a compressor that refuses. Oracle: the error's
    /// path, its source, and the directory's files.
    #[test]
    fn a_text_the_compressor_refuses_is_said_by_its_packed_file() {
        struct Refusing;
        impl atomos_image::squashfs::Compressor for Refusing {
            fn compress(&self, _: &[u8]) -> Result<Vec<u8>, atomos_image::squashfs::Uncompressed> {
                Err(atomos_image::squashfs::Uncompressed {
                    why: std::io::Error::other("the compressor refuses"),
                })
            }
            fn id(&self) -> u16 {
                6
            }
        }
        let directory = scratch();
        let Err(why) = packed_by(directory.path(), "claims", "x", &Refusing) else {
            panic!("packed by a compressor that refuses");
        };
        let Unhandable::Unwritten { path, .. } = &why else {
            panic!("{why:?}");
        };
        assert_eq!(path, &directory.path().join(packed_name("claims")));
        let said = atomos_error::said(&why);
        assert!(
            said.ends_with("could not be written: the compressor refuses"),
            "{said}"
        );
        assert!(!directory.path().join(packed_name("claims")).exists());
    }

    #[test]
    fn a_place_that_cannot_be_written_is_said() {
        let directory = scratch();
        let nowhere = directory.path().join("gone");
        let Err(why) = written(&nowhere, "claims", "x") else {
            panic!("written nowhere");
        };
        assert!(matches!(why, Unhandable::Unwritten { .. }));
        let said = atomos_error::said(&why);
        assert!(said.contains("gone/claims could not be written"), "{said}");
        assert!(said.ends_with("(os error 2)"), "{said}");
        // What stands under the name and cannot be taken away for the new
        // file: a directory -- for the record, and for the packed file.
        std::fs::create_dir(directory.path().join("claims")).expect("a directory");
        let Err(why) = written(directory.path(), "claims", "x") else {
            panic!("written over a directory");
        };
        let said = atomos_error::said(&why);
        assert!(said.contains("/claims could not be written"), "{said}");
        assert!(said.ends_with("(os error 21)"), "{said}");
        std::fs::create_dir(directory.path().join("zone.zst")).expect("a directory");
        let Err(why) = written(directory.path(), "zone", "x") else {
            panic!("packed over a directory");
        };
        let said = atomos_error::said(&why);
        assert!(said.contains("/zone.zst could not be written"), "{said}");
    }
}
