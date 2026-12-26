// SPDX-License-Identifier: Apache-2.0

//! What a test hands a machine through QEMU's firmware configuration
//! (`atomos_qemu::machine::Handed`): the prober's claims, networks, world
//! and the rest -- each packed by Zstandard where the test writes it
//! ([`written`]), and unpacked where the machine reads it ([`unpacked`]),
//! by these two functions alone.
//!
//! **Why packed.** Linux reads a file of the firmware configuration a page
//! a `read` (kernfs), and for each read selects the file again and skips
//! what was read before a byte at a time, each byte a port read the
//! hypervisor answers (`drivers/firmware/qemu_fw_cfg.c`,
//! `fw_cfg_read_blob`): a file of `k` pages costs `4096 k (k - 1) / 2`
//! reads. Under a build VM's nested KVM each costs about 9 microseconds:
//! the flagship's prober read its 124,008 bytes of claims in 17 s and its
//! 194,880 bytes in 42 s, before it answered anything -- and the machine it
//! probes is started only after (breakwaits, 2026-12-26). Packed, the same
//! claims are a sixth of the pages, and a thirty-sixth of the reads.
//!
//! **Bounded.** What is read is the hypervisor's, and a file unpacks to at
//! most [`MOST`] bytes: past it, cut short, not a Zstandard frame or not
//! UTF-8, it is said by its name ([`Unhanded`]), never read as less.
//!
//! **By Debian's libzstd** (decision 0039), as every Zstandard of the
//! workspace: in the test daemon too, which it adds to no image, as
//! OpenSSL's `libssl3t64`, which systemd depends on, depends on `libzstd1`
//! -- and a test image is not made of one whose build's record does not keep
//! it (`atomos_test_image::LINKS`).

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

/// The most a handed file unpacks to, in bytes: ten times the largest
/// foreseen, the prober's claims of a router with a full catalogue of
/// attacks, some 400 kB.
pub const MOST: usize = 4 << 20;

/// The level a handed text is packed at: Zstandard's highest regular one,
/// as a file is packed once and read at a cost that grows with the square
/// of its pages.
const LEVEL: i32 = 19;

/// The name of the file a handed text is packed into, beside the text
/// itself: what QEMU is told to hand.
#[must_use]
pub fn packed_name(name: &str) -> String {
    format!("{name}.zst")
}

/// A text that could not be handed.
#[derive(Debug, thiserror::Error)]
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

/// A handed file a machine could not read as the text it was handed.
#[derive(Debug, thiserror::Error)]
pub enum Unhanded {
    /// It unpacks to more than [`MOST`].
    #[error("{name} was handed unpacking to more than {MOST} bytes")]
    Overlong {
        /// The name it was handed under.
        name: String,
    },
    /// It is cut short, or no Zstandard frame.
    #[error("{name} was handed as no whole Zstandard frame")]
    Unpackable {
        /// The name it was handed under.
        name: String,
        /// What the decompressor said.
        #[source]
        why: std::io::Error,
    },
    /// It unpacks to bytes that are no UTF-8.
    #[error("{name} was handed unpacking to no text")]
    NoText {
        /// The name it was handed under.
        name: String,
        /// Where the text ends.
        #[source]
        why: std::string::FromUtf8Error,
    },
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
    replaced(&file, |file| {
        zstd::stream::copy_encode(text.as_bytes(), file, LEVEL)
    })?;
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

/// The text the file `name` was handed as, from the `bytes` the machine
/// read of it.
///
/// # Errors
///
/// [`Unhanded`]: bytes that unpack to more than [`MOST`], that are cut
/// short or no Zstandard frame, or that unpack to no UTF-8.
pub fn unpacked(name: &str, bytes: &[u8]) -> Result<String, Unhanded> {
    let unpackable = |why| Unhanded::Unpackable {
        name: name.to_owned(),
        why,
    };
    let mut unpacked = Vec::new();
    // One byte past the bound, so that a text of the bound's own length is
    // told from one longer.
    zstd::stream::read::Decoder::new(bytes)
        .map_err(unpackable)?
        .take(MOST as u64 + 1)
        .read_to_end(&mut unpacked)
        .map_err(unpackable)?;
    if unpacked.len() > MOST {
        return Err(Unhanded::Overlong {
            name: name.to_owned(),
        });
    }
    String::from_utf8(unpacked).map_err(|why| Unhanded::NoText {
        name: name.to_owned(),
        why,
    })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{MOST, Unhandable, Unhanded, packed_name, unpacked, written};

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
        // flagship's claims of a page's multiple and one past it. Oracle:
        // the round trip, and the files' modes.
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
        let directory = scratch();
        let long = "a".repeat(MOST + 1);
        let Err(Unhandable::Overlong { name, length }) = written(directory.path(), "claims", &long)
        else {
            panic!("a text past the bound was handed");
        };
        assert_eq!((name.as_str(), length), ("claims", MOST + 1));
        assert!(!directory.path().join("claims.zst").exists());
        let at_most = "a".repeat(MOST);
        let file = written(directory.path(), "claims", &at_most).expect("handed");
        let packed = std::fs::read(file).expect("the packed file");
        assert_eq!(unpacked("claims", &packed).expect("read").len(), MOST);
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
        // file: a directory.
        std::fs::create_dir(directory.path().join("claims")).expect("a directory");
        let Err(why) = written(directory.path(), "claims", "x") else {
            panic!("written over a directory");
        };
        let said = atomos_error::said(&why);
        assert!(said.contains("/claims could not be written"), "{said}");
        assert!(said.ends_with("(os error 21)"), "{said}");
    }

    #[test]
    fn what_is_not_a_whole_packed_text_is_said_by_its_name() {
        // Requirement: a file past its bound, cut short, not packed or not
        // text is refused by its name, never read as fewer claims.
        // Technique: one fault each of the four. Oracle: the error's kind
        // and its words.
        let directory = scratch();
        let text = (0..2000).fold(String::new(), |mut text, line| {
            writeln!(text, "line {line}").expect("written");
            text
        });
        let file = written(directory.path(), "claims", &text).expect("handed");
        let packed = std::fs::read(file).expect("the packed file");

        let cut = &packed[..packed.len() / 2];
        let Err(Unhanded::Unpackable { name, .. }) = unpacked("claims", cut) else {
            panic!("half a frame was read");
        };
        assert_eq!(name, "claims");

        let Err(why) = unpacked("networks", text.as_bytes()) else {
            panic!("a text handed unpacked was read");
        };
        assert!(matches!(why, Unhanded::Unpackable { .. }));
        assert!(
            why.to_string()
                .starts_with("networks was handed as no whole Zstandard frame"),
            "{why}"
        );

        let bomb = zstd::bulk::compress(&vec![b'a'; MOST + 1], 3).expect("packed");
        let Err(Unhanded::Overlong { name }) = unpacked("world", &bomb) else {
            panic!("a file past the bound was read");
        };
        assert_eq!(name, "world");

        let latin = zstd::bulk::compress(b"caf\xe9\n", 3).expect("packed");
        let Err(why) = unpacked("zone", &latin) else {
            panic!("no UTF-8 was read as text");
        };
        assert!(matches!(why, Unhanded::NoText { .. }));
        assert_eq!(why.to_string(), "zone was handed unpacking to no text");
    }
}
