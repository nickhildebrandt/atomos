// SPDX-License-Identifier: Apache-2.0

//! What a test machine's probe hands the test: its data, in pieces, on a
//! port of its own -- never on its console, which keeps the words a person
//! reads.
//!
//! QEMU's log of a console is no faithful copy of what the machine said:
//! where the console's socket refuses a byte for a moment -- the harness's
//! reader on its other end behind -- QEMU writes the byte into the log,
//! and writes it again as it sends it once the socket takes it
//! (measurement 0550, `docs/measurements/0550-qemu-s-serial-log-doubles-a-refused-byte.md`).
//! A long line of data there is read now and then with a byte too many,
//! as PCR 7's event log was.
//!
//! So a probe hands its data over on a virtio-serial port, [`PORT`], whose
//! other end is a file QEMU appends to, [`FILE`] in the machine's
//! workspace ([`port`]): a virtqueue loses nothing and adds nothing, and a
//! write on the port returns once QEMU has taken it. The port holds
//! pieces, one after another: a line `<name> <length> <SHA-256>` -- the
//! name printable ASCII, the length decimal, the digest hexadecimal in
//! small letters as `sha256sum` prints it, each in its one spelling --
//! and then the piece's bytes, as many as the line says. [`SEND`] is the
//! probe's half, a script of busybox's shell the probe's root carries at
//! [`SENDER`]: `/bin/send <name> <file>` hands the file over and says
//! `PROBE sent <name>` on the console. [`read`] is the test's, which takes
//! a piece whole or not at all: one cut short, one whose bytes are not
//! those its line's digest was taken of, a line that is no piece's and a
//! name sent twice are each refused, naming the piece or the byte its line
//! begins at and what begins there; and [`Pieces::piece`] refuses a piece
//! never sent, naming those that were.
//!
//! The kernel's driver adds the port and takes its name within the one
//! work item its probe of the device at boot starts (`virtio_console`'s
//! handshake). Nothing orders that work item before the machine's first
//! program: that the port is there by its name when a probe runs is
//! measured (46 starts of 46 under load, measurement 0550), not
//! guaranteed, and a probe that finds no port so named says so, `PROBE
//! unsent`, a red that names its cause -- which is why [`SEND`] checks and
//! no wait is needed. A machine started again in the same workspace
//! appends to the same file: a probe that sends a piece at each start
//! sends it twice, which is refused.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_qemu::machine::{End, Port};

/// The name of the port a probe hands its data over on: as the machine
/// sees it, `/sys/class/virtio-ports/<port>/name`.
pub const PORT: &str = atomos_namespace::reverse_domain!("probe");

/// The file in a machine's workspace that what its probe hands over is
/// appended to.
pub const FILE: &str = "probe.data";

/// Where in its root a probe finds [`SEND`].
pub const SENDER: &str = "bin/send";

/// The probe's half, a script of the static busybox's shell at
/// `/bin/busybox`: `/bin/send <name> <file>` counts and digests `<file>`
/// as it reads it -- a file of efivarfs or sysfs says no size before --
/// and only then writes the line of a piece named `<name>` and the file's
/// bytes on the port named [`PORT`], the device the kernel made of the
/// port with that name, found by its name in sysfs, and says `PROBE sent
/// <name>` on the console. Where the file cannot be read, the machine has
/// no such port or the port refuses the write, it says `PROBE unsent
/// <name>` and which, and fails.
pub const SEND: &str = concat!(
    "#!/bin/busybox sh\n",
    "B=/bin/busybox\n",
    "length=$(($($B wc -c < \"$2\"))) && digest=$($B sha256sum < \"$2\") \\\n",
    "  || { echo \"PROBE unsent $1: $2 could not be read\"; exit 1; }\n",
    "for port in /sys/class/virtio-ports/*; do\n",
    "  if [ \"$($B cat \"$port/name\")\" = ",
    atomos_namespace::reverse_domain!("probe"),
    " ]; then\n",
    "    { echo \"$1 $length ${digest%% *}\"; $B cat \"$2\"; } > \"/dev/${port##*/}\" \\\n",
    "      || { echo \"PROBE unsent $1: the port refused it\"; exit 1; }\n",
    "    echo \"PROBE sent $1\"\n",
    "    exit 0\n",
    "  fi\n",
    "done\n",
    "echo \"PROBE unsent $1: no port is named ",
    atomos_namespace::reverse_domain!("probe"),
    "\"\n",
    "exit 1\n",
);

/// The port a probe of the machine whose workspace is `workspace` hands
/// its data over on: [`PORT`], into [`FILE`] there.
#[must_use]
pub fn port(workspace: &Path) -> Port {
    Port {
        name: PORT.to_owned(),
        end: End::File(workspace.join(FILE)),
    }
}

/// How many bytes of a line that is no piece's [`Error::Line`] shows.
pub const SHOWN: usize = 72;

atomos_error::error! {
    /// Why what a probe handed over is not taken.
    #[derive(Debug)]
    pub enum Error {
        /// The file it was appended to could not be read.
        #[error("the probe's data at {} could not be read", path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// What begins at byte `at` is no line `<name> <length> <SHA-256>`.
        #[error(
            "the probe's data holds no line of a piece, `<name> <length> <SHA-256>`, at byte {at}: {begins}"
        )]
        Line {
            /// Where it begins.
            at: usize,
            /// Its first bytes, at most [`SHOWN`] of them, escaped as Rust
            /// escapes a string's characters.
            begins: String,
        },
        /// The data ends before the piece does.
        #[error("the probe's piece {name} is cut short: {carried} of the {length} bytes its line says")]
        Short {
            /// The piece's name.
            name: String,
            /// Its length, as its line says it.
            length: usize,
            /// The bytes that followed its line.
            carried: usize,
        },
        /// The piece's bytes are not those its line's digest was taken of: a
        /// byte added, lost or changed on the way.
        #[error(
            "the probe's piece {name} is not what was sent: its SHA-256 is {carried}, its line says {said}"
        )]
        Digest {
            /// The piece's name.
            name: String,
            /// The digest its line says.
            said: String,
            /// The digest of the bytes that came.
            carried: String,
        },
        /// Two pieces have one name.
        #[error("the probe sent a piece {name} twice")]
        Twice {
            /// The name.
            name: String,
        },
        /// No piece has the name asked for.
        #[error("the probe sent no piece {name}; it sent {sent:?}")]
        Unsent {
            /// The name asked for.
            name: String,
            /// The names of the pieces it sent.
            sent: Vec<String>,
        },
    }
}

/// The pieces a probe handed over, each whole, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pieces {
    /// Each piece's bytes, by its name.
    pieces: BTreeMap<String, Vec<u8>>,
}

impl Pieces {
    /// Every piece, by its name, in the order of their names.
    pub fn every(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.pieces
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
    }

    /// The bytes of the piece named `name`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsent`], where no piece is named so.
    pub fn piece(&self, name: &str) -> Result<&[u8], Error> {
        self.pieces
            .get(name)
            .map(Vec::as_slice)
            .ok_or_else(|| Error::Unsent {
                name: name.to_owned(),
                sent: self.pieces.keys().cloned().collect(),
            })
    }
}

/// What the probe of the machine whose workspace is `workspace` handed
/// over on its [`port`]: its [`FILE`], [`read`].
///
/// # Errors
///
/// [`Error::Unread`], where the file cannot be read; else as [`read`].
pub fn received(workspace: &Path) -> Result<Pieces, Error> {
    let path = workspace.join(FILE);
    let data = std::fs::read(&path).map_err(|source| Error::Unread { path, source })?;
    read(&data)
}

/// `data`, a port's pieces one after another, read: every piece whole, or
/// the first that is not, refused.
///
/// # Errors
///
/// [`Error::Line`] where a piece's line is not one; then, naming the
/// piece, [`Error::Short`] where the data ends before it, [`Error::Digest`]
/// where its bytes are not those its line's digest was taken of, and
/// [`Error::Twice`] where an earlier piece had its name.
pub fn read(data: &[u8]) -> Result<Pieces, Error> {
    let mut pieces = BTreeMap::new();
    let mut at = 0;
    while let Some(rest) = data.get(at..).filter(|rest| !rest.is_empty()) {
        let (head, after) = line_of(rest).ok_or_else(|| Error::Line {
            at,
            begins: String::from_utf8_lossy(rest.get(..SHOWN).unwrap_or(rest))
                .escape_debug()
                .to_string(),
        })?;
        let bytes = after.get(..head.length).ok_or_else(|| Error::Short {
            name: head.name.to_owned(),
            length: head.length,
            carried: after.len(),
        })?;
        let carried = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
        if carried != head.digest {
            return Err(Error::Digest {
                name: head.name.to_owned(),
                said: head.digest.to_owned(),
                carried,
            });
        }
        if pieces
            .insert(head.name.to_owned(), bytes.to_vec())
            .is_some()
        {
            return Err(Error::Twice {
                name: head.name.to_owned(),
            });
        }
        at = data.len() - after.len() + head.length;
    }
    Ok(Pieces { pieces })
}

/// The line a piece begins with, as it says it.
struct Head<'a> {
    /// The piece's name.
    name: &'a str,
    /// Its length.
    length: usize,
    /// The SHA-256 of its bytes, hexadecimal in small letters.
    digest: &'a str,
}

/// The line of a piece at the start of `rest`, and what follows it; none
/// where `rest` begins with no such line: three words apart by a space, a
/// line end after them, each word in its one spelling.
fn line_of(rest: &[u8]) -> Option<(Head<'_>, &[u8])> {
    let end = rest.iter().position(|byte| *byte == b'\n')?;
    let (line, after) = rest.split_at(end);
    let words: Vec<&str> = std::str::from_utf8(line).ok()?.split(' ').collect();
    let [name, length, digest] = <[&str; 3]>::try_from(words).ok()?;
    let head = Head {
        name: named(name)?,
        length: counted(length)?,
        digest: hexadecimal(digest)?,
    };
    Some((head, after.get(1..).unwrap_or_default()))
}

/// `name`, where it is a piece's: printable ASCII, at least a character.
fn named(name: &str) -> Option<&str> {
    (!name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic())).then_some(name)
}

/// The number `length` says, where it says it in decimal as a number is
/// written: no sign, no nought before its first digit but its own.
fn counted(length: &str) -> Option<usize> {
    let count: usize = length.parse().ok()?;
    (count.to_string() == length).then_some(count)
}

/// `digest`, where it is a SHA-256 as `sha256sum` prints it: 32 bytes in
/// hexadecimal, small letters.
fn hexadecimal(digest: &str) -> Option<&str> {
    let bytes: [u8; 32] = atomos_hexadecimal::decode(digest).ok()?;
    (atomos_hexadecimal::encode(bytes) == digest).then_some(digest)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_qemu::machine::End;
    use proptest::prelude::{any, prop_assert_eq, prop_assert_ne, proptest};

    use super::{Error, FILE, PORT, Pieces, SEND, port, read, received};

    /// SHA-256 of `abc`, FIPS 180-2's first example; of nothing, as every
    /// `sha256sum` prints it for an empty file; and of a line end, the byte
    /// 0xff and a line end, as Python's `hashlib` gives it: the oracle the
    /// reader's digests are held to, taken from no code of atomos's.
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const LINES: &str = "0196d2065a30ba96567566883908430a722647052da2cc5b03fd332750e9aa86";

    /// A port that carried `abc` as `pcrs`, and then nothing as `events`.
    fn carried() -> Vec<u8> {
        format!("pcrs 3 {ABC}\nabcevents 0 {NOTHING}\n").into_bytes()
    }

    /// The pieces `data` holds, which the test knows it holds whole.
    fn whole(data: &[u8]) -> Pieces {
        read(data).unwrap()
    }

    /// `pieces` as a probe sends them, each its line and its bytes.
    fn sent(pieces: &[(String, Vec<u8>)]) -> Vec<u8> {
        pieces
            .iter()
            .flat_map(|(name, bytes)| {
                let digest =
                    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
                [
                    format!("{name} {} {digest}\n", bytes.len()).into_bytes(),
                    bytes.clone(),
                ]
            })
            .flatten()
            .collect()
    }

    mod whole_pieces {
        use super::{LINES, carried, read, whole};

        /// Verifies: REQ-TEST-895. Technique: partition. Oracle: reference.
        #[test]
        fn pieces_sent_one_after_another_are_each_read_whole_by_name() {
            let pieces = whole(&carried());
            assert_eq!(pieces.piece("pcrs").unwrap(), b"abc");
            assert_eq!(pieces.piece("events").unwrap(), b"");
            assert_eq!(
                pieces.every().collect::<Vec<_>>(),
                [("events", b"".as_slice()), ("pcrs", b"abc".as_slice())]
            );
        }

        /// Verifies: REQ-TEST-895. Technique: boundary. Oracle: specification.
        #[test]
        fn a_port_nothing_was_sent_on_holds_no_piece() {
            let pieces = read(b"").unwrap();
            assert_eq!(pieces.every().count(), 0);
            assert!(pieces.piece("events").is_err());
        }

        /// Verifies: REQ-TEST-895. Technique: partition. Oracle: reference.
        #[test]
        fn a_piece_is_read_by_its_length_whatever_bytes_it_holds() {
            let data = [format!("raw 3 {LINES}\n").as_bytes(), b"\n\xff\n"].concat();
            assert_eq!(whole(&data).piece("raw").unwrap(), b"\n\xff\n");
        }
    }

    mod refused {
        use super::{ABC, Error, NOTHING, carried, read, whole};

        /// Verifies: REQ-TEST-895. Technique: fault-injection. Oracle: reference.
        #[test]
        fn a_byte_planted_in_a_piece_is_refused_naming_the_piece() {
            let mut data = carried();
            let inside = data.windows(3).position(|bytes| bytes == b"abc").unwrap() + 1;
            data.insert(inside, b'b');
            let error = read(&data).unwrap_err();
            assert!(
                matches!(&error, Error::Digest { name, said, carried }
                    if name == "pcrs" && said == ABC && carried != ABC),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error
                    .to_string()
                    .starts_with("the probe's piece pcrs is not what was sent: its SHA-256 is "),
                "{}",
                atomos_error::said(&error)
            );
        }

        /// Verifies: REQ-TEST-895. Technique: fault-injection. Oracle: reference.
        #[test]
        fn a_byte_missing_from_a_piece_before_the_last_is_refused_naming_it() {
            let mut data = carried();
            let inside = data.windows(3).position(|bytes| bytes == b"abc").unwrap() + 1;
            data.remove(inside);
            let error = read(&data).unwrap_err();
            assert!(
                matches!(&error, Error::Digest { name, .. } if name == "pcrs"),
                "{}",
                atomos_error::said(&error)
            );
        }

        /// Verifies: REQ-TEST-895. Technique: fault-injection, boundary. Oracle: specification.
        #[test]
        fn a_last_piece_missing_a_byte_is_refused_as_cut_short_naming_it() {
            let mut data = format!("events 0 {NOTHING}\npcrs 3 {ABC}\nabc").into_bytes();
            data.pop();
            let error = read(&data).unwrap_err();
            assert!(
                matches!(&error, Error::Short { name, length: 3, carried: 2 } if name == "pcrs"),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                error.to_string(),
                "the probe's piece pcrs is cut short: 2 of the 3 bytes its line says"
            );
        }

        /// Verifies: REQ-TEST-895. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_byte_after_the_last_piece_is_refused_at_its_place() {
            let mut data = carried();
            let end = data.len();
            data.push(b'x');
            let error = read(&data).unwrap_err();
            assert!(
                matches!(&error, Error::Line { at, begins } if *at == end && begins == "x"),
                "{}",
                atomos_error::said(&error)
            );
        }

        /// Verifies: REQ-TEST-895. Technique: syntax. Oracle: specification.
        #[test]
        fn a_line_that_is_no_piece_s_is_refused_at_the_byte_it_begins() {
            let short = ABC.get(1..).unwrap();
            for line in [
                format!("pcrs 3 {ABC}"),
                format!("pcrs 3 {ABC} more\n"),
                "pcrs 3\n".to_owned(),
                "pcrs\n".to_owned(),
                format!(" 3 {ABC}\n"),
                format!("p\tcrs 3 {ABC}\n"),
                format!("pcrs  {ABC}\n"),
                format!("pcrs +3 {ABC}\n"),
                format!("pcrs 03 {ABC}\n"),
                format!("pcrs 99999999999999999999999 {ABC}\n"),
                format!("pcrs 3 {}\n", ABC.to_ascii_uppercase()),
                format!("pcrs 3 {short}\n"),
                format!("pcrs 3 {short}g\n"),
            ] {
                let data = [
                    format!("events 0 {NOTHING}\n").into_bytes(),
                    line.into_bytes(),
                ]
                .concat();
                let error = read(&data).unwrap_err();
                assert!(
                    matches!(error, Error::Line { at: 74, .. }),
                    "{}",
                    atomos_error::said(&error)
                );
            }
            // What begins there is shown, escaped, at most its first 72 bytes.
            let error = read(b"\xff 0 e\tf\n").unwrap_err();
            assert_eq!(
                error.to_string(),
                "the probe's data holds no line of a piece, `<name> <length> <SHA-256>`, \
                 at byte 0: \u{fffd} 0 e\\tf\\n"
            );
            let long = format!("{}\n", "x".repeat(100));
            let error = read(long.as_bytes()).unwrap_err();
            assert!(
                matches!(&error, Error::Line { begins, .. } if *begins == "x".repeat(72)),
                "{}",
                atomos_error::said(&error)
            );
        }

        /// Verifies: REQ-TEST-895. Technique: partition. Oracle: specification.
        #[test]
        fn a_name_sent_twice_is_refused() {
            let data = [carried(), format!("pcrs 0 {NOTHING}\n").into_bytes()].concat();
            let error = read(&data).unwrap_err();
            assert!(
                matches!(&error, Error::Twice { name } if name == "pcrs"),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(error.to_string(), "the probe sent a piece pcrs twice");
        }

        /// Verifies: REQ-TEST-895. Technique: partition. Oracle: specification.
        #[test]
        fn a_piece_never_sent_is_refused_naming_those_that_were() {
            let error = whole(&carried()).piece("tables").unwrap_err();
            assert!(
                matches!(&error, Error::Unsent { name, sent }
                    if name == "tables" && *sent == ["events", "pcrs"]),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                error.to_string(),
                "the probe sent no piece tables; it sent [\"events\", \"pcrs\"]"
            );
        }
    }

    mod the_port {
        use super::{End, Error, FILE, PORT, Path, SEND, carried, port, received};

        /// Verifies: REQ-TEST-895. Technique: partition. Oracle: specification.
        #[test]
        fn a_machine_s_probe_port_is_named_its_own_and_ends_in_its_workspace_s_file() {
            let described = port(Path::new("/run/m"));
            assert_eq!(described.name, "de.ts13.atomos.probe");
            assert_eq!(described.end, End::File(Path::new("/run/m").join(FILE)));
        }

        /// Verifies: REQ-TEST-895. Technique: partition. Oracle: specification.
        #[test]
        fn the_sender_looks_for_the_port_by_the_name_the_machine_s_is_given() {
            assert!(SEND.contains(&format!("= {PORT} ]")), "{SEND}");
        }

        /// Verifies: REQ-TEST-895. Technique: scenario. Oracle: reference.
        #[test]
        fn what_a_probe_handed_over_is_read_from_its_workspace_s_file() {
            let workspace = tempfile::tempdir().expect("a directory of the test's own");
            std::fs::write(workspace.path().join(FILE), carried()).unwrap();
            let pieces = received(workspace.path()).unwrap();
            assert_eq!(pieces.piece("pcrs").unwrap(), b"abc");
        }

        /// Verifies: REQ-TEST-895. Technique: fault-injection. Oracle: specification.
        #[test]
        fn a_workspace_without_the_file_is_refused_naming_its_path() {
            let workspace = tempfile::tempdir().expect("a directory of the test's own");
            let error = received(workspace.path()).unwrap_err();
            let path = workspace.path().join(FILE);
            assert!(
                matches!(&error, Error::Unread { path: named, .. } if *named == path),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                error.to_string(),
                format!("the probe's data at {} could not be read", path.display())
            );
        }
    }

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        /// Verifies: REQ-TEST-895. Technique: property. Oracle: invariant.
        /// Pieces of any names and bytes read back as sent; and with any
        /// one byte planted or taken out anywhere, never as sent.
        #[test]
        fn pieces_are_read_as_sent_and_never_so_with_a_byte_planted_or_missing(
            pieces in proptest::collection::btree_map("[!-~]{1,8}", proptest::collection::vec(any::<u8>(), 0..64), 0..4),
            place in any::<proptest::sample::Index>(),
            planted in any::<u8>(),
        ) {
            let pieces: Vec<(String, Vec<u8>)> = pieces.into_iter().collect();
            let data = sent(&pieces);
            let read_back = whole(&data);
            for (name, bytes) in &pieces {
                prop_assert_eq!(read_back.piece(name).unwrap(), bytes.as_slice());
            }
            if !data.is_empty() {
                let at = place.index(data.len() + 1);
                let mut with = data.clone();
                with.insert(at, planted);
                prop_assert_ne!(read(&with).ok(), Some(read_back.clone()));
                let mut without = data.clone();
                without.remove(at.min(data.len() - 1));
                prop_assert_ne!(read(&without).ok(), Some(read_back));
            }
        }
    }
}
