// SPDX-License-Identifier: Apache-2.0

//! Where the writer has the files of an update from: the administrator's
//! command that pushes them, asked over the connection the push came in on
//! ([`crate::push`], decision 0098) -- a file's name and a newline asked
//! ([`Request`]), a part's name followed by the byte it is asked from where
//! the writer holds its beginning already ([`crate::prefix`]), its bytes
//! answered in pieces ([`Handing`]), each its
//! length first, and a piece of none once the file is handed over whole. A
//! source that fails -- a file that could not be read, a connection cut --
//! hands no last piece, so that the writer tells a file cut short from a
//! whole one: the one is the way to it failing, pushed again, and only the
//! other is held to what it was signed as. Nothing it answers is believed:
//! what the manifest says is held to its signature, and every part to the
//! manifest.

use std::io::{Read, Write};
use std::time::Duration;

use atomos_syscall_process::bounded;

use crate::manifest::Part;

/// How long the administrator's command may say nothing before the writer
/// gives up on it: longer than a file takes to begin to arrive, shorter
/// than anybody waits.
pub const IDLE: Duration = Duration::from_secs(120);

/// The manifest's file's name: what the writer asks for first, and what a
/// stick keeps it under ([`Request::file`]).
pub const MANIFEST: &str = "manifest";

/// What the writer may ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The manifest of the version handed over.
    Manifest,
    /// A part of a version, from its byte `from` to its end: from its
    /// start, or past the beginning a push cut short left in the free slot
    /// ([`crate::prefix`]). Which bytes those are the signed manifest says,
    /// as an `If-Range` would ask a server whether its file is still the one
    /// begun (RFC 9110, section 13.1.5): a part is named by its version, and
    /// what was written of it before is taken up only where the manifest
    /// holds the part to the SHA-256 it was written for.
    Part {
        /// The version.
        version: String,
        /// Which part.
        part: Part,
        /// The byte it is asked from.
        from: u64,
    },
    /// The approval of the manifest whose SHA-256 this is
    /// ([`atomos_brake::approval`]).
    Approval {
        /// The manifest's SHA-256.
        statement: [u8; 32],
    },
    /// The administrator's word on the cluster's quorum, asked by a server
    /// of a cluster once it wrote a version ([`crate::push::OnQuorum`],
    /// roadmap M5.244).
    Quorum,
}

impl Request {
    /// The file's name: what the writer asks, and what an administrator's
    /// command keeps the file under.
    #[must_use]
    pub fn file(&self) -> String {
        match self {
            Self::Manifest => MANIFEST.to_owned(),
            Self::Part { version, part, .. } => part.file(version),
            Self::Approval { statement } => {
                format!("approval.{}", atomos_hexadecimal::encode(statement))
            }
            Self::Quorum => "quorum".to_owned(),
        }
    }

    /// The line the writer asks it with, without its newline: the file's
    /// name, and for a part asked past its start a space and the byte it is
    /// asked from, in decimal -- one spelling for each request.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Part { from, .. } if *from > 0 => format!("{} {from}", self.file()),
            _ => self.file(),
        }
    }

    /// The request a line of the writer's says: the manifest, a part of a
    /// version -- from a byte past its start where one follows its name --
    /// or an approval, by its file's name, as [`Request::line`] writes it.
    ///
    /// # Errors
    ///
    /// [`Error`] for anything else.
    pub fn read(line: &str) -> Result<Self, Error> {
        let asked = line.strip_suffix('\n').unwrap_or(line);
        let refused = || Error {
            asked: asked.to_owned(),
        };
        let (named, from) = match asked.split_once(' ') {
            Some((named, from)) => (named, Some(byte(from).ok_or_else(refused)?)),
            None => (asked, None),
        };
        let request = Self::named(named).ok_or_else(refused)?;
        match (request, from) {
            (request, None) => Ok(request),
            (Self::Part { version, part, .. }, Some(from)) => Ok(Self::Part {
                version,
                part,
                from,
            }),
            (_, Some(_)) => Err(refused()),
        }
    }

    /// The request a file's name says, asked from its start.
    fn named(asked: &str) -> Option<Self> {
        if asked == MANIFEST {
            return Some(Self::Manifest);
        }
        if asked == "quorum" {
            return Some(Self::Quorum);
        }
        if let Some(statement) = asked
            .strip_prefix("approval.")
            .and_then(atomos_update_interface::sha256)
        {
            return Some(Self::Approval { statement });
        }
        asked
            .split_once('.')
            .filter(|(version, _)| atomos_init::esp::is_version(version))
            .and_then(|(version, _)| {
                Part::ALL
                    .into_iter()
                    .find(|part| part.file(version) == asked)
                    .map(|part| Self::Part {
                        version: version.to_owned(),
                        part,
                        from: 0,
                    })
            })
    }
}

/// The byte `said` names, as [`Request::line`] writes it: decimal digits
/// alone, no sign and no leading zero, and never 0, which is a part asked
/// from its start, written without.
fn byte(said: &str) -> Option<u64> {
    let digits = !said.is_empty() && said.bytes().all(|digit| digit.is_ascii_digit());
    if !digits || said.starts_with('0') {
        return None;
    }
    said.parse().ok()
}

atomos_error::error! {
    /// A line that names no file the writer asks for.
    #[error(
        "asked for {asked:?}, and the writer asks for the manifest, a version's three files -- a \
         part from a byte past its start --, a manifest's approval and the administrator's word on \
         the cluster's quorum alone"
    )]
    #[derive(Debug)]
    pub struct Error {
        /// What was asked.
        pub asked: String,
    }
}

/// What hands the writer the files it asks for.
pub trait Source {
    /// The file `request` names, to be read to its end: a reader that
    /// ends only once the file was handed over whole, and fails where it
    /// was cut short.
    ///
    /// # Errors
    ///
    /// What the way to it said.
    fn open(&self, request: &Request) -> Result<Box<dyn Read>, std::io::Error>;
}

/// The largest piece [`Handing`] writes: a mebibyte.
const PIECE: usize = 1 << 20;

/// What a source writes a file onto, as the writer reads it ([`Handed`]):
/// each piece of it its length -- four bytes, big-endian -- and its bytes,
/// and once all of it is written, [`Handing::finished`]'s piece of none.
#[derive(Debug)]
pub struct Handing<W> {
    out: W,
}

impl<W: Write> Handing<W> {
    /// Pieces written onto `out`.
    pub const fn onto(out: W) -> Self {
        Self { out }
    }

    /// The piece of none that says the file was handed over whole, written
    /// and flushed.
    ///
    /// # Errors
    ///
    /// What `out` said.
    pub fn finished(mut self) -> Result<(), std::io::Error> {
        self.out.write_all(&0u32.to_be_bytes())?;
        self.out.flush()
    }
}

impl<W: Write> Write for Handing<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let piece = &bytes[..bytes.len().min(PIECE)];
        if piece.is_empty() {
            return Ok(0);
        }
        let length = u32::try_from(piece.len()).unwrap_or(u32::MAX);
        self.out.write_all(&length.to_be_bytes())?;
        self.out.write_all(piece)?;
        Ok(piece.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// A file as [`Handing`] wrote it, read: its bytes, ending at the piece of
/// none, and [`std::io::ErrorKind::UnexpectedEof`] where the stream ends
/// before it.
#[derive(Debug)]
pub struct Handed<R> {
    stream: R,
    /// What is left of the piece being read.
    left: u64,
    /// Whether the piece of none came.
    whole: bool,
}

impl<R: Read> From<R> for Handed<R> {
    fn from(stream: R) -> Self {
        Self {
            stream,
            left: 0,
            whole: false,
        }
    }
}

/// The error a stream cut short reads as.
fn cut_short() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "the source stopped before it handed the file over whole",
    )
}

impl<R: Read> Read for Handed<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        while self.left == 0 {
            if self.whole || bytes.is_empty() {
                return Ok(0);
            }
            let mut length = [0u8; 4];
            self.stream.read_exact(&mut length).map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    cut_short()
                } else {
                    error
                }
            })?;
            self.left = u64::from(u32::from_be_bytes(length));
            self.whole = self.left == 0;
        }
        let wanted = bytes
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.stream.read(&mut bytes[..wanted])?;
        if read == 0 {
            return Err(cut_short());
        }
        self.left -= read as u64;
        Ok(read)
    }
}

/// At most `largest` bytes of what `source` hands over for `request`: the
/// manifest, which is read whole before anything about it is believed --
/// through the one bounded read (`atomos_syscall_process::bounded`), the
/// refusal naming the request's file.
///
/// # Errors
///
/// What the source said, and [`std::io::ErrorKind::InvalidData`] for more
/// than `largest`.
pub fn read_request(
    source: &dyn Source,
    request: &Request,
    largest: u64,
) -> Result<Vec<u8>, std::io::Error> {
    let read = bounded::read(source.open(request)?, largest);
    read.map_err(|error| match error {
        bounded::Error::Longer { .. } => std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("the {} is longer than {largest} bytes", request.file()),
        ),
        error @ bounded::Error::Unread { .. } => error.into(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::{Handed, Handing, PIECE, Request, Source, read_request};
    use crate::manifest::Part;

    #[test]
    fn the_writer_may_ask_for_the_manifest_a_version_s_files_an_approval_and_the_quorum_alone() {
        assert_eq!(
            Request::read("manifest\n").expect("read"),
            Request::Manifest
        );
        assert_eq!(Request::read("quorum\n").expect("read"), Request::Quorum);
        assert_eq!(Request::Quorum.file(), "quorum");
        for part in Part::ALL {
            let file = part.file("20261213t1200z");
            let request = Request::read(&format!("{file}\n")).expect("read");
            assert_eq!(
                request,
                Request::Part {
                    version: "20261213t1200z".to_owned(),
                    part,
                    from: 0,
                }
            );
            assert_eq!(request.file(), file);
            assert_eq!(request.line(), file);
            // A part past its start: its byte after a space, read back as
            // the line that says it.
            let past = Request::read(&format!("{file} 314572800\n")).expect("read");
            assert_eq!(
                past,
                Request::Part {
                    version: "20261213t1200z".to_owned(),
                    part,
                    from: 314_572_800,
                }
            );
            assert_eq!(past.file(), file);
            assert_eq!(past.line(), format!("{file} 314572800"));
            assert_eq!(Request::read(&past.line()).expect("read"), past);
            assert_eq!(
                Request::read(&format!("{file} {}", u64::MAX))
                    .expect("read")
                    .line(),
                format!("{file} {}", u64::MAX)
            );
        }
        let approval = format!("approval.{}", "ab".repeat(32));
        assert_eq!(
            Request::read(&format!("{approval}\n")).expect("read"),
            Request::Approval {
                statement: [0xab; 32]
            }
        );
        assert_eq!(
            Request::Approval {
                statement: [0xab; 32]
            }
            .file(),
            approval
        );
        for asked in [
            "approval.",
            &format!("approval.{}", "AB".repeat(32)),
            &format!("approval.{}", "ab".repeat(31)),
            &format!("approval.{}/../x", "ab".repeat(32)),
            "../../etc/shadow",
            "20261213t1200z.root.raw/../x",
            "2026121/t1200z.efi",
            "20261213t1200.efi",
            "20261213t1200z.tar",
            "manifest.sig",
            "quorum.risked",
            "",
            // A byte only after a part's name, and only as the writer
            // writes it: decimal, never 0, no sign, no leading zero, no
            // second space, nothing past 64 bits.
            "manifest 5",
            &format!("approval.{} 5", "ab".repeat(32)),
            "20261213t1200z.efi 0",
            "20261213t1200z.efi 05",
            "20261213t1200z.efi +5",
            "20261213t1200z.efi -5",
            "20261213t1200z.efi 5 ",
            "20261213t1200z.efi  5",
            "20261213t1200z.efi ",
            "20261213t1200z.efi 0x10",
            "20261213t1200z.efi 18446744073709551616",
        ] {
            let refused = Request::read(asked).expect_err("refused");
            assert_eq!(refused.asked, asked);
            assert!(
                refused
                    .to_string()
                    .contains("the administrator's word on the cluster's quorum alone"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// A source that hands over `.0` whole for whatever it is asked, as
    /// [`Handing`] writes it -- or, where it is `None`, cannot be reached.
    struct Holding(Option<&'static [u8]>);

    impl Source for Holding {
        fn open(&self, _: &Request) -> std::io::Result<Box<dyn std::io::Read>> {
            let file = self.0.ok_or(std::io::ErrorKind::ConnectionRefused)?;
            let mut handed = Vec::new();
            let mut handing = Handing::onto(&mut handed);
            handing.write_all(file)?;
            handing.finished()?;
            Ok(Box::new(Handed::from(std::io::Cursor::new(handed))))
        }
    }

    #[test]
    fn the_manifest_is_read_whole_up_to_its_bound_and_refused_beyond_it() {
        let source = Holding(Some(b"atomos-update\n"));
        assert_eq!(
            read_request(&source, &Request::Manifest, 64).expect("read"),
            b"atomos-update\n"
        );
        // At the bound, and one byte beyond it.
        assert_eq!(
            read_request(&source, &Request::Manifest, 14).expect("read"),
            b"atomos-update\n"
        );
        let refused = read_request(&source, &Request::Manifest, 13).expect_err("too long");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(refused.to_string(), "the manifest is longer than 13 bytes");
        // A source that cannot be reached is said as it failed.
        let unreached =
            read_request(&Holding(None), &Request::Manifest, 64).expect_err("nobody there");
        assert_eq!(unreached.kind(), std::io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn a_file_is_handed_in_pieces_and_read_whole_only_to_its_last() {
        let file: Vec<u8> = (0..=u8::MAX).cycle().take(PIECE * 2 + 3).collect();
        let mut handed = Vec::new();
        let mut handing = Handing::onto(&mut handed);
        handing.write_all(&file).expect("written");
        assert_eq!(handing.write(&[]).expect("nothing"), 0);
        handing.flush().expect("flushed");
        handing.finished().expect("whole");
        // Three pieces, each its length first, and the piece of none.
        assert_eq!(handed.len(), file.len() + 4 * 4);
        assert_eq!(handed[..4], [0, 0x10, 0, 0]);
        assert_eq!(handed[handed.len() - 4..], [0, 0, 0, 0]);
        // What follows the last piece is not read.
        handed.extend_from_slice(b"more");
        let mut read = Vec::new();
        Handed::from(&handed[..])
            .read_to_end(&mut read)
            .expect("whole");
        assert_eq!(read, file);
        let mut nothing = Handed::from(&handed[..]);
        assert_eq!(nothing.read(&mut []).expect("nothing asked"), 0);
        // Cut in a piece, and in a piece's length.
        for cut in [10, PIECE + 6] {
            let refused = Handed::from(&handed[..cut])
                .read_to_end(&mut Vec::new())
                .expect_err("cut short");
            assert_eq!(refused.kind(), std::io::ErrorKind::UnexpectedEof);
        }
        // A way that fails is said as it failed.
        let failing = Handed::from(Failing)
            .read(&mut [0u8; 4])
            .expect_err("failed");
        assert_eq!(failing.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A stream whose connection was reset.
    struct Failing;

    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::ConnectionReset.into())
        }
    }
}
