// SPDX-License-Identifier: Apache-2.0

//! Where the writer has the files of an update from: the fetcher, asked over
//! the socket systemd listens on for it (decision 0067) -- one connection a
//! file, the file's name and a newline asked, its bytes answered in pieces
//! ([`Handing`]), each its length first, and a piece of none once the file
//! is handed over whole. A fetcher that fails -- a server that answers 404,
//! a connection cut, a run systemd ends -- hands no last piece, so that the
//! writer tells a file cut short from a whole one: the one is the way to it
//! failing, tried again, and only the other is held to what it was signed
//! as. Nothing it answers is believed: what the manifest says is held to
//! its signature, and every part to the manifest.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

use crate::fetch::Request;

/// Where systemd listens for the writer's questions.
pub const SOCKET: &str = "run/atomos-update/fetch";

/// How long the fetcher may say nothing before the writer gives up on it:
/// longer than a server takes to answer, shorter than anybody waits.
pub const IDLE: Duration = Duration::from_secs(120);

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

/// The fetcher, behind the socket at a path.
#[derive(Debug, Clone)]
pub struct Fetcher {
    socket: PathBuf,
    idle: Duration,
}

impl Fetcher {
    /// The fetcher behind `socket`, given up on after `idle` with nothing
    /// said -- a bound no signal ends a wait sooner than, nor stretches
    /// (CONTRIBUTING.md §5d rule 38): a stopped and continued writer reads
    /// on.
    #[must_use]
    pub fn at(socket: &Path, idle: Duration) -> Self {
        Self {
            socket: socket.to_path_buf(),
            idle,
        }
    }
}

impl Source for Fetcher {
    fn open(&self, request: &Request) -> Result<Box<dyn Read>, std::io::Error> {
        let mut stream = Uninterrupted::new(UnixStream::connect(&self.socket)?, self.idle);
        writeln!(stream, "{}", request.file())?;
        stream.get_ref().shutdown(std::net::Shutdown::Write)?;
        Ok(Box::new(Handed::from(stream)))
    }
}

/// The largest piece [`Handing`] writes: a mebibyte.
const PIECE: usize = 1 << 20;

/// What the fetcher writes a file onto, as the writer reads it ([`Handed`]):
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
        "the fetcher stopped before it handed the file over whole",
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
/// manifest, which is read whole before anything about it is believed.
///
/// # Errors
///
/// What the source said, and [`std::io::ErrorKind::InvalidData`] for more
/// than `largest`.
pub fn bounded(
    source: &dyn Source,
    request: &Request,
    largest: u64,
) -> Result<Vec<u8>, std::io::Error> {
    let mut read = Vec::new();
    source
        .open(request)?
        .take(largest + 1)
        .read_to_end(&mut read)?;
    if read.len() as u64 > largest {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("the {} is longer than {largest} bytes", request.file()),
        ));
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;

    use super::{Fetcher, Handed, Handing, PIECE, Source, bounded};
    use crate::fetch::Request;

    #[test]
    fn the_writer_asks_for_a_file_and_reads_what_the_fetcher_answers() {
        let directory = tempfile::tempdir().expect("a directory");
        // Bound through the directory's open descriptor (decision 0052).
        let open = std::fs::File::open(directory.path()).expect("the directory opened");
        let at = std::path::PathBuf::from(format!(
            "/proc/self/fd/{}/fetch",
            std::os::fd::AsRawFd::as_raw_fd(&open)
        ));
        let listener = UnixListener::bind(&at).expect("bound");
        let answering = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().expect("asked");
                let mut line = String::new();
                let mut reader = BufReader::new(&stream);
                reader.read_line(&mut line).expect("a line");
                let mut rest = Vec::new();
                reader
                    .read_to_end(&mut rest)
                    .expect("the writer stopped asking");
                assert_eq!(rest, b"");
                // The writer that asked for four bytes at most stops
                // reading before the last piece, and goes.
                let mut handing = Handing::onto(&stream);
                let _ = handing
                    .write_all(b"atomos-update 1\n")
                    .and_then(|()| handing.finished());
                asked.push(line);
            }
            // A fetcher that fails at once, and one cut short: neither hands
            // its last piece.
            let read_whole = |stream: &std::os::unix::net::UnixStream| {
                let mut asked = Vec::new();
                BufReader::new(stream)
                    .read_to_end(&mut asked)
                    .expect("asked");
            };
            let (stream, _) = listener.accept().expect("asked");
            read_whole(&stream);
            drop(stream);
            let (stream, _) = listener.accept().expect("asked");
            read_whole(&stream);
            Handing::onto(&stream)
                .write_all(b"atomos-update 1\n")
                .expect("in part");
            asked
        });
        let fetcher = Fetcher::at(&at, atomos_testkit::timeout::Timeout::Answer.duration());
        let request = Request::Manifest;
        assert_eq!(
            bounded(&fetcher, &request, 64).expect("read"),
            b"atomos-update 1\n"
        );
        let refused = bounded(&fetcher, &request, 4).expect_err("too long");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(refused.to_string(), "the manifest is longer than 4 bytes");
        for _ in 0..2 {
            let cut = bounded(&fetcher, &request, 64).expect_err("cut short");
            assert_eq!(
                cut.kind(),
                std::io::ErrorKind::UnexpectedEof,
                "{}",
                atomos_error::said(&cut)
            );
            assert_eq!(
                cut.to_string(),
                "the fetcher stopped before it handed the file over whole"
            );
        }
        assert_eq!(
            answering.join().expect("the fetcher"),
            ["manifest\n", "manifest\n"]
        );
        // Nobody listening.
        let nobody = Fetcher::at(
            &directory.path().join("nobody"),
            atomos_testkit::timeout::Timeout::Answer.duration(),
        );
        assert!(nobody.open(&request).is_err());
    }

    #[test]
    fn a_fetcher_that_says_nothing_for_its_idle_bound_is_given_up_on() {
        let directory = tempfile::tempdir().expect("a directory");
        let open = std::fs::File::open(directory.path()).expect("the directory opened");
        let at = std::path::PathBuf::from(format!(
            "/proc/self/fd/{}/fetch",
            std::os::fd::AsRawFd::as_raw_fd(&open)
        ));
        let listener = UnixListener::bind(&at).expect("bound");
        let (given_up, told) = std::sync::mpsc::channel::<()>();
        let silent = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("asked");
            let mut asked = Vec::new();
            BufReader::new(&stream)
                .read_to_end(&mut asked)
                .expect("asked");
            // Said nothing, the connection held open until the writer gave
            // up: its bound, not a closed stream, ends the read.
            told.recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
                .expect("given up on");
            asked
        });
        let idle = std::time::Duration::from_millis(50);
        let started = std::time::Instant::now();
        let silence =
            bounded(&Fetcher::at(&at, idle), &Request::Manifest, 64).expect_err("nothing said");
        given_up.send(()).expect("the fetcher waits");
        assert_eq!(
            silence.kind(),
            std::io::ErrorKind::TimedOut,
            "{}",
            atomos_error::said(&silence)
        );
        assert!(started.elapsed() >= idle, "{:?}", started.elapsed());
        assert_eq!(
            silence.to_string(),
            format!("nothing arrived within {idle:?}")
        );
        assert_eq!(silent.join().expect("the fetcher"), b"manifest\n");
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
