// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The one bounded read's tests: a bound read to and refused past, in the
//! memory and the bytes of the bound and one, from a file, a source without
//! end and a pipe whose writer never stops.

use std::io::{self, Read, Write as _};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use proptest::prelude::*;

use super::{Error, Unreadable, fill, prefix, read, read_file, read_file_text, read_text};

/// A source that counts the bytes drawn from it: what a read took, which
/// it can have held no more of.
struct Counted<R> {
    /// The source.
    inner: R,
    /// The bytes drawn so far.
    drawn: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(room)?;
        self.drawn += count as u64;
        Ok(count)
    }
}

/// A source that hands its bytes one at a time, each read after being
/// interrupted once: what a slow pipe or a signal does to a read.
struct Halting<'a> {
    /// What it holds yet.
    left: &'a [u8],
    /// Whether the next read is interrupted.
    interrupting: bool,
}

impl Read for Halting<'_> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        self.interrupting = !self.interrupting;
        if self.interrupting {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        match (self.left.split_first(), room.first_mut()) {
            (Some((first, rest)), Some(slot)) => {
                *slot = *first;
                self.left = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

/// A source that fails as a disk does.
struct Failing;

impl Read for Failing {
    fn read(&mut self, _room: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

/// A file of `length` bytes in a directory of the test's own.
fn file_of(length: usize) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-bounded-")
        .tempdir()
        .expect("a directory");
    let path = directory.path().join("held");
    std::fs::write(&path, vec![b'a'; length]).expect("written");
    (directory, path)
}

/// `/dev/zero`, counted: a source without end.
fn endless() -> Counted<std::fs::File> {
    Counted {
        inner: std::fs::File::open("/dev/zero").expect("the kernel's zeros"),
        drawn: 0,
    }
}

/// Verifies: REQ-FILE-11. Technique: boundary -- a file of exactly the
/// bound and one of a byte more. Oracle: specification -- the first read
/// whole, the second refused naming its path and the bound.
#[test]
fn a_file_as_long_as_its_bound_is_read_whole_and_one_a_byte_longer_is_refused() {
    let (_directory, path) = file_of(4096);
    assert_eq!(
        read_file(&path, 4096).expect("as long as its bound"),
        vec![b'a'; 4096]
    );
    let (_longer, path) = file_of(4097);
    let refused = read_file(&path, 4096).expect_err("a byte longer");
    assert!(matches!(&refused, Error::Longer { place: Some(place), most: 4096 } if *place == path));
    assert_eq!(
        refused.to_string(),
        format!(
            "{} holds more than the 4096 bytes it is read to",
            path.display()
        )
    );
}

/// Verifies: REQ-FILE-11. Technique: boundary -- a source without end.
/// Oracle: specification -- refused after drawing the bound and one byte,
/// no more, in a buffer never larger than they.
#[test]
fn a_source_without_end_is_refused_after_the_bound_and_one_byte() {
    let most: u64 = 1 << 20;
    let mut source = endless();
    let refused = read(&mut source, most).expect_err("no end");
    assert!(matches!(
        refused,
        Error::Longer {
            place: None,
            most: 1_048_576
        }
    ));
    assert_eq!(source.drawn, most + 1);

    let mut source = endless();
    let held = fill(&mut source, 10_000).expect("filled");
    assert_eq!(held.len(), 10_000);
    assert!(held.capacity() <= 10_000);
    assert_eq!(source.drawn, 10_000);
}

/// Verifies: REQ-FILE-11. Technique: boundary -- `/dev/zero` named by its
/// path. Oracle: specification -- refused, naming it.
#[test]
fn the_kernel_s_zeros_named_by_their_path_are_refused_at_the_bound() {
    let refused = read_file(Path::new("/dev/zero"), 65_536).expect_err("no end");
    assert!(
        matches!(&refused, Error::Longer { place: Some(place), most: 65_536 } if place == Path::new("/dev/zero"))
    );
}

/// Verifies: REQ-FILE-11. Technique: scenario -- a pipe named by its path,
/// whose writer never stops. Oracle: specification -- refused at the bound,
/// the writer then told nobody reads.
#[test]
fn a_pipe_whose_writer_never_stops_is_refused_at_the_bound() {
    let (reader, mut writer) = io::pipe().expect("a pipe");
    let writing = std::thread::spawn(move || {
        let block = [b'w'; 4096];
        loop {
            if let Err(failed) = writer.write_all(&block) {
                return failed.kind();
            }
        }
    });
    let named = PathBuf::from(format!("/proc/self/fd/{}", reader.as_raw_fd()));
    let refused = read_file(&named, 200_000).expect_err("no end");
    assert!(
        matches!(&refused, Error::Longer { place: Some(place), most: 200_000 } if *place == named)
    );
    drop(reader);
    assert_eq!(
        writing.join().expect("the writer"),
        io::ErrorKind::BrokenPipe
    );
}

/// Verifies: REQ-FILE-11. Technique: partition -- a read interrupted before
/// each byte. Oracle: specification -- read again, the whole kept.
#[test]
fn an_interrupted_read_is_read_again() {
    let source = Halting {
        left: b"a line\n",
        interrupting: false,
    };
    assert_eq!(read_text(source, 7).expect("whole"), "a line\n");
}

/// Verifies: REQ-FILE-11. Technique: partition -- what is no text, a file
/// not there, a source that fails. Oracle: specification -- each refused
/// for what it is, a path named where one was read, and the system's own
/// answer kept as it came.
#[test]
fn what_cannot_be_read_is_refused_for_what_it_is() {
    let refused = read_text(&b"\xff\xfe"[..], 2).expect_err("no UTF-8");
    assert!(matches!(refused, Unreadable::NoText { place: None }));
    assert_eq!(refused.kind(), None);
    assert_eq!(io::Error::from(refused).kind(), io::ErrorKind::InvalidData);

    let (_directory, path) = file_of(0);
    std::fs::write(&path, b"\xc3").expect("written");
    let refused = read_file_text(&path, 1).expect_err("half a character");
    assert!(matches!(&refused, Unreadable::NoText { place: Some(place) } if *place == path));
    assert_eq!(
        refused.to_string(),
        format!("{} is no UTF-8 text", path.display())
    );

    let absent = path.with_file_name("absent");
    let refused = read_file_text(&absent, 1).expect_err("not there");
    assert_eq!(
        refused.to_string(),
        format!("{} could not be read", absent.display())
    );
    assert_eq!(refused.kind(), Some(io::ErrorKind::NotFound));
    assert_eq!(io::Error::from(refused).kind(), io::ErrorKind::NotFound);

    let refused = read(Failing, 8).expect_err("a failing disk");
    assert_eq!(refused.to_string(), "the source could not be read");
    assert_eq!(io::Error::from(refused).raw_os_error(), Some(libc::EIO));

    let longer = read(&b"ab"[..], 1).expect_err("longer");
    assert_eq!(longer.kind(), None);
    assert_eq!(
        longer.to_string(),
        "the source holds more than the 1 bytes it is read to"
    );
    assert_eq!(io::Error::from(longer).kind(), io::ErrorKind::InvalidData);
    assert!(prefix(Failing, 8).is_err());
}

/// Verifies: REQ-FILE-11. Technique: partition -- a refusal read from a
/// file opened by its caller. Oracle: specification -- it names the file.
#[test]
fn a_refusal_of_a_file_opened_by_its_caller_names_it() {
    let (_directory, path) = file_of(3);
    let file = std::fs::File::open(&path).expect("opened");
    let refused = read(file, 2).expect_err("longer").at(&path);
    assert!(matches!(&refused, Error::Longer { place: Some(place), most: 2 } if *place == path));
    let refused = read_text(&b"\xff"[..], 1).expect_err("no text").at(&path);
    assert!(matches!(&refused, Unreadable::NoText { place: Some(place) } if *place == path));
    let refused = read_text(&b"ab"[..], 1).expect_err("longer").at(&path);
    assert!(
        matches!(&refused, Unreadable::Read(Error::Longer { place: Some(place), most: 1 }) if *place == path)
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "{} holds more than the 1 bytes it is read to",
            path.display()
        )
    );
    let refused = read(Failing, 1).expect_err("failing").at(&path);
    assert!(matches!(&refused, Error::Unread { place: Some(place), .. } if *place == path));
}

/// Verifies: REQ-FILE-11. Technique: partition -- the refusals of a read of
/// bytes and of a read of text. Oracle: specification -- a read of bytes
/// is refused only as longer or unread, so that its callers match no arm
/// that cannot come; a read of text adds no text alone, its other refusals
/// those of the bytes, said as they say them.
#[test]
fn a_read_of_bytes_is_never_refused_as_no_text() {
    let named = |refused: Error| match refused {
        Error::Longer { most, .. } => format!("longer than {most}"),
        Error::Unread { source, .. } => format!("unread: {:?}", source.kind()),
    };
    assert_eq!(
        named(read(&b"ab"[..], 1).expect_err("longer")),
        "longer than 1"
    );
    let failed = io::Error::from_raw_os_error(libc::EIO).kind();
    assert_eq!(
        named(read(Failing, 1).expect_err("failing")),
        format!("unread: {failed:?}")
    );
    let (_directory, path) = file_of(0);
    let absent = path.with_file_name("absent");
    let refused = read_file_text(&absent, 1).expect_err("not there");
    assert!(
        matches!(&refused, Unreadable::Read(Error::Unread { place: Some(place), .. }) if *place == absent)
    );
    assert_eq!(refused.kind(), Some(io::ErrorKind::NotFound));
    assert_eq!(
        io::Error::from(read_text(&b"ab"[..], 1).expect_err("longer")).kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        io::Error::from(read_text(Failing, 1).expect_err("failing")).raw_os_error(),
        Some(libc::EIO)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FILE-11, REQ-FILE-12. Technique: property -- any
    /// content against any bound near its length. Oracle: specification --
    /// what holds no more than the bound is read whole and anything longer
    /// refused, a prefix is the content's beginning to the bound, and
    /// neither draws a byte past what it needs.
    #[test]
    fn a_read_takes_no_byte_past_what_its_bound_needs(
        content in proptest::collection::vec(any::<u8>(), 0..20_000),
        less in 0_u64..2,
        bound in 0_u64..10_000,
        near in any::<bool>(),
    ) {
        let length = content.len() as u64;
        let most = if near { length.saturating_sub(less) } else { bound };

        let mut source = Counted { inner: &content[..], drawn: 0 };
        let answered = read(&mut source, most);
        if length <= most {
            prop_assert_eq!(answered.expect("within its bound"), content.clone());
        } else {
            let refused = answered.expect_err("past its bound");
            let longer = matches!(refused, Error::Longer { place: None, most: said } if said == most);
            prop_assert!(longer);
        }
        prop_assert_eq!(source.drawn, length.min(most + 1));

        let mut source = Counted { inner: &content[..], drawn: 0 };
        let head = prefix(&mut source, most).expect("a prefix");
        let cut = usize::try_from(length.min(most)).expect("a length");
        prop_assert_eq!(&head[..], &content[..cut]);
        prop_assert_eq!(source.drawn, length.min(most));
    }
}

/// Verifies: REQ-FILE-12. Technique: boundary -- a prefix of a source
/// without end, and of none. Oracle: specification -- its bound's bytes,
/// nothing past them drawn.
#[test]
fn a_prefix_of_a_source_without_end_is_its_bound_s_bytes() {
    let mut source = endless();
    assert_eq!(prefix(&mut source, 512).expect("a prefix"), vec![0; 512]);
    assert_eq!(source.drawn, 512);
    assert_eq!(prefix(endless(), 0).expect("nothing"), Vec::<u8>::new());
}
