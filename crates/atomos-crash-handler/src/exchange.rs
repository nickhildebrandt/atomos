// SPDX-License-Identifier: Apache-2.0

//! What the handler and its reading helper say to each other on their
//! channel, a stream socket pair (`crate::reading`): the handler's
//! [`Kept`] -- the kernel's words the helper needs and the bytes the
//! crashed process's user may have shaped, unread -- and then the helper's
//! answer, a [`Described`]. Each is one frame: its length, four bytes
//! little-endian, then that many bytes, never more than [`LONGEST_FRAME`].
//!
//! In a frame, a number is little-endian; bytes are their length, four
//! bytes, then the bytes; an answer's field that may be missing is one
//! byte first, `0` for none and `1` for one. A frame is read whole or
//! refused: every length held to [`LONGEST`] and to the frame's end, a
//! name to UTF-8, and no byte left over. The helper reads what the handler
//! wrote, and the handler -- its own account's by then, holding no
//! capability -- reads what a helper wrote, which a defect of its parsers
//! may have chosen: each side reads the other's frame as any input.

use std::io::{self, Read};

use crate::process::Described;

/// The most bytes of one field: a path the kernel writes -- `PATH_MAX`, as
/// `maps` writes it with its newlines escaped -- with room, and a
/// control group's file.
pub const LONGEST: usize = 32 * 1024;

/// The most bytes of one frame: three fields and the numbers before them.
pub const LONGEST_FRAME: usize = 3 * LONGEST + 64;

/// What the handler hands the reading helper of the crashed process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kept {
    /// The address of the instruction the thread was at.
    pub instruction: u64,
    /// The process's real user, whose own manager's unit it ran in.
    pub user: u32,
    /// The `exe` link's path; empty where none was read.
    pub program: Vec<u8>,
    /// The crash site's line of `maps`; empty where none holds it.
    pub mapping: Vec<u8>,
    /// `cgroup`; empty where none was read.
    pub group: Vec<u8>,
}

/// A frame that does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// It ends before what it says it holds.
    #[error("the frame ends before what it says it holds")]
    Short,
    /// A length beyond the bound of its field or of a frame.
    #[error("a length of {0} bytes is beyond its bound")]
    Long(usize),
    /// A field that may be missing is marked neither `0` nor `1`.
    #[error("a field is marked {0}, neither missing nor there")]
    Mark(u8),
    /// A name that is no UTF-8.
    #[error("a name is no UTF-8")]
    Name,
    /// Bytes after the last field.
    #[error("{0} bytes follow the last field")]
    Left(usize),
}

impl Kept {
    /// The frame that says it.
    #[must_use]
    pub fn framed(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.instruction.to_le_bytes());
        body.extend_from_slice(&self.user.to_le_bytes());
        for field in [&self.program, &self.mapping, &self.group] {
            bytes(&mut body, field);
        }
        framed(&body)
    }

    /// What a frame's `body` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for one that does not read.
    pub fn read(body: &[u8]) -> Result<Self, Malformed> {
        let mut cursor = Cursor(body);
        let kept = Self {
            instruction: u64::from_le_bytes(cursor.array()?),
            user: u32::from_le_bytes(cursor.array()?),
            program: cursor.bytes()?.to_vec(),
            mapping: cursor.bytes()?.to_vec(),
            group: cursor.bytes()?.to_vec(),
        };
        cursor.ended().map(|()| kept)
    }
}

/// The frame that answers `described`.
#[must_use]
pub fn answer(described: &Described) -> Vec<u8> {
    let mut body = Vec::new();
    for name in [
        &described.program,
        &described.build_id,
        &described.unit,
        &described.user_unit,
        &described.module,
        &described.module_build_id,
    ] {
        match name {
            Some(name) => {
                body.push(1);
                bytes(&mut body, name.as_bytes());
            }
            None => body.push(0),
        }
    }
    match described.address {
        Some(address) => {
            body.push(1);
            body.extend_from_slice(&address.to_le_bytes());
        }
        None => body.push(0),
    }
    framed(&body)
}

/// What an answer's frame `body` says.
///
/// # Errors
///
/// [`Malformed`] for one that does not read.
pub fn answered(body: &[u8]) -> Result<Described, Malformed> {
    let mut cursor = Cursor(body);
    let described = Described {
        program: cursor.name()?,
        build_id: cursor.name()?,
        unit: cursor.name()?,
        user_unit: cursor.name()?,
        module: cursor.name()?,
        module_build_id: cursor.name()?,
        address: if cursor.mark()? {
            Some(u64::from_le_bytes(cursor.array()?))
        } else {
            None
        },
    };
    cursor.ended().map(|()| described)
}

/// A frame's body read from `stream`: its length, then that many bytes.
///
/// # Errors
///
/// What reading `stream` answered -- an unexpected end of it for one that
/// ends first -- or [`io::ErrorKind::InvalidData`] for a length beyond
/// [`LONGEST_FRAME`].
pub fn frame(stream: &mut impl Read) -> Result<Vec<u8>, io::Error> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX);
    if length > LONGEST_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            Malformed::Long(length),
        ));
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// `body` with its length before it.
fn framed(body: &[u8]) -> Vec<u8> {
    let mut frame = length(body.len()).to_vec();
    frame.extend_from_slice(body);
    frame
}

/// `field`'s length, then `field`, appended to `body`.
fn bytes(body: &mut Vec<u8>, field: &[u8]) {
    body.extend_from_slice(&length(field.len()));
    body.extend_from_slice(field);
}

/// A length as a frame says it: one beyond four bytes' is said as the
/// largest, which no reader takes.
fn length(length: usize) -> [u8; 4] {
    u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes()
}

/// What is left of a frame's body to read.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let (taken, rest) = self.0.split_first_chunk::<N>().ok_or(Malformed::Short)?;
        self.0 = rest;
        Ok(*taken)
    }

    /// The next field of bytes, at most [`LONGEST`].
    fn bytes(&mut self) -> Result<&'a [u8], Malformed> {
        let length = usize::try_from(u32::from_le_bytes(self.array()?)).unwrap_or(usize::MAX);
        if length > LONGEST {
            return Err(Malformed::Long(length));
        }
        let (taken, rest) = self.0.split_at_checked(length).ok_or(Malformed::Short)?;
        self.0 = rest;
        Ok(taken)
    }

    /// Whether the next field is there.
    fn mark(&mut self) -> Result<bool, Malformed> {
        match self.array::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            [other] => Err(Malformed::Mark(other)),
        }
    }

    /// The next name that may be missing.
    fn name(&mut self) -> Result<Option<String>, Malformed> {
        if !self.mark()? {
            return Ok(None);
        }
        let name = std::str::from_utf8(self.bytes()?).map_err(|_| Malformed::Name)?;
        Ok(Some(name.to_owned()))
    }

    /// Nothing left.
    fn ended(&self) -> Result<(), Malformed> {
        match self.0.len() {
            0 => Ok(()),
            left => Err(Malformed::Left(left)),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Kept, LONGEST, LONGEST_FRAME, Malformed, answer, answered, frame, framed};
    use crate::process::Described;

    /// A process described whole.
    fn whole() -> Described {
        Described {
            program: Some("editor".to_owned()),
            build_id: Some("0123abcd".to_owned()),
            unit: Some("user@1000.service".to_owned()),
            user_unit: Some("app-x.service".to_owned()),
            module: Some("libz.so.1".to_owned()),
            module_build_id: Some("ef".to_owned()),
            address: Some(0x40),
        }
    }

    /// `frame`'s body, its length taken off.
    fn body(frame: &[u8]) -> &[u8] {
        frame.get(4..).expect("a length")
    }

    #[test]
    fn what_each_side_writes_the_other_reads_as_it_was() {
        let kept = Kept {
            instruction: 0x5612_a000_0040,
            user: 1000,
            program: b"/usr/bin/editor".to_vec(),
            mapping: b"1000-2000 r-xp 0 fd:01 7 /usr/lib/libz.so.1 \xe9".to_vec(),
            group: b"0::/system.slice/a.service\n".to_vec(),
        };
        assert_eq!(Kept::read(body(&kept.framed())), Ok(kept.clone()));
        assert_eq!(
            frame(&mut kept.framed().as_slice()).expect("a frame"),
            body(&kept.framed())
        );
        assert_eq!(answered(body(&answer(&whole()))), Ok(whole()));
        assert_eq!(
            answered(body(&answer(&Described::default()))),
            Ok(Described::default())
        );
    }

    #[test]
    fn a_frame_that_does_not_read_is_refused_by_what_is_wrong() {
        let whole = answer(&whole());
        let short = body(&whole).get(..10).expect("ten bytes");
        assert_eq!(answered(short), Err(Malformed::Short));
        let mut left = body(&whole).to_vec();
        left.push(0);
        assert_eq!(answered(&left), Err(Malformed::Left(1)));
        let mut marked = body(&whole).to_vec();
        if let Some(mark) = marked.first_mut() {
            *mark = 2;
        }
        assert_eq!(answered(&marked), Err(Malformed::Mark(2)));
        let mut name = vec![1];
        name.extend_from_slice(&1_u32.to_le_bytes());
        name.push(0xe9);
        name.extend_from_slice(&[0; 6]);
        assert_eq!(answered(&name), Err(Malformed::Name));
        let mut long = vec![1];
        long.extend_from_slice(&u32::try_from(LONGEST + 1).expect("small").to_le_bytes());
        assert_eq!(answered(&long), Err(Malformed::Long(LONGEST + 1)));
        let beyond = u32::try_from(LONGEST_FRAME + 1)
            .expect("small")
            .to_le_bytes();
        let refused = frame(&mut beyond.as_slice()).expect_err("too long");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
        let ended = frame(&mut framed(b"abc").get(..5).expect("five")).expect_err("cut");
        assert_eq!(ended.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(Kept::read(&[0; 11]), Err(Malformed::Short));
        assert!(Malformed::Left(3).to_string().contains("3 bytes"));
    }

    #[test]
    fn the_longest_kept_frame_is_one_a_frame_may_be() {
        let kept = Kept {
            instruction: u64::MAX,
            user: u32::MAX,
            program: vec![b'a'; LONGEST],
            mapping: vec![b'b'; LONGEST],
            group: vec![b'c'; LONGEST],
        };
        let framed = kept.framed();
        assert!(framed.len() - 4 <= LONGEST_FRAME, "{}", framed.len());
        assert_eq!(
            Kept::read(&frame(&mut framed.as_slice()).expect("read")),
            Ok(kept)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn any_bytes_are_read_or_refused_and_a_read_frame_is_written_again_alike(
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            if let Ok(kept) = Kept::read(&bytes) {
                let framed = kept.framed();
                prop_assert_eq!(body(&framed), bytes.as_slice());
            }
            if let Ok(described) = answered(&bytes) {
                let framed = answer(&described);
                prop_assert_eq!(body(&framed), bytes.as_slice());
            }
        }
    }
}
